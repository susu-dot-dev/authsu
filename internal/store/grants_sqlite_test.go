//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"modernc.org/sqlite" // pure Go: the host tests' real SQLite, as the e2e side channel uses
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the grant writes and the schema's own rules against a real
// SQLite with every migration applied. The rest of this package runs against a
// fake, which can only assume what SQLite says and in which order it says it:
// these tests are where those assumptions are held to the real thing. D1 is
// SQLite and words its constraint failures the same way, and the e2e tests hold
// the text D1 itself gives.
//
// The database has foreign keys on, as D1 does. Nothing here is shared between
// tests: each opens its own in-memory database. This file is the one host test
// that opens a database, which .golangci.yml allows it by name.

// testDB is a real database of one test.
type testDB struct {
	t  *testing.T
	db *sql.DB
}

// openDB returns an in-memory SQLite with the migrations up to and including
// last applied in order ("" for all of them). One connection, because every
// in-memory connection is a database of its own.
func openDB(t *testing.T, last string) testDB {
	t.Helper()

	db, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	t.Cleanup(func() { _ = db.Close() })

	db.SetMaxOpenConns(1)

	d := testDB{t: t, db: db}

	for _, path := range migrationPaths(t) {
		if last != "" && filepath.Base(path) > last {
			break
		}

		d.apply(path)
	}

	return d
}

// migrationPaths are the migrations, in the order they are applied.
func migrationPaths(t *testing.T) []string {
	t.Helper()

	paths, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}

	slices.Sort(paths)

	return paths
}

// apply runs a migration file.
func (d testDB) apply(path string) {
	d.t.Helper()

	raw, err := os.ReadFile(path) //nolint:gosec // the paths are a glob of the repository's own migrations
	if err != nil {
		d.t.Fatalf("read %s: %v", path, err)
	}

	_, err = d.db.ExecContext(d.t.Context(), string(raw))
	if err != nil {
		d.t.Fatalf("apply %s: %v", path, err)
	}
}

// try runs one statement and returns its failure.
func (d testDB) try(query string, args ...any) error {
	d.t.Helper()

	_, err := d.db.ExecContext(d.t.Context(), query, args...)
	if err != nil {
		return fmt.Errorf("exec %q: %w", query, err)
	}

	return nil
}

// must runs one statement of a seed, which must succeed.
func (d testDB) must(query string, args ...any) {
	d.t.Helper()

	err := d.try(query, args...)
	if err != nil {
		d.t.Fatal(err)
	}
}

// count is the one integer a query selects.
func (d testDB) count(query string, args ...any) int {
	d.t.Helper()

	var n int

	err := d.db.QueryRowContext(d.t.Context(), query, args...).Scan(&n)
	if err != nil {
		d.t.Fatalf("count %q: %v", query, err)
	}

	return n
}

// seedAll runs the statements in one transaction, as a batch is one: the account
// and its organization refer to each other through a deferred key.
func (d testDB) seedAll(statements ...store.Statement) {
	d.t.Helper()

	tx, err := d.db.BeginTx(d.t.Context(), nil)
	if err != nil {
		d.t.Fatal(err)
	}

	for _, statement := range statements {
		_, err = tx.ExecContext(d.t.Context(), statement.Query, statement.Args...)
		if err != nil {
			d.t.Fatalf("seed %q: %v", statement.Query, err)
		}
	}

	err = tx.Commit()
	if err != nil {
		d.t.Fatalf("seed: %v", err)
	}
}

// foreignKeysAreClean holds that PRAGMA foreign_key_check reports nothing.
func (d testDB) foreignKeysAreClean() {
	d.t.Helper()

	rows, err := d.db.QueryContext(d.t.Context(), "PRAGMA foreign_key_check")
	if err != nil {
		d.t.Fatal(err)
	}

	defer func() { _ = rows.Close() }()

	if rows.Next() {
		d.t.Error("foreign_key_check reports a violation")
	}

	err = rows.Err()
	if err != nil {
		d.t.Fatal(err)
	}
}

// secretDeletingTriggers is how many triggers the schema has that delete a secret,
// of which D1 allows four ("Why only four triggers" in 0001_schema.sql).
func (d testDB) secretDeletingTriggers() int {
	d.t.Helper()

	return d.count("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND sql LIKE '%DELETE FROM secrets%'")
}

// d1Error words a driver's constraint failure as D1 does: SQLite's message and an
// extended code, which the store's Classify reads. The message is the part the
// store reads a constraint's name from.
func d1Error(err error) error {
	var failure *sqlite.Error
	if !errors.As(err, &failure) {
		return err
	}

	suffix := map[int]string{
		sqlite3.SQLITE_CONSTRAINT_NOTNULL:    "SQLITE_CONSTRAINT_NOTNULL",
		sqlite3.SQLITE_CONSTRAINT_CHECK:      "SQLITE_CONSTRAINT_CHECK",
		sqlite3.SQLITE_CONSTRAINT_UNIQUE:     "SQLITE_CONSTRAINT_UNIQUE",
		sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY: "SQLITE_CONSTRAINT_PRIMARYKEY",
		sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY: "SQLITE_CONSTRAINT_FOREIGNKEY",
	}[failure.Code()]

	return dbError("D1_ERROR: " + failure.Error() + ": " + suffix)
}

// exec is the store's platform port over this database: the statements run in
// one transaction, and a failure is worded as D1 words it and classified as the
// Worker classifies it.
func (d testDB) exec(ctx context.Context, statements ...store.Statement) ([]store.Result, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}

	defer func() { _ = tx.Rollback() }()

	results := make([]store.Result, len(statements))

	for i, statement := range statements {
		results[i], err = runStatement(ctx, tx, statement)
		if err != nil {
			return nil, classified(err)
		}
	}

	err = tx.Commit()
	if err != nil {
		return nil, classified(err)
	}

	return results, nil
}

// classified is a driver's failure as the Worker hands it to the store.
func classified(err error) error {
	return store.Classify(d1Error(err)) //nolint:wrapcheck // Classify wraps the cause, which is the point
}

// runStatement runs one statement in the transaction and reads its rows.
func runStatement(ctx context.Context, tx *sql.Tx, statement store.Statement) (store.Result, error) {
	var result store.Result

	rows, err := tx.QueryContext(ctx, statement.Query, statement.Args...)
	if err != nil {
		return result, fmt.Errorf("query: %w", err)
	}

	defer func() { _ = rows.Close() }()

	columns, _ := rows.Columns()

	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))

		for j := range values {
			pointers[j] = &values[j]
		}

		err = rows.Scan(pointers...)
		if err != nil {
			return result, fmt.Errorf("scan: %w", err)
		}

		result.Rows = append(result.Rows, values)
	}

	return result, rows.Err() //nolint:wrapcheck // the driver's error, which d1Error words
}

// store is the Store over this database.
func (d testDB) store() *store.Store { return store.New(d.exec) }

// sha256Of is a distinct 32-byte hash for each text.
func sha256Of(text string) []byte {
	sum := sha256.Sum256([]byte(text))

	return sum[:]
}

// Ids of the rows a grant needs. The fixtures' grantOwner is not an id the schema
// accepts, so the account these tests seed has an id of its own, and the grants
// they write are made its own (ownedBy).
const (
	sqInvitation = "01900000-0000-7000-8000-000000000a01"
	sqOrg        = "01900000-0000-7000-8000-000000000a02"
	sqCredential = "01900000-0000-7000-8000-000000000a03"
	sqOther      = "01900000-0000-7000-8000-000000000a04"
	sqOwner      = "01900000-0000-7000-8000-000000000a05"
)

// Texts of the schema these tests name.
const (
	heldByAgent = "agent"
	heldByUser  = "user"

	insertGrantRow = "INSERT INTO oauth_grants_v3 (id, kind, user_id, held_by, agent_id, client_id, client_name, " +
		"redirect_uri, resource, scope, code_challenge, nonce, auth_time, granted_from) " +
		"VALUES (?, 'oauth_grant', ?, ?, ?, ?, 'n', 'r', 'res', 's', ?, NULL, 1, ?)"

	//nolint:gosec // SQL, not a credential
	insertGrantSecret = "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'oauth_grant', ?, ?, ?)"

	countGrants = "SELECT count(*) FROM oauth_grants_v3"
)

// ownedBy returns a grant request of the seeded account, approved in its session.
func ownedBy(grant store.GrantRequest) store.GrantRequest {
	grant.Owner, grant.SessionID = sqOwner, grantSession

	return grant
}

// seedWorld inserts an active account (sqOwner) and its organization, an active
// session (grantSession) of it, and an active agent (grantAgent).
func (d testDB) seedWorld() {
	d.t.Helper()

	d.seedAll(
		store.Statement{
			Query: "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'invitation', ?, ?, ?)",
			Args:  []any{sqInvitation, hashOf(40), farFuture.Unix(), now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO invitations (id, kind, type) VALUES (?, 'invitation', 'member')",
			Args:  []any{sqInvitation},
		},
		store.Statement{
			Query: "INSERT INTO users (id, user_handle, role, invitation_id, created_at, org_id) " +
				"VALUES (?, ?, 'member', ?, ?, ?)",
			Args: []any{sqOwner, hashOf(41), sqInvitation, now.Unix(), sqOrg},
		},
		store.Statement{
			Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'o', ?, ?)",
			Args:  []any{sqOrg, sqOwner, now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) " +
				"VALUES (?, ?, ?, ?, 0, '{}', ?)",
			Args: []any{sqCredential, hashOf(42), sqOwner, hashOf(43), now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'session', ?, ?, ?)",
			Args:  []any{grantSession, hashOf(44), farFuture.Unix(), now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO sessions (id, kind, user_id, credential_id, granted_from) " +
				"VALUES (?, 'session', ?, ?, ?)",
			Args: []any{grantSession, sqOwner, sqCredential, hashOf(45)},
		},
		store.Statement{
			Query: "INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'bot', 'mcp:read', ?)",
			Args:  []any{grantAgent, sqOwner, now.Unix()},
		},
	)
}

// seedGrantSecret inserts the secret a grant row needs.
func (d testDB) seedGrantSecret(id string, hash []byte) {
	d.t.Helper()

	d.must(insertGrantSecret, id, hash, farFuture.Unix(), now.Unix())
}

// TestGrantHeldByCheck runs the schema's own rule about who holds a grant: every
// combination of held_by and agent_id, and a held_by outside its two values. It
// is named, and it is the only thing the database says about it: the schema has
// no list of trusted clients, so a client that may not hold a user's grant is
// refused by the write (TestUserGrantRefusesAnUntrustedClientInTheWrite) and a
// trusted client added to the code needs no migration (TestSchemaHasNoTrustedList).
func TestGrantHeldByCheck(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		heldBy  any
		agent   any
		client  string
		refused string // what the error names, "" for accepted
	}{
		{"an agent holds it and has one", heldByAgent, grantAgent, oauthClient, ""},
		{"an agent holds it and has none", heldByAgent, nil, oauthClient, "grant_held_by"},
		{"an agent holds it and has none, for a trusted client", heldByAgent, nil, oauthTrustedClient, "grant_held_by"},
		{"the user holds it and no agent does", heldByUser, nil, oauthClient, ""},
		{"the user holds it and no agent does, for a trusted client", heldByUser, nil, oauthTrustedClient, ""},
		{"the user holds it and an agent has it too", heldByUser, grantAgent, oauthClient, "grant_held_by"},
		{"a holder that is neither", "robot", grantAgent, oauthClient, "held_by IN"},
		{"a holder in another case", "User", nil, oauthClient, "held_by IN"},
		{"an empty holder", "", nil, oauthClient, "held_by IN"},
		{"no holder", nil, grantAgent, oauthClient, "oauth_grants_v3.held_by"},
		{"an agent that does not exist", heldByAgent, sqOther, oauthClient, "FOREIGN KEY"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.seedGrantSecret(grantTarget, hashOf(46))

			err := db.try(insertGrantRow, grantTarget, sqOwner, test.heldBy, test.agent, test.client,
				strings.Repeat("c", 43), hashOf(47))

			switch {
			case test.refused == "" && err != nil:
				t.Errorf("refused: %v", err)
			case test.refused != "" && err == nil:
				t.Error("accepted")
			case test.refused != "" && !strings.Contains(err.Error(), test.refused):
				t.Errorf("error %q does not name %q", err, test.refused)
			}
		})
	}
}

// TestHeldByCheckIsTheMissingAgent holds the text the store reads: SQLite names a
// failed named CHECK by its name, exactly as the store's constant says, and the
// store's classification (Classify) takes it for a conflict, which no other CHECK
// of the grant is.
func TestHeldByCheckIsTheMissingAgent(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	db.seedWorld()

	grant := agentGrantCases(t)[0].grant
	grant.GrantRequest = ownedBy(grant.GrantRequest)
	grant.AgentID = sqOther // the owner has no such agent

	err := db.store().CreateAgentGrant(context.Background(), grant)
	if !errors.Is(err, store.ErrAgentUnavailable) || !errors.Is(err, store.ErrConflict) {
		t.Fatalf("error = %v, want the agent unavailable, as a conflict", err)
	}

	const want = "CHECK constraint failed: grant_held_by"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not hold SQLite's %q", err, want)
	}
}

// TestSchemaHasNoTrustedList holds the reason for the held_by design: the schema
// does not list the trusted clients, so none has to be added by migration. The
// grant of a client the code does not know is accepted by the schema as a user's
// grant, and what keeps it out is the write.
func TestSchemaHasNoTrustedList(t *testing.T) {
	t.Parallel()

	body := tableBody(t, migrations(t), "oauth_grants_v3")

	for _, client := range audience.TrustedClients() {
		if strings.Contains(body, client) {
			t.Errorf("the grant table's declaration holds the trusted client %q", client)
		}
	}

	db := openDB(t, "")
	db.seedWorld()
	db.seedGrantSecret(grantTarget, hashOf(46))

	err := db.try(insertGrantRow, grantTarget, sqOwner, heldByUser, nil,
		"https://a-client-added-later.example/client.json", strings.Repeat("c", 43), hashOf(47))
	if err != nil {
		t.Errorf("the schema refused a user's grant for a client it does not list: %v", err)
	}
}

// TestUserGrantRefusesAnUntrustedClientInTheWrite keeps the authorization where
// it lives now that the schema holds none: the write writes a user's grant only
// for a client of the list it was bound, and a client outside it creates nothing
// (neither the grant nor its secret).
func TestUserGrantRefusesAnUntrustedClientInTheWrite(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		client  string
		trusted []string
		want    error
	}{
		{"a trusted client", oauthTrustedClient, audience.TrustedClients(), nil},
		{"the development trusted client", audience.DevelopmentClientID, audience.TrustedClients(), nil},
		{"a client outside the list", oauthClient, audience.TrustedClients(), store.ErrClientNotTrusted},
		{"the trusted client with a slash more", oauthTrustedClient + "/", audience.TrustedClients(),
			store.ErrClientNotTrusted},
		{"the trusted client against an empty list", oauthTrustedClient, []string{}, store.ErrClientNotTrusted},
		{"the trusted client against no list", oauthTrustedClient, nil, store.ErrClientNotTrusted},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()

			grant := userGrantCases(t)[0].grant
			grant.GrantRequest = ownedBy(grant.GrantRequest)
			grant.ClientID = mustClientID(t, test.client, oauthDevTable)
			grant.Trusted = test.trusted

			err := db.store().CreateUserGrant(context.Background(), grant)
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}

			wantRows := 0
			if test.want == nil {
				wantRows = 1
			}

			if got := db.count(countGrants); got != wantRows {
				t.Errorf("%d grants, want %d", got, wantRows)
			}

			if got := db.count("SELECT count(*) FROM secrets WHERE kind = 'oauth_grant'"); got != wantRows {
				t.Errorf("%d grant secrets, want %d: a refused write took its secret back", got, wantRows)
			}

			if got := db.count(countGrants + " WHERE held_by = 'user' AND agent_id IS NULL"); got != wantRows {
				t.Errorf("%d grants held by the user with no agent, want %d", got, wantRows)
			}
		})
	}
}

// Conditions a grant is written against, each a change to the seeded world.
func (d testDB) revokeAccount() {
	d.t.Helper()

	d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), sqOwner)
}

func (d testDB) endSession() {
	d.t.Helper()

	d.must("UPDATE secrets SET revoked_at = ? WHERE id = ?", now.Unix()-1, grantSession)
}

func (d testDB) revokeAgent() {
	d.t.Helper()

	d.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix()-1, grantAgent)
}

// useConsent writes a grant that has the hash of the consent the tests send
// (hashOf(2)), so that the consent is a replay: granted_from is UNIQUE.
func (d testDB) useConsent() {
	d.t.Helper()

	d.seedGrantSecret(sqOther, hashOf(48))
	d.must(insertGrantRow, sqOther, sqOwner, heldByAgent, grantAgent, "c", strings.Repeat("c", 43), hashOf(2))
}

// TestAgentGrantRefusalOrderIsTheDatabases runs the agent grant against every
// combination of the conditions that can fail and holds which refusal is
// reported when several do. SQLite checks NOT NULL constraints before CHECK ones
// and in column order, so a revoked account (user_id) is the account's refusal
// even though it also leaves the agent unusable, and an ended session
// (auth_time) is reported before a missing agent too. The store's refusal table
// is ordered the same way, and this holds it to that against the real database.
func TestAgentGrantRefusalOrderIsTheDatabases(t *testing.T) {
	t.Parallel()

	for _, test := range agentRefusalCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()

			for _, change := range test.setup {
				change(db)
			}

			grant := test.grant
			if grant.NewAgent != nil {
				agent := *grant.NewAgent
				agent.MaxActive = 25
				grant.NewAgent = &agent
			}

			err := db.store().CreateAgentGrant(context.Background(), grant)
			if test.want == nil {
				if err != nil {
					t.Fatalf("error = %v, want none", err)
				}

				return
			}

			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}

			// A refused consent creates nothing: not the grant, its secret or the agent.
			if got := db.count("SELECT count(*) FROM secrets WHERE id = ?", grant.ID); got != 0 {
				t.Errorf("a refused consent left its secret")
			}

			if got := db.count("SELECT count(*) FROM agents WHERE id IN (?, ?)", grantNewAgent, sqOther); got != 0 {
				t.Errorf("a refused consent left the agent it was to create")
			}
		})
	}
}

// agentRefusalCase is an agent grant, the changes made to the seeded world, and
// the refusal the database must give for it.
type agentRefusalCase struct {
	name  string
	grant store.AgentGrant
	setup []func(testDB)
	want  error
}

// agentRefusalCases are the combinations of conditions the agent grant is written
// against.
func agentRefusalCases(t *testing.T) []agentRefusalCase {
	t.Helper()

	existing := agentGrantCases(t)[0].grant
	existing.GrantRequest = ownedBy(existing.GrantRequest)
	missing := existing
	missing.AgentID = sqOther
	created := agentGrantCases(t)[1].grant
	created.GrantRequest = ownedBy(created.GrantRequest)

	return []agentRefusalCase{
		{"everything holds", existing, nil, nil},
		{"the agent is missing", missing, nil, store.ErrAgentUnavailable},
		{"the agent is revoked", existing, []func(testDB){testDB.revokeAgent}, store.ErrAgentUnavailable},
		{"the account is revoked", existing, []func(testDB){testDB.revokeAccount}, store.ErrUserInactive},
		{"the account is revoked and the agent is missing", missing, []func(testDB){testDB.revokeAccount},
			store.ErrUserInactive},
		{"the account and the agent are revoked", existing, []func(testDB){testDB.revokeAccount, testDB.revokeAgent},
			store.ErrUserInactive},
		{"the session ended", existing, []func(testDB){testDB.endSession}, store.ErrSessionInactive},
		{"the session ended and the agent is missing", missing, []func(testDB){testDB.endSession},
			store.ErrSessionInactive},
		{"the account is revoked, the session ended and the agent is missing", missing,
			[]func(testDB){testDB.revokeAccount, testDB.endSession}, store.ErrUserInactive},
		{"the consent was used", existing, []func(testDB){testDB.useConsent}, store.ErrGrantReplayed},
		{"the consent was used and the agent is missing", missing, []func(testDB){testDB.useConsent},
			store.ErrAgentUnavailable},
		{"a new agent is created", created, nil, nil},
		{"a new agent for a revoked account", created, []func(testDB){testDB.revokeAccount}, store.ErrUserInactive},
	}
}

// TestNewAgentAtTheLimitIsTheLimit holds that a consent that creates an agent for
// a user who has the most they may is the limit, and creates nothing, whatever
// the reason the grant row then fails on (the agent insert matched nothing, so the
// grant row finds no agent).
func TestNewAgentAtTheLimitIsTheLimit(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	db.seedWorld() // the account has one active agent

	grant := agentGrantCases(t)[1].grant
	grant.GrantRequest = ownedBy(grant.GrantRequest)

	agent := *grant.NewAgent
	agent.MaxActive = 1
	grant.NewAgent = &agent

	err := db.store().CreateAgentGrant(context.Background(), grant)
	if !errors.Is(err, store.ErrAgentLimit) {
		t.Fatalf("error = %v, want the agent limit", err)
	}

	if got := db.count("SELECT count(*) FROM agents"); got != 1 {
		t.Errorf("%d agents, want the 1 the user had", got)
	}
}

// TestUserGrantRefusalOrderIsTheDatabases is the same for a user's grant: the
// account first, then the client, then the session.
func TestUserGrantRefusalOrderIsTheDatabases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		untrusted bool
		setup     []func(testDB)
		want      error
	}{
		{"everything holds", false, nil, nil},
		{"the client is not trusted", true, nil, store.ErrClientNotTrusted},
		{"the account is revoked", false, []func(testDB){testDB.revokeAccount}, store.ErrUserInactive},
		{"the account is revoked and the client is not trusted", true, []func(testDB){testDB.revokeAccount},
			store.ErrUserInactive},
		{"the session ended", false, []func(testDB){testDB.endSession}, store.ErrSessionInactive},
		{"the session ended and the client is not trusted", true, []func(testDB){testDB.endSession},
			store.ErrClientNotTrusted},
		{"all of them", true, []func(testDB){testDB.revokeAccount, testDB.endSession}, store.ErrUserInactive},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()

			for _, change := range test.setup {
				change(db)
			}

			grant := userGrantCases(t)[0].grant
			grant.GrantRequest = ownedBy(grant.GrantRequest)

			if test.untrusted {
				grant.ClientID = mustClientID(t, oauthClient, oauthTable)
			}

			err := db.store().CreateUserGrant(context.Background(), grant)
			if !errors.Is(err, test.want) {
				t.Errorf("error = %v, want %v", err, test.want)
			}
		})
	}
}

// TestCreateGrantsOnTheRealSchema runs the happy path of both writes and reads
// the row back: who holds the grant is written with it, as the discriminator.
func TestCreateGrantsOnTheRealSchema(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	db.seedWorld()

	user := userGrantCases(t)[0].grant
	user.GrantRequest = ownedBy(user.GrantRequest)

	agent := agentGrantCases(t)[1].grant
	agent.GrantRequest = ownedBy(agent.GrantRequest)
	agent.GrantedFrom, agent.CodeHash = hashOf(60), hashOf(61)
	agent.NewAgent = &store.GrantAgent{
		Name: mustAgentName(t, "bot"), MaxActive: 25, Scopes: scope.List{"agent:read"},
		Profile: mustAgentProfile(t, "courier"),
	}

	err := db.store().CreateUserGrant(context.Background(), user)
	if err != nil {
		t.Fatalf("user grant: %v", err)
	}

	err = db.store().CreateAgentGrant(context.Background(), agent)
	if err != nil {
		t.Fatalf("agent grant: %v", err)
	}

	for id, want := range map[string]struct {
		heldBy string
		agent  sql.NullString
	}{
		user.ID:  {heldByUser, sql.NullString{}},
		agent.ID: {heldByAgent, sql.NullString{String: agent.AgentID, Valid: true}},
	} {
		var heldBy string

		var agentID sql.NullString

		err = db.db.QueryRowContext(t.Context(), "SELECT held_by, agent_id FROM oauth_grants_v3 WHERE id = ?", id).
			Scan(&heldBy, &agentID)
		if err != nil {
			t.Fatalf("read %s: %v", id, err)
		}

		if heldBy != want.heldBy || agentID != want.agent {
			t.Errorf("grant %s is held_by %q by agent %v, want %q by %v", id, heldBy, agentID, want.heldBy, want.agent)
		}
	}
}

// Ids of the rows the migration test fills the old tables with.
const (
	mgGrantOfAgent = "01900000-0000-7000-8000-000000000b01"
	mgGrantOfUser  = "01900000-0000-7000-8000-000000000b02"
	mgTokenOfAgent = "01900000-0000-7000-8000-000000000b03"
	mgTokenOther   = "01900000-0000-7000-8000-000000000b04"
	mgTokenOfUser  = "01900000-0000-7000-8000-000000000b05"
)

// seedOldOAuth fills the tables 0004 made the way the service wrote them: a grant
// held by an agent with two access tokens (its own and one a token exchange
// issued), and a grant the user holds, with its own.
func (d testDB) seedOldOAuth() {
	d.t.Helper()

	for id, kind := range map[string]string{
		mgGrantOfAgent: "oauth_grant", mgGrantOfUser: "oauth_grant",
		mgTokenOfAgent: "oauth_access", mgTokenOther: "oauth_access", mgTokenOfUser: "oauth_access",
	} {
		d.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
			id, kind, sha256Of(id), farFuture.Unix(), now.Unix())
	}

	const insertGrant = "INSERT INTO oauth_grants_v2 (id, kind, user_id, agent_id, client_id, client_name, " +
		"redirect_uri, resource, scope, code_challenge, nonce, auth_time, granted_from) " +
		"VALUES (?, 'oauth_grant', ?, ?, ?, 'Name', 'https://c/cb', 'https://app.susu.dev', 'openid mcp:read', ?, ?, 7, ?)"

	d.must(insertGrant, mgGrantOfAgent, sqOwner, grantAgent, oauthClient, strings.Repeat("a", 43), "nonce-1", hashOf(70))
	d.must(insertGrant, mgGrantOfUser, sqOwner, nil, oauthTrustedClient, strings.Repeat("b", 43), nil, hashOf(71))

	const insertToken = "INSERT INTO oauth_access_tokens_v2 (id, kind, scope, grant_id, resource, exchanged) " +
		"VALUES (?, 'oauth_access', ?, ?, ?, ?)"

	d.must(insertToken, mgTokenOfAgent, "openid mcp:read", mgGrantOfAgent, "https://app.susu.dev", 0)
	d.must(insertToken, mgTokenOther, "mcp:read", mgGrantOfAgent, "https://auth.susu.dev", 1)
	d.must(insertToken, mgTokenOfUser, "openid", mgGrantOfUser, "https://app.susu.dev", 0)
}

// migratedGrant is a grant row as the migration leaves it.
type migratedGrant struct {
	heldBy, agent, client, scope, resource, nonce string
	authTime                                      int
}

// readGrantRow reads the columns of a migrated grant, "" for a NULL.
func (d testDB) readGrantRow(id string) migratedGrant {
	d.t.Helper()

	var grant migratedGrant

	var agent, nonce sql.NullString

	err := d.db.QueryRowContext(d.t.Context(),
		"SELECT held_by, agent_id, client_id, scope, resource, nonce, auth_time FROM oauth_grants_v3 WHERE id = ?", id).
		Scan(&grant.heldBy, &agent, &grant.client, &grant.scope, &grant.resource, &nonce, &grant.authTime)
	if err != nil {
		d.t.Fatalf("read grant %s: %v", id, err)
	}

	grant.agent, grant.nonce = agent.String, nonce.String

	return grant
}

// TestOAuthMigrationKeepsItsData applies 0001 to 0004, fills the OAuth tables the
// way the service wrote them, applies 0005 and holds what the rebuild promises:
// every row is kept with its secret and its key, held_by says what agent_id said,
// the delete trigger still deletes the secrets, the schema still has exactly four
// triggers that delete a secret, and the foreign keys are clean.
func TestOAuthMigrationKeepsItsData(t *testing.T) {
	t.Parallel()

	db := openDB(t, "0004_oauth_v2.sql")
	db.seedWorld()
	db.seedOldOAuth()

	secrets := db.count("SELECT count(*) FROM secrets")

	paths := migrationPaths(t)
	db.apply(paths[len(paths)-1])

	if got := db.count("SELECT count(*) FROM secrets"); got != secrets {
		t.Errorf("%d secrets after the migration, want the %d it began with", got, secrets)
	}

	db.foreignKeysAreClean()

	// The old tables, with their indexes and trigger, are gone.
	for _, gone := range []string{"oauth_grants_v2", "oauth_access_tokens_v2", "oauth_grants_v2_delete_secret",
		"oauth_grants_v2_user_id", "oauth_grants_v2_agent_id", "oauth_access_tokens_v2_grant_id"} {
		if got := db.count("SELECT count(*) FROM sqlite_master WHERE name = ?", gone); got != 0 {
			t.Errorf("%s survived the migration", gone)
		}
	}

	// held_by says what agent_id said, and every other column is as it was.
	for id, want := range map[string]migratedGrant{
		mgGrantOfAgent: {heldByAgent, grantAgent, oauthClient, "openid mcp:read", "https://app.susu.dev", "nonce-1", 7},
		mgGrantOfUser:  {heldByUser, "", oauthTrustedClient, "openid mcp:read", "https://app.susu.dev", "", 7},
	} {
		if got := db.readGrantRow(id); got != want {
			t.Errorf("grant %s migrated to %+v, want %+v", id, got, want)
		}
	}

	if got := db.count(countGrants); got != 2 {
		t.Errorf("%d grants, want 2", got)
	}

	db.holdsTokens()
	db.holdsDeletes()
}

// holdsTokens holds that the access tokens were copied with their columns, and
// that the partial unique index is back under its name on the new table.
func (d testDB) holdsTokens() {
	d.t.Helper()

	if got := d.count("SELECT count(*) FROM oauth_access_tokens_v3"); got != 3 {
		d.t.Errorf("%d access tokens, want 3", got)
	}

	for id, want := range map[string]string{
		mgTokenOfAgent: mgGrantOfAgent + "|https://app.susu.dev|0",
		mgTokenOther:   mgGrantOfAgent + "|https://auth.susu.dev|1",
		mgTokenOfUser:  mgGrantOfUser + "|https://app.susu.dev|0",
	} {
		var got string

		err := d.db.QueryRowContext(d.t.Context(),
			"SELECT grant_id || '|' || resource || '|' || exchanged FROM oauth_access_tokens_v3 WHERE id = ?", id).Scan(&got)
		if err != nil {
			d.t.Fatalf("read token %s: %v", id, err)
		}

		if got != want {
			d.t.Errorf("token %s migrated to %s, want %s", id, got, want)
		}
	}

	d.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'oauth_access', ?, ?, ?)",
		sqOther, hashOf(72), farFuture.Unix(), now.Unix())

	err := d.try("INSERT INTO oauth_access_tokens_v3 (id, scope, grant_id, resource) VALUES (?, 's', ?, 'r')",
		sqOther, mgGrantOfAgent)
	if err == nil || !strings.Contains(err.Error(), "oauth_access_tokens_v3.grant_id") {
		d.t.Errorf("a second primary token for a grant: %v", err)
	}
}

// holdsDeletes holds that deleting a grant still deletes its secret and its
// access tokens' secrets, and nothing else, and that the schema keeps four
// triggers that delete a secret.
func (d testDB) holdsDeletes() {
	d.t.Helper()

	d.must("DELETE FROM oauth_grants_v3 WHERE id = ?", mgGrantOfAgent)

	for _, id := range []string{mgGrantOfAgent, mgTokenOfAgent, mgTokenOther} {
		if got := d.count("SELECT count(*) FROM secrets WHERE id = ?", id); got != 0 {
			d.t.Errorf("secret %s survived the delete of its grant", id)
		}
	}

	for _, id := range []string{mgGrantOfUser, mgTokenOfUser} {
		if got := d.count("SELECT count(*) FROM secrets WHERE id = ?", id); got != 1 {
			d.t.Errorf("secret %s was deleted with another grant", id)
		}
	}

	if got := d.secretDeletingTriggers(); got != 4 {
		d.t.Errorf("%d triggers delete a secret, want 4", got)
	}
}

// TestMigrationsFromEmptyKeepTheTriggerBudget holds the same four triggers and
// clean keys for a fresh database: every migration applied to nothing.
func TestMigrationsFromEmptyKeepTheTriggerBudget(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")

	if got := db.secretDeletingTriggers(); got != 4 {
		t.Errorf("%d triggers delete a secret, want 4", got)
	}

	db.foreignKeysAreClean()
}

// --- the token exchange, on the real schema ---

// Ids and hashes of the grants these tests make. Each grant is made as the service
// makes one (CreateUserGrant, CreateAgentGrant, ExchangeCode), so its secret, row
// and tokens are what the writes leave and not what a test imagines.
const (
	exUserGrant  = "01900000-0000-7000-8000-000000000c01"
	exAgentGrant = "01900000-0000-7000-8000-000000000c02"
	exAgent      = grantAgent
	exSandbox    = "01900000-0000-7000-8000-000000000c0f"
)

// exchangeWorld is a seeded world with two live grants of the one account, each
// for the app resource and each with its own access token: the trusted client's
// (held by the user) and an ordinary client's (held by the agent). The tokens are
// the ones the access statements write at the code exchange.
type exchangeWorld struct {
	testDB

	// userToken and agentToken are the grants' own access tokens, userRefresh and
	// agentRefresh their refresh tokens, as the code exchange wrote them.
	userToken, agentToken     input.AccessToken
	userRefresh, agentRefresh input.RefreshToken
}

// newExchangeWorld makes the world.
func newExchangeWorld(t *testing.T) exchangeWorld {
	t.Helper()

	db := openDB(t, "")
	db.seedWorld()

	world := exchangeWorld{testDB: db}
	world.userToken, world.userRefresh = world.makeGrant(t, 20, exUserGrant, true)
	world.agentToken, world.agentRefresh = world.makeGrant(t, 30, exAgentGrant, false)

	return world
}

// makeGrant writes a grant for the app resource, held by the user or by the agent,
// exchanges its code and returns the access and refresh token the exchange wrote.
// seed distinguishes the hashes of the grants.
func (d testDB) makeGrant(t *testing.T, seed byte, id string, byUser bool) (input.AccessToken, input.RefreshToken) {
	t.Helper()

	code := mustAuthorizationCode(t, seed+1)
	access, refresh := mustAccessToken(t, seed+2), mustRefreshToken(t, seed+3)

	request := ownedBy(grantRequestOf(t))
	request.ID, request.GrantedFrom, request.CodeHash = id, hashOf(seed), code.Hash()
	request.RetainUntil = farFuture

	client := oauthClient
	if byUser {
		client = oauthTrustedClient
	}

	request.ClientID = mustClientID(t, client, oauthTable)

	var err error

	if byUser {
		err = d.store().CreateUserGrant(t.Context(), store.UserGrant{GrantRequest: request, Trusted: trustedList()})
	} else {
		err = d.store().CreateAgentGrant(t.Context(),
			store.AgentGrant{GrantRequest: request, AgentID: exAgent, NewAgent: nil})
	}

	if err != nil {
		t.Fatalf("create grant %s: %v", id, err)
	}

	tokens := store.NewTokens{
		RefreshHash: refresh.Hash(), RefreshExpiresAt: farFuture, AccessID: grantIDAt(int(seed) + 900),
		AccessHash: access.Hash(), AccessExpiresAt: now.Add(15 * time.Minute),
	}

	_, err = d.store().ExchangeCode(t.Context(), store.CodeExchange{
		Code: code, ClientID: request.ClientID, RedirectURI: request.RedirectURI,
		Verifier: mustVerifier(t, strings.Repeat("a", 43)), Resource: nil, CodeLifetime: time.Minute, Tokens: tokens,
	}, now)
	if err != nil {
		t.Fatalf("exchange the code of %s: %v", id, err)
	}

	return access, refresh
}

// exchange runs the exchange of subject for a token with the id, for the app
// resource's subject and the Auth resource's token, at at.
func (d testDB) exchange(
	t *testing.T, subject input.AccessToken, subjectResource, issuedResource input.ResourceID, seed byte, at time.Time,
) (input.AccessToken, error) {
	t.Helper()

	issued := mustAccessToken(t, seed)

	err := d.store().CreateExchangedToken(t.Context(), store.ExchangedToken{
		Subject: subject, SubjectResource: subjectResource, Resource: issuedResource, ID: grantIDAt(int(seed) + 700),
		Scope: mustExchangeScopes(t, "directory:read org:read"), Hash: issued.Hash(),
		ExpiresAt: at.Add(5 * time.Minute), CreatedAt: at,
	})
	if err != nil {
		return issued, fmt.Errorf("exchange: %w", err)
	}

	return issued, nil
}

// live reports whether the token resolves at authsu's API, which takes only a token
// of the Auth resource, at at.
func (d testDB) live(t *testing.T, token input.AccessToken, at time.Time) bool {
	t.Helper()

	_, found, err := d.store().ResolveAPIAccessToken(t.Context(), token, mustAuthResourceID(t), at)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	return found
}

// liveAnywhere reports whether the token is live at the instant whatever resource it is for,
// which is how UserInfo asks: it is the liveness of a grant's own token, which is for
// the App resource and so is no credential at authsu's API (live).
func (d testDB) liveAnywhere(t *testing.T, token input.AccessToken, at time.Time) bool {
	t.Helper()

	_, found, err := d.store().ResolveAccessToken(t.Context(), token, at)
	if err != nil {
		t.Fatalf("resolve for UserInfo: %v", err)
	}

	return found
}

// introspected reports whether the token is active for the resource at at.
func (d testDB) introspected(t *testing.T, token input.AccessToken, target input.ResourceID, at time.Time) bool {
	t.Helper()

	_, found, err := d.store().IntrospectAccessToken(t.Context(), token, target, at)
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}

	return found
}

// mustIDOf parses an id.
func mustIDOf(t *testing.T, raw string) input.ID {
	t.Helper()

	id, err := input.ParseID(raw)
	if err != nil {
		t.Fatalf("parse id %q: %v", raw, err)
	}

	return id
}

// exchangedCounts is how many rows the exchange wrote: exchanged tokens and their
// secrets.
type exchangedCounts struct{ rows, secrets int }

// exchanged counts the rows the exchange wrote: exchanged tokens and their secrets.
func (d testDB) exchanged() exchangedCounts {
	return exchangedCounts{
		rows: d.count("SELECT count(*) FROM oauth_access_tokens_v3 WHERE exchanged = 1"),
		secrets: d.count("SELECT count(*) FROM secrets s JOIN oauth_access_tokens_v3 t ON t.id = s.id " +
			"WHERE t.exchanged = 1"),
	}
}

// exchangeScenario is a subject, what the exchange accepts of it, a change to the
// world before the exchange, when it is made, and the outcome.
type exchangeScenario struct {
	name    string
	subject func(exchangeWorld) input.AccessToken
	// resource is what the exchange accepts as the subject's resource.
	resource func(testing.TB) input.ResourceID
	change   func(*testing.T, exchangeWorld)
	at       time.Time
	want     error
}

// exchangeScenarios are the subjects the exchange refuses and the ones it accepts.
func exchangeScenarios(t *testing.T) []exchangeScenario {
	t.Helper()

	same := func(w exchangeWorld) input.AccessToken { return w.userToken }
	agents := func(w exchangeWorld) input.AccessToken { return w.agentToken }
	app, authsu := mustResourceID, mustAuthResourceID
	refused := store.ErrSubjectInactive

	revoke := func(id string) func(*testing.T, exchangeWorld) {
		return func(_ *testing.T, w exchangeWorld) {
			w.must("UPDATE secrets SET revoked_at = ? WHERE id = ?", now.Unix()-1, id)
		}
	}
	setRevoked := func(id string, at int64) func(*testing.T, exchangeWorld) {
		return func(_ *testing.T, w exchangeWorld) { w.must("UPDATE secrets SET revoked_at = ? WHERE id = ?", at, id) }
	}
	inSandbox := func(_ *testing.T, w exchangeWorld) {
		w.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) "+
			"VALUES (?, 'sandbox', 's', ?, ?, ?)", exSandbox, sqOwner, farFuture.Unix(), now.Unix())
		w.must("UPDATE agents SET sandbox_id = ? WHERE id = ?", exSandbox, grantAgent)
	}
	nobody := func(exchangeWorld) input.AccessToken { return mustAccessToken(t, 99) }
	userAccess, access := grantIDAt(20+900), 15*time.Minute

	return []exchangeScenario{
		{"a live token of a grant the user holds", same, app, nil, now, nil},
		{"a live token of a grant an agent holds", agents, app, nil, now, nil},
		{"the access token is revoked", same, app, revoke(userAccess), now, refused},
		{"the access token is revoked later", same, app, setRevoked(userAccess, now.Unix()+60), now, nil},
		{"the access token is expired", same, app, nil, now.Add(access + time.Minute), refused},
		{"the access token expires this second", same, app, nil, now.Add(access), refused},
		{"the access token has one second left", same, app, nil, now.Add(access - time.Second), nil},
		{"the grant is revoked", same, app, revoke(exUserGrant), now, refused},
		{"the grant of an agent is revoked", agents, app, revoke(exAgentGrant), now, refused},
		{"the grant is revoked this second", same, app, setRevoked(exUserGrant, now.Unix()), now, refused},
		{"the grant's secret expired", same, app, func(_ *testing.T, w exchangeWorld) {
			w.must("UPDATE secrets SET expires_at = ? WHERE id = ?", now.Unix(), exUserGrant)
		}, now, refused},
		{"the account is revoked", same, app, func(_ *testing.T, w exchangeWorld) { w.revokeAccount() }, now, refused},
		{"the agent is revoked", agents, app, func(_ *testing.T, w exchangeWorld) { w.revokeAgent() }, now, refused},
		{"the agent is revoked and the grant is the user's", same, app,
			func(_ *testing.T, w exchangeWorld) { w.revokeAgent() }, now, nil},
		{"the agent is in a sandbox", agents, app, inSandbox, now, refused},
		{"a token for the other resource is no subject", same, authsu, nil, now, refused},
		{"a token that does not exist", nobody, app, nil, now, refused},
	}
}

// TestExchangeOnTheRealSchema runs the exchange write for each subject that is
// refused and each that is accepted, against the real database, and holds the
// outcome and that a refusal leaves nothing behind: not the token's row and not its
// secret, which the same batch wrote first. The conditions are all in the write
// (the batch reads nothing first), so each is a change to the world before it.
func TestExchangeOnTheRealSchema(t *testing.T) {
	t.Parallel()

	for _, test := range exchangeScenarios(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			world := newExchangeWorld(t)

			if test.change != nil {
				test.change(t, world)
			}

			before := world.exchanged()

			_, err := world.exchange(t, test.subject(world), test.resource(t), mustAuthResourceID(t), 60, test.at)
			if !errors.Is(err, test.want) || (test.want == nil && err != nil) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}

			wantWritten := 0
			if test.want == nil {
				wantWritten = 1
			}

			world.holdsWritten(before, wantWritten)
		})
	}
}

// holdsWritten holds how much one exchange wrote after the counts before it: the
// token's row and its secret, both or neither, and that the grants' own tokens are
// as they began.
func (d testDB) holdsWritten(before exchangedCounts, want int) {
	d.t.Helper()

	after := d.exchanged()
	if after.rows-before.rows != want || after.secrets-before.secrets != want {
		d.t.Errorf("wrote %d token rows and %d secrets, want %d of each",
			after.rows-before.rows, after.secrets-before.secrets, want)
	}

	// A refusal rolls the secret back with the row: no secret is left over.
	if got := d.count("SELECT count(*) FROM secrets s WHERE s.kind = 'oauth_access' " +
		"AND s.id NOT IN (SELECT id FROM oauth_access_tokens_v3)"); got != 0 {
		d.t.Errorf("%d access token secrets have no row: a refusal must roll the secret back", got)
	}

	// The grant's own token is never replaced or changed by an exchange.
	if got := d.count("SELECT count(*) FROM oauth_access_tokens_v3 WHERE exchanged = 0"); got != 2 {
		d.t.Errorf("%d primary tokens, want the 2 the grants began with", got)
	}

	d.foreignKeysAreClean()
}

// TestExchangedTokenIsNotASubject holds, on the real schema, that the token an
// exchange issued is no subject of another: it is for the Auth resource, and it is
// not the grant's primary token, so each condition refuses it alone. The first is
// shown by asking the exchange to accept the Auth resource as a subject's, which
// would admit it were the second not there.
func TestExchangedTokenIsNotASubject(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	first, err := world.exchange(t, world.userToken, mustResourceID(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	for name, subjectResource := range map[string]input.ResourceID{
		"as the app's subject": mustResourceID(t), "as authsu's own subject": mustAuthResourceID(t),
	} {
		_, err = world.exchange(t, first, subjectResource, mustAuthResourceID(t), 61, now)
		if !errors.Is(err, store.ErrSubjectInactive) {
			t.Errorf("an exchanged token %s: error = %v, want it refused", name, err)
		}
	}

	if got := world.exchanged().rows; got != 1 {
		t.Errorf("%d exchanged rows, want the 1 the first exchange wrote", got)
	}
}

// TestExchangedTokenAtTheAPIAndIntrospection holds, on the real schema, where an
// exchanged token is live and where it is not: it resolves at authsu's API (its own
// resource is the Auth resource) with the exchange's scope and its grant's user and
// agent; introspected for the Auth resource it is active, and for the App resource
// it is not, whatever its grant is for; and the grant's own token, for the app, is
// the other way round at introspection and still resolves at the API for now.
func TestExchangedTokenAtTheAPIAndIntrospection(t *testing.T) {
	t.Parallel()

	for name, grant := range map[string]struct {
		subject func(exchangeWorld) input.AccessToken
		agent   string
	}{
		"a grant the user holds": {func(w exchangeWorld) input.AccessToken { return w.userToken }, ""},
		"a grant an agent holds": {func(w exchangeWorld) input.AccessToken { return w.agentToken }, exAgent},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			world := newExchangeWorld(t)
			subject := grant.subject(world)

			issued, err := world.exchange(t, subject, mustResourceID(t), mustAuthResourceID(t), 60, now)
			if err != nil {
				t.Fatal(err)
			}

			world.holdsResolution(t, issued, grant.agent)
			world.holdsAudiences(t, issued, subject, grant.agent)
		})
	}
}

// holdsResolution holds what the exchanged token resolves to at authsu's API: its
// grant's user and agent, the exchange's scope, and the agent's list as the row
// holds it now, which narrows it there.
func (d testDB) holdsResolution(t *testing.T, issued input.AccessToken, agent string) {
	t.Helper()

	active, found, err := d.store().ResolveAPIAccessToken(t.Context(), issued, mustAuthResourceID(t), now)
	if err != nil || !found {
		t.Fatalf("resolve = %+v, %v, %v", active, found, err)
	}

	if active.UserID != sqOwner || active.AgentID != agent || active.Scope != "directory:read org:read" ||
		active.ID != grantIDAt(60+700) || active.SandboxID != "" {
		t.Errorf("resolved %+v, want the grant's user and agent and the exchange's scope", active)
	}

	if agent != "" && active.AgentScopes != "mcp:read" {
		t.Errorf("agent scopes = %q, want the agent's row", active.AgentScopes)
	}
}

// holdsAudiences holds where each of the grant's two tokens is live: the exchanged
// one for the Auth resource only, the grant's own for the App resource only. At the
// API only the exchanged one resolves (the grant's own, for the App, is not found),
// both are live at UserInfo's read, which asks for no resource, and neither is live
// for a resource that is not the deployment's.
//
//nolint:cyclop // the case table is the test; splitting it would only scatter the cases
func (d testDB) holdsAudiences(t *testing.T, issued, subject input.AccessToken, agent string) {
	t.Helper()

	for _, want := range []struct {
		what   string
		token  input.AccessToken
		target input.ResourceID
		active bool
	}{
		{"the exchanged token for the Auth resource", issued, mustAuthResourceID(t), true},
		{"the exchanged token for the App resource", issued, mustResourceID(t), false},
		{"the grant's own token for the App resource", subject, mustResourceID(t), true},
		{"the grant's own token for the Auth resource", subject, mustAuthResourceID(t), false},
	} {
		if got := d.introspected(t, want.token, want.target, now); got != want.active {
			t.Errorf("%s: active %t, want %t", want.what, got, want.active)
		}
	}

	read, _, err := d.store().IntrospectAccessToken(t.Context(), issued, mustAuthResourceID(t), now)
	if err != nil || read.Resource != oauthAuthResource || read.AgentID != agent ||
		read.Scope != "directory:read org:read" {
		t.Errorf("introspected %+v, %v: want the token's own resource and scope", read, err)
	}

	if d.live(t, subject, now) {
		t.Error("the grant's own token for the App resource resolves at the API")
	}

	if !d.live(t, issued, now) {
		t.Error("the exchanged token does not resolve at the API")
	}

	for name, token := range map[string]input.AccessToken{"the exchanged token": issued, "the grant's own": subject} {
		active, found, err := d.store().ResolveAccessToken(t.Context(), token, now)
		if err != nil || !found || active.UserID != sqOwner || active.AgentID != agent {
			t.Errorf("%s at UserInfo's read = %+v, %v, %v; want it found whatever its resource", name, active, found, err)
		}
	}

	d.holdsNotForOtherResources(t, issued)
}

// holdsNotForOtherResources holds that a token resolves for neither of two resources
// that are not its own, whatever its grant is for.
func (d testDB) holdsNotForOtherResources(t *testing.T, token input.AccessToken) {
	t.Helper()

	other, err := input.ParseResourceID(audience.DevelopmentAuth, audience.Select("http://localhost:8787"))
	if err != nil {
		t.Fatal(err)
	}

	_, found, err := d.store().ResolveAPIAccessToken(t.Context(), token, other, now)
	if err != nil || found {
		t.Errorf("an exchanged token resolved for a resource it is not for: %v, %v", found, err)
	}
}

// revocationEnding is a way a grant ends, the subject whose grant it ends, and
// whether it revokes the secrets of the grant's tokens (the revocation statements do,
// a bare change of the account's or the agent's row does not: the read refuses them
// all the same).
type revocationEnding struct {
	name           string
	subject        func(exchangeWorld) input.AccessToken
	do             func(*testing.T, exchangeWorld)
	revokesSecrets bool
}

// revocationEndings are the ways a grant, its agent or its account end.
func revocationEndings() []revocationEnding {
	user := func(w exchangeWorld) input.AccessToken { return w.userToken }
	agent := func(w exchangeWorld) input.AccessToken { return w.agentToken }
	late := now.Add(time.Second)

	fatal := func(t *testing.T, err error) {
		t.Helper()

		if err != nil {
			t.Fatal(err)
		}
	}

	return []revocationEnding{
		{"the user revokes the grant", user, func(t *testing.T, w exchangeWorld) {
			t.Helper()

			_, err := w.store().RevokeGrant(t.Context(), sqOwner, mustIDOf(t, exUserGrant), late)
			fatal(t, err)
		}, true},
		{"the user revokes the agent's grant", agent, func(t *testing.T, w exchangeWorld) {
			t.Helper()

			_, err := w.store().RevokeGrant(t.Context(), sqOwner, mustIDOf(t, exAgentGrant), late)
			fatal(t, err)
		}, true},
		{"the client revokes its refresh token", agent, func(t *testing.T, w exchangeWorld) {
			t.Helper()

			fatal(t, w.store().RevokeRefreshToken(t.Context(), w.agentRefresh, mustClientID(t, oauthClient, oauthTable), late))
		}, true},
		{"the agent is revoked", agent, func(t *testing.T, w exchangeWorld) {
			t.Helper()

			_, err := w.store().RevokeAgent(t.Context(), sqOwner, mustIDOf(t, exAgent), late)
			fatal(t, err)
		}, true},
		{"the agent row is revoked without the cascade", agent, func(_ *testing.T, w exchangeWorld) {
			w.must("UPDATE agents SET revoked_at = ? WHERE id = ?", late.Unix(), exAgent)
		}, false},
		{"the account is revoked", user, func(_ *testing.T, w exchangeWorld) {
			w.must("UPDATE users SET revoked_at = ? WHERE id = ?", late.Unix(), sqOwner)
		}, false},
	}
}

// TestRevocationReachesExchangedTokens holds, on the real schema, that everything
// that ends a grant ends the tokens an exchange issued from it: the user's revoking
// the grant, the client's revoking its refresh token, the agent's and the account's
// revocation. It is held both ways: the tokens resolve and are introspected as live
// before, and neither after, and, where the statements revoke the secrets, every
// exchanged token's secret is revoked with them.
//
//nolint:gocognit,cyclop // the case table is the test; splitting it would only scatter the cases
func TestRevocationReachesExchangedTokens(t *testing.T) {
	t.Parallel()

	late := now.Add(time.Second)

	for _, test := range revocationEndings() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			world := newExchangeWorld(t)
			issued := world.exchangeTwice(t, test.subject(world))

			// Every token the grant has, the grant's own (for the App resource) and the
			// exchanged ones (for the Auth resource), is live at UserInfo's read.
			every := append([]input.AccessToken{test.subject(world)}, issued...)

			for _, token := range issued {
				if !world.live(t, token, late) || !world.introspected(t, token, mustAuthResourceID(t), late) {
					t.Fatal("an exchanged token is not live before the revocation")
				}
			}

			for _, token := range every {
				if !world.liveAnywhere(t, token, late) {
					t.Fatal("a token of the grant is not live for UserInfo before the revocation")
				}
			}

			test.do(t, world)

			for _, token := range issued {
				if world.live(t, token, late.Add(time.Second)) ||
					world.introspected(t, token, mustAuthResourceID(t), late.Add(time.Second)) {
					t.Error("an exchanged token outlived the revocation")
				}
			}

			for _, token := range every {
				if world.liveAnywhere(t, token, late.Add(time.Second)) {
					t.Error("a token of the grant outlived the revocation at UserInfo's read")
				}
			}

			if test.revokesSecrets {
				world.holdsExchangedSecretsRevoked()
			}
		})
	}
}

// holdsExchangedSecretsRevoked holds that every exchanged token's secret is
// revoked, so the table is honest and not just the read.
func (d testDB) holdsExchangedSecretsRevoked() {
	d.t.Helper()

	if got := d.count("SELECT count(*) FROM secrets s JOIN oauth_access_tokens_v3 t ON t.id = s.id " +
		"WHERE t.exchanged = 1 AND s.revoked_at IS NULL"); got != 0 {
		d.t.Errorf("%d exchanged tokens' secrets were not revoked", got)
	}
}

// exchangeTwice exchanges the subject for two tokens of the Auth resource, at now.
func (d testDB) exchangeTwice(t *testing.T, subject input.AccessToken) []input.AccessToken {
	t.Helper()

	issued := make([]input.AccessToken, 0, 2)

	for _, seed := range []byte{60, 61} {
		token, err := d.exchange(t, subject, mustResourceID(t), mustAuthResourceID(t), seed, now)
		if err != nil {
			t.Fatal(err)
		}

		issued = append(issued, token)
	}

	return issued
}

// TestRevokingOneExchangedTokenIsOnlyIt holds, on the real schema, that RFC 7009's
// revocation of an exchanged access token ends that token and nothing else: not the
// grant's own token, another exchanged token, the refresh token or the grant, and
// that another client's revocation of it ends nothing.
func TestRevokingOneExchangedTokenIsOnlyIt(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)
	issued := world.exchangeTwice(t, world.agentToken)
	first, second := issued[0], issued[1]

	at := now.Add(2 * time.Second)
	revokedAt := now.Add(time.Second)

	// Another client's revocation finds nothing.
	err := world.store().RevokeAccessToken(t.Context(), first, mustClientID(t, oauthTrustedClient, oauthTable), revokedAt)
	if err != nil || !world.live(t, first, at) {
		t.Fatalf("another client's revocation: %v, live %t", err, world.live(t, first, at))
	}

	err = world.store().RevokeAccessToken(t.Context(), first, mustClientID(t, oauthClient, oauthTable), revokedAt)
	if err != nil {
		t.Fatal(err)
	}

	if world.live(t, first, at) {
		t.Error("the revoked exchanged token still resolves")
	}

	if !world.live(t, second, at) || !world.liveAnywhere(t, world.agentToken, at) ||
		!world.introspected(t, world.agentToken, mustResourceID(t), at) {
		t.Error("revoking one exchanged token ended another token of the grant")
	}

	if got := world.count("SELECT count(*) FROM secrets WHERE id = ? AND revoked_at IS NULL", exAgentGrant); got != 1 {
		t.Error("revoking an exchanged token revoked the grant")
	}
}

// TestRefreshLeavesExchangedTokensOnTheRealSchema holds that a refresh replaces the
// grant's own token in place, once, and leaves every exchanged token as it was: the
// same rows, hashes and expiries, still live, while the grant's own old token stops.
func TestRefreshLeavesExchangedTokensOnTheRealSchema(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	issued, err := world.exchange(t, world.agentToken, mustResourceID(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	before := world.count("SELECT count(*) FROM oauth_access_tokens_v3")
	secretBefore := world.count("SELECT count(*) FROM secrets WHERE hash = ?", issued.Hash())
	replaced := mustAccessToken(t, 70)

	refreshed, err := world.store().Refresh(t.Context(), store.RefreshExchange{
		Token: world.agentRefresh, ClientID: mustClientID(t, oauthClient, oauthTable), Scope: nil, Resource: nil,
		Tokens: store.NewTokens{
			RefreshHash: hashOf(71), RefreshExpiresAt: farFuture, AccessID: grantIDAt(970), AccessHash: replaced.Hash(),
			AccessExpiresAt: now.Add(30 * time.Minute),
		},
	}, now.Add(time.Second))
	if err != nil || refreshed.AgentID != exAgent {
		t.Fatalf("refresh: %+v, %v", refreshed, err)
	}

	at := now.Add(2 * time.Second)

	if world.liveAnywhere(t, world.agentToken, at) || !world.liveAnywhere(t, replaced, at) {
		t.Error("the refresh did not replace the grant's own token in place")
	}

	if !world.live(t, issued, at) || !world.introspected(t, issued, mustAuthResourceID(t), at) {
		t.Error("the refresh ended an exchanged token")
	}

	world.holdsRowsAsTheyWere(before, issued, secretBefore)
}

// holdsRowsAsTheyWere holds that a refresh added and removed no access token row,
// left the exchanged token's secret as it was, and left the grant one primary token
// (the unique index).
func (d testDB) holdsRowsAsTheyWere(before int, issued input.AccessToken, secretBefore int) {
	d.t.Helper()

	if got := d.count("SELECT count(*) FROM oauth_access_tokens_v3"); got != before {
		d.t.Errorf("%d access token rows, want the %d there were: a refresh adds and removes none", got, before)
	}

	if got := d.count("SELECT count(*) FROM secrets WHERE hash = ?", issued.Hash()); got != secretBefore {
		d.t.Error("the refresh changed the exchanged token's secret")
	}

	if got := d.count("SELECT count(*) FROM oauth_access_tokens_v3 WHERE grant_id = ? AND exchanged = 0",
		exAgentGrant); got != 1 {
		d.t.Errorf("%d primary tokens for the grant, want 1", got)
	}
}

// TestSupersessionReachesExchangedTokens holds that a new grant's code exchange
// revokes the older grants' tokens of both kinds, on the real schema: the older
// grant of the same user, client and resource ends with its own token and the ones
// an exchange issued from it, while a grant of another client is untouched.
func TestSupersessionReachesExchangedTokens(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	issued, err := world.exchange(t, world.agentToken, mustResourceID(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	untouched, err := world.exchange(t, world.userToken, mustResourceID(t), mustAuthResourceID(t), 61, now)
	if err != nil {
		t.Fatal(err)
	}

	// A newer grant of the same user, client and resource: its id sorts after the
	// older's, and its code exchange supersedes it.
	code := mustAuthorizationCode(t, 81)
	newer := ownedBy(grantRequestOf(t))
	newer.ID, newer.GrantedFrom, newer.CodeHash = "01900000-0000-7000-8000-000000000c09", hashOf(80), code.Hash()
	newer.RetainUntil = farFuture

	err = world.store().CreateAgentGrant(t.Context(),
		store.AgentGrant{GrantRequest: newer, AgentID: exAgent, NewAgent: nil})
	if err != nil {
		t.Fatal(err)
	}

	_, err = world.store().ExchangeCode(t.Context(), store.CodeExchange{
		Code: code, ClientID: newer.ClientID, RedirectURI: newer.RedirectURI,
		Verifier: mustVerifier(t, strings.Repeat("a", 43)), Resource: nil, CodeLifetime: time.Minute,
		Tokens: store.NewTokens{
			RefreshHash: hashOf(82), RefreshExpiresAt: farFuture, AccessID: grantIDAt(980),
			AccessHash: hashOf(83), AccessExpiresAt: now.Add(15 * time.Minute),
		},
	}, now.Add(time.Second))
	if err != nil {
		t.Fatalf("exchange the newer grant: %v", err)
	}

	at := now.Add(2 * time.Second)

	if world.live(t, issued, at) || world.liveAnywhere(t, world.agentToken, at) {
		t.Error("a superseded grant's tokens, the exchanged one included, still resolve")
	}

	if !world.live(t, untouched, at) || !world.liveAnywhere(t, world.userToken, at) {
		t.Error("the supersession reached a grant of another client")
	}

	if got := world.count("SELECT count(*) FROM secrets s JOIN oauth_access_tokens_v3 t ON t.id = s.id " +
		"WHERE t.grant_id = '" + exAgentGrant + "' AND s.revoked_at IS NULL"); got != 0 {
		t.Errorf("%d tokens' secrets of the superseded grant are not revoked", got)
	}
}

// TestDeletingAGrantDeletesItsExchangedTokens holds that the grant's delete
// trigger, which names the grant's access tokens by grant_id alone, takes the
// exchanged tokens' secrets with it: no exchanged token outlives its grant's row.
func TestDeletingAGrantDeletesItsExchangedTokens(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	_, err := world.exchange(t, world.agentToken, mustResourceID(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	world.must("DELETE FROM oauth_grants_v3 WHERE id = ?", exAgentGrant)

	if got := world.count("SELECT count(*) FROM oauth_access_tokens_v3 WHERE grant_id = ?", exAgentGrant); got != 0 {
		t.Errorf("%d tokens of a deleted grant remain", got)
	}

	if got := world.count("SELECT count(*) FROM secrets WHERE id = ?", grantIDAt(60+700)); got != 0 {
		t.Error("an exchanged token's secret outlived its grant")
	}

	world.foreignKeysAreClean()
}

// TestUserInfoReadsOnTheRealSchema holds, against the real database, what
// UserInfo's two reads find: a token of any resource at ResolveAccessToken, and
// only the Auth resource's at ResolveAPIAccessToken, with the same user, agent, role, scope
// and organization at both; and the profile of an account that is not revoked.
//
//nolint:cyclop // the case table is the test; splitting it would only scatter the cases
func TestUserInfoReadsOnTheRealSchema(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)
	world.must("UPDATE users SET profile = ? WHERE id = ?", `{"name":"Ada","email":"ada@example.com"}`, sqOwner)

	issued, err := world.exchange(t, world.agentToken, mustResourceID(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		token     input.AccessToken
		agent     string
		forAPI    bool
		wantScope string
	}{
		{"a grant's own token for the App resource, held by the user", world.userToken, "", false, "mcp:read openid"},
		{"a grant's own token for the App resource, held by an agent", world.agentToken, exAgent, false, "mcp:read openid"},
		{"an exchanged token for the Auth resource", issued, exAgent, true, "directory:read org:read"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			everything, found, err := world.store().ResolveAccessToken(t.Context(), tt.token, now)
			if err != nil || !found {
				t.Fatalf("ResolveAccessToken = %+v, %v, %v", everything, found, err)
			}

			if everything.UserID != sqOwner || everything.AgentID != tt.agent || everything.OrgID != sqOrg ||
				everything.Role != "member" || everything.Scope != tt.wantScope {
				t.Errorf("ResolveAccessToken = %+v, want the user, agent %q, org %s and scope %q",
					everything, tt.agent, sqOrg, tt.wantScope)
			}

			api, atAPI, err := world.store().ResolveAPIAccessToken(t.Context(), tt.token, mustAuthResourceID(t), now)
			if err != nil || atAPI != tt.forAPI {
				t.Fatalf("ResolveAPIAccessToken = %+v, %v, %v; want found %t", api, atAPI, err, tt.forAPI)
			}

			if atAPI && api != everything {
				t.Errorf("the two reads differ for one token: %+v and %+v", api, everything)
			}
		})
	}

	t.Run("a token that does not exist", func(t *testing.T) {
		t.Parallel()

		_, found, err := world.store().ResolveAccessToken(t.Context(), mustAccessToken(t, 99), now)
		if err != nil || found {
			t.Errorf("found = %v, %v", found, err)
		}
	})
}

// userInfoLivenessCase is a subject, a change to the seeded world, when the read
// is made, and whether UserInfo's read still finds the token.
type userInfoLivenessCase struct {
	name   string
	token  func(exchangeWorld) input.AccessToken
	change func(exchangeWorld)
	at     time.Time
	want   bool
}

// userInfoLivenessCases are the endings of an access token that UserInfo's read
// must honour, for a grant an agent holds and for one the user holds.
func userInfoLivenessCases() []userInfoLivenessCase {
	user := func(w exchangeWorld) input.AccessToken { return w.userToken }
	agent := func(w exchangeWorld) input.AccessToken { return w.agentToken }
	revoke := func(id string, at int64) func(exchangeWorld) {
		return func(w exchangeWorld) { w.must("UPDATE secrets SET revoked_at = ? WHERE id = ?", at, id) }
	}
	inSandbox := func(w exchangeWorld) {
		w.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) "+
			"VALUES (?, 'sandbox', 's', ?, ?, ?)", exSandbox, sqOwner, farFuture.Unix(), now.Unix())
		w.must("UPDATE agents SET sandbox_id = ? WHERE id = ?", exSandbox, grantAgent)
	}
	none := func(exchangeWorld) {}
	access := 15 * time.Minute

	return []userInfoLivenessCase{
		{"an agent's live token", agent, none, now, true},
		{"a user's live token", user, none, now, true},
		{"an agent's agent is revoked", agent, func(w exchangeWorld) { w.revokeAgent() }, now, false},
		{"a user's grant ignores a revoked agent", user, func(w exchangeWorld) { w.revokeAgent() }, now, true},
		// An agent's revoked_at is not compared with the time (agentLiveOrAbsent): any
		// value ends it, unlike a secret's, which a future revocation does not.
		{"an agent's agent is revoked later", agent, func(w exchangeWorld) {
			w.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix()+60, grantAgent)
		}, now, false},
		{"an agent's agent is revoked this second", agent, func(w exchangeWorld) {
			w.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), grantAgent)
		}, now, false},
		{"an agent is in a sandbox", agent, inSandbox, now, false},
		{"an agent's grant is revoked", agent, revoke(exAgentGrant, now.Unix()-1), now, false},
		{"an agent's grant is revoked this second", agent, revoke(exAgentGrant, now.Unix()), now, false},
		{"an agent's grant is revoked later", agent, revoke(exAgentGrant, now.Unix()+60), now, true},
		{"a user's grant is revoked", user, revoke(exUserGrant, now.Unix()-1), now, false},
		{"an agent's access token is revoked", agent, revoke(grantIDAt(30+900), now.Unix()-1), now, false},
		{"an agent's grant expired", agent, func(w exchangeWorld) {
			w.must("UPDATE secrets SET expires_at = ? WHERE id = ?", now.Unix(), exAgentGrant)
		}, now, false},
		{"an account is revoked, agent's token", agent, func(w exchangeWorld) { w.revokeAccount() }, now, false},
		{"an account is revoked, user's token", user, func(w exchangeWorld) { w.revokeAccount() }, now, false},
		{"an agent's token has a second left", agent, none, now.Add(access - time.Second), true},
		{"an agent's token expires this second", agent, none, now.Add(access), false},
		{"an agent's token has expired", agent, none, now.Add(access + time.Minute), false},
	}
}

// TestResolveAccessTokenLivenessOnTheRealSchema holds, against the real database,
// that UserInfo's read honours every ending of a token: the token's own revocation
// and expiry, the grant's, the account's, and an agent's revocation or sandbox, and
// that a grant the user holds is not ended by an agent it has none of. A token that
// is not live reads as absent, never as a different answer, so UserInfo is no oracle.
func TestResolveAccessTokenLivenessOnTheRealSchema(t *testing.T) {
	t.Parallel()

	for _, test := range userInfoLivenessCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			world := newExchangeWorld(t)
			token := test.token(world)

			test.change(world)

			if got := world.liveAnywhere(t, token, test.at); got != test.want {
				t.Errorf("found = %v, want %v", got, test.want)
			}
		})
	}
}

// TestUserProfileOnTheRealSchema holds the profile read: the stored text of an
// account that is not revoked, and nothing for one that is or does not exist.
func TestUserProfileOnTheRealSchema(t *testing.T) {
	t.Parallel()

	const profile = `{"name":"Ada","email":"ada@example.com"}`

	tests := []struct {
		name   string
		change func(testDB)
		user   string
		want   string
		found  bool
	}{
		{"an active account", func(d testDB) {
			d.must("UPDATE users SET profile = ? WHERE id = ?", profile, sqOwner)
		}, sqOwner, profile, true},
		{"the default profile", func(testDB) {}, sqOwner, "{}", true},
		{"a revoked account", func(d testDB) { d.revokeAccount() }, sqOwner, "", false},
		{"an account that does not exist", func(testDB) {}, sqOther, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d := openDB(t, "")
			d.seedWorld()
			tt.change(d)

			got, found, err := d.store().UserProfile(t.Context(), tt.user)
			if err != nil || found != tt.found || got != tt.want {
				t.Errorf("UserProfile = %q, %v, %v; want %q, %v", got, found, err, tt.want, tt.found)
			}
		})
	}
}

// agentListWorld seeds the agent's list (grantAgent), and returns it as stored.
func (d testDB) agentList() string {
	d.t.Helper()

	var list string

	err := d.db.QueryRowContext(d.t.Context(), "SELECT scopes FROM agents WHERE id = ?", grantAgent).Scan(&list)
	if err != nil {
		d.t.Fatalf("read the agent's list: %v", err)
	}

	return list
}

// unionCase is a consent of an existing agent against the real schema: the list the
// agent holds, the names approved, the changes to the seeded world, the list
// afterwards and the refusal.
type unionCase struct {
	held     string
	approved scope.List
	setup    []func(testDB)
	want     string
	refusal  error
}

// accepted is a case that is written: the list held becomes want.
func accepted(held string, approved scope.List, want string) unionCase {
	return unionCase{held: held, approved: approved, want: want}
}

// refused is a case that is refused after the change to the world: the agent holds
// one name, and its list is left as it was.
func refused(change func(testDB), refusal error) unionCase {
	const held = `["agent:read"]`

	return unionCase{
		held: held, approved: scope.List{"mcp:read"}, setup: []func(testDB){change}, want: held, refusal: refusal,
	}
}

// japanese is the stored list of the multibyte names the table uses: the first of
// them, or both.
func japanese(n int) string {
	return scope.List([]string{"\u65e5\u672c", "\u8a9e"}[:n]).JSON()
}

// unionCases are the consents of an existing agent, as a table.
func unionCases() map[string]unionCase {
	read, write := "mcp:read", "mcp:write"

	return map[string]unionCase{
		"an empty list": accepted(`[]`, scope.List{read, write}, `["mcp:read","mcp:write"]`),
		"a bundle held": accepted(`["default:agent"]`, scope.List{read}, `["default:agent","mcp:read"]`),
		"one already held": accepted(`["mcp:read","agent:read"]`, scope.List{read, write},
			`["mcp:read","agent:read","mcp:write"]`),
		"all already held": accepted(`["agent:read","pages:read"]`, scope.List{"pages:read"}, `["agent:read","pages:read"]`),
		"the approved order is kept": accepted(`["agent:read"]`, scope.List{write, "pages:read", read},
			`["agent:read","mcp:write","pages:read","mcp:read"]`),
		"a repeat in the approved names": accepted(`[]`, scope.List{read, read}, `["mcp:read"]`),
		"a repeat in the list held":      accepted(`["a","a"]`, scope.List{"b"}, `["a","b"]`),
		"a name with a quote":            accepted(`[]`, scope.List{`a"b`}, `["a\"b"]`),
		"multibyte names":                accepted(japanese(1), scope.List{"\u65e5\u672c", "\u8a9e"}, japanese(2)),

		// What is refused writes nothing: not the list, not the grant, not its secret.
		"the agent is revoked":      refused(testDB.revokeAgent, store.ErrAgentUnavailable),
		"the agent is in a sandbox": refused(testDB.sandboxAgent, store.ErrAgentUnavailable),
		"the account is revoked":    refused(testDB.revokeAccount, store.ErrUserInactive),
		"the session ended":         refused(testDB.endSession, store.ErrSessionInactive),
		"the consent was used":      refused(testDB.useConsent, store.ErrGrantReplayed),

		// A stored list that is not an array is left as it is, and the grant is still
		// written for the agent: it reads as an empty list that allows nothing, so the
		// approval grants nothing until it is repaired (agentAddScopesQuery).
		"a list that is not JSON":  accepted(`not json`, scope.List{read}, `not json`),
		"a list that is an object": accepted(`{"mcp:read":true}`, scope.List{read}, `{"mcp:read":true}`),
		"a list that is a string":  accepted(`"mcp:read"`, scope.List{read}, `"mcp:read"`),
		"a list that is null":      accepted(`null`, scope.List{read}, `null`),
	}
}

// TestCreateAgentGrantAddsTheApprovedNamesToAnExistingAgent runs the consent of an
// existing agent against the real schema: the names the user approved are added to
// the agent's own list, in the grant's batch, after the names it holds and each
// once, and a refused grant leaves the list as it was. The union is the write's, so
// it is of the list the row holds when the write runs.
func TestCreateAgentGrantAddsTheApprovedNamesToAnExistingAgent(t *testing.T) {
	t.Parallel()

	for name, test := range unionCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.must("UPDATE agents SET scopes = ? WHERE id = ?", test.held, grantAgent)

			for _, change := range test.setup {
				change(db)
			}

			grant := agentGrantCases(t)[0].grant
			grant.GrantRequest = ownedBy(grant.GrantRequest)
			grant.Approved = test.approved

			err := db.store().CreateAgentGrant(context.Background(), grant)
			if !errors.Is(err, test.refusal) {
				t.Fatalf("error = %v, want %v", err, test.refusal)
			}

			if got := db.agentList(); got != test.want {
				t.Errorf("the agent's list = %s, want %s", got, test.want)
			}

			// A grant exists unless refused, and the replayed consent leaves the one it was
			// used for.
			wantGrants := 1
			if test.refusal != nil && !errors.Is(test.refusal, store.ErrGrantReplayed) {
				wantGrants = 0
			}

			if got := db.count(countGrants); got != wantGrants {
				t.Errorf("%d grants, want %d", got, wantGrants)
			}
		})
	}
}

// sandboxAgent confines the seeded agent to a sandbox.
func (d testDB) sandboxAgent() {
	d.t.Helper()

	d.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 's', ?, ?, ?)",
		exSandbox, sqOwner, farFuture.Unix(), now.Unix())
	d.must("UPDATE agents SET sandbox_id = ? WHERE id = ?", exSandbox, grantAgent)
}

// worstLists are the longest lists the parsers admit: every authsu scope and bundle a
// user can give an agent, and the five names of the App resource consent adds.
func worstLists() (scope.List, scope.List) {
	authsu := make(scope.List, 0, 4+len(scope.Scopes()))
	authsu = append(authsu, scope.DefaultSession, scope.DefaultAdmin, scope.DefaultUser, scope.DefaultAgent)

	for _, s := range scope.Scopes() {
		authsu = append(authsu, string(s))
	}

	return authsu, scope.List(scopeStringsOf(audience.OwnOf(audience.KindApp)))
}

// scopeStringsOf is the names of scopes as strings.
func scopeStringsOf(scopes []scope.Scope) []string {
	names := make([]string, len(scopes))
	for i, s := range scopes {
		names[i] = string(s)
	}

	return names
}

// sizeCase is a consent of an existing agent whose list is the held one, judged
// against the column's size.
type sizeCase struct {
	held     string
	approved scope.List
	refusal  error
}

// sizeCases are the lists around the column's bound. "mcp:read" added to a list adds
// 11 bytes (`,"mcp:read"`), so a list of room-11 bytes becomes exactly the column's
// size, which fits, and one byte more does not.
func sizeCases() map[string]sizeCase {
	const room = input.MaxScopeListJSONBytes

	authsu, app := worstLists()
	add := len(`,"mcp:read"`)

	// exactly is a list of exactly n bytes: one name padded to fill it.
	exactly := func(n int) string { return `["` + strings.Repeat("p", n-4) + `"]` }
	read := scope.List{"mcp:read"}

	return map[string]sizeCase{
		"the worst case the parsers admit":   {held: authsu.JSON(), approved: app},
		"the worst case with App names held": {held: slices.Concat(authsu, app).JSON(), approved: app},
		"a result exactly the column's size": {held: exactly(room - add), approved: read},
		"a result one byte over": {
			held: exactly(room - add + 1), approved: read, refusal: store.ErrAgentListTooLong,
		},
		"a list the column's own size, a name it holds": {
			held: exactly(room), approved: scope.List{strings.Repeat("p", room-4)},
		},
		"a list the column's own size, another name": {
			held: exactly(room), approved: read, refusal: store.ErrAgentListTooLong,
		},
	}
}

// TestCreateAgentGrantRefusesAListThatWouldNotFit holds the size of the union
// against the real column: a result at the bound is written, one byte over is
// ErrAgentListTooLong with nothing written (not a schema defect), and the
// worst case the parsers admit, every authsu name and bundle the user can give an
// agent plus every name of the App resource, fits with room to spare.
func TestCreateAgentGrantRefusesAListThatWouldNotFit(t *testing.T) {
	t.Parallel()

	for name, test := range sizeCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.must("UPDATE agents SET scopes = ? WHERE id = ?", test.held, grantAgent)

			grant := agentGrantCases(t)[0].grant
			grant.GrantRequest = ownedBy(grant.GrantRequest)
			grant.Approved = test.approved

			err := db.store().CreateAgentGrant(context.Background(), grant)
			if !errors.Is(err, test.refusal) {
				t.Fatalf("error = %v, want %v", err, test.refusal)
			}

			if test.refusal == nil {
				if got := len(db.agentList()); got > input.MaxScopeListJSONBytes {
					t.Errorf("the list is %d bytes, over the column's %d", got, input.MaxScopeListJSONBytes)
				}

				return
			}

			// A refusal is the user's list and not a fault of the service, so it is not the
			// schema's defect, and nothing is written.
			if errors.Is(err, store.ErrRejected) {
				t.Errorf("an overflow is the schema's defect %v, want a refusal", err)
			}

			if got := db.agentList(); got != test.held || db.count(countGrants) != 0 {
				t.Errorf("a refused write changed the list %q or wrote a grant", got)
			}
		})
	}
}

// TestWorstListsFitTheColumn holds the numbers the design states: the longest list a
// user can choose for an agent, with every App name added, is well inside the column.
func TestWorstListsFitTheColumn(t *testing.T) {
	t.Parallel()

	authsu, app := worstLists()

	_, err := input.ParseScopeList(authsu)
	if err != nil {
		t.Fatalf("the longest list a user can choose is refused: %v", err)
	}

	if got := len(slices.Concat(authsu, app).JSON()); got > input.MaxScopeListJSONBytes/2 {
		t.Errorf("the worst list is %d bytes, over half the %d the column holds: raise the bound deliberately",
			got, input.MaxScopeListJSONBytes)
	}
}

// TestIntrospectedAgentAndItsListAreNullTogether pins what the effective scope relies
// on (oauth.effectiveScope reads "no agent narrows" off the agent id, not the list):
// on the real schema a token's agent id and the agent's stored list are both empty
// for a grant the user holds and both set for a grant an agent holds, never one
// without the other, whatever list the agent has (a damaged one and the empty list
// are lists, so they are not mistaken for the absence of an agent).
func TestIntrospectedAgentAndItsListAreNullTogether(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		agentList string // "" leaves the list the world seeded
		user      bool
		wantAgent bool
		wantList  string
	}{
		{name: "a grant the user holds", user: true, wantAgent: false, wantList: ""},
		{name: "a grant an agent holds", wantAgent: true, wantList: "mcp:read"},
		{name: "an agent of an empty list", agentList: `[]`, wantAgent: true, wantList: `[]`},
		{name: "an agent of a damaged list", agentList: `not json`, wantAgent: true, wantList: `not json`},
		{name: "an agent of a null list text", agentList: `null`, wantAgent: true, wantList: `null`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			world := newExchangeWorld(t)
			if test.agentList != "" {
				world.must("UPDATE agents SET scopes = ? WHERE id = ?", test.agentList, grantAgent)
			}

			token := world.agentToken
			if test.user {
				token = world.userToken
			}

			got, found, err := world.store().IntrospectAccessToken(t.Context(), token, mustResourceID(t), now)
			if err != nil || !found {
				t.Fatalf("introspect = %v, %v, want a live token", found, err)
			}

			hasAgent, hasList := got.AgentID != "", got.AgentScopes != ""

			if hasAgent != test.wantAgent || got.AgentScopes != test.wantList {
				t.Errorf("agent id %q and list %q, want an agent: %t and list %q",
					got.AgentID, got.AgentScopes, test.wantAgent, test.wantList)
			}

			// "" is never the list of an agent: the empty list is "[]", and a list that is
			// there cannot read as the absence of one.
			if test.user == hasAgent || test.user == hasList {
				t.Errorf("agent id present %t and list present %t for a user's grant: %t", hasAgent, hasList, test.user)
			}
		})
	}
}
