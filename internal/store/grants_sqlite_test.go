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

	"modernc.org/sqlite" // pure Go: the host tests' real SQLite, as the e2e side channel uses
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/susu-dot-dev/authsu/internal/audience"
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
