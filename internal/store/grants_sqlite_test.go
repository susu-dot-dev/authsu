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
	"sync"
	"testing"
	"time"

	"modernc.org/sqlite" // pure Go: the host tests' real SQLite, as the e2e side channel uses
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the grant writes and the schema's own rules against a real
// SQLite with every migration applied, to hold the fake's assumptions about what
// SQLite says and in which order. D1 words constraint failures the same way; the
// e2e tests hold D1's own text. It is the one host test that opens a database,
// which .golangci.yml allows it by name.

type testDB struct {
	t  *testing.T
	db *sql.DB

	// ids gives every store over this database the ids of one counter, since an audit event's id is its primary
	// key and two stores over one database must not draw the same one.
	ids func() string
}

// openDB returns an in-memory SQLite with the migrations up to and including
// last applied ("" for all). One connection: every in-memory connection is its
// own database. The migrations run once per distinct last for the whole test binary and each
// database is a copy of the result, which is what makes a database per test affordable.
func openDB(t *testing.T, last string) testDB {
	t.Helper()

	db := openMemory(t)

	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatalf("conn: %v", err)
	}

	defer func() { _ = conn.Close() }()

	image := schemaImage(t, last)

	err = conn.Raw(func(driverConn any) error {
		restorer, ok := driverConn.(interface{ Deserialize(image []byte) error })
		if !ok {
			return fmt.Errorf("driver connection %T cannot deserialize", driverConn) //nolint:err113 // a test setup failure
		}

		return restorer.Deserialize(image)
	})
	if err != nil {
		t.Fatalf("restore the migrated schema: %v", err)
	}

	return testDB{t: t, db: db, ids: eventIDs()}
}

// openMemory is an empty in-memory SQLite on one connection, closed with the test.
func openMemory(t *testing.T) *sql.DB {
	t.Helper()

	db, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	t.Cleanup(func() { _ = db.Close() })

	db.SetMaxOpenConns(1)

	return db
}

// schemaImages holds the serialized database after the migrations up to each last, built on first use.
var schemaImages = struct { //nolint:gochecknoglobals // a cache shared by every test of the package
	lock   sync.Mutex
	byLast map[string][]byte
}{byLast: map[string][]byte{}}

// schemaImage is the serialized database after the migrations up to and including last ("" for all).
func schemaImage(t *testing.T, last string) []byte {
	t.Helper()

	schemaImages.lock.Lock()
	defer schemaImages.lock.Unlock()

	if image, ok := schemaImages.byLast[last]; ok {
		return image
	}

	d := testDB{t: t, db: openMemory(t), ids: eventIDs()}

	for _, path := range migrationPaths(t) {
		if last != "" && filepath.Base(path) > last {
			break
		}

		d.apply(path)
	}

	conn, err := d.db.Conn(t.Context())
	if err != nil {
		t.Fatalf("conn: %v", err)
	}

	defer func() { _ = conn.Close() }()

	var image []byte

	err = conn.Raw(func(driverConn any) error {
		saver, ok := driverConn.(interface{ Serialize() ([]byte, error) })
		if !ok {
			return fmt.Errorf("driver connection %T cannot serialize", driverConn) //nolint:err113 // a test setup failure
		}

		var serializeErr error

		image, serializeErr = saver.Serialize()
		if serializeErr != nil {
			return fmt.Errorf("serialize: %w", serializeErr)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("serialize the migrated schema: %v", err)
	}

	schemaImages.byLast[last] = image

	return image
}

func migrationPaths(t *testing.T) []string {
	t.Helper()

	paths, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}

	slices.Sort(paths)

	return paths
}

func (d testDB) apply(path string) {
	d.t.Helper()

	raw, err := os.ReadFile(path) //nolint:gosec // the paths are a glob of the repository's own migrations
	if err != nil {
		d.t.Fatalf("read %s: %v", path, err)
	}

	tx, err := d.db.BeginTx(d.t.Context(), nil)
	if err != nil {
		d.t.Fatalf("begin %s: %v", path, err)
	}

	_, err = tx.ExecContext(d.t.Context(), string(raw))
	if err != nil {
		_ = tx.Rollback()
		d.t.Fatalf("apply %s: %v", path, err)
	}

	err = tx.Commit()
	if err != nil {
		d.t.Fatalf("commit %s: %v", path, err)
	}
}

func (d testDB) try(query string, args ...any) error {
	d.t.Helper()

	_, err := d.db.ExecContext(d.t.Context(), query, args...)
	if err != nil {
		return fmt.Errorf("exec %q: %w", query, err)
	}

	return nil
}

func (d testDB) must(query string, args ...any) {
	d.t.Helper()

	err := d.try(query, args...)
	if err != nil {
		d.t.Fatal(err)
	}
}

func (d testDB) count(query string, args ...any) int {
	d.t.Helper()

	var n int

	err := d.db.QueryRowContext(d.t.Context(), query, args...).Scan(&n)
	if err != nil {
		d.t.Fatalf("count %q: %v", query, err)
	}

	return n
}

// seedAll runs the statements in one transaction: the account and its
// organization refer to each other through a deferred key.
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

// auditRow is one stored audit event. A nullable column is "" when the column is NULL, so a test that must tell
// NULL from empty reads it with nullCount instead.
type auditRow struct {
	typ, user, actor, agent, kind, secretID, target, ip, userAgent, ray, country, client, approval string
	at                                                                                             int64
}

// events returns the stored events of the type, oldest id first.
func (d testDB) events(typ string) []auditRow {
	d.t.Helper()

	rows, err := d.db.QueryContext(d.t.Context(),
		"SELECT type, user_id, COALESCE(actor_user_id, ''), COALESCE(actor_agent_id, ''), COALESCE(credential_kind, ''), "+
			"COALESCE(secret_id, ''), COALESCE(target_id, ''), COALESCE(ip, ''), COALESCE(user_agent, ''), "+
			"COALESCE(ray_id, ''), COALESCE(country, ''), COALESCE(client, ''), COALESCE(approval_id, ''), at "+
			"FROM audit_events WHERE type = ? ORDER BY id", typ)
	if err != nil {
		d.t.Fatalf("read events: %v", err)
	}

	defer func() { _ = rows.Close() }()

	var out []auditRow

	for rows.Next() {
		var r auditRow

		err = rows.Scan(&r.typ, &r.user, &r.actor, &r.agent, &r.kind, &r.secretID, &r.target, &r.ip, &r.userAgent,
			&r.ray, &r.country, &r.client, &r.approval, &r.at)
		if err != nil {
			d.t.Fatalf("scan event: %v", err)
		}

		out = append(out, r)
	}

	err = rows.Err()
	if err != nil {
		d.t.Fatalf("read events: %v", err)
	}

	return out
}

// cells returns the columns of the one row the query returns, as the platform port reports them: nil, int64, text
// and blob.
func (d testDB) cells(query string, args ...any) []any {
	d.t.Helper()

	tx, err := d.db.BeginTx(d.t.Context(), nil)
	if err != nil {
		d.t.Fatal(err)
	}

	defer func() { _ = tx.Rollback() }()

	result, err := runStatement(d.t.Context(), tx, store.Statement{Query: query, Args: args})
	if err != nil || len(result.Rows) != 1 {
		d.t.Fatalf("read %q: %d rows, %v", query, len(result.Rows), err)
	}

	return result.Rows[0]
}

// foreignKeysOf is how many foreign keys the table declares.
func (d testDB) foreignKeysOf(table string) int {
	d.t.Helper()

	return d.count("SELECT count(*) FROM pragma_foreign_key_list(?)", table)
}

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

// secretDeletingTriggers counts the triggers that delete a secret; D1 allows four.
func (d testDB) secretDeletingTriggers() int {
	d.t.Helper()

	return d.count("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND sql LIKE '%DELETE FROM secrets%'")
}

// d1Error words a driver's constraint failure as D1 does, which is what the
// store's Classify reads.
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

// exec is the store's platform port over this database, failures worded and
// classified as the Worker does.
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

func classified(err error) error {
	return store.Classify(d1Error(err)) //nolint:wrapcheck // Classify wraps the cause, which is the point
}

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

	err = rows.Err()
	if err != nil {
		return result, err //nolint:wrapcheck // the driver's error, which d1Error words
	}

	return withChanges(ctx, tx, statement, result)
}

// withChanges sets the count of rows a write changed, as D1 reports it. changes() is only meaningful after an
// INSERT, UPDATE or DELETE, so a read leaves the count at zero.
func withChanges(
	ctx context.Context, tx *sql.Tx, statement store.Statement, result store.Result,
) (store.Result, error) {
	verb, _, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(statement.Query)), " ")
	if verb != "INSERT" && verb != "UPDATE" && verb != "DELETE" {
		return result, nil
	}

	err := tx.QueryRowContext(ctx, "SELECT changes()").Scan(&result.Changes)
	if err != nil {
		return result, fmt.Errorf("changes: %w", err)
	}

	return result, nil
}

func (d testDB) store() *store.Store { return store.New(d.exec, d.ids) }

func sha256Of(text string) []byte {
	sum := sha256.Sum256([]byte(text))

	return sum[:]
}

// The fixtures' grantOwner is not an id the schema accepts, so the seeded account
// has an id of its own and the grants are made its own (ownedBy).
const (
	sqInvitation = "01900000-0000-7000-8000-000000000a01"
	sqOrg        = "01900000-0000-7000-8000-000000000a02"
	sqCredential = "01900000-0000-7000-8000-000000000a03"
	sqOther      = "01900000-0000-7000-8000-000000000a04"
	sqOwner      = "01900000-0000-7000-8000-000000000a05"
)

const (
	heldByAgent = "agent"
	heldByUser  = "user"

	insertGrantRow = "INSERT INTO oauth_grants (id, kind, user_id, held_by, agent_id, client_id, client_name, " +
		"redirect_uri, resource, scope, code_challenge, nonce, auth_time, granted_from) " +
		"VALUES (?, 'oauth_grant', ?, ?, ?, ?, 'n', 'r', 'res', 's', ?, NULL, 1, ?)"

	//nolint:gosec // SQL, not a credential
	insertGrantSecret = "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'oauth_grant', ?, ?, ?)"

	countGrants = "SELECT count(*) FROM oauth_grants"
)

func ownedBy(grant store.GrantRequest) store.GrantRequest {
	grant.Owner, grant.SessionID = sqOwner, grantSession

	return grant
}

func (d testDB) seedWorld() {
	d.t.Helper()

	legacy := d.count("SELECT count(*) FROM pragma_table_info('users') WHERE name = 'invitation_id'") > 0
	statements := make([]store.Statement, 0, 8)
	statements = append(statements,
		store.Statement{
			Query: "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'invitation', ?, ?, ?)",
			Args:  []any{sqInvitation, hashOf(40), farFuture.Unix(), now.Unix()},
		},
		store.Statement{Query: "INSERT INTO invitations (id, kind, type) VALUES (?, 'invitation', 'member')",
			Args: []any{sqInvitation}},
	)
	statements = append(statements, seedWorldAccountStatements(legacy)...)
	statements = append(statements,
		store.Statement{
			Query: "INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) " +
				"VALUES (?, ?, ?, ?, 0, '{}', ?)",
			Args: []any{sqCredential, hashOf(42), sqOwner, hashOf(43), now.Unix()},
		},
		store.Statement{Query: "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'session', ?, ?, ?)",
			Args: []any{grantSession, hashOf(44), farFuture.Unix(), now.Unix()}},
		store.Statement{Query: "INSERT INTO sessions (id, kind, user_id, credential_id, granted_from) " +
			"VALUES (?, 'session', ?, ?, ?)", Args: []any{grantSession, sqOwner, sqCredential, hashOf(45)}},
		store.Statement{
			Query: `INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'bot', '["mcp:read"]', ?)`,
			Args:  []any{grantAgent, sqOwner, now.Unix()},
		},
	)

	d.seedAll(statements...)
}

func seedWorldAccountStatements(legacy bool) []store.Statement {
	org := store.Statement{
		Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'o', ?, ?)",
		Args:  []any{sqOrg, sqOwner, now.Unix()},
	}
	if legacy {
		return []store.Statement{
			{Query: "INSERT INTO users (id, user_handle, role, invitation_id, created_at, org_id) " +
				"VALUES (?, ?, 'member', ?, ?, ?)", Args: []any{sqOwner, hashOf(41), sqInvitation, now.Unix(), sqOrg}},
			org,
		}
	}

	return []store.Statement{
		org,
		{Query: "INSERT INTO users (id, user_handle, role, created_at, org_id) VALUES (?, ?, 'member', ?, ?)",
			Args: []any{sqOwner, hashOf(41), now.Unix(), sqOrg}},
	}
}

func (d testDB) seedGrantSecret(id string, hash []byte) {
	d.t.Helper()

	d.must(insertGrantSecret, id, hash, farFuture.Unix(), now.Unix())
}

// TestGrantHeldByCheck runs the schema's own rule about who holds a grant. The
// schema has no trusted-client list; the write refuses an untrusted client
// (TestUserGrantRefusesAnUntrustedClientInTheWrite).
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
		{"no holder", nil, grantAgent, oauthClient, "oauth_grants.held_by"},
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

// TestHeldByCheckIsTheMissingAgent: SQLite names a failed CHECK by its name, as
// the store's constant says, and Classify takes it for a conflict.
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

// TestSchemaHasNoTrustedList: the schema accepts any client as a user's grant, so
// a newly trusted client needs no migration; the write keeps others out.
func TestSchemaHasNoTrustedList(t *testing.T) {
	t.Parallel()

	body := tableBody(t, migrations(t), "oauth_grants")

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

// TestUserGrantRefusesAnUntrustedClientInTheWrite: a client outside the bound list
// creates neither the grant nor its secret.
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

func (d testDB) useConsent() {
	d.t.Helper()

	d.seedGrantSecret(sqOther, hashOf(48))
	d.must(insertGrantRow, sqOther, sqOwner, heldByAgent, grantAgent, "c", strings.Repeat("c", 43), hashOf(2))
}

// TestAgentGrantRefusalOrderIsTheDatabases: SQLite checks NOT NULL before CHECK,
// in column order, so a revoked account is reported before the unusable agent it
// also causes, and an ended session before a missing agent. The store's refusal
// table must be ordered the same way.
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

			if got := db.count("SELECT count(*) FROM secrets WHERE id = ?", grant.ID); got != 0 {
				t.Errorf("a refused consent left its secret")
			}

			if got := db.count("SELECT count(*) FROM agents WHERE id IN (?, ?)", grantNewAgent, sqOther); got != 0 {
				t.Errorf("a refused consent left the agent it was to create")
			}
		})
	}
}

type agentRefusalCase struct {
	name  string
	grant store.AgentGrant
	setup []func(testDB)
	want  error
}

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

// TestNewAgentAtTheLimitIsTheLimit: the limit is reported whatever the grant row
// then fails on, and nothing is created.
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
		Name: mustAgentName(t, "bot"), MaxActive: 25, Scopes: issuedOf("agent:read"),
		Picture: mustPicture(t, "sprite:courier"),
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

		err = db.db.QueryRowContext(t.Context(), "SELECT held_by, agent_id FROM oauth_grants WHERE id = ?", id).
			Scan(&heldBy, &agentID)
		if err != nil {
			t.Fatalf("read %s: %v", id, err)
		}

		if heldBy != want.heldBy || agentID != want.agent {
			t.Errorf("grant %s is held_by %q by agent %v, want %q by %v", id, heldBy, agentID, want.heldBy, want.agent)
		}
	}
}

const (
	mgGrantOfAgent = "01900000-0000-7000-8000-000000000b01"
	mgGrantOfUser  = "01900000-0000-7000-8000-000000000b02"
	mgTokenOfAgent = "01900000-0000-7000-8000-000000000b03"
	mgTokenOther   = "01900000-0000-7000-8000-000000000b04"
	mgTokenOfUser  = "01900000-0000-7000-8000-000000000b05"
)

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

type migratedGrant struct {
	heldBy, agent, client, scope, resource, nonce string
	authTime                                      int
}

func (d testDB) readGrantRow(id string) migratedGrant { return d.readGrantRowAt("v3", id) }

// readGrantRowAt reads a migrated grant from the grant table of the version.
func (d testDB) readGrantRowAt(version, id string) migratedGrant {
	d.t.Helper()

	var grant migratedGrant

	var agent, nonce sql.NullString

	err := d.db.QueryRowContext(d.t.Context(),
		"SELECT held_by, agent_id, client_id, scope, resource, nonce, auth_time FROM oauth_grants_"+version+" WHERE id = ?",
		id).
		Scan(&grant.heldBy, &agent, &grant.client, &grant.scope, &grant.resource, &nonce, &grant.authTime)
	if err != nil {
		d.t.Fatalf("read grant %s: %v", id, err)
	}

	grant.agent, grant.nonce = agent.String, nonce.String

	return grant
}

func migrationPath(t *testing.T, name string) string {
	t.Helper()

	for _, path := range migrationPaths(t) {
		if filepath.Base(path) == name {
			return path
		}
	}

	t.Fatalf("no migration named %s", name)

	return ""
}

// TestOAuthMigrationKeepsItsData applies 0001 to 0004, fills the OAuth tables,
// applies 0005 and holds that every row is kept, held_by says what agent_id said,
// the delete trigger and the four-trigger budget hold, and the keys are clean.
func TestOAuthMigrationKeepsItsData(t *testing.T) {
	t.Parallel()

	db := openDB(t, "0004_oauth_v2.sql")
	db.seedWorld()
	db.seedOldOAuth()

	secrets := db.count("SELECT count(*) FROM secrets")

	db.apply(migrationPath(t, "0005_oauth_grants_v3.sql"))

	if got := db.count("SELECT count(*) FROM secrets"); got != secrets {
		t.Errorf("%d secrets after the migration, want the %d it began with", got, secrets)
	}

	db.foreignKeysAreClean()

	for _, gone := range []string{"oauth_grants_v2", "oauth_access_tokens_v2", "oauth_grants_v2_delete_secret",
		"oauth_grants_v2_user_id", "oauth_grants_v2_agent_id", "oauth_access_tokens_v2_grant_id"} {
		if got := db.count("SELECT count(*) FROM sqlite_master WHERE name = ?", gone); got != 0 {
			t.Errorf("%s survived the migration", gone)
		}
	}

	for id, want := range map[string]migratedGrant{
		mgGrantOfAgent: {heldByAgent, grantAgent, oauthClient, "openid mcp:read", "https://app.susu.dev", "nonce-1", 7},
		mgGrantOfUser:  {heldByUser, "", oauthTrustedClient, "openid mcp:read", "https://app.susu.dev", "", 7},
	} {
		if got := db.readGrantRow(id); got != want {
			t.Errorf("grant %s migrated to %+v, want %+v", id, got, want)
		}
	}

	if got := db.count("SELECT count(*) FROM oauth_grants_v3"); got != 2 {
		t.Errorf("%d grants, want 2", got)
	}

	db.holdsTokens()
	db.holdsDeletes()
}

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

func (d testDB) holdsDeletes() { d.holdsDeletesAt("v3") }

// holdsDeletesAt holds the delete trigger of the grant table of the version.
func (d testDB) holdsDeletesAt(version string) {
	d.t.Helper()

	d.must("DELETE FROM oauth_grants_"+version+" WHERE id = ?", mgGrantOfAgent)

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

// TestOAuthSizeMigrationKeepsItsData applies 0014 to a database that 0013 left with grants and tokens
// in it, and holds that every row is kept as it was, the grant's delete trigger still takes its tokens'
// secrets with it, the old tables and their objects are gone, and the keys are clean.
func TestOAuthSizeMigrationKeepsItsData(t *testing.T) {
	t.Parallel()

	db := openDB(t, "0004_oauth_v2.sql")
	db.seedWorld()
	db.seedOldOAuth()
	db.apply(migrationPath(t, "0005_oauth_grants_v3.sql"))
	db.apply(migrationPath(t, "0014_oauth_grants_v4.sql"))

	db.foreignKeysAreClean()

	for _, gone := range []string{"oauth_grants_v3", "oauth_access_tokens_v3", "oauth_grants_v3_delete_secret",
		"oauth_grants_v3_user_id", "oauth_grants_v3_agent_id", "oauth_access_tokens_v3_grant_id"} {
		if got := db.count("SELECT count(*) FROM sqlite_master WHERE name = ?", gone); got != 0 {
			t.Errorf("%s survived the migration", gone)
		}
	}

	for _, kept := range []string{"oauth_grants_v4_delete_secret", "oauth_grants_v4_user_id", "oauth_grants_v4_agent_id",
		"oauth_access_tokens_v4_grant_id", "oauth_access_primary"} {
		if got := db.count("SELECT count(*) FROM sqlite_master WHERE name = ?", kept); got != 1 {
			t.Errorf("%s is missing after the migration", kept)
		}
	}

	for id, want := range map[string]migratedGrant{
		mgGrantOfAgent: {heldByAgent, grantAgent, oauthClient, "openid mcp:read", "https://app.susu.dev", "nonce-1", 7},
		mgGrantOfUser:  {heldByUser, "", oauthTrustedClient, "openid mcp:read", "https://app.susu.dev", "", 7},
	} {
		if got := db.readGrantRowAt("v4", id); got != want {
			t.Errorf("grant %s migrated to %+v, want %+v", id, got, want)
		}
	}

	if got := db.count("SELECT count(*) FROM oauth_grants_v4"); got != 2 {
		t.Errorf("%d grants, want 2", got)
	}

	if got := db.count("SELECT count(*) FROM oauth_access_tokens_v4"); got != 3 {
		t.Errorf("%d access tokens, want 3", got)
	}

	db.holdsDeletesAt("v4")
}

func TestMigrationsFromEmptyKeepTheTriggerBudget(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")

	if got := db.secretDeletingTriggers(); got != 4 {
		t.Errorf("%d triggers delete a secret, want 4", got)
	}

	db.foreignKeysAreClean()
}

// The token exchange, on the real schema.

// Each grant is made as the service makes one, so its secret, row and tokens are
// what the writes leave and not what a test imagines.
const (
	exUserGrant  = "01900000-0000-7000-8000-000000000c01"
	exAgentGrant = "01900000-0000-7000-8000-000000000c02"
	exAgent      = grantAgent
	exSandbox    = "01900000-0000-7000-8000-000000000c0f"
)

// exchangeWorld is a seeded world with two live grants of one account, each with
// its own access token: a trusted client's (user-held) and an ordinary client's
// (agent-held).
type exchangeWorld struct {
	testDB

	userToken, agentToken     input.AccessToken
	userRefresh, agentRefresh input.RefreshToken
}

func newExchangeWorld(t *testing.T) exchangeWorld {
	t.Helper()

	db := openDB(t, "")
	db.seedWorld()

	world := exchangeWorld{testDB: db}
	world.userToken, world.userRefresh = world.makeGrant(t, 20, exUserGrant, true)
	world.agentToken, world.agentRefresh = world.makeGrant(t, 30, exAgentGrant, false)

	return world
}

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
		Verifier: mustVerifier(t, strings.Repeat("a", 43)), Resource: nil, CodeLifetime: time.Minute,
		Resources: resourceClasses(t), Tokens: tokens, Audit: anEvent(store.EventCodeExchange),
	}, now)
	if err != nil {
		t.Fatalf("exchange the code of %s: %v", id, err)
	}

	return access, refresh
}

func (d testDB) exchange(
	t *testing.T, subject input.AccessToken, subjectResource []input.ResourceID, issuedResource input.ResourceID,
	seed byte, at time.Time,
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

func (d testDB) live(t *testing.T, token input.AccessToken, at time.Time) bool {
	t.Helper()

	_, found, err := d.store().ResolveAPIAccessToken(t.Context(), token, authIdentifiers(t), at)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	return found
}

// liveAnywhere is the liveness UserInfo asks about: whatever resource the token
// is for, so a grant's own App token counts although it is no credential at
// authsu's API (live).
func (d testDB) liveAnywhere(t *testing.T, token input.AccessToken, at time.Time) bool {
	t.Helper()

	_, found, err := d.store().ResolveAccessToken(t.Context(), token, at)
	if err != nil {
		t.Fatalf("resolve for UserInfo: %v", err)
	}

	return found
}

func (d testDB) introspected(t *testing.T, token input.AccessToken, target []input.ResourceID, at time.Time) bool {
	t.Helper()

	_, found, err := d.store().IntrospectAccessToken(t.Context(), token, target, at)
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}

	return found
}

func mustIDOf(t *testing.T, raw string) input.ID {
	t.Helper()

	id, err := input.ParseID(raw)
	if err != nil {
		t.Fatalf("parse id %q: %v", raw, err)
	}

	return id
}

type exchangedCounts struct{ rows, secrets int }

func (d testDB) exchanged() exchangedCounts {
	return exchangedCounts{
		rows: d.count("SELECT count(*) FROM oauth_access_tokens WHERE exchanged = 1"),
		secrets: d.count("SELECT count(*) FROM secrets s JOIN oauth_access_tokens t ON t.id = s.id " +
			"WHERE t.exchanged = 1"),
	}
}

// appOriginIdentifier and appMCPIdentifier are each of the App's identifiers alone.
func appOriginIdentifier(tb testing.TB) []input.ResourceID {
	tb.Helper()

	return appIdentifiers(tb)[:1]
}

func appMCPIdentifier(tb testing.TB) []input.ResourceID {
	tb.Helper()

	return appIdentifiers(tb)[1:]
}

type exchangeScenario struct {
	name    string
	subject func(exchangeWorld) input.AccessToken
	// resource is what the exchange accepts as the subject's resource.
	resource func(testing.TB) []input.ResourceID
	change   func(*testing.T, exchangeWorld)
	at       time.Time
	want     error
}

func exchangeScenarios(t *testing.T) []exchangeScenario {
	t.Helper()

	same := func(w exchangeWorld) input.AccessToken { return w.userToken }
	agents := func(w exchangeWorld) input.AccessToken { return w.agentToken }
	app, authsu := appIdentifiers, authIdentifiers
	appOrigin, appMCP := appOriginIdentifier, appMCPIdentifier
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
		{"the App's MCP identifier alone is not the subject's", same, appMCP, nil, now, refused},
		{"the App's origin alone is the subject's", same, appOrigin, nil, now, nil},
		{"a token bound to the MCP identifier is a subject by either", same, app, func(_ *testing.T, w exchangeWorld) {
			w.must("UPDATE oauth_access_tokens SET resource = ? WHERE exchanged = 0", oauthMCPResource)
		}, now, nil},
		{"a token that does not exist", nobody, app, nil, now, refused},
	}
}

// TestExchangeOnTheRealSchema holds each refused and accepted subject, and that a
// refusal leaves nothing behind, not the row and not the secret the batch wrote
// first. All conditions are in the write.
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

func (d testDB) holdsWritten(before exchangedCounts, want int) {
	d.t.Helper()

	after := d.exchanged()
	if after.rows-before.rows != want || after.secrets-before.secrets != want {
		d.t.Errorf("wrote %d token rows and %d secrets, want %d of each",
			after.rows-before.rows, after.secrets-before.secrets, want)
	}

	if got := d.count("SELECT count(*) FROM secrets s WHERE s.kind = 'oauth_access' " +
		"AND s.id NOT IN (SELECT id FROM oauth_access_tokens)"); got != 0 {
		d.t.Errorf("%d orphan oauth_access secrets", got)
	}

	if got := d.count("SELECT count(*) FROM oauth_access_tokens WHERE exchanged = 0"); got != 2 {
		d.t.Errorf("%d primary tokens, want the 2 the grants began with", got)
	}

	d.foreignKeysAreClean()
}

// TestExchangedTokenIsNotASubject: an exchanged token is refused as a subject by
// each of two conditions alone (Auth resource; not the primary token).
func TestExchangedTokenIsNotASubject(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	first, err := world.exchange(t, world.userToken, appIdentifiers(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	for name, subjectResource := range map[string][]input.ResourceID{
		"as the app's subject": appIdentifiers(t), "as authsu's own subject": authIdentifiers(t),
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

// TestExchangedTokenAtTheAPIAndIntrospection holds where an exchanged token is
// live: at authsu's API and introspected for the Auth resource only, while the
// grant's own App token is the other way round at introspection.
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

			issued, err := world.exchange(t, subject, appIdentifiers(t), mustAuthResourceID(t), 60, now)
			if err != nil {
				t.Fatal(err)
			}

			world.holdsResolution(t, issued, grant.agent)
			world.holdsAudiences(t, issued, subject, grant.agent)
		})
	}
}

func (d testDB) holdsResolution(t *testing.T, issued input.AccessToken, agent string) {
	t.Helper()

	active, found, err := d.store().ResolveAPIAccessToken(t.Context(), issued, authIdentifiers(t), now)
	if err != nil || !found {
		t.Fatalf("resolve = %+v, %v, %v", active, found, err)
	}

	if active.UserID != sqOwner || active.AgentID != agent || active.Scope != "directory:read org:read" ||
		active.ID != grantIDAt(60+700) || active.SandboxID != "" {
		t.Errorf("resolved %+v, want the grant's user and agent and the exchange's scope", active)
	}

	if agent != "" && active.AgentScopes != `["mcp:read"]` {
		t.Errorf("agent scopes = %q, want the agent's row", active.AgentScopes)
	}

	wantHeldByUser(t, active, agent)
}

// wantHeldByUser holds that a token is held by the user exactly when no agent holds its grant, whatever the exchange
// wrote.
func wantHeldByUser(t *testing.T, active store.ActiveOAuthAccess, agent string) {
	t.Helper()

	if want := agent == ""; active.HeldByUser != want {
		t.Errorf("HeldByUser = %t for agent %q, want %t: the grant's holder decides, not the exchange",
			active.HeldByUser, agent, want)
	}
}

// holdsAudiences holds where each of the grant's two tokens is live: the
// exchanged one for the Auth resource only, the grant's own for the App resource
// only, and both at UserInfo's read.
//
//nolint:cyclop // the case table is the test; splitting it would only scatter the cases
func (d testDB) holdsAudiences(t *testing.T, issued, subject input.AccessToken, agent string) {
	t.Helper()

	for _, want := range []struct {
		what   string
		token  input.AccessToken
		target []input.ResourceID
		active bool
	}{
		{"the exchanged token for the Auth resource", issued, authIdentifiers(t), true},
		{"the exchanged token for the App resource", issued, appIdentifiers(t), false},
		{"the grant's own token for the App resource", subject, appIdentifiers(t), true},
		{"the grant's own token for the Auth resource", subject, authIdentifiers(t), false},
		// Each identifier of the App is the App: the grant's token is for its origin, and
		// asking for either alone finds it only under that identifier.
		{"the grant's own token for the App's origin alone", subject, appIdentifiers(t)[:1], true},
		{"the grant's own token for the App's MCP endpoint alone", subject, appIdentifiers(t)[1:], false},
	} {
		if got := d.introspected(t, want.token, want.target, now); got != want.active {
			t.Errorf("%s: active %t, want %t", want.what, got, want.active)
		}
	}

	read, _, err := d.store().IntrospectAccessToken(t.Context(), issued, authIdentifiers(t), now)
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

func (d testDB) holdsNotForOtherResources(t *testing.T, token input.AccessToken) {
	t.Helper()

	other, err := input.ParseResourceID(audience.DevelopmentAuth, audience.Select("http://localhost:8787"))
	if err != nil {
		t.Fatal(err)
	}

	_, found, err := d.store().ResolveAPIAccessToken(t.Context(), token, []input.ResourceID{other}, now)
	if err != nil || found {
		t.Errorf("an exchanged token resolved for a resource it is not for: %v, %v", found, err)
	}
}

// revocationEnding is a way a grant ends and whether it revokes the secrets of
// its tokens; a bare change of the account's or agent's row does not, and the read
// refuses the tokens all the same.
type revocationEnding struct {
	name           string
	subject        func(exchangeWorld) input.AccessToken
	do             func(*testing.T, exchangeWorld)
	revokesSecrets bool
}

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

			grant := mustIDOf(t, exUserGrant)

			_, err := w.store().RevokeGrant(t.Context(), sqOwner, grant, late, anEvent(store.EventGrantRevoke))
			fatal(t, err)
		}, true},
		{"the user revokes the agent's grant", agent, func(t *testing.T, w exchangeWorld) {
			t.Helper()

			grant := mustIDOf(t, exAgentGrant)

			_, err := w.store().RevokeGrant(t.Context(), sqOwner, grant, late, anEvent(store.EventGrantRevoke))
			fatal(t, err)
		}, true},
		{"the client revokes its refresh token", agent, func(t *testing.T, w exchangeWorld) {
			t.Helper()

			client := mustClientID(t, oauthClient, oauthTable)

			fatal(t, w.store().RevokeRefreshToken(t.Context(), w.agentRefresh, client, late, anEvent(store.EventTokenRevoke)))
		}, true},
		{"the agent is revoked", agent, func(t *testing.T, w exchangeWorld) {
			t.Helper()

			_, err := w.store().RevokeAgent(t.Context(), sqOwner, mustIDOf(t, exAgent), late, anEvent(store.EventAgentRevoke))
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

// TestRevocationReachesExchangedTokens holds that everything that ends a grant
// ends the tokens an exchange issued from it, as the read sees it and, where the
// statements revoke secrets, in the secrets table.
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

			every := append([]input.AccessToken{test.subject(world)}, issued...)

			for _, token := range issued {
				if !world.live(t, token, late) || !world.introspected(t, token, authIdentifiers(t), late) {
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
					world.introspected(t, token, authIdentifiers(t), late.Add(time.Second)) {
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

func (d testDB) holdsExchangedSecretsRevoked() {
	d.t.Helper()

	if got := d.count("SELECT count(*) FROM secrets s JOIN oauth_access_tokens t ON t.id = s.id " +
		"WHERE t.exchanged = 1 AND s.revoked_at IS NULL"); got != 0 {
		d.t.Errorf("%d exchanged tokens' secrets were not revoked", got)
	}
}

func (d testDB) exchangeTwice(t *testing.T, subject input.AccessToken) []input.AccessToken {
	t.Helper()

	issued := make([]input.AccessToken, 0, 2)

	for _, seed := range []byte{60, 61} {
		token, err := d.exchange(t, subject, appIdentifiers(t), mustAuthResourceID(t), seed, now)
		if err != nil {
			t.Fatal(err)
		}

		issued = append(issued, token)
	}

	return issued
}

// TestRevokingOneExchangedTokenIsOnlyIt: revoking an exchanged token ends that
// token and nothing else, and another client's revocation ends nothing.
func TestRevokingOneExchangedTokenIsOnlyIt(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)
	issued := world.exchangeTwice(t, world.agentToken)
	first, second := issued[0], issued[1]

	at := now.Add(2 * time.Second)
	revokedAt := now.Add(time.Second)

	revoke := anEvent(store.EventTokenRevoke)
	trusted := mustClientID(t, oauthTrustedClient, oauthTable)

	err := world.store().RevokeAccessToken(t.Context(), first, trusted, revokedAt, revoke)
	if err != nil || !world.live(t, first, at) {
		t.Fatalf("another client's revocation: %v, live %t", err, world.live(t, first, at))
	}

	other := mustClientID(t, oauthClient, oauthTable)

	err = world.store().RevokeAccessToken(t.Context(), first, other, revokedAt, anEvent(store.EventTokenRevoke))
	if err != nil {
		t.Fatal(err)
	}

	if world.live(t, first, at) {
		t.Error("the revoked exchanged token still resolves")
	}

	if !world.live(t, second, at) || !world.liveAnywhere(t, world.agentToken, at) ||
		!world.introspected(t, world.agentToken, appIdentifiers(t), at) {
		t.Error("revoking one exchanged token ended another token of the grant")
	}

	if got := world.count("SELECT count(*) FROM secrets WHERE id = ? AND revoked_at IS NULL", exAgentGrant); got != 1 {
		t.Error("revoking an exchanged token revoked the grant")
	}
}

// TestRefreshLeavesExchangedTokensOnTheRealSchema: a refresh replaces the grant's
// own token in place and leaves every exchanged token as it was.
func TestRefreshLeavesExchangedTokensOnTheRealSchema(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	issued, err := world.exchange(t, world.agentToken, appIdentifiers(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	before := world.count("SELECT count(*) FROM oauth_access_tokens")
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

	if !world.live(t, issued, at) || !world.introspected(t, issued, authIdentifiers(t), at) {
		t.Error("the refresh ended an exchanged token")
	}

	world.holdsRowsAsTheyWere(before, issued, secretBefore)
}

func (d testDB) holdsRowsAsTheyWere(before int, issued input.AccessToken, secretBefore int) {
	d.t.Helper()

	if got := d.count("SELECT count(*) FROM oauth_access_tokens"); got != before {
		d.t.Errorf("%d access token rows, want the %d there were: a refresh adds and removes none", got, before)
	}

	if got := d.count("SELECT count(*) FROM secrets WHERE hash = ?", issued.Hash()); got != secretBefore {
		d.t.Error("the refresh changed the exchanged token's secret")
	}

	if got := d.count("SELECT count(*) FROM oauth_access_tokens WHERE grant_id = ? AND exchanged = 0",
		exAgentGrant); got != 1 {
		d.t.Errorf("%d primary tokens for the grant, want 1", got)
	}
}

// TestSupersessionReachesExchangedTokens: a new grant's code exchange revokes the
// older grant's tokens of both kinds; a grant of another client is untouched.
func TestSupersessionReachesExchangedTokens(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	issued, err := world.exchange(t, world.agentToken, appIdentifiers(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	untouched, err := world.exchange(t, world.userToken, appIdentifiers(t), mustAuthResourceID(t), 61, now)
	if err != nil {
		t.Fatal(err)
	}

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
		Resources: resourceClasses(t),
		Tokens: store.NewTokens{
			RefreshHash: hashOf(82), RefreshExpiresAt: farFuture, AccessID: grantIDAt(980),
			AccessHash: hashOf(83), AccessExpiresAt: now.Add(15 * time.Minute),
		},
		Audit: anEvent(store.EventCodeExchange),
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

	if got := world.count("SELECT count(*) FROM secrets s JOIN oauth_access_tokens t ON t.id = s.id " +
		"WHERE t.grant_id = '" + exAgentGrant + "' AND s.revoked_at IS NULL"); got != 0 {
		t.Errorf("%d tokens' secrets of the superseded grant are not revoked", got)
	}
}

// consentAndExchange writes an agent's grant of the ordinary client for the resource and
// exchanges its code, in the order of the seed (a later seed's grant id is newer).
func (d testDB) consentAndExchange(t *testing.T, seed byte, resource input.ResourceID) input.AccessToken {
	t.Helper()

	code := mustAuthorizationCode(t, seed+1)
	access, refresh := mustAccessToken(t, seed+2), mustRefreshToken(t, seed+3)

	request := ownedBy(grantRequestOf(t))
	request.ID, request.GrantedFrom, request.CodeHash = grantIDAt(int(seed)+300), hashOf(seed), code.Hash()
	request.RetainUntil = farFuture
	request.Resource = resource

	err := d.store().CreateAgentGrant(t.Context(),
		store.AgentGrant{GrantRequest: request, AgentID: exAgent, NewAgent: nil})
	if err != nil {
		t.Fatalf("create the grant for %s: %v", resource, err)
	}

	_, err = d.store().ExchangeCode(t.Context(), store.CodeExchange{
		Code: code, ClientID: request.ClientID, RedirectURI: request.RedirectURI,
		Verifier: mustVerifier(t, strings.Repeat("a", 43)), Resource: &resource, CodeLifetime: time.Minute,
		Resources: resourceClasses(t),
		Tokens: store.NewTokens{
			RefreshHash: refresh.Hash(), RefreshExpiresAt: farFuture, AccessID: grantIDAt(int(seed) + 400),
			AccessHash: access.Hash(), AccessExpiresAt: farFuture,
		},
		Audit: anEvent(store.EventCodeExchange),
	}, now.Add(time.Second))
	if err != nil {
		t.Fatalf("exchange the grant for %s: %v", resource, err)
	}

	return access
}

// TestSupersessionTreatsTheAppsIdentifiersAsOneResource: a user has one live grant per client
// and resource, and the App's origin and its MCP endpoint are one resource, so a newer grant
// for either ends an older one for either, and neither ends a grant for Auth.
func TestSupersessionTreatsTheAppsIdentifiersAsOneResource(t *testing.T) {
	t.Parallel()

	app, mcp, authsu := mustResourceID(t), mustMCPResourceID(t), mustAuthResourceID(t)

	tests := []struct {
		name         string
		older, newer input.ResourceID
		olderLive    bool
	}{
		{"the origin after the origin", app, app, false},
		{"the MCP endpoint after the MCP endpoint", mcp, mcp, false},
		{"the origin after the MCP endpoint", mcp, app, false},
		{"the MCP endpoint after the origin", app, mcp, false},
		{"Auth after the origin", app, authsu, true},
		{"Auth after the MCP endpoint", mcp, authsu, true},
		{"the origin after Auth", authsu, app, true},
		{"the MCP endpoint after Auth", authsu, mcp, true},
		{"Auth after Auth", authsu, authsu, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()

			older := db.consentAndExchange(t, 100, tt.older)
			newer := db.consentAndExchange(t, 110, tt.newer)

			at := now.Add(time.Minute)

			if got := db.liveAnywhere(t, older, at); got != tt.olderLive {
				t.Errorf("the older grant's token live = %v, want %v", got, tt.olderLive)
			}

			if !db.liveAnywhere(t, newer, at) {
				t.Error("the newer grant's token is not live")
			}
		})
	}
}

// TestDeletingAGrantDeletesItsExchangedTokens: the grant's delete trigger takes
// the exchanged tokens' secrets with it.
func TestDeletingAGrantDeletesItsExchangedTokens(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	_, err := world.exchange(t, world.agentToken, appIdentifiers(t), mustAuthResourceID(t), 60, now)
	if err != nil {
		t.Fatal(err)
	}

	world.must("DELETE FROM secrets WHERE id = ?", exAgentGrant)

	if got := world.count("SELECT count(*) FROM oauth_access_tokens WHERE grant_id = ?", exAgentGrant); got != 0 {
		t.Errorf("%d tokens of a deleted grant remain", got)
	}

	if got := world.count("SELECT count(*) FROM secrets WHERE id = ?", grantIDAt(60+700)); got != 0 {
		t.Error("an exchanged token's secret outlived its grant")
	}

	world.foreignKeysAreClean()
}

func firstAuthIdentifier(tb testing.TB) []input.ResourceID {
	tb.Helper()

	return authIdentifiers(tb)[:1]
}

func lastAuthIdentifier(tb testing.TB) []input.ResourceID {
	tb.Helper()

	return authIdentifiers(tb)[1:]
}

func noIdentifiers(testing.TB) []input.ResourceID { return nil }

// TestResolveAPIAccessTokenByEitherAuthIdentifier holds, on the real schema, that a token bound to
// either identifier of the Auth resource is a credential at the API, that the read names the
// identifiers it is given and no others, and that the App's token is not one.
func TestResolveAPIAccessTokenByEitherAuthIdentifier(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		resource string
		asked    func(testing.TB) []input.ResourceID
		want     bool
	}{
		{"bound to the origin", oauthAuthResource, authIdentifiers, true},
		{"bound to the MCP endpoint", oauthAuthMCP, authIdentifiers, true},
		{"bound to the MCP endpoint, asked for the origin alone", oauthAuthMCP, firstAuthIdentifier, false},
		{"bound to the origin, asked for the MCP endpoint alone", oauthAuthResource, lastAuthIdentifier, false},
		{"bound to the App's MCP endpoint", oauthMCPResource, authIdentifiers, false},
		{"bound to the App's origin", oauthAppResource, authIdentifiers, false},
		{"asked for nothing", oauthAuthResource, noIdentifiers, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			world := newExchangeWorld(t)

			issued, err := world.exchange(t, world.userToken, appIdentifiers(t), mustAuthResourceID(t), 60, now)
			if err != nil {
				t.Fatal(err)
			}

			world.must("UPDATE oauth_access_tokens SET resource = ? WHERE exchanged = 1", tt.resource)

			_, found, err := world.store().ResolveAPIAccessToken(t.Context(), issued, tt.asked(t), now)
			if err != nil || found != tt.want {
				t.Errorf("found = %v, %v; want %v", found, err, tt.want)
			}
		})
	}
}

// TestUserInfoReadsOnTheRealSchema holds what UserInfo's two reads find: any
// resource at ResolveAccessToken, only the Auth resource's at
// ResolveAPIAccessToken.
//
//nolint:cyclop // the case table is the test; splitting it would only scatter the cases
func TestUserInfoReadsOnTheRealSchema(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)
	world.must("UPDATE users SET name = ?, email = ? WHERE id = ?", "Ada", "ada@example.com", sqOwner)

	issued, err := world.exchange(t, world.agentToken, appIdentifiers(t), mustAuthResourceID(t), 60, now)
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

			wantHeldByUser(t, everything, tt.agent)

			if everything.UserID != sqOwner || everything.AgentID != tt.agent || everything.OrgID != sqOrg ||
				everything.Role != "member" || everything.Scope != tt.wantScope {
				t.Errorf("ResolveAccessToken = %+v, want the user, agent %q, org %s and scope %q",
					everything, tt.agent, sqOrg, tt.wantScope)
			}

			api, atAPI, err := world.store().ResolveAPIAccessToken(t.Context(), tt.token, authIdentifiers(t), now)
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

type userInfoLivenessCase struct {
	name   string
	token  func(exchangeWorld) input.AccessToken
	change func(exchangeWorld)
	at     time.Time
	want   bool
}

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
		// An agent's revoked_at is not compared with the time (agentLiveOrAbsent).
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

// TestResolveAccessTokenLivenessOnTheRealSchema: UserInfo's read honours every
// ending of a token and reads a dead one as absent, so UserInfo is no oracle.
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

func TestUserIdentityOnTheRealSchema(t *testing.T) {
	t.Parallel()

	want := store.Identity{Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier"}

	tests := []struct {
		name   string
		change func(testDB)
		user   string
		want   store.Identity
		found  bool
	}{
		{"an active account", func(d testDB) {
			d.must("UPDATE users SET name = ?, email = ?, picture = ? WHERE id = ?",
				want.Name, want.Email, want.Picture, sqOwner)
		}, sqOwner, want, true},
		{"the default identity", func(testDB) {}, sqOwner, store.Identity{}, true},
		{"a revoked account", func(d testDB) { d.revokeAccount() }, sqOwner, store.Identity{}, false},
		{"an account that does not exist", func(testDB) {}, sqOther, store.Identity{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d := openDB(t, "")
			d.seedWorld()
			tt.change(d)

			got, found, err := d.store().UserIdentity(t.Context(), tt.user)
			if err != nil || found != tt.found || got != tt.want {
				t.Errorf("UserIdentity = %+v, %v, %v; want %+v, %v", got, found, err, tt.want, tt.found)
			}
		})
	}
}

// TestIntrospectedAgentAndItsListAreNullTogether pins what oauth.effectiveScope
// relies on: the agent id and the agent's list are both empty for a user-held
// grant and both set for an agent's, never one without the other.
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
		{name: "a grant an agent holds", wantAgent: true, wantList: `["mcp:read"]`},
		{name: "an agent of an empty list", agentList: `[]`, wantAgent: true, wantList: `[]`},
		{name: "an agent of an array with unknown names",
			agentList: `["unknown:scope"]`, wantAgent: true, wantList: `["unknown:scope"]`},
		{name: "an agent of an array with non-string items", agentList: `[123]`, wantAgent: true, wantList: `[123]`},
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

			got, found, err := world.store().IntrospectAccessToken(t.Context(), token, appIdentifiers(t), now)
			if err != nil || !found {
				t.Fatalf("introspect = %v, %v, want a live token", found, err)
			}

			hasAgent, hasList := got.AgentID != "", got.AgentScopes != ""

			if hasAgent != test.wantAgent || got.AgentScopes != test.wantList {
				t.Errorf("agent id %q and list %q, want an agent: %t and list %q",
					got.AgentID, got.AgentScopes, test.wantAgent, test.wantList)
			}

			// "" is never the list of an agent: the empty list is "[]".
			if test.user == hasAgent || test.user == hasList {
				t.Errorf("agent id present %t and list present %t for a user's grant: %t", hasAgent, hasList, test.user)
			}
		})
	}
}

// TestIntrospectedAppScopesAreTheAgentsRowNow: the app scopes are the agent's row
// as read now, however the text came to be; the lenient reading
// (audience.ReadAppScopes) turns damage into the empty list.
func TestIntrospectedAppScopesAreTheAgentsRowNow(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		list  string // the stored text; ignored for a user's grant
		user  bool
		want  []string
		agent bool
	}{
		{name: "every app scope", list: `["pages:read","pages:write","pages:share","pages:policy","mcp:read","mcp:write"]`,
			want: []string{"pages:read", "pages:write", "pages:share", "pages:policy", "mcp:read", "mcp:write"}, agent: true},
		{name: "some", list: `["mcp:write","pages:read"]`, want: []string{"pages:read", "mcp:write"}, agent: true},
		{name: "none", list: `[]`, want: nil, agent: true},
		{name: "non-string items in the array", list: `[1,true,null]`, want: nil, agent: true},
		{name: "names the app does not own", list: `["agent:read","nope","pages:read"]`,
			want: []string{"pages:read"}, agent: true},
		{name: "a repeated name", list: `["pages:read","pages:read"]`, want: []string{"pages:read"}, agent: true},
		{name: "a grant the user holds", user: true, want: nil, agent: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			world := newExchangeWorld(t)
			if !test.user {
				world.must("UPDATE agents SET app_scopes = ? WHERE id = ?", test.list, grantAgent)
			}

			token := world.agentToken
			if test.user {
				token = world.userToken
			}

			got, found, err := world.store().IntrospectAccessToken(t.Context(), token, appIdentifiers(t), now)
			if err != nil || !found {
				t.Fatalf("introspect = %v, %v, want a live token", found, err)
			}

			if (got.AgentID != "") != test.agent || !slices.Equal(got.AgentAppScopes.Claim(), orEmpty(test.want)) {
				t.Errorf("agent %q, app scopes %v; want an agent: %t and app scopes %v",
					got.AgentID, got.AgentAppScopes.Claim(), test.agent, test.want)
			}
		})
	}
}

func orEmpty(names []string) []string {
	if names == nil {
		return []string{}
	}

	return names
}

// TestIntrospectedAppScopesAreReadLive: the next introspection reads the list the
// row holds at that moment, narrowing and widening alike.
func TestIntrospectedAppScopesAreReadLive(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)
	owner := mustIDOf(t, grantAgent)

	steps := []struct {
		patch []string
		want  []string
	}{
		{[]string{"pages:read", "pages:write", "mcp:read"}, []string{"pages:read", "pages:write", "mcp:read"}},
		{[]string{"mcp:read"}, []string{"mcp:read"}},
		{[]string{}, []string{}},
		{[]string{"pages:share", "mcp:write"}, []string{"pages:share", "mcp:write"}},
	}

	for i, step := range steps {
		list := appScopesNamed(step.patch...)

		_, err := world.store().PatchAgent(
			t.Context(), sqOwner, owner, store.AgentPatch{AppScopes: &list, MaxLabels: 20}, now,
			anEvent(store.EventAgentUpdate))
		if err != nil {
			t.Fatalf("step %d: PatchAgent: %v", i, err)
		}

		got, found, err := world.store().IntrospectAccessToken(t.Context(), world.agentToken, appIdentifiers(t), now)
		if err != nil || !found {
			t.Fatalf("step %d: introspect = %v, %v, want a live token", i, found, err)
		}

		if !slices.Equal(got.AgentAppScopes.Claim(), step.want) {
			t.Errorf("step %d: app scopes %v after the patch, want %v", i, got.AgentAppScopes.Claim(), step.want)
		}
	}
}

// TestRoleAndOrgAdminOnTheRealSchema: introspection, UserInfo resolution, and
// code exchange read users.role and org_admins for the user's own organization
// only, so administering a sandbox never grants org:admin.
func TestRoleAndOrgAdminOnTheRealSchema(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		role     string
		stdAdmin bool
		sandbox  bool
	}{
		{name: "ordinary member", role: "member"},
		{name: "sandbox admin only", role: "member", sandbox: true},
		{name: "standard org admin", role: "member", stdAdmin: true},
		{name: "platform admin only", role: "admin"},
		{name: "platform and standard org admin", role: "admin", stdAdmin: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			world := newRoleWorld(t, test.role, test.stdAdmin, test.sandbox)
			checkRoleAndOrgAdminReads(t, world, test.role, test.stdAdmin)
		})
	}
}

func newRoleWorld(t *testing.T, role string, stdAdmin, sandbox bool) exchangeWorld {
	t.Helper()

	world := newExchangeWorld(t)
	world.must("UPDATE users SET role = ? WHERE id = ?", role, sqOwner)

	if sandbox {
		world.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) "+
			"VALUES (?, 'sandbox', 's', ?, ?, ?)", exSandbox, sqOwner, farFuture.Unix(), now.Unix())
		world.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)",
			exSandbox, sqOwner, now.Unix())
	}

	if stdAdmin {
		world.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)",
			sqOrg, sqOwner, now.Unix())
	}

	return world
}

func checkRoleAndOrgAdminReads(t *testing.T, world exchangeWorld, wantRole string, wantOrgAdmin bool) {
	t.Helper()

	assertRole := func(op, role string, orgAdmin bool) {
		t.Helper()

		if role != wantRole || orgAdmin != wantOrgAdmin {
			t.Errorf("%s role/orgAdmin = %q/%t, want %q/%t", op, role, orgAdmin, wantRole, wantOrgAdmin)
		}
	}

	intro, found, err := world.store().IntrospectAccessToken(t.Context(), world.agentToken, appIdentifiers(t), now)
	if err != nil || !found {
		t.Fatalf("IntrospectAccessToken = %v, %v", found, err)
	}

	assertRole("IntrospectAccessToken", intro.Role, intro.OrgAdmin)

	resolved, found, err := world.store().ResolveAccessToken(t.Context(), world.agentToken, now)
	if err != nil || !found {
		t.Fatalf("ResolveAccessToken = %v, %v", found, err)
	}

	assertRole("ResolveAccessToken", resolved.Role, resolved.OrgAdmin)

	exchanged, err := world.store().Refresh(t.Context(), store.RefreshExchange{
		Token: world.userRefresh, ClientID: mustClientID(t, oauthTrustedClient, oauthTable),
		Tokens: store.NewTokens{
			RefreshHash: hashOf(91), RefreshExpiresAt: farFuture,
			AccessID: grantIDAt(991), AccessHash: hashOf(92), AccessExpiresAt: now.Add(15 * time.Minute),
		},
	}, now)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	assertRole("Refresh", exchanged.Role, exchanged.OrgAdmin)

	got := exchangeFreshCode(t, world)
	assertRole("ExchangeCode", got.Role, got.OrgAdmin)
}

func exchangeFreshCode(t *testing.T, world exchangeWorld) store.Exchanged {
	t.Helper()

	code := mustAuthorizationCode(t, 93)
	req := ownedBy(grantRequestOf(t))
	req.ID, req.GrantedFrom, req.CodeHash = grantIDAt(992), hashOf(90), code.Hash()
	req.RetainUntil = farFuture
	req.ClientID = mustClientID(t, oauthClient, oauthTable)

	err := world.store().CreateAgentGrant(t.Context(), store.AgentGrant{GrantRequest: req, AgentID: exAgent})
	if err != nil {
		t.Fatalf("CreateAgentGrant: %v", err)
	}

	got, err := world.store().ExchangeCode(t.Context(), store.CodeExchange{
		Code: code, ClientID: req.ClientID, RedirectURI: req.RedirectURI,
		Verifier: mustVerifier(t, strings.Repeat("a", 43)), Resource: nil, CodeLifetime: time.Minute,
		Resources: resourceClasses(t),
		Tokens: store.NewTokens{
			RefreshHash: hashOf(94), RefreshExpiresAt: farFuture,
			AccessID: grantIDAt(993), AccessHash: hashOf(95), AccessExpiresAt: now.Add(15 * time.Minute),
		},
		Audit: anEvent(store.EventCodeExchange),
	}, now)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	return got
}
