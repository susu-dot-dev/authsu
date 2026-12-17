//go:build e2e

package e2e_test

// This file is the only one that may open the Worker's database (enforced by
// TestDatabaseIsOnlyOpenedHere), to prepare and read back state; behaviour under
// test always goes to the Worker over HTTP.
//
// Writes must happen only while the Worker is idle: workerd's own connection
// does not wait on SQLite's lock, so a concurrent seed can fail a request with
// SQLITE_BUSY. Reads are always safe (WAL mode).

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	_ "modernc.org/sqlite" // pure Go: no cgo, never linked into the Worker
)

var (
	dbOnce sync.Once //nolint:gochecknoglobals // one connection pool for the whole run
	dbPool *sql.DB   //nolint:gochecknoglobals // see dbOnce
	errDB  error     //nolint:gochecknoglobals // see dbOnce
)

func database(t *testing.T) *sql.DB {
	t.Helper()

	dbOnce.Do(func() {
		var file string

		file, errDB = d1File(filepath.Join(target.root, target.state))
		if errDB != nil {
			return
		}

		// D1 enforces foreign keys, so seeds must too.
		dsn := "file:" + file + "?_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)"

		dbPool, errDB = sql.Open("sqlite", dsn)
	})

	if errDB != nil {
		t.Fatalf("open the Worker's database: %v", errDB)
	}

	return dbPool
}

func d1File(state string) (string, error) {
	files, err := filepath.Glob(filepath.Join(state, "v3", "d1", "miniflare-D1DatabaseObject", "*.sqlite"))
	if err != nil {
		return "", fmt.Errorf("glob: %w", err)
	}

	var found []string

	for _, file := range files {
		if filepath.Base(file) != "metadata.sqlite" {
			found = append(found, file)
		}
	}

	if len(found) != 1 {
		return "", fmt.Errorf("want exactly one D1 file under %s, found %v: %w", state, found, os.ErrNotExist)
	}

	return found[0], nil
}

// racing counts the races whose requests are in flight: orgRelease holds it above zero from the moment it releases
// them until every one has answered.
var racing atomic.Int64 //nolint:gochecknoglobals // one run-wide count, written by orgRelease and read by every seed

// requireWorkerIdle fails the test if a race is in flight. The Worker's connection does not wait on SQLite's lock, so
// a write made here while it is serving a request can fail that request with SQLITE_BUSY: a 503 that depends on
// timing and says nothing about the Worker. Failing here instead names the write that broke the rule. The fix is to
// do it before the race is released (see prepareApprovers).
//
// It reports with Errorf and lets the write go on: this runs on the goroutine of a racing request, where Fatalf would
// end only that goroutine and leave its reply empty.
func requireWorkerIdle(t *testing.T, what string) {
	t.Helper()

	if racing.Load() > 0 {
		t.Errorf("%s writes the Worker's database while racing requests are in flight, which can fail one of them "+
			"with SQLITE_BUSY: do it before the race is released (prepareApprovers)", what)
	}
}

func seed(t *testing.T, query string, args ...any) {
	t.Helper()

	requireWorkerIdle(t, "seed "+query)

	_, err := database(t).ExecContext(t.Context(), query, args...)
	if err != nil {
		t.Fatalf("seed %q: %v", query, err)
	}
}

type statement struct {
	query string
	args  []any
}

func sqlStmt(query string, args ...any) statement { return statement{query: query, args: args} }

// seedAll runs the statements in one transaction. An account and its
// organization hold each other through a deferred key checked at commit, so
// they must be written or deleted together.
func seedAll(t *testing.T, statements ...statement) {
	t.Helper()

	err := inTx(t, statements...)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
}

// inTx returns the error of the first failing statement or of the commit, where
// the deferred foreign key is checked.
func inTx(t *testing.T, statements ...statement) error {
	t.Helper()

	requireWorkerIdle(t, "a transaction")

	tx, err := database(t).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}

	defer func() { _ = tx.Rollback() }()

	for _, s := range statements {
		_, err = tx.ExecContext(t.Context(), s.query, s.args...)
		if err != nil {
			return fmt.Errorf("exec %q: %w", s.query, err)
		}
	}

	err = tx.Commit()
	if err != nil {
		return fmt.Errorf("commit: %w", err)
	}

	return nil
}

// deleteAccount deletes an account with the organization it created; whatever
// else points at the account must already be gone.
func deleteAccount(t *testing.T, id string) {
	t.Helper()

	seedAll(t,
		sqlStmt("DELETE FROM invitation_orgs WHERE org_id IN (SELECT id FROM orgs WHERE created_by = ?)", id),
		sqlStmt("DELETE FROM org_admins WHERE org_id IN (SELECT id FROM orgs WHERE created_by = ?)", id),
		sqlStmt("DELETE FROM orgs WHERE created_by = ?", id),
		sqlStmt("DELETE FROM users WHERE id = ?", id))
}

// seedAccount inserts an account (query is an INSERT INTO users, args starting
// with its id) and its own organization, which shares the account's id. Unlike
// registration it adds no administrator row. A test of route ids that must tell
// the two apart uses seedAccountIn.
func seedAccount(t *testing.T, query string, args ...any) {
	t.Helper()

	if len(args) == 0 {
		t.Fatalf("seedAccount wants an INSERT INTO users (...) VALUES (...) with its id first: %q", query)
	}

	seedAccountIn(t, fmt.Sprint(args[0]), query, args...)
}

// seedAccountIn is seedAccount with a chosen organization id.
func seedAccountIn(t *testing.T, org, query string, args ...any) {
	t.Helper()

	const prefix, values = "INSERT INTO users (", ") VALUES ("

	if !strings.HasPrefix(query, prefix) || strings.Count(query, values) != 1 || len(args) == 0 {
		t.Fatalf("seedAccount wants an INSERT INTO users (...) VALUES (...) with its id first: %q", query)
	}

	query = prefix + "org_id, " + strings.TrimPrefix(query, prefix)
	query = strings.Replace(query, values, values+"?, ", 1)
	args = append([]any{org}, args...)

	tx, err := database(t).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}

	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(t.Context(), query, args...)
	if err != nil {
		t.Fatalf("seed %q: %v", query, err)
	}

	_, err = tx.ExecContext(t.Context(),
		"INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'seeded', ?, strftime('%s','now'))",
		org, args[1])
	if err != nil {
		t.Fatalf("seed the organization of %v: %v", args[1], err)
	}

	err = tx.Commit()
	if err != nil {
		t.Fatalf("seed %q: commit: %v", query, err)
	}
}

func scalar(t *testing.T, query string, args ...any) string {
	t.Helper()

	var out sql.NullString

	err := database(t).QueryRowContext(t.Context(), query, args...).Scan(&out)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("query %q: %v", query, err)
	}

	return out.String
}

// planOf returns the detail lines of the query plan, binding all n placeholders to NULL.
func planOf(t *testing.T, query string, n int) []string {
	t.Helper()

	args := make([]any, n)

	rows, err := database(t).QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("explain %q: %v", query, err)
	}

	defer func() { _ = rows.Close() }()

	var out []string

	for rows.Next() {
		var id, parent, unused int

		var detail string

		err = rows.Scan(&id, &parent, &unused, &detail)
		if err != nil {
			t.Fatalf("scan the plan of %q: %v", query, err)
		}

		out = append(out, detail)
	}

	err = rows.Err()
	if err != nil {
		t.Fatalf("explain %q: %v", query, err)
	}

	return out
}

func count(t *testing.T, from string, args ...any) string {
	t.Helper()

	return scalar(t, "SELECT count(*) FROM "+from, args...)
}

func expectCount(t *testing.T, from, want string, args ...any) {
	t.Helper()

	if got := count(t, from, args...); got != want {
		t.Errorf("count of %s = %s, want %s", from, got, want)
	}
}

// refused reports whether the database refuses the statement, which always runs
// in a rolled-back transaction. Deferred foreign keys are only checked at
// commit, so their violations are read before the rollback.
func refused(t *testing.T, query string, args ...any) bool {
	t.Helper()

	tx, err := database(t).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}

	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(t.Context(), query, args...)
	if err != nil {
		return true
	}

	violations, err := tx.QueryContext(t.Context(), "PRAGMA foreign_key_check")
	if err != nil {
		t.Fatalf("foreign_key_check: %v", err)
	}

	defer func() { _ = violations.Close() }()

	found := violations.Next()

	err = violations.Err()
	if err != nil {
		t.Fatalf("foreign_key_check: %v", err)
	}

	return found
}

const (
	tableAgents      = "agents"
	tableLabels      = "agent_labels"
	tableCredentials = "credentials"
	tableKeys        = "api_keys"
	tableSessions    = "sessions"
	tableSecrets     = "secrets"
	tableAudit       = "audit_events"
	tableApprovals   = "approvals"
	tableUsers       = "users"
	tableInvitations = "invitations"

	tableOAuthGrants = "oauth_grants_v4"
	tableOAuthAccess = "oauth_access_tokens_v4"

	tableOrgs      = "orgs"
	tableOrgAdmins = "org_admins"
	tableInvOrgs   = "invitation_orgs"
	tablePictures  = "pictures"

	tableSCIMSync      = "scim_sync"
	tableSCIMReceivers = "scim_receivers"
)

// tables lists every table a test may leave rows in, in an order where no
// foreign key blocks a delete (users before invitations: no ON DELETE action;
// users and agents before pictures: picture_id has none either).
func tables() []string {
	return []string{
		tableSCIMSync, tableSCIMReceivers, tableApprovals, tableOAuthAccess, tableOAuthGrants, tableKeys, tableLabels,
		tableAgents, tableSessions, tableCredentials, tableInvOrgs, tableOrgAdmins, tableOrgs, tableUsers, tablePictures,
		tableInvitations, tableSecrets, tableAudit,
	}
}

// reset empties every table in one transaction, so each test starts from a fresh
// deployment.
func reset(t *testing.T) {
	t.Helper()

	// Recovery invitations name accounts and no account came from them, so they go before the accounts.
	statements := make([]statement, 0, len(tables())+1)
	statements = append(statements, sqlStmt("DELETE FROM invitations WHERE target_user_id IS NOT NULL"))

	for _, table := range tables() {
		statements = append(statements, sqlStmt("DELETE FROM "+table))
	}

	seedAll(t, statements...)
	forgetLogins()
}

// deleteAccounts deletes every account and organization; their credentials and
// sessions must already be gone. Recovery invitations name accounts, so they go first.
func deleteAccounts(t *testing.T) {
	t.Helper()

	seedAll(t, sqlStmt("DELETE FROM invitations WHERE target_user_id IS NOT NULL"),
		sqlStmt("DELETE FROM invitation_orgs"), sqlStmt("DELETE FROM org_admins"), sqlStmt("DELETE FROM orgs"),
		sqlStmt("DELETE FROM users"))
}

func firstRow(t *testing.T, query string, args ...any) ([]string, bool) {
	t.Helper()

	rows, err := database(t).QueryContext(t.Context(), query, args...)
	if err != nil {
		t.Fatalf("query %q: %v", query, err)
	}

	defer func() { _ = rows.Close() }()

	columns, err := rows.Columns()
	if err != nil {
		t.Fatalf("columns of %q: %v", query, err)
	}

	if !rows.Next() {
		err = rows.Err()
		if err != nil {
			t.Fatalf("query %q: %v", query, err)
		}

		return nil, false
	}

	cells := make([]sql.NullString, len(columns))
	targets := make([]any, len(columns))

	for i := range cells {
		targets[i] = &cells[i]
	}

	err = rows.Scan(targets...)
	if err != nil {
		t.Fatalf("scan %q: %v", query, err)
	}

	out := make([]string, len(cells))
	for i, cell := range cells {
		out[i] = cell.String
	}

	return out, true
}

// columnsHolding returns "table.column" for every column, in every table in
// sqlite_master, holding any needle as text or bytes.
func columnsHolding(t *testing.T, needles ...string) []string {
	t.Helper()

	names := rowsOf(t,
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name")
	found := make([]string, 0, len(names))

	for _, name := range names {
		found = append(found, columnsHoldingIn(t, name, needles)...)
	}

	return found
}

func columnsHoldingIn(t *testing.T, table string, needles []string) []string {
	t.Helper()

	columns := rowsOf(t, "SELECT name FROM pragma_table_info(?) ORDER BY cid", table)

	quoted := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = `"` + column + `"`
	}

	rows, err := database(t).QueryContext(t.Context(), "SELECT "+strings.Join(quoted, ", ")+` FROM "`+table+`"`)
	if err != nil {
		t.Fatalf("read %s: %v", table, err)
	}

	defer func() { _ = rows.Close() }()

	seen := map[string]bool{}

	for rows.Next() {
		cells := make([]any, len(columns))
		targets := make([]any, len(columns))

		for i := range cells {
			targets[i] = &cells[i]
		}

		err = rows.Scan(targets...)
		if err != nil {
			t.Fatalf("scan %s: %v", table, err)
		}

		for i, cell := range cells {
			if cellHolds(cell, needles) {
				seen[table+"."+columns[i]] = true
			}
		}
	}

	err = rows.Err()
	if err != nil {
		t.Fatalf("read %s: %v", table, err)
	}

	found := make([]string, 0, len(seen))
	for name := range seen {
		found = append(found, name)
	}

	sort.Strings(found)

	return found
}

func cellHolds(cell any, needles []string) bool {
	var data []byte

	switch value := cell.(type) {
	case string:
		data = []byte(value)
	case []byte:
		data = value
	default:
		return false
	}

	for _, needle := range needles {
		if needle != "" && bytes.Contains(data, []byte(needle)) {
			return true
		}
	}

	return false
}

func rowsOf(t *testing.T, query string, args ...any) []string {
	t.Helper()

	rows, err := database(t).QueryContext(t.Context(), query, args...)
	if err != nil {
		t.Fatalf("query %q: %v", query, err)
	}

	defer func() { _ = rows.Close() }()

	var out []string

	for rows.Next() {
		var cell sql.NullString

		err = rows.Scan(&cell)
		if err != nil {
			t.Fatalf("scan %q: %v", query, err)
		}

		out = append(out, cell.String)
	}

	err = rows.Err()
	if err != nil {
		t.Fatalf("query %q: %v", query, err)
	}

	return out
}
