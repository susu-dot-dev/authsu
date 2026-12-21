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
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sqlite "modernc.org/sqlite" // pure Go: no cgo, never linked into the Worker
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
		dsn := "file:" + file + "?_txlock=immediate" +
			"&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)"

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

func snapshotSeededMarkers(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "CREATE TEMP TABLE IF NOT EXISTS seed_pending "+
		"(subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, "+
		"PRIMARY KEY (subject_kind, subject_id)) WITHOUT ROWID")
	if err != nil {
		return fmt.Errorf("create seed marker snapshot: %w", err)
	}

	_, err = tx.ExecContext(ctx, "DELETE FROM seed_pending")
	if err != nil {
		return fmt.Errorf("clear seed marker snapshot: %w", err)
	}

	_, err = tx.ExecContext(ctx, "INSERT INTO seed_pending SELECT subject_kind, subject_id FROM profile_pending")
	if err != nil {
		return fmt.Errorf("snapshot seed markers: %w", err)
	}

	return nil
}

// A seed can replace an existing marker; retain its new marker so a stale acknowledgement cannot erase the subject.
func clearSeededMarkers(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM profile_pending WHERE NOT EXISTS "+
		"(SELECT 1 FROM seed_pending WHERE seed_pending.subject_kind = profile_pending.subject_kind "+
		"AND seed_pending.subject_id = profile_pending.subject_id)")
	if err != nil {
		return fmt.Errorf("clear seeded markers: %w", err)
	}

	return nil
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
	awaitDelivery(t)

	err := inSeedTx(t, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), query, args...)
		if err != nil {
			return fmt.Errorf("seed %q: %w", query, err)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("%v", err)
	}
}

// inSeedTx removes only fixture-created subjects from the outbox before committing.
func inSeedTx(t *testing.T, fn func(tx *sql.Tx) error) error {
	t.Helper()

	return inTxKeeping(t, true, fn)
}

// seedRaw is seed that leaves the markers its writes raise pending, as a write of a request would: the tests of what
// is marked, and of what the Worker then sends, read them back.
func seedRaw(t *testing.T, query string, args ...any) {
	t.Helper()

	requireWorkerIdle(t, "seedRaw "+query)
	awaitDelivery(t)

	err := inTxKeeping(t, false, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), query, args...)
		if err != nil {
			return fmt.Errorf("seed %q: %w", query, err)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("%v", err)
	}
}

// inTxKeeping runs fn in a transaction; clear says whether the markers it raises are cleared before the commit.
func inTxKeeping(t *testing.T, clearMarkers bool, fn func(tx *sql.Tx) error) error {
	t.Helper()

	return inTxOn(t, database(t), clearMarkers, fn)
}

func inTxOn(t *testing.T, db *sql.DB, clearMarkers bool, fn func(tx *sql.Tx) error) error {
	t.Helper()

	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin transaction: %v", err)
	}

	defer func() {
		err := tx.Rollback()
		if err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Errorf("rollback transaction: %v", err)
		}
	}()

	if clearMarkers {
		err = snapshotSeededMarkers(t.Context(), tx)
		if err != nil {
			t.Fatalf("prepare transaction: %v", err)
		}
	}

	err = fn(tx)
	if err != nil {
		return err
	}

	if clearMarkers {
		err = clearSeededMarkers(t.Context(), tx)
		if err != nil {
			t.Fatalf("clean up transaction: %v", err)
		}
	}

	err = tx.Commit()
	if err != nil {
		return fmt.Errorf("commit: %w", err)
	}

	return nil
}

const (
	deliveryTimeout  = 30 * time.Second
	deliveryInterval = 5 * time.Millisecond
	// An empty outbox is not a waitUntil completion signal; this quiet window only reduces local seed races.
	deliveryQuiet = 4
	// A failed conditional clear or bounded cascade drain can leave markers pending until the next scheduled pass.
	deliveryTick = 100 * time.Millisecond
)

// The request counter avoids repeated waits when no new write was sent; it cannot prove background work has finished.
var (
	writeRequests atomic.Int64 //nolint:gochecknoglobals // one run-wide count, bumped by every sender
	settledAt     atomic.Int64 //nolint:gochecknoglobals // the count the last completed awaitDelivery saw
)

// countWrite records a request about to be sent. It is a no-op for the methods that start no pass.
func countWrite(method string) {
	switch method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		return
	}

	writeRequests.Add(1)
}

// awaitDelivery waits for markers to clear, invoking cron for retry; it is not a waitUntil completion barrier.
func awaitDelivery(t *testing.T) {
	t.Helper()

	seen := writeRequests.Load()
	if seen == settledAt.Load() {
		return
	}

	pollOutbox(t)
	settledAt.Store(seen)
}

// pollOutbox returns once no marker has been pending for deliveryQuiet reads, running the schedule for a marker
// that stays pending, and fails the test at deliveryTimeout.
func pollOutbox(t *testing.T) {
	t.Helper()

	deadline := time.Now().Add(deliveryTimeout)
	pendingSince := time.Time{}
	quiet := 0

	for quiet < deliveryQuiet {
		var pending int64

		err := database(t).QueryRowContext(t.Context(),
			"SELECT count(*) FROM profile_pending").Scan(&pending)
		if err != nil {
			t.Fatalf("read the outbox: %v", err)
		}

		switch {
		case pending == 0:
			quiet++
			pendingSince = time.Time{}
		case pendingSince.IsZero():
			quiet, pendingSince = 0, time.Now()
		case time.Since(pendingSince) > deliveryTick:
			quiet, pendingSince = 0, time.Now()

			runSchedule(t)
		default:
			quiet = 0
		}

		if time.Now().After(deadline) {
			t.Fatalf("%d profile markers are still pending after %s", pending, deliveryTimeout)
		}

		time.Sleep(deliveryInterval)
	}
}

// awaitCleared waits for one subject without invoking cron. A prior delayed callback can also clear the marker.
func awaitCleared(t *testing.T, kind, id string) {
	t.Helper()

	deadline := time.Now().Add(deliveryTimeout)

	for {
		var pending int64

		err := database(t).QueryRowContext(t.Context(),
			"SELECT count(*) FROM profile_pending WHERE subject_kind = ? AND subject_id = ?", kind, id).Scan(&pending)
		if err != nil {
			t.Fatalf("read the marker of %s %s: %v", kind, id, err)
		}

		if pending == 0 {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("the marker of %s %s is still pending after %s without the schedule: the write did not notify",
				kind, id, deliveryTimeout)
		}

		time.Sleep(deliveryInterval)
	}
}

// runSchedule waits for one scheduled invocation and requires it to succeed.
func runSchedule(t *testing.T) {
	t.Helper()

	const path = "/cdn-cgi/local/scheduled"

	ctx, cancel := context.WithTimeout(t.Context(), deliveryTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.baseURL+path, http.NoBody)
	if err != nil {
		t.Fatalf("build the schedule request: %v", err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("run the schedule: %v", err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the schedule response: %v", err)
	}

	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("schedule = %d %s, want 200 ok", resp.StatusCode, body)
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
	awaitDelivery(t)

	return inSeedTx(t, func(tx *sql.Tx) error {
		for _, s := range statements {
			_, err := tx.ExecContext(t.Context(), s.query, s.args...)
			if err != nil {
				return fmt.Errorf("exec %q: %w", s.query, err)
			}
		}

		return nil
	})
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

	requireWorkerIdle(t, "seed "+query)
	awaitDelivery(t)

	err := inSeedTx(t, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), query, args...)
		if err != nil {
			return fmt.Errorf("seed %q: %w", query, err)
		}

		_, err = tx.ExecContext(t.Context(),
			"INSERT INTO orgs (id, kind, name, created_by, created_at) "+
				"VALUES (?, 'standard', 'seeded', ?, strftime('%s','now'))", org, args[1])
		if err != nil {
			return fmt.Errorf("seed the organization of %v: %w", args[1], err)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("%v", err)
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

// refusedAsMissing reports whether the statement fails because it names a column or table the schema does not have.
// Any other failure, and success, is false; a busy database fails the test.
func refusedAsMissing(t *testing.T, query string, args ...any) bool {
	t.Helper()

	requireWorkerIdle(t, "refusedAsMissing "+query)
	awaitDelivery(t)

	tx, err := database(t).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}

	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(t.Context(), query, args...)
	if err == nil {
		return false
	}

	if isMissingError(err) {
		return true
	}

	if isConstraintError(err) {
		return false
	}

	t.Fatalf("%q failed for a reason other than the schema lacking what it names: %v", query, err)

	return false
}

// isMissingError reports whether err is SQLite's generic error (SQLITE_ERROR, 1) for a name the schema does not have.
func isMissingError(err error) bool {
	var sqliteErr *sqlite.Error

	if !errors.As(err, &sqliteErr) || sqliteErr.Code()&0xff != sqliteGeneric {
		return false
	}

	msg := sqliteErr.Error()

	return strings.Contains(msg, "no column named") || strings.Contains(msg, "no such column") ||
		strings.Contains(msg, "no such table")
}

// sqliteGeneric is SQLITE_ERROR, the code of a statement that does not fit the schema.
const sqliteGeneric = 1

// sqliteConstraint is SQLITE_CONSTRAINT, the primary result code of every CHECK, NOT NULL, UNIQUE, foreign key and
// trigger RAISE refusal; its extended codes carry the specific kind in the bits above the low byte.
const sqliteConstraint = 19

const sqliteConstraintForeignKey = sqliteConstraint | 3<<8

// isConstraintError reports whether err is the database refusing a statement on a constraint, as opposed to failing
// for another reason (busy, locked, I/O).
func isConstraintError(err error) bool {
	var sqliteErr *sqlite.Error

	return errors.As(err, &sqliteErr) && sqliteErr.Code()&0xff == sqliteConstraint
}

func isForeignKeyError(err error) bool {
	var sqliteErr *sqlite.Error

	return errors.As(err, &sqliteErr) && sqliteErr.Code() == sqliteConstraintForeignKey
}

// refused reports whether the database refuses the statement, which always runs
// in a rolled-back transaction. Deferred foreign keys are only checked at
// commit, so their violations are read before the rollback.
//
// Only a constraint refuses: any other error (a busy database above all) says nothing about the schema, so it fails
// the test instead of passing for a refusal. A statement that names a column or table the schema does not have is
// refused by absence, not by a constraint, and is asked with refusedAsMissing.
func refused(t *testing.T, query string, args ...any) bool {
	t.Helper()

	requireWorkerIdle(t, "refused "+query)
	awaitDelivery(t)

	tx, err := database(t).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}

	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(t.Context(), query, args...)
	if err != nil {
		if !isConstraintError(err) {
			t.Fatalf("%q failed for a reason other than a constraint: %v", query, err)
		}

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

	// The pending markers are written by triggers on the tables above, so deleting those writes here too: this one is
	// emptied after them (tables(), reset).
	tableProfilePending = "profile_pending"
)

// tables lists every table a test may leave rows in, in an order where no
// foreign key blocks a delete (users before invitations: no ON DELETE action;
// users and agents before pictures: picture_id has none either).
func tables() []string {
	return []string{
		tableApprovals, tableOAuthAccess, tableOAuthGrants, tableKeys, tableLabels, tableAgents, tableSessions,
		tableCredentials, tableInvOrgs, tableOrgAdmins, tableOrgs, tableUsers, tablePictures, tableInvitations,
		tableSecrets, tableAudit,
		// After every table whose deletes the triggers record.
		tableProfilePending,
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

// openPrivate opens a database of its own, with one connection, for the tests of this file that need no Worker.
func openPrivate(t *testing.T, dsn string) *sql.DB {
	t.Helper()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })

	return db
}

// A fixture must not discard an older request's pending subject when the fixture replaces its marker.
func TestSeedCleanupKeepsReplacedPendingSubject(t *testing.T) {
	t.Parallel()

	db := openPrivate(t, "file:"+t.Name()+"?mode=memory&cache=private")
	ctx := t.Context()

	_, err := db.ExecContext(ctx, "CREATE TABLE profile_pending (marker INTEGER PRIMARY KEY AUTOINCREMENT, "+
		"subject_kind TEXT, subject_id TEXT, UNIQUE(subject_kind, subject_id)); "+
		"INSERT INTO profile_pending (subject_kind, subject_id) "+
		"VALUES ('user', 'existing'), ('agent', 'unchanged'), ('org', 'existing')")
	if err != nil {
		t.Fatal(err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	err = snapshotSeededMarkers(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}

	_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) "+
		"VALUES ('user', 'existing'), ('org', 'new'), ('agent', 'existing')")
	if err != nil {
		t.Fatal(err)
	}

	err = clearSeededMarkers(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}

	var replaced, unchanged, sameID, newCount int
	err = tx.QueryRowContext(ctx, "SELECT count(*) FILTER (WHERE subject_kind = 'user' "+
		"AND subject_id = 'existing' AND marker > 3), "+
		"count(*) FILTER (WHERE subject_id = 'unchanged' AND marker = 2), "+
		"count(*) FILTER (WHERE subject_kind = 'org' AND subject_id = 'existing' AND marker = 3), "+
		"count(*) FILTER (WHERE subject_id = 'new' OR (subject_kind = 'agent' AND subject_id = 'existing')) "+
		"FROM profile_pending").Scan(&replaced, &unchanged, &sameID, &newCount)
	if err != nil {
		t.Fatal(err)
	}

	if [4]int{replaced, unchanged, sameID, newCount} != [4]int{1, 1, 1, 0} {
		t.Errorf("replaced=%d unchanged=%d same-id=%d new=%d, want 1, 1, 1, 0", replaced, unchanged, sameID, newCount)
	}

	t.Run("snapshot reuse", testSeedSnapshotReuseAfterCommitAndRollback)
	t.Run("transaction failures", testTransactionFailuresAreFatal)
	t.Run("foreign key refusals", testTransactionForeignKeyRefusals)
}

// Harness failures must fail the test even if a caller accepts any returned error as a refusal.
func testTransactionFailuresAreFatal(t *testing.T) {
	t.Parallel()

	const modeEnv = "E2E_TEST_TRANSACTION_FAILURE"

	if mode := os.Getenv(modeEnv); mode != "" {
		runTransactionFailureChild(t, mode)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for mode, want := range map[string]string{
		"closed_db": "begin transaction:", "missing_table": "prepare transaction:", "removed_table": "clean up transaction:",
	} {
		cmd := exec.CommandContext(t.Context(), exe,
			"-test.run=^TestSeedCleanupKeepsReplacedPendingSubject$/^transaction_failures$")
		cmd.Env = append(os.Environ(), listOnlyEnv+"="+listOnlyMarker, modeEnv+"="+mode)
		output, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(output), want) {
			t.Errorf("%s failure: err=%v output=%s, want a failed test containing %q", mode, err, output, want)
		}
	}
}

func runTransactionFailureChild(t *testing.T, mode string) {
	t.Helper()

	db := openPrivate(t, "file:transaction-failure?mode=memory&cache=private")
	if mode == "closed_db" {
		err := db.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if mode == "removed_table" {
		_, err := db.ExecContext(t.Context(), "CREATE TABLE profile_pending (subject_kind TEXT, subject_id TEXT)")
		if err != nil {
			t.Fatal(err)
		}
	}

	err := inTxOn(t, db, true, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), "DROP TABLE profile_pending")
		if err != nil {
			return fmt.Errorf("drop pending table: %w", err)
		}

		return nil
	})
	if err == nil {
		t.Error("a transaction unexpectedly succeeded")
	}
}

func testTransactionForeignKeyRefusals(t *testing.T) {
	t.Parallel()

	db := openPrivate(t, "file:transaction-constraints?mode=memory&cache=private")
	db.SetMaxOpenConns(1)

	_, err := db.ExecContext(t.Context(), "PRAGMA foreign_keys = ON; "+
		"CREATE TABLE profile_pending (subject_kind TEXT, subject_id TEXT); "+
		"CREATE TABLE parent (id INTEGER PRIMARY KEY); "+
		"CREATE TABLE immediate_child (id INTEGER REFERENCES parent(id)); "+
		"CREATE TABLE deferred_child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED); "+
		"CREATE TABLE checked (id INTEGER CHECK(id > 0))")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		query    string
		foreign  bool
		executed bool
	}{
		{"INSERT INTO immediate_child VALUES (1)", true, false},
		{"INSERT INTO deferred_child VALUES (1)", true, true},
		{"INSERT INTO checked VALUES (0)", false, false},
	} {
		var executed bool
		err := inTxOn(t, db, true, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), tc.query)
			executed = err == nil
			if err != nil {
				return fmt.Errorf("exec %q: %w", tc.query, err)
			}

			return nil
		})
		if !isConstraintError(err) || isForeignKeyError(err) != tc.foreign || executed != tc.executed {
			t.Errorf("%s: err=%v executed=%v, want foreign=%v executed=%v",
				tc.query, err, executed, tc.foreign, tc.executed)
		}
	}
}

func testSeedSnapshotReuseAfterCommitAndRollback(t *testing.T) {
	t.Parallel()
	const nextSubject = "second"
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db := openPrivate(t, "file:"+t.Name()+"?mode=memory&cache=private")
	db.SetMaxOpenConns(1)
	ctx := t.Context()

	_, err := db.ExecContext(ctx, "CREATE TABLE profile_pending (marker INTEGER PRIMARY KEY AUTOINCREMENT, "+
		"subject_kind TEXT, subject_id TEXT, UNIQUE(subject_kind, subject_id)); "+
		"INSERT INTO profile_pending (subject_kind, subject_id) VALUES ('user', 'first')")
	check(err)
	for i := range 3 {
		existing, fixture := "first", "fixture"
		if i > 0 {
			existing, fixture = nextSubject, "first"
		}

		tx, beginErr := db.BeginTx(ctx, nil)
		check(beginErr)
		t.Cleanup(func() { _ = tx.Rollback() })

		err = snapshotSeededMarkers(ctx, tx)
		check(err)

		_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) "+
			"VALUES ('user', ?), ('user', ?)", existing, fixture)
		check(err)

		err = clearSeededMarkers(ctx, tx)
		check(err)

		if i == 1 {
			err = tx.Rollback()
		} else {
			err = tx.Commit()
		}
		check(err)

		if i == 0 {
			_, err = db.ExecContext(ctx, "DELETE FROM profile_pending; "+
				"INSERT INTO profile_pending (subject_kind, subject_id) VALUES ('user', ?)", nextSubject)
			check(err)
		}
	}
	var count int
	err = db.QueryRowContext(ctx, "SELECT count(*) FROM profile_pending WHERE subject_id = ?", nextSubject).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("original markers = %d, err = %v, want one", count, err)
	}

	err = db.QueryRowContext(ctx, "SELECT count(*) FROM profile_pending WHERE subject_id != ?", nextSubject).Scan(&count)
	if err != nil || count != 0 {
		t.Fatalf("fixture markers = %d, err = %v, want none", count, err)
	}
}

var errNotFromTheDriver = errors.New("constraint failed")

// TestIsConstraintError pins which driver errors count as the database refusing a statement. It runs against private
// in-memory databases (no Worker), so the codes are the driver's own: a constraint of every kind is a refusal, and
// a syntax error, a missing table and a plain Go error are not.
func TestIsConstraintError(t *testing.T) {
	t.Parallel()

	schema := "CREATE TABLE p (id INTEGER PRIMARY KEY); " +
		"CREATE TABLE c (id INTEGER PRIMARY KEY, n TEXT NOT NULL UNIQUE CHECK (length(n) < 3), " +
		"p INTEGER REFERENCES p(id)); INSERT INTO c (id, n) VALUES (1, 'a'); " +
		"CREATE TRIGGER c_no BEFORE DELETE ON c BEGIN SELECT RAISE(ABORT, 'no'); END;"

	tests := []struct {
		name  string
		query string
		want  bool
	}{
		{"check", "INSERT INTO c (n) VALUES ('toolong')", true},
		{"not null", "INSERT INTO c (n) VALUES (NULL)", true},
		{"unique", "INSERT INTO c (n) VALUES ('a')", true},
		{"primary key", "INSERT INTO c (id, n) VALUES (1, 'b')", true},
		{"foreign key", "INSERT INTO c (n, p) VALUES ('b', 99)", true},
		{"trigger abort", "DELETE FROM c", true},
		{"syntax error", "INSERT INTO", false},
		{"missing table", "INSERT INTO nowhere (n) VALUES ('a')", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := openPrivate(t, "file:"+t.Name()+"?mode=memory&cache=private&_pragma=foreign_keys(1)")

			_, err := db.ExecContext(t.Context(), schema)
			if err != nil {
				t.Fatalf("schema: %v", err)
			}

			_, err = db.ExecContext(t.Context(), tt.query)
			if err == nil {
				t.Fatalf("%q was accepted", tt.query)
			}

			if got := isConstraintError(err); got != tt.want {
				t.Errorf("isConstraintError(%v) = %v, want %v", err, got, tt.want)
			}
		})
	}

	if isConstraintError(errNotFromTheDriver) || isMissingError(errNotFromTheDriver) {
		t.Error("a plain error was taken for a database refusal")
	}
}

// TestIsMissingError: only a statement naming a column or table the schema lacks counts as refused by absence; a
// constraint, a syntax error and a plain error do not.
func TestIsMissingError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		query string
		want  bool
	}{
		{"missing column on insert", "INSERT INTO c (n, gone) VALUES ('a', 1)", true},
		{"missing column on select", "SELECT gone FROM c", true},
		{"missing table", "INSERT INTO nowhere (n) VALUES ('a')", true},
		{"constraint", "INSERT INTO c (n) VALUES (NULL)", false},
		{"syntax error", "INSERT INTO", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := openPrivate(t, "file:"+t.Name()+"?mode=memory&cache=private")

			_, err := db.ExecContext(t.Context(), "CREATE TABLE c (n TEXT NOT NULL)")
			if err != nil {
				t.Fatalf("schema: %v", err)
			}

			_, err = db.ExecContext(t.Context(), tt.query)
			if err == nil {
				t.Fatalf("%q was accepted", tt.query)
			}

			if got := isMissingError(err); got != tt.want {
				t.Errorf("isMissingError(%v) = %v, want %v", err, got, tt.want)
			}
		})
	}
}

// TestIsConstraintErrorBusy: a writer refused because another holds the lock is the failure refused must not mistake
// for the schema refusing a statement.
func TestIsConstraintErrorBusy(t *testing.T) {
	t.Parallel()

	dsn := "file:" + filepath.Join(t.TempDir(), "busy.sqlite") + "?_pragma=busy_timeout(0)"
	holder, other := openPrivate(t, dsn), openPrivate(t, dsn)

	_, err := holder.ExecContext(t.Context(), "CREATE TABLE b (id INTEGER)")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	tx, err := holder.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}

	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(t.Context(), "INSERT INTO b VALUES (1)")
	if err != nil {
		t.Fatalf("hold the write lock: %v", err)
	}

	_, err = other.ExecContext(t.Context(), "INSERT INTO b VALUES (2)")
	if err == nil {
		t.Fatal("a second writer was not refused while the first holds the lock")
	}

	if isConstraintError(err) {
		t.Errorf("a busy database was taken for a constraint: %v", err)
	}
}
