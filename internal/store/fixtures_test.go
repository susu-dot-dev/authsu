//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// now's second is not zero, so a swapped argument is visible.
//
//nolint:gochecknoglobals // a fixed clock shared by the table tests
var now = time.Unix(1_700_000_123, 0)

// farFuture is distinct from now so a swapped argument is visible.
//
//nolint:gochecknoglobals // a fixed time shared by the table tests
var farFuture = time.Unix(1_900_000_456, 0)

// eventUser is the account an anEvent belongs to unless a test says otherwise.
const eventUser = "01900000-0000-7000-8000-00000000a0a0"

// anEvent is a valid audit event of the type. Every column the schema constrains is valid, so a write given it
// fails for its own reasons and never for the event's. The store stamps its id, which a test reads from eventIDs.
func anEvent(kind string, with ...func(*store.Audit)) store.Audit {
	event := store.Audit{
		Type: kind, UserID: eventUser,
		ActorUserID: "", ActorAgentID: "", CredentialKind: "", SecretID: "", TargetID: "",
		Client: input.ParseClient(input.ClientFacts{IP: "203.0.113.7", UserAgent: "agent/1", Ray: "r-1", Country: "NL"}),
	}

	for _, change := range with {
		change(&event)
	}

	return event
}

// eventIDs is the id source the tests give a store: the ids of a fresh counter, in order, so the first event a
// store records has the first id and a test can name it. Each call returns a source of its own.
func eventIDs() func() string {
	var next atomic.Int64

	return func() string { return eventID(next.Add(1)) }
}

// eventID is the id of the numbered event.
func eventID(n int64) string { return fmt.Sprintf("01900000-0000-7000-8000-%012d", n) }

// forUser puts the event in the account's history.
func forUser(user string) func(*store.Audit) { return func(e *store.Audit) { e.UserID = user } }

// withTarget names the thing the event acted on.
func withTarget(target string) func(*store.Audit) {
	return func(e *store.Audit) { e.TargetID = target }
}

// activeFragment is written out on purpose: changing what "active" means is a
// security change and must change this line with it.
const activeFragment = "(s.revoked_at IS NULL OR s.revoked_at > ?) AND s.expires_at > ?"

// dbError is an error the platform reports by its text, as D1 does.
type dbError string

func (e dbError) Error() string { return string(e) }

func passErr(err error) error { return err }

func lastErr[T any](_ T, err error) error { return err }

func lastErr2[T, U any](_ T, _ U, err error) error { return err }

var errUnexpectedCall = errors.New("fake exec: more calls than programmed outcomes")

type outcome struct {
	results []store.Result
	err     error
}

// fakeExec records every call and returns the outcome programmed for it; a call
// beyond the programmed ones fails.
type fakeExec struct {
	outcomes []outcome
	calls    [][]store.Statement
}

func newFake(outcomes ...outcome) *fakeExec { return &fakeExec{outcomes: outcomes, calls: nil} }

func (f *fakeExec) exec(_ context.Context, statements ...store.Statement) ([]store.Result, error) {
	f.calls = append(f.calls, slices.Clone(statements))

	if len(f.calls) > len(f.outcomes) {
		return nil, errUnexpectedCall
	}

	next := f.outcomes[len(f.calls)-1]

	return next.results, next.err
}

func (f *fakeExec) store() *store.Store { return store.New(f.exec, eventIDs()) }

func row(values ...any) []any { return values }

// with returns a copy of a row with the value at index at replaced.
func with(base []any, at int, value any) []any {
	out := slices.Clone(base)
	out[at] = value

	return out
}

func returning(rows ...[]any) outcome {
	return outcome{results: []store.Result{{Changes: 0, Rows: rows}}, err: nil}
}

func applied(n int) outcome { return outcome{results: make([]store.Result, n), err: nil} }

func failing(err error) outcome { return outcome{results: nil, err: err} }

// tokenOf is a valid token of the tag whose body is the seed byte repeated.
func tokenOf(tb testing.TB, tag secret.Tag, seed byte) string {
	tb.Helper()

	raw, err := secret.Generate(bytes.NewReader(bytes.Repeat([]byte{seed}, secret.BodyBytes)), tag)
	if err != nil {
		tb.Fatalf("generate a %s token: %v", tag, err)
	}

	return raw
}

func mustInvitationToken(tb testing.TB, seed byte) input.InvitationToken {
	tb.Helper()

	token, err := input.ParseInvitationToken(tokenOf(tb, secret.TagInvitation, seed))
	if err != nil {
		tb.Fatalf("parse invitation token: %v", err)
	}

	return token
}

func mustSessionToken(tb testing.TB, seed byte) input.SessionToken {
	tb.Helper()

	token, err := input.ParseSessionToken(tokenOf(tb, secret.TagSession, seed))
	if err != nil {
		tb.Fatalf("parse session token: %v", err)
	}

	return token
}

func mustAPIKeyToken(tb testing.TB, seed byte) input.APIKeyToken {
	tb.Helper()

	token, err := input.ParseAPIKeyToken(tokenOf(tb, secret.TagAPIKey, seed))
	if err != nil {
		tb.Fatalf("parse API key token: %v", err)
	}

	return token
}

// hashOf is a 32-byte hash that is not any token's, distinguishable by its seed.
func hashOf(seed byte) []byte { return bytes.Repeat([]byte{seed}, sha256.Size) }

func mustEmail(tb testing.TB, raw string) input.Email {
	tb.Helper()

	email, err := input.ParseEmail(raw)
	if err != nil {
		tb.Fatalf("parse email %q: %v", raw, err)
	}

	return email
}

func mustOrgName(tb testing.TB, raw string) input.OrgName {
	tb.Helper()

	name, err := input.ParseOrgName(raw)
	if err != nil {
		tb.Fatalf("parse organization name %q: %v", raw, err)
	}

	return name
}

func mustName(tb testing.TB, raw string) input.AccountName {
	tb.Helper()

	name, err := input.ParseAccountName(raw)
	if err != nil {
		tb.Fatalf("parse account name %q: %v", raw, err)
	}

	return name
}

func mustPicture(tb testing.TB, raw string) input.Picture {
	tb.Helper()

	pic, err := input.ParsePicture(raw)
	if err != nil {
		tb.Fatalf("parse picture %q: %v", raw, err)
	}

	return pic
}

func mustPicturePatch(tb testing.TB, raw *string) input.PicturePatch {
	tb.Helper()

	patch, err := input.ParsePicturePatch(true, raw)
	if err != nil {
		tb.Fatalf("parse picture patch: %v", err)
	}

	return patch
}

// defectResults returns every way the returned rows can fail to be the one valid
// row. kinds names each column: "text", "integer", "optText" or "optInteger". The
// platform reports integers as int64, so a whole float64 is still a defect.
func defectResults(valid []any, kinds ...string) map[string][][]any {
	wrong := map[string][]any{
		"text":       {int64(1), 1.5, []byte("x")},
		"optText":    {int64(1), 1.5, []byte("x")},
		"integer":    {1.5, "1", []byte{1}, true},
		"optInteger": {1.5, "1", []byte{1}, true},
		"boolean":    {int64(2), int64(-1), 1.5, "1", []byte{1}, true},
	}

	results := map[string][][]any{"two rows": {valid, valid}}

	for at, kind := range kinds {
		if !strings.HasPrefix(kind, "opt") {
			results[fmt.Sprintf("column %d (%s) is NULL", at, kind)] = [][]any{with(valid, at, nil)}
		}

		for _, value := range wrong[kind] {
			results[fmt.Sprintf("column %d (%s) is a %T", at, kind, value)] = [][]any{with(valid, at, value)}
		}
	}

	for length := range valid {
		results[fmt.Sprintf("a row of %d columns", length)] = [][]any{slices.Clone(valid[:length])}
	}

	results["a column too many"] = [][]any{append(slices.Clone(valid), "extra")}

	return results
}

func squash(query string) string { return strings.Join(strings.Fields(query), " ") }

// wantStatement is the guard fragments of a statement's SQL (matched against the
// squashed text) and its exact arguments in placeholder order.
type wantStatement struct {
	fragments []string
	args      []any
}

// firstEventID is the id of the first event a test's store records. Each store starts a counter of its own
// (eventIDs), so the event a one-write test expects has this id.
//
//nolint:gochecknoglobals // a fixed id shared by the table tests
var firstEventID = eventID(1)

// eventArgs are the 15 values of an audit insert for the event, in the column order of the schema, as the
// store stamps it: the id it drew and the instant of the write.
func eventArgs(a store.Audit, id string, at time.Time) []any {
	nullable := func(v string) any {
		if v == "" {
			return nil
		}

		return v
	}

	return []any{
		id, at.Unix(), a.Type, a.UserID, nullable(a.ActorUserID), nullable(a.ActorAgentID),
		nullable(a.CredentialKind), nullable(a.SecretID), nullable(a.TargetID),
		nullable(a.Client.IP()), nullable(a.Client.UserAgent()), nullable(a.Client.Ray()), nullable(a.Client.Country()),
		nullable(a.Client.Detail()), nullable(a.ApprovalID),
	}
}

// wantEvent is the statement that records the event of the write at unconditionally.
func wantEvent(a store.Audit, at time.Time) wantStatement {
	return wantStatement{
		fragments: []string{"INSERT INTO audit_events (id, at, type, user_id"},
		args:      eventArgs(a, firstEventID, at),
	}
}

// wantEventIfChanged is the statement that records the event only when the statement before it changed a row.
func wantEventIfChanged(a store.Audit, at time.Time) wantStatement {
	return wantStatement{
		fragments: []string{"INSERT INTO audit_events (id, at, type, user_id", "WHERE changes() > 0"},
		args:      eventArgs(a, firstEventID, at),
	}
}

// wantMark is the statement that tells the outbox of the entities of kinds, in order, when the statement before it
// changed a row. at is when the write took effect and ids the id each selection is about.
func wantMark(at time.Time, kinds []string, ids ...string) wantStatement {
	fragments := make([]string, 0, 2+len(kinds))
	fragments = append(fragments, "INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at)",
		"WHERE changes() > 0 AND")

	for _, kind := range kinds {
		fragments = append(fragments, "SELECT '"+kind+"' AS kind")
	}

	args := make([]any, 0, 1+len(ids))
	args = append(args, at.Unix())

	for _, id := range ids {
		args = append(args, id)
	}

	return wantStatement{fragments: fragments, args: args}
}

// checkStatements asserts the fake saw exactly one batch of the wanted statements,
// each with as many placeholders as arguments, so a numbering slip is caught.
func checkStatements(t *testing.T, fake *fakeExec, want ...wantStatement) {
	t.Helper()

	if len(fake.calls) != 1 {
		t.Fatalf("exec called %d times, want exactly one batch", len(fake.calls))
	}

	got := fake.calls[0]
	if len(got) != len(want) {
		t.Fatalf("batch has %d statements, want %d", len(got), len(want))
	}

	for i, expected := range want {
		statement := got[i]
		query := squash(statement.Query)

		for _, fragment := range expected.fragments {
			if !strings.Contains(query, fragment) {
				t.Errorf("statement %d lacks %q:\n%s", i, fragment, query)
			}
		}

		if !reflect.DeepEqual(statement.Args, expected.args) {
			t.Errorf("statement %d args = %#v, want %#v", i, statement.Args, expected.args)
		}

		// Numbered placeholders count once per number, bare ones once each, as SQLite binds them.
		marks, err := parameterCount(query)
		if err != nil || marks != len(statement.Args) {
			t.Errorf("statement %d has %d placeholders (%v) for %d args:\n%s", i, marks, err, len(statement.Args), query)
		}
	}
}

type wantErr struct {
	kind        apierr.Kind
	code        string
	description string
}

func checkErr(t *testing.T, err error, want *wantErr) {
	t.Helper()

	if want == nil {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		return
	}

	failure, ok := errors.AsType[*apierr.Error](err)
	if !ok {
		t.Fatalf("error %v is not an *apierr.Error", err)
	}

	if failure.Kind != want.kind || failure.Code != want.code || failure.Description != want.description {
		t.Errorf("error = {%v %q %q}, want {%v %q %q}",
			failure.Kind, failure.Code, failure.Description, want.kind, want.code, want.description)
	}
}

// failure is a way the platform can fail an operation and what it must become.
type failure struct {
	name    string
	outcome outcome

	// conflict means the error must be the bare ErrConflict sentinel.
	conflict bool
	want     wantErr
}

const internalDescription = "internal error"

func infraFailures(statements int, failed, rejected, description string) []failure {
	unavailable := dbError("D1 is down")
	rule := store.Classify(dbError("D1_ERROR: SQLITE_CONSTRAINT_CHECK: CHECK constraint failed"))
	taken := store.Classify(dbError("D1_ERROR: SQLITE_CONSTRAINT_UNIQUE: UNIQUE constraint failed"))
	missing := store.Classify(dbError("D1_ERROR: SQLITE_CONSTRAINT_NOTNULL: NOT NULL constraint failed"))
	unknown := store.Classify(dbError("D1_ERROR: SQLITE_CONSTRAINT: something newer"))

	defect := wantErr{kind: apierr.Internal, code: rejected, description: internalDescription}

	return []failure{
		{name: "database unavailable", outcome: failing(unavailable), conflict: false,
			want: wantErr{kind: apierr.Unavailable, code: failed, description: description}},
		{name: "schema rule refused the write", outcome: failing(rule), conflict: false, want: defect},
		{name: "unattributed constraint failure", outcome: failing(unknown), conflict: false, want: defect},
		{name: "unique value taken", outcome: failing(taken), conflict: true, want: wantErr{}},
		{name: "required row missing", outcome: failing(missing), conflict: true, want: wantErr{}},
		{name: "no results", outcome: outcome{results: nil, err: nil}, conflict: false, want: defect},
		{name: "one result too few", outcome: applied(statements - 1), conflict: false, want: defect},
		{name: "one result too many", outcome: applied(statements + 1), conflict: false, want: defect},
	}
}

func checkFailure(t *testing.T, err error, f failure) {
	t.Helper()

	if f.conflict {
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("error = %v, want ErrConflict", err)
		}

		if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
			t.Errorf("conflict %v is classified; the feature must decide that", err)
		}

		return
	}

	checkErr(t, err, &f.want)

	if f.outcome.err != nil && !errors.Is(err, f.outcome.err) {
		t.Errorf("error %v lost its cause %v", err, f.outcome.err)
	}
}

// defectConflicts is failures for an operation whose conflict is a defect, not the feature's.
func defectConflicts(failures []failure, rejected string) []failure {
	for i := range failures {
		if failures[i].conflict {
			failures[i].conflict = false
			failures[i].want = *defectOf(rejected)
		}
	}

	return failures
}

func runDefectFailures(
	t *testing.T, statements int, failed, rejected, description string, call func(*store.Store) error,
) {
	t.Helper()

	for _, f := range defectConflicts(infraFailures(statements, failed, rejected, description), rejected) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			checkFailure(t, call(fake.store()), f)

			if len(fake.calls) != 1 {
				t.Errorf("exec called %d times, want 1", len(fake.calls))
			}
		})
	}
}

func runFailures(t *testing.T, statements int, failed, rejected, description string, call func(*store.Store) error) {
	t.Helper()

	for _, f := range infraFailures(statements, failed, rejected, description) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			checkFailure(t, call(fake.store()), f)

			if len(fake.calls) != 1 {
				t.Errorf("exec called %d times, want 1", len(fake.calls))
			}
		})
	}
}

func defectOf(rejected string) *wantErr {
	return &wantErr{kind: apierr.Internal, code: rejected, description: internalDescription}
}

// callerReaching is a caller that reaches every organization when wide is set, else only its own.
func callerReaching(id string, wide bool) store.Caller {
	if wide {
		return store.CallerFor(id, store.AnyOrg())
	}

	return store.CallerFor(id, store.OwnOrgs())
}
