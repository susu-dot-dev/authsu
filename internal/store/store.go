// Package store holds every SQL statement the service runs, one method per atomic
// operation, and the platform port (Exec) those statements go through. D1's only
// atomic primitive is a batch that rolls back as a whole, and now is always a parameter.
//
// A conditional INSERT ... SELECT that matches nothing is not an error, so a batch
// that must stand or fall together makes a later statement depend on the row (a NOT
// NULL column filled from a subselect). A batch returns rows keyed by column name,
// so every selected expression needs a unique name. Infrastructure failures come
// back as *apierr.Error; business outcomes are typed values, ErrNotFound or ErrConflict.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Statement is one SQL statement with its bound arguments and, optionally, the audit event that records the
// change it makes.
type Statement struct {
	Query string
	Args  []any

	// audit is recorded in the same batch, directly after this statement. See Audited.
	audit *auditOf

	// marks tell the outbound SCIM outbox, in the same batch, after this statement and its audit event. See Marked.
	marks *marksOf
}

// Result is the outcome of one statement in a batch.
type Result struct {
	// Changes is the number of rows the statement inserted, updated or deleted.
	Changes int64

	// Rows are the returned rows in column order; values are nil, int64,
	// float64, string or []byte. Nil when the statement returned none.
	Rows [][]any
}

// Exec runs statements as one atomic unit and returns one Result per statement.
// A refused constraint is an error wrapping ErrConflict or ErrRejected (see
// Classify); any other failure is returned as is.
type Exec func(ctx context.Context, statements ...Statement) ([]Result, error)

var (
	// ErrConflict means the write collided with existing data or lacked a row it
	// needed (UNIQUE, PRIMARY KEY, NOT NULL). Operations return it for the
	// feature to map to a client code.
	ErrConflict = errors.New("write conflicts with existing data")

	// ErrRejected means the write broke a CHECK or FOREIGN KEY: a defect, not
	// something the client can fix. Operations report it as Internal.
	ErrRejected = errors.New("write violates a schema rule")

	// ErrNotFound means a lookup by key matched no row.
	ErrNotFound = errors.New("not found")
)

// D1 reports a failed constraint only in the error text, as
// "SQLITE_CONSTRAINT (extended: <code>)"; there is no error type to match.
const (
	codeUnique     = "SQLITE_CONSTRAINT_UNIQUE"
	codePrimaryKey = "SQLITE_CONSTRAINT_PRIMARYKEY"
	codeNotNull    = "SQLITE_CONSTRAINT_NOTNULL"
	codeCheck      = "SQLITE_CONSTRAINT_CHECK"
	codeForeignKey = "SQLITE_CONSTRAINT_FOREIGNKEY"
)

// Classify wraps err in ErrConflict or ErrRejected when it reports a failed
// constraint, and returns it unchanged otherwise. The original error is kept.
func Classify(err error) error {
	if err == nil {
		return nil
	}

	text := err.Error()

	switch {
	case containsAny(text, codeUnique, codePrimaryKey, codeNotNull), isHeldByFailure(text):
		return errors.Join(ErrConflict, err)
	case containsAny(text, codeCheck, codeForeignKey, "SQLITE_CONSTRAINT"):
		// The bare code matches every extended one, so this case must come last.
		return errors.Join(ErrRejected, err)
	default:
		return err
	}
}

// isHeldByFailure reports whether text is the failure of the grant_held_by CHECK,
// which is a conflict (an unusable agent) and not a defect.
func isHeldByFailure(text string) bool {
	return strings.Contains(text, "CHECK constraint failed: "+grantHeldByConstraint)
}

func containsAny(text string, substrings ...string) bool {
	for _, substring := range substrings {
		if strings.Contains(text, substring) {
			return true
		}
	}

	return false
}

// InvitationFirstRun is invitations.type of the first-run invitation. See docs/first_run_design.md.
const InvitationFirstRun = "first_run"

// InvitationRecovery is invitations.type of a recovery invitation, which names an existing account and grants no role.
const InvitationRecovery = "recovery"

// Store runs the service's database operations over an Exec.
type Store struct {
	exec Exec

	// newID gives an audit event its id. The store reads neither a clock nor entropy of its own: a caller
	// injects both, as it does the time of every write.
	newID func() string

	// marshal is json.Marshal, a field only so a test can make encoding fail.
	marshal func(any) ([]byte, error)
}

// New returns a Store that runs every statement through exec and gives each audit event the id newID returns.
func New(exec Exec, newID func() string) *Store {
	return &Store{exec: exec, newID: newID, marshal: json.Marshal}
}

const internalDescription = "internal error"

// op names an operation for its failures: its Unavailable and Internal codes
// and the client-safe description.
type op struct {
	failed string

	rejected string

	description string
}

func (o op) unavailable(err error) error {
	return apierr.Wrap(err, apierr.Unavailable, o.failed, o.description)
}

func (o op) defect(err error) error {
	return apierr.Wrap(err, apierr.Internal, o.rejected, internalDescription)
}

var (
	errRowShape   = errors.New("returned row has an unexpected shape")
	errResultSize = errors.New("batch returned an unexpected number of results")
	errRowCount   = errors.New("statement returned an unexpected number of rows")
	errChanges    = errors.New("statement changed an unexpected number of rows")
)

// run executes statements as one batch. ErrConflict is returned as is, a schema
// rejection or a result-count mismatch is a defect, and any other failure is
// Unavailable.
func (s *Store) run(ctx context.Context, o op, statements ...Statement) ([]Result, error) {
	batch, events := s.withEvents(statements)

	results, err := s.exec(ctx, batch...)

	switch {
	case err == nil:
	case errors.Is(err, ErrConflict):
		return nil, err
	case errors.Is(err, ErrRejected):
		return nil, o.defect(err)
	default:
		return nil, o.unavailable(err)
	}

	if len(results) != len(batch) {
		return nil, o.defect(fmt.Errorf("%w: %d results for %d statements", errResultSize, len(results), len(batch)))
	}

	return without(results, events), nil
}

// withEvents is statements with each audited one followed by the statement that records its event, and each
// marked one by the statement that marks the outbox, and the positions in that batch the added statements took,
// so run can hand back only the results the caller asked for. The mark reads the change count of what directly
// precedes it, so it follows the event, which is written exactly when the statement changed a row.
func (s *Store) withEvents(statements []Statement) ([]Statement, []int) {
	batch := make([]Statement, 0, len(statements))

	var events []int

	for _, statement := range statements {
		audit, marks := statement.audit, statement.marks
		statement.audit, statement.marks = nil, nil

		batch = append(batch, statement)

		if audit != nil {
			events = append(events, len(batch))
			batch = append(batch, audit.stamped(s.newID()))
		}

		if marks != nil {
			events = append(events, len(batch))
			batch = append(batch, marks.statement())
		}
	}

	return batch, events
}

// without is results with those at the given positions removed.
func without(results []Result, positions []int) []Result {
	if len(positions) == 0 {
		return results
	}

	kept := make([]Result, 0, len(results)-len(positions))

	for i, result := range results {
		if !slices.Contains(positions, i) {
			kept = append(kept, result)
		}
	}

	return kept
}

// changedOnce reports whether a write changed its row; any count other than 0 or 1 is a defect.
func changedOnce(o op, res Result) (bool, error) {
	switch res.Changes {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, o.defect(fmt.Errorf("%w: %d", errChanges, res.Changes))
	}
}

// one decodes the single row of a result: no row is ErrNotFound, more than one
// or an undecodable row is a defect.
func one[T any](rows [][]any, o op, read func(*row) T) (T, error) {
	var zero T

	switch len(rows) {
	case 0:
		return zero, ErrNotFound
	case 1:
	default:
		return zero, o.defect(fmt.Errorf("%w: %d rows, want at most 1", errRowCount, len(rows)))
	}

	value, err := decode(rows[0], read)
	if err != nil {
		return zero, o.defect(err)
	}

	return value, nil
}

// all decodes every row of a result; no rows is an empty, non-nil slice.
func all[T any](rows [][]any, o op, read func(*row) T) ([]T, error) {
	out := make([]T, 0, len(rows))

	for _, values := range rows {
		value, err := decode(values, read)
		if err != nil {
			return nil, o.defect(err)
		}

		out = append(out, value)
	}

	return out, nil
}

// paged cuts a keyset page that asked for size+1 rows: the extra row only says
// there is a next page, whose cursor is the id of the last row kept.
func paged[T any](o op, rows []T, size int, id func(T) string) ([]T, string, error) {
	wanted := size + 1

	switch {
	case len(rows) > wanted:
		return nil, "", o.defect(fmt.Errorf("%w: %d rows, want at most %d", errRowCount, len(rows), wanted))
	case len(rows) < wanted:
		return rows, "", nil
	default:
		rows = rows[:size]

		return rows, id(rows[len(rows)-1]), nil
	}
}

func queryOne[T any](ctx context.Context, s *Store, o op, statement Statement, read func(*row) T) (T, error) {
	results, err := s.run(ctx, o, statement)
	if err != nil {
		var zero T

		return zero, err
	}

	return one(results[0].Rows, o, read)
}

func queryAll[T any](ctx context.Context, s *Store, o op, statement Statement, read func(*row) T) ([]T, error) {
	results, err := s.run(ctx, o, statement)
	if err != nil {
		return nil, err
	}

	return all(results[0].Rows, o, read)
}

// find is queryOne for a lookup whose absence is an answer.
func find[T any](ctx context.Context, s *Store, o op, statement Statement, read func(*row) T) (T, bool, error) {
	results, err := s.run(ctx, o, statement)
	if err != nil {
		var zero T

		return zero, false, err
	}

	return findRow(results[0].Rows, o, read)
}

// findRow is one for a lookup whose absence is an answer.
func findRow[T any](rows [][]any, o op, read func(*row) T) (T, bool, error) {
	value, err := one(rows, o, read)
	if errors.Is(err, ErrNotFound) {
		var zero T

		return zero, false, nil
	}

	return value, err == nil, err
}

// outcome ends a result chain as a plain value and error.
func outcome[T any](r result.Result[T]) (T, error) {
	return r.Get() //nolint:wrapcheck // every error in the chain is already classified
}

// found is a looked-up row and whether it was there.
type found[T any] struct {
	value T
	ok    bool
}

func (f found[T]) orNotFound() (T, error) {
	if !f.ok {
		var zero T

		return zero, ErrNotFound
	}

	return f.value, nil
}

func lookup[T any](rows [][]any, o op, read func(*row) T) result.Result[found[T]] {
	value, ok, err := findRow(rows, o, read)

	return result.Of(found[T]{value: value, ok: ok}, err)
}

// wroteOr is the row a conditional write returned, or what refusal makes of it matching nothing.
func wroteOr[T any](o op, rows [][]any, read func(*row) T, refusal func() (T, error)) (T, error) {
	return outcome(lookup(rows, o, read).
		Then(func(wrote found[T]) (T, error) {
			if wrote.ok {
				return wrote.value, nil
			}

			return refusal()
		}),
	)
}

// refusedBy is the error for a write that matched nothing, which why decides from
// the standing row that followed it in the same batch.
func refusedBy[S, T any](o op, rows [][]any, read func(*row) S, why func(found[S]) error) (T, error) {
	var zero T

	return outcome(lookup(rows, o, read).
		Then(func(standing found[S]) (T, error) { return zero, why(standing) }),
	)
}

// pageOf is paged for a result chain, building the page from the kept rows and the next cursor.
func pageOf[T, P any](
	o op, decoded result.Result[[]T], size int, id func(T) string, build func([]T, string) P,
) (P, error) {
	return outcome(decoded.
		Then(func(rows []T) (P, error) {
			page, next, err := paged(o, rows, size, id)

			return build(page, next), err
		}),
	)
}

// runChecked is run as the first step of a result chain, for a write whose conflict is a defect.
func (s *Store) runChecked(ctx context.Context, o op, statements ...Statement) result.Result[[]Result] {
	return result.Of(s.run(ctx, o, statements...)).MapErr(conflictIsDefect(o))
}

// row reads typed values from one returned row, left to right, remembering the
// first failure for decode to report.
type row struct {
	values []any
	at     int
	err    error
}

// decode applies read to a row and fails unless it consumed exactly the row's columns.
func decode[T any](values []any, read func(*row) T) (T, error) {
	var zero T

	cols := &row{values: values, at: 0, err: nil}
	value := read(cols)

	if cols.err == nil && cols.at != len(values) {
		cols.failf("row has %d columns, want %d", len(values), cols.at)
	}

	if cols.err != nil {
		return zero, cols.err
	}

	return value, nil
}

func (r *row) failf(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: %s", errRowShape, fmt.Sprintf(format, args...))
	}
}

func (r *row) next() any {
	r.at++

	if r.at > len(r.values) {
		r.failf("column %d is missing: row has %d", r.at-1, len(r.values))

		return nil
	}

	return r.values[r.at-1]
}

func (r *row) mismatch(value any, want string) {
	r.failf("column %d is %T, want %s", r.at-1, value, want)
}

func (r *row) text() string {
	value := r.next()

	text, ok := value.(string)
	if !ok {
		r.mismatch(value, "text")
	}

	return text
}

func (r *row) optText() *string {
	if r.skipNull() {
		return nil
	}

	text := r.text()

	return &text
}

// optString reads a nullable text column as a plain string: NULL is "".
func (r *row) optString() string {
	if text := r.optText(); text != nil {
		return *text
	}

	return ""
}

// integer reads a NOT NULL integer column; the platform reports int64, so a float64 is a defect.
func (r *row) integer() int64 {
	value := r.next()

	number, ok := value.(int64)
	if !ok {
		r.mismatch(value, "an integer")
	}

	return number
}

func (r *row) optInteger() *int64 {
	if r.skipNull() {
		return nil
	}

	number := r.integer()

	return &number
}

func (r *row) blob() []byte {
	value := r.next()

	bytes, ok := value.([]byte)
	if !ok {
		r.mismatch(value, "a blob")
	}

	return bytes
}

// optBlob reads a nullable blob column: NULL is nil.
func (r *row) optBlob() []byte {
	if r.skipNull() {
		return nil
	}

	return r.blob()
}

// labels reads a JSON array of strings, as json_group_array produces it.
func (r *row) labels() []string {
	text := r.text()
	if r.err != nil {
		return nil
	}

	// Pointers, because encoding/json turns a null element of a []string into "".
	var elements []*string

	err := json.Unmarshal([]byte(text), &elements)
	if err != nil || elements == nil {
		r.failf("column %d is not a JSON array of strings", r.at-1)

		return nil
	}

	labels := make([]string, len(elements))

	for i, element := range elements {
		if element == nil {
			r.failf("column %d has a null element", r.at-1)

			return nil
		}

		labels[i] = *element
	}

	return labels
}

// octet reads an integer column the schema checks to 0..255.
func (r *row) octet() uint8 {
	number := r.integer()

	if number < 0 || number > math.MaxUint8 {
		r.failf("column %d is %d, want 0 to 255", r.at-1, number)

		return 0
	}

	return uint8(number)
}

func (r *row) boolean() bool {
	number := r.integer()

	switch number {
	case 0:
		return false
	case 1:
		return true
	default:
		r.failf("column %d is %d, want 0 or 1", r.at-1, number)

		return false
	}
}

func (r *row) timestamp() time.Time {
	return time.Unix(r.integer(), 0)
}

// skipNull reports whether the next column is NULL, and moves past it if so.
func (r *row) skipNull() bool {
	if r.at < len(r.values) && r.values[r.at] == nil {
		r.at++

		return true
	}

	return false
}
