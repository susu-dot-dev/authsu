package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the receiver operations against a real SQLite with every migration applied. The fakes of
// scim_receivers_test.go can only say which arguments were bound; what the guards decide is read back from the rows.

const (
	caseStandardOrg = "a standard organization"
	rcRenamed       = "Renamed"
	opList          = "list"
	opGet           = "get"
	opCreate        = "create"
	opRemove        = "remove"

	rcNew     = "01900000-0000-7000-8000-0000000d0001"
	rcMissing = "01900000-0000-7000-8000-0000000d00ff"
	rcAdminID = scAdminOne
)

// scimActor is the event a route hands the store: the administrator's, naming the receiver acted on.
func scimActor(kind, target string) store.Audit {
	return anEvent(kind, forUser(rcAdminID), withTarget(target))
}

func mustSCIMScope(t *testing.T, org *string) input.SCIMScope {
	t.Helper()

	scope, err := input.ParseSCIMScope(org)
	if err != nil {
		t.Fatalf("scope: %v", err)
	}

	return scope
}

func mustSCIMDescription(t *testing.T, text string) input.SCIMDescription {
	t.Helper()

	description, err := input.ParseSCIMDescription(text)
	if err != nil {
		t.Fatalf("description: %v", err)
	}

	return description
}

func mustSCIMURL(t *testing.T, raw string) input.SCIMBaseURL {
	t.Helper()

	url, err := input.ParseSCIMBaseURL(raw)
	if err != nil {
		t.Fatalf("url: %v", err)
	}

	return url
}

func newReceiver(t *testing.T, id string, org *string) store.NewSCIMReceiver {
	t.Helper()

	return store.NewSCIMReceiver{
		ID: id, Description: mustSCIMDescription(t, "Pages"), BaseURL: mustSCIMURL(t, "https://pages.example/scim/v2"),
		Scope: mustSCIMScope(t, org), CreatedAt: now, Audit: scimActor(store.EventSCIMReceiverAdd, id),
	}
}

func receiverIDs(rows []store.SCIMReceiverRow) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}

	return ids
}

// TestCreateSCIMReceiver: a receiver is written with exactly the scope asked for, together with its
// event; an organization that is not a standard one is refused with nothing written, and an unlimited receiver
// is never the fallback of a refused scope.
func TestCreateSCIMReceiver(t *testing.T) {
	t.Parallel()

	org, sandbox, missing := scOrgOne, scSandbox, scNoReceiver

	tests := []struct {
		name      string
		scope     *string
		wantErr   error
		wantScope *string
	}{
		{"everything", nil, nil, nil},
		{caseStandardOrg, &org, nil, &org},
		{"a sandbox", &sandbox, store.ErrSCIMScopeUnavailable, nil},
		{"an organization that does not exist", &missing, store.ErrSCIMScopeUnavailable, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)
			before := len(db.events(store.EventSCIMReceiverAdd))

			got, err := db.store().CreateSCIMReceiver(t.Context(), newReceiver(t, rcNew, tt.scope))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}

			if tt.wantErr != nil {
				wantRefusedCreate(t, db, before)

				return
			}

			want := store.SCIMReceiverRow{
				ID: rcNew, Description: "Pages", BaseURL: "https://pages.example/scim/v2", ScopeOrgID: tt.wantScope,
				CreatedAt: now.Unix(),
			}

			if !sameRow(got, want) {
				t.Errorf("created = %+v, want %+v", got, want)
			}

			wantReceiverEvent(t, db.events(store.EventSCIMReceiverAdd), before, rcNew)
		})
	}
}

// sameRow is whether two receivers hold the same values, with the optional organization compared by value.
func sameRow(a, b store.SCIMReceiverRow) bool {
	scopeA, scopeB := "", ""

	if a.ScopeOrgID != nil {
		scopeA = "org:" + *a.ScopeOrgID
	}

	if b.ScopeOrgID != nil {
		scopeB = "org:" + *b.ScopeOrgID
	}

	a.ScopeOrgID, b.ScopeOrgID = nil, nil

	return a == b && scopeA == scopeB
}

// wantRefusedCreate is that a create the store refused left no receiver and no event.
func wantRefusedCreate(t *testing.T, db testDB, before int) {
	t.Helper()

	if count, events := db.count("SELECT count(*) FROM scim_receivers WHERE id = ?", rcNew),
		len(db.events(store.EventSCIMReceiverAdd)); count != 0 || events != before {
		t.Errorf("a refused create left %d receivers and %d events", count, events-before)
	}
}

// wantReceiverEvent is that the one new event is the administrator's, names the receiver and is dated at now.
func wantReceiverEvent(t *testing.T, events []auditRow, before int, target string) {
	t.Helper()

	if len(events) != before+1 {
		t.Fatalf("%d new events, want 1", len(events)-before)
	}

	if last := events[len(events)-1]; last.user != rcAdminID || last.target != target || last.at != now.Unix() {
		t.Errorf("event = %+v, want the administrator's, naming %s, at the instant of the write", last, target)
	}
}

// TestCreateSCIMReceiverIdIsNotReused: a collision on a generated id is a defect and writes no second event.
func TestCreateSCIMReceiverIdIsNotReused(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	_, err := db.store().CreateSCIMReceiver(t.Context(), newReceiver(t, scReceiverAll, nil))

	apiErr, classified := errors.AsType[*apierr.Error](err)
	if !classified || apiErr.Kind != apierr.Internal {
		t.Fatalf("err = %v, want a classified defect, which a client is never shown the cause of", err)
	}

	if got := len(db.events(store.EventSCIMReceiverAdd)); got != 0 {
		t.Errorf("a refused create left %d events", got)
	}
}

// TestCreatedReceiverIsMarkedForNothingYet: registering marks nothing; what it must be told is filled in by the
// reconcile, so a registration is one small write.
func TestCreatedReceiverIsMarkedForNothingYet(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	before := len(db.scimRows())

	_, err := db.store().CreateSCIMReceiver(t.Context(), newReceiver(t, rcNew, nil))
	if err != nil {
		t.Fatal(err)
	}

	if got := len(db.scimRows()); got != before {
		t.Errorf("registering added %d outbox rows, want none", got-before)
	}

	added, err := db.store().ReconcileSCIM(t.Context(), now)
	if err != nil || added == 0 {
		t.Fatalf("reconcile = %d, %v, want the rows the new receiver is missing", added, err)
	}

	for _, row := range db.scimRows() {
		if row.receiver == rcNew && row.state != "dirty" {
			t.Errorf("row %s is %s, want dirty", row, row.state)
		}
	}
}

// TestListAndGetSCIMReceivers: every receiver is listed, newest first with the id breaking a
// tie; a get returns the stored row or ErrNotFound.
func TestListAndGetSCIMReceivers(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	db.must("UPDATE scim_receivers SET created_at = ? WHERE id = ?", now.Unix()+10, scReceiverOrg1)

	listed, err := db.store().ListSCIMReceivers(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	want := []string{scReceiverOrg1, scReceiverOrg2, scReceiverAll}
	if got := receiverIDs(listed); !slices.Equal(got, want) {
		t.Errorf("list = %v, want %v", got, want)
	}

	found, err := db.store().GetSCIMReceiver(t.Context(), mustID(t, scReceiverAll))
	if err != nil || found.ScopeOrgID != nil || found.ID != scReceiverAll {
		t.Errorf("get = %+v, %v, want the receiver of everything", found, err)
	}

	scoped, err := db.store().GetSCIMReceiver(t.Context(), mustID(t, scReceiverOrg1))
	if err != nil || scoped.ScopeOrgID == nil || *scoped.ScopeOrgID != scOrgOne {
		t.Errorf("get = %+v, %v, want the receiver limited to the first organization", scoped, err)
	}

	_, err = db.store().GetSCIMReceiver(t.Context(), mustID(t, rcMissing))
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("get of a missing receiver = %v, want ErrNotFound", err)
	}
}

func mustID(t *testing.T, raw string) input.ID {
	t.Helper()

	id, err := input.ParseID(raw)
	if err != nil {
		t.Fatalf("id %q: %v", raw, err)
	}

	return id
}

// TestRemoveSCIMReceiverTakesItsOutboxWithIt: removing returns what the receiver held, deletes its outbox rows
// and no other receiver's, and a second removal finds nothing and records nothing.
func TestRemoveSCIMReceiverTakesItsOutboxWithIt(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	_, err := db.store().ReconcileSCIM(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}

	rowsOf := func(receiver string) int {
		return db.count("SELECT count(*) FROM scim_sync WHERE receiver_id = ?", receiver)
	}

	own, others := rowsOf(scReceiverOrg1), rowsOf(scReceiverAll)
	if own == 0 || others == 0 {
		t.Fatalf("setup: %d rows of the receiver and %d of another, want both", own, others)
	}

	want, _ := db.store().GetSCIMReceiver(t.Context(), mustID(t, scReceiverOrg1))

	removed, err := db.store().RemoveSCIMReceiver(t.Context(), mustID(t, scReceiverOrg1), now,
		scimActor(store.EventSCIMReceiverRemove, scReceiverOrg1))
	if err != nil || !sameRow(removed, want) {
		t.Fatalf("removed = %+v, %v, want what the receiver held, %+v", removed, err, want)
	}

	if db.count("SELECT count(*) FROM scim_receivers WHERE id = ?", scReceiverOrg1) != 0 || rowsOf(scReceiverOrg1) != 0 {
		t.Error("the receiver or its outbox rows remain")
	}

	if got := rowsOf(scReceiverAll); got != others {
		t.Errorf("%d outbox rows of another receiver remain, want %d", got, others)
	}

	_, err = db.store().RemoveSCIMReceiver(t.Context(), mustID(t, scReceiverOrg1), now.Add(time.Second),
		scimActor(store.EventSCIMReceiverRemove, scReceiverOrg1))
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a second removal = %v, want ErrNotFound", err)
	}

	wantReceiverEvent(t, db.events(store.EventSCIMReceiverRemove), 0, scReceiverOrg1)
}

// TestSCIMReceiverEventsHaveOneBatch: a change and its event are one batch, so neither stands without the other.
func TestSCIMReceiverEventsHaveOneBatch(t *testing.T) {
	t.Parallel()

	for name, call := range receiverCalls(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(failing(errStopRecording))
			_ = call(fake.store())

			if len(fake.calls) != 1 {
				t.Fatalf("exec called %d times, want one batch", len(fake.calls))
			}
		})
	}
}

// TestSCIMReceiverFailures: every operation's infrastructure failures are classified under its own codes and carry
// the client-safe description; a conflict is the caller's to map for a read and a defect for a write, whose
// only unique value is a generated id.
func TestSCIMReceiverFailures(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	id := mustID(t, rcNew)

	const description = "outbound receivers are temporarily unavailable"

	t.Run(opList, func(t *testing.T) {
		t.Parallel()
		runFailures(t, 1, store.CodeSCIMReceiverListFailed, store.CodeSCIMReceiverListRejected, description,
			func(s *store.Store) error { return lastErr(s.ListSCIMReceivers(ctx)) })
	})

	t.Run(opGet, func(t *testing.T) {
		t.Parallel()
		runFailures(t, 1, store.CodeSCIMReceiverReadFailed, store.CodeSCIMReceiverReadRejected, description,
			func(s *store.Store) error { return lastErr(s.GetSCIMReceiver(ctx, id)) })
	})

	// A write that changes no row is a refused scope or an absent receiver, which is the answer and not a defect, so
	// the empty result a harness case builds is left to the tests that name those answers.
	t.Run(opCreate, func(t *testing.T) {
		t.Parallel()
		runDefectFailuresExcept(t, 2, "one result too many", store.CodeSCIMReceiverCreateFailed,
			store.CodeSCIMReceiverCreateRejected, description, func(s *store.Store) error {
				return lastErr(s.CreateSCIMReceiver(ctx, newReceiver(t, rcNew, nil)))
			})
	})

	t.Run(opRemove, func(t *testing.T) {
		t.Parallel()
		runDefectFailuresExcept(t, 1, "one result too many", store.CodeSCIMReceiverRemoveFailed,
			store.CodeSCIMReceiverRemoveRejected, description, func(s *store.Store) error {
				return lastErr(s.RemoveSCIMReceiver(ctx, id, now, scimActor(store.EventSCIMReceiverRemove, id.String())))
			})
	})
}

// runDefectFailuresExcept is runDefectFailures without the one named case, for an operation whose answer to a
// result of the wrong size is a legitimate one (no row is an absent receiver).
func runDefectFailuresExcept(
	t *testing.T, statements int, skip, failed, rejected, description string, call func(*store.Store) error,
) {
	t.Helper()

	for _, f := range defectConflicts(infraFailures(statements, failed, rejected, description), rejected) {
		if f.name == skip {
			continue
		}

		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			checkFailure(t, call(fake.store()), f)
		})
	}
}

// receiverCall is one operation on a receiver, for the tests that run every operation the same way.
type receiverCall func(*store.Store) error

// receiverCalls are the operations that read a receiver back, each given the same id.
func receiverCalls(t *testing.T) map[string]receiverCall {
	t.Helper()

	ctx := context.Background()
	id := mustID(t, rcNew)

	return map[string]receiverCall{
		opList: func(s *store.Store) error { return lastErr(s.ListSCIMReceivers(ctx)) },
		opGet:  func(s *store.Store) error { return lastErr(s.GetSCIMReceiver(ctx, id)) },
		opCreate: func(s *store.Store) error {
			return lastErr(s.CreateSCIMReceiver(ctx, newReceiver(t, rcNew, nil)))
		},
		opRemove: func(s *store.Store) error {
			return lastErr(s.RemoveSCIMReceiver(ctx, id, now, scimActor(store.EventSCIMReceiverRemove, id.String())))
		},
	}
}

// TestSCIMReceiverDecodingDefects: a row of the wrong shape, or a write that changed more than it can, is a defect and
// never an absent receiver.
func TestSCIMReceiverDecodingDefects(t *testing.T) {
	t.Parallel()

	calls := receiverCalls(t)
	good := row("id", "d", "https://x.example", nil, int64(5))

	tests := []struct {
		name    string
		call    string
		results []store.Result
	}{
		{"a listed receiver a column short", opList, []store.Result{{Rows: [][]any{row("id")}}}},
		{"a receiver whose scope is an integer", opGet,
			[]store.Result{{Rows: [][]any{row("id", "d", "u", int64(7), int64(5))}}}},
		{"two receivers for one id", opGet, []store.Result{{Rows: [][]any{good, good}}}},
		// The audited insert is followed by its event, so a create's batch answers insert, event and read.
		{"a create that wrote two rows", opCreate, []store.Result{{Changes: 2}, {Changes: 1}, {Rows: [][]any{good}}}},
		{"a create that wrote one and read none", opCreate, []store.Result{{Changes: 1}, {Changes: 1}, {}}},
		{"a create that wrote one and read a malformed row", opCreate,
			[]store.Result{{Changes: 1}, {Changes: 1}, {Rows: [][]any{row("id")}}}},
		{"a removal that returned a malformed row", opRemove, []store.Result{{Rows: [][]any{row("id")}}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := calls[tt.call](newFake(outcome{results: tt.results, err: nil}).store())
			if err == nil || errors.Is(err, store.ErrNotFound) {
				t.Fatalf("err = %v, want a defect that is not an absent receiver", err)
			}
		})
	}
}
