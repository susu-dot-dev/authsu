//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the approval operations over the fake platform port: the arguments they send, the
// mapping of every outcome, and the failures. What the SQL decides is in approvals_sqlite_test.go.

const approvalsUnavailable = "approvals are temporarily unavailable"

// approvalRow is a stored approval as the read returns it.
func approvalReadRow(approvedAt any) []any {
	return row(apID(1), apAdmin, "DELETE /api/user/{id}", reqHash(1), approvalDetails, int64(1_700_000_000),
		int64(1_700_000_600), approvedAt, store.KindAPIKey, apRequester, apAgent, "203.0.113.7", "agent/1", "NL",
		nil, nil, nil, nil)
}

// approvedReadRow is an approval that was approved at the instant, from a connection that reported itself, by a
// request that had no agent.
func approvedReadRow(at int64) []any {
	read := approvalReadRow(at)
	read = with(read, 10, nil)

	return with(with(with(read, 14, "198.51.100.9"), 15, "b/2"), 16, "DE")
}

func TestApprovalDecoding(t *testing.T) {
	t.Parallel()

	approvedAt := int64(1_700_000_100)
	key := mustSealingKey(t).Recipient()

	tests := []struct {
		name string
		row  []any
		want store.Approval
	}{
		{"a pending approval", approvalReadRow(nil), store.Approval{
			ID: apID(1), UserID: apAdmin, Route: "DELETE /api/user/{id}", RequestHash: reqHash(1), Details: approvalDetails,
			CreatedAt: 1_700_000_000, ExpiresAt: 1_700_000_600, RequesterKind: store.KindAPIKey,
			RequesterSecretID: apRequester, RequesterAgentID: apAgent, RequesterIP: "203.0.113.7",
			RequesterUserAgent: "agent/1", RequesterCountry: "NL",
		}},
		{"a pending approval with a sealing key", with(approvalReadRow(nil), 17, key), store.Approval{
			ID: apID(1), UserID: apAdmin, Route: "DELETE /api/user/{id}", RequestHash: reqHash(1), Details: approvalDetails,
			CreatedAt: 1_700_000_000, ExpiresAt: 1_700_000_600, RequesterKind: store.KindAPIKey,
			RequesterSecretID: apRequester, RequesterAgentID: apAgent, RequesterIP: "203.0.113.7",
			RequesterUserAgent: "agent/1", RequesterCountry: "NL", SealingKey: key,
		}},
		{"an approved approval with an approver", approvedReadRow(approvedAt),
			store.Approval{
				ID: apID(1), UserID: apAdmin, Route: "DELETE /api/user/{id}", RequestHash: reqHash(1), Details: approvalDetails,
				CreatedAt: 1_700_000_000, ExpiresAt: 1_700_000_600, ApprovedAt: &approvedAt, RequesterKind: store.KindAPIKey,
				RequesterSecretID: apRequester, RequesterIP: "203.0.113.7", RequesterUserAgent: "agent/1",
				RequesterCountry: "NL", ApproverIP: "198.51.100.9", ApproverUserAgent: "b/2", ApproverCountry: "DE",
			}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(tt.row))

			got, err := fake.store().GetApproval(t.Context(), apAdmin, mustApprovalID(t, 1), now)
			if err != nil {
				t.Fatal(err)
			}

			gotApproved := got.ApprovedAt
			got.ApprovedAt, tt.want.ApprovedAt = nil, nil

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("approval = %+v, want %+v", got, tt.want)
			}

			if (gotApproved == nil) != (tt.row[7] == nil) || gotApproved != nil && *gotApproved != approvedAt {
				t.Errorf("ApprovedAt = %v, want %v", gotApproved, tt.row[7])
			}
		})
	}
}

// TestApprovalRowDefects: a row that does not have the shape the schema promises is a defect, never a value.
func TestApprovalRowDefects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		row  []any
	}{
		{"too few columns", approvalReadRow(nil)[:17]},
		{"too many columns", append(approvalReadRow(nil), "extra")},
		{"an id that is not text", with(approvalReadRow(nil), 0, int64(1))},
		{"a hash that is not a blob", with(approvalReadRow(nil), 3, "text")},
		{"details that are not text", with(approvalReadRow(nil), 4, []byte("{}"))},
		{"a time that is not an integer", with(approvalReadRow(nil), 5, 1.5)},
		{"an approval time that is not an integer", with(approvalReadRow(nil), 7, "now")},
		{"a null route", with(approvalReadRow(nil), 2, nil)},
		{"a null requester kind", with(approvalReadRow(nil), 8, nil)},
		{"a sealing key that is not a blob", with(approvalReadRow(nil), 17, "text")},
		{"a requester address that is not text", with(approvalReadRow(nil), 11, int64(1))},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := newFake(returning(tt.row)).store().GetApproval(t.Context(), apAdmin, mustApprovalID(t, 1), now)

			checkErr(t, err, defectOf(store.CodeApprovalLookupRejected))
		})
	}
}

func TestGetApprovalOutcomes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		out  outcome
		want error
	}{
		{"no row is not found", returning(), store.ErrNotFound},
		{"two rows are a defect", returning(approvalReadRow(nil), approvalReadRow(nil)), nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := newFake(tt.out).store().GetApproval(t.Context(), apAdmin, mustApprovalID(t, 1), now)

			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("error = %v, want %v", err, tt.want)
				}

				return
			}

			checkErr(t, err, defectOf(store.CodeApprovalLookupRejected))
		})
	}
}

func TestGetApprovalStatement(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	admin := store.ProtectedRole

	fake := newFake(returning())
	_, _ = fake.store().GetApproval(ctx, apAdmin, mustApprovalID(t, 1), now)

	statement := onlyStatement(t, fake)
	mustArgs(t, statement, apID(1), apAdmin, now.Unix(), admin)
}

func TestCreateApprovalStatements(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	admin := store.ProtectedRole

	fake := newFake(outcome{results: []store.Result{{}, {Changes: 1}, {Changes: 1}}})

	sealed := func(a *store.NewApproval) { a.SealingKey = mustSealingKey(t) }

	err := fake.store().CreateApproval(ctx, anApproval(t, 1, sealed))
	if err != nil {
		t.Fatal(err)
	}

	batch := fake.calls[0]
	if len(batch) != 3 {
		t.Fatalf("batch = %d statements, want sweep, insert and event", len(batch))
	}

	mustArgs(t, batch[0], now.Unix(), int64(50))

	mustArgs(t, batch[1], apID(1), apAdmin, "DELETE /api/user/{id}", reqHash(1), approvalDetails,
		mustSealingKey(t).Recipient(), store.KindAPIKey, apRequester, apAgent, "203.0.113.7", "agent/1", "NL",
		now.Unix(), now.Add(store.ApprovalPendingTTL).Unix(), admin, int64(store.MaxOpenApprovals))

	if !strings.Contains(batch[2].Query, "INSERT INTO audit_events") || batch[2].Args[2] != store.EventApprovalCreate ||
		batch[2].Args[8] != apID(1) {
		t.Errorf("event = %q %v, want a create event naming the approval", batch[2].Query, batch[2].Args)
	}
}

func TestApproveApprovalStatements(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	admin := store.ProtectedRole

	fake := newFake(decideResults(1, approvalReadRow(int64(1))))

	_, err := fake.store().ApproveApproval(ctx, anApprove(t, 1, time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	batch := fake.calls[0]
	if len(batch) != 4 {
		t.Fatalf("batch = %d statements, want sweep, update, event and read", len(batch))
	}

	at := now.Add(time.Minute)

	mustArgs(t, batch[1], at.Unix(), at.Add(store.ApprovalValidFor).Unix(), challengeHash(1), apCred,
		"198.51.100.9", "browser/2", "DE", apID(1), apAdmin, reqHash(1), admin)

	if batch[2].Args[2] != store.EventApprovalApprove || batch[2].Args[8] != apID(1) || batch[2].Args[1] != at.Unix() {
		t.Errorf("event args = %v, want an approve event at the approval naming it", batch[2].Args)
	}

	mustArgs(t, batch[3], apID(1), apAdmin, at.Unix(), admin)
}

func TestRejectApprovalStatements(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	admin := store.ProtectedRole

	fake := newFake(outcome{results: []store.Result{{}, {Changes: 1}, {Changes: 1}, {}}})

	err := fake.store().RejectApproval(ctx, apAdmin, mustApprovalID(t, 1), now,
		anEvent(store.EventApprovalReject))
	if err != nil {
		t.Fatal(err)
	}

	batch := fake.calls[0]

	mustArgs(t, batch[1], apID(1), apAdmin, now.Unix(), admin)

	if batch[2].Args[2] != store.EventApprovalReject || batch[2].Args[8] != apID(1) {
		t.Errorf("event args = %v, want a reject event naming the approval", batch[2].Args)
	}
}

func onlyStatement(t *testing.T, fake *fakeExec) store.Statement {
	t.Helper()

	if len(fake.calls) != 1 || len(fake.calls[0]) != 1 {
		t.Fatalf("calls = %v, want one batch of one statement", fake.calls)
	}

	return fake.calls[0][0]
}

func mustArgs(t *testing.T, statement store.Statement, want ...any) {
	t.Helper()

	if len(statement.Args) != len(want) {
		t.Fatalf("args = %v, want %v", statement.Args, want)
	}

	for i := range want {
		if got, ok := statement.Args[i].([]byte); ok {
			if string(got) != string(want[i].([]byte)) { //nolint:forcetypeassert // the test lists blobs as bytes
				t.Errorf("arg %d = %x, want %x", i+1, got, want[i])
			}

			continue
		}

		if statement.Args[i] != want[i] {
			t.Errorf("arg %d = %v, want %v", i+1, statement.Args[i], want[i])
		}
	}
}

func TestCreateApprovalOutcomes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		out    outcome
		change func(*store.NewApproval)
		want   error
		defect bool
		calls  int
	}{
		{name: "inserted", out: outcome{results: []store.Result{{}, {Changes: 1}, {Changes: 1}}}, calls: 1},
		{name: "nothing inserted", out: outcome{results: []store.Result{{}, {}, {}}}, want: store.ErrConflict, calls: 1},
		{name: "swept rows are not an insert", out: outcome{results: []store.Result{{Changes: 50}, {}, {}}},
			want: store.ErrConflict, calls: 1},
		{
			name: "two rows inserted", out: outcome{results: []store.Result{{}, {Changes: 2}, {Changes: 1}}},
			defect: true, calls: 1,
		},
		{name: "a request with no credential", change: func(a *store.NewApproval) { a.Audit.CredentialKind = "" },
			defect: true},
		{name: "a request with no credential id", change: func(a *store.NewApproval) { a.Audit.SecretID = "" },
			defect: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(tt.out)

			changes := []func(*store.NewApproval){}
			if tt.change != nil {
				changes = append(changes, tt.change)
			}

			err := fake.store().CreateApproval(t.Context(), anApproval(t, 1, changes...))

			switch {
			case tt.defect:
				checkErr(t, err, defectOf(store.CodeApprovalCreateRejected))
			case tt.want != nil:
				if !errors.Is(err, tt.want) {
					t.Fatalf("error = %v, want %v", err, tt.want)
				}
			default:
				checkErr(t, err, nil)
			}

			if len(fake.calls) != tt.calls {
				t.Errorf("exec called %d times, want %d", len(fake.calls), tt.calls)
			}
		})
	}
}

// decideResults is the results of a decision's batch: the sweep, the write, its event, and the read.
func decideResults(changes int64, rows ...[]any) outcome {
	return outcome{results: []store.Result{{}, {Changes: changes}, {Changes: min(changes, 1)}, {Rows: rows}}}
}

func TestDecisionOutcomes(t *testing.T) {
	t.Parallel()

	approvedAt := int64(1_700_000_100)

	tests := []struct {
		name   string
		out    outcome
		want   error
		defect bool
	}{
		{name: "applied", out: decideResults(1, approvalReadRow(approvedAt))},
		{name: "applied and the row is gone", out: decideResults(1)},
		{name: "not applied and no row", out: decideResults(0), want: store.ErrNotFound},
		{name: "not applied and the row is approved", out: decideResults(0, approvalReadRow(approvedAt)),
			want: store.ErrApprovalDecided},
		{name: "not applied and the row is pending", out: decideResults(0, approvalReadRow(nil)), want: store.ErrConflict},
		{name: "two rows changed", out: decideResults(2, approvalReadRow(approvedAt)), defect: true},
		{name: "two rows read", out: decideResults(0, approvalReadRow(nil), approvalReadRow(nil)), defect: true},
		{name: "a row that is not an approval", out: decideResults(0, row("x")), defect: true},
	}

	for _, tt := range tests {
		t.Run("approve/"+tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := newFake(tt.out).store().ApproveApproval(t.Context(), anApprove(t, 1, 0))

			checkDecision(t, err, tt.want, tt.defect, store.CodeApprovalApproveReject)

			if err == nil && len(tt.out.results[3].Rows) == 1 && got.ID != apID(1) {
				t.Errorf("approved = %+v, want the row as left", got)
			}
		})

		t.Run("reject/"+tt.name, func(t *testing.T) {
			t.Parallel()

			err := newFake(tt.out).store().RejectApproval(t.Context(), apAdmin, mustApprovalID(t, 1), now,
				anEvent(store.EventApprovalReject))

			checkDecision(t, err, tt.want, tt.defect, store.CodeApprovalRejectRejected)
		})
	}
}

func checkDecision(t *testing.T, err, want error, defect bool, code string) {
	t.Helper()

	switch {
	case defect:
		checkErr(t, err, defectOf(code))
	case want != nil:
		if !errors.Is(err, want) {
			t.Fatalf("error = %v, want %v", err, want)
		}

		if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
			t.Errorf("outcome %v is classified; the feature must decide that", err)
		}
	default:
		checkErr(t, err, nil)
	}
}

func TestApprovalFailures(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("get", func(t *testing.T) {
		t.Parallel()

		runFailures(t, 1, store.CodeApprovalLookupFailed, store.CodeApprovalLookupRejected, approvalsUnavailable,
			func(s *store.Store) error { return lastErr(s.GetApproval(ctx, apAdmin, mustApprovalID(t, 1), now)) })
	})

	t.Run("create", func(t *testing.T) {
		t.Parallel()

		runFailures(t, 3, store.CodeApprovalCreateFailed, store.CodeApprovalCreateRejected, approvalsUnavailable,
			func(s *store.Store) error { return s.CreateApproval(ctx, anApproval(t, 1)) })
	})

	t.Run("approve", func(t *testing.T) {
		t.Parallel()

		runFailures(t, 4, store.CodeApprovalApproveFailed, store.CodeApprovalApproveReject, approvalsUnavailable,
			func(s *store.Store) error { return lastErr(s.ApproveApproval(ctx, anApprove(t, 1, 0))) })
	})

	t.Run("reject", func(t *testing.T) {
		t.Parallel()

		runFailures(t, 4, store.CodeApprovalRejectFailed, store.CodeApprovalRejectRejected, approvalsUnavailable,
			func(s *store.Store) error {
				return s.RejectApproval(ctx, apAdmin, mustApprovalID(t, 1), now, anEvent(store.EventApprovalReject))
			})
	})
}
