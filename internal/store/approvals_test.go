//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the approval operations over the fake platform port: the arguments they send, the
// mapping of every outcome, and the failures. What the SQL decides is in approvals_sqlite_test.go.

const approvalsUnavailable = "approvals are temporarily unavailable"

// approvalRow is a stored approval as the read returns it.
func approvalReadRow(approvedAt any) []any {
	return row(apID(1), apAdmin, "DELETE /api/user/{id}", reqHash(1), approvalDetails, int64(1_700_000_000),
		int64(1_700_000_600), approvedAt, store.KindAPIKey, apRequester, apAgent, "203.0.113.7", "agent/1", "NL",
		nil, nil, nil, nil, input.ApprovalLevelPlatformAdmin, input.ApprovalTargetPlatform, nil)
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
			Level: input.ApprovalLevelPlatformAdmin, TargetKind: input.ApprovalTargetPlatform,
		}},
		{"a pending approval with a sealing key", with(approvalReadRow(nil), 17, key), store.Approval{
			ID: apID(1), UserID: apAdmin, Route: "DELETE /api/user/{id}", RequestHash: reqHash(1), Details: approvalDetails,
			CreatedAt: 1_700_000_000, ExpiresAt: 1_700_000_600, RequesterKind: store.KindAPIKey,
			RequesterSecretID: apRequester, RequesterAgentID: apAgent, RequesterIP: "203.0.113.7",
			RequesterUserAgent: "agent/1", RequesterCountry: "NL", SealingKey: key,
			Level: input.ApprovalLevelPlatformAdmin, TargetKind: input.ApprovalTargetPlatform,
		}},
		{"an approved approval with an approver", approvedReadRow(approvedAt),
			store.Approval{
				ID: apID(1), UserID: apAdmin, Route: "DELETE /api/user/{id}", RequestHash: reqHash(1), Details: approvalDetails,
				CreatedAt: 1_700_000_000, ExpiresAt: 1_700_000_600, ApprovedAt: &approvedAt, RequesterKind: store.KindAPIKey,
				RequesterSecretID: apRequester, RequesterIP: "203.0.113.7", RequesterUserAgent: "agent/1",
				RequesterCountry: "NL", ApproverIP: "198.51.100.9", ApproverUserAgent: "b/2", ApproverCountry: "DE",
				Level: input.ApprovalLevelPlatformAdmin, TargetKind: input.ApprovalTargetPlatform,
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
		{"too few columns", approvalReadRow(nil)[:20]},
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
		{"a level that is not text", with(approvalReadRow(nil), 18, int64(1))},
		{"a null level", with(approvalReadRow(nil), 18, nil)},
		{"a target kind that is not text", with(approvalReadRow(nil), 19, int64(1))},
		{"a target id that is not text", with(approvalReadRow(nil), 20, int64(1))},
		{"a level nobody knows", with(approvalReadRow(nil), 18, "root")},
		{"an empty level", with(approvalReadRow(nil), 18, "")},
		{"a target kind nobody knows", with(approvalReadRow(nil), 19, "grant")},
		{"a platform target with an id", with(approvalReadRow(nil), 20, apMember)},
		{"a member target with no id", with(with(approvalReadRow(nil), 19, input.ApprovalTargetMember), 20, nil)},
		{"a member target with a malformed id", with(with(approvalReadRow(nil), 19, input.ApprovalTargetMember), 20, "x")},
		{"an organization administrator over nothing",
			with(with(approvalReadRow(nil), 18, input.ApprovalLevelOrgAdmin), 19, input.ApprovalTargetNone)},
		{"an organization administrator over the platform", with(approvalReadRow(nil), 18, input.ApprovalLevelOrgAdmin)},
		{"an organization administrator over a key", with(with(with(approvalReadRow(nil), 18, input.ApprovalLevelOrgAdmin),
			19, input.ApprovalTargetKey), 20, apMember)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := newFake(returning(tt.row)).store().GetApproval(t.Context(), apAdmin, mustApprovalID(t, 1), now)

			checkErr(t, err, defectOf(store.CodeApprovalLookupRejected))
		})
	}
}

// TestCreateApprovalRefusesAPairingNoRequestCanMean: a level and a target that input.CheckApprovalScope refuses are the
// caller's defect, and nothing is sent to the database for them.
func TestCreateApprovalRefusesAPairingNoRequestCanMean(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{
		input.ApprovalTargetNone, input.ApprovalTargetPlatform, input.ApprovalTargetKey, input.ApprovalTargetAgent,
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			id := apMember
			if kind == input.ApprovalTargetNone || kind == input.ApprovalTargetPlatform {
				id = ""
			}

			fake := newFake()

			err := fake.store().CreateApproval(t.Context(), anApproval(t, 1, func(a *store.NewApproval) {
				a.Level = mustLevel(t, input.ApprovalLevelOrgAdmin)
				a.Target = mustTarget(t, kind, id)
			}))

			checkErr(t, err, defectOf(store.CodeApprovalCreateRejected))

			if len(fake.calls) != 0 {
				t.Errorf("%d batches were sent for a pairing no request can mean", len(fake.calls))
			}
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

	fake := newFake(outcome{results: []store.Result{{}, {Changes: 1}, {Changes: 1}, {}}})

	sealed := func(a *store.NewApproval) {
		a.SealingKey = mustSealingKey(t)
		a.Level = mustLevel(t, input.ApprovalLevelOrgAdmin)
		a.Target = mustTarget(t, input.ApprovalTargetMember, apMember)
	}

	err := fake.store().CreateApproval(ctx, anApproval(t, 1, sealed))
	if err != nil {
		t.Fatal(err)
	}

	batch := fake.calls[0]
	if len(batch) != 4 {
		t.Fatalf("batch = %d statements, want sweep, insert, event and the standing read", len(batch))
	}

	mustArgs(t, batch[0], now.Unix(), int64(50))

	mustArgs(t, batch[1], apID(1), apAdmin, "DELETE /api/user/{id}", reqHash(1), approvalDetails,
		mustSealingKey(t).Recipient(), store.KindAPIKey, apRequester, apAgent, "203.0.113.7", "agent/1", "NL",
		now.Unix(), now.Add(store.ApprovalPendingTTL).Unix(), admin, int64(store.MaxOpenApprovals),
		input.ApprovalLevelOrgAdmin, apMember, input.ApprovalTargetMember)

	if !strings.Contains(batch[2].Query, "INSERT INTO audit_events") || batch[2].Args[2] != store.EventApprovalCreate ||
		batch[2].Args[8] != apID(1) {
		t.Errorf("event = %q %v, want a create event naming the approval", batch[2].Query, batch[2].Args)
	}

	mustArgs(t, batch[3], apAdmin, now.Unix(), admin, int64(store.MaxOpenApprovals), input.ApprovalLevelOrgAdmin,
		apMember, input.ApprovalTargetMember)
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

//nolint:funlen // the case table is the test; splitting it would only scatter the cases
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
		{name: "inserted", out: outcome{results: []store.Result{{}, {Changes: 1}, {Changes: 1}, {}}}, calls: 1},
		{name: "nothing inserted and no account", out: outcome{results: []store.Result{{}, {}, {}, {}}},
			want: store.ErrAccountRevoked, calls: 1},
		{name: "nothing inserted and the account is revoked", out: standingOutcome(false, true, true, true, true),
			want: store.ErrAccountRevoked, calls: 1},
		{name: "nothing inserted and the level is not held", out: standingOutcome(true, false, true, true, true),
			want: store.ErrApprovalStanding, calls: 1},
		{name: "nothing inserted and the target is seen but not theirs", out: standingOutcome(true, true, false, true, true),
			want: store.ErrApprovalStanding, calls: 1},
		{name: "nothing inserted and the target is not even seen", out: standingOutcome(true, true, false, false, true),
			want: store.ErrApprovalTargetHidden, calls: 1},
		{name: "nothing inserted and neither is held", out: standingOutcome(true, false, false, true, true),
			want: store.ErrApprovalStanding, calls: 1},
		{name: "nothing inserted at the limit", out: standingOutcome(true, true, true, true, false),
			want: store.ErrApprovalLimit, calls: 1},
		{name: "swept rows are not an insert", out: outcome{results: []store.Result{{Changes: 50}, {}, {}, {}}},
			want: store.ErrAccountRevoked, calls: 1},
		{name: "nothing inserted though every condition held", out: standingOutcome(true, true, true, true, true),
			defect: true, calls: 1},
		{name: "a standing row that is not four booleans", out: outcome{results: []store.Result{
			{}, {}, {}, {Rows: [][]any{row("x")}}}}, defect: true, calls: 1},
		{
			name: "two rows inserted", out: outcome{results: []store.Result{{}, {Changes: 2}, {Changes: 1}, {}}},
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

// standingOutcome is the results of a create that inserted nothing, with the owner's state the standing read saw.
func standingOutcome(live, levelHeld, targetOwned, targetSeen, underLimit bool) outcome {
	flag := func(on bool) int64 {
		if on {
			return 1
		}

		return 0
	}

	return outcome{results: []store.Result{
		{}, {}, {}, {Rows: [][]any{row(flag(live), flag(levelHeld), flag(targetOwned), flag(targetSeen), flag(underLimit))}},
	}}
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

		runFailures(t, 4, store.CodeApprovalCreateFailed, store.CodeApprovalCreateRejected, approvalsUnavailable,
			func(s *store.Store) error { return s.CreateApproval(ctx, anApproval(t, 1)) })
	})

	t.Run("match", func(t *testing.T) {
		t.Parallel()

		runFailures(t, 1, store.CodeApprovalMatchFailed, store.CodeApprovalMatchRejected, approvalsUnavailable,
			func(s *store.Store) error {
				return lastErr2(s.MatchApproval(ctx, apAdmin, mustRequestHash(t, reqHash(1)), now))
			})
	})

	t.Run("redeem", func(t *testing.T) {
		t.Parallel()

		runFailures(t, 2, store.CodeApprovalRedeemFailed, store.CodeApprovalRedeemRejected, approvalsUnavailable,
			func(s *store.Store) error { return lastErr(s.RedeemApproval(ctx, aRedeem(t, 1))) })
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

// aRedeem is the redemption of the numbered approval of apAdmin at now, made with an API key of an agent.
func aRedeem(tb testing.TB, n int) store.Redeem {
	tb.Helper()

	return store.Redeem{
		ID: apID(n), UserID: apAdmin, RequestHash: mustRequestHash(tb, reqHash(n)), At: now,
		Audit: anEvent(store.EventApprovalUse, forUser(apAdmin), asRequester),
	}
}

// TestRedeemApprovalStatements: the redemption is one delete followed by its event, bound to the approval, its
// owner, its hash and the instant, and the event names the approval twice, as what was used and what authorised.
func TestRedeemApprovalStatements(t *testing.T) {
	t.Parallel()

	fake := newFake(outcome{results: []store.Result{{Changes: 1}, {Changes: 1}}})

	redeemed, err := fake.store().RedeemApproval(t.Context(), aRedeem(t, 1))
	if err != nil || !redeemed {
		t.Fatalf("RedeemApproval = %t, %v, want true", redeemed, err)
	}

	batch := fake.calls[0]
	if len(batch) != 2 {
		t.Fatalf("batch = %d statements, want the delete and its event", len(batch))
	}

	mustArgs(t, batch[0], apID(1), apAdmin, reqHash(1), now.Unix(), store.ProtectedRole)

	want := anEvent(store.EventApprovalUse, forUser(apAdmin), asRequester, withTarget(apID(1)))
	want.ApprovalID = apID(1)

	mustArgs(t, batch[1], eventArgs(want, firstEventID, now)...)

	if !strings.Contains(batch[1].Query, "WHERE changes() > 0") {
		t.Errorf("event = %q, want it written only if the approval was deleted", batch[1].Query)
	}
}

func TestRedeemApprovalOutcomes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		out    outcome
		want   bool
		defect bool
	}{
		{name: "redeemed", out: outcome{results: []store.Result{{Changes: 1}, {Changes: 1}}}, want: true},
		{name: "nothing to redeem", out: outcome{results: []store.Result{{}, {}}}},
		{name: "two rows deleted", out: outcome{results: []store.Result{{Changes: 2}, {Changes: 1}}}, defect: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := newFake(tt.out).store().RedeemApproval(t.Context(), aRedeem(t, 1))

			if tt.defect {
				checkErr(t, err, defectOf(store.CodeApprovalRedeemRejected))

				return
			}

			if err != nil || got != tt.want {
				t.Errorf("RedeemApproval = %t, %v, want %t", got, err, tt.want)
			}
		})
	}
}

func TestMatchApprovalStatement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rows [][]any
		want store.ApprovalMatch
		ok   bool
	}{
		{name: "none"},
		{name: "a pending approval", rows: [][]any{{apID(1), nil}}, want: store.ApprovalMatch{ID: apID(1)}, ok: true},
		{name: "an approved approval", rows: [][]any{{apID(1), int64(5)}},
			want: store.ApprovalMatch{ID: apID(1), Approved: true}, ok: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(tt.rows...))

			got, ok, err := fake.store().MatchApproval(t.Context(), apAdmin, mustRequestHash(t, reqHash(1)), now)
			if err != nil || ok != tt.ok || got != tt.want {
				t.Errorf("MatchApproval = %+v, %t, %v, want %+v, %t", got, ok, err, tt.want, tt.ok)
			}

			mustArgs(t, onlyStatement(t, fake), apAdmin, reqHash(1), now.Unix(), store.ProtectedRole)
		})
	}
}

// TestApprovalNamesAreInputs: the level and target names the SQL compares with are the ones internal/input parses,
// so a name cannot be renamed in one place and keep matching in the other, and every name is compared somewhere.
func TestApprovalNamesAreInputs(t *testing.T) {
	t.Parallel()

	query := store.ApprovalQueryText()

	for name, spelled := range store.ApprovalNames() {
		if name != spelled {
			t.Errorf("the store spells %q where the table has %q", spelled, name)
		}

		if !strings.Contains(query, "'"+name+"'") && name != "none" {
			t.Errorf("no approval statement compares with %q", name)
		}
	}

	for _, name := range []string{
		input.ApprovalLevelUser, input.ApprovalLevelOrgAdmin, input.ApprovalLevelPlatformAdmin,
		input.ApprovalTargetNone, input.ApprovalTargetKey, input.ApprovalTargetAgent, input.ApprovalTargetMember,
		input.ApprovalTargetOrg, input.ApprovalTargetPlatform,
	} {
		if _, known := store.ApprovalNames()[name]; !known {
			t.Errorf("the store does not know %q, which input parses", name)
		}
	}
}

// TestStandingSpellingsAreOneText: the statements spell the owner's standing for their own row alias and role
// placeholder, and nothing else differs, so a change made to one and not the others fails here.
func TestStandingSpellingsAreOneText(t *testing.T) {
	t.Parallel()

	spellings := store.ApprovalStandings()

	normal := func(s store.ApprovalStanding) string {
		row := regexp.MustCompile(`\b`+regexp.QuoteMeta(s.Row)+`\.`).ReplaceAllString(s.Text, "ROW.")

		return strings.Replace(row, "ou.role = "+s.Role, "ou.role = ROLE", 1)
	}

	for _, s := range spellings[1:] {
		if got, want := normal(s), normal(spellings[0]); got != want {
			t.Errorf("the standing for %s with the role at %s differs from the first:\n%s\nwant\n%s", s.Row, s.Role, got, want)
		}
	}
}

// TestCreateSpellingsAreOneText: the create's insert and standing read number their placeholders separately, and
// are the same condition once the numbers are taken out.
func TestCreateSpellingsAreOneText(t *testing.T) {
	t.Parallel()

	placeholder := regexp.MustCompile(`\?\d+`)

	for name, pair := range store.ApprovalConditions() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The insert has the owner's role at ?15 and the owner's row as u, as the read has at ?3: the same
			// conditions, in the order their placeholders appear, written for different numbers.
			if got, want := placeholder.ReplaceAllString(pair[0], "?"), placeholder.ReplaceAllString(pair[1], "?"); got != want {
				t.Errorf("the insert's spelling differs from the read's:\n%s\nwant\n%s", got, want)
			}
		})
	}
}
