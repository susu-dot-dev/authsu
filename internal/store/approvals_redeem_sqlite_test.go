//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the finding and the redemption of an approval against the migrations on real SQLite. What
// matters is the database's: an approval is found only for exactly its request, administrator and window, and is
// redeemed at most once however many requests race for it.

// spendHash is the request hash of the numbered request.
func spendHash(t *testing.T, n int) input.RequestHash {
	t.Helper()

	return mustRequestHash(t, reqHash(n))
}

// approvedWorld is an approval world with the numbered approvals created and approved at the offset from now.
func approvedWorld(t *testing.T, approved ...int) testDB {
	t.Helper()

	db := approvalWorld(t)

	for _, n := range approved {
		db.mustCreate(n)
		db.mustApprove(n, time.Second)
	}

	return db
}

// TestMatchApproval: an approval is found for exactly the administrator, the request and the window that were
// approved, an approved one before a pending one, and the answer says which.
func TestMatchApproval(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		setup func(testDB)
		user  string
		hash  int
		after time.Duration
		want  *store.ApprovalMatch
	}{
		{name: "a pending approval of the request", user: apAdmin, hash: 1,
			setup: func(d testDB) { d.mustCreate(1) }, want: &store.ApprovalMatch{ID: apID(1), Approved: false}},
		{name: "an approved approval of the request", user: apAdmin, hash: 1,
			setup: func(d testDB) { d.mustCreate(1); d.mustApprove(1, time.Second) },
			want:  &store.ApprovalMatch{ID: apID(1), Approved: true}},
		{name: "no approval", user: apAdmin, hash: 1, setup: func(testDB) {}},
		{name: "another request", user: apAdmin, hash: 2, setup: func(d testDB) { d.mustCreate(1) }},
		{name: "another administrator", user: apAdmin2, hash: 1, setup: func(d testDB) { d.mustCreate(1) }},
		{name: "a member", user: apMember, hash: 1, setup: func(d testDB) { d.mustCreate(1) }},
		{name: "a pending approval at its expiry", user: apAdmin, hash: 1, after: store.ApprovalPendingTTL,
			setup: func(d testDB) { d.mustCreate(1) }},
		{name: "a pending approval a second before its expiry", user: apAdmin, hash: 1,
			after: store.ApprovalPendingTTL - time.Second, setup: func(d testDB) { d.mustCreate(1) },
			want: &store.ApprovalMatch{ID: apID(1), Approved: false}},
		{name: "an approved approval at the end of its window", user: apAdmin, hash: 1,
			after: time.Second + store.ApprovalValidFor,
			setup: func(d testDB) { d.mustCreate(1); d.mustApprove(1, time.Second) }},
		{name: "an administrator demoted since", user: apAdmin, hash: 1, setup: func(d testDB) {
			d.mustCreate(1)
			d.must("UPDATE users SET role = 'member' WHERE id = ?", apAdmin)
		}},
		{name: "an administrator revoked since", user: apAdmin, hash: 1, setup: func(d testDB) {
			d.mustCreate(1)
			d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), apAdmin)
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := approvalWorld(t)
			tt.setup(db)

			got, found, err := db.store().MatchApproval(t.Context(), tt.user, spendHash(t, tt.hash), now.Add(tt.after))
			if err != nil {
				t.Fatal(err)
			}

			if found != (tt.want != nil) || (tt.want != nil && got != *tt.want) {
				t.Errorf("MatchApproval = %+v, %t, want %+v", got, found, tt.want)
			}
		})
	}
}

// TestMatchApprovalPrefersTheApprovedOne: a request that was approved is found as approved even when a retry before
// the approval made another pending approval of the same request, and the newest of two pending ones is found.
func TestMatchApprovalPrefersTheApprovedOne(t *testing.T) {
	t.Parallel()

	same := func(n int) func(*store.NewApproval) {
		return func(a *store.NewApproval) {
			a.RequestHash = spendHash(t, 1)
			a.CreatedAt = now.Add(time.Duration(n) * time.Second)
		}
	}

	db := approvalWorld(t)
	db.mustCreate(1, same(0))
	db.mustCreate(2, same(5))
	db.mustApprove(1, 6*time.Second)

	got, found, err := db.store().MatchApproval(t.Context(), apAdmin, spendHash(t, 1), now.Add(7*time.Second))
	if err != nil || !found || got != (store.ApprovalMatch{ID: apID(1), Approved: true}) {
		t.Errorf("MatchApproval = %+v, %t, %v, want the approved one though a newer is pending", got, found, err)
	}

	db = approvalWorld(t)
	db.mustCreate(1, same(0))
	db.mustCreate(2, same(5))

	got, found, err = db.store().MatchApproval(t.Context(), apAdmin, spendHash(t, 1), now.Add(7*time.Second))
	if err != nil || !found || got != (store.ApprovalMatch{ID: apID(2), Approved: false}) {
		t.Errorf("MatchApproval = %+v, %t, %v, want the newest of two pending ones", got, found, err)
	}
}

// redeem is the redemption of the numbered approval by the owner it names, at the offset from now.
func redeem(t *testing.T, db testDB, owner string, n int, after time.Duration) bool {
	t.Helper()

	redeemed, err := db.store().RedeemApproval(t.Context(), store.Redeem{
		ID: apID(n), UserID: owner, RequestHash: spendHash(t, n), At: now.Add(after),
		Audit: anEvent(store.EventApprovalUse, forUser(owner), asRequester),
	})
	if err != nil {
		t.Errorf("RedeemApproval failed: %v", err)
	}

	return redeemed
}

// redeemCase is a redemption of approval 1, which is approved a second after now, and whether it takes it.
type redeemCase struct {
	name  string
	setup func(testDB)
	owner string
	n     int
	after time.Duration
	want  bool
}

func redeemCases() []redeemCase {
	demote := func(d testDB) { d.must("UPDATE users SET role = 'member' WHERE id = ?", apAdmin) }
	revoke := func(d testDB) { d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), apAdmin) }
	otherHash := func(d testDB) {
		d.mustCreate(2)
		d.mustApprove(2, time.Second)
		d.must("UPDATE approvals SET request_hash = ? WHERE id = ?", reqHash(7), apID(2))
	}
	last := time.Second + store.ApprovalValidFor

	return []redeemCase{
		{"an approved approval", nil, apAdmin, 1, 2 * time.Second, true},
		{"an approval that does not exist", nil, apAdmin, 9, 2 * time.Second, false},
		{"a pending approval", func(d testDB) { d.mustCreate(2) }, apAdmin, 2, 2 * time.Second, false},
		{"another administrator's approval", nil, apAdmin2, 1, 2 * time.Second, false},
		{"an approval of another request", otherHash, apAdmin, 2, 2 * time.Second, false},
		{"an approval a second before its end", nil, apAdmin, 1, last - time.Second, true},
		{"an approval at the end of its window", nil, apAdmin, 1, last, false},
		{"an approval long expired", nil, apAdmin, 1, 24 * time.Hour, false},
		{"an administrator demoted since", demote, apAdmin, 1, 2 * time.Second, false},
		{"an administrator revoked since", revoke, apAdmin, 1, 2 * time.Second, false},
	}
}

// TestRedeemApproval: an approved approval is redeemed once, while it is valid, by its owner who is still an
// administrator; every other case redeems nothing and records nothing.
func TestRedeemApproval(t *testing.T) {
	t.Parallel()

	for _, tc := range redeemCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db := approvedWorld(t, 1)

			if tc.setup != nil {
				tc.setup(db)
			}

			before := db.approvalCount()

			got := redeem(t, db, tc.owner, tc.n, tc.after)
			if got != tc.want {
				t.Fatalf("RedeemApproval = %t, want %t", got, tc.want)
			}

			wantRedemption(t, db, tc, before)
		})
	}
}

// wantRedemption checks what a redemption left: the approval gone and one event naming it, or nothing changed.
func wantRedemption(t *testing.T, db testDB, tc redeemCase, before int) {
	t.Helper()

	events := db.events(store.EventApprovalUse)

	if !tc.want {
		// The sweep of an expired row is the only thing that may remove an approval here.
		if db.approvalCount() < before-1 || len(events) != 0 {
			t.Errorf("a refused redemption left %d approvals (had %d) and %d events", db.approvalCount(), before,
				len(events))
		}

		return
	}

	if db.approvalCount() != before-1 {
		t.Errorf("%d approvals remain, want the one redeemed to be gone", db.approvalCount())
	}

	wantUseEvent(t, events, tc)
}

func wantUseEvent(t *testing.T, events []auditRow, tc redeemCase) {
	t.Helper()

	if len(events) != 1 {
		t.Fatalf("%d approval.use events, want 1", len(events))
	}

	event := events[0]

	if event.approval != apID(tc.n) || event.target != apID(tc.n) || event.user != tc.owner {
		t.Errorf("event = %+v, want one that names the approval as its target and authority, in the owner's history", event)
	}

	if event.secretID != apRequester || event.kind != store.KindAPIKey {
		t.Errorf("event = %+v, want the credential that presented the approval", event)
	}
}

// TestAnApprovalIsRedeemedOnceUnderARace: requests that hold the same approval cannot all redeem it, which the
// database decides and not the read that found the approval.
func TestAnApprovalIsRedeemedOnceUnderARace(t *testing.T) {
	t.Parallel()

	const racers = 8

	db := approvedWorld(t, 1)

	var (
		wait     sync.WaitGroup
		redeemed atomic.Int64
	)

	for i := range racers {
		wait.Go(func() {
			got, err := db.store().RedeemApproval(t.Context(), store.Redeem{
				ID: apID(1), UserID: apAdmin, RequestHash: spendHash(t, 1),
				At:    now.Add(2*time.Second + time.Duration(i)*time.Millisecond),
				Audit: anEvent(store.EventApprovalUse, forUser(apAdmin), asRequester),
			})
			if err != nil {
				t.Errorf("a racing redemption failed with %v", err)
			}

			if got {
				redeemed.Add(1)
			}
		})
	}

	wait.Wait()

	if redeemed.Load() != 1 || len(db.events(store.EventApprovalUse)) != 1 {
		t.Errorf("%d redemptions and %d events, want 1 and 1", redeemed.Load(), len(db.events(store.EventApprovalUse)))
	}
}

// TestAuditEventsTakeAnApprovalIDOrNone: the approval column holds a plain id, is NULL without one, and refuses
// what is not an id; it does not refer to the approval, which is deleted when it is used.
func TestAuditEventsTakeAnApprovalIDOrNone(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		id      any
		refused bool
	}{
		{"an id of no approval", apID(9), false},
		{"none", nil, false},
		{"not an id", "not-an-id", true},
		{"upper case", "01900000-0000-7000-8000-00000000ABCD", true},
		{"a number", 7, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := approvalWorld(t).try(
				"INSERT INTO audit_events (id, at, type, user_id, approval_id) VALUES (?, ?, 'x', ?, ?)",
				eventID(1), now.Unix(), apAdmin, tc.id)
			if (err != nil) != tc.refused {
				t.Errorf("error = %v, want refused = %v", err, tc.refused)
			}
		})
	}
}
