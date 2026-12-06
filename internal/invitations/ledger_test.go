package invitations_test

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// ledger is approvals as the store keeps them, for a test that drives a request through its whole life: an
// approval is found only for its administrator, its exact request and its window, an approved one before a
// pending one; it is used up by one redemption; and an administrator holds a bounded number of open ones.
// store/approvals_redeem_sqlite_test.go holds the real store to the same rules.
type ledger struct {
	mu   sync.Mutex
	now  func() time.Time
	rows []*ledgerRow
	// nextID numbers the approvals it creates, so each is distinct.
	nextID int
	// demoted is the administrators who no longer hold the standing an approval was given for.
	demoted map[string]bool

	// matches, creates and redemptions count the calls.
	matches, creates, redemptions int
}

type ledgerRow struct {
	id, user  string
	hash      string
	approved  bool
	createdAt time.Time
	expiresAt time.Time
}

func newLedger(now func() time.Time) *ledger {
	return &ledger{now: now, demoted: map[string]bool{}}
}

func (l *ledger) MatchApproval(
	_ context.Context, userID string, hash input.RequestHash, now time.Time,
) (store.ApprovalMatch, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.matches++

	found := slices.DeleteFunc(slices.Clone(l.rows), func(row *ledgerRow) bool {
		return !l.live(row, userID, now) || row.hash != string(hash.Bytes())
	})

	if len(found) == 0 {
		return store.ApprovalMatch{}, false, nil
	}

	// An approved row first, then the newest, as the store orders them.
	best := slices.MinFunc(found, func(a, b *ledgerRow) int {
		return cmp.Or(
			cmp.Compare(boolRank(!a.approved), boolRank(!b.approved)),
			b.createdAt.Compare(a.createdAt),
		)
	})

	return store.ApprovalMatch{ID: best.id, Approved: best.approved}, true, nil
}

func boolRank(b bool) int {
	if b {
		return 1
	}

	return 0
}

func (l *ledger) RedeemApproval(_ context.Context, redeem store.Redeem) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.redemptions++

	at := slices.IndexFunc(l.rows, func(row *ledgerRow) bool {
		return row.id == redeem.ID && row.approved && l.live(row, redeem.UserID, redeem.At) &&
			row.hash == string(redeem.RequestHash.Bytes())
	})
	if at < 0 {
		return false, nil
	}

	l.rows = slices.Delete(l.rows, at, at+1)

	return true, nil
}

func (l *ledger) CreateApproval(_ context.Context, approval store.NewApproval) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.creates++

	open := 0

	for _, row := range l.rows {
		if l.live(row, approval.UserID, l.now()) {
			open++
		}
	}

	if l.demoted[approval.UserID] || open >= store.MaxOpenApprovals {
		return store.ErrConflict
	}

	l.rows = append(l.rows, &ledgerRow{
		id: approval.ID, user: approval.UserID, hash: string(approval.RequestHash.Bytes()),
		createdAt: approval.CreatedAt, expiresAt: approval.CreatedAt.Add(store.ApprovalPendingTTL),
	})

	return nil
}

// approve is the administrator deciding the approval, for the approved window from now.
func (l *ledger) approve(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	for _, row := range l.rows {
		if row.id == id {
			row.approved, row.expiresAt = true, l.now().Add(store.ApprovalValidFor)
		}
	}
}

// holds is how many approvals are stored.
func (l *ledger) holds() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.rows)
}

// newID numbers new approvals, the id a request that makes one is told.
func (l *ledger) newID() string {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.nextID++

	return fmt.Sprintf("01890000-0000-7000-8000-%012x", 0x2000+l.nextID)
}

// live is whether the row is the administrator's, unexpired at the instant, and its owner still an administrator.
func (l *ledger) live(row *ledgerRow, user string, at time.Time) bool {
	return row.user == user && row.expiresAt.After(at) && !l.demoted[user]
}
