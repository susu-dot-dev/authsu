package store_test

import (
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file holds the fixtures the real-SQLite revocation tests share, and the check that a refused
// revocation takes nothing the account holds. Who may revoke whom is policy_matrix_test.go's.

const (
	rvInvitation = "01900000-0000-7000-8000-0000000b0001"
)

// rvAccount is the n-th account of the file.
func rvAccount(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-0000000b01%02d", n) }

// rvOrg is the n-th organization of the file.
func rvOrg(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-0000000b02%02d", n) }

// TestRevokeUserTakesEverythingTheAccountHoldsOrNothing: a refused revocation leaves the target's
// sessions and agents alone, whichever caller was refused.
func TestRevokeUserTakesEverythingTheAccountHoldsOrNothing(t *testing.T) {
	t.Parallel()

	for _, overrides := range []bool{false, true} {
		t.Run("override "+strconv.FormatBool(overrides), func(t *testing.T) {
			t.Parallel()

			// The only platform administrator is a member of an organization the actor looks after.
			db := openDB(t, "")
			pmWorldOf([3]pmTrait{{administers: true}, {platform: true}, {}}, [3]int{1, 1, 1}).write(db)

			db.must("INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) "+
				"VALUES (?, ?, ?, ?, 0, '{}', ?)", sqCredential, hashOf(61), rvAccount(2), hashOf(62), now.Unix())
			db.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'session', ?, ?, ?)",
				grantSession, hashOf(63), farFuture.Unix(), now.Unix())
			db.must("INSERT INTO sessions (id, kind, user_id, credential_id, granted_from) VALUES (?, 'session', ?, ?, ?)",
				grantSession, rvAccount(2), sqCredential, hashOf(64))
			db.must("INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'bot', '[]', ?)",
				grantAgent, rvAccount(2), now.Unix())

			actor := store.ActorFor(rvAccount(1), overrides)

			_, err := db.store().RevokeUser(t.Context(), mustUserID(t, rvAccount(2)), actor, now)
			if !errors.Is(err, store.ErrLastAdmin) && !errors.Is(err, store.ErrPlatformAdminTarget) {
				t.Fatalf("RevokeUser = %v, want a refusal", err)
			}

			if got := db.count("SELECT count(*) FROM secrets WHERE id = ? AND revoked_at IS NOT NULL", grantSession); got != 0 {
				t.Errorf("the refused revocation revoked %d sessions", got)
			}

			if got := db.count("SELECT count(*) FROM agents WHERE id = ? AND revoked_at IS NOT NULL", grantAgent); got != 0 {
				t.Errorf("the refused revocation revoked %d agents", got)
			}
		})
	}
}
