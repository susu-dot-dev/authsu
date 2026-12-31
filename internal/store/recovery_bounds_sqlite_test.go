package store_test

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/webauthn"
)

// The schema bounds of a credential, which the recovery insert shares with registration.
const (
	rcMaxCredentialID = 1023
	rcMaxPublicKey    = 16384
)

// rcWorstTransports is the longest transport list webauthn allows, of the longest entries, made of characters JSON
// escapes.
func rcWorstTransports() []string {
	transports := make([]string, webauthn.MaxTransports)
	for i := range transports {
		transports[i] = strings.Repeat(`"`, 32)
	}

	return transports
}

// rcBound is a passkey as an authenticator may report it, and whether the schema refuses it.
type rcBound struct {
	name     string
	change   func(key *store.NewRecoveredPasskey)
	rejected bool
}

func rcBoundCases() []rcBound {
	return []rcBound{
		{"the longest credential id", func(k *store.NewRecoveredPasskey) {
			k.CredentialID = bytes.Repeat([]byte{7}, rcMaxCredentialID)
		}, false},
		{"a credential id over the limit", func(k *store.NewRecoveredPasskey) {
			k.CredentialID = bytes.Repeat([]byte{7}, rcMaxCredentialID+1)
		}, true},
		{"an empty credential id", func(k *store.NewRecoveredPasskey) { k.CredentialID = []byte{} }, true},
		{"the longest public key", func(k *store.NewRecoveredPasskey) {
			k.PublicKey = bytes.Repeat([]byte{8}, rcMaxPublicKey)
		}, false},
		{"a public key over the limit", func(k *store.NewRecoveredPasskey) {
			k.PublicKey = bytes.Repeat([]byte{8}, rcMaxPublicKey+1)
		}, true},
		{"an empty public key", func(k *store.NewRecoveredPasskey) { k.PublicKey = []byte{} }, true},
		{"every flag set", func(k *store.NewRecoveredPasskey) { k.Flags = 255 }, false},
		{"the longest transport list", func(k *store.NewRecoveredPasskey) { k.Transports = rcWorstTransports() }, false},
		{"no transports", func(k *store.NewRecoveredPasskey) { k.Transports = nil }, false},
	}
}

// TestRecoverAccountAtTheSchemaBounds: what a client chooses is inserted in the batch that deletes the account's
// other passkeys, so a value at the limit replaces them and a value over it fails the whole batch.
func TestRecoverAccountAtTheSchemaBounds(t *testing.T) {
	t.Parallel()

	for _, test := range rcBoundCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := rcReady(t)
			test.change(&r.key)

			before := rcState(r.db)
			err := r.db.store().RecoverAccount(t.Context(), r.key)

			if !test.rejected {
				checkErr(t, err, nil)
				rcHoldsRecovered(t, r)

				return
			}

			if !errors.Is(err, store.ErrRejected) {
				t.Fatalf("RecoverAccount = %v, want ErrRejected", err)
			}

			rcHoldsUntouched(t, r, before)

			if r.db.count("SELECT count(*) FROM recovery_tokens WHERE id = ? AND redeemed_at IS NULL", rcInv(1)) != 1 {
				t.Error("a refused redeem used the recovery up")
			}
		})
	}
}

// rcHoldsUntouched checks that a failed redeem left everything as it was, including Ada's old passkeys and sessions.
func rcHoldsUntouched(t *testing.T, r rcRecovery, before string) {
	t.Helper()

	if after := rcState(r.db); after != before {
		t.Errorf("a refused redeem changed the database:\n before %s\n after  %s", before, after)
	}

	if r.db.count("SELECT count(*) FROM credentials WHERE user_id = ? AND id IN (?, ?)",
		rcAda, rcRow(rcCredentials, 1), rcRow(rcCredentials, 2)) != 2 ||
		r.db.count("SELECT count(*) FROM sessions WHERE user_id = ?", rcAda) != 2 {
		t.Error("a refused redeem took Ada's old passkeys or sessions")
	}
}

// TestRecoverAccountIsOnceUnderARace: requests that hold the same recovery cannot all redeem it, which the database
// decides and not the read that found the account.
func TestRecoverAccountIsOnceUnderARace(t *testing.T) {
	t.Parallel()

	const racers = 8

	r := rcReady(t)

	var (
		wait    sync.WaitGroup
		applied atomic.Int64
	)

	for i := range byte(racers) {
		wait.Go(func() {
			key := r.key
			key.CredentialRowID = rcRow(rcCredentials, 10+int(i))
			key.CredentialID = hashOf(100 + i)
			key.PublicKey = hashOf(150 + i)

			err := r.db.store().RecoverAccount(t.Context(), key)

			switch {
			case err == nil:
				applied.Add(1)
			case !errors.Is(err, store.ErrConflict):
				t.Errorf("a racing redemption failed with %v, want it to apply or conflict", err)
			}
		})
	}

	wait.Wait()

	if applied.Load() != 1 {
		t.Errorf("%d redemptions applied, want 1", applied.Load())
	}

	if r.db.count("SELECT count(*) FROM credentials WHERE user_id = ?", rcAda) != 1 ||
		r.db.count("SELECT count(*) FROM recovery_tokens WHERE id = ? AND redeemed_at IS NOT NULL", rcInv(1)) != 1 ||
		len(r.db.events(store.EventAccountRecover)) != 1 {
		t.Errorf("after the race: %s, want one passkey, one redemption and one event", rcState(r.db))
	}
}

// TestCreatingRecoveriesLeavesOneOpenUnderARace: an account has at most one open recovery however many are created
// at once, which the batch that revokes the open one and inserts the next decides.
func TestCreatingRecoveriesLeavesOneOpenUnderARace(t *testing.T) {
	t.Parallel()

	const racers = 8

	db := rcDB(t)

	var wait sync.WaitGroup

	for i := range byte(racers) {
		wait.Go(func() {
			_, err := db.store().CreateRecoveryInvitation(t.Context(), rcNewRecovery(t, int(i)+1, rcAda, 60+i))
			if err != nil {
				t.Errorf("a racing create failed with %v", err)
			}
		})
	}

	wait.Wait()

	open := db.count("SELECT count(*) FROM recovery_tokens r JOIN secrets s ON s.id = r.id AND s.kind = r.kind "+
		"WHERE r.target_user_id = ? AND r.redeemed_at IS NULL AND s.revoked_at IS NULL", rcAda)

	if open != 1 || db.count("SELECT count(*) FROM recovery_tokens WHERE target_user_id = ?", rcAda) != racers {
		t.Errorf("%d open recoveries, want 1 of %d created", open, racers)
	}
}
