//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package stepup_test

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/stepup"
	"github.com/susu-dot-dev/authsu/internal/store"
)

func TestBeginIssuesAChallengeBoundToTheApproval(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)

	rec := rg.as(who, http.MethodPost, itemPrefix+approval1+"/begin", "{}")

	if rec.Code != http.StatusOK {
		t.Fatalf("response = %d %q", rec.Code, rec.Body)
	}

	wantHeaders(t, rec)

	out := rg.begin(who, approval1)

	if got, want := out.PublicKey.RPID+out.PublicKey.UserVerification, testRPID+"required"; got != want {
		t.Errorf("options = %+v", out.PublicKey)
	}

	if out.PublicKey.Timeout != stepup.ChallengeTTL.Milliseconds() || out.PublicKey.AllowCredentials == nil ||
		len(out.PublicKey.AllowCredentials) != 0 {
		t.Errorf("options = %+v", out.PublicKey)
	}

	opened := unb64(t, out.PublicKey.Challenge)
	if len(opened) != challenge.Len {
		t.Fatalf("challenge is %d bytes, want %d", len(opened), challenge.Len)
	}

	hash, err := input.ParseRequestHash(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}

	bound := forgedData(who, adminA, approval1, hash)

	_, err = challenge.Open(rg.config().ApprovalKey, opened, rg.now, stepup.ChallengeTTL, bound...)
	if err != nil {
		t.Errorf("the challenge does not open against what it is bound to: %v", err)
	}

	if got := rg.store.called(methodGet); got != len(rg.store.calls) {
		t.Errorf("begin called %v; it must only read", rg.store.storeMethods())
	}
}

// TestBeginsDifferOnEveryCall: two begins for the same approval are two challenges, so a response cannot be
// predicted or confused with another ceremony's.
func TestBeginsDifferOnEveryCall(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)

	first, second := rg.begin(who, approval1), rg.begin(who, approval1)
	if first.PublicKey.Challenge == second.PublicKey.Challenge {
		t.Error("two begins issued the same challenge")
	}
}

// TestBeginChallengeOpensOnlyWithItsBinding: the challenge verifies for the approval, request, account and session it
// was made for, under the approval key, until its expiry, and for nothing else. Each row changes one thing.
func TestBeginChallengeOpensOnlyWithItsBinding(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)
	otherSession := rg.signIn(adminA, roleAdmin)

	made := unb64(t, rg.begin(who, approval1).PublicKey.Challenge)
	cfg := rg.config()

	asMadeFor := func(hash input.RequestHash) [][]byte { return forgedData(who, adminA, approval1, hash) }

	hashOf := func(seed byte) input.RequestHash {
		hash, err := input.ParseRequestHash(bytes.Repeat([]byte{seed}, 32))
		if err != nil {
			t.Fatal(err)
		}

		return hash
	}

	asMade := asMadeFor(hashOf(1))

	tests := []struct {
		name string
		key  []byte
		now  time.Time
		data [][]byte
		ok   bool
	}{
		{"as made", cfg.ApprovalKey, rg.now, forgedData(who, adminA, approval1, hashOf(1)), true},
		{"the last second", cfg.ApprovalKey, rg.now.Add(stepup.ChallengeTTL - time.Second),
			forgedData(who, adminA, approval1, hashOf(1)), true},
		{"the second it expires", cfg.ApprovalKey, rg.now.Add(stepup.ChallengeTTL),
			forgedData(who, adminA, approval1, hashOf(1)), false},
		{"another approval", cfg.ApprovalKey, rg.now, forgedData(who, adminA, approval2, hashOf(1)), false},
		{"another request", cfg.ApprovalKey, rg.now, forgedData(who, adminA, approval1, hashOf(2)), false},
		{"another account", cfg.ApprovalKey, rg.now, forgedData(who, adminB, approval1, hashOf(1)), false},
		{"another session", cfg.ApprovalKey, rg.now, forgedData(otherSession, adminA, approval1, hashOf(1)), false},
		{"no binding", cfg.ApprovalKey, rg.now, nil, false},
		{"only the approval", cfg.ApprovalKey, rg.now, forgedData(who, adminA, approval1, hashOf(1))[3:4], false},
		{"the items in another order", cfg.ApprovalKey, rg.now, swapped(asMade), false},
		{"another purpose", cfg.ApprovalKey, rg.now, withPurpose(asMade, "authsu/login"), false},
		{"the login key", cfg.LoginKey, rg.now, forgedData(who, adminA, approval1, hashOf(1)), false},
		{"the registration key", cfg.RegistrationKey, rg.now, forgedData(who, adminA, approval1, hashOf(1)), false},
		{"the oauth key", cfg.OAuthRequestKey, rg.now, forgedData(who, adminA, approval1, hashOf(1)), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := challenge.Open(tt.key, made, tt.now, stepup.ChallengeTTL, tt.data...)
			if (err == nil) != tt.ok {
				t.Errorf("Open error = %v, want ok = %v", err, tt.ok)
			}
		})
	}
}

func swapped(data [][]byte) [][]byte {
	out := append([][]byte(nil), data...)
	out[1], out[2] = out[2], out[1]

	return out
}

func withPurpose(data [][]byte, purpose string) [][]byte {
	out := append([][]byte(nil), data...)
	out[0] = []byte(purpose)

	return out
}

func TestBeginRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		setup  func(*rig)
		id     string
		status int
		body   string
		code   string
		reads  int
	}{
		{"an approval that is already approved", func(rg *rig) {
			at := rg.now.Unix()

			rg.edit(func(a *store.Approval) { a.ApprovedAt = &at })
		}, approval1, http.StatusConflict, bodyDecided, "approval_decided", 1},
		{"another administrator's approval", nil, approvalB, http.StatusNotFound, bodyNotFound, "approval_not_found", 1},
		{"an unknown approval", nil, nobody, http.StatusNotFound, bodyNotFound, "approval_not_found", 1},
		{"the database is down", failing(methodGet, unavailableErr(store.CodeApprovalLookupFailed)),
			approval1, http.StatusServiceUnavailable, unavailableBody(store.CodeApprovalLookupFailed),
			store.CodeApprovalLookupFailed, 1},
		{"a stored hash that is not a hash", func(rg *rig) {
			rg.edit(func(a *store.Approval) { a.RequestHash = []byte{1, 2, 3} })
		}, approval1, http.StatusInternalServerError, bodyInternal, "stored_approval_invalid", 1},
		{"the service is not configured", func(rg *rig) { delete(rg.env, "AUTH_HMAC_SECRET") },
			approval1, http.StatusServiceUnavailable, bodyNotConfigured, "not_configured", 1},
		{"the entropy source is broken", func(rg *rig) {
			rg.entropy = readerFunc(func([]byte) (int, error) { return 0, errEntropy })
		}, approval1, http.StatusInternalServerError, bodyInternal, "approval_challenge_failed", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			who := rg.signIn(adminA, roleAdmin)

			if tt.setup != nil {
				tt.setup(rg)
			}

			rec := rg.as(who, http.MethodPost, itemPrefix+tt.id+"/begin", "{}")

			wantFailure(t, rg, rec, tt.status, tt.body, tt.code)

			if got := rg.store.called(methodGet); got != tt.reads || len(rg.store.calls) != tt.reads {
				t.Errorf("store calls = %+v, want %d reads and nothing else", rg.store.calls, tt.reads)
			}
		})
	}
}

// TestBeginCauseIsNotSent: an entropy failure is the service's, in the log and not in the response.
func TestBeginCauseIsNotSent(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.entropy = readerFunc(func([]byte) (int, error) { return 0, errEntropy })

	rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodPost, itemPrefix+approval1+"/begin", "{}")

	logged := rg.logs()
	if len(logged) != 1 || !errors.Is(logged[0], errEntropy) {
		t.Errorf("logged %v, want the entropy failure as its cause", logged)
	}

	if bytes.Contains(rec.Body.Bytes(), []byte("entropy")) {
		t.Errorf("the response names the cause: %s", rec.Body)
	}
}
