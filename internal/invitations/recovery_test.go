//nolint:cyclop // as in seal_test.go, a test holds a subtest per outcome and branches on what each must show
package invitations_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/invitations"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/seal"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	recoveryPath = "/api/user/" + memberID + "/recovery"
	otherUserID  = "00000000-0000-7000-8000-000000000004"

	recoveryTTL = 72 * time.Hour
)

// recoveryBody is a recovery request: expiresAt and publicKey are left out when empty.
func recoveryBody(expiresAt, publicKey string) string {
	var parts []string

	if expiresAt != "" {
		parts = append(parts, `"expiresAt":`+expiresAt)
	}

	if publicKey != "" {
		parts = append(parts, `"publicKey":`+strconv.Quote(publicKey))
	}

	return "{" + strings.Join(parts, ",") + "}"
}

func (h *harness) recover(target, body string) *httptest.ResponseRecorder {
	h.t.Helper()

	return h.asAdmin(http.MethodPost, target, body)
}

func recoveryCallers() map[string]func(h *harness, body string) *httptest.ResponseRecorder {
	return map[string]func(h *harness, body string) *httptest.ResponseRecorder{
		"by session": func(h *harness, body string) *httptest.ResponseRecorder { return h.recover(recoveryPath, body) },
		"by key": func(h *harness, body string) *httptest.ResponseRecorder {
			return h.do(request{
				method: http.MethodPost, target: recoveryPath, body: body,
				authorization: h.adminKey(scope.List{string(scope.InvitationCreate)}),
			})
		},
	}
}

// rawRecoveryCallers are recoveryCallers that send the body as it is, adding no public key.
func rawRecoveryCallers() map[string]func(h *harness, body string) *httptest.ResponseRecorder {
	return map[string]func(h *harness, body string) *httptest.ResponseRecorder{
		"by session": func(h *harness, body string) *httptest.ResponseRecorder {
			return h.asAdminRaw(http.MethodPost, recoveryPath, body)
		},
		"by key": func(h *harness, body string) *httptest.ResponseRecorder {
			return h.do(request{
				method: http.MethodPost, target: recoveryPath, body: body, raw: true,
				authorization: h.adminKey(scope.List{string(scope.InvitationCreate)}),
			})
		},
	}
}

func TestRecoveryRefusesInvalidInput(t *testing.T) {
	t.Parallel()

	now := fixedNow().Unix()
	horizon := int64(input.ExpiryHorizon / time.Second)
	code := input.CodeInvalidExpiresAt

	tests := []invalidCase{
		{"expired already", recoveryBody(secs(now-1), ""), code},
		{"expires now", recoveryBody(secs(now), ""), code},
		{"expires at the epoch", recoveryBody("0", ""), code},
		{"expires past the horizon", recoveryBody(secs(now+horizon+1), ""), code},
		{"expires in milliseconds", recoveryBody(secs(now*1000), ""), code},
		{"expires as text", recoveryBody(text("tomorrow"), ""), codeInvalidFieldType},
		{"expires with a fraction", recoveryBody("1.5", ""), codeInvalidFieldType},
		{"a public key that is not one", recoveryBody("", "not a key"), "invalid_public_key"},
		{"an empty public key", recoveryBody("", "") + `{"publicKey":""}`, codeTrailingData},
		{"an unknown field", `{"type":"member"}`, codeUnknownField},
		{"a field of the invitation", `{"numInvites":1}`, codeUnknownField},
		{"a repeated field", `{"expiresAt":2000000000,"expiresAt":2000000001}`, codeDuplicateField},
		{"no body at all", "", codeEmptyBody},
		{notJSON, garbage, codeInvalidJSON},
		{"a JSON array", "[]", codeInvalidFieldType},
		{"expiry before public key", `{"expiresAt":1,"publicKey":"x"}`, code},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)

			rec := harn.recover(recoveryPath, tt.body)

			wantError(t, harn, rec, http.StatusBadRequest, tt.code, tt.code)

			if len(harn.store.calls) != 0 || harn.entropy.taken != 0 || harn.idCalls != 0 || len(harn.sealCalls) != 0 {
				t.Errorf("a refused request did work: store %v, entropy %d bytes, %d ids, %d seals",
					harn.opsCalled(), harn.entropy.taken, harn.idCalls, len(harn.sealCalls))
			}

			harn.wantNoApprovals()
		})
	}
}

// TestRecoveryCreateStoresTheHashAndReturnsTheRow: the store is asked for exactly the recovery of the account in the
// path, with the code's hash and the audit event in the target's history with the caller as actor.
func TestRecoveryCreateStoresTheHashAndReturnsTheRow(t *testing.T) {
	t.Parallel()

	now := fixedNow().Unix()
	horizon := int64(input.ExpiryHorizon / time.Second)
	byDefault := now + int64(recoveryTTL/time.Second)

	tests := []struct {
		name    string
		body    string
		expires int64
	}{
		{"an empty request gets the recovery default of 72 hours", `{}`, byDefault},
		{"a null expiry gets the default", `{"expiresAt":null}`, byDefault},
		{"a chosen expiry", recoveryBody(secs(now+3600), ""), now + 3600},
		{"one second from now", recoveryBody(secs(now+1), ""), now + 1},
		{"a chosen expiry beyond the default", recoveryBody(secs(now+horizon), ""), now + horizon},
	}

	const creator = "00000000-0000-7000-8000-0000000000cc"

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)

			rec := harn.do(request{
				method: http.MethodPost, target: recoveryPath, body: tt.body,
				cookie: harn.session(creator, auth.RoleAdmin), contentType: "",
			})
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}

			if len(harn.store.calls) != 1 || harn.store.calls[0].op != opRecovery {
				t.Fatalf("store calls = %v, want one recovery", harn.opsCalled())
			}

			wantRecoveryCall(t, harn.store.calls[0].recovery, creator, tt.expires)

			wantRecoveryResponse(t, rec, creator, tt.expires)

			if harn.clock.calls != 1 || harn.idCalls != 1 || harn.entropy.taken != secret.BodyBytes {
				t.Errorf("clock %d, ids %d, entropy %d, want 1, 1 and %d",
					harn.clock.calls, harn.idCalls, harn.entropy.taken, secret.BodyBytes)
			}

			if len(harn.sealCalls) != 1 || harn.sealCalls[0].plaintext != codeOf(sequence(0, secret.BodyBytes)) {
				t.Errorf("sealed %+v, want the code sealed once", harn.sealCalls)
			}
		})
	}
}

func wantRecoveryCall(t *testing.T, got store.NewRecovery, creator string, expires int64) {
	t.Helper()

	target, err := input.ParseID(memberID)
	if err != nil {
		t.Fatal(err)
	}

	expiry, err := input.ParseExpiry(expires, fixedNow())
	if err != nil {
		t.Fatal(err)
	}

	want := store.NewRecovery{
		ID: newInvID, TokenHash: hashOf(codeOf(sequence(0, secret.BodyBytes))), TargetUserID: target,
		ExpiresAt: expiry, CreatedBy: creator, CreatedAt: fixedNow(),
		Audit: eventFor(store.EventRecoveryCreate, creator, newInvID).For(memberID),
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("the store was asked to create %+v, want %+v", got, want)
	}

	if got.Audit.UserID != memberID || got.Audit.ActorUserID != creator ||
		got.Audit.TargetID != newInvID || got.Audit.Type != "recovery.create" {
		t.Errorf("audit = %+v, want recovery.create for %s by %s on %s", got.Audit, memberID, creator, newInvID)
	}
}

func wantRecoveryResponse(t *testing.T, rec *httptest.ResponseRecorder, creator string, expires int64) {
	t.Helper()

	body := rec.Body.String()
	got := decode[wireCreated](t, rec)
	want := wireInvitation{
		ID: newInvID, Type: store.InvitationRecovery, Label: "", NumInvites: 1, Uses: 0, Status: statusActive,
		ExpiresAt: &expires, RevokedAt: nil, CreatedBy: &creator, CreatedAt: fixedNow().Unix(),
		OrgID: nil, OrgRole: nil, UserID: new(memberID),
	}

	code := codeOf(sequence(0, secret.BodyBytes))
	if got.Sealed == "" || !sameInvitation(got.wireInvitation, want) {
		t.Errorf("response = %+v, want %+v with a sealed code", got, want)
	}

	if strings.Contains(body, code) || !strings.Contains(body, `"userId":"`+memberID+`"`) {
		t.Errorf("body = %s, want no plaintext code and the account", body)
	}
}

// TestRecoveryResponseIsTheStoredRow: the response is what the database returned, so a redeemed recovery is
// exhausted and a row's own fields win over the request's.
func TestRecoveryResponseIsTheStoredRow(t *testing.T) {
	t.Parallel()

	now := fixedNow().Unix()
	stored := storedRow(func(r *store.Invitation) {
		r.ID, r.Type, r.NumInvites, r.Uses = "00000000-0000-7000-8000-0000000000dd", store.InvitationRecovery, 1, 1
		r.Label = ""
		r.CreatedBy, r.ExpiresAt, r.CreatedAt = new("someone"), now+5, now-7
		r.TargetUserID = new(otherUserID)
	})

	harn := newHarness(t)
	harn.store.recovered = &stored

	rec := harn.recover(recoveryPath, `{}`)
	got := decode[wireCreated](t, rec)

	want := wireInvitation{
		ID: stored.ID, Type: store.InvitationRecovery, Label: "", NumInvites: 1, Uses: 1, Status: statusExhausted,
		ExpiresAt: new(now + 5), RevokedAt: nil, CreatedBy: new("someone"), CreatedAt: now - 7,
		OrgID: nil, OrgRole: nil, UserID: new(otherUserID),
	}

	if rec.Code != http.StatusCreated || !sameInvitation(got.wireInvitation, want) {
		t.Errorf("response = %d %+v, want %+v", rec.Code, got.wireInvitation, want)
	}
}

// TestRecoveryCreateSealsTheCodeToThePublicKey: the code appears only sealed, for any credential.
func TestRecoveryCreateSealsTheCodeToThePublicKey(t *testing.T) {
	t.Parallel()

	for name, send := range recoveryCallers() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			pair := newClientPair(t)
			rec := send(harn, recoveryBody("", pair.public))

			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body)
			}

			token := codeOf(sequence(0, secret.BodyBytes))
			if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), `"code"`) {
				t.Errorf("the response holds the token or a code member: %s", rec.Body)
			}

			got := decode[wireCreated](t, rec)
			if got.Sealed == "" || got.UserID == nil || *got.UserID != memberID {
				t.Fatalf("sealed %q, user %v, want a sealed token for the account", got.Sealed, got.UserID)
			}

			if opened := pair.open(t, got.Sealed); opened != token {
				t.Errorf("opened %q, want %q", opened, token)
			}

			sum := sha256.Sum256([]byte(token))
			if stored := harn.store.calls[len(harn.store.calls)-1]; !bytes.Equal(stored.recovery.TokenHash, sum[:]) {
				t.Errorf("the stored hash is not the sealed token's")
			}

			if len(harn.sealCalls) != 1 || !bytes.Equal(harn.sealCalls[0].recipient[1:], pair.private.PublicKey().Bytes()) {
				t.Errorf("sealCalls = %+v, want one to the request's key", harn.sealCalls)
			}
		})
	}
}

// TestRecoveryCreateNeedsAPublicKey: a request without a public key, from any credential, is refused before a token
// is generated.
func TestRecoveryCreateNeedsAPublicKey(t *testing.T) {
	t.Parallel()

	want := `{"error":{"code":"public_key_required","message":` +
		`"publicKey is required: a secret is only sent sealed to a key"}}` + "\n"

	for name, send := range rawRecoveryCallers() {
		for _, body := range []string{`{}`, `{"publicKey":null}`} {
			t.Run(name+" "+body, func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				rec := send(harn, body)

				if rec.Code != http.StatusBadRequest || rec.Body.String() != want {
					t.Errorf("status %d, body %q, want 400 %q", rec.Code, rec.Body, want)
				}

				if len(harn.store.calls) != 0 || len(harn.sealCalls) != 0 || harn.entropy.taken != 0 || harn.idCalls != 0 {
					t.Errorf("store %v, seals %d, entropy %d, ids %d, want none",
						harn.opsCalled(), len(harn.sealCalls), harn.entropy.taken, harn.idCalls)
				}
			})
		}
	}
}

// TestRecoveryCreateWritesNothingForAKeyItCannotSealTo: the seal comes before the write.
func TestRecoveryCreateWritesNothingForAKeyItCannotSealTo(t *testing.T) {
	t.Parallel()

	want := `{"error":{"code":"invalid_public_key","message":"publicKey cannot be sealed to"}}` + "\n"
	zero := base64.RawURLEncoding.EncodeToString(append([]byte{seal.SuiteX25519}, make([]byte, seal.KeyLen)...))

	for name, send := range recoveryCallers() {
		for what, setup := range map[string]struct {
			key string
			err error
		}{
			"a low-order key":  {key: zero, err: nil},
			"a failing sealer": {key: newClientPair(t).public, err: errSealer},
		} {
			t.Run(name+" "+what, func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				harn.sealErr = setup.err
				rec := send(harn, recoveryBody("", setup.key))

				if rec.Code != http.StatusBadRequest || rec.Body.String() != want {
					t.Errorf("status %d, body %q, want 400 %q", rec.Code, rec.Body, want)
				}

				if len(harn.store.calls) != 0 || len(harn.sealCalls) != 1 || harn.idCalls != 0 {
					t.Errorf("store %v, seals %d, ids %d, want no write after one seal",
						harn.opsCalled(), len(harn.sealCalls), harn.idCalls)
				}

				if setup.err != nil && (len(harn.logged) != 1 || !errors.Is(harn.logged[0], setup.err)) {
					t.Errorf("logged %v, want one failure caused by %v", harn.logged, setup.err)
				}
			})
		}
	}
}

// TestRecoveryCreateFailsWhenItCannotGenerateAToken: nothing is stored and no cause is shown.
func TestRecoveryCreateFailsWhenItCannotGenerateAToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		entropy io.Reader
		cause   error
	}{
		{"source fails", failingReader{}, errEntro},
		{"source is empty", bytes.NewReader(nil), io.EOF},
		{"source is one byte short", bytes.NewReader(sequence(0, secret.BodyBytes-1)), io.ErrUnexpectedEOF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.deps.Entropy = tt.entropy

			rec := harn.recover(recoveryPath, `{}`)

			wantError(t, harn, rec, http.StatusInternalServerError, codeInternal, invitations.CodeCodeFailed)

			if !errors.Is(harn.logged[0], tt.cause) {
				t.Errorf("logged %v, want the cause %v", harn.logged[0], tt.cause)
			}

			if len(harn.store.calls) != 0 || harn.idCalls != 0 || len(harn.sealCalls) != 0 {
				t.Errorf("a failed token was stored: %v, %d ids", harn.opsCalled(), harn.idCalls)
			}
		})
	}
}

// TestRecoveryCreateFailsWhenTheStoreDoes: the generated code must not appear in the failure response.
func TestRecoveryCreateFailsWhenTheStoreDoes(t *testing.T) {
	t.Parallel()

	unavailable := storeFailure{
		"the account cannot be recovered", store.ErrRecoveryTargetUnavailable,
		http.StatusConflict, invitations.CodeRecoveryUnavailable, invitations.CodeRecoveryUnavailable,
	}
	wrapped := unavailable
	wrapped.name = "the same, wrapped"
	wrapped.err = fmt.Errorf("%w: no such user", store.ErrRecoveryTargetUnavailable)

	failures := append(storeFailures(store.CodeRecoveryCreateFailed, store.CodeRecoveryCreateRejected),
		unavailable, wrapped,
		storeFailure{"a revoked creator", store.ErrAccountRevoked, http.StatusUnauthorized,
			auth.CodeUnauthenticated, auth.CodeUnauthenticated},
		storeFailure{"a revoked creator, wrapped", fmt.Errorf("create: %w", store.ErrAccountRevoked),
			http.StatusUnauthorized, auth.CodeUnauthenticated, auth.CodeUnauthenticated},
		storeFailure{
			"a bare conflict", store.ErrConflict, http.StatusInternalServerError, codeInternal, codeInternal,
		})

	for _, tt := range failures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.store.err = tt.err

			rec := harn.recover(recoveryPath, `{}`)

			wantError(t, harn, rec, tt.status, tt.wireCode, tt.logCode)

			if code := codeOf(sequence(0, secret.BodyBytes)); strings.Contains(rec.Body.String(), code) {
				t.Errorf("a failed recovery returned its code: %s", rec.Body.String())
			}
		})
	}
}

func TestRecoveryUnavailableIsAConflictWithItsOwnMessage(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	harn.store.err = store.ErrRecoveryTargetUnavailable

	rec := harn.recover(recoveryPath, `{}`)

	want := `{"error":{"code":"recovery_unavailable","message":` +
		`"the account does not exist, is revoked or is a platform administrator"}}` + "\n"
	if rec.Code != http.StatusConflict || rec.Body.String() != want {
		t.Errorf("response = %d %s, want 409 %s", rec.Code, rec.Body.String(), want)
	}
}

// TestRecoveryApprovalCoversExactlyTheRequest: the account, the chosen expiry and the sealing key are what an
// approval covers; the default expiry is a choice and not an instant.
func TestRecoveryApprovalCoversExactlyTheRequest(t *testing.T) {
	t.Parallel()

	keyA, keyB := newClientPair(t).public, newClientPair(t).public
	otherPath := "/api/user/" + otherUserID + "/recovery"

	hashOfRecovery := func(target, body string) string {
		harn := newHarness(t)

		rec := harn.recover(target, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s %s = %d %s", target, body, rec.Code, rec.Body.String())
		}

		if len(harn.approvals.matched) != 1 {
			t.Fatalf("approvals asked about %d requests, want 1", len(harn.approvals.matched))
		}

		return string(harn.approvals.matched[0])
	}

	reference := hashOfRecovery(recoveryPath, `{"expiresAt":2000000000,"publicKey":"`+keyA+`"}`)

	cases := []struct {
		name, target, body string
		same               bool
	}{
		{"the same request", recoveryPath, `{"expiresAt":2000000000,"publicKey":"` + keyA + `"}`, true},
		{"the same request in another order and spacing", recoveryPath,
			`{ "publicKey":"` + keyA + `" , "expiresAt":2000000000 }`, true},
		{"another account", otherPath, `{"expiresAt":2000000000,"publicKey":"` + keyA + `"}`, false},
		{"a later expiry", recoveryPath, `{"expiresAt":2000000001,"publicKey":"` + keyA + `"}`, false},
		{"no expiry chosen", recoveryPath, `{"publicKey":"` + keyA + `"}`, false},
		{"another key", recoveryPath, `{"expiresAt":2000000000,"publicKey":"` + keyB + `"}`, false},
		{"no key", recoveryPath, `{"expiresAt":2000000000}`, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := hashOfRecovery(tc.target, tc.body) == reference; got != tc.same {
				t.Errorf("hash equals the approved request's = %t, want %t", got, tc.same)
			}
		})
	}

	// The same body on the create route is another request, and the default expiry does not depend on the clock.
	if hashOfRecovery(recoveryPath, `{}`) != hashOfRecovery(recoveryPath, `{"expiresAt":null}`) {
		t.Error("an absent expiry and a null one are different requests")
	}
}

// TestRecoveryDefaultExpiryDoesNotMakeARetryMiss: a retry later finds the approval it was given.
func TestRecoveryDefaultExpiryDoesNotMakeARetryMiss(t *testing.T) {
	t.Parallel()

	hashAt := func(advance int) string {
		harn := newHarness(t)
		harn.clock.now = harn.clock.now.Add(time.Duration(advance) * time.Second)

		rec := harn.recover(recoveryPath, `{}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("response = %d %s", rec.Code, rec.Body.String())
		}

		return string(harn.approvals.matched[0])
	}

	if hashAt(0) != hashAt(90) {
		t.Error("a retry 90 seconds later does not find the approval the first request was given")
	}
}

// TestRecoveryApprovalIsForOneRequestOnly: an approved approval is never found for a recovery of another account, to
// another key or with another expiry, and the store is not asked for them.
func TestRecoveryApprovalIsForOneRequestOnly(t *testing.T) {
	t.Parallel()

	keyA, keyB := newClientPair(t).public, newClientPair(t).public
	approved := `{"expiresAt":2000000000,"publicKey":"` + keyA + `"}`

	cases := []struct{ name, target, body string }{
		{"another account", "/api/user/" + otherUserID + "/recovery", approved},
		{"another key", recoveryPath, `{"expiresAt":2000000000,"publicKey":"` + keyB + `"}`},
		{"a later expiry", recoveryPath, `{"expiresAt":2000000001,"publicKey":"` + keyA + `"}`},
		{"no expiry chosen", recoveryPath, `{"publicKey":"` + keyA + `"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			books := harn.realApprovals()

			send := func(target, body string) *httptest.ResponseRecorder { return harn.recover(target, body) }

			id := approvalIDOf(t, send(recoveryPath, approved).Body.Bytes())
			books.approve(id)

			refused := send(tc.target, tc.body)
			if refused.Code != http.StatusForbidden || approvalIDOf(t, refused.Body.Bytes()) == id {
				t.Fatalf("the changed request = %d %s, want 403 naming a new approval, not %s",
					refused.Code, refused.Body.String(), id)
			}

			if len(harn.store.calls) != 0 {
				t.Fatalf("the store was asked %v for a request that was not approved", harn.opsCalled())
			}

			if ran := send(recoveryPath, approved); ran.Code != http.StatusCreated || len(harn.store.calls) != 1 {
				t.Errorf("the approved request = %d %s with %v calls, want it to run once",
					ran.Code, ran.Body.String(), harn.opsCalled())
			}
		})
	}
}

// TestTheConsentPageDescribesTheRecovery: the stored description says which account is replaced and names the key the
// code is sealed to.
func TestTheConsentPageDescribesTheRecovery(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	harn.approvals.match, harn.approvals.found = store.ApprovalMatch{}, false

	key := newClientPair(t).public

	harn.recover(recoveryPath, recoveryBody("", key))

	if len(harn.approvals.created) != 1 {
		t.Fatalf("created %d approvals, want 1", len(harn.approvals.created))
	}

	details := harn.approvals.created[0].Details.String()
	for _, want := range []string{`"user":"` + memberID + `"`, `"publicKey":"` + key + `"`, `"expires":"default"`} {
		if !strings.Contains(details, want) {
			t.Errorf("details = %s, want %s", details, want)
		}
	}
}

// TestReadsShowTheAccountOfARecovery: list and get carry userId for a recovery and omit it for any other, and a
// redeemed recovery is exhausted.
func TestReadsShowTheAccountOfARecovery(t *testing.T) {
	t.Parallel()

	recovery := storedRow(func(r *store.Invitation) {
		r.Type, r.NumInvites, r.Uses, r.Label, r.TargetUserID = store.InvitationRecovery, 1, 1, "", new(memberID)
	})
	plain := storedRow(nil)

	t.Run("list", func(t *testing.T) {
		t.Parallel()

		harn := newHarness(t)
		harn.store.list = []store.Invitation{recovery, plain}

		rec := harn.asAdmin(http.MethodGet, collectionPath, "")
		body := rec.Body.String()
		got := decode[wireList](t, rec)

		if len(got.Invitations) != 2 || got.Invitations[0].UserID == nil || *got.Invitations[0].UserID != memberID ||
			got.Invitations[0].Status != statusExhausted || got.Invitations[0].Type != store.InvitationRecovery ||
			got.Invitations[1].UserID != nil {
			t.Errorf("list = %s", body)
		}

		if strings.Count(body, "userId") != 1 {
			t.Errorf("list = %s, want userId once", body)
		}
	})

	t.Run("get", func(t *testing.T) {
		t.Parallel()

		harn := newHarness(t)
		harn.store.got = recovery

		got := decode[wireInvitation](t, harn.asAdmin(http.MethodGet, itemPath, ""))

		if got.UserID == nil || *got.UserID != memberID || got.Status != statusExhausted {
			t.Errorf("get = %+v", got)
		}
	})

	t.Run("an active recovery", func(t *testing.T) {
		t.Parallel()

		harn := newHarness(t)
		harn.store.got = storedRow(func(r *store.Invitation) {
			r.NumInvites, r.Uses, r.TargetUserID = 1, 0, new(memberID)
		})

		got := decode[wireInvitation](t, harn.asAdmin(http.MethodGet, itemPath, ""))
		if got.Status != statusActive || got.UserID == nil {
			t.Errorf("get = %+v, want active with its account", got)
		}
	})
}
