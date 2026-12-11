package registration_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/registration"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	recoverUserID       = "0192a1b2-c3d4-7000-8000-0123456789ad"
	memberRecoveryCode  = "recoveryCode"
	codeInvalidRecovery = "invalid_recovery"
	msgInvalidRecovery  = "recovery code or email is not valid"
	msgRecoveryConflict = "recovery could not be completed: the code was already used or has expired"
	recoverPurpose      = "authsu/recover-account"
	recoverRowID        = userID1 // the first id the rig hands out
)

func recoverHandle() []byte { return []byte("the recovered account's handle") }

// recoverable makes the store know the account the test code and email name.
func (r *rig) recoverable() *rig {
	r.store.recoveryFound = true
	r.store.recoveryAccount = store.RecoveryAccount{
		UserID: recoverUserID, UserHandle: recoverHandle(), Name: testName,
	}

	return r
}

func recoverAD(code, email string, handle []byte) [][]byte {
	return [][]byte{[]byte(recoverPurpose), []byte(code), []byte(email), handle}
}

func recoverBeginJSON(code, email string) string {
	return mustJSON(jsonBody{memberRecoveryCode: code, memberEmail: email})
}

func (r *rig) recoverBegin() creationOptions {
	r.t.Helper()

	rec := r.post(registration.PathRecoverBegin, recoverBeginJSON(testCode, testEmail))
	if rec.Code != http.StatusOK {
		r.t.Fatalf("recover begin = %d %s, want 200", rec.Code, rec.Body)
	}

	var options creationOptions

	err := json.Unmarshal(rec.Body.Bytes(), &options)
	if err != nil {
		r.t.Fatalf("recover begin body: %v", err)
	}

	return options
}

// recoverAnswer is a finish body for the options, answered by a.
func recoverAnswer(t *testing.T, a authenticator, options creationOptions) jsonBody {
	t.Helper()

	return jsonBody{
		memberRecoveryCode: testCode, memberEmail: testEmail,
		memberCredential: a.respond(t, options)[memberCredential],
	}
}

func (r *rig) recoverFinish(body jsonBody) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.post(registration.PathRecoverFinish, mustJSON(body))
}

func TestRecoverBeginSucceeds(t *testing.T) {
	t.Parallel()

	r := newRig(t).recoverable()
	rec := r.post(registration.PathRecoverBegin, recoverBeginJSON(testCode, testEmail))

	made, _, err := challenge.Create(r.config().RegistrationKey, counterEntropy(), r.now.Add(ttl),
		recoverAD(testCode, testEmail, recoverHandle())...)
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}

	want := fmt.Sprintf(`{"publicKey":{"rp":{"id":"example.com","name":"example.com"},`+
		`"user":{"id":%q,"name":"alice@example.com","displayName":"Alice"},"challenge":%q,`+
		`"pubKeyCredParams":[{"type":"public-key","alg":-7}],"timeout":300000,"attestation":"none",`+
		`"authenticatorSelection":{"residentKey":"required","userVerification":"required"}}}`+"\n",
		b64(recoverHandle()), b64(made))

	if rec.Code != http.StatusOK || rec.Body.String() != want {
		t.Errorf("response = %d %q\nwant       200 %q", rec.Code, rec.Body.String(), want)
	}

	wantQuietSuccess(t, r, rec)

	want2 := []recoveryFind{{token: testCode, email: testEmail, now: r.now}}
	if !slices.Equal(r.store.recoveryFinds, want2) {
		t.Errorf("recovery lookups = %v, want %v", r.store.recoveryFinds, want2)
	}

	if len(r.store.recovered) != 0 || len(r.store.created) != 0 || len(r.store.redeemed) != 0 || r.ids != 0 {
		t.Error("begin wrote or looked up something other than the recovery account")
	}
}

func TestRecoverBeginDisplayNameFallsBackToEmail(t *testing.T) {
	t.Parallel()

	r := newRig(t).recoverable()
	r.store.recoveryAccount.Name = ""

	user := r.recoverBegin().PublicKey.User
	if user.Name != testEmail || user.DisplayName != testEmail || user.ID != b64(recoverHandle()) {
		t.Errorf("user = %+v", user)
	}
}

// TestRecoverBeginChallengeIsBoundAndExpires: the challenge opens only for this purpose, code, email and handle.
func TestRecoverBeginChallengeIsBoundAndExpires(t *testing.T) {
	t.Parallel()

	r := newRig(t).recoverable()
	options := r.recoverBegin()
	issued := unb64(t, options.PublicKey.Challenge)
	cfg := r.config()
	this := recoverAD(testCode, testEmail, recoverHandle())

	cases := []struct {
		name string
		key  []byte
		ad   [][]byte
		at   time.Duration
		ok   bool
	}{
		{"this recovery", cfg.RegistrationKey, this, 0, true},
		{"one second before the TTL", cfg.RegistrationKey, this, ttl - time.Second, true},
		{"exactly the TTL", cfg.RegistrationKey, this, ttl, false},
		{"another code", cfg.RegistrationKey, recoverAD(otherCode, testEmail, recoverHandle()), 0, false},
		{"another email", cfg.RegistrationKey, recoverAD(testCode, "bob@example.com", recoverHandle()), 0, false},
		{"another handle", cfg.RegistrationKey, recoverAD(testCode, testEmail, []byte("other")), 0, false},
		{"a registration's data", cfg.RegistrationKey, registrationAD(testCode, testName, testEmail), 0, false},
		{"no purpose", cfg.RegistrationKey, this[1:], 0, false},
		{"another purpose", cfg.RegistrationKey,
			slices.Concat([][]byte{[]byte("authsu/other")}, this[1:]), 0, false},
		{"the login key", cfg.LoginKey, this, 0, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := challenge.Open(tc.key, issued, r.now.Add(tc.at), ttl, tc.ad...)
			if (err == nil) != tc.ok {
				t.Fatalf("Open error = %v, want success: %v", err, tc.ok)
			}
		})
	}
}

type recoverFailure struct {
	name  string
	body  string
	setup func(*rig)
	// status, response and logged code.
	status   int
	response string
	logged   string
	reads    int
}

func recoverMalformed(name, body, code, message string) recoverFailure {
	return recoverFailure{
		name: name, body: body, setup: nil, status: http.StatusBadRequest,
		response: errorBody(code, message), logged: code, reads: 0,
	}
}

func recoverRead(name string, setup func(*rig), status int, response, logged string) recoverFailure {
	return recoverFailure{
		name: name, body: recoverBeginJSON(testCode, testEmail), setup: setup, status: status,
		response: response, logged: logged, reads: 1,
	}
}

func recoverBodyFailures() []recoverFailure {
	cases := []recoverFailure{
		recoverMalformed("not JSON", "{", "invalid_json", "request body is not valid JSON"),
		recoverMalformed("empty body", "", "empty_body", "request body is empty"),
		recoverMalformed("unknown member", `{"recoveryCode":"a","email":"b","role":"admin"}`,
			"unknown_field", "request body has an unknown field"),
		recoverMalformed("the registration's member name", `{"invitationCode":"a","email":"b"}`,
			"unknown_field", "request body has an unknown field"),
		recoverMalformed("wrong type", `{"recoveryCode":7}`, "invalid_field_type", "a field has the wrong type"),
		recoverMalformed("repeated member", `{"recoveryCode":"a","recoveryCode":"b"}`,
			"duplicate_field", "request body repeats a field"),
		recoverMalformed("missing code", `{"email":"`+testEmail+`"}`, codeInvalidInvitation, msgInvalidInvitation),
		recoverMalformed("missing email", `{"recoveryCode":"`+testCode+`"}`, codeInvalidEmail, msgInvalidEmail),
		recoverMalformed("email as null", `{"recoveryCode":"`+testCode+`","email":null}`, codeInvalidEmail, msgInvalidEmail),
		recoverMalformed("email without an @", recoverBeginJSON(testCode, "alice.example.com"),
			codeInvalidEmail, msgInvalidEmail),
		recoverMalformed("padded email", recoverBeginJSON(testCode, " alice@example.com"),
			codeInvalidEmail, msgInvalidEmail),
		recoverMalformed("email over the limit", recoverBeginJSON(testCode, emailOfLength(input.MaxEmailBytes+1)),
			codeInvalidEmail, msgInvalidEmail),
		recoverMalformed("both malformed reports the code", recoverBeginJSON("x", "y"),
			codeInvalidInvitation, msgInvalidInvitation),
	}

	tokens := invalidInvitationTokens()
	badCodes := make([]recoverFailure, len(tokens))

	for i, bad := range tokens {
		badCodes[i] = recoverMalformed("invalid code: "+bad.name, recoverBeginJSON(bad.value, testEmail),
			codeInvalidInvitation, msgInvalidInvitation)
	}

	return slices.Concat(cases, badCodes)
}

func recoverLookupFailures() []recoverFailure {
	return []recoverFailure{
		recoverRead("unknown, redeemed, revoked, expired or another email", func(r *rig) { r.store.recoveryFound = false },
			http.StatusForbidden, errorBody(codeInvalidRecovery, msgInvalidRecovery), codeInvalidRecovery),
		recoverRead("lookup unavailable", func(r *rig) {
			r.store.recoveryErr = classified(apierr.Unavailable, store.CodeRecoveryLookupFailed)
		}, http.StatusServiceUnavailable, errorBody(store.CodeRecoveryLookupFailed, msgUnavailable),
			store.CodeRecoveryLookupFailed),
		recoverRead("lookup defect", func(r *rig) {
			r.store.recoveryErr = classified(apierr.Internal, store.CodeRecoveryLookupRejected)
		}, http.StatusInternalServerError, bodyInternal, store.CodeRecoveryLookupRejected),
		recoverRead("lookup fails without being classified", func(r *rig) { r.store.recoveryErr = errDB },
			http.StatusInternalServerError, bodyInternal, codeInternal),
		recoverRead("no configuration", func(r *rig) { r.with(map[string]string{config.SecretHMAC: ""}) },
			http.StatusServiceUnavailable, errorBody(codeNotConfigured, msgNotConfigured), codeNotConfigured),
		recoverRead("entropy failure", func(r *rig) { r.entropy = brokenEntropy() },
			http.StatusInternalServerError, bodyInternal, registration.CodeChallengeFailed),
	}
}

func TestRecoverBeginFailures(t *testing.T) {
	t.Parallel()

	for _, tc := range slices.Concat(recoverBodyFailures(), recoverLookupFailures()) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).recoverable()
			if tc.setup != nil {
				tc.setup(r)
			}

			rec := r.post(registration.PathRecoverBegin, tc.body)

			wantFailure(t, r, rec, tc.status, tc.response, tc.logged)

			if len(r.store.recoveryFinds) != tc.reads {
				t.Errorf("recovery lookups = %d, want %d", len(r.store.recoveryFinds), tc.reads)
			}

			if len(r.store.recovered) != 0 {
				t.Error("begin wrote")
			}
		})
	}
}

// TestRecoverBeginRefusesAlike: an unknown code and a wrong email are the same answer, so a probe learns nothing.
func TestRecoverBeginRefusesAlike(t *testing.T) {
	t.Parallel()

	unknown := newRig(t)
	wrongEmail := newRig(t)

	a := unknown.post(registration.PathRecoverBegin, recoverBeginJSON(unknownCode, testEmail))
	b := wrongEmail.post(registration.PathRecoverBegin, recoverBeginJSON(testCode, "bob@example.com"))

	if a.Code != http.StatusForbidden || a.Code != b.Code || a.Body.String() != b.Body.String() {
		t.Errorf("unknown code = %d %q, wrong email = %d %q", a.Code, a.Body, b.Code, b.Body)
	}

	if got := wrongEmail.store.recoveryFinds; len(got) != 1 || got[0].email != "bob@example.com" {
		t.Errorf("lookups = %v, want one for the email as sent", got)
	}
}

type recoverSuccess struct {
	name       string
	authn      func(*authenticator)
	flags      uint8
	aaguid     string
	transports []string
}

func recoverSuccesses() []recoverSuccess {
	model := [16]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}

	return []recoverSuccess{
		{"a device-bound passkey", func(*authenticator) {}, 0x05, zeroAAGUID, []string{transportInternal}},
		{"a synced passkey", func(a *authenticator) { a.flags = 0x01 | 0x04 | 0x08 | 0x10 | 0x40 },
			0x1d, zeroAAGUID, []string{transportInternal}},
		{"the model and sorted transports", func(a *authenticator) {
			a.aaguid = model
			a.transports = []string{transportUSB, transportInternal, transportUSB}
		}, 0x05, "00112233-4455-6677-8899-aabbccddeeff", []string{transportInternal, transportUSB}},
		{"no transports", func(a *authenticator) { a.transports = nil }, 0x05, zeroAAGUID, nil},
	}
}

func TestRecoverFinishSucceeds(t *testing.T) {
	t.Parallel()

	for _, tc := range recoverSuccesses() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).recoverable()
			a := newAuthenticator(t)
			tc.authn(&a)

			rec := r.recoverFinish(recoverAnswer(t, a, r.recoverBegin()))

			wantBody := `{"userId":"` + recoverUserID + `"}` + "\n"
			if rec.Code != http.StatusOK || rec.Body.String() != wantBody {
				t.Fatalf("response = %d %q, want 200 %q", rec.Code, rec.Body.String(), wantBody)
			}

			// No session: nothing is issued, and the response carries no credential.
			wantQuietSuccess(t, r, rec)

			want := store.NewRecoveredPasskey{
				Token: mustToken(t, testCode), Email: mustEmail(t, testEmail), UserID: recoverUserID,
				CredentialRowID: recoverRowID, CredentialID: a.credID, PublicKey: a.cose,
				Flags: tc.flags, AAGUID: tc.aaguid, Transports: tc.transports, At: r.now,
				Audit: store.Audit{
					Type: store.EventAccountRecover, UserID: recoverUserID, TargetID: recoverRowID,
					Client: input.ParseClient(input.ClientFacts{IP: "192.0.2.1:1234"}),
				},
			}

			if len(r.store.recovered) != 1 || !reflect.DeepEqual(r.store.recovered[0], want) {
				t.Errorf("recovery written = %+v\nwant              %+v", r.store.recovered, want)
			}

			// Begin and finish each read the account, the second at the finish's own instant.
			if len(r.store.recoveryFinds) != 2 || r.store.recoveryFinds[1].token != testCode {
				t.Errorf("lookups = %v, want one at begin and one at finish", r.store.recoveryFinds)
			}

			if len(r.store.created) != 0 || len(r.store.added) != 0 {
				t.Error("recovery registered or enrolled through another path")
			}
		})
	}
}

type recoverFinishCase struct {
	name string
	// echo replaces the challenge the authenticator signs.
	echo func(*testing.T, *rig) []byte
	// edit changes the finish body; between runs after begin; raw replaces the whole body.
	edit    func(jsonBody)
	between func(*rig)
	raw     string
	authn   func(*authenticator)
	status  int
	body    string
	logged  string
	cause   error
	// recovers counts RecoverAccount calls: nonzero only when the write was reached.
	recovers int
}

func recoverRefusal(name string, status int, code, message string) recoverFinishCase {
	return recoverFinishCase{
		name: name, echo: nil, edit: nil, between: nil, raw: "", authn: nil, cause: nil, recovers: 0,
		status: status, body: errorBody(code, message), logged: code,
	}
}

func recoverBad(name, code, message string) recoverFinishCase {
	return recoverRefusal(name, http.StatusBadRequest, code, message)
}

func recoverBadChallenge(name string) recoverFinishCase {
	return recoverBad(name, codeInvalidChallenge, msgInvalidChallenge)
}

func recoverDefect(name, code string) recoverFinishCase {
	c := recoverRefusal(name, http.StatusInternalServerError, "", "")
	c.body, c.logged = bodyInternal, code

	return c
}

func (c recoverFinishCase) echoing(f func(*testing.T, *rig) []byte) recoverFinishCase {
	c.echo = f

	return c
}

func (c recoverFinishCase) rawBody(text string) recoverFinishCase { c.raw = text; return c }

func (c recoverFinishCase) editing(f func(jsonBody)) recoverFinishCase { c.edit = f; return c }

func (c recoverFinishCase) afterBegin(f func(*rig)) recoverFinishCase { c.between = f; return c }

func (c recoverFinishCase) withAuthenticator(f func(*authenticator)) recoverFinishCase {
	c.authn = f

	return c
}

func (c recoverFinishCase) written(cause error) recoverFinishCase {
	c.recovers, c.cause = 1, cause

	return c
}

// forged is a challenge made with the registration key for the given data, to be echoed by the authenticator.
func forged(ttl time.Duration, ad func(*rig) [][]byte) func(*testing.T, *rig) []byte {
	return func(t *testing.T, r *rig) []byte {
		t.Helper()

		return forgeChallenge(t, r.config().RegistrationKey, r.now.Add(ttl), ad(r)...)
	}
}

func recoverData(code, email string, handle []byte) func(*rig) [][]byte {
	return func(*rig) [][]byte { return recoverAD(code, email, handle) }
}

func recoverChallengeFailures() []recoverFinishCase {
	return []recoverFinishCase{
		recoverBadChallenge("made for another code").echoing(forged(ttl, recoverData(otherCode, testEmail, recoverHandle()))),
		recoverBadChallenge("made for another email").
			echoing(forged(ttl, recoverData(testCode, "bob@example.com", recoverHandle()))),
		recoverBadChallenge("made for another handle").
			echoing(forged(ttl, recoverData(testCode, testEmail, []byte("other")))),
		recoverBadChallenge("made without the purpose").echoing(forged(ttl, func(*rig) [][]byte {
			return recoverAD(testCode, testEmail, recoverHandle())[1:]
		})),
		recoverBadChallenge("made by the login key").echoing(func(t *testing.T, r *rig) []byte {
			t.Helper()

			return forgeChallenge(t, r.config().LoginKey, r.now.Add(ttl), recoverAD(testCode, testEmail, recoverHandle())...)
		}),
		recoverBadChallenge("a registration's challenge").echoing(func(t *testing.T, r *rig) []byte {
			t.Helper()

			return unb64(t, r.beginOK().PublicKey.Challenge)
		}),
		recoverBadChallenge("an enrollment's challenge").echoing(func(t *testing.T, r *rig) []byte {
			t.Helper()
			r.enrolling()

			return unb64(t, r.enrollOptions().PublicKey.Challenge)
		}),
		recoverBadChallenge("finished with another code").
			editing(func(b jsonBody) { b.set(memberRecoveryCode, otherCode) }),
		recoverBadChallenge("finished with another email").
			editing(func(b jsonBody) { b.set(memberEmail, "bob@example.com") }),
		recoverBadChallenge("the account's handle changed since begin").
			afterBegin(func(r *rig) { r.store.recoveryAccount.UserHandle = []byte("other") }),
		recoverBadChallenge("the secret changed since begin").
			afterBegin(func(r *rig) { r.with(map[string]string{config.SecretHMAC: strings.Repeat("z", 40)}) }),
		recoverBadChallenge("expired exactly at its expiry").afterBegin(func(r *rig) { r.now = r.now.Add(ttl) }),
		recoverBadChallenge("expired long ago").afterBegin(func(r *rig) { r.now = r.now.Add(24 * time.Hour) }),
		recoverBadChallenge("signed with a far-future expiry").
			echoing(forged(ttl+time.Second, recoverData(testCode, testEmail, recoverHandle()))),
		recoverBadChallenge("the clock stepped back").afterBegin(func(r *rig) { r.now = r.now.Add(-time.Second) }),
	}
}

func recoverFinishFailures() []recoverFinishCase {
	cases := []recoverFinishCase{
		recoverBad("not JSON", "invalid_json", "request body is not valid JSON").rawBody("{"),
		recoverBad("unknown member", "unknown_field", "request body has an unknown field").
			editing(func(b jsonBody) { b.set("role", "admin") }),
		recoverBad("the registration's member name", "unknown_field", "request body has an unknown field").
			editing(func(b jsonBody) { b.set("invitationCode", testCode) }),
		recoverBad("invalid email", codeInvalidEmail, msgInvalidEmail).
			editing(func(b jsonBody) { b.set(memberEmail, "nope") }),
		recoverBad("missing code", codeInvalidInvitation, msgInvalidInvitation).
			editing(func(b jsonBody) { b.remove(memberRecoveryCode) }),
		recoverBad("credential type is not public-key", codeInvalidCredential, msgInvalidCredential).
			editing(func(b jsonBody) { b.set("credential.type", "password") }),
		recoverBad("unsolicited extensions", codeInvalidCredential, msgInvalidCredential).
			editing(func(b jsonBody) { b.set("credential.clientExtensionResults", jsonBody{"x": 1}) }),
		recoverBad("attestation for another origin", codeInvalidCredential, msgInvalidCredential).
			withAuthenticator(func(a *authenticator) { a.origin = "https://evil.example" }),
		recoverBad("an assertion's client data type", codeInvalidCredential, msgInvalidCredential).
			withAuthenticator(func(a *authenticator) { a.clientDataType = "webauthn.get" }),
		recoverBad("another relying party", codeInvalidCredential, msgInvalidCredential).
			withAuthenticator(func(a *authenticator) { a.rpID = "evil.example" }),
		recoverBad("user verification missing", codeInvalidCredential, msgInvalidCredential).
			withAuthenticator(func(a *authenticator) { a.flags = 0x01 | 0x40 }),
		recoverRefusal("no configuration", http.StatusServiceUnavailable, codeNotConfigured, msgNotConfigured).
			afterBegin(func(r *rig) { r.with(map[string]string{config.SecretHMAC: ""}) }),
		recoverRefusal("unredeemable by finish", http.StatusForbidden, codeInvalidRecovery, msgInvalidRecovery).
			afterBegin(func(r *rig) { r.store.recoveryFound = false }),
		recoverRefusal("lookup unavailable", http.StatusServiceUnavailable, store.CodeRecoveryLookupFailed, msgUnavailable).
			afterBegin(func(r *rig) {
				r.store.recoveryErr = classified(apierr.Unavailable, store.CodeRecoveryLookupFailed)
			}),
		recoverRefusal("the write finds the recovery used", http.StatusConflict,
			registration.CodeRecoveryFailed, msgRecoveryConflict).written(errDB).
			afterBegin(func(r *rig) { r.store.recoverErr = errors.Join(store.ErrConflict, errDB) }),
		recoverRefusal("the write is unavailable", http.StatusServiceUnavailable,
			store.CodeRecoveryRedeemFailed, msgUnavailable).written(errDB).
			afterBegin(func(r *rig) {
				r.store.recoverErr = classified(apierr.Unavailable, store.CodeRecoveryRedeemFailed)
			}),
		recoverDefect("the write is a defect", store.CodeRecoveryRedeemRejected).written(errDB).
			afterBegin(func(r *rig) {
				r.store.recoverErr = classified(apierr.Internal, store.CodeRecoveryRedeemRejected)
			}),
		recoverDefect("the write fails without being classified", codeInternal).written(errDB).
			afterBegin(func(r *rig) { r.store.recoverErr = errDB }),
	}

	return slices.Concat(cases, recoverChallengeFailures())
}

func TestRecoverFinishFailures(t *testing.T) {
	t.Parallel()

	for _, tc := range recoverFinishFailures() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).recoverable()
			a := newAuthenticator(t)

			if tc.authn != nil {
				tc.authn(&a)
			}

			options := r.recoverBegin()

			if tc.echo != nil {
				a.challenge = tc.echo(t, r)
			}

			body := recoverAnswer(t, a, options)

			if tc.edit != nil {
				tc.edit(body)
			}

			if tc.between != nil {
				tc.between(r)
			}

			text := mustJSON(body)
			if tc.raw != "" {
				text = tc.raw
			}

			rec := r.post(registration.PathRecoverFinish, text)

			wantFailure(t, r, rec, tc.status, tc.body, tc.logged)

			if tc.cause != nil && !errors.Is(r.logged[0], tc.cause) {
				t.Errorf("logged error %v does not wrap the cause %v", r.logged[0], tc.cause)
			}

			if len(r.store.recovered) != tc.recovers {
				t.Errorf("recovery writes = %d, want %d", len(r.store.recovered), tc.recovers)
			}
		})
	}
}

// TestRecoverChallengeIsNotInterchangeable: a recovery's challenge finishes neither a registration nor an
// enrollment, so the three ceremonies cannot stand in for one another.
func TestRecoverChallengeIsNotInterchangeable(t *testing.T) {
	t.Parallel()

	t.Run("registration", func(t *testing.T) {
		t.Parallel()

		r := newRig(t).recoverable()
		a := newAuthenticator(t)
		body := a.respond(t, r.recoverBegin())

		rec := r.finish(body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), codeInvalidChallenge) ||
			len(r.store.created) != 0 {
			t.Errorf("registration finish with a recovery challenge = %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("enrollment", func(t *testing.T) {
		t.Parallel()

		r := newRig(t).recoverable()
		a := newAuthenticator(t)
		answer := a.respond(t, r.recoverBegin())
		r.enrolling()

		rec := r.enroll(registration.PathEnrollFinish, jsonBody{memberCredential: answer[memberCredential]})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), codeInvalidChallenge) ||
			len(r.store.added) != 0 {
			t.Errorf("enrollment finish with a recovery challenge = %d %s", rec.Code, rec.Body)
		}
	})
}

// TestRecoverFinishReplay: a finished ceremony replayed reaches the write again, which refuses it.
func TestRecoverFinishReplay(t *testing.T) {
	t.Parallel()

	r := newRig(t).recoverable()
	r.store.recoverErr = nil
	body := recoverAnswer(t, newAuthenticator(t), r.recoverBegin())

	if first := r.recoverFinish(body); first.Code != http.StatusOK {
		t.Fatalf("first finish = %d %s", first.Code, first.Body)
	}

	r.store.recoverErr = errors.Join(store.ErrConflict, errDB)
	second := r.recoverFinish(body)

	wantFailure(t, r, second, http.StatusConflict, errorBody(registration.CodeRecoveryFailed, msgRecoveryConflict),
		registration.CodeRecoveryFailed)
}

func TestRecoverFinishBodyLimitIsExact(t *testing.T) {
	t.Parallel()

	r := newRig(t).recoverable()
	pad := strings.Repeat(" ", registration.MaxFinishBody-len("{}"))

	if rec := r.post(registration.PathRecoverFinish, "{}"+pad); rec.Code != http.StatusBadRequest {
		t.Errorf("exactly the cap = %d %s, want a parse refusal", rec.Code, rec.Body)
	}

	if rec := r.post(registration.PathRecoverFinish, "{}"+pad+" "); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("one byte over the cap = %d %s, want 413", rec.Code, rec.Body)
	}

	if rec := r.post(registration.PathRecoverBegin, strings.Repeat(" ", registration.MaxBeginBody+1)); rec.Code !=
		http.StatusRequestEntityTooLarge {
		t.Errorf("begin one byte over the cap = %d %s, want 413", rec.Code, rec.Body)
	}

	if len(r.store.recoveryFinds) != 0 || len(r.store.recovered) != 0 {
		t.Error("an oversized or malformed body reached the store")
	}
}
