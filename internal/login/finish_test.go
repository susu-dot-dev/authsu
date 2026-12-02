package login_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/login"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	offVersion = 0
	offExpiry  = 1
	offNonce   = 9
	offTag     = 41
)

func flipByte(i int) func(*testing.T, *rig, []byte) []byte {
	return func(_ *testing.T, _ *rig, genuine []byte) []byte {
		out := slices.Clone(genuine)
		out[i] ^= 0xff

		return out
	}
}

func madeAt(expires time.Duration) func(*testing.T, *rig, []byte) []byte {
	return func(t *testing.T, r *rig, _ []byte) []byte {
		t.Helper()

		return forgeChallenge(t, r.config().LoginKey, r.now.Add(expires))
	}
}

type finishCase struct {
	name string
	// raw replaces the whole request body.
	raw string
	// authn makes the authenticator misbehave.
	authn func(*authenticator)
	// challenge replaces the echoed challenge.
	challenge func(*testing.T, *rig, []byte) []byte
	// edit changes the body after the authenticator built it.
	edit func(jsonBody)
	// rewrite changes the body text.
	rewrite func(string) string
	// between changes the world after begin.
	between func(*rig)
	// stranger has the assertion signed by another key.
	stranger bool

	status int
	body   string
	logged string
	// cause is the error the log must wrap, never sent to the client.
	cause error
	// lookups, issues and writes count the finish's own store calls.
	lookups, issues, writes int
}

func refusal(name string, status int, code, message string) finishCase {
	return finishCase{
		name: name, raw: "", authn: nil, challenge: nil, edit: nil, rewrite: nil, between: nil, stranger: false,
		status: status, body: errorBody(code, message), logged: code, cause: nil,
		lookups: 0, issues: 0, writes: 0,
	}
}

func defective(name, code string) finishCase {
	c := refusal(name, http.StatusInternalServerError, "", "")
	c.body, c.logged = bodyInternal, code

	return c
}

func badRequest(name, code, message string) finishCase {
	return refusal(name, http.StatusBadRequest, code, message)
}

func invalid(name string) finishCase {
	return refusal(name, http.StatusUnauthorized, codeInvalidLogin, msgInvalidLogin)
}

func (c finishCase) rawBody(text string) finishCase { c.raw = text; return c }

func (c finishCase) withAuthenticator(f func(*authenticator)) finishCase { c.authn = f; return c }

func (c finishCase) echoing(f func(*testing.T, *rig, []byte) []byte) finishCase {
	c.challenge = f
	return c
}

func (c finishCase) editing(f func(jsonBody)) finishCase { c.edit = f; return c }

func (c finishCase) rewriting(f func(string) string) finishCase { c.rewrite = f; return c }

func (c finishCase) afterBegin(f func(*rig)) finishCase { c.between = f; return c }

func (c finishCase) because(cause error) finishCase { c.cause = cause; return c }

func (c finishCase) readCredential() finishCase { c.lookups = 1; return c }

func (c finishCase) issuedSession() finishCase { c.issues = 1; return c }

func (c finishCase) wroteSession() finishCase { c.writes = 1; return c }

func (c finishCase) signedByAStranger() finishCase { c.stranger = true; return c }

// shapeFailures are the only refusals that are not the one 401.
func shapeFailures() []finishCase {
	return []finishCase{
		badRequest("not JSON", "invalid_json", "request body is not valid JSON").rawBody("{"),
		badRequest("empty body", "empty_body", "request body is empty").rawBody(" "),
		badRequest("unknown member", "unknown_field", "request body has an unknown field").
			editing(func(b jsonBody) { b.set("role", "admin") }),
		badRequest("unknown member of the response", "unknown_field", "request body has an unknown field").
			editing(func(b jsonBody) { b.set("response.extra", 1) }),
		badRequest("a member of the wrong type", "invalid_field_type", "a field has the wrong type").
			editing(func(b jsonBody) { b.set("id", 7) }),
		badRequest("a repeated member", "duplicate_field", "request body repeats a field").
			rewriting(func(text string) string {
				return strings.Replace(text, `"type":"public-key"`, `"type":"public-key","type":"public-key"`, 1)
			}),
		refusal("no configuration", http.StatusServiceUnavailable, codeNotConfigured, msgNotConfigured).
			afterBegin(func(r *rig) { r.with(map[string]string{config.SecretHMAC: ""}) }),
	}
}

func envelopeFailures() []finishCase {
	return []finishCase{
		invalid("credential type missing").editing(func(b jsonBody) { b.remove("type") }),
		invalid("credential type is not public-key").editing(func(b jsonBody) { b.set("type", "password") }),
		invalid("unsolicited client extension results").editing(func(b jsonBody) {
			b.set("clientExtensionResults", jsonBody{"credProps": jsonBody{"rk": true}})
		}),
	}
}

func assertionFailures() []finishCase {
	flags := func(f byte) func(*authenticator) { return func(a *authenticator) { a.flags = f } }

	return []finishCase{
		invalid("another origin").withAuthenticator(func(a *authenticator) { a.origin = "https://evil.example" }),
		invalid("another relying party").withAuthenticator(func(a *authenticator) { a.rpID = "evil.example" }),
		invalid("a registration ceremony").
			withAuthenticator(func(a *authenticator) { a.clientDataType = "webauthn.create" }),
		invalid("user presence missing").withAuthenticator(flags(flagUV)),
		invalid("user verification missing").withAuthenticator(flags(flagUP)),
		invalid("attested credential data announced").withAuthenticator(flags(flagUP | flagUV | flagAT)),
		invalid("extension data announced").withAuthenticator(flags(flagUP | flagUV | flagED)),
		invalid("backup state without backup eligibility").withAuthenticator(flags(flagUP | flagUV | flagBS)),
		invalid("authenticator data longer than 37 bytes").
			withAuthenticator(func(a *authenticator) { a.trailing = []byte{0} }),
		invalid("rawId is not the credential's id").
			editing(func(b jsonBody) { b.set("rawId", b64([]byte("another-credential-id"))) }),
		invalid("rawId empty").editing(func(b jsonBody) { b.set("rawId", "") }),
		invalid("no user handle").editing(func(b jsonBody) { b.remove("response.userHandle") }),
		invalid("user handle is not base64url").editing(func(b jsonBody) { b.set("response.userHandle", "not base64!") }),
		invalid("signature is not base64url").editing(func(b jsonBody) { b.set("response.signature", "not base64!") }),
		invalid("signature is too long").
			editing(func(b jsonBody) { b.set("response.signature", b64(make([]byte, 81))) }),
		invalid("client data is not base64url").
			editing(func(b jsonBody) { b.set("response.clientDataJSON", "not base64!") }),
	}
}

func challengeFailures() []finishCase {
	return []finishCase{
		invalid("version byte flipped").echoing(flipByte(offVersion)),
		invalid("expiry byte flipped").echoing(flipByte(offExpiry + 7)),
		invalid("nonce byte flipped").echoing(flipByte(offNonce)),
		invalid("tag byte flipped").echoing(flipByte(offTag + 31)),
		invalid("challenge truncated").echoing(
			func(_ *testing.T, _ *rig, c []byte) []byte { return c[:challenge.Len-1] }),
		invalid("challenge extended").echoing(
			func(_ *testing.T, _ *rig, c []byte) []byte { return append(slices.Clone(c), 0) }),
		invalid("challenge is a few bytes").echoing(
			func(*testing.T, *rig, []byte) []byte { return []byte("short") }),
		invalid("challenge is not ours at all").echoing(
			func(*testing.T, *rig, []byte) []byte { return make([]byte, challenge.Len) }),
		invalid("made by the registration key").echoing(func(t *testing.T, r *rig, _ []byte) []byte {
			t.Helper()

			return forgeChallenge(t, r.config().RegistrationKey, r.now.Add(ttl))
		}),
		invalid("the secret changed since begin").
			afterBegin(func(r *rig) { r.with(map[string]string{config.SecretHMAC: strings.Repeat("z", 40)}) }),
		invalid("expired exactly at its expiry").afterBegin(func(r *rig) { r.now = r.now.Add(ttl) }),
		invalid("expired long ago").afterBegin(func(r *rig) { r.now = r.now.Add(24 * time.Hour) }),
		invalid("signed with a far-future expiry").echoing(madeAt(ttl + time.Second)),
		invalid("signed to last for years").echoing(madeAt(10 * 365 * 24 * time.Hour)),
		invalid("the clock stepped back, so the expiry is further away than a TTL").
			afterBegin(func(r *rig) { r.now = r.now.Add(-time.Second) }),
	}
}

func credentialFailures() []finishCase {
	read := finishCase.readCredential
	stored := func(change func(*store.Credential)) func(*rig) {
		return func(r *rig) { r.setCredential(change) }
	}

	return []finishCase{
		read(invalid("the credential is unknown").afterBegin(func(r *rig) { clear(r.store.credentials) })),
		read(invalid("another credential id that is unknown").
			withAuthenticator(func(a *authenticator) { a.credID = []byte("never-registered") })),
		read(invalid("the user handle is not the account's").
			withAuthenticator(func(a *authenticator) { a.handle = []byte("another-account-handle") })),
		read(invalid("the account's handle changed").
			afterBegin(stored(func(c *store.Credential) { c.UserHandle = []byte("another-account-handle") }))),
		read(invalid("backup eligibility appeared").
			withAuthenticator(func(a *authenticator) { a.flags = flagUP | flagUV | flagBE })),
		read(invalid("backup eligibility disappeared").
			afterBegin(stored(func(c *store.Credential) { c.Flags = flagUP | flagUV | flagBE }))),
		read(invalid("signed by another key").signedByAStranger()),
		read(invalid("the signature is not one").
			editing(func(b jsonBody) { b.set("response.signature", b64(make([]byte, 70))) })),
	}
}

// corruptStoredKeys: a corrupt stored key is a 500 that pages someone, never the 401 a bad signature gets.
func corruptStoredKeys() []finishCase {
	stored := func(key []byte) func(*rig) {
		return func(r *rig) { r.setCredential(func(c *store.Credential) { c.PublicKey = key }) }
	}

	return []finishCase{
		defective("the stored key is not CBOR", login.CodeStoredCredentialInvalid).
			readCredential().afterBegin(stored([]byte("not a COSE key"))),
		defective("the stored key is empty", login.CodeStoredCredentialInvalid).
			readCredential().afterBegin(stored([]byte{})),
		defective("the stored key is nil", login.CodeStoredCredentialInvalid).
			readCredential().afterBegin(stored(nil)),
		defective("the stored key is truncated", login.CodeStoredCredentialInvalid).
			readCredential().afterBegin(func(r *rig) {
			r.setCredential(func(c *store.Credential) { c.PublicKey = c.PublicKey[:len(c.PublicKey)/2] })
		}),
		defective("the stored key has bytes after it", login.CodeStoredCredentialInvalid).
			readCredential().afterBegin(func(r *rig) {
			r.setCredential(func(c *store.Credential) { c.PublicKey = append(bytes.Clone(c.PublicKey), 0) })
		}),
		defective("the stored key's point is not on the curve", login.CodeStoredCredentialInvalid).
			readCredential().afterBegin(func(r *rig) {
			r.setCredential(func(c *store.Credential) {
				flipped := bytes.Clone(c.PublicKey)
				flipped[len(flipped)-1] ^= 0xff
				c.PublicKey = flipped
			})
		}),
	}
}

// databaseFailures are the service's own fault, so none is the 401.
func databaseFailures() []finishCase {
	lookup := func(c finishCase, outcome error) finishCase {
		return c.because(errDB).readCredential().afterBegin(func(r *rig) { r.store.lookupErr = outcome })
	}
	write := func(c finishCase, outcome error) finishCase {
		return c.because(errDB).readCredential().issuedSession().wroteSession().
			afterBegin(func(r *rig) { r.store.createErrs = []error{outcome} })
	}

	return []finishCase{
		lookup(refusal("the credential lookup is unavailable", http.StatusServiceUnavailable,
			store.CodeCredentialLookupFailed, msgUnavailable),
			classified(apierr.Unavailable, store.CodeCredentialLookupFailed)),
		lookup(defective("the credential lookup is a defect", store.CodeCredentialLookupRejected),
			classified(apierr.Internal, store.CodeCredentialLookupRejected)),
		lookup(defective("the credential lookup fails without being classified", codeInternal), errDB),
		defective("a session cannot be issued", login.CodeSessionCreateFailed).
			because(errIssue).readCredential().issuedSession().
			afterBegin(func(r *rig) { r.issueErr = errIssue }),
		defective("the entropy fails while the session is issued", login.CodeSessionCreateFailed).
			because(errEntropy).readCredential().issuedSession().
			afterBegin(func(r *rig) { r.entropy = brokenEntropy() }),
		defective("the entropy ends early while the session is issued", login.CodeSessionCreateFailed).
			because(io.ErrUnexpectedEOF).readCredential().issuedSession().
			afterBegin(func(r *rig) { r.entropy = io.LimitReader(counterEntropy(), secret.BodyBytes-1) }),
		write(refusal("the session write is unavailable", http.StatusServiceUnavailable,
			store.CodeLoginAcceptFailed, msgUnavailable),
			classified(apierr.Unavailable, store.CodeLoginAcceptFailed)),
		write(defective("the session write is a defect", store.CodeLoginAcceptRejected),
			classified(apierr.Internal, store.CodeLoginAcceptRejected)),
		write(defective("the session write fails without being classified", codeInternal), errDB),
		write(invalid("the session write is refused as a conflict: a replay, a deleted passkey, a revoked account"),
			errors.Join(store.ErrConflict, errDB)),
	}
}

func allFailures() []finishCase {
	return slices.Concat(
		shapeFailures(), envelopeFailures(), assertionFailures(), challengeFailures(),
		credentialFailures(), corruptStoredKeys(), databaseFailures())
}

func (c finishCase) request(t *testing.T, r *rig) string {
	t.Helper()

	a := r.newAuthenticator()

	if c.authn != nil {
		c.authn(&a)
	}

	if c.stranger {
		a.key = newPrivateKey(t)
	}

	options := r.beginOK()

	if c.challenge != nil {
		a.challenge = c.challenge(t, r, unb64(t, options.PublicKey.Challenge))
	}

	body := a.respond(t, options)

	if c.edit != nil {
		c.edit(body)
	}

	if c.between != nil {
		c.between(r)
	}

	text := mustJSON(body)

	if c.rewrite != nil {
		text = c.rewrite(text)
	}

	if c.raw != "" {
		text = c.raw
	}

	return text
}

// TestFinishFailures: every refusal, with the exact answer and which store calls it made. A session is issued only for
// an assertion that verified.
func TestFinishFailures(t *testing.T) {
	t.Parallel()

	for _, tc := range allFailures() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			text := tc.request(t, r)
			rec := r.post(login.PathFinish, text)

			wantFailure(t, r, rec, tc.status, tc.body, tc.logged)

			if tc.cause != nil && !errors.Is(r.logged[0], tc.cause) {
				t.Errorf("logged error %v does not wrap the cause %v", r.logged[0], tc.cause)
			}

			if len(r.store.looked) != tc.lookups || len(r.issues) != tc.issues || len(r.store.created) != tc.writes {
				t.Errorf("credential reads, session issuings, session writes = %d, %d, %d; want %d, %d, %d",
					len(r.store.looked), len(r.issues), len(r.store.created), tc.lookups, tc.issues, tc.writes)
			}
		})
	}
}

func snapshot(rec *httptest.ResponseRecorder) string {
	return fmt.Sprintf("%d %v %q", rec.Code, rec.Header(), rec.Body.String())
}

// TestFinishVerificationFailuresAreIndistinguishable: every refusal of an assertion is the same bytes, so a failed
// login reveals nothing about which check failed.
func TestFinishVerificationFailuresAreIndistinguishable(t *testing.T) {
	t.Parallel()

	var reference string

	count := 0

	for _, tc := range allFailures() {
		if tc.status != http.StatusUnauthorized {
			continue
		}

		r := newRig(t)
		got := snapshot(r.post(login.PathFinish, tc.request(t, r)))

		if reference == "" {
			reference = got
		}

		count++

		if got != reference {
			t.Errorf("%s: response differs from the first refusal:\n got  %s\n want %s", tc.name, got, reference)
		}
	}

	want := fmt.Sprintf("401 map[Cache-Control:[no-store] Content-Type:[application/json]] %q", bodyInvalidLogin())
	if reference != want {
		t.Errorf("the one answer = %s, want %s", reference, want)
	}

	if count < 40 {
		t.Errorf("only %d refusals compared: the table lost cases", count)
	}
}

type success struct {
	name  string
	authn func(*authenticator)
	edit  func(jsonBody)
	// stored changes the stored passkey.
	stored func(*store.Credential)
	// flags, role and user are what the store and response must carry.
	flags uint8
	role  string
	user  string
}

func accepted(name string) success {
	return success{
		name: name, authn: nil, edit: nil, stored: nil, flags: flagUP | flagUV, role: testRole, user: testUserID,
	}
}

func (c success) withAuthenticator(f func(*authenticator)) success { c.authn = f; return c }

func (c success) editing(f func(jsonBody)) success { c.edit = f; return c }

func (c success) holding(f func(*store.Credential)) success { c.stored = f; return c }

func (c success) learning(flags uint8) success { c.flags = flags; return c }

func (c success) as(user, role string) success { c.user, c.role = user, role; return c }

func successes() []success {
	const otherUser = "00000000-0000-7000-8000-0000000000ff"

	return []success{
		accepted("a device-bound passkey"),
		accepted("a synced passkey that became backed up").
			holding(func(c *store.Credential) { c.Flags = flagUP | flagUV | flagBE }).
			withAuthenticator(func(a *authenticator) { a.flags = flagUP | flagUV | flagBE | flagBS }).
			learning(flagUP | flagUV | flagBE | flagBS),
		accepted("a synced passkey that stopped being backed up").
			holding(func(c *store.Credential) { c.Flags = flagUP | flagUV | flagBE | flagBS }).
			withAuthenticator(func(a *authenticator) { a.flags = flagUP | flagUV | flagBE }).
			learning(flagUP | flagUV | flagBE),
		accepted("a passkey whose first use verified the user").
			holding(func(c *store.Credential) { c.Flags = flagUP }).
			learning(flagUP | flagUV),
		accepted("the role is the account's, not a default").
			holding(func(c *store.Credential) { c.Role = "member" }).as(testUserID, "member"),
		accepted("the account is the passkey's owner").
			holding(func(c *store.Credential) { c.UserID = otherUser }).as(otherUser, testRole),
		accepted("an attachment the browser reports is ignored").
			editing(func(b jsonBody) { b.set("authenticatorAttachment", "platform") }),
		accepted("a user handle of the longest length").
			withAuthenticator(func(a *authenticator) { a.handle = make([]byte, 64) }).
			holding(func(c *store.Credential) { c.UserHandle = make([]byte, 64) }),
	}
}

// TestFinishSucceeds pins the response, the session cookie and exactly what is written, for each passkey shape.
func TestFinishSucceeds(t *testing.T) {
	t.Parallel()

	for _, tc := range successes() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			a := r.newAuthenticator()

			if tc.authn != nil {
				tc.authn(&a)
			}

			if tc.stored != nil {
				r.setCredential(tc.stored)
			}

			options := r.beginOK()
			body := a.respond(t, options)

			if tc.edit != nil {
				tc.edit(body)
			}

			rec := r.post(login.PathFinish, mustJSON(body))

			checkLoggedIn(t, r, rec, tc.user, tc.role)
			checkSessionWrite(t, r, unb64(t, options.PublicKey.Challenge), tc.flags, tc.user)
		})
	}
}

func checkLoggedIn(t *testing.T, r *rig, rec *httptest.ResponseRecorder, user, role string) {
	t.Helper()

	if len(r.issued) != 1 {
		t.Fatalf("sessions issued = %d (response %d %s), want 1", len(r.issued), rec.Code, rec.Body)
	}

	issued := r.issued[0]
	expires := r.now.Add(auth.SessionLifetime).Unix()
	wantBody := fmt.Sprintf(`{"userId":%q,"role":%q,"expiresAt":%d}`+"\n", user, role, expires)

	if rec.Code != http.StatusOK || rec.Body.String() != wantBody {
		t.Fatalf("response = %d %q, want 200 %q", rec.Code, rec.Body.String(), wantBody)
	}

	if strings.Contains(rec.Body.String(), issued.Token) {
		t.Error("the session token is in the response body: it belongs in the cookie alone")
	}

	if got := rec.Header().Get("Content-Type"); got != jsonType {
		t.Errorf("Content-Type = %q, want %q", got, jsonType)
	}

	if got := rec.Header().Get("Cache-Control"); got != cacheNoStore {
		t.Errorf("Cache-Control = %q, want %s", got, cacheNoStore)
	}

	if len(r.logged) != 0 {
		t.Errorf("logged %v, want nothing", r.logged)
	}

	checkSessionCookie(t, rec, issued)
}

var sessionTokenPattern = regexp.MustCompile(`^susu_ses_[A-Za-z0-9_-]{43}$`)

// checkSessionCookie: losing HttpOnly, Secure or the __Host- rules would be a vulnerability.
func checkSessionCookie(t *testing.T, rec *httptest.ResponseRecorder, issued auth.Issued) {
	t.Helper()

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %v, want exactly one", cookies)
	}

	if !sessionTokenPattern.MatchString(cookies[0].Value) {
		t.Errorf("cookie value = %q, want susu_ses_ and 43 characters", cookies[0].Value)
	}

	if !isSessionCookie(cookies[0], issued) {
		t.Errorf("cookie = %+v, want the __Host- session cookie for the token, HttpOnly, Secure, Lax, to %v",
			cookies[0], issued.ExpiresAt)
	}

	wantHeader := "__Host-session=" + issued.Token + "; Path=/; Expires=" +
		issued.ExpiresAt.UTC().Format(http.TimeFormat) + "; HttpOnly; Secure; SameSite=Lax"
	if got := rec.Header().Get("Set-Cookie"); got != wantHeader {
		t.Errorf("Set-Cookie = %q, want %q", got, wantHeader)
	}
}

// checkSessionWrite: the write carries the hash of the cookie's token, never the token.
func checkSessionWrite(t *testing.T, r *rig, challengeBytes []byte, flags uint8, user string) {
	t.Helper()

	if len(r.store.looked) != 1 || string(r.store.looked[0]) != string(testCredID()) {
		t.Errorf("credential lookups = %q, want one for the credential id", r.store.looked)
	}

	issued := r.issued[0]
	expires := r.now.Add(auth.SessionLifetime)

	wantCall := issueCall{now: r.now, id: issued.ID}
	if len(r.issues) != 1 || r.issues[0] != wantCall {
		t.Errorf("session issuings = %+v, want %+v", r.issues, wantCall)
	}

	// The id source gives the session its id first and then the login's event its own.
	eventID := fmt.Sprintf("00000000-0000-7000-8000-%012d", 2)
	if issued.ID != fmt.Sprintf("00000000-0000-7000-8000-%012d", 1) || r.ids != 2 {
		t.Errorf("session id = %q after %d ids, want the id source's first id, then one for the event", issued.ID, r.ids)
	}

	cookieHash := secret.Hash(issued.Token)
	grant := sha256.Sum256(challengeBytes)
	want := store.NewSession{
		ID:              issued.ID,
		Hash:            cookieHash[:],
		CredentialRowID: testCredRowID,
		GrantedFrom:     grant[:],
		Flags:           flags,
		ExpiresAt:       expires,
		CreatedAt:       r.now,
		// No caller is authenticated at login: the account is the passkey's owner and there is no
		// credential, so the event names the session it created and what was seen of the connection.
		Audit: store.Audit{
			ID: eventID, Type: store.EventSessionCreate, At: r.now, UserID: user, TargetID: issued.ID,
			Client: input.ParseClient(input.ClientFacts{IP: "192.0.2.1:1234"}),
		},
	}

	if len(r.store.created) != 1 || !reflect.DeepEqual(r.store.created[0], want) {
		t.Errorf("session written = %+v\nwant              %+v", r.store.created, want)
	}

	if !issued.ExpiresAt.Equal(expires) {
		t.Errorf("session expires %v, want %v: a login's lifetime from its own clock", issued.ExpiresAt, expires)
	}

	checkTokenFromEntropy(t, issued.Token)
}

// checkTokenFromEntropy: the token's body came from the entropy the login was given.
func checkTokenFromEntropy(t *testing.T, token string) {
	t.Helper()

	body := unb64(t, strings.TrimPrefix(token, secret.Prefix(secret.TagSession)))
	if len(body) != secret.BodyBytes {
		t.Fatalf("token body is %d bytes, want %d", len(body), secret.BodyBytes)
	}

	for i := 1; i < len(body); i++ {
		if body[i] != body[i-1]+1 {
			t.Fatalf("token body %x does not come from the injected entropy", body)
		}
	}
}

// TestFinishChallengeClockBoundaries: good until the second before expiry; an expiry over one TTL ahead is refused even
// with a valid tag. The session lasts from the finish.
func TestFinishChallengeClockBoundaries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		// shift moves the clock between begin and finish.
		shift  time.Duration
		status int
	}{
		{"the clock a second behind begin", -time.Second, http.StatusUnauthorized},
		{"the same instant", 0, http.StatusOK},
		{"a second after begin", time.Second, http.StatusOK},
		{"one second before expiry", ttl - time.Second, http.StatusOK},
		{"exactly at expiry", ttl, http.StatusUnauthorized},
		{"one second after expiry", ttl + time.Second, http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			body := r.ceremony()

			r.now = r.now.Add(tc.shift)

			rec := r.finish(body)
			if rec.Code != tc.status {
				t.Fatalf("finish at %v = %d %s, want %d", tc.shift, rec.Code, rec.Body, tc.status)
			}

			if tc.status == http.StatusOK && !r.store.created[0].CreatedAt.Equal(r.now) {
				t.Errorf("session created at %v, want the clock of the finish, %v", r.store.created[0].CreatedAt, r.now)
			}
		})
	}
}

// TestFinishForgedExpiryBoundaries: with a leaked key, the far-future rule bites at exactly one TTL.
func TestFinishForgedExpiryBoundaries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		expires time.Duration
		status  int
	}{
		{"expires in one second", time.Second, http.StatusOK},
		{"expires in exactly one TTL", ttl, http.StatusOK},
		{"expires one second beyond a TTL", ttl + time.Second, http.StatusUnauthorized},
		{"expires already", 0, http.StatusUnauthorized},
		{"expired a second ago", -time.Second, http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			a := r.newAuthenticator()
			a.challenge = forgeChallenge(t, r.config().LoginKey, r.now.Add(tc.expires))

			if rec := r.finish(a.respond(t, requestOptions{})); rec.Code != tc.status {
				t.Errorf("finish = %d %s, want %d", rec.Code, rec.Body, tc.status)
			}
		})
	}
}

// TestFinishReplay: the challenge is stateless, so a replay is stopped at the session write and answered as any failed
// login.
func TestFinishReplay(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.store.createErrs = []error{nil, errors.Join(store.ErrConflict, errDB)}

	body := r.ceremony()

	first := r.finish(body)
	second := r.finish(body)

	if first.Code != http.StatusOK {
		t.Fatalf("first finish = %d %s, want 200", first.Code, first.Body)
	}

	wantFailure(t, r, second, http.StatusUnauthorized, bodyInvalidLogin(), codeInvalidLogin)

	if len(r.store.created) != 2 {
		t.Fatalf("session writes = %d, want 2", len(r.store.created))
	}

	got, want := r.store.created[1], r.store.created[0]
	if string(got.GrantedFrom) != string(want.GrantedFrom) || got.ID == want.ID || bytes.Equal(got.Hash, want.Hash) {
		t.Errorf("replay wrote grant %x for session %s; the first wrote %x for %s: "+
			"the grant must repeat and the session must not",
			got.GrantedFrom, got.ID, want.GrantedFrom, want.ID)
	}
}

// TestFinishBodyLimitIsExact: exactly MaxFinishBody is read; one byte more is refused before parsing.
func TestFinishBodyLimitIsExact(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		size   int
		status int
	}{
		{"at the limit", login.MaxFinishBody, http.StatusOK},
		{"one byte over", login.MaxFinishBody + 1, http.StatusRequestEntityTooLarge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			text := mustJSON(r.ceremony())

			if len(text) > login.MaxFinishBody/4 {
				t.Fatalf("a real finish body is %d bytes, which is more than a quarter of the limit", len(text))
			}

			rec := r.post(login.PathFinish, text+strings.Repeat(" ", tc.size-len(text)))

			if rec.Code != tc.status {
				t.Errorf("status = %d (%s), want %d", rec.Code, rec.Body, tc.status)
			}

			if tc.status == http.StatusRequestEntityTooLarge {
				wantFailure(t, r, rec, tc.status, errorBody("body_too_large", msgBodyTooLarge), "body_too_large")
			}
		})
	}
}

// isSessionCookie requires every attribute the __Host- prefix demands.
func isSessionCookie(cookie *http.Cookie, issued auth.Issued) bool {
	return cookie.Name == "__Host-session" && cookie.Value == issued.Token &&
		cookie.Path == "/" && cookie.Domain == "" && cookie.MaxAge == 0 &&
		cookie.HttpOnly && cookie.Secure && cookie.SameSite == http.SameSiteLaxMode &&
		cookie.Expires.Unix() == issued.ExpiresAt.Unix()
}
