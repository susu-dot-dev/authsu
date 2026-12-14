package login_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/login"
	"github.com/susu-dot-dev/authsu/internal/store"
)

var _ login.Store = (*store.Store)(nil)

var (
	errDB      = errors.New("INSERT INTO secrets: database is on fire")
	errEntropy = errors.New("entropy source is broken")
	errIssue   = errors.New("session issuing is broken")
)

const (
	testSecret = "login-secret-0123456789ABCDEFGHIJKLMNOP"
	testRPID   = "example.com"
	testUI     = "https://example.com"
	testAPI    = "https://auth.example.com"

	testCredRowID = "00000000-0000-7000-8000-000000000001"
	testUserID    = "00000000-0000-7000-8000-000000000002"
	testRole      = "admin"

	jsonType     = "application/json"
	cacheNoStore = "no-store"
)

const (
	flagUP byte = 1 << 0
	flagUV byte = 1 << 2
	flagBE byte = 1 << 3
	flagBS byte = 1 << 4
	flagAT byte = 1 << 6
	flagED byte = 1 << 7
)

const (
	codeInvalidLogin  = "invalid_login"
	codeInternal      = "internal"
	codeNotConfigured = "not_configured"
)

const (
	msgInvalidLogin  = "the passkey login response is not valid"
	msgNotConfigured = "the service is not configured"
	msgUnavailable   = "login is temporarily unavailable"
	msgBodyTooLarge  = "request body is too large"
)

const (
	bodyInternal = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
)

func bodyInvalidLogin() string { return errorBody(codeInvalidLogin, msgInvalidLogin) }

func errorBody(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `"}}` + "\n"
}

func testNow() time.Time { return time.Date(2026, time.November, 16, 12, 0, 0, 0, time.UTC) }

func testCredID() []byte { return []byte("credential-id-0123456789") }
func testHandle() []byte { return []byte("user-handle-0123456789abcdef0123") }

func counterEntropy() io.Reader {
	next := byte(1)

	return readerFunc(func(p []byte) (int, error) {
		for i := range p {
			p[i] = next
			next++
		}

		return len(p), nil
	})
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func brokenEntropy() io.Reader {
	return readerFunc(func([]byte) (int, error) { return 0, errEntropy })
}

type fakeStore struct {
	credentials map[string]store.Credential
	// lookupErr, when set, is returned by every CredentialByID.
	lookupErr error
	// createErrs are the outcomes of successive CreateSession calls.
	createErrs []error

	looked  [][]byte
	created []store.NewSession
}

func (f *fakeStore) CredentialByID(_ context.Context, id []byte) (store.Credential, bool, error) {
	f.looked = append(f.looked, bytes.Clone(id))

	if f.lookupErr != nil {
		return store.Credential{}, false, f.lookupErr
	}

	credential, ok := f.credentials[string(id)]

	return credential, ok, nil
}

func (f *fakeStore) CreateSession(_ context.Context, session store.NewSession) error {
	f.created = append(f.created, session)

	if len(f.created) <= len(f.createErrs) {
		return f.createErrs[len(f.created)-1]
	}

	return nil
}

type noCredentials struct{ t *testing.T }

func (c noCredentials) ResolveSession(
	context.Context, input.SessionToken, time.Time,
) (store.ActiveSession, bool, error) {
	c.t.Error("an open route resolved a session")

	return store.ActiveSession{}, false, nil
}

func (c noCredentials) ResolveAPIKey(
	context.Context, input.APIKeyToken, time.Time,
) (store.ActiveAPIKey, bool, error) {
	c.t.Error("an open route resolved an API key")

	return store.ActiveAPIKey{}, false, nil
}

func (c noCredentials) ResolveAPIAccessToken(
	context.Context, input.AccessToken, []input.ResourceID, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	c.t.Error("an open route resolved an access token")

	return store.ActiveOAuthAccess{}, false, nil
}

func (c noCredentials) ResolveAccessToken(
	context.Context, input.AccessToken, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	c.t.Error("an open route resolved an access token")

	return store.ActiveOAuthAccess{}, false, nil
}

type issueCall struct {
	now time.Time
	// id is what the id source returned for this call, "" when the issuing
	id string
}

type rig struct {
	t       *testing.T
	store   *fakeStore
	env     map[string]string
	now     time.Time
	entropy io.Reader
	// priv is the passkey private key.
	priv *ecdsa.PrivateKey
	// issueErr makes session issuing fail.
	issueErr error
	// issues and issued record session issuing calls.
	issues []issueCall
	issued []auth.Issued
	// ids counts the ids handed out.
	ids int
	// logged is every error the boundary turned into a response.
	logged []*apierr.Error
}

func newRig(t *testing.T) *rig {
	t.Helper()

	priv := newPrivateKey(t)

	return &rig{
		t: t,
		store: &fakeStore{
			credentials: map[string]store.Credential{string(testCredID()): {
				ID: testCredRowID, UserID: testUserID, PublicKey: coseKey(t, priv),
				Flags: flagUP | flagUV, UserHandle: testHandle(), Role: testRole,
			}},
			lookupErr: nil, createErrs: nil, looked: nil, created: nil,
		},
		env: map[string]string{
			config.SecretHMAC: testSecret, config.VarAPIOrigin: testAPI, config.VarUIOrigin: testUI,
		},
		now:      testNow(),
		entropy:  counterEntropy(),
		priv:     priv,
		issueErr: nil, issues: nil, issued: nil, ids: 0, logged: nil,
	}
}

func newPrivateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	return priv
}

func coseKey(t *testing.T, priv *ecdsa.PrivateKey) []byte {
	t.Helper()

	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatalf("encoder: %v", err)
	}

	out, err := mode.Marshal(map[int64]any{
		1: 2, 3: -7, -1: 1,
		-2: priv.X.FillBytes(make([]byte, 32)),
		-3: priv.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	return out
}

func (r *rig) with(settings map[string]string) *rig {
	maps.Copy(r.env, settings)

	return r
}

func (r *rig) getenv(name string) string { return r.env[name] }

func (r *rig) config() config.Config {
	r.t.Helper()

	cfg, err := config.Load(r.getenv)
	if err != nil {
		r.t.Fatalf("config: %v", err)
	}

	return cfg
}

func (r *rig) credential() store.Credential { return r.store.credentials[string(testCredID())] }

func (r *rig) setCredential(change func(*store.Credential)) {
	credential := r.credential()

	change(&credential)
	r.store.credentials[string(testCredID())] = credential
}

func (r *rig) newID() string {
	r.ids++

	return fmt.Sprintf("00000000-0000-7000-8000-%012d", r.ids)
}

func (r *rig) issueSession(entropy io.Reader, newID func() string, now time.Time) (auth.Issued, error) {
	call := issueCall{now: now, id: ""}

	if r.issueErr != nil {
		r.issues = append(r.issues, call)

		return auth.Issued{}, r.issueErr
	}

	issued, err := auth.IssueSession(entropy, func() string {
		call.id = newID()

		return call.id
	}, now)

	r.issues = append(r.issues, call)

	if err == nil {
		r.issued = append(r.issued, issued)
	}

	return issued, err //nolint:wrapcheck // a test double passes the real function's result through
}

func (r *rig) deps() login.Deps {
	return login.Deps{
		Store:        r.store,
		Now:          func() time.Time { return r.now },
		Entropy:      readerFunc(func(p []byte) (int, error) { return r.entropy.Read(p) }),
		NewID:        r.newID,
		IssueSession: r.issueSession,
	}
}

func (r *rig) handler() http.Handler {
	return auth.Handler(login.Routes(r.deps()), auth.Deps{
		Credentials: noCredentials{t: r.t},
		Resources:   audience.Select,
		Now:         func() time.Time { return r.now },
		Getenv:      r.getenv,
		Log:         func(_ httpapi.Request, failure *apierr.Error) { r.logged = append(r.logged, failure) },
		StepUp:      auth.StepUpDeps{Approvals: noApprovals{}, NewID: func() string { return "" }},
	})
}

type request struct {
	method, target, body string
	// contentType defaults to application/json; "-" sends none.
	contentType string
	cookies     []*http.Cookie
}

func (r *rig) serve(req request) *httptest.ResponseRecorder {
	r.t.Helper()

	method := req.method
	if method == "" {
		method = http.MethodPost
	}

	httpReq := httptest.NewRequestWithContext(r.t.Context(), method, req.target, strings.NewReader(req.body))

	switch req.contentType {
	case "":
		httpReq.Header.Set("Content-Type", jsonType)
	case "-":
	default:
		httpReq.Header.Set("Content-Type", req.contentType)
	}

	for _, cookie := range req.cookies {
		httpReq.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	r.handler().ServeHTTP(rec, httpReq)

	return rec
}

func (r *rig) post(path, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serve(request{target: path, body: body})
}

type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
	} `json:"publicKey"`
}

func (r *rig) beginOK() requestOptions {
	r.t.Helper()

	rec := r.post(login.PathBegin, "{}")
	if rec.Code != http.StatusOK {
		r.t.Fatalf("begin = %d %s, want 200", rec.Code, rec.Body)
	}

	var options requestOptions

	err := json.Unmarshal(rec.Body.Bytes(), &options)
	if err != nil {
		r.t.Fatalf("begin body: %v", err)
	}

	return options
}

type jsonBody map[string]any

func (b jsonBody) set(path string, value any) {
	head, rest, nested := strings.Cut(path, ".")
	if !nested {
		b[head] = value

		return
	}

	child, ok := b[head].(jsonBody)
	if !ok {
		child = jsonBody{}
		b[head] = child
	}

	child.set(rest, value)
}

func (b jsonBody) remove(path string) {
	head, rest, nested := strings.Cut(path, ".")
	if !nested {
		delete(b, head)

		return
	}

	if child, ok := b[head].(jsonBody); ok {
		child.remove(rest)
	}
}

func mustJSON(value any) string {
	out, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}

	return string(out)
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func unb64(t *testing.T, text string) []byte {
	t.Helper()

	out, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		t.Fatalf("base64url %q: %v", text, err)
	}

	return out
}

type authenticator struct {
	rpID   string
	origin string
	// flags default to UP | UV.
	flags  byte
	credID []byte
	handle []byte
	// clientDataType defaults to webauthn.get.
	clientDataType string
	// challenge replaces the echoed challenge.
	challenge []byte
	// key signs the assertion.
	key *ecdsa.PrivateKey
	// trailing is appended to the 37-byte authenticator data.
	trailing []byte
}

func (r *rig) newAuthenticator() authenticator {
	return authenticator{
		rpID: testRPID, origin: testUI, flags: flagUP | flagUV, credID: testCredID(), handle: testHandle(),
		clientDataType: "", challenge: nil, key: r.priv, trailing: nil,
	}
}

func (a authenticator) respond(t *testing.T, options requestOptions) jsonBody {
	t.Helper()

	echoed := a.challenge
	if echoed == nil {
		echoed = unb64(t, options.PublicKey.Challenge)
	}

	typ := a.clientDataType
	if typ == "" {
		typ = "webauthn.get"
	}

	client := []byte(mustJSON(map[string]any{
		"type": typ, "challenge": b64(echoed), "origin": a.origin, "crossOrigin": false,
	}))

	hash := sha256.Sum256([]byte(a.rpID))

	authData := append([]byte(nil), hash[:]...)
	authData = append(authData, a.flags)
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, a.trailing...)

	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(authData), clientHash[:]...))

	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	id := b64(a.credID)

	return jsonBody{
		"id": id, "rawId": id, "type": "public-key",
		"response": jsonBody{
			"clientDataJSON":    b64(client),
			"authenticatorData": b64(authData),
			"signature":         b64(signature),
			"userHandle":        b64(a.handle),
		},
		"clientExtensionResults": jsonBody{},
	}
}

func (r *rig) finish(body jsonBody) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.post(login.PathFinish, mustJSON(body))
}

func (r *rig) ceremony() jsonBody {
	r.t.Helper()

	return r.newAuthenticator().respond(r.t, r.beginOK())
}

func forgeChallenge(t *testing.T, key []byte, expires time.Time) []byte {
	t.Helper()

	made, _, err := challenge.Create(key, counterEntropy(), expires)
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}

	return made
}

func requestCookie(name, value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: name, Value: value}
}

func classified(kind apierr.Kind, code string) error {
	return apierr.Wrap(errDB, kind, code, msgUnavailable)
}

func wantFailure(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, body, code string) {
	t.Helper()

	if rec.Code != status || rec.Body.String() != body {
		t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), status, body)
	}

	if got := rec.Header().Get("Cache-Control"); got != cacheNoStore {
		t.Errorf("Cache-Control = %q, want %s", got, cacheNoStore)
	}

	if len(rec.Result().Cookies()) != 0 {
		t.Errorf("a failure set cookies: %v", rec.Result().Cookies())
	}

	if len(r.logged) != 1 {
		t.Fatalf("logged %d errors, want 1: %v", len(r.logged), r.logged)
	}

	if r.logged[0].Code != code {
		t.Errorf("logged code = %q, want %q", r.logged[0].Code, code)
	}
}

// noApprovals is the approvals of a package whose routes ask for none: any use of it is a mistake in the test.
type noApprovals struct{}

func (noApprovals) MatchApproval(
	context.Context, string, input.RequestHash, time.Time,
) (store.ApprovalMatch, bool, error) {
	panic("this package's routes take no approval")
}

func (noApprovals) RedeemApproval(context.Context, store.Redeem) (bool, error) {
	panic("this package's routes take no approval")
}

func (noApprovals) CreateApproval(context.Context, store.NewApproval) error {
	panic("this package's routes take no approval")
}
