package app_test

import (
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/app"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Deployment configuration the tests run under. The API origin is https, so the
// session cookie matches a deployment's.
const (
	testSecret = "app-test-secret-0123456789ABCDEFGHIJKLMNOPQRS"

	// testSigningKey is a throwaway RSA 2048 private key in the OAUTH_SIGNING_KEY form.
	testSigningKey = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC6ahvNJu31g6Bs" +
		"JC2aVJBrcyCubvwgl8wYMHW0yV__jUIzhjaDK4h5HDuUPkJV3pF842ynmC0XIawe" +
		"FiivW6uI-kpesoc2DUWHCoUte81nKEKOjFeu2TvbR7dLZlVt3F4fTsyn2sXfUsHm" +
		"UXiTvuWNV2mQVrfmnaCMihLkGCoCNP7wJ2jAkeTAbgcL61foSxhAdygXDIgLUxzR" +
		"47N0nv4G02Z0eWIFPb8rar3ppSt3UX1Cl569iFb6wk3_7QVYNCodhjYm5IPioW6B" +
		"FJsts6-FbGkC_7RIATwNeGiJezxb_ClO_6ZxEMeVcadhy0FWL8wp4iO15zELJ1o-" +
		"tX0i-FmBAgMBAAECggEABIJBFVHITV2ghNiET5GVMTr9WahzRUjUWlhIktW1Nv7d" +
		"9VWmR1FZqosZ_KrJaRpKLNn8fsysCoad-NfAXU-7cvptGO1D8RmaOFaFX9MdnLtr" +
		"adc9cNU3INfKE7w5VwkzL-M9v_q-FVVMPZuYknEfAx1P2p8HeokOoQ5xUfVRYRVj" +
		"VfpBBrJbbqUvqN_q8VQImWZTNkmcE1Y1LE0XZIevj9im9ZjwbDnwhPv3ST0jmPoH" +
		"K97oxEAF36bT71uNeizgcPCtJaV6L3HXayNIo-IxFMtjOW9wcXHtTQDSh8FEsx_G" +
		"aVYNqdbwCL3FtDFauA3GBNTDw6HBBXXxo-4VDFQHoQKBgQDN5bFE2YVPdlWb1kMj" +
		"C3zGrZrFZ59n-hoPxU9iaM-8oobPsTy7Zr9UzSSawhfIPOHTJr69SQfiIV23iBJo" +
		"6k_X1BKAti1oFZ0_Ir-oiskMyH39LEyFoR4OxzzCtCxz03MOY0CQYofF3tCF-Glp" +
		"bz1d6r06J5Xjw7atNaC-AJJjfwKBgQDnxr536dM0907Fl-rGGm70CqL6Nh9oiwpF" +
		"rSjaeWi2HcIrQX_4ScNqugUIShc4KIwQhBIWSS9Fd4ydOKD7eyuDLoI6yXBx8Ft8" +
		"dAs_Xir8ya7s_23Za_7hZ2PGaLhgdtUVwgzzvm0z9_PihlPOoXgAj1ooPvvVEMon" +
		"SbnHmr_C_wKBgGFR_V0-t51coJBdUTSCXIMIUcyW8yjRdXoY2DH6up498BzBeKRX" +
		"p34szO19aoJSDKeie6u6lkhTXxm97n26quyoJ-rAsWuuM7pA8Xh3yRoKtkpxouXS" +
		"xwNTNywMv6oruwmE7mKQv_5OGCAKz8BvPQFkT_bp-RZETtdGLulAGfF_AoGBAJMT" +
		"T7wiGY9Lu6WxQB6TmYKs2TyzaXzadhs-xWTVk_e0rIjsWHtCu4mXHyhic5eES1UT" +
		"qbKQoDmRoh4GWEkcoMDum18Ygo0au8MelCCS7e5ZQPJNJ_THDgcUp4C45P75iT_0" +
		"Umm9lehbWFyPZtEBL3gTf194kC9lJxKFOymJblQbAoGAZYVraT4JOj1G400k9UFw" +
		"1lJRMpjKZ8NWMOLNHIE60GRAxm49exY0hVip4gOrHOZjLqxor6sdU5OS_G3O1UE0" +
		"dEqAmP3FiJcYqf-8W9qUPc1KulMqnuGndE6ZFpXHlVkhRwWD1ZebATTXh9EzmuDS" +
		"SVOw37zoh_COkszjZ24btDs"
	apiOrigin = "https://auth.example.com"
	uiOrigin  = "https://example.com"

	// someID is a canonical id for the {id} wildcard of a route.
	someID = "01234567-89ab-7def-8123-456789abcdef"
	// adminID and memberID are the accounts the tests sign in as.
	adminID  = "00000000-0000-7000-8000-0000000000a1"
	memberID = "00000000-0000-7000-8000-0000000000b2"
	// someCode is a well-formed invitation token.
	someCode = "susu_inv_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	// sessionRowID and keyRowID are the ids of the secrets the tests issue.
	sessionRowID = "00000000-0000-7000-8000-0000000000d1"
	keyRowID     = "00000000-0000-7000-8000-0000000000d2"

	roleAdmin  = "admin"
	roleMember = "member"

	jsonType = "application/json"
)

// Error bodies the client sees. The status text is part of the contract.
const (
	bodyUnauthenticated = `{"error":{"code":"unauthenticated","message":"not signed in"}}` + "\n"
	bodyNotFound        = `{"error":{"code":"not_found","message":"no such route"}}` + "\n"
	// bodyInvalidToken is the 401 of UserInfo's protected-resource format.
	bodyInvalidToken = `{"error":"invalid_token","error_description":"not signed in"}` + "\n"
	// bodyServerError is the 500 of the same format: a defect is a bare server_error.
	bodyServerError = `{"error":"server_error","error_description":"internal error"}` + "\n"
	bodyInternal    = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
)

// Fragments of the statements the fake Exec matches the first statement of a call against.
const (
	readSession = "JOIN sessions x"
	readAPIKey  = "JOIN api_keys k" //nolint:gosec // SQL naming the api_keys table, not a credential
	revokeToken = "UPDATE secrets"
)

// errDB is a cause the fakes inject. It must only ever reach the log.
var errDB = errors.New("D1_ERROR: database is on fire")

// errUnscripted is what the fake Exec answers a statement the test did not expect.
var errUnscripted = errors.New("unscripted Exec call")

// fullEnv is a complete, valid deployment configuration.
func fullEnv() map[string]string {
	return map[string]string{
		config.SecretHMAC:            testSecret,
		config.SecretOAuthSigningKey: testSigningKey,
		config.VarAPIOrigin:          apiOrigin,
		config.VarUIOrigin:           uiOrigin,
		config.SecretAppClient:       testAppSecret,
	}
}

// testAppSecret is the app client's shared secret under test.
// authorizationHeader is the request header that carries a credential.
const authorizationHeader = "Authorization"

const testAppSecret = "app-client-secret-0123456789ABCDEFGHIJKLMNOPQ" //nolint:gosec // a throwaway secret of the tests

// getenv reads from env, as the Worker's environment is read: "" for unset.
func getenv(env map[string]string) func(string) string {
	return func(name string) string { return env[name] }
}

// step is one scripted answer of the fake Exec.
type step struct {
	// match is a fragment the first statement of the call must contain, so a test
	// notices that the app asked something other than it expected.
	match string
	// results and err are the answer.
	results []store.Result
	err     error
}

// fakeExec is the database port: it answers each call from the script, in order,
// and fails the test on a call beyond it or one that does not match.
type fakeExec struct {
	t      *testing.T
	script []step

	mu    sync.Mutex
	calls [][]store.Statement
}

func (f *fakeExec) exec(_ context.Context, statements ...store.Statement) ([]store.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.t.Helper()

	f.calls = append(f.calls, statements)
	at := len(f.calls) - 1

	if at >= len(f.script) {
		f.t.Errorf("unscripted Exec call %d: %s", at, describe(statements))

		return nil, errUnscripted
	}

	want := f.script[at]
	if !strings.Contains(statements[0].Query, want.match) {
		f.t.Errorf("Exec call %d is %s, want a statement containing %q", at, describe(statements), want.match)

		return nil, errUnscripted
	}

	return want.results, want.err
}

// describe names a call for a failure message.
func describe(statements []store.Statement) string {
	parts := make([]string, len(statements))
	for i, statement := range statements {
		parts[i] = strings.Join(strings.Fields(statement.Query), " ")
	}

	return fmt.Sprintf("%d statement(s): %s", len(statements), strings.Join(parts, " | "))
}

// callCount is how many times the app has called Exec.
func (f *fakeExec) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.calls)
}

// harness is the app under test with its fake database and its log.
type harness struct {
	t       *testing.T
	exec    *fakeExec
	handler http.Handler

	mu     sync.Mutex
	logged []*apierr.Error
	info   []app.Event

	wait waitUntil
}

// waitUntil holds the tasks a handler gave the platform.
type waitUntil struct {
	mu    sync.Mutex
	tasks []func()
}

func (w *waitUntil) add(task func()) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.tasks = append(w.tasks, task)
}

// take returns the held tasks and forgets them.
func (w *waitUntil) take() []func() {
	w.mu.Lock()
	defer w.mu.Unlock()

	tasks := w.tasks
	w.tasks = nil

	return tasks
}

// fakeQueue is the queue port: it keeps every body it was sent and can be made to refuse.
type fakeQueue struct {
	mu     sync.Mutex
	bodies []string
	err    error
}

func (q *fakeQueue) Send(_ context.Context, body string) error {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.err != nil {
		return q.err
	}

	q.bodies = append(q.bodies, body)

	return nil
}

// fakeBlobs and fakeImages satisfy Platform's picture storage and processing ports in host tests.
type fakeBlobs struct{}

func (fakeBlobs) Get(context.Context, string) (media.Object, bool, error) {
	return media.Object{}, false, nil
}

func (fakeBlobs) Head(context.Context, string) (media.Object, bool, error) {
	return media.Object{}, false, nil
}

func (fakeBlobs) Put(context.Context, string, []byte, string, string) error { return nil }

func (fakeBlobs) Delete(context.Context, ...string) error { return nil }

type fakeImages struct{}

func (fakeImages) Info(context.Context, []byte) (media.ImageInfo, error) {
	return media.ImageInfo{Format: pngType, Width: 64, Height: 64}, nil
}

func (fakeImages) ResizeWebP(context.Context, []byte, int, int, int) ([]byte, error) {
	return nil, nil
}

// newHarness builds the real handler over a fake Exec that answers from script.
func newHarness(t *testing.T, env map[string]string, script ...step) *harness {
	t.Helper()

	harness := &harness{t: t, exec: &fakeExec{t: t, script: script}}
	harness.handler = app.NewHandler(app.Platform{
		Exec:   harness.exec.exec,
		Getenv: getenv(env),
		Log: func(_ httpapi.Request, failure *apierr.Error) {
			harness.mu.Lock()
			defer harness.mu.Unlock()

			harness.logged = append(harness.logged, failure)
		},
		Info: func(event app.Event) {
			harness.mu.Lock()
			defer harness.mu.Unlock()

			harness.info = append(harness.info, event)
		},
		// A call to the outbound fetch is a test bug: these tests only reach requests refused before it.
		Fetch: func(*http.Request) (*http.Response, error) { return nil, errUnscripted },
		// What Cloudflare would report of the connection, so a test can follow it into a stored event.
		Edge:   func(*http.Request) map[string]string { return edgeFacts() },
		Blobs:  fakeBlobs{},
		Images: fakeImages{},
		// The fake holds tasks so tests can run them explicitly.
		Queue:     &fakeQueue{},
		WaitUntil: harness.wait.add,
	})

	return harness
}

// platformFor is a complete platform over the harness's database, sending to queue and holding tasks.
func platformFor(h *harness, queue *fakeQueue) app.Platform {
	return app.Platform{
		Exec:   h.exec.exec,
		Getenv: getenv(fullEnv()),
		Log: func(_ httpapi.Request, failure *apierr.Error) {
			h.mu.Lock()
			defer h.mu.Unlock()

			h.logged = append(h.logged, failure)
		},
		Info: func(event app.Event) {
			h.mu.Lock()
			defer h.mu.Unlock()

			h.info = append(h.info, event)
		},
		Fetch:  func(*http.Request) (*http.Response, error) { return nil, errUnscripted },
		Edge:   func(*http.Request) map[string]string { return edgeFacts() },
		Blobs:  fakeBlobs{},
		Images: fakeImages{},
		Queue:  queue, WaitUntil: h.wait.add,
	}
}

// request describes one request to the app.
type request struct {
	method  string
	path    string
	body    string
	headers map[string]string
	cookies []*http.Cookie
	// noContentType leaves out the JSON Content-Type the same-origin frontend sends.
	noContentType bool
	// raw sends body as it is. Otherwise a create that issues a secret carries a publicKey, as every client's does,
	// unless the body already names one.
	raw bool
	// publicKey is the key such a create carries, when the test opens what comes back; otherwise a fresh one.
	publicKey string
}

// issuesASecret is whether method path is a route whose response carries a secret sealed to the request's key.
func issuesASecret(method, path string) bool {
	if method != http.MethodPost {
		return false
	}

	switch path {
	case keyPathCollection, agentPathCollection, invitationPathCollection:
		return true
	default:
		return strings.HasSuffix(path, "/recovery")
	}
}

// withKey adds the public key such a create needs to a JSON object body that does not name one.
func withKey(t *testing.T, body, key string) string {
	t.Helper()

	if !strings.HasPrefix(body, "{") || strings.Contains(body, `"publicKey"`) {
		return body
	}

	if key == "" {
		key = newPublicKey(t)
	}

	member := `"publicKey":"` + key + `"`
	if strings.TrimSpace(body[1:]) == "}" {
		return "{" + member + "}"
	}

	return "{" + member + "," + body[1:]
}

// do sends req through the handler.
func (h *harness) do(req request) *httptest.ResponseRecorder {
	h.t.Helper()

	if !req.raw && issuesASecret(req.method, req.path) {
		req.body = withKey(h.t, req.body, req.publicKey)
	}

	httpReq := httptest.NewRequestWithContext(h.t.Context(), req.method, req.path, strings.NewReader(req.body))
	if !req.noContentType {
		httpReq.Header.Set("Content-Type", jsonType)
	}

	for name, value := range req.headers {
		httpReq.Header.Set(name, value)
	}

	for _, cookie := range req.cookies {
		httpReq.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httpReq)

	return rec
}

// loggedCodes are the codes of the failures the app logged, in order.
func (h *harness) loggedCodes() []string {
	h.mu.Lock()
	defer h.mu.Unlock()

	codes := make([]string, len(h.logged))
	for i, failure := range h.logged {
		codes[i] = failure.Code
	}

	return codes
}

// session is a signed-in caller: the session a login would have issued.
type session struct {
	issued auth.Issued
	userID string
	cookie *http.Cookie
}

// newSession issues a real session token for userID with the fixed id sessionRowID.
func newSession(t *testing.T, userID string) session {
	t.Helper()

	issued, err := auth.IssueSession(rand.Reader, func() string { return sessionRowID }, time.Now().Truncate(time.Second))
	if err != nil {
		t.Fatalf("issue session: %v", err)
	}

	return session{issued: issued, userID: userID, cookie: requestCookie(auth.CookieName, issued.Token)}
}

// agentRowID is an agent id for rows that name one.
const agentRowID = "00000000-0000-7000-8000-0000000000a1"

// matchApproval is the fragment of the step-up lookup of an approval.
const matchApproval = "FROM approvals a"

// approvalRowID is the approval the step-up lookup finds.
const approvalRowID = "00000000-0000-7000-8000-0000000000e1"

// redeemApproval is the fragment of the statement that uses an approval up.
const redeemApproval = "DELETE FROM approvals"

// approvedSteps are the answers to a gated route's two approval reads: the lookup that finds the request approved,
// then the batch that uses the approval up, which deletes it and records the event.
func approvedSteps() []step {
	return []step{
		{match: matchApproval, results: rows([]any{approvalRowID, int64(1)}), err: nil},
		{match: redeemApproval, results: []store.Result{{Changes: 1, Rows: nil}, {Changes: 1, Rows: nil}}, err: nil},
	}
}

// activeSessionStep is the answer to the session lookup of the auth boundary, as D1 returns it.
func (s session) activeSessionStep(role string) step {
	return s.activeSessionRow([]any{s.issued.ID, s.userID, role, s.issued.ExpiresAt.Unix(), "", int64(0)})
}

// activeSessionRow is activeSessionStep with a row of the test's own making.
func (s session) activeSessionRow(row []any) step {
	return step{match: readSession, results: []store.Result{{Changes: 0, Rows: [][]any{row}}}, err: nil}
}

// readProfile is the fragment of UserInfo's read of the account's identity.
const readProfile = "SELECT name, email, COALESCE((SELECT 'upload:'"

// profileStep is the answer to the identity read.
func profileStep() step {
	return step{
		match: readProfile, results: rows([]any{registeredName, registeredEmail, ""}),
		err: nil,
	}
}

// apiKey is an API key a test holds: the token and the headers that present it.
type apiKey struct {
	issued  auth.Issued
	headers map[string]string
}

// newAPIKey issues a real API key with the fixed id keyRowID.
func newAPIKey(t *testing.T) apiKey {
	t.Helper()

	issued, err := auth.IssueAPIKey(rand.Reader, func() string { return keyRowID },
		time.Now().Truncate(time.Second), auth.AgentKeyLifetime)
	if err != nil {
		t.Fatalf("issue API key: %v", err)
	}

	return apiKey{issued: issued, headers: bearer(issued.Token)}
}

// authorization is the headers of a request with that Authorization header.
func authorization(value string) map[string]string {
	return map[string]string{authorizationHeader: value}
}

// bearer is the headers of a request that presents token as an API key.
func bearer(token string) map[string]string { return authorization("Bearer " + token) }

// keyStep is the answer to the API key lookup of the auth boundary.
func (k apiKey) keyStep(userID, role, agentID, agentScopes, keyScope string) step {
	return k.keyRow([]any{
		k.issued.ID, userID, role, k.issued.ExpiresAt.Unix(), agentID, agentScopes, keyScope, "", "", int64(0),
	})
}

// keyRow is keyStep with a row of the test's own making.
func (k apiKey) keyRow(row []any) step {
	return step{match: readAPIKey, results: []store.Result{{Changes: 0, Rows: [][]any{row}}}, err: nil}
}

// accessToken is an OAuth access token of the Auth resource a test holds: the token and the headers
// that present it.
type accessToken struct {
	issued  auth.Issued
	headers map[string]string
}

// newAccessToken issues a real OAuth access token with the fixed id keyRowID.
func newAccessToken(t *testing.T) accessToken {
	t.Helper()

	issued, err := auth.IssueAccessToken(rand.Reader, func() string { return keyRowID }, time.Now().Truncate(time.Second))
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}

	return accessToken{issued: issued, headers: bearer(issued.Token)}
}

// readAccessToken is the fragment of the lookup of an access token as a credential of the API.
//
//nolint:gosec // SQL naming the access token table, not a credential
const readAccessToken = "JOIN oauth_access_tokens_v4 t"

// tokenStep is the answer to the access token lookup of the auth boundary: the user, their role,
// the agent that holds the grant and its list (both empty for a grant the user holds), and the
// token's own scope text.
func (a accessToken) tokenStep(userID, role, agentID, agentScopes, tokenScope string) step {
	var agent, agentList any

	heldByUser := int64(1)

	if agentID != "" {
		agent, agentList, heldByUser = agentID, agentScopes, 0
	}

	return step{match: readAccessToken, results: []store.Result{{Changes: 0, Rows: [][]any{{
		a.issued.ID, userID, role, a.issued.ExpiresAt.Unix(), "", agent, agentList, tokenScope, nil, heldByUser, int64(0),
	}}}}, err: nil}
}

// rows is a one-statement answer with the given rows.
func rows(rows ...[]any) []store.Result {
	return []store.Result{{Changes: 0, Rows: rows}}
}

// changes is a one-statement answer of a write that changed n rows.
// edgeCountry is the country the harness's platform reports for every request, and edgeJA4 its fingerprint.
const (
	edgeCountry = "NL"
	edgeJA4     = "t13d1516h2_8daaf6152771_02713d6af862"
)

// edgeFacts is what the harness's platform reports of every connection, including a fingerprint and a fact the
// platform left unreported, which the audit drops.
func edgeFacts() map[string]string {
	return map[string]string{
		httpapi.EdgeCountry: edgeCountry, httpapi.EdgeJA4: edgeJA4, httpapi.EdgeJA3: "<undefined>",
	}
}

// Positions of the values of an audit event's statement, in the order of the audit_events columns.
const (
	eventArgType    = 2
	eventArgUser    = 3
	eventArgSecret  = 7
	eventArgTarget  = 8
	eventArgCountry = 12
	eventArgClient  = 13
	// eventArgApproval is the approval that authorised the change, or nil.
	eventArgApproval = 14
)

// wantEventStatement asserts that the statement writes an audit event of the type, and returns its arguments.
// conditional is whether it must be written only when the statement before it changed a row.
func wantEventStatement(t *testing.T, statement store.Statement, kind string, conditional bool) []any {
	t.Helper()

	if !strings.Contains(statement.Query, "INSERT INTO audit_events") {
		t.Errorf("statement = %q, want an audit event insert", statement.Query)
	}

	if got := strings.Contains(statement.Query, "WHERE changes() > 0"); got != conditional {
		t.Errorf("event is conditional on the write before it = %v, want %v", got, conditional)
	}

	if statement.Args[eventArgType] != kind {
		t.Errorf("event type = %v, want %s", statement.Args[eventArgType], kind)
	}

	return statement.Args
}

// logoutResults is the answer of a logout's batch: the revoke, then its audit event, which
// records one row only when the revoke changed one.
func logoutResults(revoked int64) []store.Result {
	return []store.Result{{Changes: revoked, Rows: nil}, {Changes: min(revoked, 1), Rows: nil}}
}

// requestCookie is a cookie as a browser sends it back: name and value.
func requestCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// expect appends answers to the database script, for a test whose later answers
// depend on what the app wrote earlier.
func (h *harness) expect(steps ...step) {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()

	h.exec.script = append(h.exec.script, steps...)
}

// lastCall is the batch of the most recent Exec call.
func (h *harness) lastCall() []store.Statement {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()

	return h.exec.calls[len(h.exec.calls)-1]
}

// allCalls is every call the app made to the database, in order.
func (h *harness) allCalls() [][]store.Statement {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()

	return slices.Clone(h.exec.calls)
}

// ran is whether any call to the database had a statement that contains the fragment.
func (h *harness) ran(fragment string) bool {
	for _, call := range h.allCalls() {
		for _, statement := range call {
			if strings.Contains(statement.Query, fragment) {
				return true
			}
		}
	}

	return false
}

// batchOf is the answer of a batch of n statements that all took effect.
func batchOf(n int) []store.Result { return make([]store.Result, n) }

// createdAgentBatch is the answer of an agent create's batch: the agent insert
// returns its stored scopes, sandbox and app scopes, as D1 sends them.
func createdAgentBatch(scopes string) []store.Result {
	return []store.Result{
		{Changes: 1, Rows: [][]any{{scopes, nil, "[]", ""}}}, {Changes: 1, Rows: nil}, {Changes: 1, Rows: nil},
		{Changes: 1, Rows: nil},
	}
}

// passkey is a software authenticator that builds the requests a browser would
// send, so a test can run a whole ceremony through the real stack.
type passkey struct {
	priv   *ecdsa.PrivateKey
	credID []byte
	// handle is the user handle an assertion echoes: the one begin issued.
	handle []byte
}

// newPasskey makes a passkey with a random credential id.
func newPasskey(t *testing.T) passkey {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}

	credID := make([]byte, 32)

	_, err = rand.Read(credID)
	if err != nil {
		t.Fatalf("credential id: %v", err)
	}

	return passkey{priv: priv, credID: credID, handle: nil}
}

// typeMember is the name of the member that tells what a WebAuthn object is.
const typeMember = "type"

// b64 is the base64url encoding WebAuthn uses.
func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// unb64 decodes b64.
func unb64(t *testing.T, text string) []byte {
	t.Helper()

	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		t.Fatalf("base64url %q: %v", text, err)
	}

	return raw
}

// optionsOf reads the challenge, and the user handle when there is one, out of a begin's options.
func optionsOf(t *testing.T, body []byte) (string, []byte) {
	t.Helper()

	var options struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}

	err := json.Unmarshal(body, &options)
	if err != nil {
		t.Fatalf("options %q: %v", body, err)
	}

	handle := []byte(nil)
	if options.PublicKey.User.ID != "" {
		handle = unb64(t, options.PublicKey.User.ID)
	}

	return options.PublicKey.Challenge, handle
}

// coseKey is the canonical COSE_Key registration stores for the passkey.
func (p passkey) coseKey(t *testing.T) []byte {
	t.Helper()

	encoder, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatalf("encoder: %v", err)
	}

	cose, err := encoder.Marshal(map[int64]any{
		1: 2, 3: -7, -1: 1,
		-2: p.priv.X.FillBytes(make([]byte, 32)),
		-3: p.priv.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatalf("cose: %v", err)
	}

	return cose
}

// registrationBody is the finish request a browser sends for challenge, with a "none" attestation.
func (p passkey) registrationBody(t *testing.T, challenge, code, name string) string {
	t.Helper()

	clientData, err := json.Marshal(map[string]any{
		typeMember: "webauthn.create", "challenge": challenge, "origin": uiOrigin,
	})
	if err != nil {
		t.Fatalf("client data: %v", err)
	}

	hash := sha256.Sum256([]byte("example.com"))
	cose := p.coseKey(t)

	authData := slices.Concat(hash[:], []byte{0x01 | 0x04 | 0x40}, []byte{0, 0, 0, 0}, make([]byte, 16),
		binary.BigEndian.AppendUint16(nil, uint16(min(len(p.credID), 1023))), p.credID, cose)

	encoder, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatalf("encoder: %v", err)
	}

	attestation, err := encoder.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatalf("attestation object: %v", err)
	}

	id := b64(p.credID)

	body, err := json.Marshal(map[string]any{
		"invitationCode": code, "name": name, "email": registeredEmail,
		"credential": map[string]any{
			"id": id, "rawId": id, typeMember: "public-key",
			"response": map[string]any{
				"clientDataJSON":    b64(clientData),
				"attestationObject": b64(attestation),
			},
		},
	})
	if err != nil {
		t.Fatalf("body: %v", err)
	}

	return string(body)
}

// assertionBody is the login finish request a browser sends for challenge, signed by the passkey.
func (p passkey) assertionBody(t *testing.T, challenge string) string {
	t.Helper()

	clientData, err := json.Marshal(map[string]any{
		typeMember: "webauthn.get", "challenge": challenge, "origin": uiOrigin,
	})
	if err != nil {
		t.Fatalf("client data: %v", err)
	}

	hash := sha256.Sum256([]byte("example.com"))
	authData := slices.Concat(hash[:], []byte{0x01 | 0x04}, []byte{0, 0, 0, 0})

	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(slices.Concat(authData, clientHash[:]))

	signature, err := ecdsa.SignASN1(rand.Reader, p.priv, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	id := b64(p.credID)

	body, err := json.Marshal(map[string]any{
		"id": id, "rawId": id, typeMember: "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(clientData),
			"authenticatorData": b64(authData),
			"signature":         b64(signature),
			"userHandle":        b64(p.handle),
		},
	})
	if err != nil {
		t.Fatalf("body: %v", err)
	}

	return string(body)
}

// migrationLimit reads the one number a CHECK of the migrations states, by a
// pattern with a single capture group.
func migrationLimit(t *testing.T, pattern string) int {
	t.Helper()

	paths, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}

	var text strings.Builder

	for _, path := range paths {
		raw, err := os.ReadFile(path) //nolint:gosec // the paths are a glob of the repository's own migrations
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}

		text.Write(raw)
		text.WriteString("\n")
	}

	match := regexp.MustCompile(pattern).FindStringSubmatch(strings.Join(strings.Fields(text.String()), " "))
	if match == nil {
		t.Fatalf("no CHECK matches %s; was the migration text changed?", pattern)
	}

	limit, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatalf("limit %q: %v", match[1], err)
	}

	return limit
}

// writtenThenRead is the batch of a write that changes `written` rows with no answer of their own and then reads the
// row it left, as the key, agent and invitation writes do: each write is one change and the last statement is the
// read of the row.
func writtenThenRead(written int, row []any) []store.Result {
	out := make([]store.Result, 0, written+1)

	for range written {
		out = append(out, store.Result{Changes: 1, Rows: nil})
	}

	return append(out, store.Result{Changes: 0, Rows: [][]any{row}})
}

// createBatch is the batch of a create that writes three rows and answers with none of them.
func createBatch() []store.Result {
	return []store.Result{{Changes: 1, Rows: nil}, {Changes: 1, Rows: nil}, {Changes: 1, Rows: nil}}
}
