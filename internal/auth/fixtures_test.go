package auth_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// *store.Store is what runs in production, so it must satisfy the boundary's interface.
var _ auth.CredentialReader = (*store.Store)(nil)

// Causes the tests inject. They are only ever in the log, never in a response.
var (
	errDB      = errors.New("SELECT hash FROM secrets: database is on fire")
	errRevoked = errors.New("the session was revoked by another request")
)

const (
	testSecret = "auth-test-secret-0123456789ABCDEFGHIJKLMNOPQ"
	// authResourceURI is the Auth resource of the production table, which the rig's API_ORIGIN selects.
	authResourceURI = audience.ProductionAuth
	apiOrigin       = "https://auth.example.com"
	uiOrigin        = "https://example.com"
	userID          = "00000000-0000-7000-8000-000000000002"
	otherUserID     = "00000000-0000-7000-8000-0000000000ff"
	itemID          = "00000000-0000-7000-8000-0000000000aa"
	otherItemID     = "00000000-0000-7000-8000-0000000000bb"
	roleMember      = "member"
	adminText       = "admin" // how the role is stored, spelled out

	jsonType = "application/json"

	// Names of situations that several tables share.
	nameNoCookie = "no cookie"
	nameEmpty    = "empty"
	nameUpper    = "upper case"
)

// The routes of the standard table (see standardRoutes).
const (
	pathPublic = "/public"
	pathMe     = "/me"
	// pathMeInSandbox is pathMe for a route that has opted in to sandboxed agents.
	pathMeInSandbox = "/me-in-sandbox"
	pathAdmin       = "/admin"
	pathItems       = "/items/"
	patternItem     = "/items/{id}"
)

// The answers a client is given: the status text is part of the contract.
const (
	bodyUnauthenticated = `{"error":{"code":"unauthenticated","message":"not signed in"}}` + "\n"
	bodyForbidden       = `{"error":{"code":"forbidden","message":"administrator access is required"}}` + "\n"
	bodyNoScope         = `{"error":{"code":"insufficient_scope",` +
		`"message":"this credential lacks the scope user:read"}}` + "\n"
	bodyNotConfigured = `{"error":{"code":"not_configured","message":"the service is not configured"}}` + "\n"
	bodyUnavailable   = `{"error":{"code":"session_verify_failed",` +
		`"message":"sessions are temporarily unavailable"}}` + "\n"
	bodyInvalidID = `{"error":{"code":"invalid_id","message":` +
		`"id must be a lower-case UUID such as 01234567-89ab-cdef-0123-456789abcdef"}}` + "\n"
	bodyNotFound = `{"error":{"code":"not_found","message":"no such route"}}` + "\n"
	bodyInternal = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
	bodyOK       = `{"ok":true}` + "\n"
)

// errorBody is the exact body of a failure with this code and message.
func errorBody(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `"}}` + "\n"
}

// credentialCall is one read of the credential store.
type credentialCall struct {
	kind  string
	token string
	now   time.Time
	// resource is the first identifier of the resource a grant was asked for, "" for other reads;
	// identifiers is every one of them.
	resource    string
	identifiers []string
}

// fakeCredentials is the credential store: active sessions and keys by token, as
// the store reports them after its own active predicate (the SQL runs only in
// e2e). It records every call, so a test can assert a refused request cost no read.
type fakeCredentials struct {
	sessions map[string]store.ActiveSession
	keys     map[string]store.ActiveAPIKey
	// grants are active access tokens by the token that names them.
	grants map[string]fakeGrant
	// err, when set, is returned by every read.
	err error
	// calls is every read, in order.
	calls []credentialCall
}

func newFakeCredentials() *fakeCredentials {
	return &fakeCredentials{
		sessions: map[string]store.ActiveSession{}, keys: map[string]store.ActiveAPIKey{},
		grants: map[string]fakeGrant{}, err: nil, calls: nil,
	}
}

// fakeGrant is an active access token and the resource it is for. Like the real
// store, the API read finds it only for that resource and UserInfo's for any.
type fakeGrant struct {
	row      store.ActiveOAuthAccess
	resource string
}

// ResolveSession answers for an active session, honouring a cancelled request.
func (f *fakeCredentials) ResolveSession(
	ctx context.Context, token input.SessionToken, now time.Time,
) (store.ActiveSession, bool, error) {
	f.calls = append(f.calls, credentialCall{kind: auth.KindSession, token: token.String(), now: now})

	err := f.failure(ctx)
	if err != nil {
		return store.ActiveSession{}, false, err
	}

	row, found := f.sessions[token.String()]

	return row, found, nil
}

// ResolveAPIKey answers for an active API key, as ResolveSession does.
func (f *fakeCredentials) ResolveAPIKey(
	ctx context.Context, token input.APIKeyToken, now time.Time,
) (store.ActiveAPIKey, bool, error) {
	f.calls = append(f.calls, credentialCall{kind: auth.KindAPIKey, token: token.String(), now: now})

	err := f.failure(ctx)
	if err != nil {
		return store.ActiveAPIKey{}, false, err
	}

	row, found := f.keys[token.String()]

	return row, found, nil
}

// ResolveAPIAccessToken answers for an active access token whose resource is one of the identifiers asked about.
func (f *fakeCredentials) ResolveAPIAccessToken(
	ctx context.Context, token input.AccessToken, login []input.ResourceID, now time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	identifiers := make([]string, len(login))
	for i, id := range login {
		identifiers[i] = id.String()
	}

	f.calls = append(f.calls, credentialCall{
		kind: auth.KindOAuthAccess, token: token.String(), now: now, resource: identifiers[0], identifiers: identifiers,
	})

	err := f.failure(ctx)
	if err != nil {
		return store.ActiveOAuthAccess{}, false, err
	}

	held, found := f.grants[token.String()]
	if !found || !slices.Contains(identifiers, held.resource) {
		return store.ActiveOAuthAccess{}, false, nil
	}

	return held.row, true, nil
}

// ResolveAccessToken answers for an active access token whatever resource it is for.
func (f *fakeCredentials) ResolveAccessToken(
	ctx context.Context, token input.AccessToken, now time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	f.calls = append(f.calls, credentialCall{kind: auth.KindOAuthAccess, token: token.String(), now: now})

	err := f.failure(ctx)
	if err != nil {
		return store.ActiveOAuthAccess{}, false, err
	}

	held, found := f.grants[token.String()]
	if !found {
		return store.ActiveOAuthAccess{}, false, nil
	}

	return held.row, true, nil
}

// failure is why every read fails, or nil.
func (f *fakeCredentials) failure(ctx context.Context) error {
	if f.err != nil {
		return f.err
	}

	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("the request ended: %w", err)
	}

	return nil
}

// sequence is a deterministic source of entropy, so issued tokens are distinct.
type sequence struct{ reads uint64 }

func (s *sequence) Read(p []byte) (int, error) {
	s.reads++

	sum := sha256.Sum256(binary.BigEndian.AppendUint64(nil, s.reads))

	return copy(p, sum[:]), nil
}

// rig is one deployment under test: the real boundary over a fake credential
// store, and a route that records whether and how it ran.
type rig struct {
	t     *testing.T
	creds *fakeCredentials
	// approvals is what the boundary's step-up asks for approvals.
	approvals *fakeApprovals
	env       map[string]string
	now       time.Time
	entropy   *sequence
	ids       int

	// handled records every call a route's Handle received.
	handled []*auth.Call
	// ran records the name of each route that ran, for routes built with named.
	ran []string
	// logged records every error the boundary turned into a response.
	logged []*apierr.Error
	// envReads counts how often the configuration was read.
	envReads int
}

func newRig(t *testing.T) *rig {
	t.Helper()

	return &rig{
		t:         t,
		creds:     newFakeCredentials(),
		approvals: &fakeApprovals{},
		env: map[string]string{
			config.SecretHMAC: testSecret, config.VarAPIOrigin: apiOrigin, config.VarUIOrigin: uiOrigin,
		},
		now:     time.Date(2030, time.March, 4, 5, 6, 7, 0, time.UTC),
		entropy: &sequence{reads: 0},
		ids:     0,
	}
}

// with sets or, with "", removes deployment settings.
func (r *rig) with(settings map[string]string) *rig {
	maps.Copy(r.env, settings)

	return r
}

func (r *rig) deps() auth.Deps {
	return auth.Deps{
		Credentials: r.creds,
		Resources:   audience.Select,
		Now:         func() time.Time { return r.now },
		Getenv: func(name string) string {
			r.envReads++

			return r.env[name]
		},
		Log:    func(_ httpapi.Request, failure *apierr.Error) { r.logged = append(r.logged, failure) },
		StepUp: auth.StepUpDeps{Approvals: r.approvals, NewID: func() string { return newApprovalID }},
	}
}

// newID is the id source the rig issues secrets with.
func (r *rig) newID() string {
	r.ids++

	return fmt.Sprintf("00000000-0000-7000-8000-%012x", 0x1000+r.ids)
}

// capture is a route body that records the call and answers 200.
func (r *rig) capture(call *auth.Call) result.Result[httpapi.Response] {
	r.handled = append(r.handled, call)

	return result.Ok(httpapi.JSON(http.StatusOK, map[string]bool{"ok": true}))
}

// accessFor is the access a test route declares by default for a credential.
func accessFor(credential auth.Credential) auth.Access {
	if credential == auth.Authenticated {
		return auth.Open()
	}

	return auth.Access{}
}

// getRoute builds a GET route that records its calls.
func (r *rig) getRoute(path string, credential auth.Credential, access auth.Access) auth.Route {
	return auth.Route{
		Method: http.MethodGet, Path: path, MaxBody: 0, Credential: credential, Access: access, Handle: r.capture,
	}
}

// standardRoutes is the route table the boundary tests drive.
func (r *rig) standardRoutes() []auth.Route {
	return []auth.Route{
		r.getRoute(pathPublic, auth.None, auth.Access{}),
		r.getRoute(pathPublic+"/{id}", auth.None, auth.Access{}),
		r.getRoute(pathMe, auth.Authenticated, auth.Open()),
		r.getRoute(pathMeInSandbox, auth.Authenticated, auth.Open().InSandbox()),
		r.getRoute(pathAdmin, auth.Authenticated, auth.Needs(scope.UserRead)),
		r.getRoute(patternItem, auth.Authenticated, auth.Open()),
	}
}

// request is one request to send.
type request struct {
	method, target, body string
	// contentType defaults to application/json; "-" sends none.
	contentType string
	cookies     []*http.Cookie
	// authorization is the Authorization header, or "" for none.
	authorization string
	// cancelled sends a request whose client has already gone away.
	cancelled bool
	// headers are set as they are, remote is the connection's address, and edge is what Cloudflare reported.
	headers map[string]string
	remote  string
	edge    map[string]string
}

// observed gives httpReq what req says the connection and the platform showed of the caller.
func (req request) observed(httpReq *http.Request) *http.Request {
	for name, value := range req.headers {
		httpReq.Header.Set(name, value)
	}

	if req.remote != "" {
		httpReq.RemoteAddr = req.remote
	}

	if req.edge != nil {
		httpReq = httpReq.WithContext(httpapi.WithEdge(httpReq.Context(), req.edge))
	}

	return httpReq
}

// serve sends req to the boundary built over routes and returns the response.
func (r *rig) serve(routes []auth.Route, req request) *httptest.ResponseRecorder {
	r.t.Helper()

	var reader io.Reader

	if req.body != "" {
		reader = strings.NewReader(req.body)
	}

	ctx := r.t.Context()

	if req.cancelled {
		var cancel context.CancelFunc

		ctx, cancel = context.WithCancel(ctx)
		cancel()
	}

	method := req.method
	if method == "" {
		method = http.MethodGet
	}

	httpReq := httptest.NewRequestWithContext(ctx, method, req.target, reader)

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

	httpReq = req.observed(httpReq)

	if req.authorization != "" {
		httpReq.Header.Set("Authorization", req.authorization)
	}

	rec := httptest.NewRecorder()
	auth.Handler(routes, r.deps()).ServeHTTP(rec, httpReq)

	return rec
}

// get is a GET of target carrying cookies, against the standard routes.
func (r *rig) get(target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serve(r.standardRoutes(), request{method: http.MethodGet, target: target, cookies: cookies})
}

// requestCookie is a cookie as a browser returns it: only a name and a value.
func requestCookie(name, value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: name, Value: value}
}

// sessionCookie is the session cookie of an issued session as the browser sends it back.
func sessionCookie(issued auth.Issued) *http.Cookie {
	return requestCookie(auth.CookieName, issued.Token)
}

// bearer is the Authorization header value for an issued key.
func bearer(issued auth.Issued) string { return "Bearer " + issued.Token }

// issueSession issues a session as login would, from the rig's entropy.
func (r *rig) issueSession() auth.Issued {
	r.t.Helper()

	issued, err := auth.IssueSession(r.entropy, r.newID, r.now)
	if err != nil {
		r.t.Fatalf("IssueSession: %v", err)
	}

	return issued
}

// issueKey issues an API key that lives an hour, from the rig's entropy.
func (r *rig) issueKey() auth.Issued {
	r.t.Helper()

	issued, err := auth.IssueAPIKey(r.entropy, r.newID, r.now, time.Hour)
	if err != nil {
		r.t.Fatalf("IssueAPIKey: %v", err)
	}

	return issued
}

// foreign is a token of another kind than session or key, as an invitation is.
func (r *rig) foreign(tag secret.Tag) string {
	r.t.Helper()

	token, err := secret.Generate(r.entropy, tag)
	if err != nil {
		r.t.Fatalf("Generate: %v", err)
	}

	return token
}

// sessionFor issues a session for the standard user and stores its row as active.
func (r *rig) sessionFor(role string) auth.Issued {
	r.t.Helper()

	issued := r.issueSession()

	r.creds.sessions[issued.Token] = store.ActiveSession{
		ID: issued.ID, UserID: userID, Role: role, ExpiresAt: issued.ExpiresAt,
	}

	return issued
}

// session is a stored session of the standard user, an administrator.
func (r *rig) session() auth.Issued { return r.sessionFor(auth.RoleAdmin) }

// unstore makes a session or key inactive, as a revocation or expiry does.
func (r *rig) unstore(issued auth.Issued) {
	delete(r.creds.sessions, issued.Token)
	delete(r.creds.keys, issued.Token)
}

// setSession replaces the stored row of a session.
func (r *rig) setSession(issued auth.Issued, change func(*store.ActiveSession)) {
	row := r.creds.sessions[issued.Token]

	change(&row)
	r.creds.sessions[issued.Token] = row
}

// bearerSpec describes an API key to issue and store.
type bearerSpec struct {
	// scope is the key's own scope list, stored as its JSON.
	scope scope.List
	// stored is the key's stored scope text as is, to put a damaged value in the row.
	stored *string
	// role is the owner's role in the stored row.
	role string
	// agent is the agent the key belongs to, or "" for a user's own key.
	agent string
	// agentScopes is the agent's stored scope list (JSON), read now.
	agentScopes string
	// org is the owner's organization in the stored row, "" for none.
	org string
	// sandbox is the sandbox of the key's agent in the stored row, "" for none.
	sandbox string
}

// withStoredScope returns a copy of s whose stored scope text is text.
func (s bearerSpec) withStoredScope(text string) bearerSpec {
	s.stored = &text

	return s
}

// apiKey issues an API key as spec describes and stores its row.
func (r *rig) apiKey(spec bearerSpec) auth.Issued {
	r.t.Helper()

	issued := r.issueKey()

	stored := spec.scope.JSON()
	if spec.stored != nil {
		stored = *spec.stored
	}

	role := spec.role
	if role == "" {
		role = roleMember
	}

	r.creds.keys[issued.Token] = store.ActiveAPIKey{
		ID: issued.ID, UserID: userID, Role: role, ExpiresAt: issued.ExpiresAt,
		AgentID: spec.agent, AgentScopes: spec.agentScopes, Scope: stored,
		OrgID: spec.org, SandboxID: spec.sandbox,
	}

	return issued
}

// grantSpec describes an OAuth access token to issue and store.
type grantSpec struct {
	// scope is the access token's own scope text, as stored, space-delimited.
	scope string
	// role is the owner's role in the stored row.
	role string
	// agentScopes is the agent's stored scope list (JSON), read now.
	agentScopes string
	// org is the owner's organization in the stored row, "" for none.
	org string
	// resource is the resource the grant is for; "" is the deployment's Auth resource.
	resource string
	// noAgent is a grant the user holds: no agent id and no agent list.
	noAgent bool
	// sandbox is the sandbox of the agent in the stored row, "" for none.
	sandbox string
}

// issueAccessToken issues an access token as the OAuth endpoints do.
func (r *rig) issueAccessToken() auth.Issued {
	r.t.Helper()

	issued, err := auth.IssueAccessToken(r.entropy, r.newID, r.now)
	if err != nil {
		r.t.Fatalf("IssueAccessToken: %v", err)
	}

	return issued
}

// grant issues an access token as spec describes and stores its row. The agent is always agentOne's.
func (r *rig) grant(spec grantSpec) auth.Issued {
	r.t.Helper()

	issued := r.issueAccessToken()

	role := spec.role
	if role == "" {
		role = roleMember
	}

	target := spec.resource
	if target == "" {
		target = authResourceURI
	}

	row := store.ActiveOAuthAccess{
		ID: issued.ID, UserID: userID, Role: role, ExpiresAt: issued.ExpiresAt, OrgID: spec.org,
		AgentID: agentOne, AgentScopes: spec.agentScopes, Scope: spec.scope,
		SandboxID: spec.sandbox,
	}

	if spec.noAgent {
		// The schema holds a grant of the user and one of an agent apart, so the flag follows the agent's absence.
		row.AgentID, row.AgentScopes, row.HeldByUser = "", "", true
	}

	r.creds.grants[issued.Token] = fakeGrant{row: row, resource: target}

	return issued
}

// wantFailure checks the status and body of a failure response and that it was
// logged once under code, with the cause in the log and not the body.
func wantFailure(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, body, code string, cause error) {
	t.Helper()

	if rec.Code != status || rec.Body.String() != body {
		t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), status, body)
	}

	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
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

	if cause != nil && !errors.Is(r.logged[0], cause) {
		t.Errorf("logged error %v does not wrap the cause %v", r.logged[0], cause)
	}
}

// migrationLimits reads the numbers a CHECK of the migrations states by a
// pattern whose capture groups are the numbers; a pattern that matches nothing
// fails the test, so a reworded migration is noticed.
func migrationLimits(t *testing.T, pattern string) []int {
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

	limits := make([]int, 0, len(match)-1)

	for _, captured := range match[1:] {
		number, err := strconv.Atoi(captured)
		if err != nil {
			t.Fatalf("limit %q: %v", captured, err)
		}

		limits = append(limits, number)
	}

	return limits
}

// serveWith is serve with Authorization header values.
func (r *rig) serveWith(
	routes []auth.Route, target string, authorization []string, cookies []*http.Cookie,
) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serveCtx(routes, target, carried{headers: authorization, cookies: cookies}, false)
}

// serveCtx sends a GET of target from a client that has gone away when cancelled.
func (r *rig) serveCtx(
	routes []auth.Route, target string, presented carried, cancelled bool,
) *httptest.ResponseRecorder {
	r.t.Helper()

	ctx := r.t.Context()

	if cancelled {
		var cancel context.CancelFunc

		ctx, cancel = context.WithCancel(ctx)
		cancel()
	}

	httpReq := httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	httpReq.Header.Set("Content-Type", jsonType)

	for _, value := range presented.headers {
		httpReq.Header.Add("Authorization", value)
	}

	for _, cookie := range presented.cookies {
		httpReq.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	auth.Handler(routes, r.deps()).ServeHTTP(rec, httpReq)

	return rec
}

// serveWithDepsCarried is serveWith over a boundary built with deps.
func (r *rig) serveWithDepsCarried(
	deps auth.Deps, routes []auth.Route, target string, authorization []string, cookies []*http.Cookie,
) *httptest.ResponseRecorder {
	r.t.Helper()

	httpReq := httptest.NewRequestWithContext(r.t.Context(), http.MethodGet, target, nil)
	httpReq.Header.Set("Content-Type", jsonType)

	for _, value := range authorization {
		httpReq.Header.Add("Authorization", value)
	}

	for _, cookie := range cookies {
		httpReq.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	auth.Handler(routes, deps).ServeHTTP(rec, httpReq)

	return rec
}

// The ids of approvals: the one the fake finds, and the one a request that finds none makes.
const (
	existingApproval = "00000000-0000-7000-8000-0000000000e0"
	newApprovalID    = "00000000-0000-7000-8000-0000000000ef"
)

// fakeApprovals is the approvals the boundary's gate asks. A test programs what is found, whether the approval is
// still there to redeem, and what fails.
type fakeApprovals struct {
	// match is what MatchApproval answers, and found whether it answers one.
	match store.ApprovalMatch
	found bool
	// gone is whether the approval is no longer there when it is redeemed.
	gone bool
	// matchErr, redeemErr and createErr fail the call.
	matchErr, redeemErr, createErr error

	// users and hashes are what each lookup asked about, redeemed every redemption, and created every approval
	// stored, in order.
	users    []string
	hashes   [][]byte
	redeemed []store.Redeem
	created  []store.NewApproval
}

func (f *fakeApprovals) MatchApproval(
	_ context.Context, userID string, hash input.RequestHash, _ time.Time,
) (store.ApprovalMatch, bool, error) {
	f.users, f.hashes = append(f.users, userID), append(f.hashes, hash.Bytes())

	return f.match, f.found, f.matchErr
}

func (f *fakeApprovals) RedeemApproval(_ context.Context, redeem store.Redeem) (bool, error) {
	f.redeemed = append(f.redeemed, redeem)

	return !f.gone && f.redeemErr == nil, f.redeemErr
}

func (f *fakeApprovals) CreateApproval(_ context.Context, approval store.NewApproval) error {
	f.created = append(f.created, approval)

	return f.createErr
}

func (f *fakeApprovals) pending() {
	f.match, f.found = store.ApprovalMatch{ID: existingApproval, Approved: false}, true
}

// approved programs the approval found as already decided, and pending as not yet decided: both are the one approval
// of existingApproval.
func (f *fakeApprovals) approved() {
	f.match, f.found = store.ApprovalMatch{ID: existingApproval, Approved: true}, true
}
