package users_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
	"github.com/susu-dot-dev/authsu/internal/users"
)

var (
	_ users.Store           = (*store.Store)(nil)
	_ auth.CredentialReader = (*store.Store)(nil)
)

var (
	errDB = errors.New("the database is on fire")
	errIO = errors.New("something nobody classified")
)

const (
	roleMember = "member"
	roleAdmin  = auth.RoleAdmin

	adminID  = "01890000-0000-7000-8000-000000000001"
	targetID = "01890000-0000-7000-8000-0000000000aa"
	// otherID is never named as the caller.
	otherID = "01890000-0000-7000-8000-0000000000cc"
	// approvalID is the approval the routes find approved.
	approvalID = "01890000-0000-7000-8000-0000000000ee"
	// invitationID is the invitation every account came from.
	invitationID = "01890000-0000-7000-8000-0000000000bb"

	nameAda = "Ada"

	sessionBody = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefA"

	collection = "/api/user"
	itemPrefix = "/api/user/"
	selfTarget = "/api/user/me"

	jsonType = "application/json"

	unavailableText = "users are temporarily unavailable"
	internalBody    = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
)

func errorBody(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `"}}` + "\n"
}

const (
	bodyUnauthenticated = `{"error":{"code":"unauthenticated","message":"not signed in"}}` + "\n"
	bodyForbidden       = `{"error":{"code":"forbidden","message":"administrator access is required"}}` + "\n"
	bodyNotFound        = `{"error":{"code":"user_not_found","message":"no such user"}}` + "\n"
	bodyLastAdmin       = `{"error":{"code":"user_last_admin",` +
		`"message":"the last active administrator cannot be revoked"}}` + "\n"
	bodyPlatformAdminProtected = `{"error":{"code":"platform_admin_protected",` +
		`"message":"only a platform administrator may revoke a platform administrator"}}` + "\n"
	bodyNotOrgAdmin = `{"error":{"code":"org_admin_required",` +
		`"message":"administering the organization is required"}}` + "\n"
	bodySelfRevoke = `{"error":{"code":"self_revoke_refused",` +
		`"message":"an organization administrator may not revoke themself"}}` + "\n"
	bodyInvalidID = `{"error":{"code":"invalid_id","message":` +
		`"id must be a lower-case UUID such as 01234567-89ab-cdef-0123-456789abcdef"}}` + "\n"
	bodyUnavailableSession = `{"error":{"code":"session_verify_failed",` +
		`"message":"sessions are temporarily unavailable"}}` + "\n"
	bodyUnavailableApprovals = `{"error":{"code":"approval_unavailable",` +
		`"message":"approvals are temporarily unavailable"}}` + "\n"
	bodyNoRoute  = `{"error":{"code":"not_found","message":"no such route"}}` + "\n"
	bodyTooLarge = `{"error":{"code":"body_too_large","message":"request body is too large"}}` + "\n"
)

const (
	opList   = "list"
	opGet    = "get"
	opRevoke = "revoke"
	opSelf   = "self"
)

func unavailable(code string) *apierr.Error {
	return apierr.New(apierr.Unavailable, code, unavailableText).WithCause(errDB)
}

func rejected(code string) *apierr.Error {
	return apierr.New(apierr.Internal, code, "internal error").WithCause(errDB)
}

func bodyUnavailable(code string) string { return errorBody(code, unavailableText) }

type storeCall struct {
	op     string
	id     string
	caller string
	// override is whether the caller reaches every organization, for a revocation.
	override bool
	now      time.Time
	// cursor and limit are the list's page window.
	cursor string
	limit  int
}

type fakeStore struct {
	users   store.UserPage
	listErr error

	got    store.User
	getErr error

	revoked   store.User
	revokeErr error

	// mu guards calls and audits, which a test that sends requests concurrently appends to from many goroutines.
	mu    sync.Mutex
	calls []storeCall
	// audits are the events revocations were given, in order.
	audits []store.Audit
}

func (f *fakeStore) ListUsers(_ context.Context, cursor input.Cursor, limit input.PageLimit) (store.UserPage, error) {
	after, _ := cursor.ID()
	f.calls = append(f.calls, storeCall{
		op: opList, id: "", caller: "", now: time.Time{}, cursor: after.String(), limit: limit.Int(),
	})

	return f.users, f.listErr
}

func (f *fakeStore) GetUser(_ context.Context, id input.ID) (store.User, error) {
	f.calls = append(f.calls, getCall(id.String()))

	return f.got, f.getErr
}

func (f *fakeStore) RevokeUser(
	_ context.Context, id input.ID, by store.Caller, now time.Time, audit store.Audit,
) (store.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, storeCall{
		op: opRevoke, id: id.String(), caller: by.ID(), override: by.Reach().Any(), now: now, cursor: "", limit: 0,
	})
	f.audits = append(f.audits, audit)

	return f.revoked, f.revokeErr
}

type fakeCredentials struct {
	rows map[string]store.ActiveSession
	// keys and grants are the API keys and OAuth access tokens that are active, by token.
	keys   map[string]store.ActiveAPIKey
	grants map[string]store.ActiveOAuthAccess
	// err, when set, fails every read.
	err error
	// reads counts credential resolutions, guarded by mu for a test that sends requests concurrently.
	reads int
	mu    sync.Mutex
}

func (f *fakeCredentials) ResolveSession(
	_ context.Context, token input.SessionToken, _ time.Time,
) (store.ActiveSession, bool, error) {
	f.read()

	if f.err != nil {
		return store.ActiveSession{}, false, f.err
	}

	row, ok := f.rows[token.String()]

	return row, ok, nil
}

func (f *fakeCredentials) ResolveAPIKey(
	_ context.Context, token input.APIKeyToken, _ time.Time,
) (store.ActiveAPIKey, bool, error) {
	f.read()

	row, ok := f.keys[token.String()]

	return row, ok && f.err == nil, f.err
}

func (f *fakeCredentials) ResolveAPIAccessToken(
	_ context.Context, token input.AccessToken, _ []input.ResourceID, _ time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	f.read()

	row, ok := f.grants[token.String()]

	return row, ok && f.err == nil, f.err
}

func (f *fakeCredentials) ResolveAccessToken(
	context.Context, input.AccessToken, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	f.read()

	return store.ActiveOAuthAccess{}, false, f.err
}

func (f *fakeCredentials) read() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.reads++
}

type sequence struct {
	mu    sync.Mutex
	reads uint64
}

func (s *sequence) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.reads++

	sum := sha256.Sum256(binary.BigEndian.AppendUint64(nil, s.reads))

	return copy(p, sum[:]), nil
}

type rig struct {
	t     *testing.T
	store *fakeStore
	creds *fakeCredentials
	// approvals is what the routes ask for approvals. A test that follows a request through the life of its approval
	// puts a ledger in as its approvals instead, with realApprovals.
	approvals *fakeApprovals
	ledger    *ledger
	// now is the clock of the boundary and the routes.
	now     time.Time
	entropy *sequence
	ids     int
	// logged is every error the boundary turned into a response.
	logged []*apierr.Error
	// told is what the routes told the notifier, in order.
	told    []syncout.Subject
	drains  int
	handler http.Handler
	// build makes the handler over the rig's current approvals.
	env   map[string]string
	build func() http.Handler
	// mu guards ids and logged, for a test that sends requests concurrently.
	mu sync.Mutex
}

func (r *rig) log(_ httpapi.Request, failure *apierr.Error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.logged = append(r.logged, failure)
}

func (r *rig) newID() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.ids++

	return fmt.Sprintf("01890000-0000-7000-8000-%012x", 0x1000+r.ids)
}

func newRig(t *testing.T) *rig {
	t.Helper()

	env := map[string]string{
		config.SecretHMAC:   "users-test-secret-0123456789ABCDEFGHIJKLMNOPQ",
		config.VarAPIOrigin: "https://auth.example.com",
		config.VarUIOrigin:  "https://example.com",
	}

	rg := &rig{
		t:         t,
		store:     &fakeStore{},
		approvals: approvedApprovals(),
		creds: &fakeCredentials{
			rows:   map[string]store.ActiveSession{},
			keys:   map[string]store.ActiveAPIKey{},
			grants: map[string]store.ActiveOAuthAccess{},
		},
		now:     time.Now(),
		entropy: &sequence{reads: 0},
		ids:     0,
		logged:  nil,
		handler: nil,
		env:     env,
	}

	clock := func() time.Time { return rg.now }

	deps := users.Deps{
		Store: rg.store, Now: clock,
		Notify: func(_ context.Context, subjects ...syncout.Subject) {
			rg.mu.Lock()
			defer rg.mu.Unlock()

			rg.told = append(rg.told, subjects...)
		},
		Drain: func(context.Context) {
			rg.mu.Lock()
			defer rg.mu.Unlock()

			rg.drains++
		},
	}
	rg.build = func() http.Handler {
		stepUp := auth.StepUpDeps{Approvals: rg.approvals, NewID: rg.newID}
		if rg.ledger != nil {
			stepUp = auth.StepUpDeps{Approvals: rg.ledger, NewID: rg.ledger.newID}
		}

		return auth.Handler(users.Routes(deps), auth.Deps{
			Credentials: rg.creds,
			Resources:   audience.Select,
			Now:         clock,
			Getenv:      func(name string) string { return env[name] },
			Log:         rg.log,
			StepUp:      stepUp,
		})
	}
	rg.handler = rg.build()

	return rg
}

// realApprovals makes the rig keep approvals as the store does, so a request is found, decided and used up across
// calls. It replaces the programmed fake, and the clock the approvals expire by is the rig's.
func (r *rig) realApprovals() *ledger {
	r.t.Helper()

	r.ledger = newLedger(func() time.Time { return r.now })
	r.handler = r.build()

	return r.ledger
}

func (r *rig) signIn(owner, role string) *http.Cookie {
	r.t.Helper()

	issued, err := auth.IssueSession(r.entropy, r.newID, r.now)
	if err != nil {
		r.t.Fatalf("IssueSession: %v", err)
	}

	r.creds.rows[issued.Token] = store.ActiveSession{
		ID: issued.ID, UserID: owner, Role: role, ExpiresAt: issued.ExpiresAt,
	}

	return sessionCookie(issued.Token)
}

// signInKey issues an API key of the owner holding the scopes and returns its Authorization header value.
func (r *rig) signInKey(owner, role string, scopes scope.List) string {
	r.t.Helper()

	issued, err := auth.IssueUserAPIKey(r.entropy, r.newID, r.now, time.Hour)
	if err != nil {
		r.t.Fatalf("IssueUserAPIKey: %v", err)
	}

	r.creds.keys[issued.Token] = store.ActiveAPIKey{
		ID: issued.ID, UserID: owner, Role: role, ExpiresAt: issued.ExpiresAt, Scope: scopes.JSON(),
	}

	return "Bearer " + issued.Token
}

// signInToken issues an OAuth access token of the owner holding the scopes (the OAuth text of them)
// and returns its Authorization header value.
func (r *rig) signInToken(owner, role, scopes string) string {
	return r.signInAgentToken(owner, role, scopes, "", nil)
}

// signInAgentToken is signInToken for a grant an agent holds, when agentID is not empty: the
// agent's list narrows the token's own. A nil list is the agent's empty list.
func (r *rig) signInAgentToken(owner, role, scopes, agentID string, agentScopes scope.List) string {
	r.t.Helper()

	issued, err := auth.IssueAccessToken(r.entropy, r.newID, r.now)
	if err != nil {
		r.t.Fatalf("IssueAccessToken: %v", err)
	}

	active := store.ActiveOAuthAccess{
		ID: issued.ID, UserID: owner, Role: role, ExpiresAt: issued.ExpiresAt, Scope: scopes,
	}

	if agentID != "" {
		if agentScopes == nil {
			agentScopes = scope.List{}
		}

		active.AgentID, active.AgentScopes = agentID, agentScopes.JSON()
	}

	r.creds.grants[issued.Token] = active

	return "Bearer " + issued.Token
}

func sessionCookie(value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: auth.CookieName, Value: value}
}

func (r *rig) as(cookie *http.Cookie, method, target string) *httptest.ResponseRecorder {
	r.t.Helper()

	req := request{method: method, target: target, body: "", contentType: "", cookies: nil}
	if cookie != nil {
		req.cookies = []*http.Cookie{cookie}
	}

	return r.do(req)
}

type request struct {
	method, target, body string
	// contentType defaults to application/json; "-" sends none.
	contentType string
	cookies     []*http.Cookie
	// authorization is the value of the Authorization header, when not empty.
	authorization string
}

func (r *rig) do(req request) *httptest.ResponseRecorder {
	r.t.Helper()

	httpReq := httptest.NewRequestWithContext(r.t.Context(), req.method, req.target, strings.NewReader(req.body))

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

	if req.authorization != "" {
		httpReq.Header.Set("Authorization", req.authorization)
	}

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, httpReq)

	return rec
}

type route struct {
	name   string
	method string
	// target is the request target; item routes use targetID.
	target string
	// op is the store operation the route calls.
	op string
}

func routes() []route {
	return []route{
		{name: opList, method: http.MethodGet, target: collection, op: opList},
		{name: opSelf, method: http.MethodGet, target: selfTarget, op: opSelf},
		{name: "get", method: http.MethodGet, target: itemPrefix + targetID, op: opGet},
		{name: "revoke", method: http.MethodDelete, target: itemPrefix + targetID, op: opRevoke},
	}
}

func routeNamed(name string) route {
	for _, rt := range routes() {
		if rt.name == name {
			return rt
		}
	}

	panic("no route named " + name)
}

func userRow(id string) store.User {
	return store.User{
		ID: id, Role: roleMember, InvitationID: invitationID, Name: nameAda,
		RevokedAt: nil, CreatedAt: 1_700_000_000,
	}
}

func userJSON(id, role, _, status string, revoked *int64, created string) string {
	out := `{"id":"` + id + `","role":"` + role + `","invitationId":"` + invitationID +
		`","name":"` + nameAda + `","status":"` + status + `"`

	if revoked != nil {
		out += `,"revokedAt":` + itoa(*revoked)
	}

	return out + `,"createdAt":` + created + `}`
}

func userPageJSON(next string, users ...string) string {
	out := `{"users":[` + strings.Join(users, ",") + `]`
	if next != "" {
		out += `,"next":"` + next + `"`
	}

	return out + `}`
}

func itoa(n int64) string {
	data, err := json.Marshal(n)
	if err != nil {
		panic(err)
	}

	return string(data)
}

func wantCalls(t *testing.T, got, want []storeCall) {
	t.Helper()

	if len(got) == 0 && len(want) == 0 {
		return
	}

	if len(got) != len(want) {
		t.Fatalf("store calls = %+v, want %+v", got, want)
	}

	for i := range want {
		if !got[i].equal(want[i]) {
			t.Errorf("store call %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func (c storeCall) equal(other storeCall) bool {
	return c.now.Equal(other.now) && c.withoutTime() == other.withoutTime()
}

func (c storeCall) withoutTime() storeCall {
	c.now = time.Time{}

	return c
}

func wantResponse(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, body, logged string) {
	t.Helper()

	if rec.Code != status || rec.Body.String() != body {
		t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), status, body)
	}

	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	if len(rec.Result().Cookies()) != 0 {
		t.Errorf("the response set cookies: %v", rec.Result().Cookies())
	}

	wantLogged(t, r, logged)
}

// wantNoApprovals fails the test if the request just made looked up, made or used an approval: a request refused
// before the gate, for its syntax, its size, or who sent it, must cost no approval and make none.
func wantNoApprovals(t *testing.T, r *rig) {
	t.Helper()

	a := r.approvals
	if len(a.matched) != 0 || len(a.created) != 0 || len(a.redeemed) != 0 {
		t.Errorf("a refused request looked up %d, made %d and used %d approvals, want none",
			len(a.matched), len(a.created), len(a.redeemed))
	}
}

func wantLogged(t *testing.T, r *rig, code string) {
	t.Helper()

	switch {
	case code == "" && len(r.logged) != 0:
		t.Errorf("a success logged %v", r.logged)
	case code != "" && len(r.logged) != 1:
		t.Errorf("logged %d errors, want one %q: %v", len(r.logged), code, r.logged)
	case code != "" && r.logged[0].Code != code:
		t.Errorf("logged code = %q, want %q", r.logged[0].Code, code)
	}
}

func wantNoHandle(t *testing.T, body string) {
	t.Helper()

	if strings.Contains(strings.ToLower(body), "handle") {
		t.Errorf("body mentions a user handle: %s", body)
	}

	var decoded map[string]json.RawMessage

	err := json.Unmarshal([]byte(body), &decoded)
	if err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}

	list, isList := decoded["users"]
	if !isList {
		wantViewMembers(t, json.RawMessage(body))

		return
	}

	for name := range decoded {
		if name != "users" && name != "next" {
			t.Errorf("list has an unexpected member %q: %s", name, body)
		}
	}

	var views []json.RawMessage

	err = json.Unmarshal(list, &views)
	if err != nil {
		t.Fatalf("users is not a list: %v", err)
	}

	for _, view := range views {
		wantViewMembers(t, view)
	}
}

func wantViewMembers(t *testing.T, view json.RawMessage) {
	t.Helper()

	allowed := []string{"id", "role", "invitationId", "name", "email", "picture", "status", "revokedAt", "createdAt"}

	var members map[string]json.RawMessage

	err := json.Unmarshal(view, &members)
	if err != nil {
		t.Fatalf("view is not an object: %v", err)
	}

	for name := range members {
		if !slices.Contains(allowed, name) {
			t.Errorf("view has an unexpected member %q: %s", name, view)
		}
	}
}

// clockAt has nanoseconds and is not UTC, so a store handed any other instant is visible.
//
//nolint:gochecknoglobals // a fixed clock shared by the table tests
var clockAt = time.Date(2026, time.November, 17, 12, 30, 45, 123_456_789, time.FixedZone("test", 5*60*60))

func getCall(id string) storeCall {
	return storeCall{op: opGet, id: id, caller: "", now: time.Time{}, cursor: "", limit: 0}
}

func listCall(cursor string, limit int) storeCall {
	return storeCall{op: opList, id: "", caller: "", now: time.Time{}, cursor: cursor, limit: limit}
}

func revokeCall(id string) storeCall {
	return storeCall{
		op: opRevoke, id: id, caller: adminID, override: true, now: clockAt,
		cursor: "", limit: 0,
	}
}

type outcomeCase struct {
	name string
	// target overrides the route's target, for a query string.
	target string
	// program sets the store's outcomes; the clock is clockAt.
	program func(*fakeStore)
	status  int
	// body is the exact response body.
	body string
	// logged is the logged error code, "" for a success.
	logged string
	// calls are the store calls that must have been made, in order.
	calls []storeCall
}

func ignoreNotice(context.Context, ...syncout.Subject) {}

func ignoreDrain(context.Context) {}

func runOutcomes(t *testing.T, rt route, cases []outcomeCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			cookie := rg.signIn(adminID, roleAdmin)
			rg.now = clockAt

			tc.program(rg.store)

			target := rt.target
			if tc.target != "" {
				target = tc.target
			}

			rec := rg.as(cookie, rt.method, target)

			wantResponse(t, rg, rec, tc.status, tc.body, tc.logged)
			wantCalls(t, rg.store.calls, tc.calls)

			if tc.status == http.StatusOK {
				wantNoHandle(t, rec.Body.String())
			}

			// Only an accepted revocation names anyone, and only the account it revoked.
			var wantTold []syncout.Subject
			if rt.method == http.MethodDelete && tc.status == http.StatusOK {
				wantTold = []syncout.Subject{syncout.User(rg.store.revoked.ID)}
			}

			if !slices.Equal(rg.told, wantTold) {
				t.Errorf("told %v, want %v", rg.told, wantTold)
			}
			wantDrains := 0
			if rt.method == http.MethodDelete && tc.status == http.StatusOK {
				wantDrains = 1
			}
			if rg.drains != wantDrains {
				t.Errorf("drains = %d, want %d", rg.drains, wantDrains)
			}
		})
	}
}

// fakeApprovals is the approvals the routes ask. By default it holds an approved approval of whatever is asked, so
// a test of the revocation itself is not about approvals; a test of the gate programs it.
type fakeApprovals struct {
	// match is what MatchApproval answers, and found whether it answers one.
	match store.ApprovalMatch
	found bool
	// gone is whether the approval is no longer there when it is redeemed.
	gone bool
	// matchErr, redeemErr and createErr fail the call.
	matchErr, redeemErr, createErr error

	// matched is every request hash asked about, redeemed every redemption and created every approval stored, in
	// order.
	matched  [][]byte
	redeemed []store.Redeem
	created  []store.NewApproval
}

func (f *fakeApprovals) MatchApproval(
	_ context.Context, _ string, hash input.RequestHash, _ time.Time,
) (store.ApprovalMatch, bool, error) {
	f.matched = append(f.matched, hash.Bytes())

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

// none programs the fake to hold no approval of whatever is asked.
func (f *fakeApprovals) none() {
	f.found, f.match = false, store.ApprovalMatch{}
}

// approvedApprovals is a fake that holds an approved approval for every request.
func approvedApprovals() *fakeApprovals {
	return &fakeApprovals{match: store.ApprovalMatch{ID: approvalID, Approved: true}, found: true}
}
