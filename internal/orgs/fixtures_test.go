package orgs_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/orgs"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// *store.Store must satisfy the interfaces the routes and the boundary use.
var (
	_ orgs.Store            = (*store.Store)(nil)
	_ auth.CredentialReader = (*store.Store)(nil)
)

// Causes the tests inject. They are only ever in the log, never in a response.
var (
	errDB = errors.New("the database is on fire")
	errIO = errors.New("something nobody classified")
)

const (
	roleMember = auth.RoleMember
	roleAdmin  = auth.RoleAdmin

	// holdingAgent is the id of the agent a grant of the fixtures is held by.
	holdingAgent = "agent-1"

	// userID signs in. otherID is another user. orgID, sandboxID and newID are the ids of the things acted on.
	userID    = "01890000-0000-7000-8000-000000000001"
	otherID   = "01890000-0000-7000-8000-0000000000aa"
	orgID     = "01890000-0000-7000-8000-0000000000b1"
	sandboxID = "01890000-0000-7000-8000-0000000000b2"
	cursorID  = "01890000-0000-7000-8000-0000000000d1"
	invID     = "01890000-0000-7000-8000-0000000000e1"
	newID     = "01890000-0000-7000-8000-0000000000f1"

	jsonType = "application/json"

	unavailableText = "organizations are temporarily unavailable"
)

// The instants the cases are about, in Unix seconds, around the clock every test
// runs at (2030-03-04 05:06:07 UTC): it has no fraction, so the Unix seconds in a
// response are exact.
const (
	now        int64 = 1_898_831_167
	inAWeek          = now + 7*24*60*60
	past             = now - 1
	future           = now + 1
	exactlyNow       = now
)

// clockAt is the clock every test runs at.
//
//nolint:gochecknoglobals // a fixed clock shared by the table tests
var clockAt = time.Unix(now, 0).UTC()

// errorBody is the exact body of a failure with this code and message.
func errorBody(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `"}}` + "\n"
}

// Exact bodies of the failures the boundary and the routes produce.
const (
	bodyUnauthenticated = `{"error":{"code":"unauthenticated","message":"not signed in"}}` + "\n"
	bodyInternal        = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
	bodyOrgNotFound     = `{"error":{"code":"org_not_found","message":"no such organization"}}` + "\n"
	bodyMemberRevoked   = `{"error":{"code":"member_revoked",` +
		`"message":"a revoked member cannot be made an administrator"}}` + "\n"
	bodyMemberNotFound = `{"error":{"code":"member_not_found","message":"no such member"}}` + "\n"
)

// unavailable is the failure the store reports for a database that is down: 503
// under the operation's code, with the driver error as the cause.
func unavailable(code string) *apierr.Error {
	return apierr.New(apierr.Unavailable, code, unavailableText).WithCause(errDB)
}

// bodyUnavailable is the exact body of unavailable(code).
func bodyUnavailable(code string) string { return errorBody(code, unavailableText) }

// reply is what one operation of the fake returns.
type reply[T any] struct {
	value T
	err   error
}

// fakeStore is the store with a programmable outcome per operation. It records
// every call as one line naming the operation and every argument it received, so
// a test compares what the route asked for as text.
type fakeStore struct {
	create       reply[store.Org]
	get          reply[store.Org]
	list         reply[store.OrgPage]
	rename       reply[store.Org]
	remove       reply[store.Org]
	directoryRes []store.DirectoryMember
	members      reply[store.MemberPage]
	setAdmin     reply[store.Member]
	revokeMember reply[store.Member]

	calls []string
}

// cursorText is a cursor as the fake records it: its id, or "-" for the first
// page.
func cursorText(cursor input.Cursor) string {
	if id, ok := cursor.ID(); ok {
		return id.String()
	}

	return "-"
}

func (f *fakeStore) CreateSandbox(_ context.Context, sandbox store.NewSandbox) (store.Org, error) {
	f.recordf("CreateSandbox id=%s name=%s creator=%s expires=%d limit=%d at=%d",
		sandbox.ID, sandbox.Name, sandbox.Creator, sandbox.ExpiresAt.Unix(), sandbox.Limit, sandbox.CreatedAt.Unix())

	return f.create.value, f.create.err
}

func (f *fakeStore) GetOrg(_ context.Context, id input.ID, by store.Caller) (store.Org, error) {
	f.recordf("GetOrg id=%s %s", id, actorText(by))

	return f.get.value, f.get.err
}

func (f *fakeStore) ListOrgs(
	_ context.Context, by store.Caller, cursor input.Cursor, limit input.PageLimit,
) (store.OrgPage, error) {
	f.recordf("ListOrgs %s cursor=%s limit=%d", actorText(by), cursorText(cursor), limit.Int())

	return f.list.value, f.list.err
}

func (f *fakeStore) RenameOrg(
	_ context.Context, id input.ID, name input.OrgName, by store.Caller, now time.Time,
) (store.Org, error) {
	f.recordf("RenameOrg id=%s name=%s %s at=%d", id, name, actorText(by), now.Unix())

	return f.rename.value, f.rename.err
}

func (f *fakeStore) DeleteSandbox(
	_ context.Context, id input.ID, by store.Caller, now time.Time, audit store.Audit,
) (store.Org, error) {
	f.recordf("DeleteSandbox id=%s %s at=%d audit=%s target=%s approval=%s", id, actorText(by), now.Unix(), audit.Type,
		audit.TargetID, audit.ApprovalID)

	return f.remove.value, f.remove.err
}

func (f *fakeStore) Directory(
	_ context.Context, org input.ID, by store.Caller, pick input.DirectoryLookup,
) ([]store.DirectoryMember, error) {
	f.recordf("Directory org=%s %s query=%s member=%s", org, actorText(by), pick.Query(), pick.MemberID())

	if f.directoryRes != nil {
		return f.directoryRes, nil
	}

	return []store.DirectoryMember{{ID: otherID, Name: "Person"}}, nil
}

func (f *fakeStore) ListMembers(
	_ context.Context, id input.ID, by store.Caller, cursor input.Cursor, limit input.PageLimit,
	directoryNames bool,
) (store.MemberPage, error) {
	f.recordf("ListMembers id=%s %s cursor=%s limit=%d names=%t",
		id, actorText(by), cursorText(cursor), limit.Int(), directoryNames)

	return f.members.value, f.members.err
}

func (f *fakeStore) SetMemberAdmin(
	_ context.Context, id input.ID, admin bool, by store.Caller, now time.Time, audit store.Audit,
) (store.Member, error) {
	f.recordf("SetMemberAdmin id=%s admin=%t %s at=%d audit=%s user=%s actor=%s target=%s approval=%s", id, admin,
		actorText(by), now.Unix(), audit.Type, audit.UserID, audit.ActorUserID, audit.TargetID, audit.ApprovalID)

	return f.setAdmin.value, f.setAdmin.err
}

func (f *fakeStore) RevokeMember(
	_ context.Context, id input.ID, by store.Caller, now time.Time, audit store.Audit,
) (store.Member, error) {
	f.recordf("RevokeMember id=%s %s at=%d audit=%s user=%s actor=%s target=%s approval=%s", id, actorText(by),
		now.Unix(), audit.Type, audit.UserID, audit.ActorUserID, audit.TargetID, audit.ApprovalID)

	return f.revokeMember.value, f.revokeMember.err
}

// actorText is how the fake notes who a call acts for: the account and whether it overrides.
func actorText(by store.Caller) string {
	return fmt.Sprintf("caller=%s override=%t", by.ID(), by.Reach().Any())
}

// recordf notes a call.
func (f *fakeStore) recordf(format string, args ...any) {
	f.calls = append(f.calls, fmt.Sprintf(format, args...))
}

// fakeCredentials is the credential store the boundary resolves tokens with: the
// active sessions and API keys by the hash their token has, as the real store
// holds them (the SQL runs only in e2e).
type fakeCredentials struct {
	sessions map[string]store.ActiveSession
	keys     map[string]store.ActiveAPIKey
	// grants are the active OAuth access tokens of the Auth resource, by the
	// token's text.
	grants map[string]store.ActiveOAuthAccess
}

func (f *fakeCredentials) ResolveSession(
	_ context.Context, token input.SessionToken, _ time.Time,
) (store.ActiveSession, bool, error) {
	row, found := f.sessions[string(token.Hash())]

	return row, found, nil
}

func (f *fakeCredentials) ResolveAPIKey(
	_ context.Context, token input.APIKeyToken, _ time.Time,
) (store.ActiveAPIKey, bool, error) {
	row, found := f.keys[string(token.Hash())]

	return row, found, nil
}

// ResolveAPIAccessToken answers for an active access token. The fake holds only tokens of
// the Auth resource, which is the only resource the boundary asks for.
func (f *fakeCredentials) ResolveAPIAccessToken(
	_ context.Context, token input.AccessToken, _ []input.ResourceID, _ time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	row, found := f.grants[token.String()]

	return row, found, nil
}

// ResolveAccessToken finds no token: these routes never take an Identified
// credential.
func (f *fakeCredentials) ResolveAccessToken(
	context.Context, input.AccessToken, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	return store.ActiveOAuthAccess{}, false, nil
}

// sequence is deterministic entropy: each read returns bytes that differ from
// every other read's, so each issued token is distinct.
type sequence struct{ reads uint64 }

func (s *sequence) Read(p []byte) (int, error) {
	s.reads++

	sum := sha256.Sum256(binary.BigEndian.AppendUint64(nil, s.reads))

	return copy(p, sum[:]), nil
}

// rig is one deployment under test: the real boundary over the organization
// routes and the fakes.
type rig struct {
	t     *testing.T
	store *fakeStore
	creds *fakeCredentials
	// approvals is what the gated routes ask for approvals. By default every request is approved.
	approvals *fakeApprovals
	// signer is the entropy credentials are issued with, and signs the ids.
	signer *sequence
	signs  int
	// told is what the routes told the notifier, in order.
	told   []syncout.Subject
	drains int
	// logged records every error the boundary turned into a response.
	logged  []*apierr.Error
	env     map[string]string
	handler http.Handler
}

func ignoreNotice(context.Context, ...syncout.Subject) {}

func newRig(t *testing.T) *rig {
	t.Helper()

	env := map[string]string{
		config.SecretHMAC:   "orgs-test-secret-0123456789ABCDEFGHIJKLMNO",
		config.VarAPIOrigin: "https://auth.example.com",
		config.VarUIOrigin:  "https://example.com",
	}

	rg := &rig{
		t:     t,
		store: &fakeStore{},
		creds: &fakeCredentials{
			sessions: map[string]store.ActiveSession{}, keys: map[string]store.ActiveAPIKey{},
			grants: map[string]store.ActiveOAuthAccess{},
		},
		signer:    &sequence{},
		env:       env,
		approvals: approvedApprovals(),
	}

	rg.handler = auth.Handler(orgs.Routes(orgs.Deps{
		Store: rg.store,
		Now:   func() time.Time { return clockAt },
		NewID: func() string { return newID },
		Notify: func(_ context.Context, subjects ...syncout.Subject) {
			rg.told = append(rg.told, subjects...)
		},
		NotifyAndDrain: func(_ context.Context, subjects ...syncout.Subject) {
			rg.told = append(rg.told, subjects...)
			rg.drains++
		},
	}), auth.Deps{
		Credentials: rg.creds,
		Resources:   audience.Select,
		Now:         func() time.Time { return clockAt },
		Getenv:      func(name string) string { return rg.env[name] },
		Log:         func(_ httpapi.Request, failure *apierr.Error) { rg.logged = append(rg.logged, failure) },
		StepUp:      auth.StepUpDeps{Approvals: rg.approvals, NewID: func() string { return "" }},
	})

	return rg
}

// signID is an id for the rig's own sign-ins, apart from the routes' ids.
func (r *rig) signID() string {
	r.signs++

	return fmt.Sprintf("00000000-0000-7000-8000-%012x", 0x5000+r.signs)
}

// signIn issues a session for owner, with role, stores it as active and returns
// the cookie a browser would send.
func (r *rig) signIn(owner, role string) *http.Cookie {
	r.t.Helper()

	issued, err := auth.IssueSession(r.signer, r.signID, clockAt)
	if err != nil {
		r.t.Fatalf("IssueSession: %v", err)
	}

	r.creds.sessions[string(issued.Hash)] = store.ActiveSession{
		ID: issued.ID, UserID: owner, Role: role, ExpiresAt: issued.ExpiresAt, OrgID: "",
	}

	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: auth.CookieName, Value: issued.Token}
}

// keySpec describes an API key of a user, or of one of their agents.
type keySpec struct {
	// scope is the key's own list, as stored with it.
	scope scope.List
	// agent is the agent the key acts for, or "" for the user's own key; and
	// agentScopes is that agent's stored list, read now.
	agent       string
	agentScopes scope.List
	// sandbox is the sandbox that agent is confined to, or "" for none.
	sandbox string
	// role is the account's role, defaulting to a member.
	role string
}

// signInKey issues an API key as spec describes for the account userID, stores
// its row as active, and returns the Authorization header value.
func (r *rig) signInKey(spec keySpec) string {
	r.t.Helper()

	issued, err := auth.IssueAPIKey(r.signer, r.signID, clockAt, time.Hour)
	if err != nil {
		r.t.Fatalf("IssueAPIKey: %v", err)
	}

	role := spec.role
	if role == "" {
		role = roleMember
	}

	r.creds.keys[string(issued.Hash)] = store.ActiveAPIKey{
		ID: issued.ID, UserID: userID, Role: role, ExpiresAt: issued.ExpiresAt,
		AgentID: spec.agent, AgentScopes: spec.agentScopes.JSON(), Scope: spec.scope.JSON(),
		OrgID: "", SandboxID: spec.sandbox,
	}

	return "Bearer " + issued.Token
}

// request is one request to send.
type request struct {
	method, target, body string
	// contentType defaults to application/json; "-" sends none.
	contentType string
	cookies     []*http.Cookie
	// authorization is sent as the Authorization header when set.
	authorization string
}

// serve sends req and returns the response.
func (r *rig) serve(req request) *httptest.ResponseRecorder {
	r.t.Helper()

	var reader io.Reader

	if req.body != "" {
		reader = strings.NewReader(req.body)
	}

	httpReq := httptest.NewRequestWithContext(r.t.Context(), req.method, req.target, reader)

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

// asAsker sends the route as a credential the approval gate always asks: a user's own key holding the route's scope,
// or an administrator's for a route of the platform copy. A test of the approval's mechanics presents it, since the
// person at a session is not asked for a route they are exempt from.
func (r *rig) asAsker(route catalogRoute, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	role := roleMember
	if route.admin {
		role = roleAdmin
	}

	header := r.signInKey(keySpec{scope: scope.List{string(route.scope)}, role: role})

	return r.serve(request{method: route.method, target: target, body: body, authorization: header})
}

// asOwner sends method target with body as the account that asks for it, the way the gate asks it. A route the person
// at a session is exempt from is sent as a user's own key, which the gate always asks; every other is sent as the
// session of an administrator.
func (r *rig) asOwner(method, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	if route, exempt := sessionExemptRoute(method, target); exempt {
		return r.asAsker(route, target, body)
	}

	return r.as(r.signIn(userID, roleAdmin), method, target, body)
}

// sessionExemptRoute is the catalog route a request is for when the person at a session is exempt from it. A request
// is for a route when it has its method and the shape of its path, whichever id the path names.
func sessionExemptRoute(method, target string) (catalogRoute, bool) {
	for _, route := range catalog() {
		if route.sessionExempt && route.method == method && pathMatches(route.path, target) {
			return route, true
		}
	}

	return catalogRoute{}, false
}

// pathMatches is whether target is the pattern with its {id} wildcard filled in.
func pathMatches(pattern, target string) bool {
	prefix, _, _ := strings.Cut(pattern, "{id}")

	return strings.HasPrefix(target, prefix) && !strings.Contains(target[len(prefix):], "/")
}

// as sends method target with body, signed in as cookie.
func (r *rig) as(cookie *http.Cookie, method, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serve(request{method: method, target: target, body: body, cookies: []*http.Cookie{cookie}})
}

// wantLogged checks that the boundary logged exactly one error, with this code,
// or none when code is "".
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

// wantResponse checks the status, the exact body and the headers every response
// carries, that nothing was set as a cookie, and the code that was logged (none
// for a success).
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

// wantCalls checks the calls the fake recorded, in order.
func wantCalls(t *testing.T, got, want []string) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("store calls = %q, want %q", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("store call %d = %q, want %q", i, got[i], want[i])
		}
	}
}

// Stored rows the tests program the fake with.

// storedOrg is a standard organization.
func storedOrg(id string) store.Org {
	return store.Org{
		ID: id, Kind: store.OrgKindStandard, Name: "Acme", CreatedBy: userID, ExpiresAt: nil, CreatedAt: 1_700_000_000,
	}
}

// storedSandbox is a sandbox that expires at expires.
func storedSandbox(id string, expires int64) store.Org {
	org := storedOrg(id)
	org.Kind, org.Name, org.ExpiresAt = store.OrgKindSandbox, "Scratch", &expires

	return org
}

// storedMember is a member of orgID.
func storedMember(id string, admin bool) store.Member {
	return store.Member{ID: id, OrgID: orgID, Admin: admin, RevokedAt: nil, CreatedAt: 1_700_000_001}
}

// wantRefusal checks a failure whose message is the parser's: the status, the
// code in the body's envelope and in the log, and the headers every response
// carries.
func wantRefusal(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()

	if rec.Code != status || !strings.HasPrefix(rec.Body.String(), `{"error":{"code":"`+code+`","message":"`) {
		t.Errorf("response = %d %q, want %d with code %q", rec.Code, rec.Body.String(), status, code)
	}

	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	wantLogged(t, r, code)
}

// grantSpec describes an OAuth grant's access token of the account userID, held
// by an agent: the token's own scope text as stored, and the agent's list read
// now.
type grantSpec struct {
	// scope is the access token's scope text, space-delimited.
	scope string
	// agentScopes is the agent's stored list.
	agentScopes scope.List
	// role is the account's, defaulting to a member.
	role string
	// noAgent is a grant the user holds (a trusted client's): no agent holds it,
	// so its row has no agent id and no agent list narrows the token's own.
	noAgent bool
}

// signInGrant issues an access token as spec describes, stores its row as active
// for the Auth resource and returns the Authorization header value.
func (r *rig) signInGrant(spec grantSpec) string {
	r.t.Helper()

	issued, err := auth.IssueAccessToken(r.signer, r.signID, clockAt)
	if err != nil {
		r.t.Fatalf("IssueAccessToken: %v", err)
	}

	role := spec.role
	if role == "" {
		role = roleMember
	}

	active := store.ActiveOAuthAccess{
		ID: issued.ID, UserID: userID, Role: role, ExpiresAt: issued.ExpiresAt, OrgID: "",
		AgentID: holdingAgent, AgentScopes: spec.agentScopes.JSON(), Scope: spec.scope,
	}

	if spec.noAgent {
		// The schema ties a grant the user holds to no agent.
		active.AgentID, active.AgentScopes, active.HeldByUser = "", "", true
	}

	r.creds.grants[issued.Token] = active

	return "Bearer " + issued.Token
}

// approvalID is the approval the routes find approved.
const approvalID = "01890000-0000-7000-8000-0000000000ee"

// fakeApprovals is the approvals the routes ask. By default it holds an approved approval of whatever is asked, so a
// test of a route's own behaviour is not about approvals; a test of the gate programs it.
type fakeApprovals struct {
	// match is what MatchApproval answers, and found whether it answers one.
	match store.ApprovalMatch
	found bool
	// gone is whether the approval is no longer there when it is redeemed.
	gone bool
	// matchErr, redeemErr and createErr fail the call.
	matchErr, redeemErr, createErr error

	// only, when set, is the one request hash that is found: every other is not.
	only []byte

	// matched is every request hash asked about, redeemed every redemption and created every approval stored, in order.
	matched  [][]byte
	redeemed []store.Redeem
	created  []store.NewApproval
}

func (f *fakeApprovals) MatchApproval(
	_ context.Context, _ string, hash input.RequestHash, _ time.Time,
) (store.ApprovalMatch, bool, error) {
	f.matched = append(f.matched, hash.Bytes())

	if f.only != nil && !bytes.Equal(f.only, hash.Bytes()) {
		return store.ApprovalMatch{}, false, f.matchErr
	}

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

// decided makes the fake hold an approved approval of exactly the hash asked for first, and of no other, the way
// the store matches: an approval is found only by the hash of the request it was asked for.
func (f *fakeApprovals) decided(hash []byte) {
	f.only, f.found, f.match = hash, true, store.ApprovalMatch{ID: approvalID, Approved: true}
}

// approvedApprovals is a fake that holds an approved approval for every request.
func approvedApprovals() *fakeApprovals {
	return &fakeApprovals{match: store.ApprovalMatch{ID: approvalID, Approved: true}, found: true}
}
