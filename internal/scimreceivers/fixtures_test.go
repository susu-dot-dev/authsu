package scimreceivers_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	"github.com/susu-dot-dev/authsu/internal/scimreceivers"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

var (
	_ scimreceivers.Store   = (*store.Store)(nil)
	_ auth.CredentialReader = (*store.Store)(nil)
)

var errDB = errors.New("the database is on fire")

const (
	roleMember = "member"
	roleAdmin  = auth.RoleAdmin

	adminID  = "01890000-0000-7000-8000-000000000001"
	memberID = "01890000-0000-7000-8000-000000000002"
	// receiverID is the item routes' target; newReceiverID is the id a create gets.
	receiverID    = "01890000-0000-7000-8000-0000000000aa"
	newReceiverID = "01890000-0000-7000-8000-0000000000bb"
	orgID         = "01890000-0000-7000-8000-0000000000cc"
	// approvalID is the approval the routes find approved.
	approvalID = "01890000-0000-7000-8000-0000000000ee"

	collection = "/api/scim/receiver"
	itemPath   = collection + "/" + receiverID

	jsonType = "application/json"

	baseURL     = "https://pages.example/scim/v2"
	description = "Pages"

	sessionBody = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefA"
)

// Request bodies and error codes the tables name more than once.
const (
	codeForbidden       = "forbidden"
	codeInvalidID       = "invalid_id"
	codeNotFound        = "scim_receiver_not_found"
	codeInvalidDesc     = "invalid_scim_description"
	codeInvalidBaseURL  = "invalid_scim_base_url"
	codeUnknownField    = "unknown_field"
	codeInvalidType     = "invalid_field_type"
	caseDatabaseDown    = "the database is down"
	caseTooLarge        = "a body over the limit"
	caseEmptyBody       = "an empty body"
	codeApprovalUnavail = "approval_unavailable"
)

// The operations of the store and the routes, which a table names.
const (
	opList   = "list"
	opGet    = "get"
	opCreate = "create"
	opRemove = "remove"
)

func errorBody(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `"}}` + "\n"
}

const (
	bodyUnauthenticated = `{"error":{"code":"unauthenticated","message":"not signed in"}}` + "\n"
	bodyForbidden       = `{"error":{"code":"forbidden","message":"administrator access is required"}}` + "\n"
	bodyNotFound        = `{"error":{"code":"scim_receiver_not_found","message":"no such receiver"}}` + "\n"
	bodyOrgNotFound     = `{"error":{"code":"org_not_found","message":"no such organization"}}` + "\n"
	bodyInternal        = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
	bodyUnavailable     = `{"error":{"code":"scim_receiver_list_failed",` +
		`"message":"outbound receivers are temporarily unavailable"}}` + "\n"
	bodyNoRoute = `{"error":{"code":"not_found","message":"no such route"}}` + "\n"
)

// storeCall is what a store operation was given.
type storeCall struct {
	op string
	id string
	// created is what a create was given.
	created store.NewSCIMReceiver
	now     time.Time
	audit   store.Audit
}

type fakeStore struct {
	// mu guards calls, which a test that sends requests concurrently appends to from many goroutines.
	mu    sync.Mutex
	calls []storeCall

	// err fails every operation.
	err error

	list []store.SCIMReceiverRow
	// got, created and removed are what each operation answers.
	got, created, removed store.SCIMReceiverRow
	// createErr and removeErr fail one operation.
	createErr, removeErr error
}

func (f *fakeStore) ListSCIMReceivers(context.Context) ([]store.SCIMReceiverRow, error) {
	f.record(storeCall{op: opList})

	return f.list, f.err
}

func (f *fakeStore) GetSCIMReceiver(_ context.Context, id input.ID) (store.SCIMReceiverRow, error) {
	f.record(storeCall{op: opGet, id: id.String()})

	return f.got, f.err
}

func (f *fakeStore) CreateSCIMReceiver(_ context.Context, in store.NewSCIMReceiver) (store.SCIMReceiverRow, error) {
	f.record(storeCall{op: opCreate, id: in.ID, created: in, now: in.CreatedAt, audit: in.Audit})

	if f.err != nil || f.createErr != nil {
		return store.SCIMReceiverRow{}, errors.Join(f.err, f.createErr)
	}

	return f.created, nil
}

func (f *fakeStore) RemoveSCIMReceiver(
	_ context.Context, id input.ID, now time.Time, audit store.Audit,
) (store.SCIMReceiverRow, error) {
	f.record(storeCall{op: opRemove, id: id.String(), now: now, audit: audit})

	if f.err != nil || f.removeErr != nil {
		return store.SCIMReceiverRow{}, errors.Join(f.err, f.removeErr)
	}

	return f.removed, nil
}

func (f *fakeStore) record(call storeCall) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, call)
}

func (f *fakeStore) callsOf() []storeCall {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]storeCall(nil), f.calls...)
}

type fakeCredentials struct {
	rows   map[string]store.ActiveSession
	keys   map[string]store.ActiveAPIKey
	grants map[string]store.ActiveOAuthAccess
}

func (f *fakeCredentials) ResolveSession(
	_ context.Context, token input.SessionToken, _ time.Time,
) (store.ActiveSession, bool, error) {
	row, ok := f.rows[token.String()]

	return row, ok, nil
}

func (f *fakeCredentials) ResolveAPIKey(
	_ context.Context, token input.APIKeyToken, _ time.Time,
) (store.ActiveAPIKey, bool, error) {
	row, ok := f.keys[token.String()]

	return row, ok, nil
}

func (f *fakeCredentials) ResolveAPIAccessToken(
	_ context.Context, token input.AccessToken, _ []input.ResourceID, _ time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	row, ok := f.grants[token.String()]

	return row, ok, nil
}

func (f *fakeCredentials) ResolveAccessToken(
	context.Context, input.AccessToken, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	return store.ActiveOAuthAccess{}, false, nil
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

// clockAt has nanoseconds and is not UTC, so a store handed any other instant is visible.
//
//nolint:gochecknoglobals // a fixed clock shared by the table tests
var clockAt = time.Date(2026, time.November, 17, 12, 30, 45, 123_456_789, time.FixedZone("test", 5*60*60))

type rig struct {
	t         *testing.T
	store     *fakeStore
	creds     *fakeCredentials
	approvals *fakeApprovals
	entropy   *sequence
	now       time.Time

	mu     sync.Mutex
	ids    int
	logged []*apierr.Error

	handler http.Handler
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
		config.SecretHMAC:   "scimreceivers-test-secret-0123456789ABCDEFGH",
		config.VarAPIOrigin: "https://auth.example.com",
		config.VarUIOrigin:  "https://example.com",
	}

	rg := &rig{
		t: t, store: &fakeStore{}, approvals: approvedApprovals(), entropy: &sequence{}, now: clockAt,
		creds: &fakeCredentials{
			rows: map[string]store.ActiveSession{}, keys: map[string]store.ActiveAPIKey{},
			grants: map[string]store.ActiveOAuthAccess{},
		},
	}

	clock := func() time.Time { return rg.now }
	routes := scimreceivers.Routes(scimreceivers.Deps{
		Store: rg.store, Now: clock, NewID: func() string { return newReceiverID },
	})

	rg.handler = auth.Handler(routes, auth.Deps{
		Credentials: rg.creds, Resources: audience.Select, Now: clock,
		Getenv: func(name string) string { return env[name] }, Log: rg.log,
		StepUp: auth.StepUpDeps{Approvals: rg.approvals, NewID: rg.newID},
	})

	return rg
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

func sessionCookie(value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: auth.CookieName, Value: value}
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

// signInToken issues an OAuth access token of the owner holding the scopes, as OAuth text, and returns its
// Authorization header value.
func (r *rig) signInToken(owner, role, scopes string) string {
	r.t.Helper()

	issued, err := auth.IssueAccessToken(r.entropy, r.newID, r.now)
	if err != nil {
		r.t.Fatalf("IssueAccessToken: %v", err)
	}

	r.creds.grants[issued.Token] = store.ActiveOAuthAccess{
		ID: issued.ID, UserID: owner, Role: role, ExpiresAt: issued.ExpiresAt, Scope: scopes,
	}

	return "Bearer " + issued.Token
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

// as sends the request as the cookie's session.
func (r *rig) as(cookie *http.Cookie, method, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	req := request{method: method, target: target, body: body}
	if cookie != nil {
		req.cookies = []*http.Cookie{cookie}
	}

	return r.do(req)
}

func (r *rig) loggedCodes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	codes := make([]string, len(r.logged))
	for i, failure := range r.logged {
		codes[i] = failure.Code
	}

	return codes
}

// row is a stored receiver.
func row(id string, org *string) store.SCIMReceiverRow {
	return store.SCIMReceiverRow{
		ID: id, Description: description, BaseURL: baseURL, ScopeOrgID: org, CreatedAt: 1_700_000_000,
	}
}

// rowJSON is the JSON of row(id, org).
func rowJSON(id string, org *string) string {
	out := `{"id":"` + id + `","description":"` + description + `","baseUrl":"` + baseURL + `"`

	if org != nil {
		out += `,"orgId":"` + *org + `"`
	}

	return out + `,"createdAt":1700000000}`
}

// fakeApprovals is the approvals the routes ask. By default it holds an approved approval of whatever is asked, so
// a test of the route itself is not about approvals; a test of the gate programs it.
type fakeApprovals struct {
	// match is what MatchApproval answers, and found whether it answers one.
	match store.ApprovalMatch
	found bool
	// gone is whether the approval is no longer there when it is redeemed.
	gone bool
	// matchErr, redeemErr and createErr fail the call.
	matchErr, redeemErr, createErr error

	// matched is every request hash asked about, redeemed every redemption and created every approval stored.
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
func (f *fakeApprovals) none() { f.found, f.match = false, store.ApprovalMatch{} }

func approvedApprovals() *fakeApprovals {
	return &fakeApprovals{match: store.ApprovalMatch{ID: approvalID, Approved: true}, found: true}
}

// wantNoApprovals fails the test if the request just made looked up, made or used an approval: a request refused
// before the gate must cost no approval and make none.
func wantNoApprovals(t *testing.T, r *rig) {
	t.Helper()

	a := r.approvals
	if len(a.matched) != 0 || len(a.created) != 0 || len(a.redeemed) != 0 {
		t.Errorf("a refused request looked up %d, made %d and used %d approvals, want none",
			len(a.matched), len(a.created), len(a.redeemed))
	}
}
