package invitations_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/susu-dot-dev/authsu/internal/invitations"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/seal"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

var _ invitations.Store = (*store.Store)(nil)

const (
	adminID  = "00000000-0000-7000-8000-000000000002"
	memberID = "00000000-0000-7000-8000-000000000003"
	// invID is the item routes' target; newInvID is the id a create gets.
	invID    = "00000000-0000-7000-8000-0000000000aa"
	newInvID = "00000000-0000-7000-8000-0000000000bb"

	roleMember = "member"
	typeCustom = auth.InvitationMember

	jsonType = "application/json"

	apiOrigin = "https://auth.example.com"
	uiOrigin  = "https://example.com"
	testKey   = "invitations-test-secret-0123456789ABCDEFGHIJ"

	itemPath       = "/api/invitation/" + invID
	collectionPath = "/api/invitation"

	statusActive    = "active"
	statusExhausted = "exhausted"
	statusExpired   = "expired"
	statusRevoked   = "revoked"

	codeInvalidFieldType = "invalid_field_type"
	codeUnknownField     = "unknown_field"
	codeDuplicateField   = "duplicate_field"
	codeInternal         = "internal"

	codeEmptyBody    = "empty_body"
	codeInvalidJSON  = "invalid_json"
	codeTrailingData = "trailing_data"

	garbage = "nope"
	notJSON = "not JSON"

	typeOther = "other"

	opList   = "list"
	opGet    = "get"
	opCreate = "create"
	opUpdate = "update"
	opRevoke = "revoke"
	// opRecovery is the creation of a recovery invitation.
	opRecovery = "recovery"
)

var (
	errDB    = errors.New("INSERT INTO invitations: database is on fire")
	errEntro = errors.New("entropy source is on fire")
)

func fixedNow() time.Time { return time.Date(2026, time.November, 17, 12, 0, 0, 0, time.UTC) }

type clock struct {
	mu    sync.Mutex
	now   time.Time
	calls int
}

func (c *clock) read() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.calls++

	return c.now
}

type countingReader struct {
	mu     sync.Mutex
	reader io.Reader
	taken  int
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	n, err := c.reader.Read(p)
	c.taken += n

	return n, err //nolint:wrapcheck // a test reader passes the wrapped reader's answer through
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errEntro }

func sequence(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}

	return out
}

const tokenPrefix = "susu_inv_"

func codeOf(raw []byte) string { return tokenPrefix + base64.RawURLEncoding.EncodeToString(raw) }

func hashOf(token string) []byte {
	sum := secret.Hash(token)

	return sum[:]
}

type storeCall struct {
	op      string
	id      string
	n       int64
	now     time.Time
	created store.NewInvitation
	// recovery is what CreateRecoveryInvitation was given.
	recovery store.NewRecovery
	// audit is the event an update or a revoke was given.
	audit store.Audit
}

type fakeStore struct {
	// mu guards calls, which a test that sends requests concurrently appends to from many goroutines.
	mu    sync.Mutex
	calls []storeCall

	err error

	list []store.Invitation
	// created, when set, replaces the echoed row.
	created *store.Invitation
	// recovered, when set, replaces the echoed row of a recovery.
	recovered *store.Invitation
	// got is what GetInvitation returns.
	got store.Invitation
	// updated and applied are what UpdateNumInvites returns.
	updated store.Invitation
	applied bool
	// revoked is what RevokeInvitation returns.
	revoked store.Invitation
}

func (f *fakeStore) ListInvitations(context.Context) ([]store.Invitation, error) {
	f.record(storeCall{op: opList})

	return f.list, f.err
}

func (f *fakeStore) GetInvitation(_ context.Context, id input.ID) (store.Invitation, error) {
	f.record(storeCall{op: opGet, id: id.String()})

	return f.got, f.err
}

func (f *fakeStore) CreateInvitation(_ context.Context, in store.NewInvitation) (store.Invitation, error) {
	f.record(storeCall{op: opCreate, created: in})

	if f.err != nil {
		return store.Invitation{}, f.err
	}

	if f.created != nil {
		return *f.created, nil
	}

	out := store.Invitation{
		ID: in.ID, Type: in.Type, Label: in.Label.String(), NumInvites: in.NumInvites.Int64(), Uses: 0,
		ExpiresAt: in.ExpiresAt.Unix(), RevokedAt: nil, CreatedBy: &in.CreatedBy, CreatedAt: in.CreatedAt.Unix(),
		OrgID: nil, OrgRole: nil,
	}

	if in.Org != nil {
		out.OrgID, out.OrgRole = new(in.Org.OrgID.String()), new(in.Org.Role.String())
	}

	return out, nil
}

func (f *fakeStore) CreateRecoveryInvitation(_ context.Context, in store.NewRecovery) (store.Invitation, error) {
	f.record(storeCall{op: opRecovery, recovery: in, audit: in.Audit})

	if f.err != nil {
		return store.Invitation{}, f.err
	}

	if f.recovered != nil {
		return *f.recovered, nil
	}

	return store.Invitation{
		ID: in.ID, Type: store.InvitationRecovery, Label: "", NumInvites: 1, Uses: 0,
		ExpiresAt: in.ExpiresAt.Unix(), RevokedAt: nil, CreatedBy: &in.CreatedBy, CreatedAt: in.CreatedAt.Unix(),
		OrgID: nil, OrgRole: nil, TargetUserID: new(in.TargetUserID.String()),
	}, nil
}

func (f *fakeStore) UpdateNumInvites(
	_ context.Context, id input.ID, n input.NumInvites, now time.Time, audit store.Audit,
) (store.Invitation, bool, error) {
	f.record(storeCall{op: opUpdate, id: id.String(), n: n.Int64(), now: now, audit: audit})

	if f.err != nil {
		return store.Invitation{}, false, f.err
	}

	return f.updated, f.applied, nil
}

func (f *fakeStore) RevokeInvitation(
	_ context.Context, id input.ID, now time.Time, audit store.Audit,
) (store.Invitation, error) {
	f.record(storeCall{op: opRevoke, id: id.String(), now: now, audit: audit})

	return f.revoked, f.err
}

func (f *fakeStore) record(call storeCall) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, call)
}

type fakeCredentials struct {
	sessions map[string]store.ActiveSession
	// keys are the active API keys by token hash.
	keys map[string]store.ActiveAPIKey
	// grants are the active OAuth access tokens by token.
	grants map[string]store.ActiveOAuthAccess
}

func (f *fakeCredentials) ResolveSession(
	_ context.Context, token input.SessionToken, _ time.Time,
) (store.ActiveSession, bool, error) {
	row, ok := f.sessions[token.String()]

	return row, ok, nil
}

func (f *fakeCredentials) ResolveAPIKey(
	_ context.Context, token input.APIKeyToken, _ time.Time,
) (store.ActiveAPIKey, bool, error) {
	row, found := f.keys[string(token.Hash())]

	return row, found, nil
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

type harness struct {
	t      *testing.T
	store  *fakeStore
	creds  *fakeCredentials
	clock  *clock
	logged []*apierr.Error
	logMu  sync.Mutex

	// approvals is what the routes ask for approvals. A test that follows a request through the life of its approval
	// puts a ledger in as its approvals instead, with realApprovals.
	approvals *fakeApprovals
	ledger    *ledger

	// skew is how far clockAfter has moved the boundary's clock, guarded by skewMu.
	skew   time.Duration
	skewMu sync.Mutex

	deps    invitations.Deps
	entropy *countingReader
	idCalls int
	idMu    sync.Mutex

	sealCalls []sealCall
	sealErr   error

	handler http.Handler
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	harn := &harness{
		t: t, store: &fakeStore{},
		approvals: &fakeApprovals{match: store.ApprovalMatch{ID: approvalID, Approved: true}, found: true},
		creds: &fakeCredentials{
			sessions: map[string]store.ActiveSession{}, keys: map[string]store.ActiveAPIKey{},
			grants: map[string]store.ActiveOAuthAccess{},
		},
		clock:   &clock{now: fixedNow()},
		entropy: &countingReader{reader: bytes.NewReader(sequence(0, 8*secret.BodyBytes))},
	}

	harn.deps = invitations.Deps{
		Store: harn.store, Now: harn.clock.read, Entropy: harn.entropy,
		NewID: func() string {
			harn.idMu.Lock()
			defer harn.idMu.Unlock()

			harn.idCalls++

			return newInvID
		},
		Seal: harn.seal,
	}

	return harn
}

type sealCall struct {
	recipient []byte
	plaintext string
}

func (h *harness) seal(recipient []byte, plaintext string) (string, error) {
	h.sealCalls = append(h.sealCalls, sealCall{recipient: recipient, plaintext: plaintext})

	if h.sealErr != nil {
		return "", h.sealErr
	}

	return seal.Seal(recipient, plaintext) //nolint:wrapcheck // a test double passes the real sealer's answer through
}

func (h *harness) adminKey(scopes scope.List) string {
	h.t.Helper()

	issued, err := auth.IssueAPIKey(bytes.NewReader(sequence(100, 8*secret.BodyBytes)), func() string { return adminID },
		time.Now(), time.Hour)
	if err != nil {
		h.t.Fatalf("IssueAPIKey: %v", err)
	}

	h.creds.keys[string(issued.Hash)] = store.ActiveAPIKey{
		ID: issued.ID, UserID: adminID, Role: auth.RoleAdmin, ExpiresAt: issued.ExpiresAt,
		Scope: scopes.JSON(),
	}

	return "Bearer " + issued.Token
}

// tokenSpec is an OAuth access token of an account: its scope text, the account's role and, when
// agent is set, the agent that holds the grant with its list.
type tokenSpec struct {
	scopes      string
	role        string
	agent       bool
	agentScopes scope.List
}

// token issues an access token as spec describes and returns its Authorization header value.
func (h *harness) token(spec tokenSpec) string {
	h.t.Helper()

	entropy := bytes.NewReader(sequence(50, 8*secret.BodyBytes))

	issued, err := auth.IssueAccessToken(entropy, func() string { return adminID }, time.Now())
	if err != nil {
		h.t.Fatalf("IssueAccessToken: %v", err)
	}

	active := store.ActiveOAuthAccess{
		ID: issued.ID, UserID: adminID, Role: spec.role, ExpiresAt: issued.ExpiresAt, Scope: spec.scopes,
	}

	if spec.agent {
		agentScopes := spec.agentScopes
		if agentScopes == nil {
			agentScopes = scope.List{}
		}

		active.AgentID, active.AgentScopes = newInvID, agentScopes.JSON()
	}

	h.creds.grants[issued.Token] = active

	return "Bearer " + issued.Token
}

func (h *harness) build() http.Handler {
	h.t.Helper()

	env := map[string]string{
		config.SecretHMAC: testKey, config.VarAPIOrigin: apiOrigin, config.VarUIOrigin: uiOrigin,
	}

	return auth.Handler(invitations.Routes(h.deps), auth.Deps{
		Credentials: h.creds,
		Resources:   audience.Select,
		Now:         h.boundaryNow,
		Getenv:      func(name string) string { return env[name] },
		Log: func(_ httpapi.Request, failure *apierr.Error) {
			h.logMu.Lock()
			defer h.logMu.Unlock()

			h.logged = append(h.logged, failure)
		},
		StepUp: h.stepUpDeps(),
	})
}

// stepUpDeps are the approvals the gate asks: the ledger when the test follows an approval through its life, and
// otherwise the programmed fake.
func (h *harness) stepUpDeps() auth.StepUpDeps {
	if h.ledger != nil {
		return auth.StepUpDeps{Approvals: h.ledger, NewID: h.ledger.newID}
	}

	return auth.StepUpDeps{Approvals: h.approvals, NewID: func() string { return newApprovalID }}
}

// realApprovals makes the harness keep approvals as the store does, so a request is found, decided and used up
// across calls. It must be called before the first request.
func (h *harness) realApprovals() *ledger {
	h.t.Helper()

	h.ledger = newLedger(h.boundaryNow)

	return h.ledger
}

// boundaryNow is the boundary's clock: the wall clock, moved on by clockAfter. The credentials the tests issue are
// made at the wall clock, so it must not be moved far enough to expire them.
func (h *harness) boundaryNow() time.Time {
	h.skewMu.Lock()
	defer h.skewMu.Unlock()

	return time.Now().Add(h.skew)
}

// clockAfter moves the boundary's clock, and the approvals' with it, forward.
func (h *harness) clockAfter(d time.Duration) {
	h.skewMu.Lock()
	defer h.skewMu.Unlock()

	h.skew += d
}

func (h *harness) session(owner, role string) *http.Cookie {
	h.t.Helper()

	seed := sha256.Sum256([]byte(owner + "/" + role))

	issued, err := auth.IssueSession(bytes.NewReader(seed[:]), func() string { return owner }, time.Now())
	if err != nil {
		h.t.Fatalf("IssueSession: %v", err)
	}

	h.creds.sessions[issued.Token] = store.ActiveSession{
		ID: issued.ID, UserID: owner, Role: role, ExpiresAt: issued.ExpiresAt,
	}

	return auth.SessionCookie(issued)
}

// eventFor is the audit event an invitation route is expected to write when an administrator signed in
// with session() calls it. That session's id is its owner's, so the credential and the account share one.
// The event is in the caller's own history, names the approval the route was found to hold, and records what the
// connection showed.
func eventFor(kind, owner, target string) store.Audit {
	return store.Audit{
		Type: kind, UserID: owner, CredentialKind: auth.KindSession, SecretID: owner,
		TargetID: target, ApprovalID: approvalID, Client: input.ParseClient(input.ClientFacts{IP: "192.0.2.1:1234"}),
	}
}

func (h *harness) admin() *http.Cookie  { return h.session(adminID, auth.RoleAdmin) }
func (h *harness) member() *http.Cookie { return h.session(memberID, roleMember) }

type request struct {
	method, target, body string
	cookie               *http.Cookie
	// authorization is sent as the Authorization header.
	authorization string
	// contentType defaults to application/json.
	contentType string
	// raw sends body as it is. Otherwise a create or recovery carries a publicKey, as every client's does, unless the
	// body already names one; a test of the absence of the key, or of the body's exact shape, sets raw.
	raw bool
}

func (h *harness) do(req request) *httptest.ResponseRecorder {
	h.t.Helper()

	if !req.raw {
		req.body = sealedBody(req.method, req.target, req.body)
	}

	if h.handler == nil {
		h.handler = h.build()
	}

	var body io.Reader
	if req.body != "" {
		body = strings.NewReader(req.body)
	}

	httpReq := httptest.NewRequestWithContext(h.t.Context(), req.method, req.target, body)

	if req.contentType == "" {
		req.contentType = jsonType
	}

	httpReq.Header.Set("Content-Type", req.contentType)

	if req.cookie != nil {
		httpReq.AddCookie(req.cookie)
	}

	if req.authorization != "" {
		httpReq.Header.Set("Authorization", req.authorization)
	}

	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httpReq)

	return rec
}

func (h *harness) asAdmin(method, target, body string) *httptest.ResponseRecorder {
	h.t.Helper()

	return h.do(request{method: method, target: target, body: body, cookie: h.admin(), contentType: ""})
}

// asAdminRaw is asAdmin with the body sent as it is.
func (h *harness) asAdminRaw(method, target, body string) *httptest.ResponseRecorder {
	h.t.Helper()

	return h.do(request{method: method, target: target, body: body, cookie: h.admin(), contentType: "", raw: true})
}

// sealedBody is the body of a create or recovery with the public key such a request needs, unless it names one or
// has no members to add it to.
func sealedBody(method, target, body string) string {
	creates := target == collectionPath || strings.HasSuffix(target, "/recovery")

	if method != http.MethodPost || !creates || !strings.HasPrefix(body, "{") || strings.Contains(body, `"publicKey"`) {
		return body
	}

	member := `"publicKey":"` + testPublicKey() + `"`
	if strings.TrimSpace(body[1:]) == "}" {
		return "{" + member + "}"
	}

	return "{" + member + "," + body[1:]
}

// testPublicKey is a public key as a client sends it.
func testPublicKey() string {
	key := append([]byte{seal.SuiteX25519}, bytes.Repeat([]byte{0x2a}, seal.KeyLen)...)

	return base64.RawURLEncoding.EncodeToString(key)
}

// wantNoApprovals fails the test if the request just made looked up, made or used an approval: a request refused
// before the gate, for its syntax, its size, its media type or who sent it, must cost no approval and make none.
func (h *harness) wantNoApprovals() {
	h.t.Helper()

	a := h.approvals
	if len(a.matched) != 0 || len(a.created) != 0 || len(a.redeemed) != 0 {
		h.t.Errorf("a refused request looked up %d, made %d and used %d approvals, want none",
			len(a.matched), len(a.created), len(a.redeemed))
	}
}

func (h *harness) opsCalled() []string {
	ops := make([]string, 0, len(h.store.calls))
	for _, call := range h.store.calls {
		ops = append(ops, call.op)
	}

	return ops
}

type wireInvitation struct {
	ID         string  `json:"id"`
	Type       string  `json:"type"`
	Label      string  `json:"label"`
	NumInvites int64   `json:"numInvites"`
	Uses       int64   `json:"uses"`
	Status     string  `json:"status"`
	ExpiresAt  *int64  `json:"expiresAt"` // a pointer, so a missing field is told from zero
	RevokedAt  *int64  `json:"revokedAt"`
	CreatedBy  *string `json:"createdBy"`
	CreatedAt  int64   `json:"createdAt"`
	OrgID      *string `json:"orgId"`
	OrgRole    *string `json:"orgRole"`
	UserID     *string `json:"userId"`
}

type wireCreated struct {
	wireInvitation

	Sealed string `json:"sealed"`
}

type wireList struct {
	Invitations []wireInvitation `json:"invitations"`
}

type wireError struct {
	Error struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	} `json:"error"`
}

// sealedOf is the sealed member of a created invitation's response, read without consuming the body.
func sealedOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()

	var out wireCreated

	err := json.Unmarshal(rec.Body.Bytes(), &out)
	if err != nil {
		t.Fatalf("response %d %q is not the expected JSON: %v", rec.Code, rec.Body.String(), err)
	}

	return out.Sealed
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()

	var out T

	decoder := json.NewDecoder(rec.Body)
	decoder.DisallowUnknownFields()

	err := decoder.Decode(&out)
	if err != nil {
		t.Fatalf("response %d %q is not the expected JSON: %v", rec.Code, rec.Body.String(), err)
	}

	return out
}

func wantError(
	t *testing.T, harn *harness, rec *httptest.ResponseRecorder, status int, code, logCode string,
) wireError {
	t.Helper()

	body := rec.Body.String()

	var got wireError

	err := json.Unmarshal([]byte(body), &got)
	if err != nil {
		t.Fatalf("failure body %q is not JSON: %v", body, err)
	}

	if rec.Code != status || got.Error.Code != code {
		t.Errorf("response = %d %q, want %d %q (%s)", rec.Code, got.Error.Code, status, code, body)
	}

	if len(harn.logged) != 1 || harn.logged[0].Code != logCode {
		t.Errorf("logged %v, want one error with code %q", harn.logged, logCode)
	}

	for _, leak := range []string{errDB.Error(), errEntro.Error(), "INSERT", "SELECT"} {
		if strings.Contains(body, leak) {
			t.Errorf("failure body leaks %q: %s", leak, body)
		}
	}

	return got
}

func storedRow(mutate func(*store.Invitation)) store.Invitation {
	row := store.Invitation{
		ID: invID, Type: typeCustom, Label: "November workshop", NumInvites: 5, Uses: 2,
		ExpiresAt: fixedNow().Unix() + 3600, RevokedAt: nil, CreatedBy: nil, CreatedAt: fixedNow().Unix() - 100,
	}

	if mutate != nil {
		mutate(&row)
	}

	return row
}

type storeFailure struct {
	name string
	err  error
	// status and wireCode are the response; logCode is what is logged.
	status   int
	wireCode string
	logCode  string
}

func storeFailures(failed, rejected string) []storeFailure {
	return []storeFailure{
		{
			"database unavailable",
			apierr.Wrap(errDB, apierr.Unavailable, failed, "invitations are temporarily unavailable"),
			http.StatusServiceUnavailable, failed, failed,
		},
		{
			"schema rejects it",
			apierr.Wrap(errDB, apierr.Internal, rejected, "internal error"),
			http.StatusInternalServerError, codeInternal, rejected,
		},
		{"unclassified error", errDB, http.StatusInternalServerError, codeInternal, codeInternal},
	}
}

// fakeApprovals is the approvals the routes ask. By default it holds an approved approval of whatever is asked, so
// a test of a route's own behaviour is not about approvals; a test of the gate programs it.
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

// approvalID is the approval the routes find approved, and newApprovalID the one a request that finds none makes.
const (
	approvalID    = "01890000-0000-7000-8000-0000000000ee"
	newApprovalID = "01890000-0000-7000-8000-0000000000ef"
)
