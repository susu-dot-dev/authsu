package stepup_test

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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	"github.com/susu-dot-dev/authsu/internal/stepup"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// *store.Store is what runs in production, so it must satisfy the interface the routes are written against.
var _ stepup.Store = (*store.Store)(nil)

var (
	errDB      = errors.New("UPDATE approvals: database is on fire")
	errEntropy = errors.New("the entropy source is broken")
)

const (
	testSecret = "approval-secret-0123456789ABCDEFGHIJKLM"
	testRPID   = "example.com"
	testUI     = "https://example.com"
	testAPI    = "https://auth.example.com"

	adminA  = "00000000-0000-7000-8000-00000000000a"
	adminB  = "00000000-0000-7000-8000-00000000000b"
	memberM = "00000000-0000-7000-8000-00000000000c"

	// approval1 and approval2 are approvals of adminA, approvalB one of adminB, and nobody one no account has.
	approval1 = "00000000-0000-7000-8000-0000000000a1"
	approval2 = "00000000-0000-7000-8000-0000000000a2"
	approvalB = "00000000-0000-7000-8000-0000000000b1"
	nobody    = "00000000-0000-7000-8000-0000000000ee"

	// requesterKey is the id of the API key that asked for every approval of the fixture.
	requesterKey = "00000000-0000-7000-8000-0000000000f1"

	roleMember = "member"
	roleAdmin  = auth.RoleAdmin

	jsonType     = "application/json"
	cacheNoStore = "no-store"

	itemPrefix = "/api/approval/"
	itemRoute  = "/api/approval/{id}"
	beginRoute = "/api/approval/{id}/begin"

	storedDetails = `{"action":"revoke a user","user":"someone"}`

	// levelAndTarget is what every seeded approval shows of the standing it needs and what it acts on.
	levelAndTarget = `"level":"platform_admin","target":{"kind":"platform"},`

	// adminScope is the scope list of a credential that holds every administrator scope.
	adminScope = `["default:admin"]`
)

const (
	flagUP byte = 1 << 0
	flagUV byte = 1 << 2
	flagBE byte = 1 << 3
	flagBS byte = 1 << 4
	flagAT byte = 1 << 6
	flagED byte = 1 << 7
)

// Names of the methods of fakeStore, for its call log and its programmed failures.
const (
	methodGet     = "GetApproval"
	methodLookup  = "CredentialByID"
	methodApprove = "ApproveApproval"
	methodReject  = "RejectApproval"
)

func unavailableErr(code string) *apierr.Error {
	return apierr.New(apierr.Unavailable, code, "approvals are temporarily unavailable").WithCause(errDB)
}

func internalErr(code string) *apierr.Error {
	return apierr.New(apierr.Internal, code, "internal error").WithCause(errDB)
}

// storeCall is one call to the fake store, with what it was given.
type storeCall struct {
	method  string
	userID  string
	id      string
	now     time.Time
	approve store.Approve
	audit   store.Audit
}

// ownedApproval is an approval as the fake holds it, for GetApproval to answer with.
type ownedApproval struct {
	owner string
	row   store.Approval
}

// fakeStore answers the approval store's interface with what a test programmed, and records every call. It models
// only the store's outcome contract (an approval that is not the caller's, expired or unknown is not found, an
// approved one is decided) and judges no proof: whether the real write refuses an approval, and why, is the SQL's
// and is proved against SQLite in internal/store and end to end in e2e. What it lets these tests prove is the
// handler's own work: what it asks the store, what it sends back, and how it maps each outcome the store reports.
type fakeStore struct {
	mu          sync.Mutex
	rows        map[string]*ownedApproval
	credentials map[string]store.Credential
	// failures is the error a method answers with instead of its result.
	failures map[string]error
	calls    []storeCall
}

// GetApproval answers with the row of this id if its owner is the caller and it has not expired, which is the
// contract the handler relies on: a row that is not the caller's is store.ErrNotFound.
func (f *fakeStore) GetApproval(_ context.Context, userID string, id input.ID, now time.Time) (store.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(storeCall{method: methodGet, userID: userID, id: id.String(), now: now})

	failure := f.failures[methodGet]
	if failure != nil {
		return store.Approval{}, failure
	}

	held, found := f.visible(userID, id.String(), now)
	if !found {
		return store.Approval{}, store.ErrNotFound
	}

	return held.row, nil
}

// CredentialByID answers with the programmed passkey of this credential id.
func (f *fakeStore) CredentialByID(_ context.Context, id []byte) (store.Credential, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(storeCall{method: methodLookup})

	failure := f.failures[methodLookup]
	if failure != nil {
		return store.Credential{}, false, failure
	}

	credential, ok := f.credentials[string(id)]

	return credential, ok, nil
}

// ApproveApproval answers with the programmed failure; otherwise with store.ErrNotFound for an approval that is not
// visible to the caller, store.ErrApprovalDecided for one already approved, and the approval as approved at the time
// it was given. It does not judge the proof: whether the write refuses a replayed challenge, a passkey that is not the
// owner's, a changed request or a demoted administrator is the SQL's, proved in internal/store and in e2e.
func (f *fakeStore) ApproveApproval(_ context.Context, in store.Approve) (store.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(storeCall{method: methodApprove, approve: in})

	failure := f.failures[methodApprove]
	if failure != nil {
		return store.Approval{}, failure
	}

	held, found := f.visible(in.UserID, in.ID.String(), in.At)
	if !found {
		return store.Approval{}, store.ErrNotFound
	}

	if held.row.ApprovedAt != nil {
		return store.Approval{}, store.ErrApprovalDecided
	}

	at := in.At.Unix()
	held.row.ApprovedAt = &at
	held.row.ExpiresAt = in.At.Add(store.ApprovalValidFor).Unix()
	held.row.ApproverIP = in.Audit.Client.IP()
	held.row.ApproverUserAgent = in.Audit.Client.UserAgent()

	return held.row, nil
}

// RejectApproval answers with the programmed failure; otherwise with store.ErrNotFound for an approval that is not
// visible to the caller, store.ErrApprovalDecided for one already approved, and nil after deleting a pending one.
func (f *fakeStore) RejectApproval(
	_ context.Context, userID string, id input.ID, now time.Time, audit store.Audit,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record(storeCall{method: methodReject, userID: userID, id: id.String(), now: now, audit: audit})

	failure := f.failures[methodReject]
	if failure != nil {
		return failure
	}

	held, found := f.visible(userID, id.String(), now)

	switch {
	case !found:
		return store.ErrNotFound
	case held.row.ApprovedAt != nil:
		return store.ErrApprovalDecided
	default:
		delete(f.rows, id.String())

		return nil
	}
}

// visible is the unexpired approval of owner, or false: the contract every store method gives for an approval that is
// not the caller's, unknown or expired.
func (f *fakeStore) visible(owner, id string, now time.Time) (*ownedApproval, bool) {
	held, ok := f.rows[id]
	if !ok || held.owner != owner || held.row.ExpiresAt <= now.Unix() {
		return nil, false
	}

	return held, true
}

func (f *fakeStore) record(call storeCall) {
	f.calls = append(f.calls, call)
}

func (f *fakeStore) called(method string) int {
	count := 0

	for _, call := range f.calls {
		if call.method == method {
			count++
		}
	}

	return count
}

// fakeCredentials is the credential store the boundary resolves tokens with.
type fakeCredentials struct {
	mu       sync.Mutex
	sessions map[string]store.ActiveSession
	keys     map[string]store.ActiveAPIKey
	// tokens are the OAuth access tokens, by hash, that are issued for authsu's own API.
	tokens map[string]store.ActiveOAuthAccess
}

func (f *fakeCredentials) ResolveSession(
	_ context.Context, token input.SessionToken, _ time.Time,
) (store.ActiveSession, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	row, found := f.sessions[string(token.Hash())]

	return row, found, nil
}

func (f *fakeCredentials) ResolveAPIKey(
	_ context.Context, token input.APIKeyToken, _ time.Time,
) (store.ActiveAPIKey, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	row, found := f.keys[string(token.Hash())]

	return row, found, nil
}

func (f *fakeCredentials) ResolveAPIAccessToken(
	_ context.Context, token input.AccessToken, _ []input.ResourceID, _ time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	row, found := f.tokens[string(token.Hash())]

	return row, found, nil
}

func (f *fakeCredentials) ResolveAccessToken(
	context.Context, input.AccessToken, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	return store.ActiveOAuthAccess{}, false, nil
}

// readerFunc is an io.Reader made of a function.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// sequence is a deterministic source of entropy whose reads all differ.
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

// passkey is a user's authenticator: a key pair and the ids the server stores for it.
type passkey struct {
	key    *ecdsa.PrivateKey
	rowID  string
	credID []byte
	handle []byte
	owner  string
}

func newPasskey(t *testing.T, owner, rowID string) passkey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	return passkey{
		key: key, rowID: rowID, credID: []byte("credential-of-" + owner), handle: []byte("handle-of-" + owner), owner: owner,
	}
}

func (p passkey) coseKey(t *testing.T) []byte {
	t.Helper()

	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}

	out, err := mode.Marshal(map[int64]any{
		1: 2, 3: -7, -1: 1, -2: p.key.X.FillBytes(make([]byte, 32)), -3: p.key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}

	return out
}

func (p passkey) stored(t *testing.T) store.Credential {
	t.Helper()

	return store.Credential{
		ID: p.rowID, UserID: p.owner, PublicKey: p.coseKey(t), Flags: flagUP | flagUV, UserHandle: p.handle,
		Role: roleAdmin,
	}
}

// rig is one deployment under test: the real boundary and the real approval routes over a fake store, a fake
// credential store and a clock the test controls.
type rig struct {
	t     *testing.T
	store *fakeStore
	creds *fakeCredentials
	env   map[string]string
	now   time.Time
	// entropy is what the routes make challenges from; signer is the separate source the rig's own sign-ins use.
	entropy io.Reader
	signer  *sequence
	signs   int
	// passkeys are the authenticators of adminA and adminB.
	passkeyA, passkeyB passkey

	mu      sync.Mutex
	logged  []*apierr.Error
	handler http.Handler
}

func newRig(t *testing.T) *rig {
	t.Helper()

	rg := &rig{
		t: t,
		store: &fakeStore{
			rows: map[string]*ownedApproval{}, credentials: map[string]store.Credential{},
			failures: map[string]error{},
		},
		creds: &fakeCredentials{
			sessions: map[string]store.ActiveSession{}, keys: map[string]store.ActiveAPIKey{},
			tokens: map[string]store.ActiveOAuthAccess{},
		},
		env: map[string]string{
			config.SecretHMAC: testSecret, config.VarAPIOrigin: testAPI, config.VarUIOrigin: testUI,
		},
		now:      time.Date(2030, time.March, 4, 5, 6, 7, 0, time.UTC),
		entropy:  &sequence{reads: 1 << 32},
		signer:   &sequence{reads: 0},
		passkeyA: newPasskey(t, adminA, "00000000-0000-7000-8000-0000000000c1"),
		passkeyB: newPasskey(t, adminB, "00000000-0000-7000-8000-0000000000c2"),
	}

	for _, key := range []passkey{rg.passkeyA, rg.passkeyB} {
		rg.store.credentials[string(key.credID)] = key.stored(t)
	}

	rg.seed(adminA, approval1, 1)
	rg.seed(adminA, approval2, 2)
	rg.seed(adminB, approvalB, 3)

	rg.handler = auth.Handler(stepup.Routes(rg.deps()), auth.Deps{
		Credentials: rg.creds,
		Resources:   audience.Select,
		Now:         func() time.Time { return rg.now },
		Getenv:      func(name string) string { return rg.env[name] },
		Log: func(_ httpapi.Request, failure *apierr.Error) {
			rg.mu.Lock()
			defer rg.mu.Unlock()

			rg.logged = append(rg.logged, failure)
		},
		StepUp: auth.StepUpDeps{Approvals: noApprovals{}, NewID: func() string { return "" }},
	})

	return rg
}

func (r *rig) deps() stepup.Deps {
	return stepup.Deps{
		Store:   r.store,
		Now:     func() time.Time { return r.now },
		Entropy: readerFunc(func(p []byte) (int, error) { return r.entropy.Read(p) }),
	}
}

// seed puts a pending approval of owner in the store, created at the rig's clock and bound to the hash of seed.
func (r *rig) seed(owner, id string, seed byte) {
	r.store.rows[id] = &ownedApproval{owner: owner, row: store.Approval{
		ID: id, UserID: owner, Route: "DELETE /api/user/{id}", RequestHash: bytes.Repeat([]byte{seed}, 32),
		Details: storedDetails, CreatedAt: r.now.Unix(), ExpiresAt: r.now.Add(store.ApprovalPendingTTL).Unix(),
		RequesterKind: store.KindAPIKey, RequesterSecretID: requesterKey, RequesterAgentID: "",
		RequesterIP: "203.0.113.7", RequesterUserAgent: "cli/1", RequesterCountry: "NL",
		Level: input.ApprovalLevelPlatformAdmin, TargetKind: input.ApprovalTargetPlatform, TargetID: "",
	}}
}

// edit changes the stored row of approval1.
func (r *rig) edit(change func(*store.Approval)) {
	change(&r.store.rows[approval1].row)
}

func (r *rig) config() config.Config {
	r.t.Helper()

	cfg, err := config.Load(func(name string) string { return r.env[name] })
	if err != nil {
		r.t.Fatalf("config: %v", err)
	}

	return cfg
}

// signID is an id for the rig's own sign-ins.
func (r *rig) signID() string {
	r.signs++

	return fmt.Sprintf("00000000-0000-7000-8000-%012x", 0x5000+r.signs)
}

// session is a signed-in session: its cookie and the id the boundary reports for it.
type session struct {
	cookie *http.Cookie
	id     string
}

// signIn issues a session for user with role, stores it as active and returns it.
func (r *rig) signIn(user, role string) session {
	r.t.Helper()

	issued, err := auth.IssueSession(r.signer, r.signID, r.now)
	if err != nil {
		r.t.Fatalf("IssueSession: %v", err)
	}

	r.creds.sessions[string(issued.Hash)] = store.ActiveSession{
		ID: issued.ID, UserID: user, Role: role, ExpiresAt: issued.ExpiresAt, OrgID: "",
	}

	return session{cookie: sessionCookie(issued.Token), id: issued.ID}
}

func sessionCookie(value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: auth.CookieName, Value: value}
}

// signInKey issues an API key for user and returns the Authorization header value.
func (r *rig) signInKey(user, role string) string {
	r.t.Helper()

	issued, err := auth.IssueUserAPIKey(r.signer, r.signID, r.now, time.Hour)
	if err != nil {
		r.t.Fatalf("IssueUserAPIKey: %v", err)
	}

	r.creds.keys[string(issued.Hash)] = store.ActiveAPIKey{
		ID: issued.ID, UserID: user, Role: role, ExpiresAt: issued.ExpiresAt, Scope: adminScope,
	}

	return "Bearer " + issued.Token
}

// signInAgentKey issues an API key held by an agent of user and returns the Authorization header value. The agent
// holds every scope, so only the route's refusal of agents can keep it out.
func (r *rig) signInAgentKey(user, role string) string {
	r.t.Helper()

	issued, err := auth.IssueAPIKey(r.signer, r.signID, r.now, time.Hour)
	if err != nil {
		r.t.Fatalf("IssueAPIKey: %v", err)
	}

	r.creds.keys[string(issued.Hash)] = store.ActiveAPIKey{
		ID: issued.ID, UserID: user, Role: role, ExpiresAt: issued.ExpiresAt, Scope: adminScope,
		AgentID: "00000000-0000-7000-8000-0000000000ab", AgentScopes: adminScope,
	}

	return "Bearer " + issued.Token
}

// signInOAuth issues an OAuth access token for authsu's own API, held by user directly or by an agent, and returns
// the Authorization header value.
func (r *rig) signInOAuth(user, role, agentID string) string {
	r.t.Helper()

	issued, err := auth.IssueAccessToken(r.signer, r.signID, r.now)
	if err != nil {
		r.t.Fatalf("IssueAccessToken: %v", err)
	}

	held := store.ActiveOAuthAccess{
		ID: issued.ID, UserID: user, Role: role, ExpiresAt: issued.ExpiresAt, Scope: "default:admin",
	}
	if agentID != "" {
		held.AgentID, held.AgentScopes = agentID, adminScope
	}

	r.creds.tokens[string(issued.Hash)] = held

	return "Bearer " + issued.Token
}

// request is one request to send.
type request struct {
	method, target, body string
	// contentType defaults to application/json; "-" sends none.
	contentType   string
	cookies       []*http.Cookie
	authorization string
}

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

	httpReq.Header.Set("User-Agent", "browser/9")

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, httpReq)

	return rec
}

// as sends method target with body as the session.
func (r *rig) as(who session, method, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serve(request{method: method, target: target, body: body, cookies: []*http.Cookie{who.cookie}})
}

func (r *rig) logs() []*apierr.Error {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]*apierr.Error(nil), r.logged...)
}

// untouched asserts that no request reached the store.
func (r *rig) untouched() {
	r.t.Helper()

	if len(r.store.calls) != 0 {
		r.t.Errorf("the request reached the store: %+v", r.store.calls)
	}
}

// unavailableBody is the exact body of a store failure of this code.
func unavailableBody(code string) string {
	return `{"error":{"code":"` + code + `","message":"approvals are temporarily unavailable"}}` + "\n"
}

const (
	bodyInternal     = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
	bodyUnauth       = `{"error":{"code":"unauthenticated","message":"not signed in"}}` + "\n"
	bodyNotFound     = `{"error":{"code":"approval_not_found","message":"no such approval"}}` + "\n"
	bodyDecided      = `{"error":{"code":"approval_decided","message":"the approval is already approved"}}` + "\n"
	bodyInvalidProof = `{"error":{"code":"invalid_approval_proof",` +
		`"message":"the passkey response does not approve this request"}}` + "\n"
	bodyNotAdmin     = `{"error":{"code":"forbidden","message":"administrator access is required"}}` + "\n"
	bodyOAuthRefused = `{"error":{"code":"oauth_not_accepted",` +
		`"message":"an OAuth access token may not be used here"}}` + "\n"
	bodyNeedsSession  = `{"error":{"code":"forbidden","message":"a signed-in session is required"}}` + "\n"
	bodyNotConfigured = `{"error":{"code":"not_configured","message":"the service is not configured"}}` + "\n"
	bodyInvalidID     = `{"error":{"code":"invalid_id","message":` +
		`"id must be a lower-case UUID such as 01234567-89ab-cdef-0123-456789abcdef"}}` + "\n"
)

// wantFailure asserts the status and exact body of a failure, and that it was logged once under code.
func wantFailure(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, body, code string) {
	t.Helper()

	if rec.Code != status || rec.Body.String() != body {
		t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), status, body)
	}

	if got := rec.Header().Get("Cache-Control"); got != cacheNoStore {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	if len(rec.Result().Cookies()) != 0 {
		t.Errorf("a failure set cookies: %v", rec.Result().Cookies())
	}

	logged := r.logs()
	if len(logged) != 1 || logged[0].Code != code {
		t.Errorf("logged %v, want one %q", logged, code)
	}
}

// wantCode asserts a failure's status and the code in its body, for a table whose messages are not what it pins.
func wantCode(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()

	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}

	err := json.Unmarshal(rec.Body.Bytes(), &body)
	if err != nil {
		t.Fatalf("the failure's body %q is not the error envelope: %v", rec.Body.String(), err)
	}

	if rec.Code != status || body.Error.Code != code || body.Error.Message == "" {
		t.Errorf("response = %d %q, want %d with code %q and a message", rec.Code, rec.Body.String(), status, code)
	}

	if logged := r.logs(); len(logged) != 1 || logged[0].Code != code {
		t.Errorf("logged %v, want one %q", logged, code)
	}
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

func mustJSON(value any) string {
	out, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}

	return string(out)
}

// jsonBody is a JSON object a test edits by dotted path.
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

// options is what begin answers.
type options struct {
	PublicKey struct {
		Challenge        string   `json:"challenge"`
		RPID             string   `json:"rpId"`
		Timeout          int64    `json:"timeout"`
		UserVerification string   `json:"userVerification"`
		AllowCredentials []string `json:"allowCredentials"`
	} `json:"publicKey"`
}

// begin runs the begin step for id as who and returns its options.
func (r *rig) begin(who session, id string) options {
	r.t.Helper()

	rec := r.as(who, http.MethodPost, itemPrefix+id+"/begin", "{}")
	if rec.Code != http.StatusOK {
		r.t.Fatalf("begin = %d %s, want 200", rec.Code, rec.Body)
	}

	var out options

	err := json.Unmarshal(rec.Body.Bytes(), &out)
	if err != nil {
		r.t.Fatalf("begin body: %v", err)
	}

	return out
}

// authenticator makes an assertion, and can be made to misbehave.
type authenticator struct {
	passkey passkey
	rpID    string
	origin  string
	// flags default to UP | UV.
	flags byte
	// credID and handle default to the passkey's own.
	credID []byte
	handle []byte
	// clientDataType defaults to webauthn.get.
	clientDataType string
	// challenge is what the assertion echoes.
	challenge []byte
	// key signs the assertion; it defaults to the passkey's.
	key *ecdsa.PrivateKey
	// trailing is appended to the 37-byte authenticator data.
	trailing []byte
}

func (r *rig) authenticator(key passkey) authenticator {
	return authenticator{
		passkey: key, rpID: testRPID, origin: testUI, flags: flagUP | flagUV, credID: key.credID, handle: key.handle,
		clientDataType: "webauthn.get", challenge: nil, key: key.key, trailing: nil,
	}
}

// respond is the PATCH body that approves, answering the challenge of opts.
func (a authenticator) respond(t *testing.T, challenge []byte) jsonBody {
	t.Helper()

	client := []byte(mustJSON(map[string]any{
		"type": a.clientDataType, "challenge": b64(challenge), "origin": a.origin, "crossOrigin": false,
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
		"approved": true,
		"credential": jsonBody{
			"id": id, "rawId": id, "type": "public-key",
			"response": jsonBody{
				"clientDataJSON": b64(client), "authenticatorData": b64(authData), "signature": b64(signature),
				"userHandle": b64(a.handle),
			},
			"clientExtensionResults": jsonBody{},
		},
	}
}

// ceremony runs begin for approval1 as who and returns the body of the approval the authenticator would send.
func (r *rig) ceremony(who session, key passkey) jsonBody {
	r.t.Helper()

	return r.authenticator(key).respond(r.t, unb64(r.t, r.begin(who, approval1).PublicKey.Challenge))
}

// patch sends body as a PATCH of id.
func (r *rig) patch(who session, id string, body any) *httptest.ResponseRecorder {
	r.t.Helper()

	text, isText := body.(string)
	if !isText {
		text = mustJSON(body)
	}

	return r.as(who, http.MethodPatch, itemPrefix+id, text)
}

// forge makes a challenge with key for approval id as who, bound to the hash of seed, expiring at expires.
func (r *rig) forge(key []byte, who session, user, id string, seed byte, expires time.Time) []byte {
	r.t.Helper()

	hash, err := input.ParseRequestHash(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		r.t.Fatal(err)
	}

	made, _, err := challenge.Create(key, &sequence{reads: 7}, expires, forgedData(who, user, id, hash)...)
	if err != nil {
		r.t.Fatal(err)
	}

	return made
}

// forgedData is the data the routes bind a challenge to, written out again so a change there is a change here.
func forgedData(who session, user, id string, hash input.RequestHash) [][]byte {
	return [][]byte{[]byte("authsu/approve"), []byte(user), []byte(who.id), []byte(id), hash.Bytes()}
}

// wantHeaders asserts the media type of a JSON answer and that it may not be cached.
func wantHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()

	if got := rec.Header().Get("Content-Type"); got != jsonType {
		t.Errorf("Content-Type = %q, want %q", got, jsonType)
	}

	if got := rec.Header().Get("Cache-Control"); got != cacheNoStore {
		t.Errorf("Cache-Control = %q, want %s", got, cacheNoStore)
	}
}

// wantOneCall asserts that the request made exactly one store call, of this method, as the caller.
func wantOneCall(t *testing.T, rg *rig, method string, user, id string) storeCall {
	t.Helper()

	if len(rg.store.calls) != 1 {
		t.Fatalf("store calls = %+v, want exactly one %s", rg.store.calls, method)
	}

	call := rg.store.calls[0]
	if call.method != method || call.userID != user || call.id != id || !call.now.Equal(rg.now) {
		t.Errorf("call = %+v, want %s of %s as %s at the clock", call, method, id, user)
	}

	return call
}

// wantAudit asserts the audit event of a decision: its type, the caller's history and session, and what the
// connection showed.
func wantAudit(t *testing.T, audit store.Audit, kind string, who session) {
	t.Helper()

	got := [6]string{
		audit.Type, audit.UserID, audit.CredentialKind, audit.SecretID, audit.Client.IP(), audit.Client.UserAgent(),
	}
	want := [6]string{kind, adminA, auth.KindSession, who.id, "192.0.2.1:1234", "browser/9"}

	if got != want {
		t.Errorf("audit = %v, want %v: the caller's session and what the connection showed", got, want)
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
