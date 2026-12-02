package session_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/session"
	"github.com/susu-dot-dev/authsu/internal/store"
)

var (
	_ session.Store         = (*store.Store)(nil)
	_ auth.CredentialReader = (*store.Store)(nil)
)

var (
	errDB    = errors.New("UPDATE secrets: database is on fire")
	errPlain = errors.New("an error the store forgot to classify")
)

const (
	userID      = "00000000-0000-7000-8000-000000000002"
	otherUserID = "00000000-0000-7000-8000-0000000000ff"
	jsonType    = "application/json"

	unavailableText = "sessions are temporarily unavailable"

	roleAdmin  = "admin"
	roleMember = "member"
)

const (
	bodyUnauthenticated = `{"error":{"code":"unauthenticated","message":"not signed in"}}` + "\n"
	bodyVerifyFailed    = `{"error":{"code":"session_verify_failed",` +
		`"message":"sessions are temporarily unavailable"}}` + "\n"
	bodyLogoutFailed = `{"error":{"code":"session_logout_failed",` +
		`"message":"sessions are temporarily unavailable"}}` + "\n"
	bodyInternal = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
)

type revokeCall struct {
	userID string
	id     string
	now    time.Time
	audit  store.Audit
}

// withoutAudit is the call as the contract of the revocation itself, so a test of
// who is revoked need not repeat the event, which TestLogoutRecordsItsEvent pins.
func (c revokeCall) withoutAudit() revokeCall {
	c.audit = store.Audit{}

	return c
}

// withoutAudits maps withoutAudit over calls.
func withoutAudits(calls []revokeCall) []revokeCall {
	out := make([]revokeCall, len(calls))
	for i, call := range calls {
		out[i] = call.withoutAudit()
	}

	return out
}

type fakeStore struct {
	pictureDenied bool
	pictureURL    string
	picture       []byte
	revoked       bool
	// err, when set, is returned by RevokeSecret.
	err error
	// onRevoked runs when a revocation took effect, so the rest of the
	onRevoked func(id string)

	calls []revokeCall
}

func (f *fakeStore) RevokeSecret(
	_ context.Context, userID, id string, now time.Time, audit store.Audit,
) (bool, error) {
	f.calls = append(f.calls, revokeCall{userID: userID, id: id, now: now, audit: audit})

	if f.err != nil {
		return false, f.err
	}

	if f.revoked && f.onRevoked != nil {
		f.onRevoked(id)
	}

	return f.revoked, nil
}

type resolveCall struct {
	kind string
	hash string
	now  time.Time
}

type held struct {
	session store.ActiveSession
	key     store.ActiveAPIKey
	kind    string
}

func (h held) id() string {
	if h.kind == auth.KindSession {
		return h.session.ID
	}

	return h.key.ID
}

type fakeCredentials struct {
	rows  map[string]held
	err   error
	calls []resolveCall
}

func (f *fakeCredentials) ResolveSession(
	_ context.Context, token input.SessionToken, now time.Time,
) (store.ActiveSession, bool, error) {
	f.calls = append(f.calls, resolveCall{kind: auth.KindSession, hash: string(token.Hash()), now: now})

	if f.err != nil {
		return store.ActiveSession{}, false, f.err
	}

	row, ok := f.rows[string(token.Hash())]
	if !ok || row.kind != auth.KindSession {
		return store.ActiveSession{}, false, nil
	}

	return row.session, true, nil
}

func (f *fakeCredentials) ResolveAPIKey(
	_ context.Context, token input.APIKeyToken, now time.Time,
) (store.ActiveAPIKey, bool, error) {
	f.calls = append(f.calls, resolveCall{kind: auth.KindAPIKey, hash: string(token.Hash()), now: now})

	if f.err != nil {
		return store.ActiveAPIKey{}, false, f.err
	}

	row, ok := f.rows[string(token.Hash())]
	if !ok || row.kind != auth.KindAPIKey {
		return store.ActiveAPIKey{}, false, nil
	}

	return row.key, true, nil
}

func (f *fakeCredentials) ResolveAPIAccessToken(
	_ context.Context, token input.AccessToken, _ input.ResourceID, now time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	f.calls = append(f.calls, resolveCall{kind: auth.KindOAuthAccess, hash: string(token.Hash()), now: now})

	return store.ActiveOAuthAccess{}, false, f.err
}

func (f *fakeCredentials) ResolveAccessToken(
	_ context.Context, token input.AccessToken, now time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	f.calls = append(f.calls, resolveCall{kind: auth.KindOAuthAccess, hash: string(token.Hash()), now: now})

	return store.ActiveOAuthAccess{}, false, f.err
}

func (f *fakeCredentials) forget(id string) {
	for hash, row := range f.rows {
		if row.id() == id {
			delete(f.rows, hash)
		}
	}
}

type rig struct {
	env   map[string]string
	t     *testing.T
	store *fakeStore
	creds *fakeCredentials

	authNow, logoutNow time.Time

	entropy io.Reader
	// ids counts the ids the rig has handed out.
	ids int

	logged []*apierr.Error

	org string
}

const rigOrg = "00000000-0000-7000-8000-0000000000b1"

func newRig(t *testing.T) *rig {
	t.Helper()

	creds := &fakeCredentials{rows: map[string]held{}, err: nil, calls: nil}

	return &rig{
		t: t,
		store: &fakeStore{
			revoked: true, err: nil, calls: nil,
			onRevoked: creds.forget,
		},
		creds:     creds,
		authNow:   time.Now(),
		logoutNow: time.Date(2026, time.November, 17, 12, 30, 45, 987654321, time.UTC),
		entropy:   counterEntropy(),
		ids:       0,
		logged:    nil,
		org:       rigOrg,
	}
}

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

func (r *rig) newID() string {
	r.ids++

	return fmt.Sprintf("00000000-0000-7000-8000-%012d", r.ids)
}

func (r *rig) routes() []auth.Route {
	return session.Routes(session.Deps{Store: r.store, NewPictureID: uuid.NewV4,
		Now: func() time.Time { return r.logoutNow }})
}

func (r *rig) handler() http.Handler {
	return auth.Handler(r.routes(), auth.Deps{
		Credentials: r.creds,
		Resources:   audience.Select,
		Now:         func() time.Time { return r.authNow },
		Getenv:      func(key string) string { return r.env[key] },
		Log:         func(_ httpapi.Request, failure *apierr.Error) { r.logged = append(r.logged, failure) },
	})
}

type request struct {
	method, target string
	// contentType defaults to application/json; "-" sends none.
	contentType string
	cookies     []*http.Cookie
	// authorization values are sent as Authorization headers.
	authorization []string
	body          string
	// headers are sent as they are, and remote is the connection's address.
	headers map[string]string
	remote  string
	// edge is what Cloudflare reported of the connection.
	edge map[string]string
}

func (r *rig) serve(req request) *httptest.ResponseRecorder {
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

	for _, value := range req.authorization {
		httpReq.Header.Add("Authorization", value)
	}

	for name, value := range req.headers {
		httpReq.Header.Set(name, value)
	}

	if req.remote != "" {
		httpReq.RemoteAddr = req.remote
	}

	if req.edge != nil {
		httpReq = httpReq.WithContext(httpapi.WithEdge(httpReq.Context(), req.edge))
	}

	rec := httptest.NewRecorder()
	r.handler().ServeHTTP(rec, httpReq)

	return rec
}

func requestCookie(name, value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: name, Value: value}
}

func bearer(token string) string { return "Bearer " + token }

func (r *rig) activeSession(owner, role string, expiresAt time.Time) (*http.Cookie, string) {
	r.t.Helper()

	issued, err := auth.IssueSession(r.entropy, r.newID, r.authNow)
	if err != nil {
		r.t.Fatalf("IssueSession: %v", err)
	}

	r.creds.rows[string(issued.Hash)] = held{
		kind: auth.KindSession,
		session: store.ActiveSession{
			ID: issued.ID, UserID: owner, Role: role, ExpiresAt: expiresAt, OrgID: r.org,
		},
		key: store.ActiveAPIKey{},
	}

	return requestCookie(auth.CookieName, issued.Token), issued.ID
}

func (r *rig) liveKey(role, agentID string, expiresAt time.Time) (string, string) {
	r.t.Helper()

	issued, err := auth.IssueAPIKey(r.entropy, r.newID, r.authNow, auth.AgentKeyLifetime)
	if err != nil {
		r.t.Fatalf("IssueAPIKey: %v", err)
	}

	r.creds.rows[string(issued.Hash)] = held{
		kind:    auth.KindAPIKey,
		session: store.ActiveSession{},
		key: store.ActiveAPIKey{
			ID: issued.ID, UserID: userID, Role: role, ExpiresAt: expiresAt,
			AgentID: agentID, AgentScopes: "", Scope: `["default:session"]`, OrgID: r.org,
		},
	}

	return issued.Token, issued.ID
}

func tokenHash(token string) string {
	hash := secret.Hash(token)

	return string(hash[:])
}

func (f *fakeStore) ReadPicture(_ context.Context, id input.ID) ([]byte, error) {
	if !strings.HasSuffix(f.pictureURL, "/"+id.String()) {
		return nil, store.ErrNotFound
	}
	return f.picture, nil
}
func (f *fakeStore) SavePicture(
	_ context.Context, _, _ string, _ time.Time, _, url string, picture input.Picture,
) (bool, error) {
	if f.err != nil || f.pictureDenied {
		return false, f.err
	}
	f.pictureURL, f.picture = url, picture.Bytes()
	return true, nil
}
func (f *fakeStore) ClearPicture(context.Context, string, string, time.Time) (bool, error) {
	if f.pictureDenied || f.err != nil {
		return false, f.err
	}
	f.pictureURL = ""
	f.picture = nil
	return true, nil
}
