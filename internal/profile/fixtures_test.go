package profile_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/profile"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

var _ profile.Store = (*store.Store)(nil)

const (
	testUserID = "01890000-0000-7000-8000-000000000001"
	testOrgID  = "01890000-0000-7000-8000-000000000002"
	roleMember = "member"
)

func noLog(httpapi.Request, *apierr.Error) {}

type fakeStore struct {
	prof      store.Profile
	found     bool
	getErr    error
	updateErr error
	lastPatch store.ProfilePatch
}

func (f *fakeStore) GetProfile(_ context.Context, _ string) (store.Profile, bool, error) {
	if f.getErr != nil {
		return store.Profile{}, false, f.getErr
	}

	return f.prof, f.found, nil
}

func (f *fakeStore) UpdateProfile(
	_ context.Context, _ string, patch store.ProfilePatch, _ time.Time, _ store.Audit,
) (store.Profile, error) {
	f.lastPatch = patch
	if f.updateErr != nil {
		return store.Profile{}, f.updateErr
	}

	out := f.prof

	if patch.Name != nil {
		out.Name = patch.Name.String()
	}

	switch patch.Picture.State() {
	case input.PatchSet:
		out.Picture = patch.Picture.Value()
	case input.PatchNull:
		out.Picture = ""
	case input.PatchAbsent:
	}

	f.prof = out

	return out, nil
}

type fakeCreds struct {
	token  string
	keys   map[string]store.ActiveAPIKey
	grants map[string]store.ActiveOAuthAccess
}

func (c *fakeCreds) ResolveSession(
	_ context.Context, token input.SessionToken, _ time.Time,
) (store.ActiveSession, bool, error) {
	if token.String() == c.token {
		return store.ActiveSession{ID: "sec-1", UserID: testUserID, Role: roleMember}, true, nil
	}

	return store.ActiveSession{}, false, nil
}

func (c *fakeCreds) ResolveAPIKey(
	_ context.Context, token input.APIKeyToken, _ time.Time,
) (store.ActiveAPIKey, bool, error) {
	row, found := c.keys[string(token.Hash())]

	return row, found, nil
}

func (c *fakeCreds) ResolveAPIAccessToken(
	_ context.Context, token input.AccessToken, _ []input.ResourceID, _ time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	row, found := c.grants[token.String()]

	return row, found, nil
}

func (c *fakeCreds) ResolveAccessToken(
	_ context.Context, _ input.AccessToken, _ time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	return store.ActiveOAuthAccess{}, false, nil
}

type fakeApprovals struct{}

func (fakeApprovals) MatchApproval(
	_ context.Context, _ string, _ input.RequestHash, _ time.Time,
) (store.ApprovalMatch, bool, error) {
	return store.ApprovalMatch{}, false, nil
}

func (fakeApprovals) RedeemApproval(_ context.Context, _ store.Redeem) (bool, error) {
	return false, nil
}

func (fakeApprovals) CreateApproval(_ context.Context, _ store.NewApproval) error {
	return nil
}

// notifications records what the handlers told the notifier, in order.
type notifications struct{ told []syncout.Subject }

func (n *notifications) notify(_ context.Context, subjects ...syncout.Subject) {
	n.told = append(n.told, subjects...)
}

func ignoreNotice(context.Context, ...syncout.Subject) {}

// wantNotified checks that only an update the store accepted told the notifier, and of the caller alone.
func (r *rig) wantNotified(t *testing.T, updated bool) {
	t.Helper()

	var want []syncout.Subject
	if updated {
		want = []syncout.Subject{syncout.User(testUserID)}
	}

	if !slices.Equal(r.notified.told, want) {
		t.Errorf("notified %v, want %v", r.notified.told, want)
	}
}

type rig struct {
	notified *notifications
	store    *fakeStore
	creds    *fakeCreds
	env      map[string]string
	handler  http.Handler
	cookie   string
	now      time.Time
	entropy  io.Reader
	newID    func() string
}

func newRig(t *testing.T) *rig {
	t.Helper()

	now := time.Unix(1_700_000_000, 0).UTC()
	entropy := bytes.NewReader(bytes.Repeat([]byte{0x42}, 256))

	var idCounter int

	newID := func() string {
		idCounter++

		return fmt.Sprintf("01890000-0000-7000-8000-%012d", idCounter)
	}

	issued, err := auth.IssueSession(entropy, newID, now)
	if err != nil {
		t.Fatal(err)
	}

	creds := &fakeCreds{
		token:  issued.Token,
		keys:   map[string]store.ActiveAPIKey{},
		grants: map[string]store.ActiveOAuthAccess{},
	}
	st := &fakeStore{
		found: true,
		prof: store.Profile{
			ID: testUserID, OrgID: testOrgID, Role: roleMember, Name: "Ada", Email: "ada@example.com",
		},
	}
	env := map[string]string{
		config.SecretHMAC:   "profile-test-secret-0123456789ABCDEFGHIJKLMNOP",
		config.VarAPIOrigin: "https://auth.example.com",
		config.VarUIOrigin:  "https://example.com",
	}

	notified := &notifications{}
	deps := profile.Deps{Store: st, Now: func() time.Time { return now }, Notify: notified.notify}

	h := auth.Handler(profile.Routes(deps), auth.Deps{
		Credentials: creds,
		Resources:   audience.Select,
		Now:         func() time.Time { return now },
		Getenv:      func(k string) string { return env[k] },
		Log:         noLog,
		StepUp:      auth.StepUpDeps{Approvals: fakeApprovals{}, NewID: newID},
	})

	return &rig{
		notified: notified, store: st, creds: creds, env: env,
		handler: h, cookie: issued.Token, now: now, entropy: entropy, newID: newID,
	}
}

func (r *rig) apiKey(t *testing.T, agentID string, keyScopes, agentScopes scope.List) string {
	t.Helper()

	issued, err := auth.IssueAPIKey(r.entropy, r.newID, r.now, time.Hour)
	if err != nil {
		t.Fatalf("IssueAPIKey: %v", err)
	}

	r.creds.keys[string(issued.Hash)] = store.ActiveAPIKey{
		ID: issued.ID, UserID: testUserID, Role: roleMember, ExpiresAt: issued.ExpiresAt,
		AgentID: agentID, AgentScopes: agentScopes.JSON(), Scope: keyScopes.JSON(),
	}

	return "Bearer " + issued.Token
}

func (r *rig) oauthToken(t *testing.T, scopes string) string {
	t.Helper()

	issued, err := auth.IssueAccessToken(r.entropy, r.newID, r.now)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}

	r.creds.grants[issued.Token] = store.ActiveOAuthAccess{
		ID: issued.ID, UserID: testUserID, Role: roleMember, ExpiresAt: issued.ExpiresAt, Scope: scopes,
	}

	return "Bearer " + issued.Token
}

// agentOAuthToken is an OAuth token an agent holds.
func (r *rig) agentOAuthToken(t *testing.T, scopes, agentID string) string {
	t.Helper()

	issued, err := auth.IssueAccessToken(r.entropy, r.newID, r.now)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}

	r.creds.grants[issued.Token] = store.ActiveOAuthAccess{
		ID: issued.ID, UserID: testUserID, Role: roleMember, ExpiresAt: issued.ExpiresAt, Scope: scopes,
		AgentID: agentID, AgentScopes: scope.List{scopes}.JSON(),
	}

	return "Bearer " + issued.Token
}

func (r *rig) doBearer(
	t *testing.T, method, path string, body io.Reader, contentType, bearer string,
) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), method, path, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	if bearer != "" {
		req.Header.Set("Authorization", bearer)
	}

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)

	return rec
}

func (r *rig) do(
	t *testing.T, method, path string, body io.Reader, contentType string, authed bool,
) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), method, path, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	if authed {
		req.AddCookie(&http.Cookie{
			Name:     auth.CookieName,
			Value:    r.cookie,
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
	}

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)

	return rec
}
