package pictures_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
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
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/pictures"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

var (
	_ pictures.Store = (*store.Store)(nil)

	errR2Down = errors.New("r2 down")

	// errNotAnImage is how the Images service refuses a non-image: a rejection
	// carrying the code the service gives, which the code under test must turn
	// into a client error.
	errNotAnImage error = &media.ImageRejectionError{Code: media.ServiceNotAnImage, Cause: errNotAnImageMessage}

	errNotAnImageMessage = errors.New("not an image")
)

const (
	testUserID = "01890000-0000-7000-8000-000000000001"
	testOrgID  = "01890000-0000-7000-8000-000000000002"
	testToken  = "0123456789abcdef0123456789abcdef"
	otherToken = "fedcba9876543210fedcba9876543210"
	testWebP   = "RIFF\x10\x00\x00\x00WEBPVP8 \x04\x00\x00\x00\x00\x00\x00\x00"
	roleMember = "member"
)

func makeTestPNG(t *testing.T) []byte {
	t.Helper()

	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})

	var buf bytes.Buffer

	err := png.Encode(&buf, img)
	if err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func noLog(httpapi.Request, *apierr.Error) {}

// fakeStore is an in-memory library for one account, keeping what the real one is trusted to decide (ownership and
// use) as a flag the test sets, so a handler is tested against each outcome.
type fakeStore struct {
	pictures   []store.Picture
	listErr    error
	getErr     error
	createErr  error
	deleteErr  error
	lastOwner  string
	lastCursor input.Cursor
	lastLimit  input.PageLimit
	lastNew    store.NewPicture
	lastAudit  store.Audit
	deletedID  string
}

func (f *fakeStore) ListPictures(
	_ context.Context, owner string, cursor input.Cursor, limit input.PageLimit,
) (store.PicturePage, error) {
	f.lastOwner, f.lastCursor, f.lastLimit = owner, cursor, limit
	if f.listErr != nil {
		return store.PicturePage{}, f.listErr
	}

	next := ""
	if len(f.pictures) > 0 && limit.Int() == len(f.pictures) {
		next = f.pictures[len(f.pictures)-1].ID
	}

	return store.PicturePage{Pictures: slices.Clone(f.pictures), Next: next}, nil
}

func (f *fakeStore) GetPicture(_ context.Context, owner string, id input.ID) (store.Picture, error) {
	f.lastOwner = owner
	if f.getErr != nil {
		return store.Picture{}, f.getErr
	}

	for _, picture := range f.pictures {
		if picture.ID == id.String() {
			return picture, nil
		}
	}

	return store.Picture{}, store.ErrPictureNotFound
}

func (f *fakeStore) CreatePicture(_ context.Context, picture store.NewPicture) (store.Picture, error) {
	f.lastNew, f.lastAudit = picture, picture.Audit
	if f.createErr != nil {
		return store.Picture{}, f.createErr
	}

	stored := store.Picture{ID: picture.ID, Token: picture.Token, CreatedAt: picture.CreatedAt.Unix()}
	f.pictures = append(f.pictures, stored)

	return stored, nil
}

func (f *fakeStore) DeletePicture(
	_ context.Context, owner string, id input.ID, _ time.Time, audit store.Audit,
) (store.Picture, error) {
	f.lastOwner, f.lastAudit, f.deletedID = owner, audit, id.String()
	if f.deleteErr != nil {
		return store.Picture{}, f.deleteErr
	}

	for i, picture := range f.pictures {
		if picture.ID == id.String() {
			if picture.InUse > 0 {
				return store.Picture{}, store.ErrPictureInUse
			}

			f.pictures = slices.Delete(f.pictures, i, i+1)

			return picture, nil
		}
	}

	return store.Picture{}, store.ErrPictureNotFound
}

type fakeBlobs struct {
	items   map[string]media.Object
	getErr  error
	putErr  error
	delErr  error
	deleted []string
	// gets and heads count the reads, so a HEAD can be seen to read no body.
	gets  int
	heads int
}

func (f *fakeBlobs) Head(_ context.Context, key string) (media.Object, bool, error) {
	f.heads++

	if f.getErr != nil {
		return media.Object{}, false, f.getErr
	}

	obj, ok := f.items[key]
	obj.Body = nil

	return obj, ok, nil
}

func (f *fakeBlobs) Get(_ context.Context, key string) (media.Object, bool, error) {
	f.gets++

	if f.getErr != nil {
		return media.Object{}, false, f.getErr
	}

	obj, ok := f.items[key]

	return obj, ok, nil
}

func (f *fakeBlobs) Put(_ context.Context, key string, data []byte, ct, _ string) error {
	if f.putErr != nil {
		return f.putErr
	}

	if f.items == nil {
		f.items = map[string]media.Object{}
	}

	f.items[key] = media.Object{Body: slices.Clone(data), ContentType: ct}

	return nil
}

func (f *fakeBlobs) Delete(_ context.Context, keys ...string) error {
	f.deleted = append(f.deleted, keys...)

	if f.delErr != nil {
		return f.delErr
	}

	for _, k := range keys {
		delete(f.items, k)
	}

	return nil
}

type fakeImages struct {
	infoErr error
}

func (f *fakeImages) Info(_ context.Context, _ []byte) (media.ImageInfo, error) {
	if f.infoErr != nil {
		return media.ImageInfo{}, f.infoErr
	}

	return media.ImageInfo{Format: "image/png", Width: 128, Height: 128}, nil
}

func (f *fakeImages) ResizeWebP(_ context.Context, _ []byte, _, _, _ int) ([]byte, error) {
	return []byte(testWebP), nil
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

type rig struct {
	store   *fakeStore
	blobs   *fakeBlobs
	images  *fakeImages
	creds   *fakeCreds
	env     map[string]string
	handler http.Handler
	cookie  string
	now     time.Time
	entropy io.Reader
	newID   func() string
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
	st := &fakeStore{}
	blobs := &fakeBlobs{items: map[string]media.Object{}}
	imgs := &fakeImages{}
	env := map[string]string{
		config.SecretHMAC:   "pictures-test-secret-0123456789ABCDEFGHIJKLMNOP",
		config.VarAPIOrigin: "https://auth.example.com",
		config.VarUIOrigin:  "https://example.com",
	}

	deps := pictures.Deps{
		Store: st, Blobs: blobs, Images: imgs,
		Now: func() time.Time { return now }, NewID: newID,
		Entropy: bytes.NewReader(bytes.Repeat([]byte{0x11}, 256)), Log: noLog,
	}

	h := auth.Handler(pictures.Routes(deps), auth.Deps{
		Credentials: creds,
		Resources:   audience.Select,
		Now:         func() time.Time { return now },
		Getenv:      func(k string) string { return env[k] },
		Log:         noLog,
		StepUp:      auth.StepUpDeps{Approvals: fakeApprovals{}, NewID: newID},
	})

	return &rig{
		store: st, blobs: blobs, images: imgs, creds: creds, env: env,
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

// agentOAuthToken is an OAuth token an agent holds, which the profile routes refuse as they refuse an agent's key.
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
