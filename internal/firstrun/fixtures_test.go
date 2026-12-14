//nolint:gosec // the secrets in these tests are fixtures, not credentials
package firstrun_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/firstrun"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

var _ firstrun.Store = (*store.Store)(nil)

var (
	errDB        = errors.New("SELECT EXISTS: database is on fire")
	errNotScript = errors.New("FirstRunState was called more often than the test scripted")
	errCredsRead = errors.New("the credential store was read")
	// errLeaky is a store failure that quotes the secret, as a careless driver does.
	errLeaky = errors.New("SELECT EXISTS ... " + validSecret)
)

const (
	validBody = "k3Jx9Qp-Zr2_LmN8vB5tYcD1fGhWaXeUoIiS7dTqA0E"
	// validSecret is a complete invitation token, a valid FIRST_RUN_SECRET.
	validSecret = "susu_inv_" + validBody
	jsonType    = "application/json"

	unavailableText = "first-run status is temporarily unavailable"
)

func empty() store.FirstRunState { return store.FirstRunState{} }

func invited() store.FirstRunState {
	return store.FirstRunState{HasInvitations: true, HasFirstRunInvitation: true}
}

func otherInvited() store.FirstRunState { return store.FirstRunState{HasInvitations: true} }

func usersOnly() store.FirstRunState { return store.FirstRunState{HasUsers: true} }

func usersAndInvitation() store.FirstRunState {
	return store.FirstRunState{HasUsers: true, HasInvitations: true, HasFirstRunInvitation: true}
}

func usersAndOtherInvitation() store.FirstRunState {
	return store.FirstRunState{HasUsers: true, HasInvitations: true}
}

func reading(state store.FirstRunState) stateAnswer { return stateAnswer{state: state, err: nil} }

func requestCookie(name, value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: name, Value: value}
}

const (
	bodyMissing  = `{"status":"missing_secret"}` + "\n"
	bodyPending  = `{"status":"invitation_pending"}` + "\n"
	bodyAccepted = `{"status":"invitation_accepted"}` + "\n"
	bodyInternal = `{"error":{"code":"internal","message":"internal error"}}` + "\n"
	bodyBlocked  = `{"error":{"code":"first_run_blocked","message":` +
		`"first-run setup cannot finish with this database: wipe it and redeploy"}}` + "\n"
)

func errorBody(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `"}}` + "\n"
}

func unavailable(code string) error {
	return apierr.Wrap(errDB, apierr.Unavailable, code, unavailableText)
}

type stateAnswer struct {
	state store.FirstRunState
	err   error
}

type fakeStore struct {
	t      *testing.T
	states []stateAnswer
	calls  int
}

func (f *fakeStore) FirstRunState(context.Context) (store.FirstRunState, error) {
	f.calls++

	if len(f.states) == 0 {
		f.t.Error(errNotScript)

		return store.FirstRunState{}, errNotScript
	}

	answer := f.states[0]
	f.states = f.states[1:]

	return answer.state, answer.err
}

type deadCredentials struct{ calls int }

func (c *deadCredentials) ResolveSession(
	context.Context, input.SessionToken, time.Time,
) (store.ActiveSession, bool, error) {
	c.calls++

	return store.ActiveSession{}, false, errCredsRead
}

func (c *deadCredentials) ResolveAPIKey(
	context.Context, input.APIKeyToken, time.Time,
) (store.ActiveAPIKey, bool, error) {
	c.calls++

	return store.ActiveAPIKey{}, false, errCredsRead
}

func (c *deadCredentials) ResolveAPIAccessToken(
	context.Context, input.AccessToken, []input.ResourceID, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	c.calls++

	return store.ActiveOAuthAccess{}, false, errCredsRead
}

func (c *deadCredentials) ResolveAccessToken(
	context.Context, input.AccessToken, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	c.calls++

	return store.ActiveOAuthAccess{}, false, errCredsRead
}

type rig struct {
	t     *testing.T
	store *fakeStore
	creds *deadCredentials
	env   map[string]string
	now   time.Time

	reads  map[string]int
	logged []*apierr.Error
}

func newRig(t *testing.T, states ...stateAnswer) *rig {
	t.Helper()

	return &rig{
		t:     t,
		store: &fakeStore{t: t, states: states, calls: 0},
		creds: &deadCredentials{calls: 0},
		env:   map[string]string{},
		now:   time.Date(2026, time.November, 17, 9, 15, 30, 123456789, time.UTC),
		reads: map[string]int{},
	}
}

func (r *rig) routes() []auth.Route {
	return firstrun.Routes(firstrun.Deps{Store: r.store})
}

func (r *rig) handler() http.Handler {
	return auth.Handler(r.routes(), auth.Deps{
		Credentials: r.creds,
		Resources:   audience.Select,
		Now:         func() time.Time { return r.now },
		Getenv: func(name string) string {
			r.reads[name]++

			return r.env[name]
		},
		Log:    func(_ httpapi.Request, failure *apierr.Error) { r.logged = append(r.logged, failure) },
		StepUp: auth.StepUpDeps{Approvals: noApprovals{}, NewID: func() string { return "" }},
	})
}

type request struct {
	method  string
	cookies []*http.Cookie
	body    string
	// contentType defaults to none, as a GET sends.
	contentType string
}

func (r *rig) serve(req request) *httptest.ResponseRecorder {
	r.t.Helper()

	method := req.method
	if method == "" {
		method = http.MethodGet
	}

	httpReq := httptest.NewRequestWithContext(r.t.Context(), method, firstrun.Path, strings.NewReader(req.body))

	if req.contentType != "" {
		httpReq.Header.Set("Content-Type", req.contentType)
	}

	for _, cookie := range req.cookies {
		httpReq.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	r.handler().ServeHTTP(rec, httpReq)

	return rec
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
