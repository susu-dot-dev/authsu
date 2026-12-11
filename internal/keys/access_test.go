package keys_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// credential builds a request's credential on a rig and returns how to present
// it: a cookie for a session, an Authorization value for an API key.
type credential struct {
	name string
	// session is true for a passkey session.
	session bool
	spec    keySpec
}

// everyScope is a list that names every scope, admin ones included, so a
// credential is never refused for lacking one.
func everyScope() scope.List { return scope.List{scope.DefaultSession} }

// aSession names the credential that is a passkey session.
const aSession = "a session"

// credentials are the kinds of caller the key routes meet: a session, a user's
// own key (with and without the scopes), and an agent's key (whose own scopes
// and whose agent's scopes must both allow).
func credentials() []credential {
	return []credential{
		{name: aSession, session: true},
		{name: "a user key holding every scope", spec: keySpec{owner: userA, role: roleMember, scope: everyScope()}},
		{name: "a user key holding the user bundle", spec: keySpec{
			owner: userA, role: roleMember, scope: scope.List{scope.DefaultUser},
		}},
		{name: "a user key with no scopes", spec: keySpec{owner: userA, role: roleMember, scope: scope.List{}}},
		{name: "an agent holding every scope", spec: keySpec{
			owner: userA, role: roleMember, scope: everyScope(), agent: agentA1, agentScopes: everyScope().JSON(),
		}},
		{name: "an agent whose key holds every scope but whose own list is empty", spec: keySpec{
			owner: userA, role: roleMember, scope: everyScope(), agent: agentA1, agentScopes: "[]",
		}},
	}
}

// present sends the request of route with c's credential.
func (c credential) present(rg *rig, route keyRoute) *httptest.ResponseRecorder {
	if c.session {
		return rg.as(rg.signIn(userA, roleMember), route.method, route.target, route.body)
	}

	header, _ := rg.signInKey(c.spec)

	body := route.body
	if route.name == routeCreate {
		// Only a session may be sent a secret unsealed.
		body = withPublicKey(body)
	}

	return rg.withKey(header, route.method, route.target, body)
}

// outcome is what a credential gets from a route: a status and, for a refusal,
// the code it was logged under.
type outcome struct {
	status int
	code   string
}

// expectations is the outcome for each credential, in credentials()'s order, per
// route. The scope is checked first; no kind of credential is refused after it, because a write needs the owner's
// approval instead, and the rig's approvals find every request approved.
func expectations() map[string][]outcome {
	const (
		ok        = http.StatusOK
		okCreated = http.StatusCreated
		noScope   = auth.CodeInsufficientScope
	)

	scopeless := outcome{http.StatusForbidden, noScope}
	allowed := outcome{ok, ""}

	return map[string][]outcome{
		routeList:   {allowed, allowed, allowed, scopeless, allowed, scopeless},
		routeGet:    {allowed, allowed, allowed, scopeless, allowed, scopeless},
		routeCreate: {{okCreated, ""}, {okCreated, ""}, {okCreated, ""}, scopeless, {okCreated, ""}, scopeless},
		routePatch:  {allowed, allowed, allowed, scopeless, allowed, scopeless},
		routeRevoke: {allowed, allowed, allowed, scopeless, allowed, scopeless},
	}
}

// TestAccessMatrix is the permission-confusion table of the whole API: every
// credential against every route. A refusal is always before the handler: the
// store is never read and nothing is written.
func TestAccessMatrix(t *testing.T) {
	t.Parallel()

	want := expectations()

	for _, route := range everyRoute() {
		for i, cred := range credentials() {
			t.Run(route.name+"/"+cred.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.seed(userA, stored(keyA1, nameCI, 1, nil))

				rec := cred.present(rg, route)
				expected := want[route.name][i]

				if rec.Code != expected.status {
					t.Fatalf("%s with %s = %d %s, want %d", route.name, cred.name, rec.Code, rec.Body, expected.status)
				}

				if expected.code == "" {
					return
				}

				if len(rg.logged) != 1 || rg.logged[0].Code != expected.code {
					t.Errorf("logged %v, want one %q", rg.logged, expected.code)
				}

				if rg.writes() != 0 || len(rg.issueCalls) != 0 || len(rg.store.calls) != 0 {
					t.Errorf("a refused request reached the store (%+v) or issued %d keys", rg.store.calls, len(rg.issueCalls))
				}
			})
		}
	}
}
