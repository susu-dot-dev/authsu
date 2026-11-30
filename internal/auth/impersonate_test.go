//nolint:goconst,lll // table-driven tests repeat case names, routes and inputs on purpose; a constant per row would hide the table
package auth_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The agents the impersonation tests name. agentOne is the one the grant fake
// always holds (see rig.grant), so a grant that names it names its own agent.
const (
	agentMine     = "00000000-0000-7000-8000-0000000000d1"
	agentRevoked  = "00000000-0000-7000-8000-0000000000d2"
	agentOthers   = "00000000-0000-7000-8000-0000000000d3"
	agentSandbox  = "00000000-0000-7000-8000-0000000000d4"
	agentUnknown  = "00000000-0000-7000-8000-0000000000d5"
	agentNoScopes = "00000000-0000-7000-8000-0000000000d6"
)

var errImpersonationRead = errors.New("SELECT FROM agents: database is on fire")

// impersonationRig stores the agents the tests name: the user's own, one in a
// sandbox, one with an empty list, and another user's. A revoked agent, an
// expired sandbox and an unknown id are, to the store, simply not found, so they
// are not stored.
func (r *rig) impersonationRig() *rig {
	r.creds.agents[agentMine] = fakeAgent{
		owner: userID, row: store.ImpersonatedAgent{ID: agentMine, Scopes: list("agent:read", "agent:create").JSON()},
	}
	r.creds.agents[agentSandbox] = fakeAgent{
		owner: userID, row: store.ImpersonatedAgent{
			ID: agentSandbox, Scopes: list("agent:read").JSON(), SandboxID: sandboxOne,
		},
	}
	r.creds.agents[agentNoScopes] = fakeAgent{
		owner: userID, row: store.ImpersonatedAgent{ID: agentNoScopes, Scopes: list().JSON()},
	}
	r.creds.agents[agentOthers] = fakeAgent{
		owner: otherUserID, row: store.ImpersonatedAgent{ID: agentOthers, Scopes: list("agent:read").JSON()},
	}

	return r
}

// kinds of credential a user may present, by how each is built.
type impersonator struct {
	name string
	// build stores the credential on the rig and returns what it presents.
	build func(*rig) carried
}

func userCredentials() []impersonator {
	return []impersonator{
		{"a browser session", func(r *rig) carried {
			return carried{cookies: []*http.Cookie{sessionCookie(r.sessionFor(roleMember))}}
		}},
		{"a user's own key", func(r *rig) carried {
			return carried{headers: []string{bearer(r.apiKey(bearerSpec{scope: list(bundleUser)}))}}
		}},
	}
}

func (r *rig) serveImpersonating(routes []auth.Route, target string, presented carried) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serveCtx(routes, target, presented, false)
}

// TestImpersonationBecomesTheAgent: a user's credential that names an agent of
// its own user reaches the route as that agent, with the agent's id, list and
// sandbox and the credential's own list, for each kind of user credential.
func TestImpersonationBecomesTheAgent(t *testing.T) {
	t.Parallel()

	for _, credential := range userCredentials() {
		t.Run(credential.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()
			presented := credential.build(r)
			presented.impersonate = []string{agentMine}

			rec := r.serveImpersonating(r.standardRoutes(), pathMe, presented)

			if rec.Code != http.StatusOK || len(r.handled) != 1 {
				t.Fatalf("response = %d %q, handled %d", rec.Code, rec.Body.String(), len(r.handled))
			}

			who := r.handled[0].Principal
			if who.UserID != userID || who.AgentID() != agentMine || who.Actor() != auth.ActorAgent || !auth.Impersonates(who) || who.Sandbox() != "" {
				t.Errorf("principal = %+v, want user %s acting as %s", who, userID, agentMine)
			}

			if !slices.Equal(who.AgentScope(), list("agent:read", "agent:create")) {
				t.Errorf("AgentScope = %v, want the agent's list", who.AgentScope())
			}
		})
	}
}

// TestImpersonationWithoutTheHeaderIsUnchanged: no header, no read, and a user's
// credential is the user.
func TestImpersonationWithoutTheHeaderIsUnchanged(t *testing.T) {
	t.Parallel()

	for _, credential := range userCredentials() {
		t.Run(credential.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()

			rec := r.serveImpersonating(r.standardRoutes(), pathMe, credential.build(r))

			who := r.handled[0].Principal
			if rec.Code != http.StatusOK || who.AgentID() != "" || auth.Impersonates(who) || who.Actor() != auth.ActorUser {
				t.Errorf("principal = %+v (%d), want the user's", who, rec.Code)
			}

			for _, call := range r.creds.calls {
				if call.kind == kindImpersonation {
					t.Errorf("a request without the header read an agent: %+v", call)
				}
			}
		})
	}
}

// TestImpersonationRefusals: every way the header can fail is one answer, the
// 401 of any invalid credential (nothing says whether the agent exists), except
// the one that is a valid credential not allowed to do this, which is a 403. The
// handler never runs, and the cause is only in the log.
func TestImpersonationRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		impersonate []string
		// status and body are the answer; code is what was logged.
		code  string
		cause error
	}{
		{"an agent that does not exist", []string{agentUnknown}, auth.CodeUnauthenticated, nil},
		{"an agent of another user", []string{agentOthers}, auth.CodeUnauthenticated, nil},
		{"an agent that is not an id", []string{"not-an-id"}, auth.CodeUnauthenticated, nil},
		{"an empty value", []string{""}, auth.CodeUnauthenticated, nil},
		{"an id in upper case", []string{"00000000-0000-7000-8000-0000000000D1"}, auth.CodeUnauthenticated, nil},
		{"an id with a space", []string{" " + agentMine}, auth.CodeUnauthenticated, nil},
		{"the header twice, the same agent", []string{agentMine, agentMine}, auth.CodeUnauthenticated, nil},
		{"the header twice, two agents", []string{agentMine, agentNoScopes}, auth.CodeUnauthenticated, nil},
	}

	for _, credential := range userCredentials() {
		for _, test := range tests {
			t.Run(credential.name+": "+test.name, func(t *testing.T) {
				t.Parallel()

				r := newRig(t).impersonationRig()
				presented := credential.build(r)
				presented.impersonate = test.impersonate

				rec := r.serveImpersonating(r.standardRoutes(), pathMe, presented)

				wantFailure(t, r, rec, http.StatusUnauthorized, bodyUnauthenticated, test.code, test.cause)

				if len(r.handled) != 0 {
					t.Errorf("the handler ran for a refused impersonation")
				}
			})
		}
	}
}

// TestImpersonationRefusalsAreTheSameBytes: another user's agent, an agent that
// does not exist and a malformed id are indistinguishable to the client.
func TestImpersonationRefusalsAreTheSameBytes(t *testing.T) {
	t.Parallel()

	bodies := make([]string, 0, 3)

	for _, named := range []string{agentUnknown, agentOthers, "nope"} {
		r := newRig(t).impersonationRig()
		presented := userCredentials()[1].build(r)
		presented.impersonate = []string{named}

		rec := r.serveImpersonating(r.standardRoutes(), pathMe, presented)
		bodies = append(bodies, rec.Body.String())

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%q: status = %d, want 401", named, rec.Code)
		}
	}

	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Errorf("bodies differ: %q", bodies)
	}
}

// TestImpersonationStoreFailureIsUnavailable: a database that cannot be read is
// a 503, never a 401, so an outage is not a sign-out.
func TestImpersonationStoreFailureIsUnavailable(t *testing.T) {
	t.Parallel()

	r := newRig(t).impersonationRig()
	presented := userCredentials()[1].build(r)
	presented.impersonate = []string{agentMine}

	// The credential resolves, then the agent's read fails.
	r.creds.agentErr = errImpersonationRead

	rec := r.serveImpersonating(r.standardRoutes(), pathMe, presented)

	wantFailure(t, r, rec, http.StatusServiceUnavailable, bodyUnavailable, store.CodeSessionVerifyFailed,
		errImpersonationRead)
}

// TestAnAgentMayNotImpersonate: an agent's key that names an agent, its own or a
// sibling's, is a valid credential not allowed to do this: 403, so an agent can
// never reach a sibling. The agent is not read.
func TestAnAgentMayNotImpersonate(t *testing.T) {
	t.Parallel()

	for _, named := range []string{agentMine, agentNoScopes, agentUnknown} {
		t.Run(named, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()
			key := r.apiKey(bearerSpec{scope: list(bundleAgent), agent: agentNoScopes, agentScopes: list(bundleAgent).JSON()})

			rec := r.serveImpersonating(r.standardRoutes(), pathMe, carried{
				headers: []string{bearer(key)}, impersonate: []string{named},
			})

			body := errorBody(auth.CodeImpersonationRefused, "only a user's own credential may act as an agent")
			wantFailure(t, r, rec, http.StatusForbidden, body, auth.CodeImpersonationRefused, nil)

			if len(r.handled) != 0 {
				t.Errorf("the handler ran")
			}

			for _, call := range r.creds.calls {
				if call.kind == kindImpersonation {
					t.Errorf("an agent's key caused a read of an agent: %+v", call)
				}
			}
		})
	}
}

// TestAnInvalidCredentialIsRefusedBeforeTheHeader: a credential that does not
// resolve is the usual 401 and the header is never looked at, so the agent is
// not read for a caller who is not signed in.
func TestAnInvalidCredentialIsRefusedBeforeTheHeader(t *testing.T) {
	t.Parallel()

	r := newRig(t).impersonationRig()
	key := r.apiKey(bearerSpec{scope: list(bundleUser)})
	r.unstore(key)

	rec := r.serveImpersonating(r.standardRoutes(), pathMe, carried{
		headers: []string{bearer(key)}, impersonate: []string{agentMine},
	})

	wantFailure(t, r, rec, http.StatusUnauthorized, bodyUnauthenticated, auth.CodeUnauthenticated, nil)

	for _, call := range r.creds.calls {
		if call.kind == kindImpersonation {
			t.Errorf("an invalid credential caused a read of an agent: %+v", call)
		}
	}
}

// TestImpersonationAsksTheStoreForTheCredentialsUser: the owner the agent is read
// for is the credential's user and the clock is the boundary's, so the ownership
// condition is the statement's and not something a request supplies.
func TestImpersonationAsksTheStoreForTheCredentialsUser(t *testing.T) {
	t.Parallel()

	r := newRig(t).impersonationRig()
	presented := userCredentials()[1].build(r)
	presented.impersonate = []string{agentMine}

	r.serveImpersonating(r.standardRoutes(), pathMe, presented)

	last := r.creds.calls[len(r.creds.calls)-1]
	if last.kind != kindImpersonation || last.token != userID || last.agent != agentMine || !last.now.Equal(r.now) {
		t.Errorf("read = %+v, want the user %s, agent %s at %v", last, userID, agentMine, r.now)
	}
}

// TestImpersonatedScopesAreTheIntersection: the credential's list narrowed by the
// agent's, with the role gating admin scopes, through the one calculation.
func TestImpersonatedScopesAreTheIntersection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		credential scope.List
		agent      string
		role       string
		path       string
		want       scopedOutcome
	}{
		{"both hold it", list(scopeRead), agentMine, roleMember, "/agent-read", allowed},
		{"only the credential holds it", list(scopeRead, scopeCreate), agentSandbox, roleMember, "/agent-create", noScope},
		{"only the agent holds it", list(scopeRead), agentMine, roleMember, "/agent-create", noScope},
		{"an agent that holds nothing", list(scopeRead), agentNoScopes, roleMember, "/agent-read", noScope},
		{"a route that needs no scope, with an agent that holds nothing", list(), agentNoScopes, roleMember, "/open", allowed},
		{"an admin scope held by both, for a member", list(bundleSession), agentMine, roleMember, "/user-read", forbiddenAccess},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()

			// The agent of a sandbox is confined, so use a route that allows it.
			routes := r.scopedRoutes()
			key := r.apiKey(bearerSpec{scope: test.credential, role: test.role})

			if test.agent == agentSandbox {
				routes = append(routes, r.getRoute("/agent-create-sandbox", auth.Authenticated,
					auth.Needs(scope.AgentCreate).InSandbox()))
				test.path = "/agent-create-sandbox"
			}

			rec := r.serveImpersonating(routes, test.path, carried{
				headers: []string{bearer(key)}, impersonate: []string{test.agent},
			})

			if rec.Code != test.want.status() {
				t.Fatalf("response = %d %q, want %d (%v)", rec.Code, rec.Body.String(), test.want.status(), test.want)
			}

			if test.want != allowed && !contains(rec.Body.String(), test.want.code()) {
				t.Errorf("body = %q, want code %q", rec.Body.String(), test.want.code())
			}
		})
	}
}

// TestImpersonatedSandboxConfinesTheRequest: an agent of a sandbox keeps the
// confinement it has with its own key, whatever credential names it.
func TestImpersonatedSandboxConfinesTheRequest(t *testing.T) {
	t.Parallel()

	for _, credential := range userCredentials() {
		t.Run(credential.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()
			presented := credential.build(r)
			presented.impersonate = []string{agentSandbox}

			refused := r.serveImpersonating(r.standardRoutes(), pathMe, presented)

			body := errorBody(auth.CodeSandboxConfined, "an agent of a sandbox may not do this")
			if refused.Code != http.StatusForbidden || refused.Body.String() != body {
				t.Errorf("a route that does not opt in: %d %q, want the sandbox refusal", refused.Code, refused.Body.String())
			}

			allowedRec := r.serveImpersonating(r.standardRoutes(), pathMeInSandbox, presented)
			if allowedRec.Code != http.StatusOK || r.handled[len(r.handled)-1].Principal.Sandbox() != sandboxOne {
				t.Errorf("a route that opts in: %d, principal %+v", allowedRec.Code, r.handled)
			}
		})
	}
}

// TestImpersonationIsAnAgentForNoAgentsAndSessions: the four rules that would
// otherwise read the credential's own kind. A session that acts as an agent is
// refused where agents are refused, is not a passkey session for a route that
// needs one, and is a session again without the header.
func TestImpersonationIsAnAgentForNoAgentsAndSessions(t *testing.T) {
	t.Parallel()

	routes := func(r *rig) []auth.Route {
		return []auth.Route{
			r.getRoute("/no-agents", auth.Authenticated, auth.Open().WithoutAgents()),
			r.getRoute("/sessions", auth.Authenticated, auth.Open().Sessions()),
			r.getRoute("/open", auth.Authenticated, auth.Open()),
		}
	}

	tests := []struct {
		name        string
		credential  int
		impersonate []string
		path        string
		want        string
	}{
		{"a session without the header, a route that refuses agents", 0, nil, "/no-agents", ""},
		{"a session acting as an agent, a route that refuses agents", 0, []string{agentMine}, "/no-agents",
			"an agent may not do this"},
		{"a session without the header, a route for sessions", 0, nil, "/sessions", ""},
		{"a session acting as an agent, a route for sessions", 0, []string{agentMine}, "/sessions",
			"a signed-in session is required"},
		{"a session acting as an agent, an open route", 0, []string{agentMine}, "/open", ""},
		{"a key acting as an agent, a route that refuses agents", 1, []string{agentMine}, "/no-agents",
			"an agent may not do this"},
		{"a key acting as an agent, a route for sessions", 1, []string{agentMine}, "/sessions",
			"a signed-in session is required"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()
			presented := userCredentials()[test.credential].build(r)
			presented.impersonate = test.impersonate

			rec := r.serveImpersonating(routes(r), test.path, presented)

			if test.want == "" {
				if rec.Code != http.StatusOK {
					t.Errorf("response = %d %q, want 200", rec.Code, rec.Body.String())
				}

				return
			}

			if want := errorBody(auth.CodeForbidden, test.want); rec.Code != http.StatusForbidden || rec.Body.String() != want {
				t.Errorf("response = %d %q, want 403 %q", rec.Code, rec.Body.String(), want)
			}
		})
	}
}

// TestImpersonatedSessionMustSealLikeAnAgent: a session may be sent a secret as
// it is, an agent's request may not, and a session acting as an agent is the
// agent.
func TestImpersonatedSessionMustSealLikeAnAgent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		who  auth.Principal
		code string
	}{
		{"a session on its own", auth.PrincipalOf(auth.Held{Kind: auth.KindSession}), ""},
		{"a session acting as an agent", auth.PrincipalOf(auth.Held{Kind: auth.KindSession, AgentID: agentMine, Impersonating: true}),
			auth.CodePublicKeyRequired},
		{"a key acting as an agent", auth.PrincipalOf(auth.Held{Kind: auth.KindAPIKey, AgentID: agentMine, Impersonating: true}),
			auth.CodePublicKeyRequired},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := auth.Recipient(test.who, nil).Get()

			if test.code == "" {
				if err != nil {
					t.Errorf("refused: %v", err)
				}

				return
			}

			failure := apierr.As(err)
			if err == nil || failure.Code != test.code {
				t.Errorf("error = %v, want %s", err, test.code)
			}
		})
	}
}

// TestSessionOnlyAndNoAgentsPrincipals pins the two rules on a Principal built by
// hand: Impersonating alone makes a session not a person and a grant an agent.
func TestSessionOnlyAndNoAgentsPrincipals(t *testing.T) {
	t.Parallel()

	held := list("sandbox:create")
	grantsAsUser := auth.Needs(scope.SandboxCreate).WithoutAgents().FromGrants().GrantsAsUser()
	sessionsOnly := auth.Open().Sessions()

	tests := []struct {
		name   string
		access auth.Access
		who    auth.Principal
		refuse string
	}{
		{"a grant on a route that admits grants as the user", grantsAsUser,
			auth.PrincipalOf(auth.Held{Role: roleMember, Kind: auth.KindGrant, AgentID: agentOne, Scope: held, AgentScope: held}), ""},
		{"the same grant acting as another agent", grantsAsUser,
			auth.PrincipalOf(auth.Held{Role: roleMember, Kind: auth.KindGrant, AgentID: agentMine, Scope: held, AgentScope: held,
				Impersonating: true}), "an agent may not do this"},
		{"a session on its own", sessionsOnly, auth.PrincipalOf(auth.Held{Role: roleMember, Kind: auth.KindSession}), ""},
		{"a session acting as an agent", sessionsOnly,
			auth.PrincipalOf(auth.Held{Role: roleMember, Kind: auth.KindSession, AgentID: agentMine, Impersonating: true}),
			"a signed-in session is required"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := auth.CheckAccess(test.access, test.who)

			if test.refuse == "" {
				if err != nil {
					t.Errorf("refused: %v", err)
				}

				return
			}

			failure := apierr.As(err)
			if err == nil || failure.Description != test.refuse {
				t.Errorf("refusal = %v, want %q", err, test.refuse)
			}
		})
	}
}

// TestAGrantMayImpersonateAnotherAgentOfItsUser: a grant always has an agent, so
// the header is allowed for it, on a route that accepts a grant. The grant stays
// a grant: a route that does not accept grants still refuses it first, and its
// own list still bounds what it may do.
func TestAGrantMayImpersonateAnotherAgentOfItsUser(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// access is the route's; nil means the standard route that takes no grants.
		access *auth.Access
		status int
		code   string
	}{
		{"a route that accepts grants", new(auth.Needs(scope.AgentRead).FromGrants()), http.StatusOK, ""},
		{"the grant's own list still bounds it", new(auth.Needs(scope.AgentCreate).FromGrants()),
			http.StatusForbidden, auth.CodeInsufficientScope},
		{"a route that does not accept grants", nil, http.StatusForbidden, auth.CodeGrantNotAccepted},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()
			token := r.grant(grantSpec{scope: "agent:read", agentScopes: list(bundleUser).JSON()})
			routes := r.standardRoutes()
			target := pathMe

			if test.access != nil {
				routes = []auth.Route{r.getRoute("/grants", auth.Authenticated, *test.access)}
				target = "/grants"
			}

			rec := r.serveImpersonating(routes, target, carried{
				headers: []string{bearer(token)}, impersonate: []string{agentMine},
			})

			if rec.Code != test.status || !contains(rec.Body.String(), test.code) {
				t.Fatalf("response = %d %q, want %d %s", rec.Code, rec.Body.String(), test.status, test.code)
			}

			if test.status != http.StatusOK {
				return
			}

			checkImpersonatingGrant(t, r.handled[0].Principal)
		})
	}
}

// checkImpersonatingGrant: still a grant, with its own list, acting as the agent
// named with that agent's list.
func checkImpersonatingGrant(t *testing.T, who auth.Principal) {
	t.Helper()

	if auth.Presented(who) != auth.KindGrant || who.AgentID() != agentMine || who.Actor() != auth.ActorAgent || !auth.Impersonates(who) ||
		!slices.Equal(who.CredentialScope(), list(scopeRead)) || !slices.Equal(who.AgentScope(), list(scopeRead, scopeCreate)) {
		t.Errorf("principal = %+v", who)
	}
}

// contains reports whether text holds part.
func contains(text, part string) bool { return strings.Contains(text, part) }

// Names of the credentials the tables below present, which other test files of
// this package also use as the names of their own cases.
const (
	nameSession = "a session"
	nameUserKey = "a user's key"
	nameAgent   = "an agent's key"
)

// TestPlatformRoleOfAnImpersonatingPrincipal: the platform administrator's
// override is the user's and an agent's key's, never an OAuth grant's. A grant
// that acts as one of the user's agents is that agent and not the first-party app,
// so it is asked as the agent's own key is. Everything else is unchanged.
func TestPlatformRoleOfAnImpersonatingPrincipal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		who  auth.Principal
		want string
	}{
		{nameSession, auth.PrincipalOf(auth.Held{Kind: auth.KindSession}), auth.RoleAdmin},
		{nameUserKey, auth.PrincipalOf(auth.Held{Kind: auth.KindAPIKey}), auth.RoleAdmin},
		{nameAgent, auth.PrincipalOf(auth.Held{Kind: auth.KindAPIKey, AgentID: agentMine}), auth.RoleAdmin},
		{"a grant", auth.PrincipalOf(auth.Held{Kind: auth.KindGrant, AgentID: agentOne}), ""},
		{"a session acting as an agent", auth.PrincipalOf(auth.Held{Kind: auth.KindSession, AgentID: agentMine, Impersonating: true}), auth.RoleAdmin},
		{"a key acting as an agent", auth.PrincipalOf(auth.Held{Kind: auth.KindAPIKey, AgentID: agentMine, Impersonating: true}), auth.RoleAdmin},
		{"a grant acting as an agent", auth.PrincipalOf(auth.Held{Kind: auth.KindGrant, AgentID: agentMine, Impersonating: true}), auth.RoleAdmin},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.who.PlatformRole(); got != test.want {
				t.Errorf("PlatformRole() = %q, want %q", got, test.want)
			}
		})
	}
}

// TestImpersonatingPrincipalIsTheAgentInEveryDecision: for every credential that
// may impersonate, the principal the handler sees carries the agent's id, list
// and sandbox and the credential's own list, whatever the credential held before.
// In particular a grant's own agent is replaced, not kept, so no decision that
// reads AgentID can see the first-party agent while the agent named is acting.
func TestImpersonatingPrincipalIsTheAgentInEveryDecision(t *testing.T) {
	t.Parallel()

	credentials := append(userCredentials(), impersonator{"an OAuth grant", func(r *rig) carried {
		return carried{headers: []string{bearer(r.grant(grantSpec{scope: "agent:read", agentScopes: list(bundleUser).JSON()}))}}
	}})

	for _, credential := range credentials {
		for _, agent := range []string{agentMine, agentSandbox, agentNoScopes} {
			t.Run(credential.name+" as "+agent, func(t *testing.T) {
				t.Parallel()

				r := newRig(t).impersonationRig()
				presented := credential.build(r)
				presented.impersonate = []string{agent}

				routes := append(r.standardRoutes(), r.getRoute("/grants-in-sandbox", auth.Authenticated,
					auth.Open().FromGrants().InSandbox()))

				r.serveImpersonating(routes, "/grants-in-sandbox", presented)

				if len(r.handled) != 1 {
					t.Fatalf("handled %d requests", len(r.handled))
				}

				who := r.handled[0].Principal
				held := r.creds.agents[agent].row

				if who.AgentID() != agent || who.Sandbox() != held.SandboxID || !auth.Impersonates(who) ||
					!slices.Equal(who.AgentScope(), scope.Read(held.Scopes)) {
					t.Errorf("principal = %+v, want agent %s, sandbox %q, list %s", who, agent, held.SandboxID, held.Scopes)
				}

				if who.UserID != userID {
					t.Errorf("UserID = %q, want the credential's %q", who.UserID, userID)
				}
			})
		}
	}
}

// TestImpersonationNeverWidensTheCredential: whatever the agent holds, what the
// request may do is the credential's list narrowed by the agent's, so a
// credential that holds a scope the agent lacks is refused it and an agent that
// holds a scope the credential lacks cannot lend it. Over every credential and
// every combination.
func TestImpersonationNeverWidensTheCredential(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		credential scope.List
		agent      string
		path       string
		want       scopedOutcome
	}{
		{"credential holds read, agent holds read and create: read", list(scopeRead), agentMine, "/agent-read", allowed},
		{"credential holds read, agent holds read and create: create", list(scopeRead), agentMine, "/agent-create", noScope},
		{"credential holds both, agent holds read and create: create", list(scopeRead, scopeCreate), agentMine, "/agent-create", allowed},
		{"credential holds nothing, agent holds read and create", list(), agentMine, "/agent-read", noScope},
		{"credential holds both, agent holds nothing", list(scopeRead, scopeCreate), agentNoScopes, "/agent-read", noScope},
	}

	for _, test := range tests {
		for _, kind := range []string{nameUserKey, "an OAuth grant"} {
			t.Run(kind+": "+test.name, func(t *testing.T) {
				t.Parallel()

				r := newRig(t).impersonationRig()

				var header string

				if kind == nameUserKey {
					header = bearer(r.apiKey(bearerSpec{scope: test.credential}))
				} else {
					names := strings.Join(append([]string{"openid"}, test.credential...), " ")

					header = bearer(r.grant(grantSpec{scope: names, agentScopes: list(bundleUser).JSON()}))
				}

				routes := r.scopedRoutes()
				if kind == "an OAuth grant" {
					routes = []auth.Route{
						r.getRoute("/agent-read", auth.Authenticated, auth.Needs(scope.AgentRead).FromGrants()),
						r.getRoute("/agent-create", auth.Authenticated, auth.Needs(scope.AgentCreate).FromGrants()),
					}
				}

				rec := r.serveImpersonating(routes, test.path, carried{
					headers: []string{header}, impersonate: []string{test.agent},
				})

				if rec.Code != test.want.status() {
					t.Fatalf("response = %d %q, want %d (%v)", rec.Code, rec.Body.String(), test.want.status(), test.want)
				}
			})
		}
	}
}

// TestImpersonationHeaderOnRoutesWithoutACredentialIsIgnored: a route that needs
// no credential never reads the header, so it cannot be made to read an agent.
func TestImpersonationHeaderOnRoutesWithoutACredentialIsIgnored(t *testing.T) {
	t.Parallel()

	r := newRig(t).impersonationRig()

	rec := r.serveImpersonating([]auth.Route{r.getRoute("/open-route", auth.None, auth.Access{})}, "/open-route", carried{
		impersonate: []string{agentMine, "not an id"},
	})

	if rec.Code != http.StatusOK {
		t.Errorf("response = %d %q, want 200", rec.Code, rec.Body.String())
	}

	for _, call := range r.creds.calls {
		if call.kind == kindImpersonation {
			t.Errorf("a route without a credential read an agent: %+v", call)
		}
	}
}

// TestImpersonationWithTwoCredentialsIsRefusedBeforeTheHeader: a request that
// carries both a cookie and a bearer token is ambiguous and refused as it always
// was, without either being resolved, so the header can neither pick which one
// the agent is read for nor reach the agent's read at all.
func TestImpersonationWithTwoCredentialsIsRefusedBeforeTheHeader(t *testing.T) {
	t.Parallel()

	r := newRig(t).impersonationRig()
	session := userCredentials()[0].build(r)
	key := userCredentials()[1].build(r)

	rec := r.serveImpersonating(r.standardRoutes(), pathMe, carried{
		cookies: session.cookies, headers: key.headers, impersonate: []string{agentMine},
	})

	if rec.Code != http.StatusUnauthorized || len(r.handled) != 0 {
		t.Errorf("response = %d %q, handled %d, want 401 and no handler", rec.Code, rec.Body.String(), len(r.handled))
	}

	for _, call := range r.creds.calls {
		if call.kind == kindImpersonation {
			t.Errorf("an ambiguous credential caused a read of an agent: %+v", call)
		}
	}
}

// TestImpersonationOfAnotherUsersAgentIsReadForTheCredentialsUser: whichever
// user's agent is named, the store is asked for the credential's user, so a
// credential of one user cannot have the agent of another read on its behalf, and
// the user asked about is never the one the header or the agent's own row says.
func TestImpersonationOfAnotherUsersAgentIsReadForTheCredentialsUser(t *testing.T) {
	t.Parallel()

	for _, credential := range userCredentials() {
		t.Run(credential.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()
			presented := credential.build(r)
			presented.impersonate = []string{agentOthers}

			rec := r.serveImpersonating(r.standardRoutes(), pathMe, presented)

			if rec.Code != http.StatusUnauthorized || len(r.handled) != 0 {
				t.Fatalf("response = %d %q, handled %d", rec.Code, rec.Body.String(), len(r.handled))
			}

			last := r.creds.calls[len(r.creds.calls)-1]
			if last.kind != kindImpersonation || last.token != userID {
				t.Errorf("read = %+v, want the agent read for the credential's user %s", last, userID)
			}
		})
	}
}

// TestImpersonationIsReadOncePerRequestAndNeverCached: every request that carries
// the header reads the agent, so a change between two requests with the same
// credential is seen by the second: an agent that stops being good is refused on
// the very next request, and one that becomes good is accepted.
func TestImpersonationIsReadOncePerRequestAndNeverCached(t *testing.T) {
	t.Parallel()

	for _, credential := range userCredentials() {
		t.Run(credential.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t).impersonationRig()
			presented := credential.build(r)
			presented.impersonate = []string{agentMine}

			statuses := make([]int, 0, 4)
			serve := func() {
				statuses = append(statuses, r.serveImpersonating(r.standardRoutes(), pathMe, presented).Code)
			}

			serve()

			held := r.creds.agents[agentMine]
			delete(r.creds.agents, agentMine)

			serve()

			r.creds.agents[agentMine] = held

			serve()
			serve()

			if want := []int{http.StatusOK, http.StatusUnauthorized, http.StatusOK, http.StatusOK}; !slices.Equal(statuses, want) {
				t.Errorf("statuses = %v, want %v", statuses, want)
			}

			reads := 0

			for _, call := range r.creds.calls {
				if call.kind == kindImpersonation {
					reads++
				}
			}

			if reads != 4 {
				t.Errorf("agent reads = %d, want one per request (4)", reads)
			}
		})
	}
}

// TestImpersonationCannotBeUsedToEscalateTheRole: the role is the credential's
// user's, read now, whatever agent is named, so naming an agent never turns a
// member into an administrator and an agent that holds an admin scope does not
// pass the admin gate for a member.
func TestImpersonationCannotBeUsedToEscalateTheRole(t *testing.T) {
	t.Parallel()

	r := newRig(t).impersonationRig()
	r.creds.agents[agentMine] = fakeAgent{
		owner: userID, row: store.ImpersonatedAgent{ID: agentMine, Scopes: list(bundleSession).JSON()},
	}

	key := r.apiKey(bearerSpec{scope: list(bundleSession), role: roleMember})

	rec := r.serveImpersonating(r.scopedRoutes(), "/user-read", carried{
		headers: []string{bearer(key)}, impersonate: []string{agentMine},
	})

	if rec.Code != http.StatusForbidden {
		t.Errorf("response = %d %q, want 403: a member stays a member", rec.Code, rec.Body.String())
	}

	if len(r.handled) != 0 {
		t.Errorf("the handler ran for a member on an admin scope")
	}
}
