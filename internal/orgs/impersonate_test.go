//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package orgs_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the impersonation half of the organization routes
// (docs/permissions_design.md, "Acting as one of your agents"). The routes ask
// the store with the platform role the principal decides
// (auth.Principal.PlatformRole): the override is the user's and an agent's key's,
// and an OAuth grant never has it. A credential acting as an agent is that agent
// and so is asked as the agent's own key would be; a grant that acts as an agent
// is no longer the first-party app, so it is not the grant either.

const (
	// actingAgent is an ordinary agent of the user that holds every org scope the
	// routes below need.
	actingAgent = "01890000-0000-7000-8000-0000000000a1"
	// actingSandboxed is an agent of the user confined to a sandbox.
	actingSandboxed = "01890000-0000-7000-8000-0000000000a2"
	// actingBare is an agent of the user whose list is empty.
	actingBare = "01890000-0000-7000-8000-0000000000a3"
)

// orgScopes is every scope the organization routes need.
func orgScopes() scope.List {
	return scopes(scope.OrgRead, scope.SandboxCreate, scope.SandboxRevoke, scope.DirectoryRead, scope.MemberRead,
		scope.OrgUpdate, scope.MemberUpdate, scope.MemberRevoke)
}

// actingRig is a rig whose credential store lets the user's credential act as
// the agents above.
func actingRig(t *testing.T) *rig {
	t.Helper()

	rg := newRig(t)

	rg.creds.impersonable[actingAgent] = fakeImpersonable{
		owner: userID, row: store.ImpersonatedAgent{ID: actingAgent, Scopes: orgScopes().JSON()},
	}
	rg.creds.impersonable[actingSandboxed] = fakeImpersonable{
		owner: userID, row: store.ImpersonatedAgent{ID: actingSandboxed, Scopes: orgScopes().JSON(), SandboxID: sandboxID},
	}
	rg.creds.impersonable[actingBare] = fakeImpersonable{
		owner: userID, row: store.ImpersonatedAgent{ID: actingBare, Scopes: scopes().JSON()},
	}

	return rg
}

// actor is a credential of the user that may name an agent to act as.
type actor struct {
	name string
	// grant is whether it is an OAuth grant.
	grant bool
	// present stores the credential on the rig and returns a request carrying it.
	present func(*rig) request
}

// actors are the three credentials that may impersonate, each holding every org
// scope so that what refuses a request is the agent and not the credential.
func actors() []actor {
	return []actor{
		{name: "a session", present: func(rg *rig) request {
			return request{cookies: []*http.Cookie{rg.signIn(userID, roleAdmin)}}
		}},
		{name: "a user's key", present: func(rg *rig) request {
			return request{authorization: rg.signInKey(keySpec{scope: orgScopes()})}
		}},
		{name: "an OAuth grant", grant: true, present: func(rg *rig) request {
			return request{authorization: rg.signInGrant(grantSpec{
				scope: everyLoginScope, agentScopes: loginAgent(), role: roleAdmin,
			})}
		}},
	}
}

// as sends route as the credential, naming agent in the impersonation header.
func (a actor) as(rg *rig, agent string, route catalogRoute) *httptest.ResponseRecorder {
	rg.t.Helper()

	req := a.present(rg)
	req.method, req.target, req.body, req.impersonate = route.method, route.target, route.body, []string{agent}

	return rg.serve(req)
}

// TestImpersonatedRoutesAreAskedAsTheAgentsKeyWouldBe: for each route, a
// credential acting as an agent makes the store the very call the agent's own key
// would, or none where an agent's key is refused: the user as the caller and the
// platform role an agent's key carries, whichever credential names the agent. In
// particular a grant that acts as an agent is not asked with the grant's empty
// role, so the two ways of being the same agent cannot differ.
func TestImpersonatedRoutesAreAskedAsTheAgentsKeyWouldBe(t *testing.T) {
	t.Parallel()

	for _, route := range catalog() {
		// What an agent's own key does for the same route: the baseline.
		baseline := newRig(t)
		baseline.serve(request{
			method: route.method, target: route.target, body: route.body,
			authorization: baseline.signInKey(keySpec{scope: orgScopes(), agent: actingAgent, agentScopes: orgScopes()}),
		})

		for _, who := range actors() {
			t.Run(who.name+": "+route.name, func(t *testing.T) {
				t.Parallel()

				rg := actingRig(t)
				rec := who.as(rg, actingAgent, route)

				// A grant is refused first on a route that does not take one.
				if who.grant && !route.grant {
					if len(rg.store.calls) != 0 {
						t.Errorf("store calls = %q, want none for a refused grant", rg.store.calls)
					}

					return
				}

				if len(rg.store.calls) != len(baseline.store.calls) {
					t.Fatalf("store calls = %q (status %d), the agent's own key made %q", rg.store.calls, rec.Code, baseline.store.calls)
				}

				for at := range baseline.store.calls {
					if rg.store.calls[at] != baseline.store.calls[at] {
						t.Errorf("asked %q, want what the agent's key asks: %q", rg.store.calls[at], baseline.store.calls[at])
					}
				}
			})
		}
	}
}

// TestImpersonatingCredentialMayNotManageSandboxes: a grant is let through the
// routes that refuse agents (GrantsAsUser) only as the first-party app, which
// manages the user's sandboxes. Acting as an agent it is that agent, and an agent
// may not create or delete a sandbox, so both are refused for every credential
// and the store is never asked.
func TestImpersonatingCredentialMayNotManageSandboxes(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"create sandbox", "delete sandbox"} {
		for _, who := range actors() {
			for _, agent := range []string{actingAgent, actingSandboxed} {
				t.Run(who.name+": "+name+" as "+agent, func(t *testing.T) {
					t.Parallel()

					rg := actingRig(t)
					rec := who.as(rg, agent, routeNamed(t, name))

					if rec.Code != http.StatusForbidden {
						t.Errorf("status = %d, body %s, want 403", rec.Code, rec.Body)
					}

					if len(rg.store.calls) != 0 {
						t.Errorf("a refused request reached the store: %q", rg.store.calls)
					}
				})
			}
		}
	}
}

// TestImpersonatedSandboxedAgentReachesNoOrganizationRoute: no organization route
// opts in to a sandbox, so a credential acting as an agent of one reaches none of
// them, a grant included.
func TestImpersonatedSandboxedAgentReachesNoOrganizationRoute(t *testing.T) {
	t.Parallel()

	for _, route := range catalog() {
		for _, who := range actors() {
			t.Run(who.name+": "+route.name, func(t *testing.T) {
				t.Parallel()

				rg := actingRig(t)
				rec := who.as(rg, actingSandboxed, route)

				if rec.Code != http.StatusForbidden {
					t.Errorf("status = %d, body %s, want 403", rec.Code, rec.Body)
				}

				if len(rg.store.calls) != 0 {
					t.Errorf("a confined agent reached the store: %q", rg.store.calls)
				}
			})
		}
	}
}

// TestImpersonatedReadsAreAskedAsTheUser: on the reads an agent may make, the
// store is asked as the credential's own user and never as the agent's id, so an
// agent cannot be made to name another caller.
func TestImpersonatedReadsAreAskedAsTheUser(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"list orgs", "get org"} {
		for _, who := range actors() {
			t.Run(who.name+": "+name, func(t *testing.T) {
				t.Parallel()

				rg := actingRig(t)
				who.as(rg, actingAgent, routeNamed(t, name))

				if len(rg.store.calls) != 1 || !strings.Contains(rg.store.calls[0], "caller="+userID) ||
					strings.Contains(rg.store.calls[0], actingAgent) {
					t.Errorf("store calls = %q, want one asked as caller %s", rg.store.calls, userID)
				}
			})
		}
	}
}

// TestImpersonatedAgentsListBoundsTheCredential: the agent's list narrows the
// credential's, so an agent that holds no org scope reads no organization for any
// credential, whatever the credential holds.
func TestImpersonatedAgentsListBoundsTheCredential(t *testing.T) {
	t.Parallel()

	for _, who := range actors() {
		t.Run(who.name, func(t *testing.T) {
			t.Parallel()

			rg := actingRig(t)
			rec := who.as(rg, actingBare, routeNamed(t, "list orgs"))

			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.CodeInsufficientScope) {
				t.Errorf("status = %d, body %s, want 403 %s", rec.Code, rec.Body, auth.CodeInsufficientScope)
			}

			if len(rg.store.calls) != 0 {
				t.Errorf("store calls = %q, want none", rg.store.calls)
			}
		})
	}
}

// routeNamed is the catalog route with the name.
func routeNamed(t *testing.T, name string) catalogRoute {
	t.Helper()

	for _, route := range catalog() {
		if route.name == name {
			return route
		}
	}

	t.Fatalf("no route %q", name)

	return catalogRoute{}
}
