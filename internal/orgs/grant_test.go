//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package orgs_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the OAuth access token's half of the organization routes
// (docs/oauth_design.md): a token reads organizations and the member directory,
// and creates and deletes sandboxes. A token the user holds is the user; one an
// agent holds is an agent, and is refused on the two writes, which refuse agents,
// as an agent's API key is. It drives the real boundary over the real route
// declarations.

// everyLoginScope is the token text of an OAuth token that holds every authsu
// scope an app's grant may name for the organization routes and the agent routes.
const everyLoginScope = "profile sandbox:create sandbox:revoke org:read agent:create agent:read directory:read"

// loginAgent is the list of an agent that holds a grant: every scope the token may name.
func loginAgent() scope.List {
	return scopes(scope.SandboxCreate, scope.SandboxRevoke, scope.OrgRead, scope.AgentCreate, scope.AgentRead, scope.DirectoryRead)
}

// grantCase is one grant presented to one route and what the boundary answers.
type grantCase struct {
	name string
	// route is the catalog entry, by name.
	route string
	spec  grantSpec
	// status is the refusal's status, 0 when the route runs and the store is
	// asked once; code is the refusal's code.
	status int
	code   string
}

// grantCases: the routes an OAuth token may use are permitted when the token and
// the agent that holds its grant both hold the scope, and lack it when either does
// not; every other route is refused with the OAuth code, however much the token
// holds. A route that refuses agents refuses a token an agent holds as it refuses
// the agent's key, after the scope is judged. A token the user holds has no agent,
// so only its list judges it, and the same table is run for it (userHeldCases).
func grantCases() []grantCase {
	generous := grantSpec{scope: everyLoginScope, agentScopes: loginAgent(), role: roleAdmin}
	lacks := outcome{status: http.StatusForbidden, code: auth.CodeInsufficientScope}
	agentRefused := outcome{status: http.StatusForbidden, code: auth.CodeForbidden}

	var cases []grantCase

	for _, route := range catalog() {
		// reached is what holding the scope gets: the route runs, unless it refuses
		// agents, and then an agent's token is that refusal and the store is not asked.
		reached := outcome{}
		if !route.reads {
			reached = agentRefused
		}

		switch {
		case route.grant:
			holds := string(route.scope)
			cases = append(cases,
				grantCase{route.name + ": the token and the agent hold the scope", route.name,
					grantSpec{scope: "profile " + holds, agentScopes: scopes(route.scope)}, reached.status, reached.code},
				grantCase{route.name + ": the token lacks the scope", route.name,
					grantSpec{scope: "profile", agentScopes: loginAgent()}, lacks.status, lacks.code},
				grantCase{route.name + ": the token holds another scope only", route.name,
					grantSpec{scope: "profile agent:read", agentScopes: loginAgent()}, lacks.status, lacks.code},
				grantCase{route.name + ": the agent lacks the scope", route.name,
					grantSpec{scope: everyLoginScope, agentScopes: scopes(scope.AgentRead)}, lacks.status, lacks.code},
				grantCase{route.name + ": the agent's list is empty", route.name,
					grantSpec{scope: everyLoginScope, agentScopes: scopes()}, lacks.status, lacks.code},
				grantCase{route.name + ": a member with everything is let in, no role is needed", route.name,
					grantSpec{scope: everyLoginScope, agentScopes: loginAgent(), role: roleMember}, reached.status, reached.code},
				grantCase{route.name + ": an administrator is no different", route.name, generous, reached.status, reached.code},
			)
		default:
			cases = append(cases, grantCase{route.name + ": refused whatever the grant holds", route.name, generous,
				http.StatusForbidden, auth.CodeOAuthNotAccepted})
		}
	}

	return slices.Concat(cases, userHeldCases())
}

// userHeldCases is the same permission table for a token whose grant the user
// holds (a trusted client's): it has no agent, so no agent list can lack the scope
// or narrow it, and the token's list alone decides. It is let in on a route that
// opted in, refused on every other with the OAuth code, and the refusal of agents
// (WithoutAgents) does not apply to it because it has none: it is the user.
func userHeldCases() []grantCase {
	generous := grantSpec{scope: everyLoginScope, role: roleAdmin, noAgent: true}
	lacks := outcome{status: http.StatusForbidden, code: auth.CodeInsufficientScope}
	held := func(tokenScope, role string) grantSpec {
		return grantSpec{scope: tokenScope, role: role, noAgent: true}
	}

	var cases []grantCase

	for _, route := range catalog() {
		if !route.grant {
			cases = append(cases, grantCase{"user-held, " + route.name + ": refused whatever the grant holds", route.name,
				generous, http.StatusForbidden, auth.CodeOAuthNotAccepted})

			continue
		}

		holds := string(route.scope)
		cases = append(cases,
			grantCase{"user-held, " + route.name + ": the token holds the scope", route.name,
				held("profile "+holds, ""), 0, ""},
			grantCase{"user-held, " + route.name + ": the token lacks the scope", route.name,
				held("profile", ""), lacks.status, lacks.code},
			grantCase{"user-held, " + route.name + ": the token holds another scope only", route.name,
				held("profile agent:read", ""), lacks.status, lacks.code},
			grantCase{"user-held, " + route.name + ": the OAuth words alone hold nothing", route.name,
				held("openid profile email", ""), lacks.status, lacks.code},
			grantCase{"user-held, " + route.name + ": an app scope is no authsu scope", route.name,
				held("profile pages:read pages:write", ""), lacks.status, lacks.code},
			grantCase{"user-held, " + route.name + ": no scope at all", route.name,
				held("", ""), lacks.status, lacks.code},
			grantCase{"user-held, " + route.name + ": a member with everything is let in", route.name,
				held(everyLoginScope, roleMember), 0, ""},
			grantCase{"user-held, " + route.name + ": an administrator is no different", route.name, generous, 0, ""},
		)
	}

	return cases
}

// TestGrantAtTheCatalog is the permission table of a grant over every route.
func TestGrantAtTheCatalog(t *testing.T) {
	t.Parallel()

	names := map[string]bool{}

	for _, test := range grantCases() {
		if names[test.name] {
			t.Fatalf("two cases are named %q", test.name)
		}

		names[test.name] = true

		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			at := slices.IndexFunc(catalog(), func(route catalogRoute) bool { return route.name == test.route })
			route := catalog()[at]

			rg := newRig(t)
			rec := rg.serve(request{
				method: route.method, target: route.target, body: route.body, authorization: rg.signInGrant(test.spec),
			})

			if test.status == 0 {
				if len(rg.store.calls) != 1 {
					t.Errorf("store calls = %q (status %d), want exactly one", rg.store.calls, rec.Code)
				}

				return
			}

			wantRefused(t, rg, rec, test.code)
		})
	}
}

// TestGrantActsAsTheUser: an OAuth token that runs a route is the user to the
// store: it is asked as the token's user, never as the agent, and with NO platform
// role (an empty one), whatever the user's role is. The platform administrator's
// override is a power of the user's own session or key; an OAuth token manages
// only the sandboxes its user administers (auth.Principal.PlatformRole, and the
// write's own condition, store.platformOverride). The same routes asked with a
// session or a key pass the platform role, which is how the token's kind is told
// apart. A token an agent holds reaches the reads this way, and the two writes
// only when the user holds it (TestGrantHeldByAnAgentIsRefusedWhereAgentsAre).
func TestGrantActsAsTheUser(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		route  string
		prefix string
	}{
		{"create sandbox", "create sandbox", "CreateSandbox id=" + newID + " name=Scratch creator=" + userID},
		{"list orgs", "list orgs", "ListOrgs caller=" + userID + " role= "},
		{"get org", "get org", "GetOrg id=" + orgID + " caller=" + userID + " role="},
		{"delete sandbox", "delete sandbox", "DeleteSandbox id=" + orgID + " caller=" + userID + " role="},
	}

	// Whatever the user's role, and whoever holds the grant: the admin user's
	// token is no administrator either, and a token the user holds is asked as the
	// user and not as an agent that does not exist.
	for _, holder := range []string{"held by an agent", "held by the user"} {
		for _, user := range []string{roleMember, roleAdmin} {
			spec := grantSpec{
				scope: everyLoginScope, agentScopes: loginAgent(), role: user, noAgent: holder == "held by the user",
			}

			for _, test := range tests {
				if holder == "held by an agent" && (test.route == "create sandbox" || test.route == "delete sandbox") {
					continue // refused as an agent's: TestGrantHeldByAnAgentIsRefusedWhereAgentsAre
				}

				t.Run(holder+"/"+user+"/"+test.name, func(t *testing.T) {
					t.Parallel()

					at := slices.IndexFunc(catalog(), func(route catalogRoute) bool { return route.name == test.route })
					route := catalog()[at]

					rg := newRig(t)
					rg.serve(request{
						method: route.method, target: route.target, body: route.body, authorization: rg.signInGrant(spec),
					})

					if len(rg.store.calls) != 1 || !strings.HasPrefix(rg.store.calls[0], test.prefix) ||
						strings.Contains(rg.store.calls[0], "role=admin") {
						t.Errorf("store calls = %q, want one starting %q, with no platform role", rg.store.calls, test.prefix)
					}
				})
			}
		}
	}
}

// TestGrantDeletesOnlyASandboxTheUserAdministers: whose sandbox an OAuth token the
// user holds may delete is the store's answer for the user, mapped as for a
// session: another user's, or one that does not exist, is not found; a standard
// organization is never deleted. (A token an agent holds never reaches the store
// here: TestGrantHeldByAnAgentIsRefusedWhereAgentsAre.)
func TestGrantDeletesOnlyASandboxTheUserAdministers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"another user's sandbox is not found", store.ErrNotFound, http.StatusNotFound, "org_not_found"},
		{"a sandbox the user sees and does not administer", store.ErrNotAdmin, http.StatusForbidden, "org_admin_required"},
		{"a standard organization", store.ErrNotSandbox, http.StatusConflict, "org_not_sandbox"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.store.remove = reply[store.Org]{err: test.err}

			rec := rg.serve(request{
				method: http.MethodDelete, target: "/api/org/" + sandboxID,
				authorization: rg.signInGrant(grantSpec{scope: everyLoginScope, noAgent: true}),
			})

			if rec.Code != test.status || len(rg.logged) != 1 || rg.logged[0].Code != test.code {
				t.Errorf("= %d, logged %v; want %d %q", rec.Code, rg.logged, test.status, test.code)
			}
		})
	}
}

// TestGrantHeldByAnAgentIsRefusedWhereAgentsAre: an OAuth token an agent holds is
// an agent, so on the two writes that refuse agents it is refused with the
// agent's 403, whatever it and its agent hold and whatever the user's role, and
// the store is never asked. The same token held by the user is let in
// (TestGrantAtTheCatalog), which is the whole difference.
func TestGrantHeldByAnAgentIsRefusedWhereAgentsAre(t *testing.T) {
	t.Parallel()

	for _, route := range catalog() {
		if !route.grant || route.reads {
			continue
		}

		for _, role := range []string{roleMember, roleAdmin} {
			t.Run(route.name+"/"+role, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rec := rg.serve(request{
					method: route.method, target: route.target, body: route.body,
					authorization: rg.signInGrant(grantSpec{scope: everyLoginScope, agentScopes: loginAgent(), role: role}),
				})

				wantRefused(t, rg, rec, auth.CodeForbidden)

				if len(rg.store.calls) != 0 {
					t.Errorf("store calls = %q, want none", rg.store.calls)
				}
			})
		}
	}
}

// TestAgentKeysStillRefusedWhereTheyWere: an agent's API key, whatever scopes it
// and its agent hold, is refused on the writes that refuse agents, as an OAuth
// token an agent holds is, and a sandboxed agent everywhere.
func TestAgentKeysStillRefusedWhereTheyWere(t *testing.T) {
	t.Parallel()

	for _, route := range catalog() {
		if !route.grant || route.reads {
			continue
		}

		for name, sandbox := range map[string]string{"an agent key": "", "an agent key of a sandbox": sandboxID} {
			t.Run(route.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				header := rg.signInKey(keySpec{
					scope: loginAgent(), agent: "agent-1", agentScopes: loginAgent(), sandbox: sandbox,
				})

				code := auth.CodeForbidden
				if sandbox != "" {
					code = auth.CodeSandboxConfined
				}

				wantRefused(t, rg, rg.serve(request{
					method: route.method, target: route.target, body: route.body, authorization: header,
				}), code)
			})
		}
	}
}

// TestGrantAndSessionAreNotMixed: a request carrying a grant's token and a
// session cookie is ambiguous and is refused before any route runs.
func TestGrantAndSessionAreNotMixed(t *testing.T) {
	t.Parallel()

	for _, noAgent := range []bool{false, true} {
		t.Run(fmt.Sprintf("user-held %t", noAgent), func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rec := rg.serve(request{
				method: http.MethodGet, target: "/api/org", cookies: []*http.Cookie{rg.signIn(otherID, roleMember)},
				authorization: rg.signInGrant(grantSpec{scope: everyLoginScope, agentScopes: loginAgent(), noAgent: noAgent}),
			})

			if rec.Code != http.StatusUnauthorized || len(rg.store.calls) != 0 {
				t.Errorf("= %d, store calls %q; want 401 and none", rec.Code, rg.store.calls)
			}
		})
	}
}
