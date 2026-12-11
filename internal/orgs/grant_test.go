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
// (docs/oauth_design.md).

// everyLoginScope is the token text of an OAuth token that holds every authsu
// scope an app's grant may name for the organization routes and the agent routes.
const everyLoginScope = "profile sandbox:create sandbox:revoke org:read org:update agent:create agent:read directory:read " +
	"member:read member:update member:revoke"

// loginAgent is the list of an agent that holds a grant: every scope the token may name.
func loginAgent() scope.List {
	return scopes(scope.SandboxCreate, scope.SandboxRevoke, scope.OrgRead, scope.OrgUpdate, scope.AgentCreate, scope.AgentRead,
		scope.DirectoryRead, scope.MemberRead, scope.MemberUpdate, scope.MemberRevoke)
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

// grantCases: an OAuth route is permitted when the token and the agent that holds
// its grant both hold the scope; every other route is refused with the OAuth code.
// The same table is run for a user-held token (userHeldCases).
func grantCases() []grantCase {
	generous := grantSpec{scope: everyLoginScope, agentScopes: loginAgent(), role: roleAdmin}
	lacks := outcome{status: http.StatusForbidden, code: auth.CodeInsufficientScope}

	var cases []grantCase

	for _, route := range plainCatalog() {
		// reached is what holding the scope gets: the route runs.
		reached := outcome{}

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

// userHeldCases is the permission table for a token the user holds: it has no
// agent, so the token's list alone decides.
func userHeldCases() []grantCase {
	generous := grantSpec{scope: everyLoginScope, role: roleAdmin, noAgent: true}
	lacks := outcome{status: http.StatusForbidden, code: auth.CodeInsufficientScope}
	held := func(tokenScope, role string) grantSpec {
		return grantSpec{scope: tokenScope, role: role, noAgent: true}
	}

	var cases []grantCase

	for _, route := range plainCatalog() {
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

// TestGrantAtTheCatalog is the permission table of a grant over every plain route.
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

			at := slices.IndexFunc(plainCatalog(), func(route catalogRoute) bool { return route.name == test.route })
			route := plainCatalog()[at]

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

// TestGrantActsAsTheUser: an OAuth token is asked of the store as the token's
// user, never as the agent, and on a plain route with no platform reach whatever the user's role:
// the platform reach belongs to a route under /api/admin.
func TestGrantActsAsTheUser(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		route  string
		prefix string
	}{
		{"create sandbox", "create sandbox", "CreateSandbox id=" + newID + " name=Scratch creator=" + userID},
		{"list orgs", "list orgs", "ListOrgs caller=" + userID + " override=false "},
		{"get org", "get org", "GetOrg id=" + orgID + " caller=" + userID + " override=false"},
		{"delete sandbox", "delete sandbox", "DeleteSandbox id=" + orgID + " caller=" + userID + " override=false"},
		{"rename org", "rename org", "RenameOrg id=" + orgID + " name=New caller=" + userID + " override=false"},
		{"list members", "list members", "ListMembers id=" + orgID + " caller=" + userID + " override=false"},
		{"set member admin", "set member admin",
			"SetMemberAdmin id=" + otherID + " admin=true caller=" + userID + " override=false"},
		{"revoke member", "revoke member", "RevokeMember id=" + otherID + " caller=" + userID + " override=false"},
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
				t.Run(holder+"/"+user+"/"+test.name, func(t *testing.T) {
					t.Parallel()

					at := slices.IndexFunc(plainCatalog(), func(route catalogRoute) bool { return route.name == test.route })
					route := plainCatalog()[at]

					rg := newRig(t)
					rg.serve(request{
						method: route.method, target: route.target, body: route.body, authorization: rg.signInGrant(spec),
					})

					if len(rg.store.calls) != 1 || !strings.HasPrefix(rg.store.calls[0], test.prefix) {
						t.Errorf("store calls = %q, want one starting %q, with no override", rg.store.calls, test.prefix)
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

// TestAnAdministratorsGrantReachesThePlatformRoutes: an OAuth token reaches a route under /api/admin exactly as a
// session does: its user must be a platform administrator and the token must hold the route's scope, and then the
// store is asked as that user with the platform reach. What stops a token acting beyond its holder is the approval
// the gated writes need, not the kind of credential.
func TestAnAdministratorsGrantReachesThePlatformRoutes(t *testing.T) {
	t.Parallel()

	for _, route := range adminCatalog() {
		tests := []struct {
			name   string
			spec   grantSpec
			status int
			code   string
		}{
			{"an administrator's token with the scope",
				grantSpec{scope: "profile " + string(route.scope), role: roleAdmin, noAgent: true}, 0, ""},
			{"an administrator's agent's token with the scope",
				grantSpec{
					scope: "profile " + string(route.scope), agentScopes: scopes(route.scope), role: roleAdmin,
				}, 0, ""},
			{"a member's token with the scope",
				grantSpec{scope: "profile " + string(route.scope), role: roleMember, noAgent: true},
				http.StatusForbidden, auth.CodeForbidden},
			{"an administrator's token without the scope",
				grantSpec{scope: "profile", role: roleAdmin, noAgent: true},
				http.StatusForbidden, auth.CodeInsufficientScope},
		}

		for _, test := range tests {
			t.Run(route.name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rec := rg.serve(request{
					method: route.method, target: route.target, body: route.body, authorization: rg.signInGrant(test.spec),
				})

				if test.status == 0 {
					if len(rg.store.calls) != 1 || !strings.Contains(rg.store.calls[0], "caller="+userID+" override=true") {
						t.Errorf("store calls = %q (status %d), want one as the user with the platform reach",
							rg.store.calls, rec.Code)
					}

					return
				}

				if rec.Code != test.status || len(rg.logged) != 1 || rg.logged[0].Code != test.code {
					t.Errorf("= %d, logged %v; want %d %q", rec.Code, rg.logged, test.status, test.code)
				}

				wantCalls(t, rg.store.calls, nil)
			})
		}
	}
}
