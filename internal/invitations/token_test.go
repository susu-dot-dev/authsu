package invitations_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

const allInvitationScopes = "invitation:read invitation:create invitation:update invitation:revoke"

// routeScopes is the scope each route needs.
func routeScopes() map[string]scope.Scope {
	return map[string]scope.Scope{
		opList: scope.InvitationRead, opCreate: scope.InvitationCreate, opGet: scope.InvitationRead,
		opUpdate: scope.InvitationUpdate, opRevoke: scope.InvitationRevoke, opRecovery: scope.InvitationCreate,
	}
}

// tokenCase is an OAuth access token presented to a route.
type tokenCase struct {
	name string
	// spec builds the token; own is the scope the route needs.
	spec func(own scope.Scope) tokenSpec
	// status and code are the answer; 0 means the route runs.
	status int
	code   string
}

// tokenCases are what every route answers a token, by the token's scope, the
// account's role and the agent that holds the grant.
func tokenCases() []tokenCase {
	admin := func(scopes string) func(scope.Scope) tokenSpec {
		return func(own scope.Scope) tokenSpec {
			return tokenSpec{scopes: replaceOwn(scopes, own), role: auth.RoleAdmin}
		}
	}

	agent := func(scopes string, list ...string) func(scope.Scope) tokenSpec {
		return func(own scope.Scope) tokenSpec {
			held := make(scope.List, 0, len(list))
			for _, entry := range list {
				held = append(held, replaceOwn(entry, own))
			}

			return tokenSpec{scopes: replaceOwn(scopes, own), role: auth.RoleAdmin, agent: true, agentScopes: held}
		}
	}

	member := func(scopes, role string) func(scope.Scope) tokenSpec {
		return func(own scope.Scope) tokenSpec { return tokenSpec{scopes: replaceOwn(scopes, own), role: role} }
	}

	lacks := http.StatusForbidden

	return []tokenCase{
		{"an administrator's token holding the scope", admin("profile @"), 0, ""},
		{"the scope beside others", admin("openid profile email org:read @ agent:read"), 0, ""},
		{"a token lacking the scope", admin("profile org:read"), lacks, auth.CodeInsufficientScope},
		{"the OAuth words alone", admin("openid profile email"), lacks, auth.CodeInsufficientScope},
		{"an app scope is no authsu scope", admin("profile pages:read pages:write"), lacks, auth.CodeInsufficientScope},
		{"no scope at all", admin(""), lacks, auth.CodeInsufficientScope},
		{"a user scope only", admin("user:read user:revoke"), lacks, auth.CodeInsufficientScope},
		{"a member's token holding the scope", member("profile @", roleMember), lacks, auth.CodeForbidden},
		{"a member's token with every scope", member(allInvitationScopes, roleMember), lacks, auth.CodeForbidden},
		{"an account with no role", member("profile @", ""), lacks, auth.CodeForbidden},
		{"an agent's token, both lists holding the scope", agent("profile @", "@"), 0, ""},
		{"an agent's list lacking the scope", agent("profile @", "agent:read"), lacks, auth.CodeInsufficientScope},
		{"an agent with an empty list", agent("profile @"), lacks, auth.CodeInsufficientScope},
	}
}

// replaceOwn replaces the "@" placeholder with the scope the route needs.
func replaceOwn[T ~string](text T, own scope.Scope) T {
	out := make([]byte, 0, len(text)+len(own))

	for i := range len(text) {
		if text[i] == '@' {
			out = append(out, own...)

			continue
		}

		out = append(out, text[i])
	}

	return T(out)
}

// TestEveryRouteThatTakesATokenJudgesIt: every route answers a token by its scope, the
// account's role and its agent, and a refused token never reaches the store, the entropy or the clock.
func TestEveryRouteThatTakesATokenJudgesIt(t *testing.T) {
	t.Parallel()

	for _, route := range allRoutes(t) {
		for _, tc := range tokenCases() {
			t.Run(route.name+": "+tc.name, func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				programmed(harn)

				authorization := harn.token(tc.spec(routeScopes()[route.name]))
				rec := harn.do(request{
					method: route.method, target: route.target, body: route.body, authorization: authorization, contentType: "",
				})

				if tc.status == 0 {
					wantRan(t, harn, rec, route.success)

					return
				}

				wantError(t, harn, rec, tc.status, tc.code, tc.code)
				wantUntouched(t, harn)
			})
		}
	}
}

func wantRan(t *testing.T, harn *harness, rec *httptest.ResponseRecorder, status int) {
	t.Helper()

	if rec.Code != status || len(harn.store.calls) != 1 {
		t.Fatalf("response = %d %s, store calls = %v, want %d and one call", rec.Code, rec.Body, harn.opsCalled(), status)
	}
}

// wantUntouched checks that a refused request ran nothing: no store call, no entropy, no id, no clock.
func wantUntouched(t *testing.T, harn *harness) {
	t.Helper()

	if len(harn.store.calls) != 0 || harn.entropy.taken != 0 || harn.idCalls != 0 || harn.clock.calls != 0 {
		t.Errorf("a refused token ran the route: store %v, entropy %d, ids %d, clock %d",
			harn.opsCalled(), harn.entropy.taken, harn.idCalls, harn.clock.calls)
	}
}
