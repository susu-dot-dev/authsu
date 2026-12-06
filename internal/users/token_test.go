package users_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

const (
	agentRowID = "01890000-0000-7000-8000-0000000000ee"
	// routeScope stands for the scope the route under test needs.
	routeScope = "<route>"
)

// tokenCase is an OAuth access token presented to a route: the token's own scope text, the account's
// role, and the agent that holds the grant, if any.
type tokenCase struct {
	name string
	// scopes is the token's scope text; for the route's own scope use the placeholder "<route>".
	scopes string
	role   string
	// agent is whether an agent holds the grant, and agentScopes is its list; "<route>" names the
	// route's scope.
	agent       bool
	agentScopes []string
	// reached is whether the route runs and the store is asked.
	reached bool
	// refusedCode is the 403's code when the route is not reached.
	refusedCode string
}

// tokenCases are what any of the users routes must answer a token. noAgents routes refuse a
// token an agent holds even when both lists name the scope.
func tokenCases(noAgents bool) []tokenCase {
	const own = routeScope

	agentReached := !noAgents
	agentCode := ""

	if noAgents {
		agentCode = auth.CodeForbidden
	}

	return []tokenCase{
		{name: "an administrator's token holding the scope", scopes: "profile " + own, role: roleAdmin, reached: true},
		{
			name: "the scope beside others", scopes: "openid profile email org:read " + own + " agent:read",
			role: roleAdmin, reached: true,
		},
		{
			name: "a token lacking the scope", scopes: "profile org:read", role: roleAdmin,
			refusedCode: auth.CodeInsufficientScope,
		},
		{
			name: "the OAuth words alone", scopes: "openid profile email", role: roleAdmin,
			refusedCode: auth.CodeInsufficientScope,
		},
		{
			name: "an app scope is no authsu scope", scopes: "profile pages:read pages:write", role: roleAdmin,
			refusedCode: auth.CodeInsufficientScope,
		},
		{name: "no scope at all", scopes: "", role: roleAdmin, refusedCode: auth.CodeInsufficientScope},
		{
			name: "a scope with different case", scopes: "USER:READ USER:REVOKE", role: roleAdmin,
			refusedCode: auth.CodeInsufficientScope,
		},
		{
			name: "a member's token holding the scope", scopes: "profile " + own, role: roleMember,
			refusedCode: auth.CodeForbidden,
		},
		{
			name: "a member's token holding every scope", scopes: "user:read user:revoke member:read", role: roleMember,
			refusedCode: auth.CodeForbidden,
		},
		{
			name: "a token whose account has no role", scopes: "profile " + own, role: "",
			refusedCode: auth.CodeForbidden,
		},
		{
			name: "an agent's token, both lists holding the scope", scopes: "profile " + own, role: roleAdmin,
			agent: true, agentScopes: []string{own}, reached: agentReached, refusedCode: agentCode,
		},
		{
			name: "an agent's list lacking the scope", scopes: "profile " + own, role: roleAdmin,
			agent: true, agentScopes: []string{"agent:read"}, refusedCode: refusedByAgentList(noAgents),
		},
		{
			name: "an agent with an empty list", scopes: "profile " + own, role: roleAdmin,
			agent: true, agentScopes: []string{}, refusedCode: refusedByAgentList(noAgents),
		},
	}
}

// refusedByAgentList is the code of a token whose agent's list does not name the scope. A route that
// refuses agents answers after the scope check, so the scope is what is refused first either way.
func refusedByAgentList(bool) string { return auth.CodeInsufficientScope }

// TestEveryRouteJudgesAnOAuthToken: each route answers a token by its scope, the account's role and
// the agent that holds the grant, never by the kind of credential, and a refused token never reaches
// the store.
func TestEveryRouteJudgesAnOAuthToken(t *testing.T) {
	t.Parallel()

	own := map[string]scope.Scope{
		opList: scope.UserRead, opSelf: scope.UserRead, opGet: scope.UserRead, opRevoke: scope.UserRevoke,
	}

	for _, rt := range routes() {
		for _, tc := range tokenCases(rt.op == opRevoke) {
			t.Run(rt.name+": "+tc.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.store.got, rg.store.revoked = userRow(targetID), userRow(targetID)

				name := string(own[rt.op])
				agentScopes := make(scope.List, 0, len(tc.agentScopes))

				for _, entry := range tc.agentScopes {
					agentScopes = append(agentScopes, strings.ReplaceAll(entry, routeScope, name))
				}

				agentID := ""
				if tc.agent {
					agentID = agentRowID
				}

				held := strings.ReplaceAll(tc.scopes, routeScope, name)
				authorization := rg.signInAgentToken(adminID, tc.role, held, agentID, agentScopes)
				rec := rg.do(request{method: rt.method, target: rt.target, authorization: authorization})

				if tc.reached {
					if rec.Code != http.StatusOK || len(rg.store.calls) != 1 {
						t.Fatalf("response = %d %s, store calls = %+v, want 200 and one call", rec.Code, rec.Body, rg.store.calls)
					}

					return
				}

				if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != tc.refusedCode {
					t.Errorf("response = %d %s, want 403 %s", rec.Code, rec.Body, tc.refusedCode)
				}

				wantCalls(t, rg.store.calls, nil)
				wantNoApprovals(t, rg)
			})
		}
	}
}

// TestAnOAuthTokenIsNeverTheAdministratorsOverride: a token reaches the store with no override, as
// the user it speaks for, on every route that asks for the actor.
func TestAnOAuthTokenIsNeverTheAdministratorsOverride(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.store.revoked = userRow(targetID)

	authorization := rg.signInToken(adminID, roleAdmin, string(scope.UserRevoke))
	rec := rg.do(request{method: http.MethodDelete, target: itemPrefix + targetID, authorization: authorization})

	if rec.Code != http.StatusOK {
		t.Fatalf("response = %d %s, want 200", rec.Code, rec.Body)
	}

	if len(rg.store.calls) != 1 || rg.store.calls[0].override || rg.store.calls[0].caller != adminID {
		t.Errorf("store calls = %+v, want one as %s with no override", rg.store.calls, adminID)
	}
}

func errorCode(t *testing.T, body []byte) string {
	t.Helper()

	var parsed struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}

	err := json.Unmarshal(body, &parsed)
	if err != nil {
		t.Fatalf("body %q is not an error: %v", body, err)
	}

	return parsed.Error.Code
}
