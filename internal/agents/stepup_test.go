//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package agents_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// gatedAgentRoute is an agent route that needs the owner's approval, with the target it names.
type gatedAgentRoute struct {
	name, method, target, body string
	// kind and id are the target the approval is for.
	kind, id string
}

func gatedAgentRoutes() []gatedAgentRoute {
	return []gatedAgentRoute{
		{name: routeCreate, method: http.MethodPost, target: collection, body: bodyAssistant, kind: "none"},
		{name: routePatch, method: http.MethodPatch, target: itemPrefix + agentA1, body: bodyRenamed, kind: "agent",
			id: agentA1},
		{name: routeRevoke, method: http.MethodDelete, target: itemPrefix + agentA1, kind: "agent", id: agentA1},
	}
}

// presenter is one kind of credential: how it signs a request, and the body of the create it sends.
type presenter struct {
	name string
	sign func(*rig) request
	// createBody is the body of a create this credential sends; the public key is added to it.
	createBody string
	// firstParty is whether it is the trusted app: an OAuth token of a grant the user holds.
	firstParty bool
}

func presenters() []presenter {
	everything := scope.List{scope.DefaultSession}

	return []presenter{
		{name: "a user key", createBody: bodyAssistant,
			sign: func(rg *rig) request {
				return request{authorization: rg.signInKey(keySpec{owner: userA, role: roleMember, scope: everything})}
			}},
		{name: "an agent's key", createBody: bodyAssistant,
			sign: func(rg *rig) request { return request{authorization: agentCaller(rg, everything, everything)} }},
		{name: "an OAuth token", createBody: `{"name":"assistant","sandboxId":"` + sandboxMine + `"}`, firstParty: true,
			sign: func(rg *rig) request {
				return request{authorization: rg.signInGrant(grantSpec{
					scope: tokenAll + " agent:update agent:revoke", noAgent: true, role: roleMember,
				})}
			}},
	}
}

// gatedRoute is the gated agent route called name.
func gatedRoute(t *testing.T, name string) gatedAgentRoute {
	t.Helper()

	for _, route := range gatedAgentRoutes() {
		if route.name == name {
			return route
		}
	}

	t.Fatalf("no gated agent route %q", name)

	return gatedAgentRoute{}
}

// TestTheTrustedAppIsAskedForEverythingButARename: the app's token is spared the approval on the change route and
// on no other: it is still asked to create and to revoke an agent, which is what a stolen token would want, and an
// OAuth token an agent holds is asked for a change too.
func TestTheTrustedAppIsAskedForEverythingButARename(t *testing.T) {
	t.Parallel()

	const holds = tokenAll + " agent:update agent:revoke"

	cases := []struct {
		name   string
		spec   grantSpec
		route  string
		spared bool
	}{
		{"the app renames", grantSpec{scope: holds, noAgent: true}, routePatch, true},
		{"the app revokes", grantSpec{scope: holds, noAgent: true}, routeRevoke, false},
		{"the app creates", grantSpec{scope: holds, noAgent: true}, routeCreate, false},
		{
			"an agent's token renames",
			grantSpec{scope: holds, agentScopes: scope.List{scope.DefaultSession}.JSON()}, routePatch, false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := sandboxRig(t)
			rg.seed(userA, stored(agentA1, "alpha", 1, nil))
			rg.approvals.none()

			route := gatedRoute(t, tc.route)

			body := route.body
			if route.name == routeCreate {
				body = withPublicKey(`{"name":"assistant","sandboxId":"` + sandboxMine + `"}`)
			}

			rec := rg.withKey(rg.signInGrant(tc.spec), route.method, route.target, body)

			if tc.spared {
				a := rg.approvals
				if rec.Code != http.StatusOK || len(a.created) != 0 || len(a.matched) != 0 || rg.writes() == 0 {
					t.Errorf("response = %d %s, asked %d, looked up %d, wrote %d, want the write made with no approval",
						rec.Code, rec.Body, len(a.created), len(a.matched), rg.writes())
				}

				return
			}

			wantAskedFor(t, rg, rec)
		})
	}
}

// TestASessionIsNotAskedForAnApproval: the person at a session creates, changes and revokes their own agents with no
// approval, so nothing is asked, looked up or spent, and the write is made.
func TestASessionIsNotAskedForAnApproval(t *testing.T) {
	t.Parallel()

	for _, route := range gatedAgentRoutes() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			rg := sandboxRig(t)
			rg.seed(userA, stored(agentA1, "alpha", 1, nil))
			rg.approvals.none()

			rec := rg.as(rg.signIn(userA, roleMember), route.method, route.target, route.body)

			if rec.Code >= http.StatusBadRequest {
				t.Fatalf("response = %d %s, want the write to be made", rec.Code, rec.Body)
			}

			a := rg.approvals
			if len(a.created) != 0 || len(a.matched) != 0 || len(a.redeemed) != 0 || rg.writes() == 0 {
				t.Errorf("created %d, matched %d, used %d approvals and wrote %d times, want none and a write",
					len(a.created), len(a.matched), len(a.redeemed), rg.writes())
			}
		})
	}
}

// TestEveryAgentWriteNeedsTheOwnersApproval: without an approval an agent route stores one at the user level, naming
// the one agent it is about, and nothing is written, whoever asks: a key, an agent or an OAuth token. The one
// exception is a rename or relabel by the trusted app, an OAuth token the user holds, which the route does not ask.
func TestEveryAgentWriteNeedsTheOwnersApproval(t *testing.T) {
	t.Parallel()

	for _, route := range gatedAgentRoutes() {
		for _, who := range presenters() {
			if route.name == routePatch && who.firstParty {
				continue
			}

			t.Run(route.name+"/"+who.name, func(t *testing.T) {
				t.Parallel()

				rg := sandboxRig(t)
				rg.seed(userA, stored(agentA1, "alpha", 1, nil))
				rg.approvals.none()

				req := who.sign(rg)
				req.method, req.target, req.body = route.method, route.target, route.body

				if route.name == routeCreate {
					req.body = withPublicKey(who.createBody)
				}

				rec := rg.serve(req)

				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
					t.Fatalf("response = %d %s, want 403 approval_needed", rec.Code, rec.Body)
				}

				if rg.writes() != 0 || len(rg.issueCalls) != 0 {
					t.Errorf("a request without an approval wrote %d times and issued %d keys", rg.writes(), len(rg.issueCalls))
				}

				wantAsked(t, rg, route)
			})
		}
	}
}

// wantAsked checks that the one approval stored is the owner's, at the user level, over the target the route names.
func wantAsked(t *testing.T, rg *rig, route gatedAgentRoute) {
	t.Helper()

	if len(rg.approvals.created) != 1 {
		t.Fatalf("approvals created = %d, want one", len(rg.approvals.created))
	}

	made := rg.approvals.created[0]
	if made.Level.String() != input.ApprovalLevelUser || made.Target.Kind() != route.kind ||
		made.Target.ID() != route.id || made.UserID != userA {
		t.Errorf("approval = level %q target {%q %q} for %q, want user {%q %q} for %q", made.Level.String(),
			made.Target.Kind(), made.Target.ID(), made.UserID, route.kind, route.id, userA)
	}
}

// TestAnOwnerWhoMayNotAskIsToldNoSuchAgent: asking for an approval over an agent that is not the owner's is answered
// as the route answers an agent it does not show, so asking reveals nothing, and nothing is stored.
func TestAnOwnerWhoMayNotAskIsToldNoSuchAgent(t *testing.T) {
	t.Parallel()

	for _, route := range gatedAgentRoutes() {
		if route.id == "" {
			continue
		}

		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.approvals.none()
			rg.approvals.createErr = store.ErrApprovalStanding

			rec := rg.asAsker(route.method, route.target, route.body)

			wantCode(t, rg, rec, http.StatusNotFound, codeNotFound)

			if rg.writes() != 0 {
				t.Errorf("wrote %d times", rg.writes())
			}
		})
	}
}

// hashRow is one request compared with the table's base: the hash is the base's when same, and another when not.
type hashRow struct {
	name string
	req  askedRequest
	same bool
}

// askedRequest is a request whose approval hash is read.
type askedRequest struct{ method, target, body string }

// hashOf is the hash an owner's request is asked for, read from what the gate looks up.
func hashOf(t *testing.T, req askedRequest) string {
	t.Helper()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, "alpha", 1, nil), stored(agentA2, "beta", 2, nil))
	rg.approvals.none()
	rg.asAsker(req.method, req.target, req.body)

	if len(rg.approvals.matched) != 1 {
		t.Fatalf("matched = %d approvals for %+v, want one", len(rg.approvals.matched), req)
	}

	return string(rg.approvals.matched[0])
}

// checkHashes runs each row against the base request.
func checkHashes(t *testing.T, base askedRequest, rows []hashRow) {
	t.Helper()

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()

			if got := hashOf(t, row.req) == hashOf(t, base); got != row.same {
				t.Errorf("hash equals the base request's = %t, want %t", got, row.same)
			}
		})
	}
}

// TestAnApprovalCoversExactlyTheChangeAsked: what is changed, and to what, is part of the request, so an approval to
// rename an agent is not one to give it more app scopes, and an approval for one agent is not one for another.
func TestAnApprovalCoversExactlyTheChangeAsked(t *testing.T) {
	t.Parallel()

	patch := func(agent, body string) askedRequest {
		return askedRequest{method: http.MethodPatch, target: itemPrefix + agent, body: body}
	}

	checkHashes(t, patch(agentA1, `{"name":"x"}`), []hashRow{
		{"the name", patch(agentA1, `{"name":"y"}`), false},
		{"the agent", patch(agentA2, `{"name":"x"}`), false},
		{"the app scopes added", patch(agentA1, `{"name":"x","appScopes":["mcp:read"]}`), false},
		{"the app scopes alone", patch(agentA1, `{"appScopes":["mcp:read"]}`), false},
		{"the other app scope alone", patch(agentA1, `{"appScopes":["pages:read"]}`), false},
		{"a label added", patch(agentA1, `{"name":"x","addLabels":["a"]}`), false},
		{"a label removed", patch(agentA1, `{"name":"x","removeLabels":["a"]}`), false},
		{"a picture", patch(agentA1, `{"name":"x","picture":"sprite:s"}`), false},
		{"a cleared picture", patch(agentA1, `{"name":"x","picture":null}`), false},
		{"a library picture", patch(agentA1, `{"name":"x","picture":"picture:`+libPic1+`"}`), false},
		{"the method", askedRequest{http.MethodDelete, itemPrefix + agentA1, ""}, false},
		{"the order of members", patch(agentA1, `{"name":"x"}`), true},
	})

	// An approval for one library picture is not one for another.
	checkHashes(t, patch(agentA1, `{"name":"x","picture":"picture:`+libPic1+`"}`), []hashRow{
		{"another library picture", patch(agentA1, `{"name":"x","picture":"picture:`+libPic2+`"}`), false},
		{"the same library picture", patch(agentA1, `{"picture":"picture:`+libPic1+`","name":"x"}`), true},
	})
}

// TestAnApprovalCoversTheAgentAsItWillBeCreated: a create is hashed as resolved against who asked, so an approval
// cannot be spent on an agent with more scopes, another sandbox or another recipient for its token.
func TestAnApprovalCoversTheAgentAsItWillBeCreated(t *testing.T) {
	t.Parallel()

	create := func(body string) askedRequest {
		return askedRequest{method: http.MethodPost, target: collection, body: body}
	}

	checkHashes(t, create(`{"name":"a","appScopes":["pages:read"]}`), []hashRow{
		{"the name", create(`{"name":"b","appScopes":["pages:read"]}`), false},
		{"the app scopes", create(`{"name":"a","appScopes":["mcp:read"]}`), false},
		{"more app scopes", create(`{"name":"a","appScopes":["pages:read","mcp:read"]}`), false},
		{"no app scopes", create(`{"name":"a"}`), false},
		{"the scopes", create(`{"name":"a","appScopes":["pages:read"],"scopes":["agent:read"]}`), false},
		{"the key scopes", create(`{"name":"a","appScopes":["pages:read"],"keyScopes":["agent:read"]}`), false},
		{"a label", create(`{"name":"a","appScopes":["pages:read"],"labels":["x"]}`), false},
		{"a picture", create(`{"name":"a","appScopes":["pages:read"],"picture":"sprite:s"}`), false},
		{"a library picture", create(`{"name":"a","appScopes":["pages:read"],"picture":"picture:` + libPic1 + `"}`), false},
		{"the public key", create(`{"name":"a","appScopes":["pages:read"],"publicKey":"` + otherKey() + `"}`), false},
		{"the order of members", create(`{"appScopes":["pages:read"],"name":"a"}`), true},
	})

	// An approval for one library picture is not one for another.
	withPicture := func(id string) askedRequest {
		return create(`{"name":"a","appScopes":["pages:read"],"picture":"picture:` + id + `"}`)
	}

	checkHashes(t, withPicture(libPic1), []hashRow{
		{"another library picture", withPicture(libPic2), false},
		{"the order of members", create(
			`{"picture":"picture:` + libPic1 + `","name":"a","appScopes":["pages:read"]}`), true},
	})
}

// TestAnAgentCreatesAnAgentOnlyWithTheOwnersApproval: an agent that holds agent:create may ask to create another in
// its own sandbox, and the request is approved by its owner like any other: nothing is written until then, and the new
// agent is no broader than the creator.
func TestAnAgentCreatesAnAgentOnlyWithTheOwnersApproval(t *testing.T) {
	t.Parallel()

	creator := scope.List{string(scope.AgentCreate)}

	t.Run("without an approval", func(t *testing.T) {
		t.Parallel()

		rg := newRig(t)
		rg.seed(userA, stored(agentA1, "creator", 1, nil))
		rg.approvals.none()

		rec := rg.withKey(agentCaller(rg, creator, creator), http.MethodPost, collection, bodyAssistant)

		wantCode(t, rg, rec, http.StatusForbidden, auth.CodeApprovalNeeded)

		if rg.writes() != 0 {
			t.Errorf("a request without an approval made %d writes", rg.writes())
		}
	})

	t.Run("with one", func(t *testing.T) {
		t.Parallel()

		rg := newRig(t)
		rg.seed(userA, stored(agentA1, "creator", 1, nil))

		rec := rg.withKey(agentCaller(rg, creator, creator), http.MethodPost, collection, bodyAssistant)

		if rec.Code != http.StatusCreated {
			t.Fatalf("response = %d %s, want 201", rec.Code, rec.Body)
		}

		if len(rg.approvals.redeemed) != 1 {
			t.Errorf("redeemed = %d approvals, want the one used up", len(rg.approvals.redeemed))
		}
	})
}

// siblingCredential is a way of being the owner, as a request of the who-may table is signed.
type siblingCredential struct {
	name string
	sign func(*rig) request
	// confined is true for a credential the route's access refuses outright.
	confined bool
	// session is true for the person at a passkey session, who is not asked for an approval.
	session bool
	// firstParty is true for the trusted app, who is not asked to change an agent and is asked for the rest.
	firstParty bool
}

// siblingCredentials are the credentials of the who-may table, each holding the update and revoke scopes.
func siblingCredentials() []siblingCredential {
	holds := scope.List{string(scope.AgentUpdate), string(scope.AgentRevoke)}
	token := tokenAll + " agent:update agent:revoke"

	return []siblingCredential{
		{name: "a session", session: true, sign: func(rg *rig) request {
			return request{cookies: []*http.Cookie{rg.signIn(userA, roleMember)}}
		}},
		{name: "a user key", sign: func(rg *rig) request {
			return request{authorization: rg.signInKey(keySpec{owner: userA, role: roleMember, scope: holds})}
		}},
		{name: "an unsandboxed agent key", sign: func(rg *rig) request {
			return request{authorization: agentCaller(rg, holds, holds)}
		}},
		{name: "a sandboxed agent key", confined: true, sign: func(rg *rig) request {
			return request{authorization: rg.signInKey(keySpec{
				owner: userA, role: roleMember, scope: holds, agent: agentA1, agentScopes: holds.JSON(),
				sandbox: sandboxMine,
			})}
		}},
		{name: "an OAuth token held by an agent", sign: func(rg *rig) request {
			return request{authorization: rg.signInGrant(grantSpec{
				scope: token, agentScopes: holds.JSON(), role: roleMember,
			})}
		}},
		{name: "an OAuth token held by the user", firstParty: true, sign: func(rg *rig) request {
			return request{authorization: rg.signInGrant(grantSpec{scope: token, noAgent: true, role: roleMember})}
		}},
	}
}

// siblingAction is a change of an agent, and the store call it ends in once approved.
type siblingAction struct {
	name, method, target, body, call string
}

// siblingActions are the changes of the who-may table: of a sibling and of the agent making the request.
func siblingActions() []siblingAction {
	return []siblingAction{
		{"patch a sibling", http.MethodPatch, itemPrefix + agentA2, bodyRenamed, methodPatch},
		{"revoke a sibling", http.MethodDelete, itemPrefix + agentA2, "", methodRevoke},
		{"revoke itself", http.MethodDelete, itemPrefix + agentA1, "", methodRevoke},
		{"patch itself", http.MethodPatch, itemPrefix + agentA1, bodyRenamed, methodPatch},
	}
}

// TestWhoMayPatchOrRevokeAnAgentOnlyWithTheOwnersApproval: every credential that holds the scopes, an unsandboxed
// agent's included, may change or revoke a sibling, or itself, and only with the owner's approval of exactly that
// request; a sandboxed agent is confined and refused before an approval is asked for.
func TestWhoMayPatchOrRevokeAnAgentOnlyWithTheOwnersApproval(t *testing.T) {
	t.Parallel()

	for _, who := range siblingCredentials() {
		for _, act := range siblingActions() {
			for _, approved := range []bool{false, true} {
				t.Run(who.name+"/"+act.name+"/approved="+strconv.FormatBool(approved), func(t *testing.T) {
					t.Parallel()

					rg := sandboxRig(t)

					if !approved {
						rg.approvals.none()
					}

					req := who.sign(rg)
					req.method, req.target, req.body = act.method, act.target, act.body

					rec := rg.serve(req)

					switch {
					case who.confined:
						wantConfined(t, rg, rec)
					case who.session, who.firstParty && act.call == methodPatch:
						wantDone(t, rg, rec, act.call)
					case !approved:
						wantAskedFor(t, rg, rec)
					default:
						wantDone(t, rg, rec, act.call)
					}
				})
			}
		}
	}
}

// wantConfined checks that a confined agent is refused at the boundary, before any approval is asked about.
func wantConfined(t *testing.T, rg *rig, rec *httptest.ResponseRecorder) {
	t.Helper()

	wantCode(t, rg, rec, http.StatusForbidden, "sandbox_confined")
	rg.untouched()

	if len(rg.approvals.created) != 0 || len(rg.approvals.matched) != 0 {
		t.Errorf("a confined agent was asked about approvals: matched %d, created %d",
			len(rg.approvals.matched), len(rg.approvals.created))
	}
}

// wantAskedFor checks that a request without an approval stored one and wrote nothing.
func wantAskedFor(t *testing.T, rg *rig, rec *httptest.ResponseRecorder) {
	t.Helper()

	wantCode(t, rg, rec, http.StatusForbidden, auth.CodeApprovalNeeded)

	if rg.writes() != 0 || len(rg.approvals.created) != 1 {
		t.Errorf("wrote %d times and asked %d approvals, want none and one", rg.writes(), len(rg.approvals.created))
	}
}

// wantDone checks that an approved request made its one write, the call the action ends in.
func wantDone(t *testing.T, rg *rig, rec *httptest.ResponseRecorder, call string) {
	t.Helper()

	if rec.Code != http.StatusOK || rg.writes() != 1 || rg.store.calls[len(rg.store.calls)-1].method != call {
		t.Errorf("= %d with %d writes %+v, want the one approved %s", rec.Code, rg.writes(), rg.store.calls, call)
	}
}

// worstName is the longest name the parsers accept made of the character that grows most under JSON escaping.
func worstName() string { return strings.Repeat(`"`, input.MaxAgentNameRunes) }

// worstLabels are the most labels of the longest length, in a form that is valid for add and for remove.
func worstLabels(prefix string) []string {
	labels := make([]string, 0, input.MaxLabelsPerPatch)

	for i := range input.MaxLabelsPerPatch {
		label := fmt.Sprintf("%s%02d", prefix, i)
		labels = append(labels, label+strings.Repeat("a", input.MaxLabelBytes-len(label)))
	}

	return labels
}

// worstAppScopes is every app scope there is.
func worstAppScopes() []string { return audience.AllAppScopes().Claim() }

// worstRequests are the largest legitimate requests of the gated routes: the longest name of the characters that grow
// most under JSON escaping, the most labels, every scope and app scope, the longest picture and a sealed-to key.
func worstRequests(t *testing.T) []struct{ name, method, target, body string } {
	t.Helper()

	everyScope := make([]string, 0, len(scope.Scopes()))
	for _, s := range scope.Scopes() {
		everyScope = append(everyScope, string(s))
	}

	picture := "sprite:" + strings.Repeat("a", input.MaxSpriteBytes)

	marshal := func(v any) string {
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}

		return string(out)
	}

	return []struct{ name, method, target, body string }{
		{"create", http.MethodPost, collection, marshal(map[string]any{
			"name": worstName(), "labels": worstLabels("a"), "scopes": everyScope, "keyScopes": everyScope,
			"appScopes": worstAppScopes(), "picture": picture, "publicKey": clientKey(), "sandboxId": sandboxMine,
		})},
		{"patch", http.MethodPatch, itemPrefix + agentA1, marshal(map[string]any{
			"name": worstName(), "picture": picture, "appScopes": worstAppScopes(),
			"addLabels": worstLabels("a"), "removeLabels": worstLabels("b"),
		})},
		{"revoke", http.MethodDelete, itemPrefix + agentA1, ""},
	}
}

// TestTheLargestLegitimateRequestStoresDetailsTheApprovalAccepts: every gated route, asked with its largest
// legitimate request, stores an approval whose details the approval's own parser accepts, so a legitimate request is
// never refused as a defect of the service.
func TestTheLargestLegitimateRequestStoresDetailsTheApprovalAccepts(t *testing.T) {
	t.Parallel()

	for _, tc := range worstRequests(t) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := sandboxRig(t)
			rg.approvals.none()

			rec := rg.asAsker(tc.method, tc.target, tc.body)

			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
				t.Fatalf("response = %d %.300s, want 403 approval_needed", rec.Code, rec.Body)
			}

			if len(rg.approvals.created) != 1 {
				t.Fatalf("approvals created = %d, want one", len(rg.approvals.created))
			}

			details := rg.approvals.created[0].Details.String()

			_, err := input.ParseApprovalDetails(details)
			if err != nil {
				t.Errorf("stored details of %d bytes (bound %d) are refused: %v", len(details),
					input.MaxApprovalDetailsBytes, err)
			}
		})
	}
}
