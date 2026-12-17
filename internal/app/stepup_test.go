//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package app_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// insertApproval is the fragment of the statement that stores a pending approval.
const insertApproval = "INSERT INTO approvals"

// insertEvent is the fragment of the statement that records an audit event.
const insertEvent = "INSERT INTO audit_events"

const (
	revokeUserName       = "revoke a user"
	revokeInvitationName = "revoke an invitation"
)

// gatedRoute is a route that needs its owner's approval, as the real app serves it: how a client reaches it over
// REST and as an MCP tool, who asks, and a fragment of the statement of its change, which must never run without one.
type gatedRoute struct {
	name, method, path, body string
	// scope is what an API key needs to reach it, and tool and arguments are how the MCP endpoint reaches it; a route
	// with no tool is reached over REST only.
	scope, tool, arguments string
	// role is the role of the account that asks: an administrator for a route that needs one, else a member.
	role string
	// change is a fragment of the statement the change runs.
	change string
	// unaudited is true for a route whose write records no event of its own, so it has none to name the approval.
	unaudited bool
	// sessionExempt is true for a route the person at a session is not asked to approve, so a request of its own
	// kind is made with a key, which is.
	sessionExempt bool
}

// credential is how the route's approval is asked for: the person at a session where the route asks sessions, and a
// user's own key where it exempts them, as that is the credential the route always asks.
type credential struct {
	step    step
	request request
}

// asking signs in as the asker the route's approval is asked of.
func (r gatedRoute) asking(t *testing.T) credential {
	t.Helper()

	if !r.sessionExempt {
		signedIn := newSession(t, r.asker())

		return credential{
			step:    signedIn.activeSessionStep(r.role),
			request: request{method: r.method, path: r.path, body: r.body, cookies: []*http.Cookie{signedIn.cookie}},
		}
	}

	key := newAPIKey(t)

	return credential{
		step: key.keyStep(r.asker(), r.role, "", "", `["`+r.scope+`"]`),
		request: request{
			method: r.method, path: r.path, body: r.body, headers: key.headers,
		},
	}
}

// asker is the account that asks for the route.
func (r gatedRoute) asker() string {
	if r.role == roleAdmin {
		return adminID
	}

	return memberID
}

// gatedTools are the gated routes an MCP tool reaches.
func gatedTools() []gatedRoute {
	var out []gatedRoute

	for _, route := range gatedRoutes() {
		if route.tool != "" {
			out = append(out, route)
		}
	}

	return out
}

func gatedRoutes() []gatedRoute {
	routes := slices.Concat(plainGatedRoutes(), platformGatedRoutes(), scimGatedRoutes(), ownGatedRoutes())

	for i := range routes {
		routes[i].sessionExempt = slices.Contains(sessionExemptNames(), routes[i].name)
	}

	return routes
}

// sessionExemptNames are the gated routes the person at a session is not asked to approve: acting on their own keys,
// agents and sandboxes. Everything else is confirmed whoever asks, so that what they hold over other people is.
func sessionExemptNames() []string {
	return []string{
		"issue a key", "rename a key", "revoke a key", "create an agent", "change an agent", "revoke an agent",
		"delete a sandbox",
	}
}

// plainGatedRoutes are the routes of invitations, accounts, organizations and members for the caller's own reach.
func plainGatedRoutes() []gatedRoute {
	return []gatedRoute{
		{
			name: revokeUserName, method: http.MethodDelete, path: "/api/user/" + someID, scope: scopeUserRevoke,
			tool: "revoke_user", arguments: `{"id":"` + someID + `"}`, role: roleAdmin, change: selectTarget,
		},
		{
			name: revokeInvitationName, method: http.MethodDelete, path: "/api/invitation/" + someID,
			scope: "invitation:revoke", tool: "revoke_invitation", arguments: `{"id":"` + someID + `"}`,
			role: roleAdmin, change: revokeToken,
		},
		{
			name: "revoke a member", method: http.MethodDelete, path: "/api/member/" + someID, scope: scopeMemberRevoke,
			tool: "revoke_member", arguments: `{"id":"` + someID + `"}`, role: roleMember, change: selectTarget,
		},
		{
			name: "set a member's admin", method: http.MethodPatch, path: "/api/member/" + someID,
			body: `{"admin":true}`, scope: scopeMemberUpdate, tool: "set_member_admin",
			arguments: `{"id":"` + someID + `","admin":true}`, role: roleMember, change: selectTarget,
		},
		{
			name: "rename an organization", method: http.MethodPatch, path: "/api/org/" + someID,
			body: `{"name":"New"}`, scope: scopeOrgUpdate, tool: "rename_org",
			arguments: `{"id":"` + someID + `","name":"New"}`, role: roleMember, change: "UPDATE orgs SET name",
			unaudited: true,
		},
		{
			name: "delete a sandbox", method: http.MethodDelete, path: "/api/org/" + someID, scope: scopeSandboxRevoke,
			tool: "delete_sandbox", arguments: `{"id":"` + someID + `"}`, role: roleMember, change: sandboxDeletion,
		},
	}
}

// scimGatedRoutes are the routes of the outbound SCIM receivers, all for platform administrators.
func scimGatedRoutes() []gatedRoute {
	return []gatedRoute{
		{
			name: "register a SCIM receiver", method: http.MethodPost, path: "/api/scim/receiver",
			body:  `{"description":"Pages","baseUrl":"https://pages.example/scim/v2"}`,
			scope: "scim:create", tool: "create_scim_receiver",
			arguments: `{"description":"Pages","baseUrl":"https://pages.example/scim/v2"}`,
			role:      roleAdmin, change: insertSCIMReceiver,
		},
		{
			name: "remove a SCIM receiver", method: http.MethodDelete, path: "/api/scim/receiver/" + someID,
			scope: "scim:revoke", tool: "delete_scim_receiver", arguments: `{"id":"` + someID + `"}`,
			role: roleAdmin, change: "DELETE FROM scim_receivers",
		},
	}
}

// platformGatedRoutes are the platform administrator's copies of the organization and member routes.
func platformGatedRoutes() []gatedRoute {
	return []gatedRoute{
		{
			name: "platform: revoke a member", method: http.MethodDelete, path: "/api/admin/member/" + someID,
			scope: scopeMemberRevoke, role: roleAdmin, change: selectTarget,
		},
		{
			name: "platform: set a member's admin", method: http.MethodPatch, path: "/api/admin/member/" + someID,
			body: `{"admin":true}`, scope: scopeMemberUpdate, role: roleAdmin, change: selectTarget,
		},
		{
			name: "platform: rename an organization", method: http.MethodPatch, path: "/api/admin/org/" + someID,
			body: `{"name":"New"}`, scope: scopeOrgUpdate, role: roleAdmin, change: "UPDATE orgs SET name",
			unaudited: true,
		},
		{
			name: "platform: delete a sandbox", method: http.MethodDelete, path: "/api/admin/org/" + someID,
			scope: scopeSandboxRevoke, role: roleAdmin, change: sandboxDeletion,
		},
	}
}

// ownGatedRoutes are the routes of the caller's own keys and agents.
func ownGatedRoutes() []gatedRoute {
	return []gatedRoute{
		{
			name: "issue a key", method: http.MethodPost, path: "/api/key", body: `{"name":"ci"}`, scope: "key:create",
			role: roleMember, change: "INSERT INTO secrets",
		},
		{
			name: "rename a key", method: http.MethodPatch, path: "/api/key/" + someID, body: `{"name":"ci"}`,
			scope: "key:update", role: roleMember, change: "UPDATE api_keys",
		},
		{
			name: "revoke a key", method: http.MethodDelete, path: "/api/key/" + someID, scope: "key:revoke",
			role: roleMember, change: "UPDATE secrets",
		},
		{
			name: "create an agent", method: http.MethodPost, path: "/api/agent", body: `{"name":"assistant"}`,
			scope: "agent:create", role: roleMember, change: "INSERT INTO agents",
		},
		{
			name: "change an agent", method: http.MethodPatch, path: "/api/agent/" + someID, body: `{"name":"renamed"}`,
			scope: "agent:update", role: roleMember, change: agentChange,
		},
		{
			name: "revoke an agent", method: http.MethodDelete, path: "/api/agent/" + someID, scope: "agent:revoke",
			role: roleMember, change: "UPDATE agents",
		},
	}
}

// pendingStep is the lookup that finds the request's approval still waiting for its owner.
func pendingStep() step {
	return step{match: matchApproval, results: rows([]any{approvalRowID, nil}), err: nil}
}

// noneStep is the lookup that finds no approval of the request.
func noneStep() step { return step{match: matchApproval, results: rows(), err: nil} }

// storedStep is the batch that stores a pending approval, the event that records it, and the read of the owner's
// standing that follows them.
func storedStep() step {
	return step{
		match: "DELETE FROM approvals WHERE id IN",
		results: []store.Result{
			{Changes: 0, Rows: nil}, {Changes: 1, Rows: nil}, {Changes: 1, Rows: nil}, {Changes: 0, Rows: nil},
		}, err: nil,
	}
}

// lostStep is the batch that uses an approval up when another request used it first: nothing was deleted.
func lostStep() step {
	return step{match: redeemApproval, results: []store.Result{{Changes: 0, Rows: nil}, {Changes: 0, Rows: nil}}, err: nil}
}

// approvalNeeded is the approval a 403 approval_needed names, failing the test for any other answer.
func approvalNeeded(t *testing.T, code int, body string) string {
	t.Helper()

	var got struct {
		Error struct {
			Code string            `json:"code"`
			Data map[string]string `json:"data"`
		} `json:"error"`
	}

	err := json.Unmarshal([]byte(body), &got)
	if code != http.StatusForbidden || err != nil || got.Error.Code != "approval_needed" ||
		got.Error.Data["approvalId"] == "" {
		t.Fatalf("response = %d %s (%v), want 403 approval_needed naming an approval", code, body, err)
	}

	return got.Error.Data["approvalId"]
}

// TestAGatedRouteWithoutAnApprovalWritesNothing: for each gated route, a request that finds no approval stores a
// pending one and is refused naming it; one that finds its approval still waiting is refused naming that one and
// stores none; and one whose approval another request used first is told it needs one. In none of them is the
// change sent to the database.
func TestAGatedRouteWithoutAnApprovalWritesNothing(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		// steps follow the session read and are all the database is asked.
		steps []step
		// wantID is the approval the refusal names, or "" for one the app chose.
		wantID string
		// stored is whether a pending approval is stored.
		stored bool
	}{
		{"no approval is found", []step{noneStep(), storedStep()}, "", true},
		{"the approval is still waiting", []step{pendingStep()}, approvalRowID, false},
		{"the approval was used by another request first",
			[]step{approvedSteps()[0], lostStep(), storedStep()}, "", true},
	}

	for _, route := range gatedRoutes() {
		for _, tc := range cases {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				asking := route.asking(t)
				script := append([]step{asking.step}, tc.steps...)

				h := newHarness(t, fullEnv(), script...)
				rec := h.do(asking.request)

				id := approvalNeeded(t, rec.Code, rec.Body.String())
				if tc.wantID != "" && id != tc.wantID {
					t.Errorf("the refusal names %s, want the waiting approval %s", id, tc.wantID)
				}

				if got := h.exec.callCount(); got != len(script) {
					t.Errorf("Exec calls = %d, want the %d scripted", got, len(script))
				}

				if h.ran(route.change) {
					t.Errorf("the change ran without an approval")
				}

				if h.ran(insertApproval) != tc.stored {
					t.Errorf("stored a pending approval = %t, want %t", h.ran(insertApproval), tc.stored)
				}
			})
		}
	}
}

// exemptRoutes are the gated routes the person at a session is not asked to approve.
func exemptRoutes() []gatedRoute {
	var out []gatedRoute

	for _, route := range gatedRoutes() {
		if route.sessionExempt {
			out = append(out, route)
		}
	}

	return out
}

// sessionAnswer is the database's answer to the write of a route a session is exempt from. Each is scripted as the
// mcp tests script the same write, so the handler reads back what it expects and answers.
func sessionAnswer(t *testing.T, change string) []store.Result {
	t.Helper()

	switch change {
	case "INSERT INTO secrets":
		return createBatch()
	case "UPDATE api_keys", "UPDATE secrets":
		return writtenThenRead(2, keyReadRow())
	case "INSERT INTO agents":
		return createdAgentBatch(`["default:agent"]`)
	case agentChange:
		return writtenThenRead(3, agentReadRow())
	case "UPDATE agents":
		return revokedAgentBatch()
	case sandboxDeletion:
		return sandboxDeletedBatch()
	}

	t.Fatalf("no answer scripted for %q", change)

	return nil
}

// TestASessionIsNotAskedForAnApprovalOnItsOwnRoutes: through the real wiring, the person at a session reaches the
// change of a route that exempts them with no approval looked up, stored or used, and the change is sent to the
// database. The database is scripted with the session and the change alone, so any approval query would fail it.
func TestASessionIsNotAskedForAnApprovalOnItsOwnRoutes(t *testing.T) {
	t.Parallel()

	for _, route := range exemptRoutes() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			signedIn := newSession(t, route.asker())
			change := step{match: route.change, results: sessionAnswer(t, route.change), err: nil}
			h := newHarness(t, fullEnv(), signedIn.activeSessionStep(route.role), change)

			rec := h.do(request{
				method: route.method, path: route.path, body: route.body, cookies: []*http.Cookie{signedIn.cookie},
			})

			if rec.Code >= http.StatusBadRequest {
				t.Errorf("status = %d %s, want the change made for a session", rec.Code, rec.Body)
			}

			if h.ran(matchApproval) || h.ran(redeemApproval) || h.ran(insertApproval) {
				t.Errorf("an approval was looked up, used or stored for a session")
			}

			if !h.ran(route.change) {
				t.Errorf("the change did not run for a session")
			}
		})
	}
}

// toolError is the error a tool call answered with, decoded from its text, failing the test for any other answer.
func toolError(t *testing.T, rec *httptest.ResponseRecorder) (string, map[string]string) {
	t.Helper()

	var got mcpResult

	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || err != nil || !got.Result.IsError || len(got.Result.Content) == 0 {
		t.Fatalf("response = %d %s (%v), want a tool error", rec.Code, rec.Body.String(), err)
	}

	var carried struct {
		Error struct {
			Code string            `json:"code"`
			Data map[string]string `json:"data"`
		} `json:"error"`
	}

	err = json.Unmarshal([]byte(got.Result.Content[0].Text), &carried)
	if err != nil {
		t.Fatalf("tool error %s is not the route's error: %v", got.Result.Content[0].Text, err)
	}

	return carried.Error.Code, carried.Error.Data
}

// TestAGatedMCPToolWithoutAnApprovalReportsItAndWritesNothing: the MCP endpoint reaches the same gated routes, so a
// tool call without an approval is a tool error that carries the approval to decide, and the change is not run.
func TestAGatedMCPToolWithoutAnApprovalReportsItAndWritesNothing(t *testing.T) {
	t.Parallel()

	for _, route := range gatedTools() {
		t.Run(route.tool, func(t *testing.T) {
			t.Parallel()

			key := newAPIKey(t)
			read := key.keyStep(route.asker(), route.role, "", "", `["`+route.scope+`"]`)

			// The key is read for the tool call and again for the route the tool reaches.
			h := newHarness(t, fullEnv(), read, read, noneStep(), storedStep())

			code, data := toolError(t, h.do(request{
				method: http.MethodPost, path: mcpPath, body: mcpCall(route.tool, route.arguments), headers: key.headers,
			}))

			if code != "approval_needed" || data["approvalId"] == "" {
				t.Errorf("tool error = %s %v, want approval_needed naming the approval to decide", code, data)
			}

			if h.ran(route.change) || !h.ran(insertApproval) {
				t.Errorf("the change ran = %t and a pending approval was stored = %t, want false and true",
					h.ran(route.change), h.ran(insertApproval))
			}
		})
	}
}

// TestAGatedMCPToolNamesTheCommandThatApprovesIt: the tool result tells the model to run `susu approve` with the
// id of the approval the route stored, the same one its error names.
func TestAGatedMCPToolNamesTheCommandThatApprovesIt(t *testing.T) {
	t.Parallel()

	for _, route := range gatedTools() {
		t.Run(route.tool, func(t *testing.T) {
			t.Parallel()

			key := newAPIKey(t)
			read := key.keyStep(route.asker(), route.role, "", "", `["`+route.scope+`"]`)

			h := newHarness(t, fullEnv(), read, read, pendingStep())

			rec := h.do(request{
				method: http.MethodPost, path: mcpPath, body: mcpCall(route.tool, route.arguments), headers: key.headers,
			})

			var got mcpResult

			err := json.Unmarshal(rec.Body.Bytes(), &got)
			if err != nil || len(got.Result.Content) != 2 {
				t.Fatalf("response = %d %s (%v), want the route's error and an instruction", rec.Code, rec.Body.String(), err)
			}

			if want := "Run exactly `susu approve " + approvalRowID + "` in a local shell"; !strings.Contains(
				got.Result.Content[1].Text, want) {
				t.Errorf("instruction = %q, want it to say %q", got.Result.Content[1].Text, want)
			}
		})
	}
}

// TestAnApprovedRequestNamesTheApprovalInTheEventOfItsChange: the batch that uses the approval up records an
// approval.use event, and the change's own event, in the batch after it, carries the approval's id, in the column
// the migration added.
func TestAnApprovedRequestNamesTheApprovalInTheEventOfItsChange(t *testing.T) {
	t.Parallel()

	for _, route := range gatedRoutes() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			asking := route.asking(t)
			results := batchOf(7)
			if route.change == agentChange {
				// A change of an agent ends with a read of the agent as left, which must be a row.
				results = writtenThenRead(1, agentReadRow())
			}

			change := step{match: route.change, results: results, err: nil}

			h := newHarness(t, fullEnv(), append([]step{asking.step}, append(approvedSteps(), change)...)...)

			h.do(asking.request)

			calls := h.allCalls()
			if len(calls) != 4 {
				t.Fatalf("Exec calls = %d, want the session, the lookup, the use and the change", len(calls))
			}

			use := eventOf(t, calls[2])
			if use[eventArgType] != store.EventApprovalUse || use[eventArgApproval] != approvalRowID ||
				use[eventArgTarget] != approvalRowID {
				t.Errorf("the use's event = %v, want approval.use naming and targeting %s", use, approvalRowID)
			}

			if route.unaudited {
				return
			}

			changed := eventOf(t, calls[3])
			if changed[eventArgApproval] != approvalRowID {
				t.Errorf("the change's event = %v, want it to name approval %s", changed, approvalRowID)
			}
		})
	}
}

// eventOf is the arguments of the audit event statement in a batch.
func eventOf(t *testing.T, batch []store.Statement) []any {
	t.Helper()

	for _, statement := range batch {
		if strings.Contains(statement.Query, insertEvent) {
			return statement.Args
		}
	}

	t.Fatalf("no audit event in the batch %s", describe(batch))

	return nil
}
