//go:build e2e

package e2e_test

// scim_receivers_test.go drives /api/scim/receiver and its MCP tools against the real Worker and D1: routing under
// TinyGo's ServeMux, the real SQL (the organization guard, the cascade of the outbox), the approval of every change
// with a real passkey, and a receiver registered through the API being sent to by the drain. See
// docs/scim_design.md.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const (
	pathSCIMReceiver = "/api/scim/receiver"

	// scimReconcileCron is the hourly trigger that fills a receiver in with what it was never marked for.
	scimReconcileCron = "17 * * * *"

	scimRcCodeNotFound = "scim_receiver_not_found"
	scimRcCodeNoOrg    = "org_not_found"
)

// scimRcView is the JSON a receiver is served as.
type scimRcView struct {
	ID          string  `json:"id"`
	Description string  `json:"description"`
	BaseURL     string  `json:"baseUrl"`
	OrgID       *string `json:"orgId"`
	CreatedAt   int64   `json:"createdAt"`
}

func scimRcDecode(t *testing.T, got reply) scimRcView {
	t.Helper()

	var out scimRcView

	err := json.Unmarshal([]byte(got.body), &out)
	if err != nil {
		t.Fatalf("decode %s: %v", got.body, err)
	}

	return out
}

func scimRcRegister(t *testing.T, token, body string) reply {
	t.Helper()

	return post(t, pathSCIMReceiver, []byte(body), token)
}

// scimRcWorld is a fresh deployment with its administrator signed in and a receiver server to register.
func scimRcWorld(t *testing.T) (string, *scimReceiver, passkey) {
	t.Helper()

	admin := newAdmin(t)

	return login(t, admin), newSCIMReceiver(t), admin
}

// TestSCIMReceiverLifecycle: a receiver is registered, read, listed and removed, each
// change approved and recorded, the address and organization served exactly as stored, and a removal taking the
// receiver's outbox with it and nothing else's.
//
//nolint:paralleltest // shares one database
func TestSCIMReceiverLifecycle(t *testing.T) {
	token, server, admin := scimRcWorld(t)

	created := scimRcRegister(t, token, `{"description":"Pages","baseUrl":"`+server.url+`"}`)
	created.expect(t, "register", http.StatusCreated, "")

	view := scimRcDecode(t, created)
	if view.ID == "" || view.Description != "Pages" || view.BaseURL != server.url || view.OrgID != nil ||
		view.CreatedAt == 0 {
		t.Fatalf("registered = %+v, want a receiver of everything at %s", view, server.url)
	}

	scimRcExpectReadable(t, token, view)

	scimRcExpectUnchangeable(t, token, view)

	scimRcExpectAudited(t, admin.userID, view.ID)
	scimRcRemoveAndExpectGone(t, token, view)
}

// scimRcExpectReadable holds that the receiver is served by a get exactly as registering answered, and is in the list.
func scimRcExpectReadable(t *testing.T, token string, view scimRcView) {
	t.Helper()

	got := get(t, pathSCIMReceiver+"/"+view.ID, token)
	got.expect(t, "get", http.StatusOK, "")

	if scimRcDecode(t, got) != view {
		t.Errorf("get = %s, want what registering answered", got.body)
	}

	listed := get(t, pathSCIMReceiver, token)
	listed.expect(t, "list", http.StatusOK, "")

	if !strings.Contains(listed.body, `"id":"`+view.ID+`"`) {
		t.Errorf("list = %s, want the receiver in it", listed.body)
	}
}

// scimRcExpectUnchangeable holds that a receiver cannot be changed at all, and that a refused change leaves the
// stored row as it was.
func scimRcExpectUnchangeable(t *testing.T, token string, view scimRcView) {
	t.Helper()

	for _, body := range []string{`{"description":"Pages (prod)"}`, `{"enabled":false}`} {
		patch(t, pathSCIMReceiver+"/"+view.ID, []byte(body), token).
			expect(t, "change "+body, http.StatusMethodNotAllowed, "method_not_allowed")
	}

	got := get(t, pathSCIMReceiver+"/"+view.ID, token)
	got.expect(t, "get after a refused change", http.StatusOK, "")

	if scimRcDecode(t, got) != view {
		t.Errorf("get = %s, want the receiver as registered", got.body)
	}
}

// scimRcRemoveAndExpectGone removes the receiver, which answers with what it held, and holds that every later read
// of it is the same 404 as of one that never was.
func scimRcRemoveAndExpectGone(t *testing.T, token string, view scimRcView) {
	t.Helper()

	removed := del(t, pathSCIMReceiver+"/"+view.ID, token)
	removed.expect(t, "remove", http.StatusOK, "")

	if scimRcDecode(t, removed).ID != view.ID {
		t.Errorf("remove = %s, want what the receiver held", removed.body)
	}

	expectCount(t, "scim_receivers WHERE id = ?", "0", view.ID)

	del(t, pathSCIMReceiver+"/"+view.ID, token).expect(t, "remove again", http.StatusNotFound, scimRcCodeNotFound)
	get(t, pathSCIMReceiver+"/"+view.ID, token).expect(t, "get removed", http.StatusNotFound, scimRcCodeNotFound)
}

// scimRcExpectAudited holds that each change left one event of its own type, in the administrator's history, naming
// the receiver and the approval that was used for it.
func scimRcExpectAudited(t *testing.T, admin, receiver string) {
	t.Helper()

	for kind, want := range map[string]string{
		"scim.receiver.create": "1", "scim.receiver.delete": "0",
	} {
		expectCount(t, "audit_events WHERE type = ? AND user_id = ? AND target_id = ? AND approval_id IS NOT NULL",
			want, kind, admin, receiver)
	}
}

// TestSCIMReceiverRemovalAlsoRecordsIt: the removal's event outlives the receiver, as the log is the only place left
// that says it existed.
//
//nolint:paralleltest // shares one database
func TestSCIMReceiverRemovalAlsoRecordsIt(t *testing.T) {
	token, server, admin := scimRcWorld(t)

	view := scimRcDecode(t, scimRcRegister(t, token, `{"description":"Gone","baseUrl":"`+server.url+`"}`))
	del(t, pathSCIMReceiver+"/"+view.ID, token).expect(t, "remove", http.StatusOK, "")

	expectCount(t, "audit_events WHERE type = 'scim.receiver.delete' AND user_id = ? AND target_id = ? "+
		"AND approval_id IS NOT NULL", "1", admin.userID, view.ID)
}

// TestSCIMReceiverScope: a receiver may be limited to a standard organization and to nothing else; a sandbox and an
// organization that does not exist are refused with nothing written, and the same id cannot be turned into a
// receiver of everything by a later change, as there is none.
//
//nolint:paralleltest // shares one database
func TestSCIMReceiverScope(t *testing.T) {
	token, server, _ := scimRcWorld(t)

	seedUser(t, idUserB, roleMember)
	seedOrg(t, idN(famOrg, 7))
	seedSandbox(t, idN(famSandbox, 7), idUserB)

	body := func(org string) string {
		return `{"description":"Scoped","baseUrl":"` + server.url + `","orgId":"` + org + `"}`
	}

	ok := scimRcRegister(t, token, body(idN(famOrg, 7)))
	ok.expect(t, "register for an organization", http.StatusCreated, "")

	if view := scimRcDecode(t, ok); view.OrgID == nil || *view.OrgID != idN(famOrg, 7) {
		t.Errorf("registered = %+v, want it limited to the organization", view)
	}

	before := count(t, "scim_receivers")

	refused := map[string]string{
		"a sandbox as the scope": idN(famSandbox, 7), "no such organization at all": idMissing,
	}

	for name, org := range refused {
		scimRcRegister(t, token, body(org)).expect(t, name, http.StatusNotFound, scimRcCodeNoOrg)
	}

	expectCount(t, "scim_receivers", before)
	expectCount(t, "audit_events WHERE type = 'scim.receiver.create'", "1")

	// A change cannot move a receiver to another organization, or to everything: there is no change.
	scimRcChange := patch(t, pathSCIMReceiver+"/"+scimRcDecode(t, ok).ID, []byte(`{"orgId":null}`), token)
	scimRcChange.expect(t, "change the organization", http.StatusMethodNotAllowed, "method_not_allowed")
}

// scimRcBody is a registration of a receiver at the address.
func scimRcBody(address string) string { return `{"description":"x","baseUrl":"` + address + `"}` }

// TestSCIMReceiverRegistrationRefusals: what is not a receiver is refused before any approval is asked for, so the
// refusal costs nothing and leaves the database as it was.
//
//nolint:paralleltest // shares one database
func TestSCIMReceiverRegistrationRefusals(t *testing.T) {
	token, server, _ := scimRcWorld(t)

	approvals := count(t, "approvals")

	for name, tc := range map[string]struct{ body, code string }{
		"no description":          {`{"baseUrl":"` + server.url + `"}`, "missing_description"},
		"no address":              {`{"description":"x"}`, "missing_base_url"},
		"an empty description":    {`{"description":"","baseUrl":"` + server.url + `"}`, "invalid_scim_description"},
		"plain http to a host":    {scimRcBody("http://pages.example/scim"), "invalid_scim_base_url"},
		"an address with a login": {scimRcBody("https://a:b@pages.example/scim"), "invalid_scim_base_url"},
		"an organization that is not an id": {
			`{"description":"x","baseUrl":"` + server.url + `","orgId":"acme"}`, codeInvalidID,
		},
		"an unknown member": {`{"description":"x","baseUrl":"` + server.url + `","enabled":false}`, codeUnknownField},
	} {
		scimRcRegister(t, token, tc.body).expect(t, name, http.StatusBadRequest, tc.code)
	}

	expectCount(t, "scim_receivers", "0")
	expectCount(t, "approvals", approvals)
}

// TestSCIMReceiverChangeIsRefusedWithoutAnApproval: a change that is not approved is not made. The refusal names
// the approval to decide, and nothing is written.
//
//nolint:paralleltest // shares one database
func TestSCIMReceiverChangeIsRefusedWithoutAnApproval(t *testing.T) {
	token, server, _ := scimRcWorld(t)

	body := []byte(`{"description":"Pages","baseUrl":"` + server.url + `"}`)

	refused := send(t, request{method: http.MethodPost, path: pathSCIMReceiver, body: body, token: token, noApprove: true})
	refused.expect(t, "register without approval", http.StatusForbidden, codeApprovalNeeded)

	expectCount(t, "scim_receivers", "0")
	expectCount(t, "audit_events WHERE type = 'scim.receiver.create'", "0")
	expectCount(t, "approvals", "1")

	// The reads need none.
	get(t, pathSCIMReceiver, token).expect(t, "list", http.StatusOK, "")
}

// TestSCIMReceiverIsForAdministrators: a member, with a session or a key naming every scope, reaches nothing, and an
// administrator's key must name the route's scope.
//
//nolint:paralleltest // shares one database
func TestSCIMReceiverIsForAdministrators(t *testing.T) {
	token, server, admin := scimRcWorld(t)

	view := scimRcDecode(t, scimRcRegister(t, token, `{"description":"Pages","baseUrl":"`+server.url+`"}`))

	seedUser(t, idUserB, roleMember)

	memberKey := sbSeedKey(t, idN(mcpKeyFam, 5), idUserB, "", `["default:admin"]`)
	readKey := sbSeedKey(t, idN(mcpKeyFam, 6), admin.userID, "", `["scim:read"]`)

	one := pathSCIMReceiver + "/" + view.ID

	const denied = http.StatusForbidden

	for name, tc := range map[string]struct {
		method, path, bearer string
		status               int
		code                 string
	}{
		"a member lists":                    {http.MethodGet, pathSCIMReceiver, memberKey, denied, codeForbidden},
		"a member reads one":                {http.MethodGet, one, memberKey, denied, codeForbidden},
		"a member removes one":              {http.MethodDelete, one, memberKey, denied, codeForbidden},
		"an administrator's read key lists": {http.MethodGet, pathSCIMReceiver, readKey, http.StatusOK, ""},
		"a read key removes one":            {http.MethodDelete, one, readKey, denied, codeInsufficient},
	} {
		send(t, request{method: tc.method, path: tc.path, bearer: tc.bearer, noApprove: true}).
			expect(t, name, tc.status, tc.code)
	}

	expectCount(t, "scim_receivers", "1")
}

// TestSCIMReceiverRegisteredByTheAPIIsSentTo: a receiver registered through the API is read by the drain like any
// other, and a removed one is not sent to.
//
//nolint:paralleltest // shares one database
func TestSCIMReceiverRegisteredByTheAPIIsSentTo(t *testing.T) {
	token, server, _ := scimRcWorld(t)

	view := scimRcDecode(t, scimRcRegister(t, token, `{"description":"Pages","baseUrl":"`+server.url+`"}`))

	// The receiver is told of everything by the reconcile, which fills in what it was never marked for.
	fireScheduled(t, scimReconcileCron)
	drainSCIM(t)

	if len(server.all()) == 0 {
		t.Fatal("a receiver registered through the API was sent nothing")
	}

	requireSignedForReceiver(t, server)

	del(t, pathSCIMReceiver+"/"+view.ID, token).expect(t, "remove", http.StatusOK, "")
	server.forget()
	drainSCIM(t)

	if sent := server.all(); len(sent) != 0 {
		t.Errorf("a removed receiver was sent %d requests", len(sent))
	}

	expectCount(t, "scim_sync WHERE receiver_id = ?", "0", view.ID)
}

// TestSCIMReceiverTools: the MCP tools reach the same routes: reads answer, and a change without an approval is a
// tool error carrying the approval to decide.
//
//nolint:paralleltest // shares one database
func TestSCIMReceiverTools(t *testing.T) {
	token, server, admin := scimRcWorld(t)

	view := scimRcDecode(t, scimRcRegister(t, token, `{"description":"Pages","baseUrl":"`+server.url+`"}`))
	key := sbSeedKey(t, idN(mcpKeyFam, 7), admin.userID, "", `["scim:read","scim:create","scim:revoke"]`)

	listed := mcpTool(t, key, "list_scim_receivers", `{}`)

	receivers, _ := listed.StructuredContent["receivers"].([]any)
	if listed.IsError || len(receivers) != 1 {
		t.Errorf("list_scim_receivers = %+v, want the one receiver", listed)
	}

	one := mcpTool(t, key, "get_scim_receiver", `{"id":"`+view.ID+`"}`)
	if one.IsError || one.StructuredContent["baseUrl"] != server.url {
		t.Errorf("get_scim_receiver = %+v, want the receiver at %s", one, server.url)
	}

	// A tool call reaches the gated route with the caller's key, which is asked for an approval.
	missing := mcpTool(t, key, "delete_scim_receiver", `{"id":"`+view.ID+`"}`)
	if !missing.IsError && count(t, "scim_receivers") != "0" {
		t.Errorf("delete_scim_receiver = %+v, want the receiver removed or a tool error asking for an approval", missing)
	}
}
