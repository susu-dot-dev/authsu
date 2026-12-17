//nolint:goconst // table-driven tests repeat case inputs on purpose; a constant per row would hide the table
package mcp_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
)

// errBoom is a cause that must never reach a client.
var errBoom = errors.New("boom")

// toolCall is the body of a tools/call for tool with raw arguments, or none.
func toolCall(tool, arguments string) string {
	args := ""
	if arguments != "" {
		args = `,"arguments":` + arguments
	}

	return `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"` + tool + `"` + args + `}}`
}

// contentItem is one item of a tool result's content.
type contentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// wireResult is a response to tools/call, as a client decodes it.
type wireResult struct {
	Result struct {
		Content           []contentItem   `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
		IsError           bool            `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// decodeResult reads a response to tools/call.
func decodeResult(t *testing.T, body string) wireResult {
	t.Helper()

	var out wireResult

	err := json.Unmarshal([]byte(body), &out)
	if err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, body)
	}

	return out
}

// listedTool is a tool as a client decodes it from "tools/list".
type listedTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
}

// toolWant is what a listed tool must say.
type toolWant struct {
	name                  string
	readOnly, destructive bool
	idempotent            bool
	required              []any
}

// check compares a listed tool with what it must say: its name, a title and a
// description, a schema that is an object schema forbidding other arguments and
// requiring what it must, and the hints a harness may use to ask before calling.
func (w toolWant) check(t *testing.T, tool listedTool) {
	t.Helper()

	if tool.Name != w.name || tool.Title == "" || tool.Description == "" {
		t.Errorf("tool = %q %q, want %q with a title and a description", tool.Name, tool.Title, w.name)
	}

	if tool.InputSchema["type"] != "object" || tool.InputSchema["additionalProperties"] != false {
		t.Errorf("%s schema = %v, want an object schema that forbids other arguments", w.name, tool.InputSchema)
	}

	if required, _ := tool.InputSchema["required"].([]any); !slices.Equal(required, w.required) {
		t.Errorf("%s requires %v, want %v", w.name, tool.InputSchema["required"], w.required)
	}

	hints := map[string]any{
		"title": tool.Title, "readOnlyHint": w.readOnly, "destructiveHint": w.destructive,
		"idempotentHint": w.idempotent, "openWorldHint": false,
	}
	if !reflect.DeepEqual(tool.Annotations, hints) {
		t.Errorf("%s annotations = %v, want %v", w.name, tool.Annotations, hints)
	}
}

// TestToolsAreListed pins the tools a client is told about, in order.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestToolsAreListed(t *testing.T) {
	t.Parallel()

	rec := newHarness(t).post(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	var got struct {
		Result struct {
			Tools []listedTool `json:"tools"`
		} `json:"result"`
	}

	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || err != nil {
		t.Fatalf("response = %d %s (%v)", rec.Code, rec.Body.String(), err)
	}

	want := []toolWant{
		{"list_invitations", true, false, true, nil},
		{"get_invitation", true, false, true, []any{"id"}},
		{"create_invitation", false, false, false, []any{"type", "numInvites", "publicKey"}},
		{"update_invitation", false, false, true, []any{"id", "numInvites"}},
		{"revoke_invitation", false, true, true, []any{"id"}},
		{"list_users", true, false, true, nil},
		{"get_user", true, false, true, []any{"id"}},
		{"revoke_user", false, true, true, []any{"id"}},
		{"list_scim_receivers", true, false, true, nil},
		{"get_scim_receiver", true, false, true, []any{"id"}},
		{"create_scim_receiver", false, false, false, []any{"description", "baseUrl"}},
		{"delete_scim_receiver", false, true, false, []any{"id"}},
		{"list_orgs", true, false, true, nil},
		{"get_org", true, false, true, []any{"id"}},
		{"rename_org", false, false, true, []any{"id", "name"}},
		{"delete_sandbox", false, true, false, []any{"id"}},
		{"list_org_members", true, false, true, []any{"id"}},
		{"set_member_admin", false, false, true, []any{"id", "admin"}},
		{"revoke_member", false, true, true, []any{"id"}},
		{"list_keys", true, false, true, nil},
		{"get_key", true, false, true, []any{"id"}},
		{"create_key", false, false, false, []any{"name", "publicKey"}},
		{"rename_key", false, false, true, []any{"id", "name"}},
		{"revoke_key", false, true, true, []any{"id"}},
		{"list_agents", true, false, true, nil},
		{"get_agent", true, false, true, []any{"id"}},
		{"create_agent", false, false, false, []any{"name", "publicKey"}},
		{"update_agent", false, false, true, []any{"id"}},
		{"revoke_agent", false, true, true, []any{"id"}},
		{"admin_list_orgs", true, false, true, nil},
		{"admin_get_org", true, false, true, []any{"id"}},
		{"admin_rename_org", false, false, true, []any{"id", "name"}},
		{"admin_delete_sandbox", false, true, false, []any{"id"}},
		{"admin_list_org_members", true, false, true, []any{"id"}},
		{"admin_set_member_admin", false, false, true, []any{"id", "admin"}},
		{"admin_revoke_member", false, true, true, []any{"id"}},
	}

	if len(got.Result.Tools) != len(want) {
		t.Fatalf("%d tools, want %d: %s", len(got.Result.Tools), len(want), rec.Body.String())
	}

	for i, tool := range got.Result.Tools {
		want[i].check(t, tool)
	}
}

// TestSecretToolsShareOneDeliveryInstruction pins that every tool taking a publicKey tells the model the same steps,
// and that they name the ID susu save prints, not a blob.
func TestSecretToolsShareOneDeliveryInstruction(t *testing.T) {
	t.Parallel()

	rec := newHarness(t).post(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	var got struct {
		Result struct {
			Tools []listedTool `json:"tools"`
		} `json:"result"`
	}

	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}

	var sealed []string

	for _, tool := range got.Result.Tools {
		if strings.Contains(strings.ToLower(tool.Description), "blob") {
			t.Errorf("%s mentions a blob: %s", tool.Name, tool.Description)
		}

		props, _ := tool.InputSchema["properties"].(map[string]any)
		if _, takesKey := props["publicKey"]; !takesKey {
			continue
		}

		sealed = append(sealed, tool.Name)

		for _, step := range []string{
			"`susu keygen`", "`sealed` field", "`susu save <publicKey> <sealed>`", "`susu decrypt <ID>`",
		} {
			if !strings.Contains(tool.Description, step) {
				t.Errorf("%s description lacks %s: %s", tool.Name, step, tool.Description)
			}
		}
	}

	if want := []string{"create_invitation", "create_key", "create_agent"}; !slices.Equal(sealed, want) {
		t.Errorf("tools taking a publicKey = %v, want %v", sealed, want)
	}
}

// TestToolCallsBecomeTheRoutesRequest is the record of which route each tool
// reaches, with the caller's own Authorization header.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestToolCallsBecomeTheRoutesRequest(t *testing.T) {
	t.Parallel()

	create := `{"type":"member","numInvites":1,"label":"x","expiresAt":1900000000,"publicKey":"` + someKey + `"}`

	tests := []struct {
		name         string
		call         string
		method, path string
		body         string
	}{
		{"list", toolCall("list_invitations", ""), http.MethodGet, "/api/invitation", ""},
		{"list with empty arguments", toolCall("list_invitations", "{}"), http.MethodGet, "/api/invitation", ""},
		{"get", toolCall("get_invitation", `{"id":"`+itemID+`"}`), http.MethodGet, "/api/invitation/" + itemID, ""},
		{"create", toolCall("create_invitation", create), http.MethodPost, "/api/invitation", create},
		{"create sends the arguments as they came, spelling and all",
			toolCall("create_invitation", `{ "type" : "admin" ,"numInvites":2}`), http.MethodPost, "/api/invitation",
			`{ "type" : "admin" ,"numInvites":2}`},
		{"create with no arguments sends an empty object so the route says what is missing",
			toolCall("create_invitation", ""), http.MethodPost, "/api/invitation", `{}`},
		{"update", toolCall("update_invitation", `{"id":"`+itemID+`","numInvites":5}`), http.MethodPatch,
			"/api/invitation/" + itemID, `{"numInvites":5}`},
		{"revoke", toolCall("revoke_invitation", `{"id":"`+itemID+`"}`), http.MethodDelete, "/api/invitation/" + itemID, ""},

		{"list users", toolCall("list_users", ""), http.MethodGet, "/api/user", ""},
		{"list users with empty arguments", toolCall("list_users", "{}"), http.MethodGet, "/api/user", ""},
		{"list users with a limit", toolCall("list_users", `{"limit":5}`), http.MethodGet, "/api/user?limit=5", ""},
		{"list users with a cursor", toolCall("list_users", `{"cursor":"`+itemID+`"}`), http.MethodGet,
			"/api/user?cursor=" + itemID, ""},
		{"list users with both", toolCall("list_users", `{"limit":100,"cursor":"`+itemID+`"}`), http.MethodGet,
			"/api/user?cursor=" + itemID + "&limit=100", ""},
		{"get a user", toolCall("get_user", `{"id":"`+itemID+`"}`), http.MethodGet, "/api/user/" + itemID, ""},
		{"get the caller's own user", toolCall("get_user", `{"id":"me"}`), http.MethodGet, "/api/user/me", ""},
		{"revoke a user", toolCall("revoke_user", `{"id":"`+itemID+`"}`), http.MethodDelete, "/api/user/" + itemID, ""},

		{"list SCIM receivers", toolCall("list_scim_receivers", ""), http.MethodGet, "/api/scim/receiver", ""},
		{"list SCIM receivers with empty arguments", toolCall("list_scim_receivers", "{}"), http.MethodGet,
			"/api/scim/receiver", ""},
		{"get a SCIM receiver", toolCall("get_scim_receiver", `{"id":"`+itemID+`"}`), http.MethodGet,
			"/api/scim/receiver/" + itemID, ""},
		{"register a SCIM receiver sends the arguments as they came",
			toolCall("create_scim_receiver", `{ "description":"Pages","baseUrl":"https://p.example/scim","orgId":"`+itemID+`"}`),
			http.MethodPost, "/api/scim/receiver",
			`{ "description":"Pages","baseUrl":"https://p.example/scim","orgId":"` + itemID + `"}`},
		{"register with no arguments sends an empty object so the route says what is missing",
			toolCall("create_scim_receiver", ""), http.MethodPost, "/api/scim/receiver", `{}`},
		{"remove a SCIM receiver", toolCall("delete_scim_receiver", `{"id":"`+itemID+`"}`), http.MethodDelete,
			"/api/scim/receiver/" + itemID, ""},

		{"list orgs", toolCall("list_orgs", ""), http.MethodGet, "/api/org", ""},
		{"list orgs with a limit", toolCall("list_orgs", `{"limit":1}`), http.MethodGet, "/api/org?limit=1", ""},
		{"get an org", toolCall("get_org", `{"id":"`+itemID+`"}`), http.MethodGet, "/api/org/" + itemID, ""},
		{"rename an org", toolCall("rename_org", `{"id":"`+itemID+`","name":"Acme"}`), http.MethodPatch,
			"/api/org/" + itemID, `{"name":"Acme"}`},
		{"rename sends the name as it came, spelling and all",
			toolCall("rename_org", `{ "name" : " A\u00e9 ","id":"`+itemID+`"}`), http.MethodPatch,
			"/api/org/" + itemID, `{"name":" A\u00e9 "}`},
		{"rename with no name sends an empty body so the route says what is missing",
			toolCall("rename_org", `{"id":"`+itemID+`"}`), http.MethodPatch, "/api/org/" + itemID, `{}`},
		{"delete a sandbox", toolCall("delete_sandbox", `{"id":"`+itemID+`"}`), http.MethodDelete,
			"/api/org/" + itemID, ""},
		{"list the members of an org", toolCall("list_org_members", `{"id":"`+itemID+`"}`), http.MethodGet,
			"/api/org/" + itemID + "/member", ""},
		{"list the members with a page", toolCall("list_org_members", `{"id":"`+itemID+`","limit":2,"cursor":"`+itemID+`"}`),
			http.MethodGet, "/api/org/" + itemID + "/member?cursor=" + itemID + "&limit=2", ""},
		{"make a member an administrator", toolCall("set_member_admin", `{"id":"`+itemID+`","admin":true}`),
			http.MethodPatch, "/api/member/" + itemID, `{"admin":true}`},
		{"stop a member administering", toolCall("set_member_admin", `{"admin":false,"id":"`+itemID+`"}`),
			http.MethodPatch, "/api/member/" + itemID, `{"admin":false}`},
		{"a null admin is sent as null, for the route to refuse",
			toolCall("set_member_admin", `{"id":"`+itemID+`","admin":null}`),
			http.MethodPatch, "/api/member/" + itemID, `{"admin":null}`},
		{"revoke a member", toolCall("revoke_member", `{"id":"`+itemID+`"}`), http.MethodDelete,
			"/api/member/" + itemID, ""},

		{"list keys", toolCall("list_keys", ""), http.MethodGet, "/api/key", ""},
		{"list keys with a page", toolCall("list_keys", `{"limit":3}`), http.MethodGet, "/api/key?limit=3", ""},
		{"get a key", toolCall("get_key", `{"id":"`+itemID+`"}`), http.MethodGet, "/api/key/" + itemID, ""},
		{"create a key", toolCall("create_key", `{"name":"ci","scopes":["key:read"],"publicKey":"`+someKey+`"}`),
			http.MethodPost, "/api/key", `{"name":"ci","scopes":["key:read"],"publicKey":"` + someKey + `"}`},
		{"rename a key", toolCall("rename_key", `{"id":"`+itemID+`","name":"cd"}`), http.MethodPatch,
			"/api/key/" + itemID, `{"name":"cd"}`},
		{"revoke a key", toolCall("revoke_key", `{"id":"`+itemID+`"}`), http.MethodDelete, "/api/key/" + itemID, ""},

		{"list agents", toolCall("list_agents", ""), http.MethodGet, "/api/agent", ""},
		{"get an agent", toolCall("get_agent", `{"id":"`+itemID+`"}`), http.MethodGet, "/api/agent/" + itemID, ""},
		{"create an agent", toolCall("create_agent", `{"name":"a","publicKey":"`+someKey+`"}`), http.MethodPost,
			"/api/agent", `{"name":"a","publicKey":"` + someKey + `"}`},
		{"change an agent", toolCall("update_agent", `{"id":"`+itemID+`","appScopes":["mcp:read"],"name":"b"}`),
			http.MethodPatch, "/api/agent/" + itemID, `{"appScopes":["mcp:read"],"name":"b"}`},
		{"change an agent sends its members in a fixed order, as they came",
			toolCall("update_agent", `{"name":"b","id":"`+itemID+`","addLabels":["x"]}`), http.MethodPatch,
			"/api/agent/" + itemID, `{"addLabels":["x"],"name":"b"}`},
		{"change an agent with only an id sends an empty body for the route to refuse",
			toolCall("update_agent", `{"id":"`+itemID+`"}`), http.MethodPatch, "/api/agent/" + itemID, `{}`},
		{"revoke an agent", toolCall("revoke_agent", `{"id":"`+itemID+`"}`), http.MethodDelete,
			"/api/agent/" + itemID, ""},

		{"admin list orgs", toolCall("admin_list_orgs", ""), http.MethodGet, "/api/admin/org", ""},
		{"admin get an org", toolCall("admin_get_org", `{"id":"`+itemID+`"}`), http.MethodGet,
			"/api/admin/org/" + itemID, ""},
		{"admin rename an org", toolCall("admin_rename_org", `{"id":"`+itemID+`","name":"Acme"}`), http.MethodPatch,
			"/api/admin/org/" + itemID, `{"name":"Acme"}`},
		{"admin delete a sandbox", toolCall("admin_delete_sandbox", `{"id":"`+itemID+`"}`), http.MethodDelete,
			"/api/admin/org/" + itemID, ""},
		{"admin list the members of an org", toolCall("admin_list_org_members", `{"id":"`+itemID+`"}`),
			http.MethodGet, "/api/admin/org/" + itemID + "/member", ""},
		{"admin make a member an administrator", toolCall("admin_set_member_admin", `{"id":"`+itemID+`","admin":true}`),
			http.MethodPatch, "/api/admin/member/" + itemID, `{"admin":true}`},
		{"admin revoke a member", toolCall("admin_revoke_member", `{"id":"`+itemID+`"}`), http.MethodDelete,
			"/api/admin/member/" + itemID, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			auth := harn.key()

			rec := harn.do(request{method: http.MethodPost, body: tt.call, contentType: jsonType, authorization: auth})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}

			want := restCall{
				method: tt.method, path: tt.path, body: tt.body, authorization: []string{auth}, ctxValue: "marker",
			}
			if len(harn.rest.calls) != 1 || !reflect.DeepEqual(harn.rest.calls[0], want) {
				t.Errorf("routes got %+v, want one %+v", harn.rest.calls, want)
			}
		})
	}
}

// TestArgumentsReachTheRouteAsTheValueTheyWere: whatever the member names and values of the arguments, what the
// route receives is valid JSON that decodes to the members that were sent, minus the id, and never a changed value.
// The strict reader of the endpoint refuses repeated names and invalid UTF-8 before a tool is reached, so those are
// rows that never reach a route; every other name goes through, escaped as JSON requires.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestArgumentsReachTheRouteAsTheValueTheyWere(t *testing.T) {
	t.Parallel()

	id := `"id":"` + itemID + `"`
	long := strings.Repeat("n", 1<<12)

	tests := []struct {
		name string
		tool string
		// args is the arguments object as the client sent it, as text, and members what it must decode to once the id
		// is taken out. refused is true for arguments the endpoint refuses before any tool.
		args    string
		members map[string]string
		refused bool
	}{
		{name: "a repeated id", tool: "update_agent", args: `{` + id + `,` + id + `,"name":"a"}`, refused: true},
		{name: "a repeated member", tool: "update_agent", args: `{` + id + `,"name":"a","name":"b"}`, refused: true},
		{name: "invalid UTF-8 in a name", tool: "update_agent", args: "{" + id + ",\"a\xff\":1}", refused: true},
		{name: "an id that is also inside a member", tool: "update_agent",
			args:    `{` + id + `,"profile":{"id":"` + itemID + `","sprite":"x"}}`,
			members: map[string]string{"profile": `{"id":"` + itemID + `","sprite":"x"}`}},
		{name: "the id last", tool: "update_agent", args: `{"name":"a",` + id + `}`,
			members: map[string]string{"name": `"a"`}},
		{name: "a name with a quote", tool: "update_agent", args: `{` + id + `,"a\"b":1}`,
			members: map[string]string{`a"b`: `1`}},
		{name: "a name with a backslash", tool: "update_agent", args: `{` + id + `,"a\\b":1}`,
			members: map[string]string{`a\b`: `1`}},
		{name: "a name with U+2028", tool: "update_agent", args: `{` + id + `,"a\u2028b":1}`,
			members: map[string]string{"a\u2028b": `1`}},
		{name: "a name with U+2028 as itself", tool: "update_agent", args: "{" + id + ",\"a\u2028b\":1}",
			members: map[string]string{"a\u2028b": `1`}},
		{name: "a name in another script", tool: "update_agent", args: `{` + id + `,"\u00e9\u4e2d\ud83d\ude00":1}`,
			members: map[string]string{"\u00e9\u4e2d\U0001F600": `1`}},
		{name: "a name that looks like markup", tool: "update_agent", args: `{` + id + `,"<&>":1}`,
			members: map[string]string{"<&>": `1`}},
		{name: "a name of 4096 characters", tool: "update_agent", args: `{` + id + `,"` + long + `":1}`,
			members: map[string]string{long: `1`}},
		{name: "an empty name", tool: "update_agent", args: `{` + id + `,"":1}`, members: map[string]string{"": `1`}},
		{name: "a number beyond 2^53", tool: "update_agent", args: `{` + id + `,"n":9007199254740993}`,
			members: map[string]string{"n": `9007199254740993`}},
		{name: "a number beyond a float", tool: "update_agent", args: `{` + id + `,"n":1e400}`,
			members: map[string]string{"n": `1e400`}},
		{name: "a negative zero", tool: "update_agent", args: `{` + id + `,"n":-0}`, members: map[string]string{"n": `-0`}},
		{name: "a number with a fraction and an exponent", tool: "update_agent", args: `{` + id + `,"n":-1.50E+2}`,
			members: map[string]string{"n": `-1.50E+2`}},
		{name: "null", tool: "update_agent", args: `{` + id + `,"n":null}`, members: map[string]string{"n": `null`}},
		{name: "nested objects and arrays", tool: "update_agent",
			args:    `{` + id + `,"n":{"a":[1,{"b":null},[]],"c":{}}}`,
			members: map[string]string{"n": `{"a":[1,{"b":null},[]],"c":{}}`}},
		{name: "a string value with escapes", tool: "update_agent", args: `{` + id + `,"n":"\u0000\n\u007f<&>\u2028"}`,
			members: map[string]string{"n": `"\u0000\n\u007f<&>\u2028"`}},
		{name: "whitespace between tokens", tool: "update_agent", args: "{ \n" + id + " ,\t\"n\" : [ 1 , 2 ] }",
			members: map[string]string{"n": `[1,2]`}},
		{name: "nothing but the id", tool: "update_agent", args: `{` + id + `}`, members: map[string]string{}},
		{name: "a rename's name", tool: "rename_org", args: `{` + id + `,"name":" A\u00e9 "}`,
			members: map[string]string{"name": `" A\u00e9 "`}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.post(toolCall(tt.tool, tt.args))

			if tt.refused {
				if len(harn.rest.calls) != 0 {
					t.Errorf("routes got %+v, want none: %s", harn.rest.calls, rec.Body.String())
				}

				return
			}

			if len(harn.rest.calls) != 1 {
				t.Fatalf("routes got %+v, want one: %s", harn.rest.calls, rec.Body.String())
			}

			sent := []byte(harn.rest.calls[0].body)

			if !json.Valid(sent) {
				t.Fatalf("the route was sent %q, which is not valid JSON", sent)
			}

			var got map[string]json.RawMessage

			err := json.Unmarshal(sent, &got)
			if err != nil {
				t.Fatalf("the route was sent %q: %v", sent, err)
			}

			if len(got) != len(tt.members) {
				t.Errorf("members = %v, want %v", got, tt.members)
			}

			for name, want := range tt.members {
				if !sameJSON(t, string(got[name]), want) {
					t.Errorf("member %q = %s, want %s", name, got[name], want)
				}
			}
		})
	}
}

// controlCharacters are U+0000 to U+001F and U+007F.
func controlCharacters() []rune {
	var out []rune

	for r := range ' ' {
		out = append(out, r)
	}

	return append(out, 0x7f)
}

// wantOneMember checks that sent is a valid JSON object of exactly the one member name with the value 1.
func wantOneMember(t *testing.T, sent []byte, name string) {
	t.Helper()

	var got map[string]json.RawMessage

	err := json.Unmarshal(sent, &got)
	if err != nil || !json.Valid(sent) {
		t.Fatalf("the route was sent %q, which is not a valid object: %v", sent, err)
	}

	if value, ok := got[name]; len(got) != 1 || !ok || string(value) != "1" {
		t.Errorf("the route was sent %q, want the one member %q with 1", sent, name)
	}
}

// TestAMemberNamedWithAControlCharacterReachesTheRouteAsThatName: every control character in a member name, written
// as the JSON escape the client had to use, is a name the route receives as valid JSON naming the same member, so the
// name is never rewritten into another, nor cut short, nor made invalid. A tool that takes one named member refuses
// any other name before the route.
func TestAMemberNamedWithAControlCharacterReachesTheRouteAsThatName(t *testing.T) {
	t.Parallel()

	for _, tool := range []string{"update_agent", "rename_org", "set_member_admin"} {
		for _, r := range controlCharacters() {
			name := "a" + string(r) + "b"
			args := fmt.Sprintf(`{"id":"%s",%s:1}`, itemID, jsonQuote(t, name))

			t.Run(fmt.Sprintf("%s/U+%04X", tool, r), func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				harn.post(toolCall(tool, args))

				switch {
				case tool != "update_agent" && len(harn.rest.calls) != 0:
					t.Errorf("a tool that takes one member reached the route with %+v", harn.rest.calls)
				case tool != "update_agent":
				case len(harn.rest.calls) != 1:
					t.Fatalf("routes got %+v, want one", harn.rest.calls)
				default:
					wantOneMember(t, []byte(harn.rest.calls[0].body), name)
				}
			})
		}
	}
}

// jsonQuote is s as a JSON string.
func jsonQuote(t *testing.T, s string) string {
	t.Helper()

	out, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}

	return string(out)
}

// sameJSON reports whether two JSON values are the same value, comparing numbers by their text, so no number may
// change on the way: a number that is read as a float would lose its digits.
func sameJSON(t *testing.T, got, want string) bool {
	t.Helper()

	return canonicalJSON(t, got) == canonicalJSON(t, want)
}

// canonicalJSON is v with its whitespace removed and numbers and strings left as written.
func canonicalJSON(t *testing.T, v string) string {
	t.Helper()

	var out bytes.Buffer

	err := json.Compact(&out, []byte(v))
	if err != nil {
		t.Fatalf("%q is not JSON: %v", v, err)
	}

	return out.String()
}

// TestTheCallersAuthorizationIsForwardedAsSent: the route is reached with the
// header values of the request and no more, so the route sees exactly the
// credential the caller presented.
func TestTheCallersAuthorizationIsForwardedAsSent(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	auth := harn.key()

	rec := harn.do(request{
		method: http.MethodPost, body: toolCall("list_invitations", ""), contentType: jsonType, authorization: auth,
	})

	if rec.Code != http.StatusOK || len(harn.rest.calls) != 1 ||
		!reflect.DeepEqual(harn.rest.calls[0].authorization, []string{auth}) {
		t.Errorf("response = %d, routes got %+v", rec.Code, harn.rest.calls)
	}
}

// TestAToolResultIsWhatTheRouteAnswered: a success carries the body as text and
// as structured content; a refusal carries the body as text and is an error of
// the tool; a body that is not JSON is text only. Nothing is rewritten but the
// newline the REST boundary ends a body with.
func TestAToolResultIsWhatTheRouteAnswered(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		status     int
		body       string
		wantText   string
		structured string
		isError    bool
	}{
		{"a read", http.StatusOK, `{"invitations":[]}` + "\n", `{"invitations":[]}`, `{"invitations":[]}`, false},
		{"a create", http.StatusCreated, `{"id":"a","sealed":"s"}` + "\n",
			`{"id":"a","sealed":"s"}`, `{"id":"a","sealed":"s"}`, false},
		{"a body that is not JSON", http.StatusOK, "plain\n", "plain", "", false},
		{"no body", http.StatusOK, "", "", "", false},
		{"not found", http.StatusNotFound, `{"error":{"code":"invitation_not_found","message":"no such invitation"}}` + "\n",
			`{"error":{"code":"invitation_not_found","message":"no such invitation"}}`, "", true},
		{"forbidden", http.StatusForbidden, `{"error":{"code":"forbidden","message":"x"}}` + "\n",
			`{"error":{"code":"forbidden","message":"x"}}`, "", true},
		{"a failure of the service", http.StatusInternalServerError,
			`{"error":{"code":"internal","message":"internal error"}}` + "\n",
			`{"error":{"code":"internal","message":"internal error"}}`, "", true},
		{"the first error status", http.StatusBadRequest, `{"error":{"code":"x","message":"y"}}`,
			`{"error":{"code":"x","message":"y"}}`, "", true},
		{"the last non-error status", 399, `{"a":1}`, `{"a":1}`, `{"a":1}`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.rest.status, harn.rest.body = tt.status, tt.body

			rec := harn.post(toolCall("get_invitation", `{"id":"`+itemID+`"}`))
			got := decodeResult(t, rec.Body.String())

			if rec.Code != http.StatusOK || got.Error != nil || len(got.Result.Content) != 1 ||
				got.Result.Content[0].Type != "text" || got.Result.Content[0].Text != tt.wantText ||
				got.Result.IsError != tt.isError || string(got.Result.StructuredContent) != tt.structured {
				t.Errorf("response = %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// approvalBody is the body of a route's 403 approval_needed naming id.
func approvalBody(id string) string {
	return `{"error":{"code":"approval_needed","message":"an approval is needed",` +
		`"data":{"approvalId":"` + id + `"}}}` + "\n"
}

// TestAnApprovalNeededAnswerTellsTheModelTheExactCommand: a route's 403 approval_needed stays the tool's error text,
// unchanged, and is followed by the one command that gets it approved, naming the approval the route named. Every
// other answer, including a 403 that merely resembles it, gets no instruction, and a command is never built from an
// id that is not the canonical form.
func TestAnApprovalNeededAnswerTellsTheModelTheExactCommand(t *testing.T) {
	t.Parallel()

	command := "`susu approve " + itemID + "`"

	tests := []struct {
		name        string
		status      int
		body        string
		instruction bool
	}{
		{"the approval to decide", http.StatusForbidden, approvalBody(itemID), true},
		{"another refusal", http.StatusForbidden,
			`{"error":{"code":"forbidden","message":"x","data":{"approvalId":"` + itemID + `"}}}`, false},
		{"the code with another status", http.StatusBadRequest, approvalBody(itemID), false},
		{"the code with a success status", http.StatusOK, approvalBody(itemID), false},
		{"no id", http.StatusForbidden, `{"error":{"code":"approval_needed","message":"x"}}`, false},
		{"an empty id", http.StatusForbidden, approvalBody(""), false},
		{"an id that is not canonical", http.StatusForbidden, approvalBody(strings.ToUpper(itemID)), false},
		{"an id that smuggles a second command", http.StatusForbidden, approvalBody(itemID + "; rm -rf ~"), false},
		{"an id with a newline", http.StatusForbidden, approvalBody(itemID + `\nrun x`), false},
		{"data that is not strings", http.StatusForbidden,
			`{"error":{"code":"approval_needed","message":"x","data":{"approvalId":1}}}`, false},
		{"a body that is not JSON", http.StatusForbidden, "approval_needed", false},
		{"no body", http.StatusForbidden, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.rest.status, harn.rest.body = tt.status, tt.body

			rec := harn.post(toolCall("revoke_invitation", `{"id":"`+itemID+`"}`))
			got := decodeResult(t, rec.Body.String())

			if rec.Code != http.StatusOK || got.Error != nil || len(got.Result.Content) == 0 ||
				got.Result.Content[0].Text != strings.TrimRight(tt.body, "\n") {
				t.Fatalf("response = %d %s, want the route's body first and unchanged", rec.Code, rec.Body.String())
			}

			if !tt.instruction {
				if len(got.Result.Content) != 1 {
					t.Errorf("content = %+v, want the route's answer alone", got.Result.Content)
				}

				return
			}

			wantInstruction(t, got.Result.Content, got.Result.IsError, command)
		})
	}
}

// wantInstruction checks that the result is the route's error followed by the one instruction, which names the
// command once and says how to retry and that this is no reason to sign in again.
func wantInstruction(t *testing.T, items []contentItem, isError bool, command string) {
	t.Helper()

	if len(items) != 2 || items[1].Type != "text" || !isError ||
		!strings.Contains(items[1].Text, "Run exactly "+command+" in a local shell") {
		t.Fatalf("content = %+v, want the instruction naming %s", items, command)
	}

	text := items[1].Text
	if strings.Count(text, itemID) != 1 || !strings.Contains(text, "exactly the same arguments") ||
		!strings.Contains(text, "do not sign in to this server again") {
		t.Errorf("instruction = %q", text)
	}
}

// TestTheApprovalCommandFollowsWhereTheServiceIsServed: the installed susu is built for the production approval page,
// so a service whose UI is a plain-http localhost one names susu_local, the build for that page. Anything else,
// including a configuration that cannot be read, is susu, and nothing of the configuration is written into a command.
func TestTheApprovalCommandFollowsWhereTheServiceIsServed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		ui     string
		binary string
	}{
		{"a production UI", "https://susu.dev", "susu"},
		{"a local UI", "http://localhost:3000", "susu_local"},
		{"a local UI without a port", "http://localhost", "susu_local"},
		{"plain http on another host", "http://example.com", "susu"},
		{"a UI origin that is not one", "http://localhost:3000/x; rm -rf ~", "susu"},
		{"no UI origin", "", "susu"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.env[config.VarUIOrigin] = tt.ui
			harn.rest.status, harn.rest.body = http.StatusForbidden, approvalBody(itemID)

			rec := harn.post(toolCall("revoke_invitation", `{"id":"`+itemID+`"}`))
			got := decodeResult(t, rec.Body.String())
			want := "Run exactly `" + tt.binary + " approve " + itemID + "` in a local shell:"

			if rec.Code != http.StatusOK || len(got.Result.Content) != 2 ||
				!strings.Contains(got.Result.Content[1].Text, want) {
				t.Errorf("response = %d %s, want %q", rec.Code, rec.Body.String(), want)
			}
		})
	}
}

// TestArgumentsTheToolDoesNotTakeAreRefusedAsAToolError: the model can read the
// refusal and correct the call, and the route is never reached. The text is the
// REST error's shape, with the parser's own code.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestArgumentsTheToolDoesNotTakeAreRefusedAsAToolError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		call string
		code string
	}{
		{"an id that is not an id", toolCall("get_invitation", `{"id":"abc"}`), "invalid_id"},
		{"an upper-case id", toolCall("get_invitation", `{"id":"`+strings.ToUpper(itemID)+`"}`), "invalid_id"},
		{"an id with a path in it", toolCall("revoke_invitation", `{"id":"`+itemID+`/../x"}`), "invalid_id"},
		{"an id with a query", toolCall("revoke_invitation", `{"id":"`+itemID+`?x=1"}`), "invalid_id"},
		{"no id", toolCall("get_invitation", `{}`), "invalid_id"},
		{"no arguments for a tool that needs an id", toolCall("revoke_invitation", ""), "invalid_id"},
		{"an id that is a number", toolCall("get_invitation", `{"id":1}`), "invalid_field_type"},
		{"another argument beside the id", toolCall("get_invitation", `{"id":"`+itemID+`","x":1}`), "unknown_field"},
		{"arguments that are not an object", toolCall("revoke_invitation", `[]`), "invalid_field_type"},
		{"arguments for a tool that takes none", toolCall("list_invitations", `{"id":"`+itemID+`"}`), "unknown_field"},

		{"me is only ever the exact word", toolCall("get_user", `{"id":"ME"}`), "invalid_id"},
		{"me with a space", toolCall("get_user", `{"id":"me "}`), "invalid_id"},
		{"a user lookup with another argument", toolCall("get_user", `{"id":"me","x":1}`), "unknown_field"},
		{"a user lookup whose arguments are not an object", toolCall("get_user", `[]`), "invalid_field_type"},
		{"me for a tool that does not take it", toolCall("revoke_user", `{"id":"me"}`), "invalid_id"},
		{"me for an org", toolCall("get_org", `{"id":"me"}`), "invalid_id"},
		{"a path for a user", toolCall("get_user", `{"id":"me/../x"}`), "invalid_id"},
		{"a limit of zero", toolCall("list_users", `{"limit":0}`), "invalid_limit"},
		{"a limit over the maximum", toolCall("list_orgs", `{"limit":101}`), "invalid_limit"},
		{"a negative limit", toolCall("list_users", `{"limit":-1}`), "invalid_limit"},
		{"a limit beyond an int64", toolCall("list_users", `{"limit":99999999999999999999}`), "invalid_field_type"},
		{"a limit that is not a number", toolCall("list_users", `{"limit":"5"}`), "invalid_field_type"},
		{"a fractional limit", toolCall("list_users", `{"limit":1.5}`), "invalid_field_type"},
		{"a cursor that is not an id", toolCall("list_users", `{"cursor":"abc"}`), "invalid_cursor"},
		{"an empty cursor", toolCall("list_orgs", `{"cursor":""}`), "invalid_cursor"},
		{"a cursor with a query in it", toolCall("list_users", `{"cursor":"`+itemID+`&limit=1"}`), "invalid_cursor"},
		{"a cursor that is a number", toolCall("list_users", `{"cursor":1}`), "invalid_field_type"},
		{"another argument beside the page", toolCall("list_users", `{"limit":1,"x":1}`), "unknown_field"},
		{"a members list with no id", toolCall("list_org_members", `{"limit":1}`), "invalid_id"},
		{"a members list with a bad id", toolCall("list_org_members", `{"id":"x"}`), "invalid_id"},
		{"a members list with another argument", toolCall("list_org_members", `{"id":"`+itemID+`","x":1}`), "unknown_field"},
		{"a rename with a bad id", toolCall("rename_org", `{"id":"x","name":"A"}`), "invalid_id"},
		{"a rename with no id", toolCall("rename_org", `{"name":"A"}`), "invalid_id"},
		{"a rename with an id that is a number", toolCall("rename_org", `{"id":1,"name":"A"}`), "invalid_field_type"},
		{"a rename with another argument", toolCall("rename_org", `{"id":"`+itemID+`","name":"A","x":1}`), "unknown_field"},
		{"a rename that names admin", toolCall("rename_org", `{"id":"`+itemID+`","admin":true}`), "unknown_field"},
		{"a rename whose arguments are not an object", toolCall("rename_org", `[]`), "invalid_field_type"},
		{"an admin change with a bad id", toolCall("set_member_admin", `{"id":"x","admin":true}`), "invalid_id"},
		{"an admin change that names name", toolCall("set_member_admin", `{"id":"`+itemID+`","name":"A"}`), "unknown_field"},
		{"an agent change with a bad id", toolCall("update_agent", `{"id":"x","name":"A"}`), "invalid_id"},
		{"an agent change with no id", toolCall("update_agent", `{"name":"A"}`), "invalid_id"},
		{"an agent change with an id that is a number", toolCall("update_agent", `{"id":1}`), "invalid_field_type"},
		{"an agent change whose arguments are not an object", toolCall("update_agent", `[]`), "invalid_field_type"},
		{"a key rename with another argument", toolCall("rename_key", `{"id":"`+itemID+`","name":"A","x":1}`),
			"unknown_field"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.post(tt.call)
			got := decodeResult(t, rec.Body.String())

			if rec.Code != http.StatusOK || got.Error != nil || !got.Result.IsError || len(got.Result.Content) != 1 {
				t.Fatalf("response = %d %s", rec.Code, rec.Body.String())
			}

			wantToolErrorCode(t, got.Result.Content[0].Text, tt.code)

			if len(harn.rest.calls) != 0 || len(got.Result.StructuredContent) != 0 {
				t.Errorf("reached the routes: %+v", harn.rest.calls)
			}
		})
	}
}

// TestRepeatedArgumentsAreRefusedBeforeTheTool: a member given twice anywhere in
// the message is refused as an invalid request by the endpoint's strict reader,
// so no tool ever sees two spellings of one argument.
func TestRepeatedArgumentsAreRefusedBeforeTheTool(t *testing.T) {
	t.Parallel()

	calls := []string{
		toolCall("list_users", `{"limit":1,"limit":2}`),
		toolCall("rename_org", `{"id":"`+itemID+`","name":"A","name":"B"}`),
		toolCall("rename_org", `{"id":"`+itemID+`","id":"`+itemID+`","name":"A"}`),
		toolCall("set_member_admin", `{"id":"`+itemID+`","admin":true,"admin":false}`),
	}

	for _, call := range calls {
		harn := newHarness(t)
		rec := harn.post(call)

		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":-32600`) ||
			len(harn.rest.calls) != 0 {
			t.Errorf("%s: response = %d %s, routes got %+v", call, rec.Code, rec.Body.String(), harn.rest.calls)
		}
	}
}

// wantToolErrorCode checks that text is the REST error body with code.
func wantToolErrorCode(t *testing.T, text, code string) {
	t.Helper()

	var shape struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}

	err := json.Unmarshal([]byte(text), &shape)
	if err != nil || shape.Error.Code != code || shape.Error.Message == "" {
		t.Errorf("text = %s (%v), want code %s", text, err, code)
	}
}

// TestNullArgumentsAreNoArgumentsForAToolThatTakesNone: a client may send null
// where it has nothing to say, and a tool that takes nothing is reached.
func TestNullArgumentsAreNoArgumentsForAToolThatTakesNone(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	rec := harn.post(toolCall("list_invitations", `null`))
	got := decodeResult(t, rec.Body.String())

	if len(harn.rest.calls) != 1 || got.Result.IsError {
		t.Errorf("response = %s, routes got %+v", rec.Body.String(), harn.rest.calls)
	}
}

// TestCallsTheProtocolRefuses: an unknown tool, a call with no name, or params
// that are not a call are errors of the protocol, not of a tool.
func TestCallsTheProtocolRefuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		params string
	}{
		{"an unknown tool", `{"name":"drop_everything"}`},
		{"a tool name in the wrong case", `{"name":"LIST_INVITATIONS"}`},
		{"no name", `{"arguments":{}}`},
		{"no params", ``},
		{"an empty object", `{}`},
		{"a member it does not know", `{"name":"list_invitations","extra":1}`},
		{"a name that is not a string", `{"name":1}`},
		{"params that are not an object", `[]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			params := ""
			if tt.params != "" {
				params = `,"params":` + tt.params
			}

			harn := newHarness(t)
			rec := harn.post(`{"jsonrpc":"2.0","id":9,"method":"tools/call"` + params + `}`)
			got := decodeResult(t, rec.Body.String())

			if rec.Code != http.StatusOK || got.Error == nil || got.Error.Code != -32602 || len(harn.rest.calls) != 0 {
				t.Errorf("response = %d %s, routes got %+v", rec.Code, rec.Body.String(), harn.rest.calls)
			}
		})
	}
}

// TestAFailureToReachTheRoutesIsInternal: a request that could not be built is
// a bug of ours, so it is a logged 500 with the bare "internal" and not a tool
// result that could carry what went wrong.
func TestAFailureToReachTheRoutesIsInternal(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	harn.rest.err = apierr.Wrap(errBoom, apierr.Internal, httpapi.CodeLocalRequestFailed, "internal error")

	rec := harn.post(toolCall("list_invitations", ""))

	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "boom") ||
		!strings.Contains(rec.Body.String(), `"code":"internal"`) {
		t.Errorf("response = %d %s", rec.Code, rec.Body.String())
	}

	if len(harn.logged) != 1 || harn.logged[0].Code != httpapi.CodeLocalRequestFailed {
		t.Errorf("logged = %v", harn.logged)
	}
}
