//go:build e2e

//nolint:goconst,cyclop,funlen,lll // the tests spell JSON-RPC bodies and codes inline on purpose, and the flow is the test
package e2e_test

// These tests drive POST /mcp against the real TinyGo Worker: the in-process call to the
// REST routes under TinyGo's net/http and JSON-RPC through its encoding/json.
// See docs/mcp_design.md.

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	pathMCP = "/mcp"

	mcpKeyFam = "0c77"
)

// rpc is a JSON-RPC response as a client decodes it.
type rpc struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// toolOutcome is the result of tools/call.
type toolOutcome struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent map[string]any `json:"structuredContent"`
	IsError           bool           `json:"isError"`
}

// mcpPost sends one JSON-RPC message to /mcp with an API key.
func mcpPost(t *testing.T, key, message string) reply {
	t.Helper()

	return send(t, request{method: http.MethodPost, path: pathMCP, body: []byte(message), bearer: key, noSeal: true})
}

// mcpRPC sends message and decodes the JSON-RPC response, which must be 200.
func mcpRPC(t *testing.T, key, message string) rpc {
	t.Helper()

	got := mcpPost(t, key, message)
	got.expect(t, "mcp "+message, http.StatusOK, "")

	var out rpc

	err := json.Unmarshal([]byte(got.body), &out)
	if err != nil || out.JSONRPC != "2.0" {
		t.Fatalf("body %s (%v), want a JSON-RPC 2.0 response", got.body, err)
	}

	return out
}

// mcpTool calls a tool and decodes its result.
func mcpTool(t *testing.T, key, tool, arguments string) toolOutcome {
	t.Helper()

	out := mcpRPC(t, key, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+arguments+`}}`)
	if out.Error != nil || string(out.ID) != "7" {
		t.Fatalf("tool %s = %+v, want a result for id 7", tool, out)
	}

	var result toolOutcome

	err := json.Unmarshal(out.Result, &result)
	if err != nil || len(result.Content) == 0 || len(result.Content) > 2 ||
		len(result.Content) == 2 && !strings.Contains(result.Content[1].Text, "susu approve ") {
		t.Fatalf("tool %s result %s (%v)", tool, out.Result, err)
	}

	return result
}

// mcpChallenge is the WWW-Authenticate value of a 401 at /mcp: it names the endpoint's own metadata
// document, under the shard's own origin.
func mcpChallenge() string {
	return `Bearer resource_metadata="` + target.apiOrigin + `/.well-known/oauth-protected-resource/mcp"`
}

// TestMCPResourceMetadata: the documents a client reads to find the authorization server, over the
// real Worker, from any origin and with no credential. Each names as its resource the identifier of
// the API it was asked for (RFC 9728 section 3.3): the origin at the root, the endpoint's address at
// the endpoint's path. The authorization server is the Worker's own origin, which issues the tokens.
//
//nolint:paralleltest // shares one database
func TestMCPResourceMetadata(t *testing.T) {
	for path, resource := range map[string]string{
		"/.well-known/oauth-protected-resource":     oauthAuthResource,
		"/.well-known/oauth-protected-resource/mcp": oauthAuthResource + "/mcp",
	} {
		got := send(t, request{path: path, headers: map[string]string{"Origin": "https://harness.example"}})
		got.expect(t, "GET the resource metadata at "+path, http.StatusOK, "")

		//nolint:tagliatelle // RFC 9728 names the members, in snake case
		var doc struct {
			Resource             string   `json:"resource"`
			AuthorizationServers []string `json:"authorization_servers"`
			ScopesSupported      []string `json:"scopes_supported"`
			BearerMethods        []string `json:"bearer_methods_supported"`
		}

		err := json.Unmarshal([]byte(got.body), &doc)
		if err != nil || doc.Resource != resource || len(doc.AuthorizationServers) != 1 ||
			doc.AuthorizationServers[0] != target.apiOrigin || len(doc.BearerMethods) != 1 || doc.BearerMethods[0] != "header" ||
			!slices.Contains(doc.ScopesSupported, "invitation:read") || slices.Contains(doc.ScopesSupported, "pages:read") {
			t.Errorf("%s = %s (%v), want %s as resource and the Worker as its authorization server", path, got.body, err, resource)
		}

		if got.header.Get("Access-Control-Allow-Origin") != "*" || got.header.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s CORS = %v, want any origin and no credentials", path, got.header)
		}

		// The authorization server the document names is the issuer of the tokens its resource is
		// the audience of, so a client that follows it asks for exactly that.
		metadata := send(t, request{path: "/.well-known/oauth-authorization-server"})
		metadata.expect(t, "GET the authorization server metadata", http.StatusOK, "")

		if !strings.Contains(metadata.body, `"issuer":"`+doc.AuthorizationServers[0]+`"`) {
			t.Errorf("the authorization server %s is not the issuer of %s", doc.AuthorizationServers[0], metadata.body)
		}
	}
}

// TestMCPAcceptsATokenForEitherIdentifier: a harness configured with the endpoint's address is told by
// the metadata to name that address as the resource, and a token bound to it is a credential at the
// endpoint exactly as one bound to the origin is.
//
//nolint:paralleltest // shares one database
func TestMCPAcceptsATokenForEitherIdentifier(t *testing.T) {
	holder := newOAuthHolder(t)

	for _, resource := range []string{oauthAuthResource, oauthAuthResource + "/mcp"} {
		token, _ := agentHeldTokenAt(t, holder.session, resource, "openid user:read", []string{"user:read"})

		opened := mcpRPC(t, token, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
		if opened.Error != nil {
			t.Errorf("initialize with a token for %s = %+v", resource, opened)
		}

		me := mcpTool(t, token, "get_user", `{"id":"me"}`)
		if me.IsError {
			t.Errorf("get_user me with a token for %s = %+v", resource, me)
		}
	}
}

// TestMCPAdvertisedScopesAreOneAuthorizationRequest: a harness that follows the protected resource
// metadata asks for every scope it advertises, at once, with offline_access. That whole request is
// consented to, exchanged and usable at the endpoint, because the metadata is the only thing the harness
// was told to ask for.
//
//nolint:paralleltest // shares one database
func TestMCPAdvertisedScopesAreOneAuthorizationRequest(t *testing.T) {
	holder := newOAuthHolder(t)

	got := send(t, request{path: "/.well-known/oauth-protected-resource"})
	got.expect(t, "GET the resource metadata", http.StatusOK, "")

	var doc struct {
		ScopesSupported []string `json:"scopes_supported"` //nolint:tagliatelle // RFC 9728 names the member
	}

	err := json.Unmarshal([]byte(got.body), &doc)
	if err != nil || len(doc.ScopesSupported) == 0 {
		t.Fatalf("scopes_supported in %s (%v)", got.body, err)
	}

	asked := strings.Join(doc.ScopesSupported, " ") + " offline_access"
	token, _ := agentHeldTokenAt(t, holder.session, oauthAuthResource, asked, doc.ScopesSupported)

	listed := mcpTool(t, token, "list_invitations", `{}`)
	if listed.IsError {
		t.Errorf("list_invitations with a token for all %d advertised scopes = %+v", len(doc.ScopesSupported), listed)
	}
}

// TestMCPAcceptsAnOAuthToken: a client that was approved through consent calls the endpoint with
// the access token it was given, and is held to the same rules as a key. The role gates admin
// tools, the token's scope names what it may ask for, and the agent that holds the grant narrows
// it, read now.
//
//nolint:paralleltest // shares one database
func TestMCPAcceptsAnOAuthToken(t *testing.T) {
	holder := newOAuthHolder(t)

	const asked = "openid profile invitation:read invitation:create user:read user:revoke org:read org:update"

	all := []string{"invitation:read", "invitation:create", "user:read", "user:revoke", "org:read", "org:update"}
	token, agent := agentHeldTokenFor(t, holder.session, asked, all)

	opened := mcpRPC(t, token, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if opened.Error != nil {
		t.Fatalf("initialize with a token = %+v", opened)
	}

	// An admin tool the token names and the agent holds: the account is an administrator, so it runs
	// exactly as it would for the user's key, and its text is the REST route's.
	listed := mcpTool(t, token, "list_invitations", `{}`)
	if listed.IsError {
		t.Fatalf("list_invitations with a token = %+v", listed)
	}

	// Creating an invitation takes a token like any admin tool: it is gated by the administrator's approval, which
	// the harness gives, and its secret comes back sealed.
	issued := mcpTool(t, token, "create_invitation", `{"type":"member","numInvites":1,"publicKey":"`+newClientPair(t).public+`"}`)
	if issued.IsError || issued.StructuredContent["sealed"] == nil {
		t.Errorf("create_invitation with a token = %+v, want the sealed invitation", issued)
	}

	me := mcpTool(t, token, "get_user", `{"id":"me"}`)
	if me.IsError || me.StructuredContent["id"] != holder.userID {
		t.Errorf("get_user me with a token = %+v, want the user the grant is for", me)
	}

	// An agent is not refused a gated route: once the administrator approves, the route's own answer comes back.
	revoked := mcpTool(t, token, "revoke_user", `{"id":"`+idMissing+`"}`)
	if !revoked.IsError || mcpErrorCode(t, revoked) != "user_not_found" {
		t.Errorf("revoke_user with an agent's token = %+v, want user_not_found", revoked)
	}

	// A scope the token was never given.
	none := mcpTool(t, token, "list_org_members", `{"id":"`+orgMembership(t, holder.userID)+`"}`)
	if !none.IsError || mcpErrorCode(t, none) != "insufficient_scope" {
		t.Errorf("list_org_members without member:read = %+v, want insufficient_scope", none)
	}

	// Narrowing the agent shows at the next call, with nothing written to the token.
	seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", `["org:read"]`, agent)

	narrowed := mcpTool(t, token, "list_invitations", `{}`)
	if !narrowed.IsError || mcpErrorCode(t, narrowed) != "insufficient_scope" {
		t.Errorf("list_invitations after the agent was narrowed = %+v, want insufficient_scope", narrowed)
	}

	// The role is read live: a demoted account's token loses every admin tool at once.
	seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", `["invitation:read","user:read"]`, agent)
	setRole(t, holder.userID, "member")

	demoted := mcpTool(t, token, "list_invitations", `{}`)
	if !demoted.IsError || mcpErrorCode(t, demoted) != "forbidden" {
		t.Errorf("list_invitations after the demotion = %+v, want forbidden", demoted)
	}

	// Revoking the agent ends the token everywhere, the endpoint included.
	setRole(t, holder.userID, "admin")
	seed(t, "UPDATE agents SET revoked_at = strftime('%s','now') WHERE id = ?", agent)

	gone := mcpPost(t, token, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	gone.expect(t, "a token of a revoked agent", http.StatusUnauthorized, "unauthenticated")

	if got := gone.header.Get("WWW-Authenticate"); got != mcpChallenge() {
		t.Errorf("the 401's challenge = %q, want %q", got, mcpChallenge())
	}
}

// TestMCPOAuthTokenIsNoPlatformAdministrator: reaching every organization is not carried by any credential, but by the
// platform copy of a route, so on the plain route an administrator's key and token alike see only what a member of the
// account's own organization would.
//
//nolint:paralleltest // shares one database
func TestMCPOAuthTokenIsNoPlatformAdministrator(t *testing.T) {
	holder := newOAuthHolder(t)
	key := sbSeedKey(t, idN(mcpKeyFam, 10), holder.userID, "", `["org:read"]`)
	token := grantToken(t, firstPartyClient(t), holder.session, "openid profile org:read")

	foreign := idN("0c79", 1)
	seed(t, "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'Foreign', ?, strftime('%s','now'))",
		foreign, holder.userID)

	byKey := mcpTool(t, key, "get_org", `{"id":"`+foreign+`"}`)
	if !byKey.IsError || mcpErrorCode(t, byKey) != "org_not_found" {
		t.Fatalf("get_org of an organization the administrator is no member of, by key = %+v, want org_not_found", byKey)
	}

	byPlatformTool := mcpTool(t, key, "admin_get_org", `{"id":"`+foreign+`"}`)
	if byPlatformTool.IsError {
		t.Fatalf("admin_get_org by an administrator's key = %+v, want the organization", byPlatformTool)
	}

	byToken := mcpTool(t, token, "get_org", `{"id":"`+foreign+`"}`)
	if !byToken.IsError || mcpErrorCode(t, byToken) != "org_not_found" {
		t.Errorf("get_org of the same organization by token = %+v, want org_not_found", byToken)
	}
}

// TestMCPHandshakeAndTheToolList: the legacy handshake every current harness opens with.
//
//nolint:paralleltest // shares one database
func TestMCPHandshakeAndTheToolList(t *testing.T) {
	admin := newAdmin(t)
	key := sbSeedKey(t, idN(mcpKeyFam, 1), admin.userID, "", `["invitation:read"]`)

	opened := mcpRPC(t, key, `{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"2025-06-18",`+
		`"capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}`)
	if opened.Error != nil || string(opened.ID) != `"a"` ||
		!strings.Contains(string(opened.Result), `"protocolVersion":"2025-06-18"`) ||
		!strings.Contains(string(opened.Result), `"serverInfo":{"name":"authsu","version":"2"}`) {
		t.Errorf("initialize = %+v %s", opened, opened.Result)
	}

	notified := mcpPost(t, key, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if notified.status != http.StatusAccepted || notified.body != "" {
		t.Errorf("initialized notification = %d %q, want 202 and no body", notified.status, notified.body)
	}

	list := mcpRPC(t, key, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	var tools struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}

	want := []string{
		"list_invitations", "get_invitation", "create_invitation", "update_invitation", "revoke_invitation",
		"list_users", "get_user", "revoke_user",
		"list_scim_receivers", "get_scim_receiver", "create_scim_receiver",
		"delete_scim_receiver",
		"list_orgs", "get_org", "rename_org", "delete_sandbox",
		"list_org_members", "set_member_admin", "revoke_member",
		"list_keys", "get_key", "create_key", "rename_key", "revoke_key",
		"list_agents", "get_agent", "create_agent", "update_agent", "revoke_agent",
		"admin_list_orgs", "admin_get_org", "admin_rename_org", "admin_delete_sandbox",
		"admin_list_org_members", "admin_set_member_admin", "admin_revoke_member",
	}

	err := json.Unmarshal(list.Result, &tools)
	if err != nil || len(tools.Tools) != len(want) {
		t.Fatalf("tools/list = %s (%v), want %d tools", list.Result, err, len(want))
	}

	for i, name := range want {
		if tools.Tools[i].Name != name {
			t.Errorf("tool %d = %q, want %q", i, tools.Tools[i].Name, name)
		}
	}
}

// TestMCPInvitationLifecycle: the code is never in a tool result in the clear, and
// what was sealed is what was stored.
//
//nolint:paralleltest // shares one database
func TestMCPInvitationLifecycle(t *testing.T) {
	admin := newAdmin(t)
	key := sbSeedKey(t, idN(mcpKeyFam, 2), admin.userID, "",
		`["invitation:create","invitation:read","invitation:revoke"]`)
	pair := newClientPair(t)

	created := mcpTool(t, key, "create_invitation",
		`{"type":"member","numInvites":2,"label":"mcp e2e","publicKey":"`+pair.public+`"}`)
	if created.IsError {
		t.Fatalf("create_invitation = %+v", created)
	}

	id, _ := created.StructuredContent["id"].(string)
	sealed, _ := created.StructuredContent["sealed"].(string)

	if _, plain := created.StructuredContent["code"]; plain || id == "" || sealed == "" ||
		!strings.Contains(created.Content[0].Text, sealed) {
		t.Fatalf("create result = %+v, want an id and a sealed member and no code", created)
	}

	code := pair.open(t, sealed)
	if !strings.HasPrefix(code, "susu_inv_") || strings.Contains(created.Content[0].Text, code) {
		t.Errorf("opened %q, want an invitation token that is not in the result", code)
	}

	expectCount(t, "secrets WHERE hash = ?", "1", tokenHash(code))

	fetched := mcpTool(t, key, "get_invitation", `{"id":"`+id+`"}`)
	if fetched.IsError || fetched.StructuredContent["status"] != "active" || fetched.StructuredContent["uses"] != float64(0) ||
		fetched.StructuredContent["numInvites"] != float64(2) || fetched.StructuredContent["label"] != "mcp e2e" {
		t.Errorf("get_invitation = %+v", fetched)
	}

	listed := mcpTool(t, key, "list_invitations", `{}`)
	if listed.IsError || !strings.Contains(listed.Content[0].Text, id) {
		t.Errorf("list_invitations = %+v, want the invitation in it", listed)
	}

	revoked := mcpTool(t, key, "revoke_invitation", `{"id":"`+id+`"}`)
	if revoked.IsError || revoked.StructuredContent["status"] != "revoked" {
		t.Errorf("revoke_invitation = %+v", revoked)
	}

	again := mcpTool(t, key, "get_invitation", `{"id":"`+id+`"}`)
	if again.IsError || again.StructuredContent["status"] != "revoked" {
		t.Errorf("get_invitation after the revoke = %+v", again)
	}

	rest := send(t, request{path: pathInvitation + "/" + id, bearer: key})
	rest.expect(t, "GET the invitation", http.StatusOK, "")

	if strings.TrimSpace(rest.body) != again.Content[0].Text {
		t.Errorf("REST body %q differs from the tool's text %q", rest.body, again.Content[0].Text)
	}

	send(t, request{path: pathInvitation + "/" + idN("0c78", 9), bearer: key}).
		expect(t, "GET an invitation that does not exist", http.StatusNotFound, "invitation_not_found")
}

// TestMCPToolErrorsAreResultsTheModelCanRead: a route's refusal and a tool's own
// refusal of its arguments are results with isError, in the REST error shape.
//
//nolint:paralleltest // shares one database
func TestMCPToolErrorsAreResultsTheModelCanRead(t *testing.T) {
	admin := newAdmin(t)
	key := sbSeedKey(t, idN(mcpKeyFam, 3), admin.userID, "", `["invitation:create","invitation:read","invitation:revoke"]`)

	tests := []struct {
		name, tool, arguments, code string
	}{
		{"an invitation that does not exist", "get_invitation", `{"id":"` + idN("0c78", 1) + `"}`, "invitation_not_found"},
		{"a revoke of one that does not exist", "revoke_invitation", `{"id":"` + idN("0c78", 2) + `"}`, "invitation_not_found"},
		{"an id that is not an id", "get_invitation", `{"id":"../x"}`, "invalid_id"},
		{"another argument beside the id", "revoke_invitation", `{"id":"` + idN("0c78", 3) + `","x":1}`, "unknown_field"},
		{"a create with no public key", "create_invitation", `{"type":"member","numInvites":1}`, "public_key_required"},
		{"a create with a key that cannot be sealed to", "create_invitation",
			`{"type":"member","numInvites":1,"publicKey":"` + lowOrderKey() + `"}`, "invalid_public_key"},
		{"a create of a type that does not exist", "create_invitation",
			`{"type":"owner","numInvites":1,"publicKey":"` + newClientPair(t).public + `"}`, "invalid_invitation_type"},
		{"arguments for a tool that takes none", "list_invitations", `{"x":1}`, "unknown_field"},
	}

	for _, tt := range tests {
		got := mcpTool(t, key, tt.tool, tt.arguments)

		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}

		err := json.Unmarshal([]byte(got.Content[0].Text), &body)
		if !got.IsError || err != nil || body.Error.Code != tt.code || len(got.StructuredContent) != 0 {
			t.Errorf("%s: result = %+v (%v), want an error with code %s", tt.name, got, err, tt.code)
		}
	}

	expectCount(t, "invitations WHERE type = 'member' AND label = ''", "0")
}

// TestMCPHoldsAToolToTheRoutesRules: the endpoint lets any API key in, so the route a
// tool reaches is what refuses (role, scope), a session is refused at the endpoint.
//
//nolint:paralleltest // shares one database
func TestMCPHoldsAToolToTheRoutesRules(t *testing.T) {
	admin := newAdmin(t)
	session := login(t, admin)

	noScope := sbSeedKey(t, idN(mcpKeyFam, 4), admin.userID, "", `["agent:read"]`)
	named := sbSeedKey(t, idN(mcpKeyFam, 5), admin.userID, "", `["invitation:read"]`)

	for _, tool := range []struct{ name, arguments string }{
		{"list_invitations", `{}`},
		{"get_invitation", `{"id":"` + idN("0c78", 4) + `"}`},
		{"revoke_invitation", `{"id":"` + idN("0c78", 5) + `"}`},
		{"create_invitation", `{"type":"member","numInvites":1,"publicKey":"` + newClientPair(t).public + `"}`},
	} {
		got := mcpTool(t, noScope, tool.name, tool.arguments)
		if !got.IsError || !strings.Contains(got.Content[0].Text, "insufficient_scope") {
			t.Errorf("%s without its scope = %+v, want insufficient_scope", tool.name, got)
		}
	}

	// The role is read live: once demoted, the same key is refused.
	before := mcpTool(t, named, "list_invitations", `{}`)
	if before.IsError {
		t.Fatalf("list as an admin = %+v", before)
	}

	setRole(t, admin.userID, "member")

	after := mcpTool(t, named, "list_invitations", `{}`)
	if !after.IsError || !strings.Contains(after.Content[0].Text, `"code":"forbidden"`) {
		t.Errorf("list as a member who names the scope = %+v, want forbidden", after)
	}

	setRole(t, admin.userID, "admin")

	sessionCall := send(t, request{
		method: http.MethodPost, path: pathMCP, body: []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`), token: session,
	})
	sessionCall.expect(t, "a session at /mcp", http.StatusForbidden, "session_not_accepted")

	anonymous := send(t, request{method: http.MethodPost, path: pathMCP, body: []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)})
	anonymous.expect(t, "no credential at /mcp", http.StatusUnauthorized, "unauthenticated")

	if got := anonymous.header.Get("WWW-Authenticate"); got != mcpChallenge() {
		t.Errorf("the 401's challenge = %q, want %q", got, mcpChallenge())
	}

	stream := send(t, request{method: http.MethodGet, path: pathMCP, bearer: named})
	stream.expect(t, "GET /mcp", http.StatusMethodNotAllowed, "method_not_allowed")
}

// mcpErrorCode is the code of the REST error a tool result carries as text.
func mcpErrorCode(t *testing.T, got toolOutcome) string {
	t.Helper()

	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}

	err := json.Unmarshal([]byte(got.Content[0].Text), &body)
	if err != nil {
		t.Fatalf("result text %q is not a REST error: %v", got.Content[0].Text, err)
	}

	return body.Error.Code
}

// TestMCPManagesUsers: the tool's text is the REST body byte for byte.
//
//nolint:paralleltest // shares one database
func TestMCPManagesUsers(t *testing.T) {
	admin := newAdmin(t)
	key := sbSeedKey(t, idN(mcpKeyFam, 6), admin.userID, "", `["user:read","user:revoke"]`)

	seedUser(t, idUserB, roleMember)
	seedUser(t, idUserC, roleMember)

	me := mcpTool(t, key, "get_user", `{"id":"me"}`)
	if me.IsError || me.StructuredContent["id"] != admin.userID || me.StructuredContent["role"] != roleAdmin ||
		me.StructuredContent["status"] != "active" {
		t.Fatalf("get_user me = %+v, want the admin's own account", me)
	}

	rest := send(t, request{path: pathUser + "/me", bearer: key})
	rest.expect(t, "GET the caller's own account", http.StatusOK, "")

	if strings.TrimSpace(rest.body) != me.Content[0].Text {
		t.Errorf("REST body %q differs from the tool's text %q", rest.body, me.Content[0].Text)
	}

	byID := mcpTool(t, key, "get_user", `{"id":"`+admin.userID+`"}`)
	if byID.Content[0].Text != me.Content[0].Text {
		t.Errorf("get_user by id = %s, want the same as me: %s", byID.Content[0].Text, me.Content[0].Text)
	}

	first := mcpTool(t, key, "list_users", `{"limit":2}`)

	users, _ := first.StructuredContent["users"].([]any)
	next, _ := first.StructuredContent["next"].(string)

	if first.IsError || len(users) != 2 || next == "" {
		t.Fatalf("list_users limit 2 = %+v, want two accounts and a next", first)
	}

	second := mcpTool(t, key, "list_users", `{"limit":2,"cursor":"`+next+`"}`)

	rest = send(t, request{path: pathUser + "?limit=2&cursor=" + next, bearer: key})
	if second.IsError || strings.TrimSpace(rest.body) != second.Content[0].Text {
		t.Errorf("second page = %+v, REST body %q, want the same text", second, rest.body)
	}

	if rest := mcpTool(t, key, "get_user", `{"id":"`+idUserB+`"}`); rest.IsError || rest.StructuredContent["status"] != "active" {
		t.Errorf("get_user = %+v", rest)
	}

	revoked := mcpTool(t, key, "revoke_user", `{"id":"`+idUserB+`"}`)
	if revoked.IsError || revoked.StructuredContent["status"] != "revoked" || usrStoredRevoked(t, idUserB) == "" {
		t.Fatalf("revoke_user = %+v, stored revoked_at %q", revoked, usrStoredRevoked(t, idUserB))
	}

	again := mcpTool(t, key, "revoke_user", `{"id":"`+idUserB+`"}`)
	if again.IsError || again.StructuredContent["revokedAt"] != revoked.StructuredContent["revokedAt"] {
		t.Errorf("revoking again = %+v, want the first time kept", again)
	}

	last := mcpTool(t, key, "revoke_user", `{"id":"`+admin.userID+`"}`)
	if !last.IsError || mcpErrorCode(t, last) != usrCodeLastAdmin || usrStoredRevoked(t, admin.userID) != "" {
		t.Errorf("revoking the last admin = %+v, want %s", last, usrCodeLastAdmin)
	}

	missing := mcpTool(t, key, "get_user", `{"id":"`+idMissing+`"}`)
	if !missing.IsError || mcpErrorCode(t, missing) != usrCodeNotFound {
		t.Errorf("get_user of a missing account = %+v", missing)
	}

	for _, tt := range []struct{ name, tool, arguments, code string }{
		{"me is not an id for a revoke", "revoke_user", `{"id":"me"}`, "invalid_id"},
		{"me is only the exact word", "get_user", `{"id":"Me"}`, "invalid_id"},
		{"a limit over the maximum", "list_users", `{"limit":101}`, "invalid_limit"},
		{"a cursor that is not an id", "list_users", `{"cursor":"x"}`, "invalid_cursor"},
		{"an argument the tool does not take", "list_users", `{"filter":"x"}`, "unknown_field"},
	} {
		got := mcpTool(t, key, tt.tool, tt.arguments)
		if !got.IsError || mcpErrorCode(t, got) != tt.code {
			t.Errorf("%s: %+v, want an error with code %s", tt.name, got, tt.code)
		}
	}
}

// TestMCPManagesOrganizations: the organization's own rules are the route's answers,
// returned as the tool's results.
//
//nolint:paralleltest // shares one database
func TestMCPManagesOrganizations(t *testing.T) {
	admin := newAdmin(t)
	key := sbSeedKey(t, idN(mcpKeyFam, 7), admin.userID, "",
		`["org:read","org:update","sandbox:revoke","member:read","member:update","member:revoke"]`)

	org := scalar(t, "SELECT org_id FROM users WHERE id = ?", admin.userID)

	seedUserIn(t, idUserB, roleMember, org)
	seedUserIn(t, idUserC, roleMember, org)
	seed(t, "INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, strftime('%s','now'))", org, idUserC)

	listed := mcpTool(t, key, "list_orgs", `{}`)
	if listed.IsError || !strings.Contains(listed.Content[0].Text, org) {
		t.Fatalf("list_orgs = %+v, want the admin's organization", listed)
	}

	one := mcpTool(t, key, "get_org", `{"id":"`+org+`"}`)
	if one.IsError || one.StructuredContent["kind"] != "standard" || one.StructuredContent["status"] != "active" {
		t.Fatalf("get_org = %+v", one)
	}

	renamed := mcpTool(t, key, "rename_org", `{"id":"`+org+`","name":"Renamed by MCP"}`)
	if renamed.IsError || renamed.StructuredContent["name"] != "Renamed by MCP" ||
		scalar(t, "SELECT name FROM orgs WHERE id = ?", org) != "Renamed by MCP" {
		t.Errorf("rename_org = %+v, stored name %q", renamed, scalar(t, "SELECT name FROM orgs WHERE id = ?", org))
	}

	members := mcpTool(t, key, "list_org_members", `{"id":"`+org+`"}`)
	if members.IsError || !strings.Contains(members.Content[0].Text, admin.userID) {
		t.Errorf("list_org_members = %+v, want the admin among them", members)
	}

	for _, tt := range []struct {
		name, tool, arguments, code string
	}{
		{"a rename to nothing", "rename_org", `{"id":"` + org + `","name":""}`, "invalid_org_name"},
		{"a rename with no name", "rename_org", `{"id":"` + org + `"}`, "invalid_org_name"},
		{"an organization that does not exist", "get_org", `{"id":"` + idMissing + `"}`, "org_not_found"},
		{"a standard organization is never deleted", "delete_sandbox", `{"id":"` + org + `"}`, "org_not_sandbox"},
		{"an administrator flag left out", "set_member_admin", `{"id":"` + idUserB + `"}`, "missing_admin"},
		{"an administrator flag that is null", "set_member_admin", `{"id":"` + idUserB + `","admin":null}`, "missing_admin"},
		{"a member that does not exist", "revoke_member", `{"id":"` + idMissing + `"}`, "member_not_found"},
	} {
		got := mcpTool(t, key, tt.tool, tt.arguments)
		if !got.IsError || mcpErrorCode(t, got) != tt.code {
			t.Errorf("%s: %+v, want an error with code %s", tt.name, got, tt.code)
		}
	}

	if got := mcpTool(t, key, "rename_org", `{"id":"`+org+`","name":""}`); scalar(t, "SELECT name FROM orgs WHERE id = ?", org) != "Renamed by MCP" {
		t.Errorf("a refused rename changed the name: %+v", got)
	}

	promoted := mcpTool(t, key, "set_member_admin", `{"id":"`+idUserB+`","admin":true}`)
	if promoted.IsError || promoted.StructuredContent["admin"] != true {
		t.Fatalf("set_member_admin true = %+v", promoted)
	}

	demoted := mcpTool(t, key, "set_member_admin", `{"id":"`+idUserB+`","admin":false}`)
	if demoted.IsError || demoted.StructuredContent["admin"] != false {
		t.Errorf("set_member_admin false = %+v", demoted)
	}

	revoked := mcpTool(t, key, "revoke_member", `{"id":"`+idUserB+`"}`)
	if revoked.IsError || revoked.StructuredContent["status"] != "revoked" || usrStoredRevoked(t, idUserB) == "" {
		t.Errorf("revoke_member = %+v, stored revoked_at %q", revoked, usrStoredRevoked(t, idUserB))
	}

	promotedAgain := mcpTool(t, key, "set_member_admin", `{"id":"`+idUserB+`","admin":true}`)
	if !promotedAgain.IsError || mcpErrorCode(t, promotedAgain) != "member_revoked" {
		t.Errorf("promoting a revoked member = %+v, want member_revoked", promotedAgain)
	}

	rest := send(t, request{path: "/api/org/" + org, bearer: key})
	rest.expect(t, "GET the organization", http.StatusOK, "")

	if got := mcpTool(t, key, "get_org", `{"id":"`+org+`"}`); strings.TrimSpace(rest.body) != got.Content[0].Text {
		t.Errorf("REST body %q differs from the tool's text %q", rest.body, got.Content[0].Text)
	}
}

// TestMCPHoldsUserAndOrgToolsToTheRoutesRules: the organization tools are not admin
// tools: a member's key reaches the route and is told an organization it does not
// administer is not found.
//
//nolint:paralleltest // shares one database
func TestMCPHoldsUserAndOrgToolsToTheRoutesRules(t *testing.T) {
	admin := newAdmin(t)

	noScope := sbSeedKey(t, idN(mcpKeyFam, 8), admin.userID, "", `["agent:read"]`)
	org := scalar(t, "SELECT org_id FROM users WHERE id = ?", admin.userID)

	tools := []struct{ name, arguments string }{
		{"list_users", `{}`}, {"get_user", `{"id":"me"}`}, {"revoke_user", `{"id":"` + idMissing + `"}`},
		{"list_orgs", `{}`}, {"get_org", `{"id":"` + org + `"}`},
		{"rename_org", `{"id":"` + org + `","name":"x"}`}, {"delete_sandbox", `{"id":"` + idMissing + `"}`},
		{"list_org_members", `{"id":"` + org + `"}`}, {"set_member_admin", `{"id":"` + idUserB + `","admin":true}`},
		{"revoke_member", `{"id":"` + idUserB + `"}`},
	}

	for _, tool := range tools {
		got := mcpTool(t, noScope, tool.name, tool.arguments)
		if !got.IsError || !strings.Contains(got.Content[0].Text, "insufficient_scope") {
			t.Errorf("%s without its scope = %+v, want insufficient_scope", tool.name, got)
		}
	}

	seedUserIn(t, idUserB, roleMember, org)

	memberKey := sbSeedKey(t, idN(mcpKeyFam, 9), idUserB, "",
		`["user:read","user:revoke","org:read","org:update","member:read"]`)

	named := memberKey

	for _, tool := range []struct{ name, arguments string }{
		{"list_users", `{}`}, {"get_user", `{"id":"me"}`}, {"revoke_user", `{"id":"` + idMissing + `"}`},
	} {
		got := mcpTool(t, named, tool.name, tool.arguments)
		if !got.IsError || !strings.Contains(got.Content[0].Text, `"code":"forbidden"`) {
			t.Errorf("%s as a member naming the scope = %+v, want forbidden", tool.name, got)
		}
	}

	orgKey := memberKey

	own := mcpTool(t, orgKey, "get_org", `{"id":"`+org+`"}`)
	if own.IsError || own.StructuredContent["id"] != org {
		t.Errorf("a member reading their own organization = %+v", own)
	}

	renamed := mcpTool(t, orgKey, "rename_org", `{"id":"`+org+`","name":"nope"}`)
	if !renamed.IsError || mcpErrorCode(t, renamed) != "org_admin_required" {
		t.Errorf("a member renaming their organization = %+v, want org_admin_required", renamed)
	}

	other := mcpTool(t, orgKey, "get_org", `{"id":"`+idMissing+`"}`)
	if !other.IsError || mcpErrorCode(t, other) != "org_not_found" {
		t.Errorf("a member reading an organization that is not theirs = %+v, want org_not_found", other)
	}
}
