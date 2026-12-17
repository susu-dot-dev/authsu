//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package app_test

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	mcpPath = "/mcp"

	// The scopes the tool cases name more than once.
	scopeUserRevoke = "user:revoke"
	scopeOrgRead    = "org:read"

	scopeOrgUpdate     = "org:update"
	scopeSandboxRevoke = "sandbox:revoke"
	scopeMemberRead    = "member:read"
	scopeMemberUpdate  = "member:update"
	scopeMemberRevoke  = "member:revoke"
)

// mcpCall is a tools/call message for tool with the given arguments.
func mcpCall(tool, arguments string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments + `}}`
}

// mcpResult is the part of a tools/call response the tests read.
type mcpResult struct {
	Result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent map[string]any `json:"structuredContent"`
		IsError           bool           `json:"isError"`
	} `json:"result"`
}

// invitationRow is the row the database returns for an invitation, as D1 sends it.
func invitationRow() []any {
	return []any{
		someID, "member", "workshop", int64(5), int64(2), int64(4_102_444_800), nil, adminID, int64(1_700_000_000),
		nil, nil, nil,
	}
}

// scimReceiverRow is the row the database returns for an outbound SCIM receiver: id, description, address,
// organization (none here) and creation time.
func scimReceiverRow() []any {
	return []any{someID, "Pages", "https://pages.example/scim/v2", nil, int64(1_700_000_000)}
}

// keyReadRow is the row the database returns for a key.
func keyReadRow() []any {
	return []any{someID, "ci", `["key:read"]`, int64(4_102_444_800), nil, int64(1_700_000_000)}
}

// agentReadRow is the row the database returns for an agent.
func agentReadRow() []any {
	return []any{someID, "assistant", `["agent:read"]`, nil, int64(1_700_000_000), "[]", nil, "{}", "[]"}
}

// userRow is the row the database returns for an account.
func userRow(id string) []any {
	return []any{id, "member", someID, "Ada", "", "", nil, int64(1_700_000_000)}
}

// orgRow is the row the database returns for an organization.
func orgRow() []any {
	return []any{someID, "standard", "Acme", adminID, nil, int64(1_700_000_000)}
}

// memberRow is the row the database returns for a member.
func memberRow() []any {
	return []any{someID, someID, int64(0), nil, int64(1_700_000_000)}
}

// callerStanding is the last statement of a batch that can be refused: the caller's standing, here not revoked.
func callerStanding() store.Result {
	return store.Result{Changes: 0, Rows: [][]any{{int64(0)}}}
}

// newPublicKey is a recipient a client would send: the suite byte and a fresh X25519 public key.
func newPublicKey(t *testing.T) string {
	t.Helper()

	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	return base64.RawURLEncoding.EncodeToString(append([]byte{1}, private.PublicKey().Bytes()...))
}

// clientKeyPair is the key pair a client makes for one request: public is the publicKey member's value.
type clientKeyPair struct {
	private hpke.PrivateKey
	public  string
}

func newClientKeyPair(t *testing.T) clientKeyPair {
	t.Helper()

	private, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	wire := append([]byte{1}, private.PublicKey().Bytes()...)

	return clientKeyPair{private: private, public: base64.RawURLEncoding.EncodeToString(wire)}
}

// open is what a client does with the sealed member of a response.
func (c clientKeyPair) open(t *testing.T, sealed string) string {
	t.Helper()

	raw, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	if err != nil {
		t.Fatalf("sealed %q: %v", sealed, err)
	}

	plain, err := hpke.Open(c.private, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte("authsu secret v1"), raw[1:])
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	return string(plain)
}

// toolCase is a tool and what the database answers to the route it reaches.
type toolCase struct {
	tool, arguments, scope string
	// db is the database's answer to the route, after the two credential reads. For a tool that needs an approval it
	// is the answer to the change's batch alone: dbSteps adds the approval's lookup and use before it.
	db step
	// stepUp is true for a tool whose route needs its owner's approval of the exact request.
	stepUp bool
	// firstPartyExempt is true for a tool whose route does not ask the trusted app.
	firstPartyExempt bool
	// wantStructured is a member the route's JSON answer must have.
	wantStructured string
	// memberOK is true for a tool whose route needs no admin role, so a member
	// who names its scope reaches it.
	memberOK bool
}

// dbSteps are the database's answers to the route after the two credential reads: the batch, preceded for a route
// that needs an approval by the lookup that finds the request approved and the batch that uses the approval up.
func (tt toolCase) dbSteps() []step {
	if !tt.stepUp {
		return []step{tt.db}
	}

	return append(approvedSteps(), tt.db)
}

// withDB is steps followed by the database's answers to the route.
func (tt toolCase) withDB(steps ...step) []step { return append(steps, tt.dbSteps()...) }

// withFirstPartyDB is withDB for the trusted app, which a route that exempts it does not ask for an approval.
func (tt toolCase) withFirstPartyDB(steps ...step) []step {
	if tt.firstPartyExempt {
		return append(steps, tt.db)
	}

	return tt.withDB(steps...)
}

// Members of the routes' answers that the cases look for, and the statement fragments that tell which route ran.
const (
	memberStatus = "status"
	memberKind   = "kind"
	memberName   = "name"
	memberAdmin  = "admin"
	fromUsers    = "FROM users"
	selectTarget = "SELECT tu.id"

	// agentChange and sandboxDeletion are the writes that open the batches of an agent change and a sandbox
	// deletion. A deletion opens with the statement that tells the outbox, which reads what the delete removes.
	agentChange = "UPDATE agents\nSET name"

	// fromSCIMReceivers and insertSCIMReceiver are the statements that read and register a receiver.
	fromSCIMReceivers  = "FROM scim_receivers"
	insertSCIMReceiver = "INSERT INTO scim_receivers"
	sandboxDeletion    = "INSERT INTO scim_sync"
)

// toolCases is every tool, with the one answer its route is given.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func toolCases() []toolCase {
	return []toolCase{
		{
			tool: "list_invitations", arguments: `{}`, scope: "invitation:read",
			db:             step{match: "FROM invitations i", results: rows(invitationRow()), err: nil},
			wantStructured: "invitations",
		},
		{
			tool: "get_invitation", arguments: `{"id":"` + someID + `"}`, scope: "invitation:read",
			db:             step{match: "WHERE i.id = ?", results: rows(invitationRow()), err: nil},
			wantStructured: "uses",
		},
		{
			tool: "revoke_invitation", arguments: `{"id":"` + someID + `"}`, scope: "invitation:revoke", stepUp: true,
			db: step{
				match:   revokeToken,
				results: writtenThenRead(3, invitationRow()),
				err:     nil,
			},
			wantStructured: memberStatus,
		},
		{
			tool: "create_invitation", scope: "invitation:create", stepUp: true,
			arguments: `{"type":"member","numInvites":1,"publicKey":"KEY"}`,
			db: step{
				match:   "INSERT INTO secrets",
				results: writtenThenRead(3, invitationRow()),
				err:     nil,
			},
			wantStructured: "sealed",
		},
		{
			tool: "list_users", arguments: `{"limit":2}`, scope: "user:read",
			db:             step{match: fromUsers, results: rows(userRow(someID)), err: nil},
			wantStructured: "users",
		},
		{
			tool: "get_user", arguments: `{"id":"` + someID + `"}`, scope: "user:read",
			db:             step{match: fromUsers, results: rows(userRow(someID)), err: nil},
			wantStructured: "invitationId",
		},
		{
			tool: "revoke_user", arguments: `{"id":"` + someID + `"}`, scope: scopeUserRevoke, stepUp: true,
			db: step{
				match: selectTarget,
				results: []store.Result{
					{Changes: 0, Rows: [][]any{append(memberRow(), int64(0), int64(1), int64(1))}},
					{}, {}, {Changes: 1, Rows: [][]any{userRow(someID)}}, {Changes: 1, Rows: nil}, {Changes: 1, Rows: nil},
					callerStanding(),
				},
				err: nil,
			},
			wantStructured: memberStatus,
		},
		{
			tool: "list_scim_receivers", arguments: `{}`, scope: "scim:read",
			db:             step{match: fromSCIMReceivers, results: rows(scimReceiverRow()), err: nil},
			wantStructured: "receivers",
		},
		{
			tool: "get_scim_receiver", arguments: `{"id":"` + someID + `"}`, scope: "scim:read",
			db:             step{match: fromSCIMReceivers, results: rows(scimReceiverRow()), err: nil},
			wantStructured: "baseUrl",
		},
		{
			tool: "create_scim_receiver", scope: "scim:create", stepUp: true,
			arguments: `{"description":"Pages","baseUrl":"https://pages.example/scim/v2"}`,
			db: step{
				match:   insertSCIMReceiver,
				results: []store.Result{{Changes: 1}, {Changes: 1}, {Changes: 0, Rows: [][]any{scimReceiverRow()}}},
				err:     nil,
			},
			wantStructured: "baseUrl",
		},
		{
			tool: "delete_scim_receiver", arguments: `{"id":"` + someID + `"}`, scope: "scim:revoke", stepUp: true,
			db: step{
				match:   "DELETE FROM scim_receivers",
				results: []store.Result{{Changes: 1, Rows: [][]any{scimReceiverRow()}}, {Changes: 1}},
				err:     nil,
			},
			wantStructured: "baseUrl",
		},
		{
			tool: "list_orgs", arguments: `{"limit":2}`, scope: scopeOrgRead, memberOK: true,
			db:             step{match: "FROM orgs o", results: rows(orgRow()), err: nil},
			wantStructured: "orgs",
		},
		{
			tool: "get_org", arguments: `{"id":"` + someID + `"}`, scope: scopeOrgRead, memberOK: true,
			db:             step{match: "FROM orgs o", results: rows(orgRow()), err: nil},
			wantStructured: memberKind,
		},
		{
			tool: "rename_org", arguments: `{"id":"` + someID + `","name":"Acme"}`, scope: scopeOrgUpdate,
			memberOK: true, stepUp: true,
			db: step{
				match: "UPDATE orgs",
				results: []store.Result{
					{Changes: 1, Rows: [][]any{orgRow()}}, {}, {}, callerStanding(),
				},
				err: nil,
			},
			wantStructured: memberName,
		},
		{
			tool: "delete_sandbox", arguments: `{"id":"` + someID + `"}`, scope: scopeSandboxRevoke,
			memberOK: true, stepUp: true, firstPartyExempt: true,
			db: step{
				match:   sandboxDeletion,
				results: sandboxDeletedBatch(),
				err:     nil,
			},
			wantStructured: memberStatus,
		},
		{
			tool: "list_org_members", arguments: `{"id":"` + someID + `"}`, scope: scopeMemberRead, memberOK: true,
			db: step{
				match: "FROM users u",
				results: []store.Result{
					{Changes: 0, Rows: [][]any{append(memberRow(), "", "")}}, {Changes: 0, Rows: [][]any{orgRow()}},
				},
				err: nil,
			},
			wantStructured: "members",
		},
		{
			tool: "set_member_admin", arguments: `{"id":"` + someID + `","admin":true}`, scope: scopeMemberUpdate,
			memberOK: true, stepUp: true,
			db: step{
				match: selectTarget,
				results: []store.Result{
					{Changes: 0, Rows: [][]any{append(memberRow(), int64(1))}},
					{Changes: 1, Rows: [][]any{{someID}}}, {Changes: 1, Rows: nil}, {Changes: 1, Rows: nil},
					callerStanding(),
				},
				err: nil,
			},
			wantStructured: memberAdmin,
		},
		{
			tool: "revoke_member", arguments: `{"id":"` + someID + `"}`, scope: scopeMemberRevoke, memberOK: true,
			stepUp: true,
			db: step{
				match: selectTarget,
				results: []store.Result{
					{Changes: 0, Rows: [][]any{append(memberRow(), int64(0), int64(1), int64(1))}},
					{}, {}, {Changes: 1, Rows: [][]any{userRow(someID)}}, {Changes: 1, Rows: nil}, {Changes: 1, Rows: nil},
					callerStanding(),
				},
				err: nil,
			},
			wantStructured: memberStatus,
		},
		{
			tool: "update_invitation", arguments: `{"id":"` + someID + `","numInvites":7}`, scope: "invitation:update",
			stepUp: true,
			db: step{
				match: "UPDATE invitations",
				results: []store.Result{
					{Changes: 0, Rows: [][]any{append([]any{int64(1)}, invitationRow()...)}}, {Changes: 1, Rows: nil},
				},
				err: nil,
			},
			wantStructured: "uses",
		},
		{
			tool: "list_keys", arguments: `{}`, scope: "key:read", memberOK: true,
			db:             step{match: "FROM api_keys k", results: rows(keyReadRow()), err: nil},
			wantStructured: "keys",
		},
		{
			tool: "get_key", arguments: `{"id":"` + someID + `"}`, scope: "key:read", memberOK: true,
			db:             step{match: "FROM api_keys k", results: rows(keyReadRow()), err: nil},
			wantStructured: memberName,
		},
		{
			tool: "create_key", arguments: `{"name":"ci","publicKey":"KEY"}`, scope: "key:create", memberOK: true,
			stepUp: true,
			db: step{
				match:   "INSERT INTO secrets",
				results: createBatch(),
				err:     nil,
			},
			wantStructured: "sealed",
		},
		{
			tool: "rename_key", arguments: `{"id":"` + someID + `","name":"cd"}`, scope: "key:update", memberOK: true,
			stepUp: true,
			db: step{
				match:   "UPDATE api_keys",
				results: writtenThenRead(2, keyReadRow()),
				err:     nil,
			},
			wantStructured: memberName,
		},
		{
			tool: "revoke_key", arguments: `{"id":"` + someID + `"}`, scope: "key:revoke", memberOK: true, stepUp: true,
			db: step{
				match:   "UPDATE secrets",
				results: writtenThenRead(2, keyReadRow()),
				err:     nil,
			},
			wantStructured: memberStatus,
		},
		{
			tool: "list_agents", arguments: `{}`, scope: "agent:read", memberOK: true,
			db:             step{match: "FROM agents", results: rows(agentReadRow()), err: nil},
			wantStructured: "agents",
		},
		{
			tool: "get_agent", arguments: `{"id":"` + someID + `"}`, scope: "agent:read", memberOK: true,
			db:             step{match: "FROM agents", results: rows(agentReadRow()), err: nil},
			wantStructured: memberName,
		},
		{
			tool: "update_agent", arguments: `{"id":"` + someID + `","name":"renamed"}`, scope: "agent:update",
			memberOK: true, stepUp: true, firstPartyExempt: true,
			db: step{
				match:   agentChange,
				results: writtenThenRead(3, agentReadRow()),
				err:     nil,
			},
			wantStructured: memberName,
		},
		{
			tool: "revoke_agent", arguments: `{"id":"` + someID + `"}`, scope: "agent:revoke", memberOK: true,
			stepUp: true,
			db: step{
				match:   "UPDATE agents",
				results: revokedAgentBatch(),
				err:     nil,
			},
			wantStructured: memberStatus,
		},
	}
}

// TestEveryToolReachesItsRouteAndTheRoutesRuleApplies is the seam test the mcp
// package relies on: /mcp declares only a valid credential, so the route a tool
// reaches is what keeps a member, or a key without the scope, from an admin tool.
func TestEveryToolReachesItsRouteAndTheRoutesRuleApplies(t *testing.T) {
	t.Parallel()

	for _, tt := range toolCases() {
		t.Run(tt.tool, func(t *testing.T) {
			t.Parallel()

			tt.arguments = strings.ReplaceAll(tt.arguments, "KEY", newPublicKey(t))

			t.Run("an admin with the scope", func(t *testing.T) {
				t.Parallel()

				tt.adminWithScope(t)
			})
			t.Run("a member naming the scope", func(t *testing.T) {
				t.Parallel()

				tt.memberNamingScope(t)
			})
			t.Run("an admin without the scope", func(t *testing.T) {
				t.Parallel()

				tt.adminWithoutScope(t)
			})
		})
	}
}

// adminWithScope: the route answers as it would over REST.
func (tt toolCase) adminWithScope(t *testing.T) {
	t.Helper()

	scopes := `["` + tt.scope + `"]`
	key := newAPIKey(t)
	h := newHarness(t, fullEnv(),
		tt.withDB(key.keyStep(adminID, roleAdmin, "", "", scopes), key.keyStep(adminID, roleAdmin, "", "", scopes))...)

	rec := h.do(request{
		method: http.MethodPost, path: mcpPath, body: mcpCall(tt.tool, tt.arguments), headers: key.headers,
	})

	var got mcpResult

	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || err != nil || got.Result.IsError {
		t.Fatalf("response = %d %s (%v)", rec.Code, rec.Body.String(), err)
	}

	if _, ok := got.Result.StructuredContent[tt.wantStructured]; !ok {
		t.Errorf("structured content = %v, want a %q member", got.Result.StructuredContent, tt.wantStructured)
	}

	if _, leaked := got.Result.StructuredContent["code"]; leaked {
		t.Errorf("the response carries a code in the clear: %s", rec.Body.String())
	}
}

// memberNamingScope: an admin tool is refused to a member for the role, and an
// organization tool reaches the route.
func (tt toolCase) memberNamingScope(t *testing.T) {
	t.Helper()

	scopes := `["` + tt.scope + `"]`
	key := newAPIKey(t)
	steps := make([]step, 0, 3)
	steps = append(steps,
		key.keyStep(memberID, roleMember, "", "", scopes), key.keyStep(memberID, roleMember, "", "", scopes))

	if !tt.memberOK {
		wantRefused(t, newHarness(t, fullEnv(), steps...), key, tt.tool, tt.arguments, `"code":"forbidden"`)

		return
	}

	// The role is not the gate, so the write decides; an empty answer reads as a thing the caller may not see.
	h := newHarness(t, fullEnv(), append(steps, step{match: "", results: emptyBatch(tt.db), err: nil})...)

	rec := h.do(request{
		method: http.MethodPost, path: mcpPath, body: mcpCall(tt.tool, tt.arguments), headers: key.headers,
	})

	var got mcpResult

	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || err != nil || strings.Contains(rec.Body.String(), `"code":"forbidden"`) {
		t.Fatalf("response = %d %s (%v), want the route's own answer, not a role refusal", rec.Code, rec.Body.String(), err)
	}
}

// adminWithoutScope: the scope is the route's rule, whatever the role.
func (tt toolCase) adminWithoutScope(t *testing.T) {
	t.Helper()

	key := newAPIKey(t)
	other := tt.otherScope()
	h := newHarness(t, fullEnv(),
		key.keyStep(adminID, roleAdmin, "", "", other), key.keyStep(adminID, roleAdmin, "", "", other))

	wantRefused(t, h, key, tt.tool, tt.arguments, `"code":"insufficient_scope"`)
}

// TestEveryToolForAnOAuthToken is the seam test for a token an outside client holds. It is
// bounded exactly as a key is: the role gates admin tools, the token's scope and the agent's list
// narrow it.
func TestEveryToolForAnOAuthToken(t *testing.T) {
	t.Parallel()

	for _, tt := range toolCases() {
		t.Run(tt.tool, func(t *testing.T) {
			t.Parallel()

			tt.arguments = strings.ReplaceAll(tt.arguments, "KEY", newPublicKey(t))

			for name, check := range map[string]func(*testing.T){
				"an admin's token holding the scope, no agent":     tt.tokenAdminWithScope,
				"a member's token holding the scope":               tt.tokenMemberWithScope,
				"a token without the scope":                        tt.tokenWithoutScope,
				"an agent's list without the scope":                tt.tokenAgentLacksScope,
				"an agent's token holding the scope on both lists": tt.tokenAgentWithScope,
			} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()

					check(t)
				})
			}
		})
	}
}

// callWith sends the tool call with token's headers.
func (tt toolCase) callWith(h *harness, token accessToken) *mcpResult {
	rec := h.do(request{
		method: http.MethodPost, path: mcpPath, body: mcpCall(tt.tool, tt.arguments), headers: token.headers,
	})

	var got mcpResult

	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || err != nil {
		h.t.Fatalf("response = %d %s (%v)", rec.Code, rec.Body.String(), err)
	}

	return &got
}

// wantToolError requires a tool error that carries code, after exactly the two credential reads.
func wantToolError(t *testing.T, h *harness, got *mcpResult, code string) {
	t.Helper()

	if !got.Result.IsError || len(got.Result.Content) != 1 ||
		!strings.Contains(strings.ReplaceAll(got.Result.Content[0].Text, " ", ""), code) {
		t.Fatalf("result = %+v, want a tool error with %s", got.Result, code)
	}

	if calls := h.exec.callCount(); calls != 2 {
		t.Errorf("Exec calls = %d, want the two credential reads", calls)
	}
}

// tokenAdminWithScope: a token the user holds, whose scope names the route's, reaches an admin
// route as an administrator's key would.
func (tt toolCase) tokenAdminWithScope(t *testing.T) {
	t.Helper()

	token := newAccessToken(t)
	read := token.tokenStep(adminID, roleAdmin, "", "", tt.scope)
	h := newHarness(t, fullEnv(), tt.withFirstPartyDB(read, read)...)

	got := tt.callWith(h, token)
	if got.Result.IsError {
		t.Fatalf("result = %+v, want the route's own answer", got.Result)
	}

	if _, ok := got.Result.StructuredContent[tt.wantStructured]; !ok {
		t.Errorf("structured content = %v, want a %q member", got.Result.StructuredContent, tt.wantStructured)
	}
}

// tokenMemberWithScope: the role gates admin tools whatever the token names, and an organization
// tool is the write's to decide, with no platform override for a token.
func (tt toolCase) tokenMemberWithScope(t *testing.T) {
	t.Helper()

	token := newAccessToken(t)
	read := token.tokenStep(memberID, roleMember, "", "", tt.scope)

	if !tt.memberOK {
		h := newHarness(t, fullEnv(), read, read)
		wantToolError(t, h, tt.callWith(h, token), `"code":"forbidden"`)

		return
	}

	h := newHarness(t, fullEnv(), read, read, step{match: "", results: emptyBatch(tt.db), err: nil})

	if got := tt.callWith(h, token); strings.Contains(got.Result.Content[0].Text, `"code":"forbidden"`) {
		t.Fatalf("result = %+v, want the route's own answer, not a role refusal", got.Result)
	}
}

// tokenWithoutScope: a token that names other scopes only, or none, reaches nothing, and the claims
// words are no scope of the API.
func (tt toolCase) tokenWithoutScope(t *testing.T) {
	t.Helper()

	for _, held := range []string{tt.otherScopeName(), "openid profile email", "pages:read mcp:write"} {
		token := newAccessToken(t)
		read := token.tokenStep(adminID, roleAdmin, "", "", held)
		h := newHarness(t, fullEnv(), read, read)

		wantToolError(t, h, tt.callWith(h, token), `"code":"insufficient_scope"`)
	}
}

// tokenAgentLacksScope: the token names the scope but the agent that holds the grant does not, so
// the agent's list narrows it, which is read now and not when the token was issued.
func (tt toolCase) tokenAgentLacksScope(t *testing.T) {
	t.Helper()

	token := newAccessToken(t)
	read := token.tokenStep(adminID, roleAdmin, agentRowID, tt.otherScope(), tt.scope)
	h := newHarness(t, fullEnv(), read, read)

	wantToolError(t, h, tt.callWith(h, token), `"code":"insufficient_scope"`)
}

// tokenAgentWithScope: an agent's token reaches a route when both lists name the scope.
func (tt toolCase) tokenAgentWithScope(t *testing.T) {
	t.Helper()

	token := newAccessToken(t)
	read := token.tokenStep(adminID, roleAdmin, agentRowID, `["`+tt.scope+`"]`, tt.scope)
	h := newHarness(t, fullEnv(), tt.withDB(read, read)...)

	if got := tt.callWith(h, token); got.Result.IsError {
		t.Fatalf("result = %+v, want the route's own answer", got.Result)
	}
}

// otherScopeName is a scope that is not the tool's: one every tool lacks, whatever it needs.
func (tt toolCase) otherScopeName() string {
	if tt.scope == "grant:read" {
		return "grant:revoke"
	}

	return "grant:read"
}

// otherScope is the list (JSON) of that scope.
func (tt toolCase) otherScope() string { return `["` + tt.otherScopeName() + `"]` }

// emptyBatch is the database's answer of nothing to every statement of a batch.
func emptyBatch(of step) []store.Result {
	return make([]store.Result, len(of.results))
}

// wantRefused sends the call and expects a tool error that carries the route's
// refusal after exactly the two credential reads.
func wantRefused(t *testing.T, h *harness, key apiKey, tool, arguments, wantCode string) {
	t.Helper()

	rec := h.do(request{
		method: http.MethodPost, path: mcpPath, body: mcpCall(tool, arguments), headers: key.headers,
	})

	var got mcpResult

	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || err != nil || !got.Result.IsError || len(got.Result.Content) != 1 ||
		!strings.Contains(strings.ReplaceAll(got.Result.Content[0].Text, " ", ""), wantCode) {
		t.Fatalf("response = %d %s (%v), want a tool error with %s", rec.Code, rec.Body.String(), err, wantCode)
	}

	if calls := h.exec.callCount(); calls != 2 {
		t.Errorf("Exec calls = %d, want the two credential reads", calls)
	}
}

// TestMCPRefusesASession: a session is refused at /mcp, since the routes
// a tool reaches see only the Authorization header; no credential is the one 401.
func TestMCPRefusesASession(t *testing.T) {
	t.Parallel()

	t.Run("a session", func(t *testing.T) {
		t.Parallel()

		signedIn := newSession(t, adminID)
		h := newHarness(t, fullEnv(), signedIn.activeSessionStep(roleAdmin))

		rec := h.do(request{
			method: http.MethodPost, path: mcpPath, body: `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
			cookies: []*http.Cookie{signedIn.cookie},
		})

		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"session_not_accepted"`) {
			t.Errorf("response = %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("a cookie does not reach the routes, and a key beside it does not rescue it", func(t *testing.T) {
		t.Parallel()

		signedIn := newSession(t, adminID)
		key := newAPIKey(t)
		h := newHarness(t, fullEnv())

		rec := h.do(request{
			method: http.MethodPost, path: mcpPath, body: mcpCall("list_invitations", `{}`),
			headers: key.headers, cookies: []*http.Cookie{signedIn.cookie},
		})

		// The boundary refuses both kinds of credential before it reads the store.
		if rec.Code != http.StatusUnauthorized || h.exec.callCount() != 0 {
			t.Errorf("response = %d %s, Exec calls = %d", rec.Code, rec.Body.String(), h.exec.callCount())
		}
	})
}

// TestMCPInitializeNeedsNoDatabaseBeyondTheCredential: a non-tool message is
// answered by the endpoint itself and never runs the routes.
func TestMCPInitializeNeedsNoDatabaseBeyondTheCredential(t *testing.T) {
	t.Parallel()

	key := newAPIKey(t)
	h := newHarness(t, fullEnv(), key.keyStep(adminID, roleAdmin, "", "", `[]`))

	rec := h.do(request{
		method: http.MethodPost, path: mcpPath, headers: key.headers,
		body: `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
	})

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"protocolVersion":"2025-06-18"`) {
		t.Errorf("response = %d %s", rec.Code, rec.Body.String())
	}

	if calls := h.exec.callCount(); calls != 1 {
		t.Errorf("Exec calls = %d, want only the credential's", calls)
	}
}

// listedToolNames is every tool the endpoint lists, in order.
func listedToolNames(t *testing.T) []string {
	t.Helper()

	key := newAPIKey(t)
	h := newHarness(t, fullEnv(), key.keyStep(adminID, roleAdmin, "", "", `[]`))

	rec := h.do(request{
		method: http.MethodPost, path: mcpPath, headers: key.headers, body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
	})

	var got struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}

	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusOK || err != nil {
		t.Fatalf("tools/list = %d %s (%v)", rec.Code, rec.Body.String(), err)
	}

	names := make([]string, 0, len(got.Result.Tools))
	for _, tool := range got.Result.Tools {
		names = append(names, tool.Name)
	}

	return names
}

// TestEveryPlatformToolIsForAdministratorsOnly: each admin_ tool reaches a route declared for administrators only,
// derived from the tools the endpoint lists and not restated: a member who names the tool's scope is refused for the
// role before the database is asked anything, and an administrator who does is let through to the route.
func TestEveryPlatformToolIsForAdministratorsOnly(t *testing.T) {
	t.Parallel()

	cases := map[string]toolCase{}
	for _, tc := range toolCases() {
		cases[tc.tool] = tc
	}

	var platform []string

	for _, name := range listedToolNames(t) {
		if strings.HasPrefix(name, "admin_") {
			platform = append(platform, name)
		}
	}

	if len(platform) == 0 {
		t.Fatal("no platform tools are listed")
	}

	for _, name := range platform {
		plain, ok := cases[strings.TrimPrefix(name, "admin_")]
		if !ok {
			t.Fatalf("%s has a plain tool with no case in toolCases", name)
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			scopes := `["` + plain.scope + `"]`
			key := newAPIKey(t)

			// A member naming the scope is refused for the role, after the two credential reads only.
			member := newHarness(t, fullEnv(),
				key.keyStep(memberID, roleMember, "", "", scopes), key.keyStep(memberID, roleMember, "", "", scopes))
			wantRefused(t, member, key, name, plain.arguments, `"code":"forbidden"`)

			// An administrator with the scope is not refused for the role: the route runs as its plain copy does.
			admin := newHarness(t, fullEnv(),
				plain.withDB(key.keyStep(adminID, roleAdmin, "", "", scopes), key.keyStep(adminID, roleAdmin, "", "", scopes))...)

			rec := admin.do(request{
				method: http.MethodPost, path: mcpPath, body: mcpCall(name, plain.arguments), headers: key.headers,
			})

			if strings.Contains(rec.Body.String(), `"code":"forbidden"`) ||
				strings.Contains(rec.Body.String(), `"code":"insufficient_scope"`) {
				t.Errorf("an administrator with the scope was refused: %s", rec.Body.String())
			}
		})
	}
}
