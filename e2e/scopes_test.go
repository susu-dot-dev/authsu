//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// Drives permissions against the real Worker. See docs/permissions_design.md.

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	scBundleAgent   = "default:agent"
	scBundleUser    = "default:user"
	scBundleSession = "default:session"
)

// scBearer sends a request authorized by an API key.
func scBearer(t *testing.T, method, path string, body []byte, key string) reply {
	t.Helper()

	return send(t, request{method: method, path: path, body: body, bearer: key})
}

// scCreateBody is {"name":..., "scopes":..., "keyScopes":...}; a nil list is left out.
func scCreateBody(t *testing.T, name string, agent, key []string) []byte {
	t.Helper()

	body := map[string]any{"name": name}

	if agent != nil {
		body["scopes"] = agent
	}

	if key != nil {
		body["keyScopes"] = key
	}

	return mustJSON(t, body)
}

// scMakeAgent creates an agent as the signed-in user and returns what came back.
func scMakeAgent(t *testing.T, token, name string, agent, key []string) agCreated {
	t.Helper()

	got := post(t, pathAgent, scCreateBody(t, name, agent, key), token)
	if got.status != http.StatusCreated {
		t.Fatalf("create %q = %d %s, want 201", name, got.status, got.body)
	}

	return agDecode[agCreated](t, got)
}

// TestAKeyAndItsAgentBoundWhatARequestMayDo: a key may do exactly the intersection of
// its own scopes and its agent's, and routes that refuse agents refuse it regardless.
//
//nolint:paralleltest,funlen // shares one database, and one scenario is read top to bottom
func TestAKeyAndItsAgentBoundWhatARequestMayDo(t *testing.T) {
	world := agNewPair(t, roleMember)

	own := scMakeAgent(t, world.tokenB, "reader", []string{"agent:read"}, []string{scBundleUser})
	victim := scMakeAgent(t, world.tokenB, "victim", nil, nil)

	tests := []struct {
		name           string
		method, path   string
		body           []byte
		wantStatus     int
		wantCode       string
		wantNoMutation bool
	}{
		{"read: the agent and the key both name it", http.MethodGet, pathAgent, nil, http.StatusOK, "", false},
		{"read one", http.MethodGet, agItem(victim.Agent.ID), nil, http.StatusOK, "", false},
		{"create: the key's bundle has it, the agent's list does not", http.MethodPost, pathAgent,
			scCreateBody(t, "x", nil, nil), http.StatusForbidden, "insufficient_scope", true},
		{"rename: the key lacks the scope, so no approval is asked", http.MethodPatch, agItem(victim.Agent.ID),
			[]byte(`{"name":"renamed"}`), http.StatusForbidden, "insufficient_scope", true},
		{"revoke: the same", http.MethodDelete, agItem(victim.Agent.ID), nil, http.StatusForbidden, "insufficient_scope", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := scBearer(t, test.method, test.path, test.body, own.Key.Token)
			got.expect(t, test.name, test.wantStatus, test.wantCode)

			if test.wantNoMutation {
				if name := scalar(t, "SELECT name FROM agents WHERE id = ?", victim.Agent.ID); name != "victim" {
					t.Errorf("a refused request changed the sibling: name = %q", name)
				}

				expectCount(t, "agents WHERE user_id = ?", "2", world.b.userID)
			}
		})
	}

	// Agents are peers under their user: with agent:update and agent:revoke one may ask to rename or end another,
	// but nothing happens until the user approves the exact request.
	powerful := scMakeAgent(t, world.tokenB, "powerful",
		[]string{scBundleUser}, []string{scBundleUser})

	for _, call := range []struct {
		method string
		body   []byte
	}{{http.MethodPatch, []byte(`{"name":"renamed"}`)}, {http.MethodDelete, nil}} {
		got := send(t, request{
			method: call.method, path: agItem(victim.Agent.ID), body: call.body, bearer: powerful.Key.Token, noApprove: true,
		})
		got.expect(t, call.method+" by an agent holding the scope", http.StatusForbidden, codeApprovalNeeded)
	}

	if name := scalar(t, "SELECT name FROM agents WHERE id = ?", victim.Agent.ID); name != "victim" {
		t.Errorf("a sibling was renamed by an agent before its user approved: %q", name)
	}

	expectCount(t, "agents WHERE id = ? AND revoked_at IS NULL", "1", victim.Agent.ID)

	// With the user's approval, which send gets as the user at their own passkey, the same request goes through.
	scBearer(t, http.MethodPatch, agItem(victim.Agent.ID), []byte(`{"name":"renamed"}`), powerful.Key.Token).
		expect(t, "a rename the user approved", http.StatusOK, "")

	if name := scalar(t, "SELECT name FROM agents WHERE id = ?", victim.Agent.ID); name != "renamed" {
		t.Errorf("the approved rename did not apply: %q", name)
	}
}

// TestAnUnsandboxedAgentActsOnItsSiblingsOnlyWithTheOwnersApproval: with the scope an agent may change or end a
// sibling or itself, and each change is held for the owner's approval of that exact request.
//
//nolint:paralleltest // shares one database
func TestAnUnsandboxedAgentActsOnItsSiblingsOnlyWithTheOwnersApproval(t *testing.T) {
	world := agNewPair(t, roleMember)
	acting := scMakeAgent(t, world.tokenB, "acting", []string{scBundleUser}, []string{scBundleUser})
	sibling := scMakeAgent(t, world.tokenB, "sibling", nil, nil)

	for _, tc := range []struct {
		name, method string
		target       string
		body         []byte
	}{
		{"revoking a sibling", http.MethodDelete, sibling.Agent.ID, nil},
		{"renaming a sibling", http.MethodPatch, sibling.Agent.ID, []byte(`{"name":"renamed"}`)},
		{"revoking itself", http.MethodDelete, acting.Agent.ID, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			send(t, request{
				method: tc.method, path: agItem(tc.target), body: tc.body, bearer: acting.Key.Token, noApprove: true,
			}).expect(t, tc.name+" without approval", http.StatusForbidden, codeApprovalNeeded)
			expectCount(t, "agents WHERE id IN (?, ?) AND revoked_at IS NULL", "2", acting.Agent.ID, sibling.Agent.ID)
		})
	}

	send(t, request{method: http.MethodDelete, path: agItem(sibling.Agent.ID), bearer: acting.Key.Token}).
		expect(t, "revoking a sibling the owner approved", http.StatusOK, "")
	expectCount(t, "agents WHERE id = ? AND revoked_at IS NOT NULL", "1", sibling.Agent.ID)
	expectCount(t, "agents WHERE id = ? AND revoked_at IS NULL", "1", acting.Agent.ID)
}

// TestAnAgentKeyReadsItsAgentsScopesLive: the agent's scopes are read on every
// request, so narrowing or widening the agent takes effect with the same token.
//
//nolint:paralleltest // shares one database
func TestAnAgentKeyReadsItsAgentsScopesLive(t *testing.T) {
	both := []string{"agent:read", "agent:create"}

	tests := []struct {
		name         string
		agentScopes  string // JSON stored in agents.scopes after issue
		wantRead     int
		wantCreate   int
		wantCreateCd string
	}{
		{"unchanged", `["agent:read","agent:create"]`, http.StatusOK, http.StatusCreated, ""},
		{"narrowed to read only", `["agent:read"]`, http.StatusOK, http.StatusForbidden, "insufficient_scope"},
		{"narrowed to create only", `["agent:create"]`, http.StatusForbidden, http.StatusCreated, ""},
		{"narrowed to nothing", `[]`, http.StatusForbidden, http.StatusForbidden, "insufficient_scope"},
		{"damaged list grants nothing", `not json`, http.StatusForbidden, http.StatusForbidden, "insufficient_scope"},
		{"widened beyond the key: the key still bounds it", `["agent:read","agent:create","agent:update"]`,
			http.StatusOK, http.StatusCreated, ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			world := agNewPair(t, roleMember)

			made := scMakeAgent(t, world.tokenB, "live", both, both)

			scBearer(t, http.MethodGet, pathAgent, nil, made.Key.Token).
				expect(t, "read before the change", http.StatusOK, "")

			seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", test.agentScopes, made.Agent.ID)

			scBearer(t, http.MethodGet, pathAgent, nil, made.Key.Token).
				expect(t, "read after the change", test.wantRead, scCode(test.wantRead))

			scBearer(t, http.MethodPost, pathAgent, scCreateBody(t, "child", nil, nil), made.Key.Token).
				expect(t, "create after the change", test.wantCreate, test.wantCreateCd)
		})
	}

	t.Run("the key's own list is not widened by the agent", func(t *testing.T) {
		world := agNewPair(t, roleMember)

		made := scMakeAgent(t, world.tokenB, "keyed", both, []string{"agent:read"})

		seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", `["agent:read","agent:create"]`, made.Agent.ID)

		scBearer(t, http.MethodPost, pathAgent, scCreateBody(t, "child", nil, nil), made.Key.Token).
			expect(t, "create: the agent now holds it, the key never did", http.StatusForbidden, "insufficient_scope")
	})
}

// scCode is the error code of a refused request in TestAnAgentKeyReadsItsAgentsScopesLive:
// a 200 has none.
func scCode(status int) string {
	if status == http.StatusOK {
		return ""
	}

	return "insufficient_scope"
}

// TestAUserKeyIsALimitedUser: a key with no agent is the user narrowed to what it
// names, and is never a session.
//
//nolint:paralleltest // shares one database
func TestAUserKeyIsALimitedUser(t *testing.T) {
	world := agNewPair(t, roleMember)

	// An agent's key is the only API key the API creates, so it stands in for the user's own.
	readOnly := scMakeAgent(t, world.tokenB, "ro", []string{scBundleSession}, []string{"agent:read"})

	scBearer(t, http.MethodGet, pathAgent, nil, readOnly.Key.Token).expect(t, "read", http.StatusOK, "")
	scBearer(t, http.MethodPost, pathAgent, scCreateBody(t, "x", nil, nil), readOnly.Key.Token).
		expect(t, "create without the scope", http.StatusForbidden, "insufficient_scope")

	// The audience pins each carrier: the cookie and the header are not interchangeable.
	send(t, request{method: http.MethodGet, path: pathAgent, token: readOnly.Key.Token}).
		expect(t, "an api key as the cookie", http.StatusUnauthorized, "unauthenticated")

	scBearer(t, http.MethodGet, pathAgent, nil, world.tokenB).
		expect(t, "a session as a bearer", http.StatusUnauthorized, "unauthenticated")

	send(t, request{method: http.MethodGet, path: pathAgent, token: world.tokenB, bearer: readOnly.Key.Token}).
		expect(t, "a cookie and a bearer", http.StatusUnauthorized, "unauthenticated")
}

// TestAdminScopesNeedTheRoleWhateverATokenSays: naming an admin scope never grants an
// admin route to a member; an administrator's agent needs both lists to name it.
//
//nolint:paralleltest // shares one database
func TestAdminScopesNeedTheRoleWhateverATokenSays(t *testing.T) {
	world := agNewPair(t, roleMember)

	got := get(t, "/api/user", world.tokenB)
	got.expect(t, "member session on an admin route", http.StatusForbidden, "forbidden")

	everything := []string{scBundleSession}
	memberAgent := scMakeAgent(t, world.tokenB, "wants-admin", everything, everything)

	scBearer(t, http.MethodGet, "/api/user", nil, memberAgent.Key.Token).
		expect(t, "a member's agent naming every scope", http.StatusForbidden, "forbidden")

	adminBoth := scMakeAgent(t, world.tokenA, "admin-both", everything, everything)
	adminOnlyKey := scMakeAgent(t, world.tokenA, "admin-key-only", []string{scBundleAgent}, everything)
	adminOnlyAgent := scMakeAgent(t, world.tokenA, "admin-agent-only", everything, []string{scBundleAgent})

	scBearer(t, http.MethodGet, "/api/user", nil, adminBoth.Key.Token).
		expect(t, "an admin's agent whose lists both name it", http.StatusOK, "")
	scBearer(t, http.MethodGet, "/api/user", nil, adminOnlyKey.Key.Token).
		expect(t, "an admin's agent whose own list lacks it", http.StatusForbidden, "insufficient_scope")
	scBearer(t, http.MethodGet, "/api/user", nil, adminOnlyAgent.Key.Token).
		expect(t, "an admin's key whose bundle lacks it", http.StatusForbidden, "insufficient_scope")

	// The role is read on every request and is not in the token.
	setRole(t, world.a.userID, roleMember)

	scBearer(t, http.MethodGet, "/api/user", nil, adminBoth.Key.Token).
		expect(t, "after the admin is demoted", http.StatusForbidden, "forbidden")
}

// TestAnAgentCreatesAgentsOnlyWithinItself: the new agent's scopes are read from the
// creating agent's row in the write; anything beyond it is refused with nothing written.
//
//nolint:paralleltest // shares one database
func TestAnAgentCreatesAgentsOnlyWithinItself(t *testing.T) {
	world := agNewPair(t, roleMember)

	creatorKey := []string{scBundleAgent, "agent:create"}
	creator := scMakeAgent(t, world.tokenB, "creator", []string{scBundleAgent, "agent:create"}, creatorKey)
	token := creator.Key.Token

	child := post2(t, token, scCreateBody(t, "child", nil, nil))
	child.expect(t, "inherit", http.StatusCreated, "")

	got := agDecode[agCreated](t, child)
	if !slices.Equal(got.Agent.Scopes, creatorKey) || !slices.Equal(got.Key.Scopes, creatorKey) {
		t.Errorf("an inheriting create = agent %v key %v, want a copy of %v", got.Agent.Scopes, got.Key.Scopes, creatorKey)
	}

	if stored := scalar(t, "SELECT scopes FROM agents WHERE id = ?", got.Agent.ID); stored != `["default:agent","agent:create"]` {
		t.Errorf("stored scopes = %s", stored)
	}

	if row := scalar(t, "SELECT scope FROM api_keys WHERE id = ?", got.Key.ID); row != `["default:agent","agent:create"]` {
		t.Errorf("stored key scope = %s", row)
	}

	narrower := post2(t, token, scCreateBody(t, "narrow", nil, []string{scBundleAgent}))
	narrower.expect(t, "a key list that is an entry of the creating key", http.StatusCreated, "")

	empty := post2(t, token, scCreateBody(t, "empty", nil, []string{}))
	empty.expect(t, "an empty key list", http.StatusCreated, "")

	before := scalar(t, "SELECT count(*) FROM agents")

	for _, refused := range []struct {
		name, code string
		agent, key []string
	}{
		{"a bigger bundle for the key", "key_scopes_exceeded", nil, []string{scBundleUser}},
		{"the session bundle for the key", "key_scopes_exceeded", nil, []string{scBundleSession}},
		{"an admin scope for the key", "key_scopes_exceeded", nil, []string{"user:read"}},
		{"an entry the creating key lacks", "key_scopes_exceeded", nil, []string{"agent:update"}},
		{"choosing the new agent's scopes", "agent_scopes_inherited", []string{scBundleAgent}, nil},
		{"choosing the new agent's scopes as empty", "agent_scopes_inherited", []string{}, nil},
	} {
		post2(t, token, scCreateBody(t, "x", refused.agent, refused.key)).
			expect(t, refused.name, http.StatusForbidden, refused.code)
	}

	if after := scalar(t, "SELECT count(*) FROM agents"); after != before {
		t.Errorf("refused creates left agents behind: %s -> %s", before, after)
	}

	scBearer(t, http.MethodGet, pathAgent, nil, got.Key.Token).expect(t, "the new agent reads", http.StatusOK, "")

	expectCount(t, "agents WHERE user_id = ?", "4", world.b.userID)
}

// post2 creates an agent as an API key. It is post with a bearer.
func post2(t *testing.T, key string, body []byte) reply {
	t.Helper()

	return scBearer(t, http.MethodPost, pathAgent, body, key)
}

// TestAnAgentWithoutAgentCreateCannotCreate: the default agent bundle has no
// agent:create.
//
//nolint:paralleltest // shares one database
func TestAnAgentWithoutAgentCreateCannotCreate(t *testing.T) {
	world := agNewPair(t, roleMember)

	plain := scMakeAgent(t, world.tokenB, "plain", nil, nil)

	post2(t, plain.Key.Token, scCreateBody(t, "x", nil, nil)).
		expect(t, "default agent creating", http.StatusForbidden, "insufficient_scope")

	expectCount(t, "agents WHERE user_id = ?", "1", world.b.userID)
}

// TestARevokedAgentsKeyStopsWorking: revoking the agent ends its keys at once.
//
//nolint:paralleltest // shares one database
func TestARevokedAgentsKeyStopsWorking(t *testing.T) {
	world := agNewPair(t, roleMember)

	creator := scMakeAgent(t, world.tokenB, "creator", []string{scBundleAgent, "agent:create"},
		[]string{scBundleAgent, "agent:create"})

	scBearer(t, http.MethodGet, pathAgent, nil, creator.Key.Token).expect(t, "before", http.StatusOK, "")

	del(t, agItem(creator.Agent.ID), world.tokenB).expect(t, "revoke", http.StatusOK, "")

	scBearer(t, http.MethodGet, pathAgent, nil, creator.Key.Token).
		expect(t, "after the agent is revoked", http.StatusUnauthorized, "unauthenticated")
	post2(t, creator.Key.Token, scCreateBody(t, "late", nil, nil)).
		expect(t, "a create after the agent is revoked", http.StatusUnauthorized, "unauthenticated")

	// The key read joins the agent, so a key row left active is still dead.
	if rows := scalar(t, "SELECT count(*) FROM api_keys k JOIN secrets s ON s.id = k.id "+
		"WHERE k.agent_id = ? AND s.revoked_at IS NOT NULL", creator.Agent.ID); rows != "1" {
		t.Errorf("revoked key rows = %s, want the agent's one key revoked with it", rows)
	}

	seed(t, "UPDATE secrets SET revoked_at = NULL WHERE id IN (SELECT id FROM api_keys WHERE agent_id = ?)", creator.Agent.ID)

	scBearer(t, http.MethodGet, pathAgent, nil, creator.Key.Token).
		expect(t, "a key row left active under a revoked agent", http.StatusUnauthorized, "unauthenticated")
}

// TestCreatesRacingTheCreatorsRevocation: no agent may exist that a revoked agent
// created after its revocation took effect, and the create batch is atomic.
//
//nolint:paralleltest // shares one database
func TestCreatesRacingTheCreatorsRevocation(t *testing.T) {
	world := agNewPair(t, roleMember)

	list := []string{scBundleAgent, "agent:create"}
	creator := scMakeAgent(t, world.tokenB, "creator", list, list)

	const creates = 8

	var wg sync.WaitGroup

	statuses := make([]int, creates)
	start := make(chan struct{})

	for i := range creates {
		wg.Go(func() {
			<-start

			statuses[i] = post2(t, creator.Key.Token, scCreateBody(t, "racer", nil, nil)).status
		})
	}

	wg.Go(func() {
		<-start

		del(t, agItem(creator.Agent.ID), world.tokenB)
	})

	close(start)
	wg.Wait()

	for _, status := range statuses {
		switch status {
		case http.StatusCreated, http.StatusConflict, http.StatusUnauthorized:
		default:
			t.Errorf("a racing create answered %d, want 201, 409 or 401", status)
		}
	}

	expectCount(t, "agents a WHERE a.user_id = ? AND a.id <> ? AND NOT EXISTS "+
		"(SELECT 1 FROM api_keys k WHERE k.agent_id = a.id)", "0", world.b.userID, creator.Agent.ID)
	expectCount(t, "api_keys WHERE agent_id IS NOT NULL AND agent_id NOT IN (SELECT id FROM agents)", "0")
	expectNoOrphanSecrets(t)

	expectCount(t, "agents WHERE user_id = ? AND id <> ? AND scopes <> ?", "0",
		world.b.userID, creator.Agent.ID, `["default:agent","agent:create"]`)

	scBearer(t, http.MethodGet, pathAgent, nil, creator.Key.Token).
		expect(t, "after the race", http.StatusUnauthorized, "unauthenticated")

	if strings.TrimSpace(scalar(t, "SELECT count(*) FROM agents WHERE id = ? AND revoked_at IS NOT NULL", creator.Agent.ID)) != "1" {
		t.Error("the creator was not revoked")
	}
}

// TestSessionsCarryEveryScope: a session's scopes are not stored, so it is limited
// only by the role.
//
//nolint:paralleltest // shares one database
func TestSessionsCarryEveryScope(t *testing.T) {
	world := agNewPair(t, roleMember)

	for _, token := range []string{world.tokenA, world.tokenB} {
		get(t, pathAgent, token).expect(t, "a scoped route by session", http.StatusOK, "")
	}

	post(t, pathAgent, scCreateBody(t, "by-session", nil, nil), world.tokenB).
		expect(t, "a create by session", http.StatusCreated, "")

	get(t, pathUser, world.tokenB).expect(t, "an admin route by a member's session", http.StatusForbidden, codeForbidden)

	expectCount(t, "pragma_table_info('sessions') WHERE name IN ('scope', 'scopes')", "0")
}

// TestCreateRefusesBadScopeLists: bad lists are refused and nothing is written.
//
//nolint:paralleltest // shares one database
func TestCreateRefusesBadScopeLists(t *testing.T) {
	world := agNewPair(t, roleMember)

	for _, c := range []struct{ label, raw, code string }{
		{"scopes as a string", `{"name":"a","scopes":"admin:all"}`, "invalid_field_type"},
		{"keyScopes as a string", `{"name":"a","keyScopes":"agent:read"}`, "invalid_field_type"},
		{"an unknown scope", `{"name":"a","scopes":["admin:all"]}`, "invalid_scope"},
		{"an unknown key scope", `{"name":"a","keyScopes":["agent:reed"]}`, "invalid_scope"},
		{"all is not a name", `{"name":"a","scopes":["all"]}`, "invalid_scope"},
		{"a repeated name", `{"name":"a","keyScopes":["agent:read","agent:read"]}`, "invalid_scope"},
		{"two names in one string", `{"name":"a","scopes":["agent:read agent:create"]}`, "invalid_scope"},
		{"an empty name", `{"name":"a","scopes":[""]}`, "invalid_scope"},
		{"a number in the list", `{"name":"a","scopes":[1]}`, "invalid_field_type"},
	} {
		post(t, pathAgent, []byte(c.raw), world.tokenB).expect(t, c.label, http.StatusBadRequest, c.code)
	}

	expectCount(t, "agents WHERE user_id = ?", "0", world.b.userID)

	made := scMakeAgent(t, world.tokenB, "nothing", []string{}, []string{})

	if len(made.Agent.Scopes) != 0 || len(made.Key.Scopes) != 0 {
		t.Errorf("empty lists came back as %v and %v", made.Agent.Scopes, made.Key.Scopes)
	}

	if stored := scalar(t, "SELECT scopes FROM agents WHERE id = ?", made.Agent.ID); stored != "[]" {
		t.Errorf("stored agent scopes = %q, want []", stored)
	}

	if stored := scalar(t, "SELECT scope FROM api_keys WHERE id = ?", made.Key.ID); stored != "[]" {
		t.Errorf("stored key scope = %q, want []", stored)
	}

	// Logout revokes the key it is given, so it comes last.
	scBearer(t, http.MethodGet, pathAgent, nil, made.Key.Token).
		expect(t, "a scoped route", http.StatusForbidden, "insufficient_scope")
	scBearer(t, http.MethodPost, pathLogout, nil, made.Key.Token).expect(t, "an open route", http.StatusNoContent, "")
}
