//go:build e2e

//nolint:goconst,funlen,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// oauth_grantapi_test.go: an OAuth access token for the Auth resource used as a
// credential at authsu's own API (docs/oauth_design.md), through the real Worker
// and database. The token comes from a grant created for authsu's own API: a
// trusted client's, which the user holds, or an ordinary client's, which an agent
// holds. What happens at the API is the same kind of credential either way (it is
// judged like an API key: by its own scope list, narrowed by its agent's when one
// holds the grant), and the difference is the one the grant's holder makes: a
// token the user holds is the user on a route that refuses agents, and one an
// agent holds is an agent there.

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// grantScopesAsked is every authsu scope the sandbox flow needs, asked for at
// sign-in.
const grantScopesAsked = "openid profile sandbox:create sandbox:revoke org:read agent:create agent:read"

// codeGrantRefused is what the boundary says to an OAuth token on a route that has
// not opted in to it.
const codeGrantRefused = "oauth_not_accepted"

// grantToken signs the holder in to the trusted client for authsu's own API,
// asking for scopes, and exchanges the code. The grant is the user's own (the
// trusted client's), so the token is the user's: it has no agent.
func grantToken(t *testing.T, client *oauthClient, session, scopes string) string {
	t.Helper()

	pair := newPKCE()
	query := authLoginQuery(client, pair, scopes)

	pending := loginPage(t, authorize(t, query))
	redirect := consentRedirect(t, consent(t, session, pending, true, nil))
	code := redirect.Query().Get("code")
	expectToken(t, code, tagOAuthCode)

	issued := mustTokens(t, (approved{client: client, pkce: pair, query: query, code: code}).exchange(t))
	expectToken(t, issued.AccessToken, tagOAuthAccess)

	return issued.AccessToken
}

// agentHeldToken signs the holder in to an ordinary client for authsu's own API,
// asking for grantScopesAsked, and approving with a new agent that holds
// agentScopes. The grant is the agent's, so the token is the agent's: it has the
// agent's list as a ceiling, and an agent is refused where agents are. The ordinary client is bound
// by the third-party ceiling: it can ask for no admin, key or grant scope. It returns
// the access token and the id of the agent that holds the grant.
func agentHeldToken(t *testing.T, session string, agentScopes []string) (string, string) {
	t.Helper()

	client := newOAuthClient(t)
	pair := newPKCE()
	query := authLoginQuery(client, pair, grantScopesAsked)

	pending := pendingOf(t, authorize(t, query))
	choice := newAgentChoiceWith("api bot", "robot", agentScopes)
	redirect := consentRedirect(t, consent(t, session, pending, true, choice))
	code := redirect.Query().Get("code")
	expectToken(t, code, tagOAuthCode)

	// The grant's id is read from the code before the exchange, which spends the code.
	agent := scalar(t, "SELECT agent_id FROM oauth_grants_v3 WHERE id = ?", idOfToken(t, code))

	issued := mustTokens(t, (approved{client: client, pkce: pair, query: query, code: code}).exchange(t))
	expectToken(t, issued.AccessToken, tagOAuthAccess)

	return issued.AccessToken, agent
}

// asGrant sends method path with body, authorized by the access token as a bearer.
func asGrant(t *testing.T, token, method, path string, body []byte) reply {
	t.Helper()

	return send(t, request{method: method, path: path, body: body, bearer: token})
}

// TestGrantManagesSandboxes is the Pages story end to end: sign in, create a
// sandbox, create an agent in it, list, read, delete the sandbox. Every step is
// the one token, a trusted client's, which the user holds.
//
//nolint:paralleltest // shares one database
func TestGrantManagesSandboxes(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, grantScopesAsked)

	// Create a sandbox: the token is the user's (no agent holds it), so the refusal
	// of agents does not apply here, and the sandbox is the user's.
	made := asGrant(t, token, http.MethodPost, pathOrg, orgCreateBody(t, "Scratch"))
	made.expect(t, "create sandbox", http.StatusCreated, "")

	sandbox := orgDecode[orgView](t, made)
	if sandbox.Kind != "sandbox" || sandbox.CreatedBy != holder.userID || sandbox.Status != "active" {
		t.Errorf("sandbox = %+v, want an active sandbox created by the user", sandbox)
	}

	if got := count(t, "org_admins WHERE org_id = ? AND user_id = ?", sandbox.ID, holder.userID); got != "1" {
		t.Errorf("the user administers the new sandbox %s times, want once", got)
	}

	// Read it, and list: the list is the user's own organizations.
	asGrant(t, token, http.MethodGet, orgItem(sandbox.ID), nil).expect(t, "get sandbox", http.StatusOK, "")

	listed := asGrant(t, token, http.MethodGet, pathOrg, nil)
	listed.expect(t, "list orgs", http.StatusOK, "")

	if !strings.Contains(listed.body, sandbox.ID) || !strings.Contains(listed.body, orgMembership(t, holder.userID)) {
		t.Errorf("list = %s, want the sandbox and the user's own organization", listed.body)
	}

	// Create an agent in it. The key comes back sealed (a grant is not a session);
	// send opens it as a client does, so the plain token is read from the reply.
	body := mustJSON(t, map[string]any{
		"name": "box", "sandboxId": sandbox.ID, "scopes": []string{"agent:read"}, "keyScopes": []string{"agent:read"},
	})

	madeAgent := asGrant(t, token, http.MethodPost, pathAgent, body)
	madeAgent.expect(t, "create agent in the sandbox", http.StatusCreated, "")

	agent := orgDecode[sbCreated](t, madeAgent)
	if sbSandboxOf(agent.Agent) != sandbox.ID || strings.Join(agent.Agent.Scopes, ",") != "agent:read" ||
		strings.Join(agent.Key.Scopes, ",") != "agent:read" {
		t.Errorf("agent = %+v, want it in the sandbox holding agent:read", agent)
	}

	expectToken(t, agent.Key.Token, tagAPIKey)

	// The key was returned sealed: asked for as the wire, the response has no token.
	raw := sendRaw(t, request{method: http.MethodPost, path: pathAgent, bearer: token,
		body: mustJSON(t, map[string]any{"name": "unsealed", "sandboxId": sandbox.ID})})
	raw.expect(t, "create agent without a public key", http.StatusBadRequest, "public_key_required")

	// The agent is the user's own and is created in the sandbox: no agent holds the
	// grant, so there is none to copy.
	if got := scalar(t, "SELECT sandbox_id || '|' || user_id FROM agents WHERE id = ?", agent.Agent.ID); got != sandbox.ID+"|"+holder.userID {
		t.Errorf("the agent row = %q, want the sandbox and the user", got)
	}

	// List and read agents: the user's own, the sandbox's included.
	page := orgDecode[sbPage](t, asGrant(t, token, http.MethodGet, pathAgent, nil))
	if !slices.Contains(sbIDs(page), agent.Agent.ID) {
		t.Errorf("agents = %v, want the sandbox agent among them", sbIDs(page))
	}

	asGrant(t, token, http.MethodGet, pathAgent+"/"+agent.Agent.ID, nil).expect(t, "get sandbox agent", http.StatusOK, "")

	// Delete the sandbox: it and the agent in it go, with the agent's key.
	asGrant(t, token, http.MethodDelete, orgItem(sandbox.ID), nil).expect(t, "delete sandbox", http.StatusOK, "")

	if got := count(t, "orgs WHERE id = ?", sandbox.ID); got != "0" {
		t.Errorf("the sandbox remains (%s rows)", got)
	}

	if got := count(t, "agents WHERE id = ?", agent.Agent.ID); got != "0" {
		t.Errorf("the sandbox's agent remains (%s rows)", got)
	}

	expectNoOrphanSecrets(t)
}

// TestGrantRefusedWhereItIsNotAccepted: the same token that manages sandboxes is
// refused, with the OAuth code and nothing done, on every other route: the
// session-only POST /api/key, and PATCH and DELETE of an agent among them. An
// agent-held token is refused alike.
//
//nolint:paralleltest // shares one database
func TestGrantRefusedWhereItIsNotAccepted(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, grantScopesAsked)

	seedAgent(t, idN("d500", 1), holder.userID, "mine")

	member := idN("d501", 1)
	seedUserIn(t, member, roleMember, orgMembership(t, holder.userID))

	made := asGrant(t, token, http.MethodPost, pathOrg, orgCreateBody(t, "Scratch"))
	sandbox := orgDecode[orgView](t, made).ID

	tests := []struct {
		name         string
		method, path string
		body         []byte
	}{
		{"issue a key", http.MethodPost, pathKey, mustJSON(t, map[string]any{"name": "k"})},
		{"list keys", http.MethodGet, pathKey, nil},
		{"rename an agent", http.MethodPatch, pathAgent + "/" + idN("d500", 1), mustJSON(t, map[string]any{"name": "x"})},
		{"revoke an agent", http.MethodDelete, pathAgent + "/" + idN("d500", 1), nil},
		{"rename an organization", http.MethodPatch, orgItem(sandbox), mustJSON(t, map[string]any{"name": "x"})},
		{"list members", http.MethodGet, orgItem(orgMembership(t, holder.userID)) + "/member", nil},
		{"promote a member", http.MethodPatch, pathMember + "/" + member, mustJSON(t, map[string]any{"admin": true})},
		{"revoke a member", http.MethodDelete, pathMember + "/" + member, nil},
		{"the grants", http.MethodGet, "/api/grant", nil},
		{"the users", http.MethodGet, pathUser, nil},
		{"the invitations", http.MethodGet, pathInvitation, nil},
		{"logout", http.MethodPost, pathLogout, nil},
	}

	held, _ := agentHeldToken(t, holder.session, []string{"default:user"})

	for _, test := range tests {
		for who, bearer := range map[string]string{"held by the user": token, "held by an agent": held} {
			t.Run(test.name+", "+who, func(t *testing.T) {
				got := asGrant(t, bearer, test.method, test.path, test.body)
				if got.status != http.StatusForbidden || got.errorCode() != codeGrantRefused {
					t.Errorf("%s %s = %d %s, want 403 %s", test.method, test.path, got.status, got.body, codeGrantRefused)
				}
			})
		}
	}

	// Nothing was done: the agent, the member and the sandbox are as they were.
	if got := scalar(t, "SELECT name || '|' || ifnull(revoked_at, 'NULL') FROM agents WHERE id = ?", idN("d500", 1)); got != "mine|NULL" {
		t.Errorf("the agent = %q, want it unchanged", got)
	}

	if got := count(t, "api_keys WHERE user_id = ? AND agent_id IS NULL", holder.userID); got != "0" {
		t.Errorf("the user has %s keys of their own, want none issued", got)
	}
}

// TestGrantCreateAgentBounds: through the real write, an OAuth token creates
// agents only in a sandbox the user administers, with lists inside its own. A
// token the user holds is bounded by its own list alone. A token an agent holds is
// bounded by the agent's list too, which is read live and is the primary ceiling.
//
//nolint:paralleltest // shares one database
func TestGrantCreateAgentBounds(t *testing.T) {
	holder := newOAuthHolder(t)
	other, _ := secondUser(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, "openid profile sandbox:create agent:create agent:read")

	sandbox := orgDecode[orgView](t, asGrant(t, token, http.MethodPost, pathOrg, orgCreateBody(t, "Mine"))).ID

	const foreign = "d5f0"

	sbSeedSandbox(t, idN(foreign, 1), other, 3600)

	create := func(members map[string]any) reply {
		return asGrant(t, token, http.MethodPost, pathAgent, mustJSON(t, members))
	}

	create(map[string]any{"name": "ordinary"}).
		expect(t, "an ordinary agent", http.StatusForbidden, "oauth_requires_sandbox")
	create(map[string]any{"name": "other", "sandboxId": idN(foreign, 1)}).
		expect(t, "another user's sandbox", http.StatusNotFound, "sandbox_not_found")
	create(map[string]any{"name": "wide", "sandboxId": sandbox, "scopes": []string{"org:read"}}).
		expect(t, "an agent list beyond the token's", http.StatusForbidden, "oauth_scopes_exceeded")
	create(map[string]any{"name": "wide key", "sandboxId": sandbox, "keyScopes": []string{"default:session"}}).
		expect(t, "a key list beyond the token's", http.StatusForbidden, "oauth_scopes_exceeded")

	// No agent narrows the token, so the default is the token's own list.
	whole := orgDecode[sbCreated](t, create(map[string]any{"name": "ok", "sandboxId": sandbox}))
	if strings.Join(whole.Agent.Scopes, ",") != "sandbox:create,agent:create,agent:read" ||
		strings.Join(whole.Key.Scopes, ",") != "sandbox:create,agent:create,agent:read" {
		t.Errorf("the default lists = %v and %v, want the token's own", whole.Agent.Scopes, whole.Key.Scopes)
	}

	if got := count(t, "agents WHERE sandbox_id IS NULL AND user_id = ?", holder.userID); got != "0" {
		t.Errorf("an ordinary agent was created through the token (%s)", got)
	}
}

// TestGrantHeldByAnAgentIsBoundedByTheAgent: a token an agent holds is judged by
// its own list narrowed by the agent's, read at every request, and an agent is
// refused where agents are (creating and deleting a sandbox) as an agent's API key
// is. The agent creates agents in a sandbox the user administers, with lists inside
// both of its own.
//
//nolint:paralleltest // shares one database
func TestGrantHeldByAnAgentIsBoundedByTheAgent(t *testing.T) {
	holder := newOAuthHolder(t)

	const sandbox = "d5f2"

	sbSeedSandbox(t, idN(sandbox, 1), holder.userID, 3600)

	held, agent := agentHeldToken(t, holder.session,
		[]string{"agent:create", "agent:read", "org:read", "org:update", "sandbox:create", "sandbox:revoke"})

	create := func(members map[string]any) reply {
		return asGrant(t, held, http.MethodPost, pathAgent, mustJSON(t, members))
	}

	// The token and the agent both hold the scopes, and an agent is still refused
	// where agents are: the same token held by the user is let in.
	asGrant(t, held, http.MethodPost, pathOrg, orgCreateBody(t, "Scratch")).
		expect(t, "an agent's token creating a sandbox", http.StatusForbidden, "forbidden")
	asGrant(t, held, http.MethodDelete, orgItem(idN(sandbox, 1)), nil).
		expect(t, "an agent's token deleting a sandbox", http.StatusForbidden, "forbidden")

	if got := count(t, "orgs WHERE id = ?", idN(sandbox, 1)); got != "1" {
		t.Errorf("the sandbox = %s rows, want it still there", got)
	}

	// org:update is a scope of the Auth resource the agent holds (below) but the token
	// never asked for.
	create(map[string]any{"name": "wide", "sandboxId": idN(sandbox, 1), "scopes": []string{"org:update"}}).
		expect(t, "an agent list beyond the token's", http.StatusForbidden, "oauth_scopes_exceeded")

	whole := orgDecode[sbCreated](t, create(map[string]any{"name": "ok", "sandboxId": idN(sandbox, 1)}))
	if strings.Join(whole.Agent.Scopes, ",") != "sandbox:create,sandbox:revoke,org:read,agent:create,agent:read" {
		t.Errorf("the default lists = %v, want the intersection of the token and the agent", whole.Agent.Scopes)
	}

	// The agent's list is the primary ceiling and is read live: cut behind the
	// Worker's back to two names (the token still holds every one it asked for), a
	// create asks for lists inside it only.
	seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", `["agent:create","agent:read"]`, agent)

	create(map[string]any{"name": "beyond the agent", "sandboxId": idN(sandbox, 1), "scopes": []string{"org:read"}}).
		expect(t, "an agent list the token holds and the agent does not", http.StatusForbidden, "oauth_scopes_exceeded")
	create(map[string]any{"name": "key beyond the agent", "sandboxId": idN(sandbox, 1), "keyScopes": []string{"org:read"}}).
		expect(t, "a key list the token holds and the agent does not", http.StatusForbidden, "oauth_scopes_exceeded")

	narrow := orgDecode[sbCreated](t, create(map[string]any{"name": "default", "sandboxId": idN(sandbox, 1)}))
	if strings.Join(narrow.Agent.Scopes, ",") != "agent:create,agent:read" || strings.Join(narrow.Key.Scopes, ",") != "agent:create,agent:read" {
		t.Errorf("the default lists = %v and %v, want the intersection of the token and the agent", narrow.Agent.Scopes, narrow.Key.Scopes)
	}

	// An agent with nothing allows only nothing: not even the route's own scope,
	// which the boundary refuses first.
	seed(t, "UPDATE agents SET scopes = '[]' WHERE id = ?", agent)
	create(map[string]any{"name": "empty agent", "sandboxId": idN(sandbox, 1)}).
		expect(t, "an agent whose list is empty", http.StatusForbidden, "insufficient_scope")
}

// TestGrantNeedsTheScopes: the token holds only what the sign-in asked for, and
// each route needs its own: a sign-in without a scope is told it lacks it.
//
//nolint:paralleltest // shares one database
func TestGrantNeedsTheScopes(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)
	narrow := grantToken(t, client, holder.session, "openid profile org:read")

	asGrant(t, narrow, http.MethodGet, pathOrg, nil).expect(t, "list with org:read", http.StatusOK, "")
	asGrant(t, narrow, http.MethodPost, pathOrg, orgCreateBody(t, "Scratch")).
		expect(t, "create without sandbox:create", http.StatusForbidden, "insufficient_scope")
	asGrant(t, narrow, http.MethodGet, pathAgent, nil).
		expect(t, "list agents without agent:read", http.StatusForbidden, "insufficient_scope")
}

// TestAgentKeyIsRefusedWhereTheUsersTokenIsLetIn: an agent's API key, with every
// scope the user's token has, is refused at creating and deleting a sandbox: what
// lets the user's token through is that no agent holds it.
//
//nolint:paralleltest // shares one database
func TestAgentKeyIsRefusedWhereTheUsersTokenIsLetIn(t *testing.T) {
	holder := newOAuthHolder(t)

	const family = "d5a0"

	seedAgent(t, idN(family, 1), holder.userID, "keyed")
	seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", `["default:session"]`, idN(family, 1))

	key := sbSeedKey(t, idN(family, 2), holder.userID, idN(family, 1), `["default:session"]`)

	sbSeedSandbox(t, idN(family, 3), holder.userID, 3600)

	send(t, request{method: http.MethodPost, path: pathOrg, body: orgCreateBody(t, "Scratch"), bearer: key}).
		expect(t, "an agent key creating a sandbox", http.StatusForbidden, "forbidden")
	send(t, request{method: http.MethodDelete, path: orgItem(idN(family, 3)), bearer: key}).
		expect(t, "an agent key deleting a sandbox", http.StatusForbidden, "forbidden")

	if got := count(t, "orgs WHERE id = ?", idN(family, 3)); got != "1" {
		t.Errorf("the sandbox = %s rows, want it still there", got)
	}
}

// TestGrantOfAPlatformAdministratorManagesOnlyTheirOwnSandboxes: the platform
// administrator's override belongs to a session and a key, and an OAuth token of
// the same user does not have it. Through the real write, the admin user's token
// lists, reads and deletes the sandboxes the user administers, and for another
// user's sandbox every one of them is a 404 and changes nothing, while the same
// user's session, which has the override, still reaches it.
//
//nolint:paralleltest // shares one database
func TestGrantOfAPlatformAdministratorManagesOnlyTheirOwnSandboxes(t *testing.T) {
	holder := newOAuthHolder(t)
	other, _ := secondUser(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, grantScopesAsked)

	if got := scalar(t, "SELECT role FROM users WHERE id = ?", holder.userID); got != roleAdmin {
		t.Fatalf("the holder's role = %q, want a platform administrator", got)
	}

	const family = "d5c0"

	mine, theirs := idN(family, 1), idN(family, 2)

	sbSeedSandbox(t, mine, holder.userID, 3600)
	sbSeedSandbox(t, theirs, other, 3600)

	agentOfTheirs := idN(family, 3)
	sbSeedAgent(t, agentOfTheirs, other, "theirs", theirs)

	digest := func() string {
		return scalar(t, "SELECT (SELECT group_concat(id, ',') FROM (SELECT id FROM orgs ORDER BY id)) || '|' || "+
			"(SELECT group_concat(id, ',') FROM (SELECT id FROM agents ORDER BY id))")
	}
	before := digest()

	// The list holds the user's own sandbox and organization, and never the other
	// user's sandbox or organization, which a platform administrator's session lists.
	listed := asGrant(t, token, http.MethodGet, pathOrg, nil)
	listed.expect(t, "list orgs", http.StatusOK, "")

	if !strings.Contains(listed.body, mine) || !strings.Contains(listed.body, orgMembership(t, holder.userID)) {
		t.Errorf("list = %s, want the user's own sandbox and organization", listed.body)
	}

	for _, foreign := range []string{theirs, orgMembership(t, other)} {
		if strings.Contains(listed.body, foreign) {
			t.Errorf("list = %s, holds %s, which the user does not administer", listed.body, foreign)
		}
	}

	// Another user's sandbox and organization: not found, read and delete alike.
	for _, foreign := range []string{theirs, orgMembership(t, other)} {
		asGrant(t, token, http.MethodGet, orgItem(foreign), nil).
			expect(t, "get a foreign org through the grant", http.StatusNotFound, "org_not_found")
		asGrant(t, token, http.MethodDelete, orgItem(foreign), nil).
			expect(t, "delete a foreign org through the grant", http.StatusNotFound, "org_not_found")
	}

	if after := digest(); after != before {
		t.Errorf("the grant changed what was not its user's:\n before %s\n after  %s", before, after)
	}

	// The same user's session is a platform administrator's and does reach it.
	get(t, orgItem(theirs), holder.session).expect(t, "get it by session", http.StatusOK, "")

	// And the user's own sandbox still works through the grant, with what it holds.
	asGrant(t, token, http.MethodGet, orgItem(mine), nil).expect(t, "get own sandbox", http.StatusOK, "")
	asGrant(t, token, http.MethodDelete, orgItem(mine), nil).expect(t, "delete own sandbox", http.StatusOK, "")

	if got := count(t, "orgs WHERE id = ?", mine); got != "0" {
		t.Errorf("the user's own sandbox remains (%s rows)", got)
	}

	if got := count(t, "orgs WHERE id = ?", theirs); got != "1" {
		t.Errorf("the other user's sandbox = %s rows, want it untouched", got)
	}

	expectNoOrphanSecrets(t)
}

// TestGrantReachesOnlyAgentsOfSandboxesTheUserAdministers: an OAuth token manages
// the user's sandboxes, so through the real statements it lists and reads the
// agents of the sandboxes the user administers and nothing else of the user's: not
// an ordinary agent (with its name, labels and scopes), not the agent that holds
// the token itself, and not an agent of a sandbox the user no longer administers.
// It is the same for a token the user holds and one an agent holds.
//
//nolint:paralleltest // shares one database
func TestGrantReachesOnlyAgentsOfSandboxesTheUserAdministers(t *testing.T) {
	holder := newOAuthHolder(t)
	other, _ := secondUser(t)
	client := firstPartyClient(t)

	const family = "d5d0"

	mine, demoted := idN(family, 1), idN(family, 2)
	ordinary, inMine, inDemoted := idN(family, 3), idN(family, 4), idN(family, 5)

	sbSeedSandbox(t, mine, holder.userID, 3600)
	sbSeedSandbox(t, demoted, holder.userID, 3600)
	sbSeedAgent(t, ordinary, holder.userID, "ordinary", "")
	sbSeedAgent(t, inMine, holder.userID, "in mine", mine)
	sbSeedAgent(t, inDemoted, holder.userID, "in demoted", demoted)

	// The administration of one sandbox passes to another user: the agent stays the
	// user's, in a sandbox they do not administer.
	seed(t, "UPDATE org_admins SET user_id = ? WHERE org_id = ?", other, demoted)

	userHeld := grantToken(t, client, holder.session, grantScopesAsked)
	agentHeld, holding := agentHeldToken(t, holder.session, []string{"agent:read", "agent:create"})

	for who, token := range map[string]string{"held by the user": userHeld, "held by an agent": agentHeld} {
		listed := orgDecode[sbPage](t, asGrant(t, token, http.MethodGet, pathAgent+"?limit=100", nil))
		if got := sbIDs(listed); !slices.Equal(got, []string{inMine}) {
			t.Errorf("%s: the token lists %v, want only %s", who, got, inMine)
		}

		asGrant(t, token, http.MethodGet, pathAgent+"/"+inMine, nil).
			expect(t, who+": an agent of a sandbox the user administers", http.StatusOK, "")

		for name, id := range map[string]string{
			"an ordinary agent": ordinary, "the agent that holds a token": holding,
			"an agent of a sandbox no longer administered": inDemoted,
		} {
			asGrant(t, token, http.MethodGet, pathAgent+"/"+id, nil).
				expect(t, who+": "+name, http.StatusNotFound, "agent_not_found")
		}
	}

	// The user's own session still sees them all.
	if got := sbIDs(orgDecode[sbPage](t, get(t, pathAgent+"?limit=100", holder.session))); !slices.Contains(got, ordinary) || !slices.Contains(got, inDemoted) {
		t.Errorf("the session lists %v, want every agent of the user", got)
	}
}

// grantLiveness is one way an access token is, or stops being, good at authsu's
// own API: a change made behind the Worker's back after the token was issued (an
// UPDATE, whose arguments are named by what they stand for), and the answer to GET
// /api/org and GET /api/agent it must then get. The token is for authsu's own API,
// and its grant is held by an administrator user or, when the case is agentOnly, by
// an agent.
type grantLiveness struct {
	name string
	// agentOnly is a case about the agent that holds the grant, so only a token an
	// agent holds is run through it: a grant the user holds has none.
	agentOnly bool
	// update is the statement run after the token was issued, with "?" where an id
	// of the world goes: each of args is "grant", "access" (the access token's
	// secret), "agent", "user" or "sandbox". Empty is no change.
	update string
	args   []string
	// mcp makes the token one of the MCP resource's, live at its own resource.
	mcp bool
	// status and code are the answer at both routes.
	status int
	code   string
}

// grantLivenessCases are the states the resolver reads live, each tested through
// the real statement: the token is refused, with the same 401, whichever way it
// is dead, and a grant whose user is no longer an administrator is no more than a
// member's.
func grantLivenessCases() []grantLiveness {
	const (
		expireAccess = "UPDATE secrets SET expires_at = strftime('%s','now') + ? WHERE id = ?"
		expireGrant  = "UPDATE secrets SET expires_at = strftime('%s','now') + ? WHERE id = ?"
		revoke       = "UPDATE secrets SET revoked_at = 5 WHERE id = ?"
	)

	dead := func(name, update string, args ...string) grantLiveness {
		return grantLiveness{name: name, update: update, args: args, status: http.StatusUnauthorized, code: "unauthenticated"}
	}

	agentDead := func(name, update string, args ...string) grantLiveness {
		held := dead(name, update, args...)
		held.agentOnly = true

		return held
	}

	return []grantLiveness{
		{name: "a live token", status: http.StatusOK},
		dead("the access token's secret is revoked", revoke, "access"),
		dead("the grant's secret is revoked", revoke, "grant"),
		// The expiry compares strictly, on the access token's secret and the grant's:
		// a token that expires this very second is over, and one 30 seconds on is live.
		dead("the access token has expired", expireAccess, "-1", "access"),
		dead("the access token expires this second", expireAccess, "0", "access"),
		{name: "the access token expires in 30 seconds", update: expireAccess, args: []string{"30", "access"}, status: http.StatusOK},
		dead("the grant has expired", expireGrant, "-1", "grant"),
		dead("the grant expires this second", expireGrant, "0", "grant"),
		{name: "the grant expires in 30 seconds", update: expireGrant, args: []string{"30", "grant"}, status: http.StatusOK},
		dead("the user is revoked", "UPDATE users SET revoked_at = 5 WHERE id = ?", "user"),
		agentDead("the agent is revoked", "UPDATE agents SET revoked_at = 5 WHERE id = ?", "agent"),
		agentDead("the agent is in a sandbox", "UPDATE agents SET sandbox_id = ? WHERE id = ?", "sandbox", "agent"),
		dead("the token is for another resource", "UPDATE oauth_access_tokens_v3 SET resource = '"+oauthResource+"' WHERE grant_id = ?", "grant"),
		// The role is read now: a demoted administrator is a member from the next request on.
		{name: "the user was demoted from administrator", update: "UPDATE users SET role = '" + roleMember + "' WHERE id = ?",
			args: []string{"user"}, status: http.StatusOK},
		{name: "the token of an MCP resource, live at its own resource", mcp: true,
			status: http.StatusUnauthorized, code: "unauthenticated"},
	}
}

// TestGrantLivenessAtTheAPI: every way an access token can stop being good is read
// from the database on the request, through the real statement, and answered as
// any bad credential is, at a route that takes an OAuth token and at one that
// lists. Each case runs for a token the user holds and for one an agent holds.
//
//nolint:paralleltest // shares one database
func TestGrantLivenessAtTheAPI(t *testing.T) {
	client := firstPartyClient(t)

	for _, test := range grantLivenessCases() {
		for _, agentHeld := range []bool{false, true} {
			if test.agentOnly && !agentHeld {
				continue
			}

			name := test.name + ", held by the user"
			if agentHeld {
				name = test.name + ", held by an agent"
			}

			t.Run(name, func(t *testing.T) { grantLivenessCase(t, client, test, agentHeld) })
		}
	}
}

// grantLivenessCase is one case of TestGrantLivenessAtTheAPI for one holder.
func grantLivenessCase(t *testing.T, client *oauthClient, test grantLiveness, agentHeld bool) {
	t.Helper()

	holder := newOAuthHolder(t)

	var token string

	if agentHeld {
		held, _ := agentHeldToken(t, holder.session, []string{"agent:read", "org:read"})
		token = held
	} else {
		token = grantToken(t, client, holder.session, grantScopesAsked)
	}

	grant := scalar(t, "SELECT id FROM oauth_grants_v3 WHERE user_id = ? ORDER BY id DESC LIMIT 1", holder.userID)
	world := map[string]string{
		"grant": grant, "user": holder.userID,
		"agent":  scalar(t, "SELECT ifnull(agent_id, '') FROM oauth_grants_v3 WHERE id = ?", grant),
		"access": scalar(t, "SELECT id FROM oauth_access_tokens_v3 WHERE grant_id = ?", grant),
	}

	if test.mcp {
		token = approve(t, newOAuthClient(t), holder.session, newAgentChoice("mcp")).mustExchange(t).AccessToken
	}

	if test.update != "" {
		args := make([]any, 0, len(test.args))

		for _, arg := range test.args {
			switch id, named := world[arg]; {
			case named:
				args = append(args, id)
			case arg == "sandbox":
				sbSeedSandbox(t, idN("d5e0", 1), holder.userID, 3600)

				args = append(args, idN("d5e0", 1))
			default:
				args = append(args, arg)
			}
		}

		seed(t, test.update, args...)
	}

	for _, path := range []string{pathOrg, pathAgent} {
		asGrant(t, token, http.MethodGet, path, nil).expect(t, test.name+" at "+path, test.status, test.code)
	}
}

// TestGrantRoleIsReadLive: a user demoted from administrator is a member to the
// next request of a token they already hold, and a member promoted is no
// administrator through one either: nothing about the role is in the token, and
// an OAuth token never carries the administrator's override in any case.
//
//nolint:paralleltest // shares one database
func TestGrantRoleIsReadLive(t *testing.T) {
	holder := newOAuthHolder(t)
	other, _ := secondUser(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, grantScopesAsked)

	sbSeedSandbox(t, idN("d5e1", 1), other, 3600)

	for _, role := range []string{roleAdmin, roleMember, roleAdmin} {
		setRole(t, holder.userID, role)

		asGrant(t, token, http.MethodGet, orgItem(idN("d5e1", 1)), nil).
			expect(t, "another user's sandbox as "+role, http.StatusNotFound, "org_not_found")
	}
}

// TestGrantAtTheAgentLimitRacesASignIn: a user with exactly one place left has a
// grant create an agent in a sandbox, and the same user's session create an
// ordinary agent, together, for the last place. Exactly one gets it, the other is
// told the limit as a conflict and not an error, the user is never over the
// limit, and no secret is left without its row.
//
//nolint:paralleltest // shares one database
func TestGrantAtTheAgentLimitRacesASignIn(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)

	for round := range oaRaceRounds {
		// Each round signs in afresh: the reset below removes the user's agents, and
		// the grant is the user's own and has to be made again for a clean round.
		token := grantToken(t, client, holder.session, grantScopesAsked)
		sandbox := orgDecode[orgView](t, asGrant(t, token, http.MethodPost, pathOrg, orgCreateBody(t, "Full "+strconv.Itoa(round)))).ID

		// Every place but one is taken: no agent holds the token, so every place the
		// user does not already use is seeded.
		active := atoiOf(t, count(t, "agents WHERE revoked_at IS NULL AND user_id = ?", holder.userID))
		for i := range maxAgents - 1 - active {
			seedAgent(t, idN("d5f1", round*100+i+1), holder.userID, "bulk")
		}

		replies := oaRace(2, func(i int) reply {
			if i == 0 {
				return asGrant(t, token, http.MethodPost, pathAgent, mustJSON(t, map[string]any{
					"name": "grant racer", "sandboxId": sandbox, "scopes": []string{"agent:read"}, "keyScopes": []string{"agent:read"},
				}))
			}

			return post(t, pathAgent, mustJSON(t, map[string]any{"name": "session racer"}), holder.session)
		})

		oaNo5xx(t, "the two creates", replies)

		if got := count(t, "agents WHERE revoked_at IS NULL AND user_id = ?", holder.userID); got != strconv.Itoa(maxAgents) {
			t.Fatalf("round %d: %s active agents, want exactly the limit %d (one create wins, one is refused)", round, got, maxAgents)
		}

		tally := oaTally(replies)
		if tally["201"] != 1 || tally["409 "+codeAgentLimit] != 1 {
			t.Errorf("round %d: replies = %v, want one 201 and one 409 %s", round, tally, codeAgentLimit)
		}

		expectNoOrphanSecrets(t)

		// Reset for the next round: the user's agents go, with their keys (the
		// cascades and the delete triggers remove the secrets behind them).
		seed(t, "DELETE FROM agents WHERE user_id = ?", holder.userID)
	}
}

// atoiOf is a count read from the database, as a number.
func atoiOf(t *testing.T, text string) int {
	t.Helper()

	n, err := strconv.Atoi(text)
	if err != nil {
		t.Fatalf("%q is not a number: %v", text, err)
	}

	return n
}

// TestGrantSupersededWhileRefreshing: the first-party client signs in again (the
// newer consent is exchanged, which ends the older grant) while the older grant's
// refresh token is being used, together. Whichever wins, the older grant ends up
// ended (its refresh token and access token both dead afterwards), the newer one
// is untouched and works at the API, and nothing is a 5xx or an orphan.
//
//nolint:paralleltest // shares one database
func TestGrantSupersededWhileRefreshing(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)

	for round := range oaRaceRounds {
		pair := newPKCE()
		query := loginQuery(client, pair)

		older := approved{client: client, pkce: pair, query: query,
			code: consentRedirect(t, consent(t, holder.session, loginPage(t, authorize(t, query)), true, nil)).Query().Get("code")}
		olderTokens := older.mustExchange(t)

		pair2 := newPKCE()
		query2 := loginQuery(client, pair2)

		newer := approved{client: client, pkce: pair2, query: query2,
			code: consentRedirect(t, consent(t, holder.session, loginPage(t, authorize(t, query2)), true, nil)).Query().Get("code")}

		olderID := idOfToken(t, olderTokens.RefreshToken)
		newerID := idOfToken(t, newer.code)

		replies := oaRace(2, func(i int) reply {
			if i == 0 {
				return older.refresh(t, olderTokens.RefreshToken)
			}

			return newer.exchange(t)
		})

		oaNo5xx(t, "the refresh and the exchange", replies)

		if replies[1].status != http.StatusOK {
			t.Fatalf("round %d: the newer consent's exchange = %d %s, want 200", round, replies[1].status, replies[1].body)
		}

		newerTokens := mustTokens(t, replies[1])

		// The older grant is ended whichever came first: nothing the refresh handed out lives on.
		if got := revokedAtOf(t, olderID); got == supersedeNull {
			t.Errorf("round %d: the older grant was not ended", round)
		}

		if replies[0].status == http.StatusOK {
			rotated := mustTokens(t, replies[0])

			expectInactive(t, "the access token the refresh raced to hand out", rotated.AccessToken, loginResource)
			older.refresh(t, rotated.RefreshToken).
				expectOAuth(t, "the refresh token it rotated to", http.StatusBadRequest, "invalid_grant")
		} else {
			replies[0].expectOAuth(t, "the refresh that lost", http.StatusBadRequest, "invalid_grant")
		}

		expectInactive(t, "the older access token", olderTokens.AccessToken, loginResource)

		if got := revokedAtOf(t, newerID); got != supersedeNull {
			t.Errorf("round %d: the newer grant has revoked_at %s", round, got)
		}

		if got, _ := introspect(t, newerTokens.AccessToken, loginResource); !got.Active {
			t.Errorf("round %d: the newer access token is not live", round)
		}

		expectNoOrphanSecrets(t)
	}
}
