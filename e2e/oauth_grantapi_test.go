//go:build e2e

//nolint:goconst,funlen,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// oauth_grantapi_test.go: an OAuth access token used as a credential at authsu's own API,
// held either by the user (trusted client) or by an agent (ordinary client).
// See docs/oauth_design.md.

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// grantScopesAsked is every authsu scope the sandbox flow needs.
const grantScopesAsked = "openid profile sandbox:create sandbox:revoke org:read agent:create agent:read"

// codeGrantRefused is the error for an OAuth token on a route that does not accept it.
const codeGrantRefused = "oauth_not_accepted"

// grantToken signs the holder in to the trusted client and returns a user-held access token.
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

// agentHeldToken signs the holder in to an ordinary client, approving with a new agent that holds
// agentScopes. It returns the access token and the id of the agent that holds the grant.
func agentHeldToken(t *testing.T, session string, agentScopes []string) (string, string) {
	t.Helper()

	return agentHeldTokenFor(t, session, grantScopesAsked, agentScopes)
}

// agentHeldTokenFor is agentHeldToken for a token that asks for tokenScopes.
func agentHeldTokenFor(t *testing.T, session, tokenScopes string, agentScopes []string) (string, string) {
	t.Helper()

	return agentHeldTokenAt(t, session, oauthAuthResource, tokenScopes, agentScopes)
}

// agentHeldTokenAt is agentHeldTokenFor for a grant that names the identifier of authsu's own API as
// its resource.
func agentHeldTokenAt(t *testing.T, session, resource, tokenScopes string, agentScopes []string) (string, string) {
	t.Helper()

	client := newOAuthClient(t)
	pair := newPKCE()
	query := authLoginQuery(client, pair, tokenScopes)
	query.Set(paramResource, resource)

	pending := pendingOf(t, authorize(t, query))
	choice := newAgentChoiceWith("api bot", "robot", agentScopes)
	redirect := consentRedirect(t, consent(t, session, pending, true, choice))
	code := redirect.Query().Get("code")
	expectToken(t, code, tagOAuthCode)

	// Read before the exchange, which spends the code.
	agent := scalar(t, "SELECT agent_id FROM oauth_grants_v4 WHERE id = ?", idOfToken(t, code))

	issued := mustTokens(t, (approved{client: client, pkce: pair, query: query, code: code}).exchange(t))
	expectToken(t, issued.AccessToken, tagOAuthAccess)

	return issued.AccessToken, agent
}

// asGrant sends the request with the access token as bearer.
func asGrant(t *testing.T, token, method, path string, body []byte) reply {
	t.Helper()

	return send(t, request{method: method, path: path, body: body, bearer: token})
}

// TestGrantManagesSandboxes is the sandbox story end to end with one user-held token.
//
//nolint:paralleltest // shares one database
func TestGrantManagesSandboxes(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, grantScopesAsked)

	made := asGrant(t, token, http.MethodPost, pathOrg, orgCreateBody(t, "Scratch"))
	made.expect(t, "create sandbox", http.StatusCreated, "")

	sandbox := orgDecode[orgView](t, made)
	if sandbox.Kind != "sandbox" || sandbox.CreatedBy != holder.userID || sandbox.Status != "active" {
		t.Errorf("sandbox = %+v, want an active sandbox created by the user", sandbox)
	}

	if got := count(t, "org_admins WHERE org_id = ? AND user_id = ?", sandbox.ID, holder.userID); got != "1" {
		t.Errorf("the user administers the new sandbox %s times, want once", got)
	}

	asGrant(t, token, http.MethodGet, orgItem(sandbox.ID), nil).expect(t, "get sandbox", http.StatusOK, "")

	listed := asGrant(t, token, http.MethodGet, pathOrg, nil)
	listed.expect(t, "list orgs", http.StatusOK, "")

	if !strings.Contains(listed.body, sandbox.ID) || !strings.Contains(listed.body, orgMembership(t, holder.userID)) {
		t.Errorf("list = %s, want the sandbox and the user's own organization", listed.body)
	}

	// The key comes back sealed; send opens it as a client does.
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

	raw := sendRaw(t, request{method: http.MethodPost, path: pathAgent, bearer: token,
		body: mustJSON(t, map[string]any{"name": "unsealed", "sandboxId": sandbox.ID})})
	raw.expect(t, "create agent without a public key", http.StatusBadRequest, "public_key_required")

	if got := scalar(t, "SELECT sandbox_id || '|' || user_id FROM agents WHERE id = ?", agent.Agent.ID); got != sandbox.ID+"|"+holder.userID {
		t.Errorf("the agent row = %q, want the sandbox and the user", got)
	}

	page := orgDecode[sbPage](t, asGrant(t, token, http.MethodGet, pathAgent, nil))
	if !slices.Contains(sbIDs(page), agent.Agent.ID) {
		t.Errorf("agents = %v, want the sandbox agent among them", sbIDs(page))
	}

	asGrant(t, token, http.MethodGet, pathAgent+"/"+agent.Agent.ID, nil).expect(t, "get sandbox agent", http.StatusOK, "")

	asGrant(t, token, http.MethodDelete, orgItem(sandbox.ID), nil).expect(t, "delete sandbox", http.StatusOK, "")

	if got := count(t, "orgs WHERE id = ?", sandbox.ID); got != "0" {
		t.Errorf("the sandbox remains (%s rows)", got)
	}

	if got := count(t, "agents WHERE id = ?", agent.Agent.ID); got != "0" {
		t.Errorf("the sandbox's agent remains (%s rows)", got)
	}

	expectNoOrphanSecrets(t)
}

// TestGrantRefusedWhereItIsNotAccepted: the token that manages sandboxes is refused, and nothing
// is done, on every route that has not opted in to OAuth, whoever holds it: the grants, which an outside client may
// not read or end for itself, and logout. Keys and agents are reached by a token that holds their scopes, with the
// owner's approval (TestGrantReachesKeysAndAgentsOnlyThroughTheApproval).
//
//nolint:paralleltest // shares one database
func TestGrantRefusedWhereItIsNotAccepted(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, grantScopesAsked)

	seedAgent(t, idN("d500", 1), holder.userID, "mine")

	tests := []struct {
		name         string
		method, path string
		body         []byte
	}{
		{"the grants", http.MethodGet, "/api/grant", nil},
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

	if got := scalar(t, "SELECT name || '|' || ifnull(revoked_at, 'NULL') FROM agents WHERE id = ?", idN("d500", 1)); got != "mine|NULL" {
		t.Errorf("the agent = %q, want it unchanged", got)
	}
}

// TestGrantReachesKeysAndAgentsOnlyThroughTheApproval: a token holding the scope may ask to issue a key or end an
// agent, and nothing happens until the holder approves the exact request; one without the scope is refused before
// any approval is asked. The one change the person's own app is not asked about is renaming an agent: it is spared the
// approval, as the person is, and an agent's token is not.
//
//nolint:paralleltest // shares one database
func TestGrantReachesKeysAndAgentsOnlyThroughTheApproval(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)

	agent := idN("d500", 1)
	seedAgent(t, agent, holder.userID, "mine")

	// A second sign-in of the same client replaces the first grant, so each token is used before the next is made.
	narrow := grantToken(t, client, holder.session, grantScopesAsked)

	asGrant(t, narrow, http.MethodGet, pathKey, nil).
		expect(t, "list keys without the scope", http.StatusForbidden, "insufficient_scope")
	asGrant(t, narrow, http.MethodDelete, pathAgent+"/"+agent, nil).
		expect(t, "revoke without the scope", http.StatusForbidden, "insufficient_scope")
	expectCount(t, "approvals", "0")

	token := grantToken(t, client, holder.session, "openid profile key:read key:create agent:update agent:revoke")

	asGrant(t, token, http.MethodGet, pathKey, nil).expect(t, "list keys", http.StatusOK, "")

	// The person's own app renames an agent with no approval: nothing is asked, and the change is made.
	send(t, request{
		method: http.MethodPatch, path: pathAgent + "/" + agent, body: mustJSON(t, map[string]any{"name": "x"}),
		bearer: token, noApprove: true,
	}).expect(t, "rename by the trusted app", http.StatusOK, "")
	expectCount(t, "approvals", "0")

	if got := scalar(t, "SELECT name FROM agents WHERE id = ?", agent); got != "x" {
		t.Errorf("the agent = %q after the app renamed it, want it renamed", got)
	}

	// Ending an agent is still the holder's to approve, for the app as for any token.
	pending := send(t, request{method: http.MethodDelete, path: pathAgent + "/" + agent, bearer: token, noApprove: true})
	pending.expect(t, "revoke without an approval", http.StatusForbidden, codeApprovalNeeded)

	if got := scalar(t, "SELECT ifnull(revoked_at, 'NULL') FROM agents WHERE id = ?", agent); got != supersedeNull {
		t.Errorf("the agent's revoked_at = %q before approval, want it untouched", got)
	}

	// An agent's token is asked to rename, as it always was.
	held, _ := agentHeldTokenFor(t, holder.session, "openid profile agent:read agent:update", []string{"agent:read", "agent:update"})
	asked := send(t, request{
		method: http.MethodPatch, path: pathAgent + "/" + agent, body: mustJSON(t, map[string]any{"name": "y"}),
		bearer: held, noApprove: true,
	})
	asked.expect(t, "rename by an agent's token without an approval", http.StatusForbidden, codeApprovalNeeded)

	if got := scalar(t, "SELECT name FROM agents WHERE id = ?", agent); got != "x" {
		t.Errorf("the agent = %q after an agent's token asked to rename it, want it unchanged", got)
	}
}

// TestGrantCreateAgentBounds: a user-held token creates agents only in a sandbox the user
// administers, with scope lists inside the token's own.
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

	whole := orgDecode[sbCreated](t, create(map[string]any{"name": "ok", "sandboxId": sandbox}))
	if strings.Join(whole.Agent.Scopes, ",") != "sandbox:create,agent:create,agent:read" ||
		strings.Join(whole.Key.Scopes, ",") != "sandbox:create,agent:create,agent:read" {
		t.Errorf("the default lists = %v and %v, want the token's own", whole.Agent.Scopes, whole.Key.Scopes)
	}

	if got := count(t, "agents WHERE sandbox_id IS NULL AND user_id = ?", holder.userID); got != "0" {
		t.Errorf("an ordinary agent was created through the token (%s)", got)
	}
}

// TestGrantHeldByAnAgentIsBoundedByTheAgent: an agent-held token is judged by its own list
// narrowed by the agent's (read live), and is let in wherever both lists hold the scope.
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

	made := asGrant(t, held, http.MethodPost, pathOrg, orgCreateBody(t, "Scratch"))
	made.expect(t, "an agent's token creating a sandbox", http.StatusCreated, "")

	asGrant(t, held, http.MethodDelete, orgItem(orgDecode[orgView](t, made).ID), nil).
		expect(t, "an agent's token deleting its sandbox", http.StatusOK, "")

	// org:update is held by the agent but was never asked for by the token.
	create(map[string]any{"name": "wide", "sandboxId": idN(sandbox, 1), "scopes": []string{"org:update"}}).
		expect(t, "an agent list beyond the token's", http.StatusForbidden, "oauth_scopes_exceeded")

	whole := orgDecode[sbCreated](t, create(map[string]any{"name": "ok", "sandboxId": idN(sandbox, 1)}))
	if strings.Join(whole.Agent.Scopes, ",") != "sandbox:create,sandbox:revoke,org:read,agent:create,agent:read" {
		t.Errorf("the default lists = %v, want the intersection of the token and the agent", whole.Agent.Scopes)
	}

	// The agent's list is read live: cutting it behind the Worker's back narrows the token.
	seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", `["agent:create","agent:read"]`, agent)

	create(map[string]any{"name": "beyond the agent", "sandboxId": idN(sandbox, 1), "scopes": []string{"org:read"}}).
		expect(t, "an agent list the token holds and the agent does not", http.StatusForbidden, "oauth_scopes_exceeded")
	create(map[string]any{"name": "key beyond the agent", "sandboxId": idN(sandbox, 1), "keyScopes": []string{"org:read"}}).
		expect(t, "a key list the token holds and the agent does not", http.StatusForbidden, "oauth_scopes_exceeded")

	narrow := orgDecode[sbCreated](t, create(map[string]any{"name": "default", "sandboxId": idN(sandbox, 1)}))
	if strings.Join(narrow.Agent.Scopes, ",") != "agent:create,agent:read" || strings.Join(narrow.Key.Scopes, ",") != "agent:create,agent:read" {
		t.Errorf("the default lists = %v and %v, want the intersection of the token and the agent", narrow.Agent.Scopes, narrow.Key.Scopes)
	}

	seed(t, "UPDATE agents SET scopes = '[]' WHERE id = ?", agent)
	create(map[string]any{"name": "empty agent", "sandboxId": idN(sandbox, 1)}).
		expect(t, "an agent whose list is empty", http.StatusForbidden, "insufficient_scope")
}

// TestGrantNeedsTheScopes: a token holds only what the sign-in asked for.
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

// TestAgentKeyIsLetInWhereTheUsersTokenIs: an agent's key with the same scopes is judged as the user's
// token is, by its scopes alone, so it creates and deletes a sandbox.
//
//nolint:paralleltest // shares one database
func TestAgentKeyIsLetInWhereTheUsersTokenIs(t *testing.T) {
	holder := newOAuthHolder(t)

	const family = "d5a0"

	seedAgent(t, idN(family, 1), holder.userID, "keyed")
	seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", `["default:session"]`, idN(family, 1))

	key := sbSeedKey(t, idN(family, 2), holder.userID, idN(family, 1), `["default:session"]`)

	made := send(t, request{method: http.MethodPost, path: pathOrg, body: orgCreateBody(t, "Scratch"), bearer: key})
	made.expect(t, "an agent key creating a sandbox", http.StatusCreated, "")

	id := orgDecode[orgView](t, made).ID

	send(t, request{method: http.MethodDelete, path: orgItem(id), bearer: key}).
		expect(t, "an agent key deleting a sandbox", http.StatusOK, "")

	if got := count(t, "orgs WHERE id = ?", id); got != "0" {
		t.Errorf("the sandbox = %s rows, want it deleted", got)
	}
}

// TestGrantOfAPlatformAdministratorManagesOnlyTheirOwnSandboxes: the platform administrator's
// override belongs to a session and a key, never to an OAuth token of the same user.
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

	for _, foreign := range []string{theirs, orgMembership(t, other)} {
		asGrant(t, token, http.MethodGet, orgItem(foreign), nil).
			expect(t, "get a foreign org through the grant", http.StatusNotFound, "org_not_found")
		asGrant(t, token, http.MethodDelete, orgItem(foreign), nil).
			expect(t, "delete a foreign org through the grant", http.StatusNotFound, "org_not_found")
	}

	if after := digest(); after != before {
		t.Errorf("the grant changed what was not its user's:\n before %s\n after  %s", before, after)
	}

	get(t, orgItem(theirs), holder.session).expect(t, "get it by session, on the plain route", http.StatusNotFound,
		"org_not_found")
	get(t, adminOrgItem(theirs), holder.session).expect(t, "get it by session, on the platform route", http.StatusOK, "")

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

// TestGrantReachDependsOnWhoHoldsIt: a token an agent holds reaches the agents of sandboxes the user administers and
// no other agent of the user's. The person's own app, a token the user holds, reaches every agent of the user's, as
// the person does, so a page can show an agent's name and picture wherever it appears; nobody else's agents are
// reachable by either.
//
//nolint:paralleltest // shares one database
func TestGrantReachDependsOnWhoHoldsIt(t *testing.T) {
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

	// The agent stays the user's, in a sandbox they no longer administer.
	seed(t, "UPDATE org_admins SET user_id = ? WHERE org_id = ?", other, demoted)

	userHeld := grantToken(t, client, holder.session, grantScopesAsked)
	agentHeld, holding := agentHeldToken(t, holder.session, []string{"agent:read", "agent:create"})

	expectAgentReach(t, "held by an agent", agentHeld, []string{inMine}, map[string]string{
		"an ordinary agent": ordinary, "the agent that holds a token": holding,
		"an agent of a sandbox no longer administered": inDemoted,
	}, inMine)

	// The user's own app sees each of the user's agents, and the agent that holds the other token among them.
	wantAll := []string{ordinary, inMine, inDemoted, holding}
	expectAgentReach(t, "held by the user", userHeld, wantAll, nil, inMine)

	for name, id := range map[string]string{
		"an ordinary agent": ordinary, "the agent that holds a token": holding,
		"an agent of a sandbox no longer administered": inDemoted,
	} {
		asGrant(t, userHeld, http.MethodGet, pathAgent+"/"+id, nil).
			expect(t, "held by the user: "+name, http.StatusOK, "")
	}

	if got := sbIDs(orgDecode[sbPage](t, get(t, pathAgent+"?limit=100", holder.session))); !slices.Contains(got, ordinary) || !slices.Contains(got, inDemoted) {
		t.Errorf("the session lists %v, want every agent of the user", got)
	}
}

// expectAgentReach checks what a token lists and that it finds listedByID, and that each agent in hidden is a
// not found. A list holds exactly the ids in want, in any order.
func expectAgentReach(t *testing.T, who, token string, want []string, hidden map[string]string, listedByID string) {
	t.Helper()

	listed := sbIDs(orgDecode[sbPage](t, asGrant(t, token, http.MethodGet, pathAgent+"?limit=100", nil)))

	slices.Sort(listed)

	sorted := slices.Clone(want)
	slices.Sort(sorted)

	// A list of the user's own agents also holds the agents created by the test's setup, so a superset is checked
	// when the want is every agent and the exact set otherwise.
	if hidden != nil && !slices.Equal(listed, sorted) {
		t.Errorf("%s: the token lists %v, want only %v", who, listed, sorted)
	}

	for _, id := range want {
		if !slices.Contains(listed, id) {
			t.Errorf("%s: the token lists %v, want it to include %s", who, listed, id)
		}
	}

	asGrant(t, token, http.MethodGet, pathAgent+"/"+listedByID, nil).
		expect(t, who+": an agent of a sandbox the user administers", http.StatusOK, "")

	for name, id := range hidden {
		asGrant(t, token, http.MethodGet, pathAgent+"/"+id, nil).
			expect(t, who+": "+name, http.StatusNotFound, "agent_not_found")
	}
}

// grantLiveness is a change made behind the Worker's back after the token was issued, and the
// answer the API must then give.
type grantLiveness struct {
	name string
	// agentOnly cases run only for a token an agent holds.
	agentOnly bool
	// update has "?" where each of args goes: "grant", "access", "agent", "user" or "sandbox".
	update string
	args   []string
	// mcp makes the token one of the MCP resource's.
	mcp    bool
	status int
	code   string
}

// grantLivenessCases are the states the resolver reads live; every way a token is dead gets the same 401.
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
		// Expiry compares strictly: a token expiring this very second is over.
		dead("the access token has expired", expireAccess, "-1", "access"),
		dead("the access token expires this second", expireAccess, "0", "access"),
		{name: "the access token expires in 30 seconds", update: expireAccess, args: []string{"30", "access"}, status: http.StatusOK},
		dead("the grant has expired", expireGrant, "-1", "grant"),
		dead("the grant expires this second", expireGrant, "0", "grant"),
		{name: "the grant expires in 30 seconds", update: expireGrant, args: []string{"30", "grant"}, status: http.StatusOK},
		dead("the user is revoked", "UPDATE users SET revoked_at = 5 WHERE id = ?", "user"),
		agentDead("the agent is revoked", "UPDATE agents SET revoked_at = 5 WHERE id = ?", "agent"),
		agentDead("the agent is in a sandbox", "UPDATE agents SET sandbox_id = ? WHERE id = ?", "sandbox", "agent"),
		dead("the token is for another resource", "UPDATE oauth_access_tokens_v4 SET resource = '"+oauthResource+"' WHERE grant_id = ?", "grant"),
		{name: "the user was demoted from administrator", update: "UPDATE users SET role = '" + roleMember + "' WHERE id = ?",
			args: []string{"user"}, status: http.StatusOK},
		{name: "the token of an MCP resource, live at its own resource", mcp: true,
			status: http.StatusUnauthorized, code: "unauthenticated"},
	}
}

// TestGrantLivenessAtTheAPI: every way an access token can stop being good is read from the
// database on the request and answered as any bad credential is.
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

	grant := scalar(t, "SELECT id FROM oauth_grants_v4 WHERE user_id = ? ORDER BY id DESC LIMIT 1", holder.userID)
	world := map[string]string{
		"grant": grant, "user": holder.userID,
		"agent":  scalar(t, "SELECT ifnull(agent_id, '') FROM oauth_grants_v4 WHERE id = ?", grant),
		"access": scalar(t, "SELECT id FROM oauth_access_tokens_v4 WHERE grant_id = ?", grant),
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

// TestGrantRoleIsReadLive: nothing about the role is in the token, and an OAuth token never
// carries the administrator's override whatever the role.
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

// TestGrantAtTheAgentLimitRacesASignIn: a grant and a session race for the user's last agent
// place. Exactly one wins; the other gets a limit conflict, not an error.
//
//nolint:paralleltest // shares one database
func TestGrantAtTheAgentLimitRacesASignIn(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)

	for round := range oaRaceRounds {
		token := grantToken(t, client, holder.session, grantScopesAsked)
		sandbox := orgDecode[orgView](t, asGrant(t, token, http.MethodPost, pathOrg, orgCreateBody(t, "Full "+strconv.Itoa(round)))).ID

		// Leave exactly one place.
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

		seed(t, "DELETE FROM agents WHERE user_id = ?", holder.userID)
	}
}

// atoiOf parses a count read from the database.
func atoiOf(t *testing.T, text string) int {
	t.Helper()

	n, err := strconv.Atoi(text)
	if err != nil {
		t.Fatalf("%q is not a number: %v", text, err)
	}

	return n
}

// TestGrantSupersededWhileRefreshing: exchanging a newer consent (which ends the older grant)
// races a refresh of the older grant. Whichever wins, the older grant ends dead and the newer lives.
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

		if got := revokedAtOf(t, olderID); got == supersedeNull {
			t.Errorf("round %d: the older grant was not ended", round)
		}

		if replies[0].status == http.StatusOK {
			rotated := mustTokens(t, replies[0])

			expectInactive(t, "the access token the refresh raced to hand out", rotated.AccessToken)
			older.refresh(t, rotated.RefreshToken).
				expectOAuth(t, "the refresh token it rotated to", http.StatusBadRequest, "invalid_grant")
		} else {
			replies[0].expectOAuth(t, "the refresh that lost", http.StatusBadRequest, "invalid_grant")
		}

		expectInactive(t, "the older access token", olderTokens.AccessToken)

		if got := revokedAtOf(t, newerID); got != supersedeNull {
			t.Errorf("round %d: the newer grant has revoked_at %s", round, got)
		}

		if got, _ := introspect(t, newerTokens.AccessToken); !got.Active {
			t.Errorf("round %d: the newer access token is not live", round)
		}

		expectNoOrphanSecrets(t)
	}
}

// TestGrantTokenCannotRevokeAPlatformAdministrator: an access token carries no platform override, and
// that must not weaken what protects the platform administrators. The holder administers an
// organization that has the only platform administrator as a member, and is no platform
// administrator themself.
//
//nolint:paralleltest // shares one database
func TestGrantTokenCannotRevokeAPlatformAdministrator(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, "openid profile member:revoke user:revoke org:read")

	// The holder keeps no role that overrides: they administer the organization and nothing more. The
	// platform administrator is a plain member of it, and the only one.
	organization := orgMembership(t, holder.userID)
	platform := idN("0c7a", 1)
	seedUserIn(t, platform, roleAdmin, organization)
	seed(t, "UPDATE users SET role = ? WHERE id = ?", roleMember, holder.userID)
	seed(t, "INSERT OR IGNORE INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, 1)", organization, holder.userID)

	platformSession := seedSession(t, idN("0c7a", 2), platform)
	member := idN("0c7a", 3)
	seedUserIn(t, member, roleMember, organization)

	// By the member route the refusal is the organization's; by the user route the token needs the
	// administrator role the holder no longer has, so it is refused before the write.
	asGrant(t, token, http.MethodDelete, pathMember+"/"+platform, nil).
		expect(t, "the token revokes the only platform administrator", http.StatusForbidden, orgCodePlatformAdmin)
	asGrant(t, token, http.MethodDelete, usrItem(platform), nil).
		expect(t, "the token revokes the only platform administrator by user", http.StatusForbidden, "forbidden")

	expectCount(t, "users WHERE id = ? AND revoked_at IS NULL", "1", platform)
	get(t, pathUserInfo, platformSession).expect(t, "the platform administrator's session still works", http.StatusOK, "")

	// A second platform administrator elsewhere does not make the first one the token's to revoke.
	seedUserOwn(t, idN("0c7a", 4), roleAdmin, idN("0c7a", 5))

	asGrant(t, token, http.MethodDelete, pathMember+"/"+platform, nil).
		expect(t, "the token revokes a platform administrator who is not the last", http.StatusForbidden, orgCodePlatformAdmin)
	expectCount(t, "users WHERE id = ? AND revoked_at IS NULL", "1", platform)

	// What an organization administrator may do through the token is unchanged.
	orgRevoked(t, "the token revokes an ordinary member", asGrant(t, token, http.MethodDelete, pathMember+"/"+member, nil), member)
}

// TestGrantTokenOfAnAdministratorReachesAccountsElsewhereOnlyThroughThePlatformRoute: the holder is a platform
// administrator. On the plain member route the token reaches only the accounts of the holder's own organization; on
// the account route, which is declared for platform administrators and needs the holder's approval, it reaches any
// account, as the holder's session does.
//
//nolint:paralleltest // shares one database
func TestGrantTokenOfAnAdministratorReachesAccountsElsewhereOnlyThroughThePlatformRoute(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)
	token := grantToken(t, client, holder.session, "openid profile member:revoke user:revoke org:read")

	foreign := idN("0c7b", 1)
	seedUserOwn(t, foreign, roleMember, idN("0c7b", 2))
	otherAdmin := idN("0c7b", 3)
	seedUserOwn(t, otherAdmin, roleAdmin, idN("0c7b", 4))

	// On the plain member route a token reaches only the accounts of its holder's own organization.
	for _, path := range []string{pathMember + "/" + foreign, pathMember + "/" + otherAdmin} {
		got := asGrant(t, token, http.MethodDelete, path, nil)
		if got.status != http.StatusNotFound {
			t.Errorf("DELETE %s by the token = %d %s, want 404", path, got.status, got.body)
		}
	}

	expectCount(t, "users WHERE id IN (?, ?) AND revoked_at IS NOT NULL", "0", foreign, otherAdmin)

	// The account route is declared for platform administrators, so the token of one reaches every account on it, as
	// the holder's session does, and each revocation is the holder's own to approve.
	asGrant(t, token, http.MethodDelete, usrItem(foreign), nil).
		expect(t, "the token revokes an account elsewhere", http.StatusOK, "")
	asGrant(t, token, http.MethodDelete, usrItem(otherAdmin), nil).
		expect(t, "the token revokes another platform administrator", http.StatusOK, "")
	expectCount(t, "users WHERE id IN (?, ?) AND revoked_at IS NOT NULL", "2", foreign, otherAdmin)
}
