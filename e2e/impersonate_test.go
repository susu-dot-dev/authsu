//go:build e2e

//nolint:goconst,lll,funlen // table-driven tests repeat case names and inputs on purpose; a constant or a line break per row would hide the table
package e2e_test

// impersonate_test.go drives X-Susu-Impersonate against the real Worker: the
// header as workerd and TinyGo deliver it, and the real SQL that decides whether
// a user's credential may act as an agent (the owner, a revoked agent and an
// expired sandbox are conditions of one statement, which only here run).
//
// What is observable is the list of agents: a user's own credential reaches all
// of the user's agents, and a request acting as an agent of a sandbox reaches
// only that sandbox's agents, as the agent's own key does. So the list tells
// whose request it was.
//
// REVIEW.md categories covered: permission confusion (another user's agent, an
// agent's key naming a sibling), input edge cases (a repeated or malformed
// header) and interleaving (an agent revoked, and a sandbox expired, after the
// credential was issued).

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	impHeader    = "X-Susu-Impersonate"
	impKeyScope  = `["agent:read"]`
	impFamAgent  = "1a00"
	impFamKey    = "1f00"
	impFamSbox   = "1c00"
	impCodeAgent = "impersonation_refused"
)

// impWorld is a member with a key of their own and the agents the tests name:
// an ordinary one, one in a sandbox with a sibling beside it, one revoked, one in
// a sandbox that has expired, and another user's.
type impWorld struct {
	userKey                                string
	ordinary, inSandbox, sibling           string
	revoked, expiredSandboxed, othersAgent string
	sandbox, expiredSandbox                string
	agentKey                               string
}

func impSeed(t *testing.T) impWorld {
	t.Helper()

	newAdmin(t)

	seedUser(t, idUserB, roleMember)

	other := idN("00b0", 1)
	seedUser(t, other, roleMember)

	world := impWorld{
		ordinary: idN(impFamAgent, 1), inSandbox: idN(impFamAgent, 2), sibling: idN(impFamAgent, 3),
		revoked: idN(impFamAgent, 4), expiredSandboxed: idN(impFamAgent, 5), othersAgent: idN(impFamAgent, 6),
		sandbox: idN(impFamSbox, 1), expiredSandbox: idN(impFamSbox, 2),
	}

	sbSeedSandbox(t, world.sandbox, idUserB, 3600)
	sbSeedSandbox(t, world.expiredSandbox, idUserB, 3600)

	sbSeedAgent(t, world.ordinary, idUserB, "ordinary", "")
	sbSeedAgent(t, world.inSandbox, idUserB, "in-sandbox", world.sandbox)
	sbSeedAgent(t, world.sibling, idUserB, "sibling", world.sandbox)
	sbSeedAgent(t, world.revoked, idUserB, "revoked", "")
	sbSeedAgent(t, world.expiredSandboxed, idUserB, "expired", world.expiredSandbox)
	sbSeedAgent(t, world.othersAgent, other, "others", "")

	seed(t, "UPDATE agents SET revoked_at = strftime('%s','now') WHERE id = ?", world.revoked)

	// Expire the sandbox after its agent exists: nothing deletes it, it is inert.
	seed(t, "UPDATE orgs SET expires_at = strftime('%s','now') - 10 WHERE id = ?", world.expiredSandbox)

	world.userKey = sbSeedKey(t, idN(impFamKey, 1), idUserB, "", impKeyScope)
	world.agentKey = sbSeedKey(t, idN(impFamKey, 2), idUserB, world.ordinary, impKeyScope)

	return world
}

// impList is GET /api/agent with the credential and, when named, the header.
func impList(t *testing.T, bearer string, named ...string) reply {
	t.Helper()

	req := request{path: pathAgent, bearer: bearer}

	if len(named) > 0 {
		req.headers = map[string]string{impHeader: named[0]}
	}

	return send(t, req)
}

// TestImpersonationActsAsTheAgent: a user's key that names an agent reaches the
// route as that agent. The agent of a sandbox lists only its sandbox, which the
// same key without the header does not.
//
//nolint:paralleltest // shares one database
func TestImpersonationActsAsTheAgent(t *testing.T) {
	world := impSeed(t)

	as := func(page reply) []string { return sbIDs(agDecode[sbPage](t, page)) }

	own := impList(t, world.userKey)
	own.expect(t, "the key as the user", http.StatusOK, "")

	if got := as(own); len(got) < 5 {
		t.Errorf("the user's own list = %v, want all of the user's agents", got)
	}

	sandboxed := impList(t, world.userKey, world.inSandbox)
	sandboxed.expect(t, "the key acting as an agent of a sandbox", http.StatusOK, "")

	if got := as(sandboxed); len(got) != 2 {
		t.Errorf("acting as the sandboxed agent listed %v, want its sandbox's two agents", got)
	}

	ordinary := impList(t, world.userKey, world.ordinary)
	ordinary.expect(t, "the key acting as an ordinary agent", http.StatusOK, "")

	// An ordinary agent reaches only the ordinary agents, as its own key does.
	same := impList(t, world.agentKey)

	if got, want := as(ordinary), as(same); len(got) != len(want) {
		t.Errorf("acting as an agent listed %v, its own key lists %v", got, want)
	}
}

// TestImpersonationRefusals: another user's agent, a revoked agent, an agent of a
// sandbox that has expired, one that does not exist and a header that is not an
// id are all the one answer of an invalid credential, so the header says nothing
// about which agents exist.
//
//nolint:paralleltest // shares one database
func TestImpersonationRefusals(t *testing.T) {
	world := impSeed(t)

	var first string

	for name, named := range map[string]string{
		"another user's agent":           world.othersAgent,
		"an agent revoked earlier":       world.revoked,
		"an agent of an expired sandbox": world.expiredSandboxed,
		"an agent that does not exist":   idMissing,
		"a header that is not an id":     "not-an-id",
		"an id in upper case":            "00000000-0000-7000-8000-00000000FFFF",
	} {
		got := impList(t, world.userKey, named)
		got.expect(t, name, http.StatusUnauthorized, "unauthenticated")

		if first == "" {
			first = got.body
		} else if got.body != first {
			t.Errorf("%s: body %q differs from %q", name, got.body, first)
		}
	}

	// A header sent twice reaches the Worker as two values (workerd joins repeated
	// headers with a comma and workers-go splits them back), and is refused even
	// when both name the same agent: the request is ambiguous.
	for name, joined := range map[string]string{
		"twice, the same agent": world.ordinary + ", " + world.ordinary,
		"twice, two agents":     world.ordinary + "," + world.inSandbox,
	} {
		impList(t, world.userKey, joined).expect(t, name, http.StatusUnauthorized, "unauthenticated")
	}
}

// TestAnAgentKeyMayNotImpersonate: an agent's key that names an agent, its own or
// a sibling's, is refused 403, and the request does nothing.
//
//nolint:paralleltest // shares one database
func TestAnAgentKeyMayNotImpersonate(t *testing.T) {
	world := impSeed(t)

	for name, named := range map[string]string{"its own agent": world.ordinary, "a sibling": world.sibling} {
		impList(t, world.agentKey, named).expect(t, name, http.StatusForbidden, impCodeAgent)
	}
}

// TestImpersonationIsReadLive: the agent is read on every request, so an agent
// revoked after a request succeeded is refused on the next, with the same key.
//
//nolint:paralleltest // shares one database
func TestImpersonationIsReadLive(t *testing.T) {
	world := impSeed(t)

	impList(t, world.userKey, world.ordinary).expect(t, "before the revocation", http.StatusOK, "")

	seed(t, "UPDATE agents SET revoked_at = strftime('%s','now') WHERE id = ?", world.ordinary)

	impList(t, world.userKey, world.ordinary).expect(t, "after the revocation", http.StatusUnauthorized, "unauthenticated")

	// The credential itself is unaffected.
	impList(t, world.userKey).expect(t, "the key as the user", http.StatusOK, "")
}

// TestImpersonationHeaderIsNotAllowedFromABrowser: the header is never named in a
// preflight's Access-Control-Allow-Headers, so a browser refuses to send it from
// a script on the UI's origin. The answer lists only Content-Type, whichever way
// the header is asked for. (workerd hands the Worker a comma-joined
// Access-Control-Request-Headers as several values, and the preflight reads the
// first, so "content-type, x" is answered for Content-Type alone: that is as
// before this header existed, and still withholds this one.)
//
//nolint:paralleltest // shares one database
func TestImpersonationHeaderIsNotAllowedFromABrowser(t *testing.T) {
	reset(t)

	// Control: the same preflight without the header is answered for this origin,
	// so what follows is about the header and not the origin.
	control := corsPreflight(t, pathAgent, target.origin, http.MethodGet, "content-type")
	if control.header.Get(corsAllowOrigin) != target.origin || control.header.Get(corsAllowHeaders) != "Content-Type" {
		t.Fatalf("control preflight = %v, want the UI origin allowed", corsHeaders(control))
	}

	for _, asked := range []string{impHeader, "content-type, " + impHeader, impHeader + ", content-type"} {
		got := corsPreflight(t, pathAgent, target.origin, http.MethodGet, asked)

		if allowed := got.header.Get(corsAllowHeaders); strings.Contains(strings.ToLower(allowed), "impersonate") {
			t.Errorf("asked %q: Access-Control-Allow-Headers = %q names the impersonation header", asked, allowed)
		}
	}

	// Asked for alone, it is refused outright.
	alone := corsPreflight(t, pathAgent, target.origin, http.MethodGet, impHeader)
	if allowed := alone.header.Get(corsAllowHeaders); allowed != "" {
		t.Errorf("asked alone: Access-Control-Allow-Headers = %q, want none", allowed)
	}
}

// impGrantWorld is a first-party grant of the user, and what the tests of an
// impersonating grant name: an ordinary agent and an agent of a sandbox beside a
// sibling, another sandbox's agent, and the agents' own keys to compare with.
type impGrantWorld struct {
	token                                 string
	ordinary, inSandbox, sibling, inOther string
	ordinaryKey, sandboxedKey             string
}

func impGrantSeed(t *testing.T) impGrantWorld {
	t.Helper()

	holder := newOAuthHolder(t)
	token := grantToken(t, firstPartyClient(t), holder.session, grantScopesAsked)

	const family = "d7d0"

	sandbox, other := idN(family, 1), idN(family, 2)
	world := impGrantWorld{
		token: token, ordinary: idN(family, 3), inSandbox: idN(family, 4), sibling: idN(family, 5), inOther: idN(family, 6),
	}

	sbSeedSandbox(t, sandbox, holder.userID, 3600)
	sbSeedSandbox(t, other, holder.userID, 3600)
	sbSeedAgent(t, world.ordinary, holder.userID, "ordinary", "")
	sbSeedAgent(t, world.inSandbox, holder.userID, "in sandbox", sandbox)
	sbSeedAgent(t, world.sibling, holder.userID, "sibling", sandbox)
	sbSeedAgent(t, world.inOther, holder.userID, "in other", other)

	world.ordinaryKey = sbSeedKey(t, idN(family, 7), holder.userID, world.ordinary, impKeyScope)
	world.sandboxedKey = sbSeedKey(t, idN(family, 8), holder.userID, world.inSandbox, impKeyScope)

	return world
}

// impSend performs r as send does, and also seals a create made with a session
// cookie. An acting session is an agent, so it must send a key and is sent the
// secret sealed, though send only seals for a bearer credential.
func impSend(t *testing.T, r request) reply {
	t.Helper()

	member, ok := sealedMembers[r.path]
	if !ok || r.method != http.MethodPost || r.token == "" || r.bearer != "" || r.noSeal {
		return send(t, r)
	}

	pair := newClientPair(t)

	return pair.opened(t, member, sendRaw(t, r.withPublicKey(pair.public)))
}

// impAs sends GET path with bearer, naming agent in the header when it is not "".
func impAs(t *testing.T, bearer, path, agent string) reply {
	t.Helper()

	req := request{path: path, bearer: bearer}
	if agent != "" {
		req.headers = map[string]string{impHeader: agent}
	}

	return send(t, req)
}

// impListIDs is the sorted ids GET /api/agent lists.
func impListIDs(t *testing.T, bearer, agent string) []string {
	t.Helper()

	page := impAs(t, bearer, pathAgent+"?limit=100", agent)
	page.expect(t, "a list", http.StatusOK, "")

	ids := sbIDs(agDecode[sbPage](t, page))
	slices.Sort(ids)

	return ids
}

// TestImpersonatingGrantListsAsTheAgentDoes: an OAuth grant lists only the agents
// of the sandboxes its user administers, as the first-party app that manages them.
// Naming one of the user's agents in the header makes it that agent, so it lists
// exactly what the agent's own key lists: an ordinary agent reaches the ordinary
// agents and an agent of a sandbox only that sandbox's, and neither is the
// administered-sandbox view the grant has on its own. The real SQL decides the
// reach, which only this test runs.
//
//nolint:paralleltest // shares one database
func TestImpersonatingGrantListsAsTheAgentDoes(t *testing.T) {
	world := impGrantSeed(t)

	app := impListIDs(t, world.token, "")
	for _, id := range []string{world.inSandbox, world.sibling, world.inOther} {
		if !slices.Contains(app, id) {
			t.Errorf("the grant on its own lists %v, want it to reach %s", app, id)
		}
	}

	if slices.Contains(app, world.ordinary) {
		t.Errorf("the grant on its own lists the ordinary agent %s, which is none of the app's business", world.ordinary)
	}

	for name, test := range map[string]struct{ named, key string }{
		"an ordinary agent":     {world.ordinary, world.ordinaryKey},
		"an agent of a sandbox": {world.inSandbox, world.sandboxedKey},
	} {
		got, want := impListIDs(t, world.token, test.named), impListIDs(t, test.key, "")
		if !slices.Equal(got, want) {
			t.Errorf("the grant acting as %s lists %v, its own key lists %v", name, got, want)
		}
	}
}

// TestImpersonatingGrantReadsAsTheAgentDoes: reading one agent, the grant acting as
// the sandboxed agent finds its sibling and not an agent of the user's other
// sandbox or an ordinary one, as the agent's own key does.
//
//nolint:paralleltest // shares one database
func TestImpersonatingGrantReadsAsTheAgentDoes(t *testing.T) {
	world := impGrantSeed(t)

	for _, id := range []string{world.sibling, world.inOther, world.ordinary} {
		path := pathAgent + "/" + id

		got := impAs(t, world.token, path, world.inSandbox).status
		want := impAs(t, world.sandboxedKey, path, "").status

		if got != want {
			t.Errorf("reading %s: the grant acting as the sandboxed agent got %d, its own key got %d", id, got, want)
		}
	}
}

// impCredential is a way a user's credential is presented, for the matrices
// below: a session cookie, a user's key and an OAuth grant. send presents it with
// the header naming agent ("" sends none) at method path with body.
type impCredential struct {
	name string
	send func(t *testing.T, agent, method, path string, body []byte) reply
	// breakIt makes the credential itself invalid behind the Worker's back.
	breakIt func(t *testing.T)
	// id is the user the credential speaks for.
	user string
}

// impCredentials seeds one credential of each kind for the user, and returns them.
// The grant is the first-party login's, and holds the agent scopes; the key and
// the session hold the agent scopes too, so only the agent decides what a request
// reaches.
func impCredentials(t *testing.T, holder oauthHolder) []impCredential {
	t.Helper()

	family := "d8d0"
	// The key holds both agent scopes, as the agents the matrix names do, so a
	// refusal of a create is the agent's state and never a missing scope.
	key := sbSeedKey(t, idN(family, 1), holder.userID, "", sbAgentScope)
	grant := grantToken(t, firstPartyClient(t), holder.session, grantScopesAsked)

	asBearer := func(token string) func(*testing.T, string, string, string, []byte) reply {
		return func(t *testing.T, agent, method, path string, body []byte) reply {
			t.Helper()

			req := request{method: method, path: path, body: body, bearer: token}
			if agent != "" {
				req.headers = map[string]string{impHeader: agent}
			}

			return send(t, req)
		}
	}

	return []impCredential{
		{
			name: "a session", user: holder.userID,
			send: func(t *testing.T, agent, method, path string, body []byte) reply {
				t.Helper()

				req := request{method: method, path: path, body: body, token: holder.session}
				if agent != "" {
					req.headers = map[string]string{impHeader: agent}
				}

				return impSend(t, req)
			},
			breakIt: func(t *testing.T) {
				t.Helper()
				seed(t, "UPDATE secrets SET revoked_at = strftime('%s','now') - 1 WHERE id = ?", idOfToken(t, holder.session))
			},
		},
		{
			name: "a user's key", user: holder.userID, send: asBearer(key),
			breakIt: func(t *testing.T) {
				t.Helper()
				seed(t, "UPDATE secrets SET revoked_at = strftime('%s','now') - 1 WHERE id = ?", idN(family, 1))
			},
		},
		{
			name: "an OAuth grant", user: holder.userID, send: asBearer(grant),
			breakIt: func(t *testing.T) {
				t.Helper()
				seed(t, "UPDATE secrets SET revoked_at = strftime('%s','now') - 1 WHERE id = ?", idOfToken(t, grant))
			},
		},
	}
}

// impAgentStates are the ways an agent stops being one to act as, behind the
// Worker's back, and the SQL that does it to the agent {AGENT} (in the sandbox
// {SANDBOX}, when it has one). Every one is the same opaque 401 as an agent that
// never existed.
func impAgentStates() []struct{ name, sql string } {
	return []struct{ name, sql string }{
		{"revoked", "UPDATE agents SET revoked_at = strftime('%s','now') - 1 WHERE id = '{AGENT}'"},
		{"revoked at this second", "UPDATE agents SET revoked_at = strftime('%s','now') WHERE id = '{AGENT}'"},
		// A revocation scheduled for later is a revocation: any value revokes
		// (migrations/0001_schema.sql), and the statement tests IS NULL.
		{"revoked in the future", "UPDATE agents SET revoked_at = strftime('%s','now') + 3600 WHERE id = '{AGENT}'"},
		{"revoked long ago", "UPDATE agents SET revoked_at = 1 WHERE id = '{AGENT}'"},
		{"handed to another user", "UPDATE agents SET user_id = '" + idN("00b0", 1) + "' WHERE id = '{AGENT}'"},
	}
}

// impSandboxStates are the ways a sandboxed agent's sandbox stops standing.
func impSandboxStates() []struct{ name, sql string } {
	return []struct{ name, sql string }{
		{"expired a second ago", "UPDATE orgs SET expires_at = strftime('%s','now') - 1 WHERE id = '{SANDBOX}'"},
		{"expires exactly now", "UPDATE orgs SET expires_at = strftime('%s','now') WHERE id = '{SANDBOX}'"},
		{"deleted with its agents", "DELETE FROM orgs WHERE id = '{SANDBOX}'"},
	}
}

// impRoutes are the requests an acting credential makes, each with the status it
// gets while the agent is good. A create carries a sandbox-less body, so it lands
// where the agent is. The body names no key: impSend adds a real one, as an acting
// session (which send does not seal for, having no bearer) must send one too.
func impRoutes() []struct {
	name, method, path string
	body               []byte
	status             int
} {
	return []struct {
		name, method, path string
		body               []byte
		status             int
	}{
		{"list", http.MethodGet, pathAgent, nil, http.StatusOK},
		{"create", http.MethodPost, pathAgent, []byte(`{"name":"made while acting"}`), http.StatusCreated},
	}
}

// TestImpersonationOfAnAgentThatStoppedBeingGood is the interleaving matrix:
// for every credential, every route an agent may make and every way the agent can
// stop being good (and the sandbox too, for an agent of one), the request that
// worked a moment ago is the one 401, the credential still works as the user, a
// create writes nothing, and nothing leaks which of the states it was. Each case
// is a fresh world, as they destroy rows.
//
//nolint:paralleltest // shares one database
func TestImpersonationOfAnAgentThatStoppedBeingGood(t *testing.T) {
	type breakage struct {
		name, sql string
		sandboxed bool
		// cascades is whether the break deletes the agents of the sandbox with it
		// (the agents' key to their sandbox is ON DELETE CASCADE), so the agent the
		// create made while the agent was good is gone too and not a survivor.
		cascades bool
	}

	breaks := make([]breakage, 0, 2*len(impAgentStates())+len(impSandboxStates()))

	for _, state := range impAgentStates() {
		breaks = append(breaks,
			breakage{state.name, state.sql, false, false}, breakage{state.name + ", in a sandbox", state.sql, true, false})
	}

	for _, state := range impSandboxStates() {
		breaks = append(breaks, breakage{"sandbox " + state.name, state.sql, true, strings.HasPrefix(state.sql, "DELETE")})
	}

	for _, which := range []int{0, 1, 2} {
		for _, state := range breaks {
			for _, route := range impRoutes() {
				name := state.name + " / " + route.name
				t.Run(name+"/"+[]string{"session", "key", "grant"}[which], func(t *testing.T) {
					holder := newOAuthHolder(t)
					credential := impCredentials(t, holder)[which]

					sandbox, agent := idN("d9d0", 1), idN("d9d0", 2)

					inSandbox := ""
					if state.sandboxed {
						sbSeedSandbox(t, sandbox, holder.userID, 3600)

						inSandbox = sandbox
					}

					seedUser(t, idUserB, roleMember)
					other := idN("00b0", 1)
					seedUser(t, other, roleMember)
					sbSeedAgent(t, agent, holder.userID, "acting", inSandbox)

					sql := strings.NewReplacer("{AGENT}", agent, "{SANDBOX}", sandbox).Replace(state.sql)

					before := count(t, "agents")
					credential.send(t, agent, route.method, route.path, route.body).
						expect(t, "while the agent is good", route.status, "")

					expectCount(t, "agents", increment(before, route.method == http.MethodPost))

					seedAll(t, sqlStmt(sql))

					afterGood := count(t, "agents")
					got := credential.send(t, agent, route.method, route.path, route.body)
					got.expect(t, "after "+state.name, http.StatusUnauthorized, "unauthenticated")

					if got.body != bndErrUnauth {
						t.Errorf("body = %q, want the opaque %q", got.body, bndErrUnauth)
					}

					// Nothing the refused request did is added to what was there.
					expectCount(t, "agents", afterGood)

					// The agent made while the acting agent was good survives the break,
					// unless the break deleted the sandbox and the agents in it with it.
					survivors := route.method == http.MethodPost && !state.cascades
					expectCount(t, "agents WHERE name = 'made while acting'", increment("0", survivors))

					// The credential is unharmed and is still the user's.
					credential.send(t, "", http.MethodGet, pathAgent, nil).
						expect(t, "the credential without the header", http.StatusOK, "")
				})
			}
		}
	}
}

// increment is n plus one when add is set, as text.
func increment(n string, add bool) string {
	if !add {
		return n
	}

	value, err := strconv.Atoi(n)
	if err != nil {
		return n
	}

	return strconv.Itoa(value + 1)
}

// TestImpersonationJudgesTheCredentialFirst: a credential that is no longer
// valid is refused as itself, whatever agent it names, so the header cannot be
// used to find out which agents exist from a dead credential: the answer for a
// real agent and for an unknown one is the same bytes.
//
//nolint:paralleltest // shares one database
func TestImpersonationJudgesTheCredentialFirst(t *testing.T) {
	for which := range 3 {
		t.Run([]string{"session", "key", "grant"}[which], func(t *testing.T) {
			holder := newOAuthHolder(t)
			credential := impCredentials(t, holder)[which]

			agent := idN("dad0", 1)
			sbSeedAgent(t, agent, holder.userID, "real", "")

			credential.breakIt(t)

			named := credential.send(t, agent, http.MethodGet, pathAgent, nil)
			unknown := credential.send(t, idMissing, http.MethodGet, pathAgent, nil)
			plain := credential.send(t, "", http.MethodGet, pathAgent, nil)

			named.expect(t, "a real agent from a dead credential", http.StatusUnauthorized, "unauthenticated")

			if named.body != unknown.body || named.body != plain.body {
				t.Errorf("bodies differ: real %q, unknown %q, no header %q", named.body, unknown.body, plain.body)
			}
		})
	}
}

// TestImpersonationAcrossUsers: a credential names only its own user's agents,
// whichever way the users are mixed, and revoking one user changes nothing for
// the other. A user's agent is not reachable by another user's session, key or
// grant, by id, and the same agent is reachable by its own user's.
//
//nolint:paralleltest // shares one database
func TestImpersonationAcrossUsers(t *testing.T) {
	holder := newOAuthHolder(t)
	mine := impCredentials(t, holder)

	other, otherSession := secondUser(t)
	theirKey := sbSeedKey(t, idN("dbd0", 1), other, "", impKeyScope)

	mineAgent, theirAgent := idN("dbd0", 2), idN("dbd0", 3)
	sbSeedAgent(t, mineAgent, holder.userID, "mine", "")
	sbSeedAgent(t, theirAgent, other, "theirs", "")

	// Each user acts as their own agent.
	for _, credential := range mine {
		credential.send(t, mineAgent, http.MethodGet, pathAgent, nil).
			expect(t, credential.name+" as its own agent", http.StatusOK, "")
	}

	send := func(token, bearer, agent string) reply {
		return send(t, request{path: pathAgent, token: token, bearer: bearer, headers: map[string]string{impHeader: agent}})
	}

	send(otherSession, "", theirAgent).expect(t, "the other user's session as their agent", http.StatusOK, "")
	send("", theirKey, theirAgent).expect(t, "the other user's key as their agent", http.StatusOK, "")

	// Neither user can name the other's agent, from any credential.
	for _, credential := range mine {
		credential.send(t, theirAgent, http.MethodGet, pathAgent, nil).
			expect(t, credential.name+" naming the other user's agent", http.StatusUnauthorized, "unauthenticated")
	}

	send(otherSession, "", mineAgent).expect(t, "the other user's session naming mine", http.StatusUnauthorized, "unauthenticated")
	send("", theirKey, mineAgent).expect(t, "the other user's key naming mine", http.StatusUnauthorized, "unauthenticated")

	// Revoking the other user ends their credentials and their agents' use, and
	// leaves mine as they were.
	seed(t, "UPDATE users SET revoked_at = strftime('%s','now') - 1 WHERE id = ?", other)
	seed(t, "UPDATE agents SET revoked_at = strftime('%s','now') - 1 WHERE id = ?", theirAgent)

	send(otherSession, "", theirAgent).expect(t, "a revoked user's session", http.StatusUnauthorized, "unauthenticated")
	send("", theirKey, theirAgent).expect(t, "a revoked user's key", http.StatusUnauthorized, "unauthenticated")

	for _, credential := range mine {
		credential.send(t, mineAgent, http.MethodGet, pathAgent, nil).
			expect(t, credential.name+" after the other user was revoked", http.StatusOK, "")
	}
}

// TestRevokedAgentKeyAndItsImpersonationAreBothDead: revoking an agent ends its
// own key and the ability to act as it, in either order, and does not touch its
// sibling's, whichever of them is named.
//
//nolint:paralleltest // shares one database
func TestRevokedAgentKeyAndItsImpersonationAreBothDead(t *testing.T) {
	holder := newOAuthHolder(t)
	credential := impCredentials(t, holder)[1]

	doomed, sibling := idN("dcd0", 1), idN("dcd0", 2)
	sbSeedAgent(t, doomed, holder.userID, "doomed", "")
	sbSeedAgent(t, sibling, holder.userID, "sibling", "")

	doomedKey := sbSeedKey(t, idN("dcd0", 3), holder.userID, doomed, impKeyScope)
	siblingKey := sbSeedKey(t, idN("dcd0", 4), holder.userID, sibling, impKeyScope)

	for _, named := range []string{doomed, sibling} {
		credential.send(t, named, http.MethodGet, pathAgent, nil).expect(t, "before", http.StatusOK, "")
	}

	sbAs(t, doomedKey, http.MethodGet, pathAgent, nil).expect(t, "the agent's own key before", http.StatusOK, "")

	seed(t, "UPDATE agents SET revoked_at = strftime('%s','now') - 1 WHERE id = ?", doomed)

	sbAs(t, doomedKey, http.MethodGet, pathAgent, nil).expect(t, "the revoked agent's own key", http.StatusUnauthorized, "unauthenticated")
	credential.send(t, doomed, http.MethodGet, pathAgent, nil).expect(t, "acting as the revoked agent", http.StatusUnauthorized, "unauthenticated")

	// The sibling is unaffected, whichever way it is reached.
	sbAs(t, siblingKey, http.MethodGet, pathAgent, nil).expect(t, "the sibling's own key", http.StatusOK, "")
	credential.send(t, sibling, http.MethodGet, pathAgent, nil).expect(t, "acting as the sibling", http.StatusOK, "")
}

// TestImpersonatedRequestStopsWithItsCredential: ending the credential ends what it
// named. Logging out with the header revokes only the presented credential, after
// which neither it nor the header works, and the agent's own key and the user's
// other credentials are untouched.
//
//nolint:paralleltest // shares one database
func TestImpersonatedRequestStopsWithItsCredential(t *testing.T) {
	holder := newOAuthHolder(t)
	credentials := impCredentials(t, holder)
	key := credentials[1]

	agent := idN("ddd0", 1)
	sbSeedAgent(t, agent, holder.userID, "acting", "")
	agentKey := sbSeedKey(t, idN("ddd0", 2), holder.userID, agent, impKeyScope)

	// Log out while acting as the agent: it ends the presented key and nothing else.
	key.send(t, agent, http.MethodPost, pathLogout, nil).expect(t, "logout while acting", http.StatusNoContent, "")

	key.send(t, agent, http.MethodGet, pathAgent, nil).expect(t, "the ended key, acting", http.StatusUnauthorized, "unauthenticated")
	key.send(t, "", http.MethodGet, pathAgent, nil).expect(t, "the ended key, not acting", http.StatusUnauthorized, "unauthenticated")

	sbAs(t, agentKey, http.MethodGet, pathAgent, nil).expect(t, "the agent's own key", http.StatusOK, "")
	credentials[0].send(t, agent, http.MethodGet, pathAgent, nil).expect(t, "the user's session, acting", http.StatusOK, "")
}

// TestImpersonationHeaderShapes: every shape of a header that is not exactly one
// id of an agent of the user is refused, over the real transport. The values are
// ones an attacker would send to confuse a parser, a proxy or the database.
//
// Leading and trailing whitespace is not among them: an HTTP client (and a
// proxy) trims it from a header value before it is sent, so the Worker sees the
// clean id and serves it, which is right. The parser's refusal of such a value
// is tested at the boundary (auth's TestImpersonationRefusals), where it can be
// built.
//
//nolint:paralleltest // shares one database
func TestImpersonationHeaderShapes(t *testing.T) {
	holder := newOAuthHolder(t)
	key := sbSeedKey(t, idN("ded0", 1), holder.userID, "", impKeyScope)

	agent := idN("ded0", 2)
	sbSeedAgent(t, agent, holder.userID, "acting", "")

	shapes := map[string]string{
		"a trailing comma":            agent + ",",
		"a leading comma":             "," + agent,
		"upper case":                  strings.ToUpper(agent),
		"mixed case":                  agent[:20] + strings.ToUpper(agent[20:]),
		"without the dashes":          strings.ReplaceAll(agent, "-", ""),
		"braced":                      "{" + agent + "}",
		"urn prefixed":                "urn:uuid:" + agent,
		"quoted":                      `"` + agent + `"`,
		"a SQL tautology":             "' OR '1'='1",
		"a SQL comment":               agent + "'--",
		"a wildcard":                  "%",
		"a star":                      "*",
		"a very long value":           strings.Repeat("a", 4000),
		"an id then junk":             agent + "x",
		"an id missing a character":   agent[:len(agent)-1],
		"a nil id":                    "00000000-0000-0000-0000-000000000000",
		"a non-ASCII digit":           agent[:len(agent)-1] + "\u0663",
		"an agent of the same prefix": agent[:len(agent)-2] + "ff",
	}

	for name, value := range shapes {
		got := send(t, request{path: pathAgent, bearer: key, headers: map[string]string{impHeader: value}})
		if got.status != http.StatusUnauthorized && got.status != http.StatusBadRequest {
			t.Errorf("%s: status = %d %s, want a refusal", name, got.status, got.body)
		}

		if got.status == http.StatusOK || strings.Contains(got.body, `"agents"`) {
			t.Errorf("%s: the request was served: %s", name, got.body)
		}
	}

	// The control: exactly the id works, and the header name is case-insensitive.
	send(t, request{path: pathAgent, bearer: key, headers: map[string]string{impHeader: agent}}).
		expect(t, "the exact id", http.StatusOK, "")
	send(t, request{path: pathAgent, bearer: key, headers: map[string]string{strings.ToLower(impHeader): agent}}).
		expect(t, "the header name in lower case", http.StatusOK, "")
}
