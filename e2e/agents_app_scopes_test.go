//go:build e2e

//nolint:goconst,lll,funlen,cyclop // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// agents_app_scopes_test.go drives the app scopes of /api/agent against the real
// Worker (docs/agents_design.md): an agent has scopes and appScopes, two lists
// that are never merged; appScopes is empty unless a request names some; an
// agent that creates an agent may name only app scopes it holds, judged in the
// write by the real SQLite (json_each over the creating agent's own row), and not
// by a read before it, so an agent narrowed while the request is in flight cannot
// make a wider one; a PATCH replaces the list; and an OAuth consent that creates an
// agent gives it the list the user chose and never edits one it attaches.
//
// The unit tests fake the store and the host's SQLite tests run the SQL on a
// database of their own: what only the real build and D1's driver can show is
// here, in particular the NOT NULL failure of agents.app_scopes that names the app
// scopes under D1's own wording, and the interleaving of a narrowing with a create.

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	asCodeInvalid  = "invalid_app_scopes"
	asCodeExceeded = "app_scopes_exceeded"

	asAgentFam = "0f91"
	asKeyFam   = "0f92"

	// asCreator is the scope list of the creating agent's key and of the agent.
	asCreator = `["agent:read","agent:create"]`
)

// asSameScopes reports whether two JSON arrays of names hold the same names. An
// app scope list is a set: its order carries no meaning, so no test pins one.
func asSameScopes(t *testing.T, got, want string) bool {
	t.Helper()

	var have, expected []string

	err := json.Unmarshal([]byte(got), &have)
	if err != nil {
		t.Fatalf("%q is not a JSON array of names: %v", got, err)
	}

	err = json.Unmarshal([]byte(want), &expected)
	if err != nil {
		t.Fatalf("test bug: %q is not a JSON array of names: %v", want, err)
	}

	slices.Sort(have)
	slices.Sort(expected)

	return slices.Equal(have, expected)
}

// asAppScopesInDB is the stored app_scopes text of an agent.
func asAppScopesInDB(t *testing.T, id string) string {
	t.Helper()

	return scalar(t, "SELECT app_scopes FROM agents WHERE id = ?", id)
}

// asSeedCreator inserts an agent of owner that holds appScopes (JSON text) and the
// authsu scopes to create agents, with a key of its own, and returns the agent's
// id and its key's token.
func asSeedCreator(t *testing.T, n int, owner, appScopes string) (string, string) {
	t.Helper()

	id := idN(asAgentFam, n)

	seed(t, "INSERT INTO agents (id, user_id, name, scopes, app_scopes, created_at) "+
		"VALUES (?, ?, 'creator', ?, ?, strftime('%s','now'))", id, owner, asCreator, appScopes)

	return id, sbSeedKey(t, idN(asKeyFam, n), owner, id, asCreator)
}

// asBody is a create body for an agent named "child" with appScopes raw JSON ("" to
// leave the member out).
func asBody(appScopes string) []byte {
	if appScopes == "" {
		return []byte(`{"name":"child"}`)
	}

	return []byte(`{"name":"child","appScopes":` + appScopes + `}`)
}

// TestAgentAppScopesOfAUserCreate: a user's create writes exactly the list named
// (none when absent, null or empty), shows it as its own array beside the
// untouched authsu list, and a list that is not one is refused whole before
// anything is written, in every way the parser refuses.
//
//nolint:paralleltest // shares one database
func TestAgentAppScopesOfAUserCreate(t *testing.T) {
	world := agNewPair(t, roleMember)

	accepted := []struct{ name, raw, want string }{
		{"absent is none", "", "[]"},
		{"null is none", "null", "[]"},
		{"empty is none", "[]", "[]"},
		{"one", `["pages:read"]`, `["pages:read"]`},
		{"several", `["mcp:write","pages:read"]`, `["mcp:write","pages:read"]`},
		{"every scope", `["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`,
			`["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`},
	}

	for _, test := range accepted {
		got := post(t, pathAgent, asBody(test.raw), world.tokenB)
		got.expect(t, "create with "+test.name, http.StatusCreated, "")

		made := agDecode[agCreated](t, got)

		decode := agDecode[struct {
			Agent struct {
				AppScopes []string `json:"appScopes"`
			} `json:"agent"`
		}](t, got)

		if stored := asAppScopesInDB(t, made.Agent.ID); !asSameScopes(t, stored, test.want) {
			t.Errorf("%s: stored %s, want %s", test.name, stored, test.want)
		}

		if decode.Agent.AppScopes == nil || !asSameScopes(t, marshalNamesOf(decode.Agent.AppScopes), test.want) {
			t.Errorf("%s: shown %v, want %s", test.name, decode.Agent.AppScopes, test.want)
		}

		// Apart from the authsu list: the default bundle only, and the key's list too.
		if !agIsDefault(made.Agent.Scopes) || len(made.Key.Scopes) != 1 || made.Key.Scopes[0] != agBundleName {
			t.Errorf("%s: scopes %v and key %v, want only the default bundle", test.name, made.Agent.Scopes, made.Key.Scopes)
		}

		// The read, the list and a later read show the same.
		read := get(t, agItem(made.Agent.ID), world.tokenB)
		if !asSameScopes(t, asShownScopes(t, read.body), test.want) {
			t.Errorf("%s: read = %s", test.name, read.body)
		}

		del(t, agItem(made.Agent.ID), world.tokenB).expect(t, "revoke", http.StatusOK, "")
	}

	refused := []struct{ name, raw string }{
		{"an authsu scope", `["agent:read"]`},
		{"a bundle", `["default:agent"]`},
		{"an unknown name", `["pages:delete"]`},
		{"another case", `["Pages:read"]`},
		{"padded", `["pages:read "]`},
		{"a repeat", `["pages:read","pages:read"]`},
		{"a NUL", `["pages:read\u0000"]`},
		{"an OpenID word", `["openid"]`},
		{"an empty name", `[""]`},
		{"a string", `"pages:read"`},
		{"an object", `{}`},
		{"a number in the list", `[1]`},
		{"over the bound", `[` + strings.Repeat(`"pages:read",`, 16) + `"pages:read"]`},
	}

	before := count(t, tableAgents)

	for _, test := range refused {
		got := post(t, pathAgent, asBody(test.raw), world.tokenB)

		if got.status != http.StatusBadRequest {
			t.Errorf("%s: status = %d (%s), want 400", test.name, got.status, got.body)
		}
	}

	if after := count(t, tableAgents); after != before {
		t.Errorf("refused creates left agents: %s before, %s after", before, after)
	}

	expectNoOrphanSecrets(t)
}

// asShownScopes is the appScopes member of a response body that holds an agent, as
// a JSON array of names, or "" when the body has no such member.
func asShownScopes(t *testing.T, body string) string {
	t.Helper()

	var shape struct {
		AppScopes *[]string `json:"appScopes"`
	}

	err := json.Unmarshal([]byte(body), &shape)
	if err != nil || shape.AppScopes == nil {
		return ""
	}

	return marshalNamesOf(*shape.AppScopes)
}

// marshalNamesOf is the compact JSON array of names.
func marshalNamesOf(names []string) string {
	if len(names) == 0 {
		return "[]"
	}

	return `["` + strings.Join(names, `","`) + `"]`
}

// TestAgentAppScopesOfAnAgentCreate: an agent's key creates an agent only with app
// scopes within its own, judged by the real write: within is created with exactly
// that list, anything outside is a 403 under its own code and writes nothing (no
// agent, no key, no secret), and the authsu scopes are still copied from the
// creating agent.
//
//nolint:paralleltest // shares one database
func TestAgentAppScopesOfAnAgentCreate(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	tests := []struct {
		name, holds, asked, want string
		allowed                  bool
	}{
		{"none asked of an agent with none", `[]`, "", `[]`, true},
		{"none asked of an agent with some", `["pages:read"]`, "", `[]`, true},
		{"the same", `["pages:read"]`, `["pages:read"]`, `["pages:read"]`, true},
		{"a subset in another order", `["pages:read","mcp:read","mcp:write"]`, `["mcp:write","pages:read"]`, `["mcp:write","pages:read"]`, true},
		{"one asked of an agent with none", `[]`, `["pages:read"]`, "", false},
		{"one it holds and one it does not", `["pages:read"]`, `["pages:read","pages:write"]`, "", false},
		{"everything of an agent with all but one", `["pages:read","pages:write","pages:share","mcp:read"]`,
			`["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`, "", false},
	}

	for i, test := range tests {
		creator, key := asSeedCreator(t, i+1, owner, test.holds)

		agentsBefore, keysBefore := count(t, tableAgents), count(t, tableKeys)

		got := sbAs(t, key, http.MethodPost, pathAgent, asBody(test.asked))

		if !test.allowed {
			got.expect(t, test.name, http.StatusForbidden, asCodeExceeded)

			if count(t, tableAgents) != agentsBefore || count(t, tableKeys) != keysBefore {
				t.Errorf("%s: a refused create wrote an agent or a key", test.name)
			}

			expectNoOrphanSecrets(t)

			continue
		}

		got.expect(t, test.name, http.StatusCreated, "")

		made := agDecode[agCreated](t, got)

		if stored := asAppScopesInDB(t, made.Agent.ID); !asSameScopes(t, stored, test.want) {
			t.Errorf("%s: stored %s, want %s", test.name, stored, test.want)
		}

		// The authsu list is the creator's copy, whatever the app list says.
		if stored := scalar(t, "SELECT scopes FROM agents WHERE id = ?", made.Agent.ID); stored != asCreator {
			t.Errorf("%s: stored scopes %s, want the creator's %s", test.name, stored, asCreator)
		}

		// The creating agent is untouched.
		if held := asAppScopesInDB(t, creator); !asSameScopes(t, held, test.holds) {
			t.Errorf("%s: the creator's list became %s", test.name, held)
		}
	}
}

// TestAgentAppScopesNarrowedWhileCreating is the interleaving: an agent creates
// an agent while its user narrows it, over and over, concurrently. The agent
// that is created holds app scopes within the creating agent's list as the write
// found it, which is never a list the narrowing had already taken away: a create
// that read the list first and wrote after (a check and then a set) would sometimes
// leave a child wider than a creator that was by then narrowed. Whatever the order,
// the child's list is within the list the creator held at the moment of the write,
// and after the narrowing is final no further create is allowed.
//
//nolint:paralleltest // shares one database
func TestAgentAppScopesNarrowedWhileCreating(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	_, key := asSeedCreator(t, 1, owner, `["pages:read","pages:write"]`)
	creator := idN(asAgentFam, 1)

	const attempts = 12

	replies := agRelease(attempts+1, func(i int) reply {
		if i == attempts {
			return patch(t, agItem(creator), []byte(`{"appScopes":["pages:write"]}`), world.tokenB)
		}

		return sbAs(t, key, http.MethodPost, pathAgent, asBody(`["pages:read"]`))
	})

	agNo5xx(t, "creates racing a narrowing", replies)

	if replies[attempts].status != http.StatusOK {
		t.Fatalf("the narrowing = %d %s", replies[attempts].status, replies[attempts].body)
	}

	created := 0

	for _, got := range replies[:attempts] {
		switch got.status {
		case http.StatusCreated:
			created++
		case http.StatusForbidden:
			if got.errorCode() != asCodeExceeded {
				t.Errorf("a refused create = %s, want %s", got.body, asCodeExceeded)
			}
		default:
			t.Errorf("a create = %d %s, want 201 or 403", got.status, got.body)
		}
	}

	// Every agent that exists holds pages:read, which the creator held when each was
	// written; every one that was refused left nothing. No child is half-made.
	expectCount(t, "agents WHERE id <> ? AND app_scopes = ?", strconv.Itoa(created), creator, `["pages:read"]`)
	expectCount(t, "agents WHERE id <> ?", strconv.Itoa(created), creator)
	expectCount(t, "api_keys WHERE agent_id <> ?", strconv.Itoa(created), creator)
	expectNoOrphanSecrets(t)

	// After the narrowing every later create is refused.
	sbAs(t, key, http.MethodPost, pathAgent, asBody(`["pages:read"]`)).
		expect(t, "a create after the narrowing", http.StatusForbidden, asCodeExceeded)
	sbAs(t, key, http.MethodPost, pathAgent, asBody(`["pages:write"]`)).
		expect(t, "a create within what is left", http.StatusCreated, "")
}

// TestAgentAppScopesPatch: a PATCH replaces the list whole through the real
// UPDATE, an absent member leaves it, an empty list clears it, a bad list is
// refused with nothing written, and the authsu list is never touched.
//
//nolint:paralleltest // shares one database
func TestAgentAppScopesPatch(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	seedAgent(t, idAgentA, owner, "painter")

	item := agItem(idAgentA)

	steps := []struct {
		name, body, want string
		status           int
	}{
		{"set some", `{"appScopes":["pages:read","mcp:read"]}`, `["pages:read","mcp:read"]`, http.StatusOK},
		{"replace them", `{"appScopes":["mcp:write"]}`, `["mcp:write"]`, http.StatusOK},
		{"a rename leaves them", `{"name":"renamed"}`, `["mcp:write"]`, http.StatusOK},
		{"null leaves them", `{"name":"again","appScopes":null}`, `["mcp:write"]`, http.StatusOK},
		{"a bad list changes nothing, the rename with it", `{"name":"nope","appScopes":["agent:read"]}`, `["mcp:write"]`, http.StatusBadRequest},
		{"an unknown name", `{"appScopes":["pages:delete"]}`, `["mcp:write"]`, http.StatusBadRequest},
		{"a repeat", `{"appScopes":["mcp:write","mcp:write"]}`, `["mcp:write"]`, http.StatusBadRequest},
		{"an entry over the bound", `{"appScopes":[` + strings.Repeat(`"mcp:write",`, 16) + `"mcp:write"]}`, `["mcp:write"]`, http.StatusBadRequest},
		{"entries at the bound are repeats", `{"appScopes":[` + strings.Repeat(`"mcp:write",`, 15) + `"mcp:write"]}`, `["mcp:write"]`, http.StatusBadRequest},
		{"clear them", `{"appScopes":[]}`, `[]`, http.StatusOK},
		{"clearing again is a no-op", `{"appScopes":[]}`, `[]`, http.StatusOK},
		{"every scope", `{"appScopes":["pages:read","pages:write","pages:share","mcp:read","mcp:write"]}`,
			`["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`, http.StatusOK},
	}

	for _, step := range steps {
		got := patch(t, item, []byte(step.body), world.tokenB)

		if got.status != step.status {
			t.Errorf("%s: status = %d (%s), want %d", step.name, got.status, got.body, step.status)
		}

		if stored := asAppScopesInDB(t, idAgentA); !asSameScopes(t, stored, step.want) {
			t.Errorf("%s: stored %s, want %s", step.name, stored, step.want)
		}

		if step.status == http.StatusOK && !asSameScopes(t, asShownScopes(t, got.body), step.want) {
			t.Errorf("%s: response = %s, want appScopes %s", step.name, got.body, step.want)
		}
	}

	if scopes := scalar(t, "SELECT scopes FROM agents WHERE id = ?", idAgentA); scopes != `["default:agent"]` {
		t.Errorf("the authsu list became %s", scopes)
	}

	// A revoked agent is final, and another user's agent does not exist.
	del(t, item, world.tokenB).expect(t, "revoke", http.StatusOK, "")
	patch(t, item, []byte(`{"appScopes":["pages:read"]}`), world.tokenB).
		expect(t, "a revoked agent", http.StatusConflict, "agent_revoked")

	if stored := asAppScopesInDB(t, idAgentA); !asSameScopes(t, stored, `["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`) {
		t.Errorf("a revoked agent's list changed to %s", stored)
	}

	patch(t, item, []byte(`{"appScopes":["pages:read"]}`), world.tokenA).
		expect(t, "another user's agent", http.StatusNotFound, "agent_not_found")
}

// TestAgentAppScopesConsent: an OAuth consent that creates an agent gives it the
// app scopes the user chose and none when they chose none; appScopes beside an
// existing agent's id is refused; and an agent the consent attaches keeps the list
// it had.
//
//nolint:paralleltest // shares one database
func TestAgentAppScopesConsent(t *testing.T) {
	holder := newOAuthHolder(t)

	chosen := func(members map[string]any) map[string]any {
		agent := map[string]any{memberName: "chosen"}
		maps.Copy(agent, members)

		return map[string]any{memberNew: agent}
	}

	tests := []struct {
		name  string
		agent map[string]any
		want  string
	}{
		{"none chosen", chosen(nil), "[]"},
		{"null", chosen(map[string]any{"appScopes": nil}), "[]"},
		{"empty", chosen(map[string]any{"appScopes": []string{}}), "[]"},
		{"some", chosen(map[string]any{"appScopes": []string{"mcp:write", "pages:read"}}), `["mcp:write","pages:read"]`},
		{"every scope", chosen(map[string]any{"appScopes": []string{"pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write"}}),
			`["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`},
	}

	for _, test := range tests {
		_, pending := oaPending(t)

		consent(t, holder.session, pending, true, test.agent).expect(t, test.name, http.StatusOK, "")

		if stored := scalar(t, "SELECT app_scopes FROM agents WHERE name = 'chosen' ORDER BY rowid DESC LIMIT 1"); !asSameScopes(t, stored, test.want) {
			t.Errorf("%s: stored %s, want %s", test.name, stored, test.want)
		}

		seed(t, "UPDATE agents SET name = 'done' WHERE name = 'chosen'")
	}

	// An existing agent keeps its list, and appScopes beside its id is refused.
	seedAgent(t, idAgentA, holder.userID, "mine")
	seed(t, "UPDATE agents SET app_scopes = '[\"pages:write\"]' WHERE id = ?", idAgentA)

	_, pending := oaPending(t)
	grants := count(t, tableOAuthGrants)

	for _, body := range []string{
		`{"request":"` + pending + `","approve":true,"agent":{"id":"` + idAgentA + `","appScopes":["pages:read"]}}`,
		`{"request":"` + pending + `","approve":true,"agent":{"id":"` + idAgentA + `","appScopes":[]}}`,
		`{"request":"` + pending + `","approve":true,"agent":{"appScopes":["pages:read"]}}`,
	} {
		post(t, pathOAuthConsent, []byte(body), holder.session).expect(t, body, http.StatusBadRequest, codeInvalidConsent)
	}

	if count(t, tableOAuthGrants) != grants {
		t.Error("a refused consent wrote a grant")
	}

	consent(t, holder.session, pending, true, agentChoiceID(idAgentA)).expect(t, "attach", http.StatusOK, "")

	if stored := asAppScopesInDB(t, idAgentA); stored != `["pages:write"]` {
		t.Errorf("an attached agent's list became %s", stored)
	}

	// A bad list is the parser's, and writes nothing.
	_, bad := oaPending(t)
	post(t, pathOAuthConsent, []byte(`{"request":"`+bad+`","approve":true,"agent":{"new":{"name":"x","appScopes":["agent:read"]}}}`), holder.session).
		expect(t, "an authsu scope as an app scope", http.StatusBadRequest, asCodeInvalid)
}

// TestAgentAppScopesBoundIntrospection: what a resource server is told a token may
// do at the app is the token's scope limited to the app scopes the agent that holds
// the grant has now. The grant is approved for both MCP scopes and the agent is
// given one of them at consent, so introspection reports that one; the user's
// PATCH of the agent's appScopes, through the real route, is seen by the very next
// introspection of the same token, narrowing and widening alike, and an agent with
// none leaves the token active with no scope member. The token itself is never
// rewritten.
//
//nolint:paralleltest // shares one database
func TestAgentAppScopesBoundIntrospection(t *testing.T) {
	holder := newOAuthHolder(t)

	// Approved for mcp:read and mcp:write, by an agent that holds mcp:read alone.
	issued := oaIssue(t, holder.session, newAgentChoiceWithApp("bounded", []string{"mcp:read"}))
	agent := scalar(t, "SELECT agent_id FROM oauth_grants_v3 WHERE id = ?", issued.grant)

	if issued.tokens.Scope != oauthScopes {
		t.Fatalf("the token carries %q, want the grant's %q", issued.tokens.Scope, oauthScopes)
	}

	stored := scalar(t, "SELECT scope FROM oauth_access_tokens_v3 WHERE grant_id = ?", issued.grant)

	steps := []struct {
		name  string
		patch string // the PATCH body, "" for none
		scope string // the agent's authsu scopes written to its row (no route changes them), "" for none
		want  string // the introspected scope, "" for none
	}{
		{"as consent left it", "", "", "mcp:read"},
		{"widened to both", `{"appScopes":["mcp:read","mcp:write"]}`, "", "mcp:read mcp:write"},
		{"narrowed to the other", `{"appScopes":["mcp:write"]}`, "", "mcp:write"},
		{"scopes that the grant did not approve add nothing", `{"appScopes":["pages:read","mcp:write"]}`, "", "mcp:write"},
		{"the authsu scopes are not the app's", "", `["agent:read"]`, "mcp:write"},
		{"narrowed to none", `{"appScopes":[]}`, "", ""},
		{"widened again", `{"appScopes":["mcp:read"]}`, "", "mcp:read"},
	}

	for _, step := range steps {
		if step.patch != "" {
			patch(t, agItem(agent), []byte(step.patch), holder.session).expect(t, step.name, http.StatusOK, "")
		}

		if step.scope != "" {
			seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", step.scope, agent)
		}

		got, body := introspect(t, issued.tokens.AccessToken)

		if !got.Active || got.Scope != step.want || got.Act.Sub != agent {
			t.Errorf("%s: introspection = %s, want active with scope %q for agent %s", step.name, body, step.want, agent)
		}

		if step.want == "" && strings.Contains(body, `"scope"`) {
			t.Errorf("%s: an empty effective scope is reported as %s, want the member omitted", step.name, body)
		}
	}

	if after := scalar(t, "SELECT scope FROM oauth_access_tokens_v3 WHERE grant_id = ?", issued.grant); after != stored {
		t.Errorf("the token's stored scope changed from %q to %q: the bound is read, never written", stored, after)
	}
}
