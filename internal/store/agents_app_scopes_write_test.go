//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package store_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the writes that carry app scopes against a real SQLite: the
// agent-created-agent bound (a list must be within the creating agent's own, judged
// in the write), the replacement a PATCH makes, and the initial list of an agent
// that consent creates. The fake the rest of the package uses can only pin the
// text of the statements; whether the condition does what it says, and whether a
// creator narrowed between the request being verified and the write is held to
// the narrowed list, is only something a real database can answer.

// Ids of the agents these tests add to the seeded world (seedWorld gives the
// account sqOwner and its agent grantAgent).
const (
	appCreator  = grantAgent
	appChild    = "01900000-0000-7000-8000-00000000cc01"
	appChildKey = "01900000-0000-7000-8000-00000000cc02"
)

// setCreatorAppScopes writes the stored app_scopes text of the creating agent.
func (d testDB) setCreatorAppScopes(text string) {
	d.t.Helper()

	d.must("UPDATE agents SET app_scopes = ? WHERE id = ?", text, appCreator)
}

// createdBy runs the create of an agent by the creating agent through the real
// store, with the app scopes named, and returns what the write said.
func (d testDB) createdBy(t *testing.T, appScopes ...string) (store.CreatedAgent, error) {
	t.Helper()

	stored, err := d.store().CreateAgent(t.Context(), d.byAgent(t, appScopes...))
	if err != nil {
		return stored, fmt.Errorf("create: %w", err)
	}

	return stored, nil
}

// byAgent is an agent's create of a child with the app scopes named: the
// creating agent is both the source of the scopes and the bound of the app scopes.
func (d testDB) byAgent(t *testing.T, appScopes ...string) store.NewAgent {
	t.Helper()

	return store.NewAgent{
		ID: appChild, Owner: sqOwner, Name: mustAgentName(t, "child"), Scopes: "[]", KeyScope: `["agent:read"]`,
		CreatedBy: appCreator, AppScopes: appScopesNamed(appScopes...), AppScopesBoundBy: appCreator,
		MaxActive: 25, KeyID: appChildKey, KeyHash: hashOf(92), KeyExpiresAt: farFuture, CreatedAt: now,
	}
}

// childRows is how many agents, keys and secrets the child's create left: all
// or nothing.
func (d testDB) childRows() (int, int, int) {
	d.t.Helper()

	return d.count("SELECT count(*) FROM agents WHERE id = ?", appChild),
		d.count("SELECT count(*) FROM api_keys WHERE id = ?", appChildKey),
		d.count("SELECT count(*) FROM secrets WHERE id = ?", appChildKey)
}

// childAppScopes is the app_scopes text of the child, or "" when there is none.
func (d testDB) childAppScopes() string {
	d.t.Helper()

	var text string

	err := d.db.QueryRowContext(d.t.Context(), "SELECT app_scopes FROM agents WHERE id = ?", appChild).Scan(&text)
	if err != nil {
		return ""
	}

	return text
}

// TestAgentCreateAppScopesAreBoundedInTheWrite is the rule, for every relation of
// the asked list to the creating agent's stored one: within it (equal, strict,
// empty, in any order) the child is created with exactly the list asked for, and
// not within it nothing is written, under the refusal that names the app scopes,
// whatever else the batch would have written (the child, its secret and its key).
func TestAgentCreateAppScopesAreBoundedInTheWrite(t *testing.T) {
	t.Parallel()

	const all = `["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`

	tests := []struct {
		name    string
		creator string
		asked   []string
		allowed bool
	}{
		{"none asked of an agent with none", `[]`, nil, true},
		{"none asked of an agent with some", `["pages:read"]`, nil, true},
		{"one asked of an agent with none", `[]`, []string{"pages:read"}, false},
		{"one asked of an agent with that one", `["pages:read"]`, []string{"pages:read"}, true},
		{"one asked of an agent with another", `["pages:write"]`, []string{"pages:read"}, false},
		{"a strict subset", `["pages:read","pages:write","mcp:read"]`, []string{"pages:write"}, true},
		{"equal sets in another order", `["pages:read","mcp:read"]`, []string{"mcp:read", "pages:read"}, true},
		{"one inside and one outside", `["pages:read"]`, []string{"pages:read", "pages:write"}, false},
		{"every scope of an agent with every scope", all,
			[]string{"pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write"}, true},
		{"every scope of an agent with all but one", `["pages:read","pages:write","pages:share","mcp:read"]`,
			[]string{"pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write"}, false},
		// A creator's stored list that Go would read as fewer names, or none, is
		// judged by the bytes the write reads, which is the strict reading.
		{"a creator list with a name the app does not own", `["pages:read","nope"]`, []string{"pages:read"}, true},
		{"a creator list with another case of the name", `["Pages:read"]`, []string{"pages:read"}, false},
		{"a creator list that repeats", `["pages:read","pages:read"]`, []string{"pages:read"}, true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.setCreatorAppScopes(test.creator)

			stored, err := db.createdBy(t, test.asked...)

			if !test.allowed {
				db.holdsRefused(err)

				return
			}

			db.holdsCreated(err, stored, appScopesNamed(test.asked...).JSON())
		})
	}
}

// holdsRefused holds that a create was refused as an app scopes refusal (a
// conflict) and left nothing: no agent, no key, no secret.
func (d testDB) holdsRefused(err error) {
	d.t.Helper()

	if !errors.Is(err, store.ErrAppScopesExceeded) || !errors.Is(err, store.ErrConflict) {
		d.t.Fatalf("error = %v, want ErrAppScopesExceeded (a conflict)", err)
	}

	if agents, keys, secrets := d.childRows(); agents+keys+secrets != 0 {
		d.t.Errorf("a refused create left %d agents, %d keys, %d secrets, want none", agents, keys, secrets)
	}
}

// holdsCreated holds that a create succeeded with exactly the list want (the
// stored text, and the one the write returned), and wrote the agent, its key and
// its secret once each.
func (d testDB) holdsCreated(err error, stored store.CreatedAgent, want string) {
	d.t.Helper()

	if err != nil {
		d.t.Fatalf("CreateAgent: %v", err)
	}

	if got := d.childAppScopes(); got != want || stored.AppScopes.JSON() != want {
		d.t.Errorf("stored app_scopes %q, returned %q, want %q", got, stored.AppScopes.JSON(), want)
	}

	if agents, keys, secrets := d.childRows(); agents != 1 || keys != 1 || secrets != 1 {
		d.t.Errorf("a create left %d agents, %d keys, %d secrets, want one each", agents, keys, secrets)
	}
}

// TestAgentCreateAppScopesAreTheRowsNotTheCallers: the bound is the creating
// agent's own row as the write reads it, and nothing the caller offers can change
// it. The creating agent narrowed, revoked, or someone else's all make the same
// create fail, and in no case does the child exist after.
func TestAgentCreateAppScopesAreTheRowsNotTheCallers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		setup func(db testDB)
		want  error
	}{
		{"the creating agent is as it was", func(testDB) {}, nil},
		{"narrowed to a list that still holds it", func(db testDB) {
			db.setCreatorAppScopes(`["pages:read","pages:write"]`)
		}, nil},
		{"narrowed to a list that no longer holds it", func(db testDB) {
			db.setCreatorAppScopes(`["pages:write"]`)
		}, store.ErrAppScopesExceeded},
		{"narrowed to none", func(db testDB) { db.setCreatorAppScopes(`[]`) }, store.ErrAppScopesExceeded},
		{"revoked: the guard and the insert both refuse", func(db testDB) {
			db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator)
		}, store.ErrAppScopesExceeded},
		{"the agent is not the owner's", func(db testDB) {
			db.must("UPDATE agents SET user_id = ? WHERE id = ?", sqOther, appCreator)
		}, store.ErrAppScopesExceeded},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.must("INSERT INTO users (id, user_handle, role, invitation_id, created_at, org_id) "+
				"VALUES (?, ?, 'member', ?, ?, ?)", sqOther, hashOf(77), sqInvitation, now.Unix(), sqOrg)
			db.setCreatorAppScopes(`["pages:read"]`)

			test.setup(db)

			_, err := db.createdBy(t, "pages:read")

			if test.want == nil {
				if err != nil {
					t.Fatalf("CreateAgent: %v", err)
				}

				return
			}

			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}

			if agents, keys, secrets := db.childRows(); agents+keys+secrets != 0 {
				t.Errorf("a refused create left %d agents, %d keys, %d secrets", agents, keys, secrets)
			}
		})
	}
}

// TestAgentCreateAppScopesNarrowedBetweenRequestAndWrite demonstrates that the
// rule is atomic with the write and not a read before it. The caller builds the
// create while the creating agent holds the wide list; the creating agent is then
// narrowed by another request at the one point where a check-then-write design
// would be blind, between the caller's last look and the batch; the batch is the
// one the caller built, and it is refused by the row as it stands when it runs.
// The same batch run before the narrowing is accepted, so it is the row and
// nothing in the batch that decides.
//
// The narrowing is made through the platform port, immediately before the batch's
// first statement, by a port that wraps the real one.
func TestAgentCreateAppScopesNarrowedBetweenRequestAndWrite(t *testing.T) {
	t.Parallel()

	const (
		wide   = `["pages:read","pages:write"]`
		narrow = `["pages:write"]`
	)

	tests := []struct {
		name    string
		narrows bool
		want    error
	}{
		{"nothing changes between the check and the write", false, nil},
		{"the creating agent is narrowed first", true, store.ErrAppScopesExceeded},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.setCreatorAppScopes(wide)

			// The caller's plan is made against the wide list.
			plan := db.byAgent(t, "pages:read")

			racing := store.New(func(ctx context.Context, statements ...store.Statement) ([]store.Result, error) {
				// The other request lands after the caller decided and before the
				// batch runs: the one gap a read-then-write cannot close.
				if test.narrows {
					_, err := db.db.ExecContext(ctx, "UPDATE agents SET app_scopes = ? WHERE id = ?", narrow, appCreator)
					if err != nil {
						t.Fatalf("narrow: %v", err)
					}
				}

				return db.exec(ctx, statements...)
			})

			_, err := racing.CreateAgent(t.Context(), plan)

			if test.want == nil {
				if err != nil {
					t.Fatalf("CreateAgent: %v", err)
				}

				if got := db.childAppScopes(); got != `["pages:read"]` {
					t.Errorf("child app_scopes = %q, want [\"pages:read\"]", got)
				}

				return
			}

			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}

			if agents, keys, secrets := db.childRows(); agents+keys+secrets != 0 {
				t.Errorf("the create that lost the race left %d agents, %d keys, %d secrets", agents, keys, secrets)
			}
		})
	}
}

// TestAgentCreateAppScopesInsertIsBoundedWithoutTheGuard holds the insert's own
// condition to the rule on its own, which the guard before it would otherwise
// hide: the batch is run through a port that removes the guard (and the guard's
// result, so the positions still match). A list that is not within the creating
// agent's writes no row, and the key insert after it, which reads the agent's
// row, fails the batch as the conflict every missing agent is. So even if the
// guard were lost, an agent could not create a wider one.
func TestAgentCreateAppScopesInsertIsBoundedWithoutTheGuard(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		creator string
		asked   []string
		allowed bool
	}{
		{"within", `["pages:read","mcp:read"]`, []string{"mcp:read"}, true},
		{"none asked", `[]`, nil, true},
		{"outside", `["pages:read"]`, []string{"pages:write"}, false},
		{"one outside among those inside", `["pages:read"]`, []string{"pages:read", "mcp:read"}, false},
		{"asked of an agent with none", `[]`, []string{"pages:read"}, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.setCreatorAppScopes(test.creator)

			unguarded := store.New(func(ctx context.Context, statements ...store.Statement) ([]store.Result, error) {
				kept := slices.DeleteFunc(slices.Clone(statements), func(s store.Statement) bool {
					return strings.Contains(s.Query, "SELECT ?1, ?2, NULL")
				})

				if len(kept) != len(statements)-1 {
					t.Fatalf("the batch has %d statements without the guard, want %d", len(kept), len(statements)-1)
				}

				results, err := db.exec(ctx, kept...)
				if err != nil {
					return nil, err
				}

				return append([]store.Result{{}}, results...), nil
			})

			stored, err := unguarded.CreateAgent(t.Context(), db.byAgent(t, test.asked...))
			agents, keys, secrets := db.childRows()

			if test.allowed {
				if err != nil || stored.AppScopes.JSON() != appScopesNamed(test.asked...).JSON() || agents != 1 {
					t.Fatalf("CreateAgent = %+v, %v, %d agents; want the child", stored, err, agents)
				}

				return
			}

			if !errors.Is(err, store.ErrConflict) || agents+keys+secrets != 0 {
				t.Errorf("error %v, %d agents, %d keys, %d secrets; want a conflict and nothing written",
					err, agents, keys, secrets)
			}
		})
	}
}

// TestAgentCreateAppScopesGuardAndInsertAgree holds the two statements that judge
// the bound to the same answer for every pair of lists there is: the guard
// refuses exactly when the insert would not have written the row. It runs the
// insert on its own, without the guard, as the contract of the condition.
func TestAgentCreateAppScopesGuardAndInsertAgree(t *testing.T) {
	t.Parallel()

	names := audience.AllAppScopes().Claim()

	// Every list a creator could hold and every list that could be asked: all
	// subsets of the five app scopes.
	subsets := appScopeSubsets(names)

	db := openDB(t, "")
	db.seedWorld()

	for _, held := range subsets {
		db.setCreatorAppScopes(appScopesNamed(held...).JSON())

		for _, asked := range subsets {
			within := appScopesNamed(asked...).SubsetOf(appScopesNamed(held...))

			// The agent inserts of the two creates are made directly, as their text
			// is, with the same bound, to see whether each would write the row.
			_, err := db.store().CreateAgent(t.Context(), db.byAgent(t, asked...))
			refused := errors.Is(err, store.ErrAppScopesExceeded)

			if refused == within {
				t.Fatalf("held %v, asked %v: within = %v but refused = %v (%v)", held, asked, within, refused, err)
			}

			if err == nil {
				// Put the world back for the next pair.
				db.must("DELETE FROM api_keys WHERE id = ?", appChildKey)
				db.must("DELETE FROM secrets WHERE id = ?", appChildKey)
				db.must("DELETE FROM agents WHERE id = ?", appChild)
			}
		}
	}
}

// appScopeSubsets is every subset of names, each in the order of names.
func appScopeSubsets(names []string) [][]string {
	out := make([][]string, 0, 1<<len(names))

	for mask := range 1 << len(names) {
		one := make([]string, 0, len(names))

		for i, name := range names {
			if mask&(1<<i) != 0 {
				one = append(one, name)
			}
		}

		out = append(out, one)
	}

	return out
}

// TestUserCreateAppScopesAreTheRequests: a user's create has no bound beyond the
// parser, so whatever is asked is written as it was, for the plain create and the
// create in a sandbox, and the bound by an agent (a grant an agent holds, creating
// into a sandbox) is also the write's own.
func TestUserCreateAppScopesAreTheRequests(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		asked  []string
		bound  string
		holds  string
		wantOK bool
	}{
		{"a user asks for none", nil, "", "", true},
		{"a user asks for some, with no bound", []string{"pages:read", "mcp:write"}, "", "[]", true},
		{"a user asks for every scope, with no bound", audience.AllAppScopes().Claim(), "", "[]", true},
		{"a grant's agent bounds the list: within", []string{"pages:read"}, appCreator, `["pages:read","mcp:read"]`, true},
		{"a grant's agent bounds the list: outside", []string{"pages:write"}, appCreator, `["pages:read"]`, false},
		{"a grant's agent bounds the list: none asked of an agent with none", nil, appCreator, `[]`, true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.setCreatorAppScopes(cmpOr(test.holds, "[]"))

			agent := db.byAgent(t, test.asked...)
			// A create the user makes (or through a grant): the scopes are the
			// request's and nothing is copied from the bounding agent.
			agent.CreatedBy, agent.Scopes, agent.AppScopesBoundBy = "", `["agent:read"]`, test.bound

			stored, err := db.store().CreateAgent(t.Context(), agent)

			if !test.wantOK {
				if !errors.Is(err, store.ErrAppScopesExceeded) {
					t.Fatalf("error = %v, want ErrAppScopesExceeded", err)
				}

				if a, k, s := db.childRows(); a+k+s != 0 {
					t.Errorf("a refused create left %d agents, %d keys, %d secrets", a, k, s)
				}

				return
			}

			if err != nil {
				t.Fatalf("CreateAgent: %v", err)
			}

			want := appScopesNamed(test.asked...).JSON()
			if got := db.childAppScopes(); got != want || stored.AppScopes.JSON() != want || stored.Scopes != `["agent:read"]` {
				t.Errorf("stored app_scopes %q (returned %q, scopes %q), want %q and the request's scopes",
					got, stored.AppScopes.JSON(), stored.Scopes, want)
			}
		})
	}
}

// cmpOr is a if it is not empty and b otherwise.
func cmpOr(a, b string) string {
	if a == "" {
		return b
	}

	return a
}

// TestPatchAgentAppScopesOnTheRealSchema: a PATCH replaces the list whole, an
// absent one leaves it, an empty one clears it, a revoked agent and another user's
// agent are not changed, and what is stored is exactly the list given.
func TestPatchAgentAppScopesOnTheRealSchema(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		before  string
		patch   *[]string
		revoked bool
		owner   string
		want    string
	}{
		{"replace a list with another", `["pages:read"]`, &[]string{"pages:share", "mcp:write"}, false, sqOwner,
			`["pages:share","mcp:write"]`},
		{"replace none with some", `[]`, &[]string{"pages:read"}, false, sqOwner, `["pages:read"]`},
		{"clear a list", `["pages:read","mcp:read"]`, &[]string{}, false, sqOwner, `[]`},
		{"absent leaves it", `["pages:read","mcp:read"]`, nil, false, sqOwner, `["pages:read","mcp:read"]`},
		{"a revoked agent is final", `["pages:read"]`, &[]string{"mcp:read"}, true, sqOwner, `["pages:read"]`},
		{"another user's agent is not changed", `["pages:read"]`, &[]string{"mcp:read"}, false, sqOther,
			`["pages:read"]`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.setCreatorAppScopes(test.before)

			if test.revoked {
				db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator)
			}

			patch := store.AgentPatch{MaxLabels: 20}

			if test.patch != nil {
				list := appScopesNamed(*test.patch...)
				patch.AppScopes = &list
			}

			got, err := db.store().PatchAgent(t.Context(), test.owner, mustIDOf(t, appCreator), patch)

			switch {
			case test.owner != sqOwner:
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("error = %v, want ErrNotFound", err)
				}
			case err != nil:
				t.Fatalf("PatchAgent: %v", err)
			case got.AppScopes.JSON() != test.want:
				t.Errorf("returned %q, want %q", got.AppScopes.JSON(), test.want)
			}

			var stored string

			err = db.db.QueryRowContext(t.Context(), "SELECT app_scopes FROM agents WHERE id = ?", appCreator).Scan(&stored)
			if err != nil || stored != test.want {
				t.Errorf("stored %q (%v), want %q", stored, err, test.want)
			}
		})
	}
}

// TestConsentCreatesAgentWithTheChosenAppScopes: the agent a consent creates is
// written with exactly the app scopes the user chose, none when they chose none,
// and an agent a consent attaches is never written (its list is what it was).
func TestConsentCreatesAgentWithTheChosenAppScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		asked []string
	}{
		{"none chosen", nil},
		{"some chosen", []string{"pages:read", "mcp:write"}},
		{"every scope chosen", audience.AllAppScopes().Claim()},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.setCreatorAppScopes(`["pages:write"]`)
			db.seedGrantSecret(grantIDAt(3), hashOf(50))
			db.seedAll(store.Statement{Query: "DELETE FROM secrets WHERE id = ?", Args: []any{grantIDAt(3)}})

			grant := store.AgentGrant{
				GrantRequest: ownedBy(grantRequestOf(t)), AgentID: appChild,
				NewAgent: &store.GrantAgent{
					Name: mustAgentName(t, "consented"), MaxActive: 25, AppScopes: appScopesNamed(test.asked...),
				},
			}

			err := db.store().CreateAgentGrant(t.Context(), grant)
			if err != nil {
				t.Fatalf("CreateAgentGrant: %v", err)
			}

			want := appScopesNamed(test.asked...).JSON()
			if got := db.childAppScopes(); got != want {
				t.Errorf("the new agent's app_scopes = %q, want %q", got, want)
			}

			// The agent that was already there is untouched.
			var other string

			err = db.db.QueryRowContext(t.Context(), "SELECT app_scopes FROM agents WHERE id = ?", appCreator).Scan(&other)
			if err != nil || other != `["pages:write"]` {
				t.Errorf("the existing agent's app_scopes = %q (%v), want it as it was", other, err)
			}
		})
	}
}

// TestAppScopesBoundIsOneRule holds the guard's condition and the insert's to
// the same text with their placeholder numbers taken out, so the two statements
// cannot come to disagree about what "within" is, and holds that neither writes
// the bound anywhere but where the rule says (the bound is the row's, never an
// argument).
func TestAppScopesBoundIsOneRule(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)
	numbered := regexp.MustCompile(`\?\d`)
	within := regexp.MustCompile(
		`NOT EXISTS \(SELECT 1 FROM json_each\(\?\d\) n WHERE NOT EXISTS .*?h\.value = n\.value\)\)`)

	rules := map[string]string{}

	for _, name := range []string{"insertAgentByAgentQuery", "agentAppScopesGuardQuery"} {
		found := within.FindAllString(squash(queries[name]), -1)
		if len(found) != 1 {
			t.Fatalf("%s holds %d app scope bounds, want one:\n%s", name, len(found), squash(queries[name]))
		}

		rules[name] = numbered.ReplaceAllString(found[0], "?")
	}

	if rules["insertAgentByAgentQuery"] != rules["agentAppScopesGuardQuery"] {
		t.Errorf("the bound differs:\n%s\n%s", rules["insertAgentByAgentQuery"], rules["agentAppScopesGuardQuery"])
	}

	// The creating agent's own list is read from its row, c.app_scopes, and a
	// user's insert holds no such bound.
	if !strings.Contains(rules["insertAgentByAgentQuery"], "json_each(c.app_scopes)") {
		t.Errorf("the bound does not read the creating agent's row: %s", rules["insertAgentByAgentQuery"])
	}

	if within.MatchString(squash(queries["insertAgentQuery"])) {
		t.Error("a user's insert is bounded by an agent's list, which no user's create has")
	}
}
