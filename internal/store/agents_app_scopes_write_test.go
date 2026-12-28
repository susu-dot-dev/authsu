//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package store_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the writes that carry app scopes against a real SQLite, because only a real
// database shows whether the bound is judged in the write itself.

const (
	appCreator  = grantAgent
	appChild    = "01900000-0000-7000-8000-00000000cc01"
	appChildKey = "01900000-0000-7000-8000-00000000cc02"
)

func (d testDB) setCreatorAppScopes(text string) {
	d.t.Helper()

	d.must("UPDATE agents SET app_scopes = ? WHERE id = ?", text, appCreator)
}

func (d testDB) createdBy(t *testing.T, appScopes ...string) (store.CreatedAgent, error) {
	t.Helper()

	stored, err := d.store().CreateAgent(t.Context(), d.byAgent(t, appScopes...))
	if err != nil {
		return stored, fmt.Errorf("create: %w", err)
	}

	return stored, nil
}

func (d testDB) byAgent(t *testing.T, appScopes ...string) store.NewAgent {
	t.Helper()

	return store.NewAgent{
		ID: appChild, Owner: sqOwner, Name: mustAgentName(t, "child"), Scopes: issuedOf(), KeyScope: issuedOf("agent:read"),
		CreatedBy: appCreator, AppScopes: appScopesNamed(appScopes...), AppScopesBoundBy: appCreator,
		MaxActive: 25, KeyID: appChildKey, KeyHash: hashOf(92), KeyExpiresAt: farFuture, CreatedAt: now,
		Audit: anEvent(store.EventAgentCreate),
	}
}

func (d testDB) childRows() (int, int, int) {
	d.t.Helper()

	return d.count("SELECT count(*) FROM agents WHERE id = ?", appChild),
		d.count("SELECT count(*) FROM api_keys WHERE id = ?", appChildKey),
		d.count("SELECT count(*) FROM secrets WHERE id = ?", appChildKey)
}

func (d testDB) childAppScopes() string {
	d.t.Helper()

	var text string

	err := d.db.QueryRowContext(d.t.Context(), "SELECT app_scopes FROM agents WHERE id = ?", appChild).Scan(&text)
	if err != nil {
		return ""
	}

	return text
}

// A list within the creating agent's is written exactly; otherwise nothing is written, under
// the refusal that names the app scopes.
func TestAgentCreateAppScopesAreBoundedInTheWrite(t *testing.T) {
	t.Parallel()

	const all = `["pages:read","pages:write","pages:share","pages:policy","mcp:read","mcp:write"]`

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
			[]string{"pages:read", "pages:write", "pages:share", "pages:policy", "mcp:read", "mcp:write"}, true},
		{"every scope of an agent with all but one", `["pages:read","pages:write","pages:share","pages:policy","mcp:read"]`,
			[]string{"pages:read", "pages:write", "pages:share", "pages:policy", "mcp:read", "mcp:write"}, false},
		// The write judges the stored bytes, which is the strict reading.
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

func (d testDB) holdsRefused(err error) {
	d.t.Helper()

	if !errors.Is(err, store.ErrAppScopesExceeded) || !errors.Is(err, store.ErrConflict) {
		d.t.Fatalf("error = %v, want ErrAppScopesExceeded (a conflict)", err)
	}

	if agents, keys, secrets := d.childRows(); agents+keys+secrets != 0 {
		d.t.Errorf("a refused create left %d agents, %d keys, %d secrets, want none", agents, keys, secrets)
	}
}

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

// The bound is the creating agent's own row as the write reads it; nothing the caller offers
// changes it, and a refused create leaves no child.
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

		{"revoked: the insert matches no row", func(db testDB) {
			db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator)
		}, store.ErrConflict},
		{"the agent is not the owner's", func(db testDB) {
			db.must("UPDATE agents SET user_id = ? WHERE id = ?", sqOther, appCreator)
		}, store.ErrConflict},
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

// The rule is atomic with the write, not a read before it: the creator is narrowed after the
// caller planned the create and before the batch runs, through a port wrapping the real one.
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

			plan := db.byAgent(t, "pages:read")

			racing := store.New(func(ctx context.Context, statements ...store.Statement) ([]store.Result, error) {
				if test.narrows {
					_, err := db.db.ExecContext(ctx, "UPDATE agents SET app_scopes = ? WHERE id = ?", narrow, appCreator)
					if err != nil {
						t.Fatalf("narrow: %v", err)
					}
				}

				return db.exec(ctx, statements...)
			}, eventIDs())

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

// The create is refused exactly when the asked list is not a subset of the held one, for both
// statements carrying the bound (see TestAppScopesBoundIsOneRule).
func TestAgentCreateAppScopesMatchSubsetOf(t *testing.T) {
	t.Parallel()

	names := audience.AllAppScopes().Claim()

	subsets := appScopeSubsets(names)

	for _, kind := range []string{"an agent's create", "a create bounded by a grant's agent"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()

			for _, held := range subsets {
				db.setCreatorAppScopes(appScopesNamed(held...).JSON())

				for _, asked := range subsets {
					within := appScopesNamed(asked...).SubsetOf(appScopesNamed(held...))

					agent := db.byAgent(t, asked...)
					if kind != "an agent's create" {
						agent.CreatedBy, agent.Scopes = "", issuedOf("agent:read")
					}

					_, err := db.store().CreateAgent(t.Context(), agent)
					refused := errors.Is(err, store.ErrAppScopesExceeded)

					if refused == within {
						t.Fatalf("held %v, asked %v: within = %v but refused = %v (%v)", held, asked, within, refused, err)
					}

					if err == nil {
						db.must("DELETE FROM api_keys WHERE id = ?", appChildKey)
						db.must("DELETE FROM secrets WHERE id = ?", appChildKey)
						db.must("DELETE FROM agents WHERE id = ?", appChild)
					}
				}
			}
		})
	}
}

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

// A user's create has no bound beyond the parser: whatever is asked is written as it was.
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

			agent.CreatedBy, agent.Scopes, agent.AppScopesBoundBy = "", issuedOf("agent:read"), test.bound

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

func cmpOr(a, b string) string {
	if a == "" {
		return b
	}

	return a
}

//nolint:funlen // the case table is the test; splitting it would only scatter the cases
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

			got, err := db.store().PatchAgent(
				t.Context(), test.owner, mustIDOf(t, appCreator), patch, now, anEvent(store.EventAgentUpdate))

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

			var other string

			err = db.db.QueryRowContext(t.Context(), "SELECT app_scopes FROM agents WHERE id = ?", appCreator).Scan(&other)
			if err != nil || other != `["pages:write"]` {
				t.Errorf("the existing agent's app_scopes = %q (%v), want it as it was", other, err)
			}
		})
	}
}

// The two agent inserts carry the same text of the bound, and nothing else does; a change to
// the rule is a change to one constant, appScopesWithinBound.
//
//nolint:cyclop // one check per property of the shared text; splitting it would only scatter them
func TestAppScopesBoundIsOneRule(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)
	within := regexp.MustCompile(`CASE WHEN \?9 IS NULL OR NOT EXISTS .*?THEN \?8 END`)

	var rule string

	for _, name := range []string{"insertAgentQuery", "insertAgentByAgentQuery"} {
		found := within.FindAllString(squash(queries[name]), -1)
		if len(found) != 1 {
			t.Fatalf("%s holds %d app scope bounds, want one:\n%s", name, len(found), squash(queries[name]))
		}

		if rule != "" && found[0] != rule {
			t.Errorf("the bound differs:\n%s\n%s", rule, found[0])
		}

		rule = found[0]
	}

	for _, want := range []string{
		"json_each(c.app_scopes)", "c.id = ?9", "c.user_id = ?5", "c.revoked_at IS NULL", "h.value = n.value",
	} {
		if !strings.Contains(rule, want) {
			t.Errorf("the bound lacks %q: %s", want, rule)
		}
	}

	for _, name := range []string{"insertAgentQuery", "insertAgentByAgentQuery"} {
		text := squash(queries[name])

		// picture_id is the column before app_scopes, so its value is what precedes the bound.
		if !strings.Contains(text, "NULLIF(?"+libraryIDPlaceholder(name)+", ''), "+rule+" FROM users u") {
			t.Errorf("%s does not write the bound as the value of app_scopes, the last column:\n%s", name, text)
		}

		where := text[strings.Index(text, " FROM users u")+len(" FROM users u"):]
		if strings.Contains(where, "json_each") || strings.Contains(where, "c.app_scopes") {
			t.Errorf("%s still judges the app scopes in its WHERE:\n%s", name, where)
		}
	}
}

// TestNarrowOnlyPatchNeverWidensAppScopes: a patch from a caller that may only narrow is judged against the list the
// agent holds in the write itself, so it can drop scopes, keep them or clear them, and never add one, whatever the
// caller sent. A refused list rolls the whole patch back, a rename sent with it included. A caller that is not limited
// may set any list.
func TestNarrowOnlyPatchNeverWidensAppScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		before     string
		patch      []string
		narrowOnly bool
		want       string
		exceeded   bool
	}{
		{"drop one", `["pages:read","mcp:read"]`, []string{"pages:read"}, true, `["pages:read"]`, false},
		{"keep the same", `["pages:read","mcp:read"]`, []string{"pages:read", "mcp:read"}, true,
			`["pages:read","mcp:read"]`, false},
		{"name the same in another order", `["pages:read","mcp:read"]`, []string{"mcp:read", "pages:read"}, true,
			`["pages:read","mcp:read"]`, false},
		{"clear", `["pages:read","mcp:read"]`, []string{}, true, `[]`, false},
		{"clear an empty list", `[]`, []string{}, true, `[]`, false},
		{"add one", `["pages:read"]`, []string{"pages:read", "pages:write"}, true, `["pages:read"]`, true},
		{"swap one for another", `["pages:read"]`, []string{"pages:write"}, true, `["pages:read"]`, true},
		{"add to an empty list", `[]`, []string{"pages:read"}, true, `[]`, true},
		{"add every scope", `["pages:read"]`, audience.AllAppScopes().Claim(), true, `["pages:read"]`, true},
		{"an unlimited caller adds one", `["pages:read"]`, []string{"pages:read", "pages:write"}, false,
			`["pages:read","pages:write"]`, false},
		{"an unlimited caller adds to an empty list", `[]`, []string{"mcp:write"}, false, `["mcp:write"]`, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()
			db.setCreatorAppScopes(test.before)

			list := appScopesNamed(test.patch...)
			name := mustAgentName(t, "renamed")

			_, err := db.store().PatchAgent(t.Context(), sqOwner, mustIDOf(t, appCreator), store.AgentPatch{
				Name: &name, AppScopes: &list, MaxLabels: 20, NarrowOnly: test.narrowOnly,
			}, now, anEvent(store.EventAgentUpdate))

			if got := errors.Is(err, store.ErrAppScopesExceeded); got != test.exceeded || (err != nil) != test.exceeded {
				t.Fatalf("PatchAgent = %v, want ErrAppScopesExceeded = %t", err, test.exceeded)
			}

			var stored, storedName string

			err = db.db.QueryRowContext(t.Context(), "SELECT app_scopes, name FROM agents WHERE id = ?", appCreator).
				Scan(&stored, &storedName)
			if err != nil || stored != test.want {
				t.Errorf("stored app scopes %q (%v), want %q", stored, err, test.want)
			}

			// The rename travels in the same batch: it stands only when the list does.
			if renamed := storedName == "renamed"; renamed == test.exceeded {
				t.Errorf("rename applied = %t with exceeded = %t, want the batch to stand or fall together", renamed,
					test.exceeded)
			}
		})
	}
}

// libraryIDPlaceholder is the number of the library picture's placeholder in the named agent insert.
func libraryIDPlaceholder(query string) string {
	if query == "insertAgentByAgentQuery" {
		return "10"
	}

	return "12"
}
