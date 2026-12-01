//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file holds the schema of agents.app_scopes (migrations/0006): against the
// migrations' text for the bound and the backfill literal, and against a real
// SQLite for what the SQL does (the other tests of the package run against a
// fake). The backfill of the agents that existed when 0006 ran is held only by
// the literal's test: a test that filled the old table and compared every column
// after the rewrite would have to be kept in step with every later change to the
// agents table.

// appScopeNamesInOrder are the App resource's own scopes spelled out, in the
// order of its table, and not derived from the package under test: adding a scope
// to the App resource must change this list and the backfill's literal with it.
func appScopeNamesInOrder() []string {
	return []string{"pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write"}
}

// appScopesBackfill reads the literal list the migration gives every existing
// agent, from the statement itself.
func appScopesBackfill(t *testing.T) string {
	t.Helper()

	matches := regexp.MustCompile(`UPDATE agents SET app_scopes = '([^']*)';`).FindAllStringSubmatch(migrations(t), -1)
	if len(matches) != 1 {
		t.Fatalf("%d backfills of agents.app_scopes, want exactly one", len(matches))
	}

	return matches[0][1]
}

// TestAppScopesBackfillIsEveryAppScope pins the literal the migration writes to
// the Go list, so the two cannot drift: it is every scope the App resource owns,
// in its table's order, as the JSON the store writes a list as.
func TestAppScopesBackfillIsEveryAppScope(t *testing.T) {
	t.Parallel()

	literal := appScopesBackfill(t)

	var names []string

	err := json.Unmarshal([]byte(literal), &names)
	if err != nil {
		t.Fatalf("the backfill %q is not a JSON array of strings: %v", literal, err)
	}

	tests := []struct {
		name string
		got  []string
		want []string
	}{
		{"the migration's literal is the list written out here", names, appScopeNamesInOrder()},
		{"audience.OwnOf(KindApp) is the list written out here", audience.AllAppScopes().Claim(), appScopeNamesInOrder()},
		{"the literal is the list the store writes", []string{literal}, []string{audience.AllAppScopes().JSON()}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if strings.Join(test.got, "|") != strings.Join(test.want, "|") {
				t.Errorf("got %q, want %q", test.got, test.want)
			}
		})
	}

	if strings.ContainsAny(literal, " \n") {
		t.Errorf("the literal %q is not in the compact form the store writes", literal)
	}
}

// TestAppScopeBoundFitsTheSchema holds the bound beside the type to the CHECK
// of the column, and the longest list there is, every app scope once, well
// inside it.
func TestAppScopeBoundFitsTheSchema(t *testing.T) {
	t.Parallel()

	column := `CHECK \(typeof\(app_scopes\) = 'text' AND instr\(app_scopes, char\(0\)\) = 0 AND ` +
		`length\(cast\(app_scopes AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`

	matches := regexp.MustCompile(`ALTER TABLE agents ADD COLUMN app_scopes TEXT NOT NULL DEFAULT '\[\]' `+column).
		FindAllStringSubmatch(migrations(t), -1)
	if len(matches) != 1 {
		t.Fatalf("%d declarations of agents.app_scopes, want exactly one", len(matches))
	}

	longest := len(audience.AllAppScopes().JSON())

	checkBound(t, bound{
		name: "agents.app_scopes bytes", pattern: column,
		lowest: len(audience.NoAppScopes().JSON()), highest: audience.MaxAppScopeListJSONBytes, exact: false,
	}, matches[0][1:])

	// The bound is the CHECK's upper limit, not merely below it.
	if limit := strconv.Itoa(audience.MaxAppScopeListJSONBytes); matches[0][2] != limit {
		t.Errorf("the CHECK allows %s bytes and the constant is %s", matches[0][2], limit)
	}

	// Every app scope once is far below the bound, so a scope added to the App
	// resource is noticed before the longest list could overflow it.
	if longest > audience.MaxAppScopeListJSONBytes/4 {
		t.Errorf("every app scope once is %d bytes, over a quarter of the %d bound: raise the bound deliberately",
			longest, audience.MaxAppScopeListJSONBytes)
	}
}

// TestFirstPartyColumnsAreGone holds, against the text of the migrations, that
// nothing of the first-party remnants is declared any more, and that the test's
// reading of the schema (migrations) is what drops them: a declaration the
// migrations still made would fail here.
func TestFirstPartyColumnsAreGone(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	// A declaration of the remnants, not the statements that drop them (which
	// name them too): a column is `first_party<suffix> <TYPE>`, an index is a
	// CREATE INDEX.
	for _, pattern := range []string{`first_party\w* (?:INTEGER|TEXT)`, `INDEX agents_first_party `, `first_party = 1`} {
		if regexp.MustCompile(pattern).MatchString(text) {
			t.Errorf("the schema still declares %s", pattern)
		}
	}

	// The columns around the dropped ones are still declared: the reading drops
	// only what the migration drops.
	for _, pattern := range []string{
		`sandbox_kind TEXT NOT NULL DEFAULT 'sandbox' CHECK \(sandbox_kind = 'sandbox'\)`,
		`FOREIGN KEY \(sandbox_id, sandbox_kind\) REFERENCES orgs \(id, kind\) ON DELETE CASCADE`,
		`CREATE INDEX agents_sandbox_id ON agents \(sandbox_id\) WHERE sandbox_id IS NOT NULL;`,
		`CREATE INDEX agents_user_id ON agents \(user_id, id\);`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Errorf("the schema no longer declares %s", pattern)
		}
	}
}

// TestMigratedSchemaReadingDropsColumns holds withoutDroppedColumns and
// withoutDroppedIndexes on their own text, which no migration is: a column in the
// middle, at the end and at the start of a table, with a CHECK that holds commas
// and parentheses, an index, and a table or column that is not the one dropped.
func TestMigratedSchemaReadingDropsColumns(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		text string
		want string
	}{
		{"a middle column with a nested CHECK",
			"CREATE TABLE t ( a TEXT, b TEXT CHECK (b IN (1, 2) AND (b > 0)), c TEXT ); ALTER TABLE t DROP COLUMN b;",
			"CREATE TABLE t ( a TEXT, c TEXT ); ALTER TABLE t DROP COLUMN b;"},
		{"the last column",
			"CREATE TABLE t ( a TEXT, b TEXT CHECK (b > 0) ); ALTER TABLE t DROP COLUMN b;",
			"CREATE TABLE t ( a TEXT,); ALTER TABLE t DROP COLUMN b;"},
		{"the first column",
			"CREATE TABLE t ( b TEXT, a TEXT ); ALTER TABLE t DROP COLUMN b;",
			"CREATE TABLE t ( a TEXT ); ALTER TABLE t DROP COLUMN b;"},
		{"another table's column of the name is kept",
			"CREATE TABLE u ( b TEXT ); CREATE TABLE t ( a TEXT, b TEXT, c TEXT ); ALTER TABLE t DROP COLUMN b;",
			"CREATE TABLE u ( b TEXT ); CREATE TABLE t ( a TEXT, c TEXT ); ALTER TABLE t DROP COLUMN b;"},
		{"a table that is not created in the text",
			"ALTER TABLE t DROP COLUMN b;", "ALTER TABLE t DROP COLUMN b;"},
		{"a column the table does not have",
			"CREATE TABLE t ( a TEXT ); ALTER TABLE t DROP COLUMN b;",
			"CREATE TABLE t ( a TEXT ); ALTER TABLE t DROP COLUMN b;"},
		{"a column that never ends",
			"CREATE TABLE t ( a TEXT, b TEXT ALTER TABLE t DROP COLUMN b;",
			"CREATE TABLE t ( a TEXT, b TEXT ALTER TABLE t DROP COLUMN b;"},
		{"a dropped index",
			"CREATE UNIQUE INDEX i ON t (a) WHERE a IS NOT NULL; CREATE INDEX j ON t (b); DROP INDEX i;",
			" CREATE INDEX j ON t (b); DROP INDEX i;"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := withoutDroppedColumns(withoutDroppedIndexes(test.text)); got != test.want {
				t.Errorf("reading = %q, want %q", got, test.want)
			}
		})
	}
}

// TestAgentAppScopesSchema applies every migration and holds what 0006 leaves:
// the first-party columns and index are gone, the columns the table keeps are the
// ones it should have, and the app_scopes column's own rules hold.
func TestAgentAppScopesSchema(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	db.seedWorld()

	db.foreignKeysAreClean()
	db.holdsFirstPartyGone()
	db.holdsAppScopesColumn()
}

// holdsFirstPartyGone holds that no column, index or constraint of the
// first-party remnants is left in the schema SQLite holds, and that the columns
// the table keeps are the ones it should.
func (d testDB) holdsFirstPartyGone() {
	d.t.Helper()

	const naming = "SELECT count(*) FROM sqlite_master WHERE sql LIKE '%first_party%' OR name LIKE '%first_party%'"

	if got := d.count(naming); got != 0 {
		d.t.Errorf("%d objects of the schema still name first_party", got)
	}

	if got := d.count("SELECT count(*) FROM pragma_table_info('agents') WHERE name LIKE 'first_party%'"); got != 0 {
		d.t.Errorf("%d first_party columns are left on agents", got)
	}

	want := "id,user_id,name,scopes,revoked_at,created_at,sandbox_id,sandbox_kind,profile,app_scopes"

	var got string

	err := d.db.QueryRowContext(d.t.Context(), "SELECT group_concat(name) FROM pragma_table_info('agents')").Scan(&got)
	if err != nil {
		d.t.Fatal(err)
	}

	if got != want {
		d.t.Errorf("agents has the columns %s, want %s", got, want)
	}

	for _, kept := range []string{"agents_user_id", "agents_sandbox_id"} {
		if d.count("SELECT count(*) FROM sqlite_master WHERE name = ?", kept) != 1 {
			d.t.Errorf("the index %s was lost", kept)
		}
	}
}

// holdsAppScopesColumn runs the column's own rules: its default, and what its CHECK
// accepts and refuses, which D1 would hold to the same text.
func (d testDB) holdsAppScopesColumn() {
	d.t.Helper()

	const insert = "INSERT INTO agents (id, user_id, name, scopes, created_at%s) VALUES (?, ?, 'n', '[]', 1%s)"

	// Without app_scopes, an agent has none.
	d.must(strings.Replace(strings.Replace(insert, "%s", "", 1), "%s", "", 1), sqCredential, sqOwner)

	var got string

	err := d.db.QueryRowContext(d.t.Context(), "SELECT app_scopes FROM agents WHERE id = ?", sqCredential).Scan(&got)
	if err != nil || got != "[]" {
		d.t.Errorf("a new agent has app_scopes %q (%v), want []", got, err)
	}

	withColumn := strings.Replace(strings.Replace(insert, "%s", ", app_scopes", 1), "%s", ", ?", 1)

	for _, test := range appScopesColumnCases() {
		id := "01900000-0000-7000-8000-00000000ee" + map[bool]string{false: "01", true: "02"}[test.refuse]

		err := d.try(withColumn, id, sqOwner, test.value)
		if test.refuse != (err != nil) {
			d.t.Errorf("%s: refused = %v (%v), want %v", test.name, err != nil, err, test.refuse)
		}

		if err == nil && test.stored != "" {
			d.holdsStored(id, test.name, test.stored)
		}

		d.must("DELETE FROM agents WHERE id = ?", id)
	}
}

// holdsStored holds that the agent's app_scopes is the text want, typed as text.
func (d testDB) holdsStored(id, name, want string) {
	d.t.Helper()

	var kind, got string

	scan := d.db.QueryRowContext(d.t.Context(),
		"SELECT typeof(app_scopes), app_scopes FROM agents WHERE id = ?", id).Scan(&kind, &got)
	if scan != nil || kind != "text" || got != want {
		d.t.Errorf("%s: stored as %s %q (%v), want text %q", name, kind, got, scan, want)
	}
}

// appScopesColumnCase is one value offered to agents.app_scopes: whether the
// CHECK refuses it and, for an accepted one, the text the column then holds ("" to
// leave that unchecked).
type appScopesColumnCase struct {
	name   string
	value  any
	refuse bool
	stored string
}

// appScopesColumnCases are the values holdsAppScopesColumn offers, the bounds in
// bytes derived from the constant the bound is held equal to.
func appScopesColumnCases() []appScopesColumnCase {
	limit := audience.MaxAppScopeListJSONBytes

	// A list of one name, padded with ASCII to exactly this many bytes.
	ofBytes := func(n int) string { return `["` + strings.Repeat("a", n-4) + `"]` }

	// "é" is two bytes and one character: a list of it is as many bytes as the
	// CHECK counts and half as many characters as length() of text would.
	multibyte := func(pairs int) string { return `["` + strings.Repeat("é", pairs) + `"]` }

	longest := ofBytes(limit)
	atBound := (limit - 4) / 2
	every := audience.AllAppScopes().JSON()

	return []appScopesColumnCase{
		{"the empty list", "[]", false, "[]"},
		{"every app scope", every, false, every},
		{"two bytes of text that are not a list", "ab", false, "ab"},
		{"one byte under the longest", ofBytes(limit - 1), false, ""},
		{"the longest allowed", longest, false, longest},
		{"one byte too long", longest + " ", true, ""},
		{"multibyte text at the bound in bytes", multibyte(atBound), false, ""},
		{"multibyte text one character over the bound in bytes", multibyte(atBound + 1), true, ""},
		{"multibyte text under the bound in characters and over it in bytes", multibyte(atBound + 100), true, ""},
		{"a NUL as the last byte of a full-length value", longest[:len(longest)-1] + "\x00", true, ""},
		{"empty text", "", true, ""},
		{"one byte", "[", true, ""},
		{"a NUL", "[\x00]", true, ""},
		{"a NUL after a short list", "[]\x00" + strings.Repeat("x", 600), true, ""},
		{"NULL", nil, true, ""},
		// SQLite stores 12 in a TEXT column as the text '12', which is a
		// well-formed value of the column (the backstop is not a validator).
		{"an integer is stored as its text", 12, false, "12"},
		{"a blob", []byte("[]"), true, ""},
	}
}

// TestCreateAgentWritesNoAppScopes runs both agent creates, a user's and an
// agent's, against the migrated schema and holds that the row each writes has no
// app scopes, that the column list and the values line up (name, scopes, profile,
// sandbox), and that the agent is read back as it was written.
func TestCreateAgentWritesNoAppScopes(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		createdBy string
	}{
		{"a user creates it", ""},
		{"an agent creates it", grantAgent},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			db.seedWorld()

			const created = "01900000-0000-7000-8000-00000000ab01"

			name := mustAgentName(t, "made by "+test.name)

			profile := mustAgentProfile(t, "pixel-cat_2")

			result, err := db.store().CreateAgent(t.Context(), store.NewAgent{
				ID: created, Owner: sqOwner, Name: name, Scopes: `["agent:read"]`, KeyScope: `[]`,
				CreatedBy: test.createdBy, Profile: profile, MaxActive: 25,
				KeyID: sqOther, KeyHash: hashOf(91), KeyExpiresAt: farFuture, CreatedAt: now,
			})
			if err != nil {
				t.Fatalf("CreateAgent: %v", err)
			}

			var gotName, gotScopes, gotApp, gotProfile string

			err = db.db.QueryRowContext(t.Context(),
				"SELECT name, scopes, app_scopes, profile FROM agents WHERE id = ?", created).
				Scan(&gotName, &gotScopes, &gotApp, &gotProfile)
			if err != nil {
				t.Fatal(err)
			}

			// An agent's create copies the creating agent's scopes, which seedWorld
			// gives as the text mcp:read; the create reports what the row holds.
			if gotApp != "[]" || gotName != name.String() || gotScopes != result.Scopes || gotProfile != profile.JSON() {
				t.Errorf("row = name %q scopes %q app_scopes %q profile %q; want %q, %q, [], %q",
					gotName, gotScopes, gotApp, gotProfile, name.String(), result.Scopes, profile.JSON())
			}

			// The agent the create wrote reads back with no app scopes.
			read, err := db.store().GetAgent(t.Context(), store.OwnAgents(sqOwner), mustIDOf(t, created))
			if err != nil {
				t.Fatalf("GetAgent: %v", err)
			}

			if got := read.AppScopes.Claim(); len(got) != 0 {
				t.Errorf("a created agent reads back with app scopes %v, want none", got)
			}
		})
	}
}
