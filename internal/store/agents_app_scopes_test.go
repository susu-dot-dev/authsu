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

// This file holds the schema of agents.app_scopes (migrations/0006): the bound and the
// backfill literal against the migrations' text, and the SQL against a real SQLite.

// appScopeNamesInOrder is written out, not derived: adding an App scope must change this list.
func appScopeNamesInOrder() []string {
	return []string{"pages:read", "pages:write", "pages:share", "pages:policy", "mcp:read", "mcp:write"}
}

// backfillAppScopeNames is the literal list migrations/0006_agent_app_scopes.sql wrote; it is
// frozen at the scopes that existed when that migration ran.
func backfillAppScopeNames() []string {
	return []string{"pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write"}
}

func appScopesBackfill(t *testing.T) string {
	t.Helper()

	matches := regexp.MustCompile(`UPDATE agents SET app_scopes = '([^']*)';`).FindAllStringSubmatch(migrations(t), -1)
	if len(matches) != 1 {
		t.Fatalf("%d backfills of agents.app_scopes, want exactly one", len(matches))
	}

	return matches[0][1]
}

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
		{"the migration's literal is the list it backfilled", names, backfillAppScopeNames()},
		{"audience.OwnOf(KindApp) is the list written out here", audience.AllAppScopes().Claim(), appScopeNamesInOrder()},
		{"the store writes the current list", []string{audience.AllAppScopes().JSON()},
			[]string{`["pages:read","pages:write","pages:share","pages:policy","mcp:read","mcp:write"]`}},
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

	if limit := strconv.Itoa(audience.MaxAppScopeListJSONBytes); matches[0][2] != limit {
		t.Errorf("the CHECK allows %s bytes and the constant is %s", matches[0][2], limit)
	}

	if longest > audience.MaxAppScopeListJSONBytes/4 {
		t.Errorf("every app scope once is %d bytes, over a quarter of the %d bound: raise the bound deliberately",
			longest, audience.MaxAppScopeListJSONBytes)
	}
}

func TestFirstPartyColumnsAreGone(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	for _, pattern := range []string{`first_party\w* (?:INTEGER|TEXT)`, `INDEX agents_first_party `, `first_party = 1`} {
		if regexp.MustCompile(pattern).MatchString(text) {
			t.Errorf("the schema still declares %s", pattern)
		}
	}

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

func TestAgentAppScopesSchema(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	db.seedWorld()

	db.foreignKeysAreClean()
	db.holdsFirstPartyGone()
	db.holdsAppScopesColumn()
}

func (d testDB) holdsFirstPartyGone() {
	d.t.Helper()

	const naming = "SELECT count(*) FROM sqlite_master WHERE sql LIKE '%first_party%' OR name LIKE '%first_party%'"

	if got := d.count(naming); got != 0 {
		d.t.Errorf("%d objects of the schema still name first_party", got)
	}

	if got := d.count("SELECT count(*) FROM pragma_table_info('agents') WHERE name LIKE 'first_party%'"); got != 0 {
		d.t.Errorf("%d first_party columns are left on agents", got)
	}

	want := "id,user_id,name,scopes,revoked_at,created_at,sandbox_id,sandbox_kind,app_scopes,picture,picture_id"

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

func (d testDB) holdsAppScopesColumn() {
	d.t.Helper()

	const insert = "INSERT INTO agents (id, user_id, name, scopes, created_at%s) VALUES (?, ?, 'n', '[]', 1%s)"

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

func (d testDB) holdsStored(id, name, want string) {
	d.t.Helper()

	var kind, got string

	scan := d.db.QueryRowContext(d.t.Context(),
		"SELECT typeof(app_scopes), app_scopes FROM agents WHERE id = ?", id).Scan(&kind, &got)
	if scan != nil || kind != "text" || got != want {
		d.t.Errorf("%s: stored as %s %q (%v), want text %q", name, kind, got, scan, want)
	}
}

type appScopesColumnCase struct {
	name   string
	value  any
	refuse bool
	stored string
}

func appScopesColumnCases() []appScopesColumnCase {
	limit := audience.MaxAppScopeListJSONBytes

	ofBytes := func(n int) string { return `["` + strings.Repeat("a", n-4) + `"]` }

	// "é" is two bytes and one character: the CHECK counts bytes, length() of text counts characters.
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
		// SQLite stores 12 in a TEXT column as '12', which is well-formed: the CHECK is a backstop, not a validator.
		{"an integer is stored as its text", 12, false, "12"},
		{"a blob", []byte("[]"), true, ""},
	}
}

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

			picture := mustPicture(t, "sprite:coat")

			result, err := db.store().CreateAgent(t.Context(), store.NewAgent{
				ID: created, Owner: sqOwner, Name: name, Scopes: issuedOf("agent:read"), KeyScope: issuedOf(),
				CreatedBy: test.createdBy, Picture: picture, MaxActive: 25,
				KeyID: sqOther, KeyHash: hashOf(91), KeyExpiresAt: farFuture, CreatedAt: now,
				Audit: anEvent(store.EventAgentCreate),
			})
			if err != nil {
				t.Fatalf("CreateAgent: %v", err)
			}

			var gotName, gotScopes, gotApp, gotPicture string

			err = db.db.QueryRowContext(t.Context(),
				"SELECT name, scopes, app_scopes, picture FROM agents WHERE id = ?", created).
				Scan(&gotName, &gotScopes, &gotApp, &gotPicture)
			if err != nil {
				t.Fatal(err)
			}

			if gotApp != "[]" || gotName != name.String() || gotScopes != result.Scopes || gotPicture != picture.String() {
				t.Errorf("row = name %q scopes %q app_scopes %q picture %q; want %q, %q, [], %q",
					gotName, gotScopes, gotApp, gotPicture, name.String(), result.Scopes, picture.String())
			}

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
