//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// agents_app_scopes_schema_test.go holds the schema of agents.app_scopes
// (migrations/0006_agent_app_scopes.sql) against the SQLite the Worker uses, with
// foreign keys on as D1 has them: the column's default and CHECK, and that the
// first-party columns and index it replaced are gone. The e2e database is built
// by applying every migration to an empty one, so the backfill of the agents that
// existed before 0006 has no rows here: its literal is held on the host
// (internal/store, TestAppScopesBackfillIsEveryAppScope).
//
// Like schema_test.go these are schema tests and not behaviour tests: no request
// goes to the Worker.

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// famAppScopes is the family of ids of this file's agents.
const famAppScopes = "0f90"

// appScopesMaxBytes is the CHECK's upper bound: the migration holds it equal to
// audience.MaxAppScopeListJSONBytes on the host (internal/store,
// TestAppScopeBoundFitsTheSchema), and it is read from the migration here, so
// the boundary rows below follow the schema this database really has.
func appScopesMaxBytes(t *testing.T) int {
	t.Helper()

	matches := regexp.MustCompile(`length\(cast\(app_scopes AS BLOB\)\) BETWEEN \d+ AND (\d+)`).
		FindStringSubmatch(scalar(t, "SELECT sql FROM sqlite_master WHERE name = 'agents'"))
	if matches == nil {
		t.Fatal("agents declares no byte bound on app_scopes")
	}

	n, err := strconv.Atoi(matches[1])
	if err != nil {
		t.Fatal(err)
	}

	return n
}

// appScopesOfBytes is a one-name list of exactly n bytes of ASCII text.
func appScopesOfBytes(n int) string { return `["` + strings.Repeat("a", n-4) + `"]` }

// appScopesCase is one value offered to agents.app_scopes, by an insert of a new
// agent or by an update of an existing one, and whether the CHECK refuses it.
type appScopesCase struct {
	name   string
	update bool
	value  any
	refuse bool
}

// appScopesCases are the values TestSchemaAgentAppScopes offers, the bounds in
// bytes taken from the schema this database has.
func appScopesCases(bound int) []appScopesCase {
	longest := appScopesOfBytes(bound)
	all := `["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`

	// "é" is two bytes and one character: the CHECK counts bytes.
	multibyte := func(pairs int) string { return `["` + strings.Repeat("é", pairs) + `"]` }

	return []appScopesCase{
		{"the empty list", false, "[]", false},
		{"every app scope", false, all, false},
		{"one byte under the longest", false, appScopesOfBytes(bound - 1), false},
		{"the longest allowed", false, longest, false},
		{"one byte too long", false, longest + " ", true},
		{"multibyte text at the bound in bytes", false, multibyte((bound - 4) / 2), false},
		{"multibyte text over the bound in bytes and under it in characters", false, multibyte((bound-4)/2 + 1), true},
		{"a NUL as the last byte of a full-length value", false, longest[:len(longest)-1] + "\x00", true},
		{"two bytes of text that are not a list", false, "ab", false},
		{"an integer is stored as its text", false, 12, false},
		{"empty text", false, "", true},
		{"one byte", false, "[", true},
		{"a NUL", false, "[\x00]", true},
		{"a NUL after a short list", false, "[]\x00" + strings.Repeat("x", 600), true},
		{"no value", false, nil, true},
		{"a blob", false, []byte("[]"), true},
		{"an existing agent's list may be replaced", true, all, false},
		{"an existing agent's list cannot be NULL", true, nil, true},
		{"an existing agent's list cannot be too long", true, longest + " ", true},
		{"an existing agent's list cannot be emptied to no text", true, "", true},
	}
}

// TestSchemaAgentAppScopes: a new agent has no app scopes unless it names some,
// and the column's CHECK accepts a text of 2 to 512 bytes with no NUL and
// refuses everything else, at its bounds and one past.
//
//nolint:paralleltest // shares one database
func TestSchemaAgentAppScopes(t *testing.T) {
	reset(t)
	seedInvitation(t, idInvitationA, 1)
	seedUser(t, idUserB, roleMember)

	// seedAgent gives every app scope, so the column's own default is seen on an
	// insert that does not name it.
	const insertWithout = "INSERT INTO agents (id, user_id, name, scopes, created_at) " +
		"VALUES (?, ?, 'bot', '[]', strftime('%s','now'))"

	// seed commits the row (refused always rolls back), and fails the test if the
	// insert is refused. The update cases below need this agent to exist.
	seed(t, insertWithout, idN(famAppScopes, 1), idUserB)

	if got := scalar(t, "SELECT app_scopes FROM agents WHERE id = ?", idN(famAppScopes, 1)); got != "[]" {
		t.Errorf("an agent created without app_scopes has %q, want []", got)
	}

	const insertWith = "INSERT INTO agents (id, user_id, name, scopes, created_at, app_scopes) " +
		"VALUES (?, ?, 'bot', '[]', strftime('%s','now'), ?)"

	const update = "UPDATE agents SET app_scopes = ? WHERE id = ?"

	for _, tt := range appScopesCases(appScopesMaxBytes(t)) {
		t.Run(tt.name, func(t *testing.T) {
			query, args := insertWith, []any{idN(famAppScopes, 3), idUserB, tt.value}
			if tt.update {
				query, args = update, []any{tt.value, idN(famAppScopes, 1)}
			}

			if got := refused(t, query, args...); got != tt.refuse {
				t.Errorf("refused = %v, want %v", got, tt.refuse)
			}
		})
	}
}

// TestSchemaAgentsHaveNoFirstPartyRemnants: the first_party columns and the
// unique index on them are gone from agents, and an insert that names one is
// refused as naming a column that does not exist.
//
//nolint:paralleltest // shares one database
func TestSchemaAgentsHaveNoFirstPartyRemnants(t *testing.T) {
	reset(t)
	seedInvitation(t, idInvitationA, 1)
	seedUser(t, idUserB, roleMember)

	if got := count(t, "pragma_table_info('agents') WHERE name LIKE 'first_party%'"); got != "0" {
		t.Errorf("%s first_party columns are left on agents", got)
	}

	if got := count(t, "sqlite_master WHERE name LIKE '%first_party%' OR sql LIKE '%first_party%'"); got != "0" {
		t.Errorf("%s objects of the schema still name first_party", got)
	}

	want := "id,user_id,name,scopes,revoked_at,created_at,sandbox_id,sandbox_kind,profile,app_scopes"
	if got := scalar(t, "SELECT group_concat(name) FROM pragma_table_info('agents')"); got != want {
		t.Errorf("agents has the columns %s, want %s", got, want)
	}

	tests := []struct {
		name  string
		query string
	}{
		{"first_party", "INSERT INTO agents (id, user_id, name, scopes, created_at, first_party) " +
			"VALUES (?, ?, 'bot', '[]', 1, 0)"},
		{"first_party_client", "INSERT INTO agents (id, user_id, name, scopes, created_at, first_party_client) " +
			"VALUES (?, ?, 'bot', '[]', 1, 'c')"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !refused(t, tt.query, idN(famAppScopes, 3), idUserB) {
				t.Errorf("an agent naming %s was accepted", tt.name)
			}
		})
	}
}
