//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// Schema tests of agents.app_scopes (migrations/0006_agent_app_scopes.sql) against
// the SQLite the Worker uses: no request goes to the Worker.

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// famAppScopes is the family of ids of this file's agents.
const famAppScopes = "0f90"

// appScopesMaxBytes is the CHECK's upper bound, read from the schema.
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
	all := `["pages:read","pages:write","pages:share","pages:policy","mcp:read","mcp:write"]`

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
		{"two bytes of text that are not JSON", false, "ab", true},
		{"a JSON object instead of an array", false, "{}", true},
		{"an integer is not a JSON array", false, 12, true},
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

// TestSchemaAgentAppScopes: the column defaults to none and its CHECK holds at its
// bounds and one past.
//
//nolint:paralleltest // shares one database
func TestSchemaAgentAppScopes(t *testing.T) {
	reset(t)
	seedInvitation(t, idInvitationA, 1)
	seedUser(t, idUserB, roleMember)

	const insertWithout = "INSERT INTO agents (id, user_id, name, scopes, created_at) " +
		"VALUES (?, ?, 'bot', '[]', strftime('%s','now'))"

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

// TestSchemaAgentsHaveNoFirstPartyRemnants: the first_party columns and their index
// are gone from agents.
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

	want := "id,user_id,name,scopes,revoked_at,created_at,sandbox_id,sandbox_kind,app_scopes,picture,picture_id"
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
			if !refusedAsMissing(t, tt.query, idN(famAppScopes, 3), idUserB) {
				t.Errorf("an agent naming %s was accepted", tt.name)
			}
		})
	}
}
