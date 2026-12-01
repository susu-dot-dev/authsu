//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// agents_app_scopes_schema_test.go holds the schema of agents.app_scopes
// (migrations/0006_agent_app_scopes.sql) against the SQLite the Worker uses, with
// foreign keys on as D1 has them: the column's default and CHECK, and that the
// first-party columns and index it replaced are gone. The backfill of the agents
// that existed before the migration is held on the host, against a database that
// has agents when 0006 runs (internal/store, TestAgentAppScopesMigration): the
// e2e database is built by applying every migration to an empty one, so it has
// none.
//
// Like schema_test.go these are schema tests and not behaviour tests: no request
// goes to the Worker.

import (
	"strings"
	"testing"
)

// famAppScopes is the family of ids of this file's agents.
const famAppScopes = "0f90"

// appScopesLongest is the longest app_scopes the CHECK allows: 512 bytes of
// text, in the shape of a one-name list.
var appScopesLongest = `["` + strings.Repeat("a", 512-4) + `"]` //nolint:gochecknoglobals // a read-only value

// TestSchemaAgentAppScopes: a new agent has no app scopes unless it names some,
// and the column's CHECK accepts a text of 2 to 512 bytes with no NUL and
// refuses everything else, at its bounds and one past.
//
//nolint:paralleltest // shares one database
func TestSchemaAgentAppScopes(t *testing.T) {
	reset(t)
	seedUser(t, idUserB, roleMember)

	seedAgent(t, idN(famAppScopes, 1), idUserB, "defaulted")

	if got := scalar(t, "SELECT app_scopes FROM agents WHERE id = ?", idN(famAppScopes, 1)); got != "[]" {
		t.Errorf("an agent created without app_scopes has %q, want []", got)
	}

	const insertWith = "INSERT INTO agents (id, user_id, name, scopes, created_at, app_scopes) " +
		"VALUES (?, ?, 'bot', '[]', strftime('%s','now'), ?)"

	const insertWithout = "INSERT INTO agents (id, user_id, name, scopes, created_at) " +
		"VALUES (?, ?, 'bot', '[]', strftime('%s','now'))"

	const update = "UPDATE agents SET app_scopes = ? WHERE id = ?"

	all := `["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`

	tests := []struct {
		name  string
		query string
		args  []any
		want  bool // refused
	}{
		{"the default is accepted", insertWithout, []any{idN(famAppScopes, 2), idUserB}, false},
		{"the empty list", insertWith, []any{idN(famAppScopes, 2), idUserB, "[]"}, false},
		{"every app scope", insertWith, []any{idN(famAppScopes, 2), idUserB, all}, false},
		{"the longest allowed", insertWith, []any{idN(famAppScopes, 2), idUserB, appScopesLongest}, false},
		{"one byte too long", insertWith, []any{idN(famAppScopes, 2), idUserB, appScopesLongest + " "}, true},
		{"multibyte text counted in bytes, not characters", insertWith,
			[]any{idN(famAppScopes, 2), idUserB, `["` + strings.Repeat("é", 255) + `"]`}, true},
		{"empty text", insertWith, []any{idN(famAppScopes, 2), idUserB, ""}, true},
		{"one byte", insertWith, []any{idN(famAppScopes, 2), idUserB, "["}, true},
		{"a NUL", insertWith, []any{idN(famAppScopes, 2), idUserB, "[\x00]"}, true},
		{"a NUL after a short list", insertWith, []any{idN(famAppScopes, 2), idUserB, "[]\x00" + strings.Repeat("x", 600)}, true},
		{"no value", insertWith, []any{idN(famAppScopes, 2), idUserB, nil}, true},
		{"a blob", insertWith, []any{idN(famAppScopes, 2), idUserB, []byte("[]")}, true},
		{"an existing agent's list may be replaced", update, []any{all, idN(famAppScopes, 1)}, false},
		{"an existing agent's list cannot be NULL", update, []any{nil, idN(famAppScopes, 1)}, true},
		{"an existing agent's list cannot be too long", update, []any{appScopesLongest + " ", idN(famAppScopes, 1)}, true},
		{"an existing agent's list cannot be emptied to no text", update, []any{"", idN(famAppScopes, 1)}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := refused(t, tt.query, tt.args...); got != tt.want {
				t.Errorf("refused = %v, want %v", got, tt.want)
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
