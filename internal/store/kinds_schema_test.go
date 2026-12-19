package store_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the seam between the secret kinds in Go and the schema: each kind's
// constant must equal the literal its table's CHECK fixes, and its delete trigger
// must remove only a secret of that kind. Like schema_test.go it reads the
// migration's text; execution is checked by the e2e tests.

// kindTables is every kind with the table holding its own row and the table whose
// delete trigger removes its secret. D1 refuses triggers that nest too deep, so
// an access token's secret is removed by its grant's trigger.
func kindTables() []struct{ table, kind, trigger string } {
	return []struct{ table, kind, trigger string }{
		{table: tableInvitations, kind: store.KindInvitation, trigger: tableInvitations},
		{table: "sessions", kind: store.KindSession, trigger: "sessions"},
		{table: tableAPIKeys, kind: store.KindAPIKey, trigger: tableAPIKeys},
		{table: tableOAuthGrants, kind: store.KindOAuthGrant, trigger: tableOAuthGrants},
		{table: tableOAuthAccess, kind: store.KindOAuthAccess, trigger: tableOAuthGrants},
	}
}

// deleteTrigger is the text of the trigger on table that deletes the secrets of
// the rows deleted with it, comments removed and whitespace collapsed.
func deleteTrigger(table string) string {
	head := `CREATE TRIGGER ` + table + `_delete_secret AFTER DELETE ON ` + table + ` BEGIN `
	own := `DELETE FROM secrets WHERE id = OLD.id AND kind = '`

	for _, test := range kindTables() {
		if test.table != table {
			continue
		}

		text := head + own + test.kind + `';`
		if table == tableOAuthGrants {
			text += ` DELETE FROM secrets WHERE kind = '` + store.KindOAuthAccess +
				`' AND id IN (SELECT id FROM ` + tableOAuthAccess + ` WHERE grant_id = OLD.id);`
		}

		return text + ` END;`
	}

	panic("no kind for table " + table)
}

// tableOAuthGrants and tableOAuthAccess are the OAuth tables after migration
// 0004_oauth_v2.sql; a table a later migration drops is not one (see
// schemaAfterDrops).
const (
	tableInvitations = "invitations"
	tableAPIKeys     = "api_keys"
	tableOrgAdmins   = "org_admins"
	tableOrgs        = "orgs"
	tableUsers       = "users"
	tableSecrets     = "secrets"
	tableOAuthGrants = "oauth_grants_v4"
	tableOAuthAccess = "oauth_access_tokens_v4"
)

const maxDeleteTriggers = 4

func tableBody(t *testing.T, text, table string) string {
	t.Helper()

	match := regexp.MustCompile(`CREATE TABLE ` + table + ` \((.*?) \);`).FindStringSubmatch(text)
	if match == nil {
		t.Fatalf("no CREATE TABLE %s in the migrations", table)
	}

	return match[1]
}

// TestKindsMatchTheMigration holds that each Go kind constant is the literal its
// table fixes in DEFAULT and CHECK, the foreign key is on id and kind together,
// and the delete trigger removes only a secret of that kind.
func TestKindsMatchTheMigration(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	for _, test := range kindTables() {
		t.Run(test.table, func(t *testing.T) {
			t.Parallel()

			body := tableBody(t, text, test.table)

			want := `kind TEXT NOT NULL DEFAULT '` + test.kind + `' CHECK \(kind = '` + test.kind + `'\)`
			if !regexp.MustCompile(want).MatchString(body) {
				t.Errorf("%s does not fix its kind to %q in DEFAULT and CHECK:\n%s", test.table, test.kind, body)
			}

			if !regexp.MustCompile(`FOREIGN KEY \(id, kind\) REFERENCES secrets \(id, kind\) ON DELETE CASCADE`).
				MatchString(body) {
				t.Errorf("%s is not bound to its secret by the id and the kind together:\n%s", test.table, body)
			}

			if !strings.Contains(text, deleteTrigger(test.trigger)) {
				t.Errorf("no trigger %q in the migrations", deleteTrigger(test.trigger))
			}

			own := regexp.MustCompile(`CREATE TRIGGER ` + test.table + `_delete_secret`)
			if test.table != test.trigger && own.MatchString(text) {
				t.Errorf("%s has a trigger of its own, which is one more than D1 allows", test.table)
			}
		})
	}
}

// TestKindsAreTheOnlyOnes: every table bound to a secret by a foreign key on id
// and kind is in the table above, so a new kind cannot skip the comparison.
func TestKindsAreTheOnlyOnes(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	bound := regexp.MustCompile(`FOREIGN KEY \(id, kind\) REFERENCES secrets \(id, kind\)`).FindAllString(text, -1)
	if len(bound) != len(kindTables()) {
		t.Errorf("%d tables are bound to a secret's kind, and %d are compared with a constant", len(bound), len(kindTables()))
	}

	triggers := regexp.MustCompile(`CREATE TRIGGER \w+_delete_secret AFTER DELETE ON`).FindAllString(text, -1)
	if len(triggers) != maxDeleteTriggers {
		t.Errorf("%d delete triggers, want %d: one for each kind but the access token, which has its grant's",
			len(triggers), maxDeleteTriggers)
	}

	seen := map[string]bool{}

	for _, test := range kindTables() {
		if seen[test.kind] {
			t.Errorf("kind %q is used by two tables", test.kind)
		}

		seen[test.kind] = true
	}

	secrets := tableBody(t, text, "secrets")
	if regexp.MustCompile(`kind\s*(=|IN|GLOB|LIKE)`).MatchString(secrets) {
		t.Errorf("secrets constrains the values of kind; Go owns that set:\n%s", secrets)
	}
}

// TestSecretSchemaShape holds the schema properties the store's SQL depends on
// that no Go value can show: uniqueness, NOT NULL columns that fail a conditional
// insert, and foreign keys that refuse deleting an invitation with accounts.
func TestSecretSchemaShape(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	tests := []struct {
		name    string
		pattern string
	}{
		{name: "a token's hash is unique", pattern: `CREATE TABLE secrets \(.*? hash BLOB NOT NULL UNIQUE CHECK`},
		{name: "(id, kind) is a foreign key target", pattern: `CREATE TABLE secrets \(.*? UNIQUE \(id, kind\) \);`},
		{name: "every secret expires", pattern: `CREATE TABLE secrets \(.*? expires_at INTEGER NOT NULL,`},
		{name: "revocation is a nullable time", pattern: `CREATE TABLE secrets \(.*? revoked_at INTEGER, created_at`},
		{name: "a login challenge is used once", pattern: `granted_from BLOB NOT NULL UNIQUE CHECK`},
		{name: "a session's account is NOT NULL: no account, no session",
			pattern: `CREATE TABLE sessions \(.*? user_id TEXT NOT NULL REFERENCES users \(id\) ON DELETE CASCADE,`},
		{name: "a session's passkey cascades",
			pattern: `CREATE TABLE sessions \(.*? credential_id TEXT NOT NULL REFERENCES credentials \(id\) ON DELETE CASCADE,`},
		{name: "a key's account is NOT NULL: no agent, no key",
			pattern: `CREATE TABLE api_keys \(.*? user_id TEXT NOT NULL REFERENCES users \(id\) ON DELETE CASCADE,`},
		{name: "a user's own key has no agent",
			pattern: `CREATE TABLE api_keys \(.*? agent_id TEXT REFERENCES agents \(id\) ON DELETE CASCADE,`},
		{name: "a key's scope is required", pattern: `CREATE TABLE api_keys \(.*? scope TEXT NOT NULL CHECK`},
		{name: "an invitation with accounts cannot be deleted",
			pattern: `invitation_id TEXT NOT NULL REFERENCES invitations \(id\),`},
		{name: "an invitation's creator may be gone",
			pattern: `created_by TEXT REFERENCES users \(id\) ON DELETE SET NULL,`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if !regexp.MustCompile(test.pattern).MatchString(text) {
				t.Errorf("no declaration matches %s; was the migration text changed?", test.pattern)
			}
		})
	}
}
