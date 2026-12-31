package store_test

import (
	"regexp"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the seam between the secret kinds in Go and the schema: each kind's
// constant must equal the literal its table's CHECK fixes, and its delete trigger
// must remove only a secret of that kind. Like schema_test.go it reads the
// migration's text; execution is checked by the e2e tests.

// kindTables is every kind with the table holding its own row. Secret cleanup on owner deletes is handled by
// BEFORE DELETE triggers on users, agents and credentials; oauth_grants keeps one AFTER DELETE trigger for
// oauth_access_tokens so deleting a grant from secrets removes its access tokens' secrets too.
func kindTables() []struct{ table, kind string } {
	return []struct{ table, kind string }{
		{table: tableInvitations, kind: store.KindInvitation},
		{table: tableRecoveryTokens, kind: store.KindRecovery},
		{table: "sessions", kind: store.KindSession},
		{table: tableAPIKeys, kind: store.KindAPIKey},
		{table: tableOAuthGrants, kind: store.KindOAuthGrant},
		{table: tableOAuthAccess, kind: store.KindOAuthAccess},
	}
}

const (
	tableInvitations    = "invitations"
	tableRecoveryTokens = "recovery_tokens"
	tableAPIKeys        = "api_keys"
	tableAgents         = "agents"
	tableApprovals      = "approvals"
	tableCredentials    = "credentials"
	tablePictures       = "pictures"
	tableOrgAdmins      = "org_admins"
	tableOrgs           = "orgs"
	tableUsers          = "users"
	tableSecrets        = "secrets"
	tableOAuthGrants    = "oauth_grants"
	tableOAuthAccess    = "oauth_access_tokens"
)

func tableBody(t *testing.T, text, table string) string {
	t.Helper()

	match := regexp.MustCompile(`CREATE TABLE ` + table + ` \((.*?) \)(?: WITHOUT ROWID)?(?:, STRICT| STRICT)?;`).
		FindStringSubmatch(text)
	if match == nil {
		t.Fatalf("no CREATE TABLE %s in the migrations", table)
	}

	return match[1]
}

// TestKindsMatchTheMigration holds that each Go kind constant is the literal its
// table fixes in DEFAULT and CHECK and that its foreign key is on id and kind together.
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

	// Only oauth_grants keeps an AFTER DELETE trigger on a secret subtype; owner cleanup lives in BEFORE DELETE
	// triggers on users, agents and credentials so DELETE FROM secrets never nears D1's trigger nesting limit.
	afterSecretTriggers := regexp.MustCompile(`CREATE TRIGGER \w+ AFTER DELETE ON \w+ BEGIN DELETE FROM secrets`).
		FindAllString(text, -1)
	if len(afterSecretTriggers) != 1 {
		t.Errorf("%d AFTER DELETE secret triggers, want 1 (oauth_grants_delete_access_secrets)", len(afterSecretTriggers))
	}

	for _, owner := range []string{tableCredentials, tableAgents, tableUsers} {
		want := `CREATE TRIGGER ` + owner + `_before_delete_secrets BEFORE DELETE ON ` + owner
		if !regexp.MustCompile(want).MatchString(text) {
			t.Errorf("missing trigger %s", want)
		}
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
// insert, and composite ownership foreign keys.
func TestSecretSchemaShape(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	tests := []struct {
		name    string
		pattern string
	}{
		{name: "a token's hash is unique", pattern: `CREATE TABLE secrets \(.*? hash BLOB NOT NULL UNIQUE CHECK`},
		{name: "(id, kind) is a foreign key target", pattern: `CREATE TABLE secrets \(.*? UNIQUE \(id, kind\) \) STRICT;`},
		{name: "every secret expires", pattern: `CREATE TABLE secrets \(.*? expires_at INTEGER NOT NULL,`},
		{name: "revocation is a nullable time", pattern: `CREATE TABLE secrets \(.*? revoked_at INTEGER, created_at`},
		{name: "a login challenge is used once", pattern: `granted_from BLOB NOT NULL UNIQUE CHECK`},
		{name: "a session's account is NOT NULL: no account, no session",
			pattern: `CREATE TABLE sessions \(.*? user_id TEXT NOT NULL REFERENCES users \(id\) ON DELETE CASCADE,`},
		{name: "a session's passkey belongs to its owner and cascades",
			pattern: `CREATE TABLE sessions \(.*? FOREIGN KEY \(user_id, credential_id\) ` +
				`REFERENCES credentials \(user_id, id\) ON DELETE CASCADE`},
		{name: "a key's account is NOT NULL: no agent, no key",
			pattern: `CREATE TABLE api_keys \(.*? user_id TEXT NOT NULL REFERENCES users \(id\) ON DELETE CASCADE,`},
		{name: "a key's agent belongs to its owner and cascades",
			pattern: `CREATE TABLE api_keys \(.*? FOREIGN KEY \(user_id, agent_id\) ` +
				`REFERENCES agents \(user_id, id\) ON DELETE CASCADE`},
		{name: "a key's scope is required", pattern: `CREATE TABLE api_keys \(.*? scope TEXT NOT NULL CHECK`},
		{name: "an invitation tracks its uses within its cap",
			pattern: `CREATE TABLE invitations \(.*? uses INTEGER NOT NULL DEFAULT 0 ` +
				`CHECK \(uses >= 0 AND uses <= num_invites\),`},
		{name: "a recovery token belongs to its target user and cascades",
			pattern: `CREATE TABLE recovery_tokens \(.*? target_user_id TEXT NOT NULL ` +
				`REFERENCES users \(id\) ON DELETE CASCADE,`},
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
