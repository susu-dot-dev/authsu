package store_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// orgs.name bounds BYTES and refuses NUL; orgs.kind and invitation_orgs.role are open-ended
// text Go owns (docs/DATABASE.md), so only their size is checked.

func orgWorstName(t *testing.T) input.OrgName {
	t.Helper()

	name, err := input.ParseOrgName(strings.Repeat("\U00010000", input.MaxOrgNameRunes))
	if err != nil {
		t.Fatalf("parse the longest organization name: %v", err)
	}

	return name
}

func longestAndShortest(values []string) (int, int) {
	lowest, highest := len(values[0]), len(values[0])

	for _, value := range values {
		lowest, highest = min(lowest, len(value)), max(highest, len(value))
	}

	return lowest, highest
}

func orgSchemaBounds(t *testing.T) []bound {
	t.Helper()

	lowestKind, highestKind := longestAndShortest([]string{input.OrgKindStandard, input.OrgKindSandbox})
	lowestRole, highestRole := longestAndShortest(input.OrgRoles())

	return []bound{
		{name: "orgs.name bytes",
			pattern: `CREATE TABLE orgs \(.*? name TEXT NOT NULL CHECK \(typeof\(name\) = 'text' ` +
				`AND instr\(name, char\(0\)\) = 0 AND length\(cast\(name AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`,
			lowest: 1, highest: len(orgWorstName(t).String()), exact: false},
		{name: "orgs.kind length",
			pattern: `CREATE TABLE orgs \(.*? kind TEXT NOT NULL CHECK \(typeof\(kind\) = 'text' ` +
				`AND length\(kind\) BETWEEN (\d+) AND (\d+)\)`,
			lowest: lowestKind, highest: highestKind, exact: false},
		{name: "invitation_orgs.role length",
			pattern: `CREATE TABLE invitation_orgs \(.*? role TEXT NOT NULL CHECK \(typeof\(role\) = 'text' ` +
				`AND length\(role\) BETWEEN (\d+) AND (\d+)\)`,
			lowest: lowestRole, highest: highestRole, exact: false},
	}
}

func TestOrgBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	for _, b := range orgSchemaBounds(t) {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			matches := regexp.MustCompile(b.pattern).FindAllStringSubmatch(text, -1)
			if len(matches) != 1 {
				t.Fatalf("%d CHECKs match %s, want exactly one; was the migration text changed?", len(matches), b.pattern)
			}

			checkBound(t, b, matches[0][1:])
		})
	}
}

func TestOrgBoundsAreMeaningful(t *testing.T) {
	t.Parallel()

	if got, want := len(orgWorstName(t).String()), input.MaxOrgNameRunes*4; got != want {
		t.Errorf("worst-case organization name is %d bytes, want %d", got, want)
	}

	_, err := input.ParseOrgName(strings.Repeat("\U00010000", input.MaxOrgNameRunes+1))
	if err == nil {
		t.Error("a name of one rune more than the maximum was accepted")
	}

	for _, raw := range []string{"\x00", "x\x00y", "org\x00" + strings.Repeat("x", 4096)} {
		_, err = input.ParseOrgName(raw)
		if err == nil {
			t.Errorf("a name holding NUL was accepted: %q", raw[:min(len(raw), 8)])
		}
	}
}

func TestOrgKindsMatchTheMigration(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	tests := []struct {
		name    string
		pattern string
	}{
		{"a user belongs only to a standard organization",
			`org_kind TEXT NOT NULL DEFAULT '` + store.OrgKindStandard + `' ` +
				`CHECK \(org_kind = '` + store.OrgKindStandard + `'\)`},
		{"an agent is confined only to a sandbox",
			`sandbox_kind TEXT NOT NULL DEFAULT '` + store.OrgKindSandbox + `' ` +
				`CHECK \(sandbox_kind = '` + store.OrgKindSandbox + `'\)`},
		{"an invitation names only a standard organization",
			`CREATE TABLE invitation_orgs \(.*? kind TEXT NOT NULL DEFAULT '` + store.OrgKindStandard +
				`' CHECK \(kind = '` + store.OrgKindStandard + `'\)`},
		{"a sandbox expires",
			`CHECK \(kind <> '` + store.OrgKindSandbox + `' OR expires_at IS NOT NULL\)`},
		{"a standard organization does not expire",
			`CHECK \(kind <> '` + store.OrgKindStandard + `' OR expires_at IS NULL\)`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if !regexp.MustCompile(test.pattern).MatchString(text) {
				t.Errorf("no declaration matches %s; was the migration text changed?", test.pattern)
			}
		})
	}

	if store.OrgKindStandard != input.OrgKindStandard || store.OrgKindSandbox != input.OrgKindSandbox ||
		store.OrgRoleMember != input.OrgRoleMember || store.OrgRoleAdmin != input.OrgRoleAdmin {
		t.Error("a store constant differs from the value the input parser accepts")
	}
}

// TestOrgSchemaShape holds the schema parts the store's SQL depends on that no Go value shows:
// the keys, the cascades, and the NOT NULL columns that fail a matchless conditional insert.
func TestOrgSchemaShape(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	tests := []struct {
		name    string
		pattern string
	}{
		{"an organization's kind and id are a foreign key target", `CREATE TABLE orgs \(.*? UNIQUE \(id, kind\) \);`},
		{"an organization's creator is required and is never deleted",
			`CREATE TABLE orgs \(.*? created_by TEXT NOT NULL REFERENCES users \(id\),`},
		{"a user's membership is on the id and the kind, with no ON DELETE action",
			`FOREIGN KEY \(org_id, org_kind\) REFERENCES orgs \(id, kind\) DEFERRABLE INITIALLY DEFERRED \);`},
		{"a user belongs to one", `org_id TEXT NOT NULL, org_kind TEXT NOT NULL`},
		{"an agent's sandbox is on the id and the kind and cascades",
			`FOREIGN KEY \(sandbox_id, sandbox_kind\) REFERENCES orgs \(id, kind\) ON DELETE CASCADE`},
		{"an agent may belong to none", `sandbox_id TEXT, sandbox_kind TEXT NOT NULL`},
		{"an administrator is one row per user and organization",
			`CREATE TABLE org_admins \(.*? PRIMARY KEY \(org_id, user_id\) \) WITHOUT ROWID;`},
		{"an administrator row dies with its organization",
			`CREATE TABLE org_admins \( org_id TEXT NOT NULL REFERENCES orgs \(id\) ON DELETE CASCADE,`},
		{"an administrator row dies with its user",
			`user_id TEXT NOT NULL REFERENCES users \(id\) ON DELETE CASCADE, created_at`},
		// SQLite lets a bare TEXT PRIMARY KEY hold NULL, so NOT NULL is spelled out.
		{"an invitation names at most one organization, which goes with the invitation",
			`CREATE TABLE invitation_orgs \( invitation_id TEXT NOT NULL PRIMARY KEY ` +
				`REFERENCES invitations \(id\) ON DELETE CASCADE,`},
		{"the organization an invitation names is on the id and the kind, with no ON DELETE action",
			`CREATE TABLE invitation_orgs \(.*? FOREIGN KEY \(org_id, kind\) REFERENCES orgs \(id, kind\) \);`},
		{"the organization an invitation names is required",
			`CREATE TABLE invitation_orgs \(.*? org_id TEXT NOT NULL, kind TEXT`},

		{"the members of an organization are indexed in the order they are listed",
			`CREATE INDEX users_org_id ON users \(org_id, id\);`},
		{"the agents of a sandbox are indexed",
			`CREATE INDEX agents_sandbox_id ON agents \(sandbox_id\) WHERE sandbox_id IS NOT NULL;`},
		{"the sandbox limit is indexed",
			`CREATE INDEX orgs_created_by ON orgs \(created_by, kind, expires_at\);`},
		{"expired sandboxes are indexed for scheduled cleanup",
			`CREATE INDEX orgs_sandbox_expires_at ON orgs \(expires_at, id\) WHERE expires_at IS NOT NULL;`},
		{"the administrators of a user are indexed", `CREATE INDEX org_admins_user_id ON org_admins \(user_id\);`},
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
