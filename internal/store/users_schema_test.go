package store_test

import (
	"regexp"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
)

func userSchemaBounds() []bound {
	return []bound{
		// The auth layer defines the admin role and this package cannot import it.
		{name: "user role length", pattern: `length\(role\) BETWEEN (\d+) AND (\d+)`,
			lowest: 1, highest: len(userAdminRole), exact: false},

		// NULL is "not revoked", which the revoke guard relies on.
		{name: "users.revoked_at is a nullable integer",
			pattern: `CREATE TABLE users \(.*?revoked_at INTEGER, created_at INTEGER NOT NULL,`,
			lowest:  0, highest: 0, exact: false},

		{name: "users.name bytes",
			pattern: `ALTER TABLE users ADD COLUMN name TEXT NOT NULL DEFAULT '' ` +
				`CHECK \(typeof\(name\) = 'text' AND instr\(name, char\(0\)\) = 0 ` +
				`AND length\(cast\(name AS BLOB\)\) <= (\d+)\)`,
			lowest: input.MaxAccountNameBytes, highest: input.MaxAccountNameBytes, exact: true},

		{name: "users.email bytes",
			pattern: `ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT '' ` +
				`CHECK \(typeof\(email\) = 'text' AND instr\(email, char\(0\)\) = 0 ` +
				`AND length\(cast\(email AS BLOB\)\) <= (\d+)\)`,
			lowest: input.MaxEmailBytes, highest: 256, exact: false},

		{name: "users.picture bytes",
			pattern: `ALTER TABLE users ADD COLUMN picture TEXT NOT NULL DEFAULT '' ` +
				`CHECK \(typeof\(picture\) = 'text' AND instr\(picture, char\(0\)\) = 0 ` +
				`AND length\(cast\(picture AS BLOB\)\) <= (\d+)\)`,
			lowest: input.MaxPictureBytes, highest: input.MaxPictureBytes, exact: true},
	}
}

func TestUserBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	for _, b := range userSchemaBounds() {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			matches := regexp.MustCompile(b.pattern).FindAllStringSubmatch(text, -1)
			if len(matches) == 0 {
				t.Fatalf("no CHECK matches %s; was the migration text changed?", b.pattern)
			}

			for _, match := range matches {
				checkBound(t, b, match[1:])
			}
		})
	}
}
