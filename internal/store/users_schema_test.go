package store_test

import (
	"regexp"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
)

func userSchemaBounds() []bound {
	return []bound{
		// The auth layer defines the admin role and this package cannot import it.
		{name: "user role length",
			pattern: `CREATE TABLE users \(.*? role TEXT NOT NULL CHECK \(instr\(role, char\(0\)\) = 0 ` +
				`AND length\(cast\(role AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`,
			lowest: 1, highest: len(userAdminRole), exact: false},

		// NULL is "not revoked", which the revoke guard relies on.
		{name: "users.revoked_at is a nullable integer",
			pattern: `CREATE TABLE users \(.*?revoked_at INTEGER, created_at INTEGER NOT NULL,`,
			lowest:  0, highest: 0, exact: false},

		{name: "users.name bytes",
			pattern: `CREATE TABLE users \(.*? name TEXT NOT NULL DEFAULT '' ` +
				`CHECK \(instr\(name, char\(0\)\) = 0 AND length\(cast\(name AS BLOB\)\) <= (\d+)\)`,
			lowest: 0, highest: input.MaxAccountNameBytes, exact: false},

		{name: "users.email bytes",
			pattern: `CREATE TABLE users \(.*? email TEXT NOT NULL DEFAULT '' ` +
				`CHECK \(instr\(email, char\(0\)\) = 0 AND length\(cast\(email AS BLOB\)\) <= (\d+)\)`,
			lowest: 0, highest: input.MaxEmailBytes, exact: false},

		{name: "users.picture bytes",
			pattern: `CREATE TABLE users \(.*? picture TEXT NOT NULL DEFAULT '' ` +
				`CHECK \(instr\(picture, char\(0\)\) = 0 AND length\(cast\(picture AS BLOB\)\) <= (\d+)\)`,
			lowest: 0, highest: input.MaxPictureBytes, exact: false},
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
