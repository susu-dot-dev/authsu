package store_test

import (
	"regexp"
	"testing"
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
