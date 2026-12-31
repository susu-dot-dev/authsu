//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"strings"
	"testing"
)

// TestRecoveryTokenChecks runs recovery_tokens' schema rules: kind is fixed to recovery, target_user_id must name an
// existing user, and redeemed_at rejects non-integers under STRICT mode.
func TestRecoveryTokenChecks(t *testing.T) {
	t.Parallel()

	const insertSecretRow = "INSERT INTO secrets (id, kind, hash, expires_at, created_at) " +
		"VALUES ('01900000-0000-7000-8000-0000000c3001', 'recovery', ?, 9, 1)"

	tests := []struct {
		name    string
		columns string
		values  string
		refused string // what the error names, "" for accepted
	}{
		{name: "a recovery that names an account", columns: "target_user_id", values: "'" + rcAda + "'"},
		{name: "a recovery that names none", columns: "target_user_id", values: "NULL", refused: "NOT NULL"},
		{name: "a recovery that names an account that does not exist", columns: "target_user_id",
			values: "'" + rcUnknown + "'", refused: "FOREIGN KEY"},
		{name: "a redeemed recovery", columns: "target_user_id, redeemed_at",
			values: "'" + rcAda + "', 5"},
		{name: "a redemption time that is text", columns: "target_user_id, redeemed_at",
			values: "'" + rcAda + "', 'soon'", refused: "cannot store TEXT"},
		{name: "a redemption time that is a float", columns: "target_user_id, redeemed_at",
			values: "'" + rcAda + "', 5.5", refused: "cannot store REAL"},
		{name: "a wrong secret kind", columns: "kind, target_user_id",
			values: "'invitation', '" + rcAda + "'", refused: "CHECK"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := rcDB(t)
			db.must(insertSecretRow, hashOf(70))

			query := "INSERT INTO recovery_tokens (id, " + test.columns + ") VALUES " +
				"('01900000-0000-7000-8000-0000000c3001', " + test.values + ")"
			if !strings.Contains(test.columns, "kind") {
				query = "INSERT INTO recovery_tokens (id, kind, " + test.columns + ") VALUES " +
					"('01900000-0000-7000-8000-0000000c3001', 'recovery', " + test.values + ")"
			}

			err := db.try(query)

			switch {
			case test.refused == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case test.refused != "" && (err == nil || !strings.Contains(err.Error(), test.refused)):
				t.Fatalf("error = %v, want one naming %q", err, test.refused)
			}
		})
	}
}

// Deleting a user removes their recovery tokens and their secrets cleanly through BEFORE DELETE ON users.
func TestDeletingAUserRemovesItsRecoveryTokens(t *testing.T) {
	t.Parallel()

	r := rcReady(t)
	r.db.must("DELETE FROM users WHERE id = ?", rcAda)

	if got := r.db.count("SELECT count(*) FROM recovery_tokens WHERE target_user_id = ?", rcAda); got != 0 {
		t.Errorf("recovery_tokens left = %d, want 0", got)
	}

	if got := r.db.count("SELECT count(*) FROM secrets WHERE id = ?", rcInv(1)); got != 0 {
		t.Errorf("recovery secret left = %d, want 0", got)
	}
}

// A recovery token cannot be changed to another secret kind or detached from its target account.
func TestARecoveryCannotBecomeARegistrationInvitation(t *testing.T) {
	t.Parallel()

	r := rcReady(t)

	for _, test := range []struct {
		update, refused string
	}{
		{"UPDATE recovery_tokens SET kind = 'invitation' WHERE id = ?", "CHECK"},
		{"UPDATE recovery_tokens SET target_user_id = NULL WHERE id = ?", "NOT NULL"},
	} {
		err := r.db.try(test.update, rcInv(1))
		if err == nil || !strings.Contains(err.Error(), test.refused) {
			t.Errorf("%s = %v, want a %s refusal", test.update, err, test.refused)
		}
	}
}
