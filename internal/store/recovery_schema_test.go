//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"strings"
	"testing"
)

// TestRecoveryInvitationChecks runs migration 0012's rules: the type and the target stand or fall together, and a
// redemption is recorded only on an invitation that names an account.
func TestRecoveryInvitationChecks(t *testing.T) {
	t.Parallel()

	const insertSecretRow = "INSERT INTO secrets (id, kind, hash, expires_at, created_at) " +
		"VALUES ('01900000-0000-7000-8000-0000000c3001', 'invitation', ?, 9, 1)"

	tests := []struct {
		name    string
		columns string
		values  string
		refused string // what the error names, "" for accepted
	}{
		{name: "a recovery that names an account", columns: "type, target_user_id", values: "'recovery', '" + rcAda + "'"},
		{name: "a member invitation that names none", columns: "type", values: "'member'"},
		{name: "a recovery that names none", columns: "type", values: "'recovery'", refused: "CHECK"},
		{name: "a member invitation that names an account", columns: "type, target_user_id",
			values: "'member', '" + rcAda + "'", refused: "CHECK"},
		{name: "a first-run invitation that names an account", columns: "type, target_user_id",
			values: "'first_run', '" + rcAda + "'", refused: "CHECK"},
		{name: "a recovery in another case", columns: "type, target_user_id",
			values: "'Recovery', '" + rcAda + "'", refused: "CHECK"},
		{name: "a recovery that names an account that does not exist", columns: "type, target_user_id",
			values: "'recovery', '" + rcUnknown + "'", refused: "FOREIGN KEY"},
		{name: "a redeemed recovery", columns: "type, target_user_id, redeemed_at",
			values: "'recovery', '" + rcAda + "', 5"},
		{name: "a redemption on a member invitation", columns: "type, redeemed_at", values: "'member', 5",
			refused: "CHECK"},
		{name: "a redemption on an invitation that names none, as a recovery", columns: "type, redeemed_at",
			values: "'recovery', 5", refused: "CHECK"},
		{name: "a redemption time that is text", columns: "type, target_user_id, redeemed_at",
			values: "'recovery', '" + rcAda + "', 'soon'", refused: "CHECK"},
		{name: "a redemption time that is a float", columns: "type, target_user_id, redeemed_at",
			values: "'recovery', '" + rcAda + "', 5.5", refused: "CHECK"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := rcDB(t)
			db.must(insertSecretRow, hashOf(70))

			err := db.try("INSERT INTO invitations (id, kind, " + test.columns + ") VALUES " +
				"('01900000-0000-7000-8000-0000000c3001', 'invitation', " + test.values + ")")

			switch {
			case test.refused == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case test.refused != "" && (err == nil || !strings.Contains(err.Error(), test.refused)):
				t.Fatalf("error = %v, want one naming %q", err, test.refused)
			}
		})
	}
}

// An account a recovery names cannot be deleted from under it.
func TestARecoveryKeepsItsAccount(t *testing.T) {
	t.Parallel()

	r := rcReady(t)

	err := r.db.try("DELETE FROM users WHERE id = ?", rcAda)
	if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Fatalf("deleting a recovery's account = %v, want a foreign key refusal", err)
	}
}

// An account cannot be moved off a recovery or onto one by editing the columns that tie them.
func TestARecoveryCannotBecomeARegistrationInvitation(t *testing.T) {
	t.Parallel()

	r := rcReady(t)

	for _, update := range []string{
		"UPDATE invitations SET type = 'member' WHERE id = ?",
		"UPDATE invitations SET target_user_id = NULL WHERE id = ?",
	} {
		err := r.db.try(update, rcInv(1))
		if err == nil || !strings.Contains(err.Error(), "CHECK") {
			t.Errorf("%s = %v, want a CHECK refusal", update, err)
		}
	}
}
