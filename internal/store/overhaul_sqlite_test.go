package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	ovUser1   = "01900000-0000-7000-8000-0000000e0001"
	ovUser2   = "01900000-0000-7000-8000-0000000e0002"
	ovOrg1    = "01900000-0000-7000-8000-0000000e0010"
	ovSandbox = "01900000-0000-7000-8000-0000000e0011"
	ovInv1    = "01900000-0000-7000-8000-0000000e0020"
	ovInv2    = "01900000-0000-7000-8000-0000000e0021"
	ovRec1    = "01900000-0000-7000-8000-0000000e0022"
	ovCred1   = "01900000-0000-7000-8000-0000000e0030"
	ovCred2   = "01900000-0000-7000-8000-0000000e0031"
	ovSess1   = "01900000-0000-7000-8000-0000000e0040"
	ovPic1    = "01900000-0000-7000-8000-0000000e0050"
	ovPic2    = "01900000-0000-7000-8000-0000000e0051"
	ovAgent1  = "01900000-0000-7000-8000-0000000e0060"
	ovKey1    = "01900000-0000-7000-8000-0000000e0070"
	ovGrant1  = "01900000-0000-7000-8000-0000000e0080"
	ovAccess1 = "01900000-0000-7000-8000-0000000e0081"
	ovAppr1   = "01900000-0000-7000-8000-0000000e0090"
	ovAudit1  = "01900000-0000-7000-8000-0000000e00a0"
)

func seedPre0018World(db testDB) {
	db.t.Helper()

	exp := farFuture.Unix()
	db.seedAll(seedPre0018Core(exp)...)
	db.seedAll(seedPre0018Extras(exp)...)
}

func seedPre0018Core(exp int64) []store.Statement {
	return []store.Statement{
		{Query: "INSERT INTO secrets VALUES (?, 'invitation', ?, ?, NULL, 100)", Args: []any{ovInv1, hashOf(1), exp}},
		{Query: "INSERT INTO invitations (id, kind, type, label, num_invites) " +
			"VALUES (?, 'invitation', 'first_run', '', 1)", Args: []any{ovInv1}},
		{Query: "INSERT INTO users (id, user_handle, role, invitation_id, name, email, picture, " +
			"created_at, org_id) VALUES (?, ?, 'admin', ?, 'Alice', 'a@e.test', '', 100, ?)",
			Args: []any{ovUser1, hashOf(11), ovInv1, ovOrg1}},
		{Query: "INSERT INTO orgs VALUES (?, 'standard', 'Org 1', ?, NULL, 100)", Args: []any{ovOrg1, ovUser1}},
		{Query: "INSERT INTO org_admins VALUES (?, ?, 100)", Args: []any{ovOrg1, ovUser1}},
		{Query: "INSERT INTO secrets VALUES (?, 'invitation', ?, ?, NULL, 101)", Args: []any{ovInv2, hashOf(2), exp}},
		{Query: "INSERT INTO invitations (id, kind, type, label, num_invites, created_by) " +
			"VALUES (?, 'invitation', 'member', 'team', 5, ?)", Args: []any{ovInv2, ovUser1}},
		{Query: "INSERT INTO invitation_orgs VALUES (?, ?, 'standard', 'member', 101)", Args: []any{ovInv2, ovOrg1}},
		{Query: "INSERT INTO users (id, user_handle, role, invitation_id, name, email, picture, " +
			"created_at, org_id) VALUES (?, ?, 'member', ?, 'Bob', 'b@e.test', 'sprite:cat', 102, ?)",
			Args: []any{ovUser2, hashOf(12), ovInv2, ovOrg1}},
		{Query: "INSERT INTO secrets VALUES (?, 'invitation', ?, ?, NULL, 103)", Args: []any{ovRec1, hashOf(3), exp}},
		{Query: "INSERT INTO invitations (id, kind, type, num_invites, created_by, target_user_id, " +
			"redeemed_at) VALUES (?, 'invitation', 'recovery', 1, ?, ?, 104)", Args: []any{ovRec1, ovUser1, ovUser2}},
		{Query: "INSERT INTO pictures VALUES (?, ?, ?, 105)", Args: []any{ovPic1, ovUser1, strings.Repeat("a", 32)}},
		{Query: "INSERT INTO pictures VALUES (?, ?, ?, 106)", Args: []any{ovPic2, ovUser1, strings.Repeat("b", 32)}},
		{Query: "UPDATE users SET picture = '', picture_id = ? WHERE id = ?", Args: []any{ovPic1, ovUser1}},
		{Query: "INSERT INTO orgs VALUES (?, 'sandbox', 'SB 1', ?, ?, 107)", Args: []any{ovSandbox, ovUser1, exp}},
		{Query: "INSERT INTO org_admins VALUES (?, ?, 107)", Args: []any{ovSandbox, ovUser1}},
	}
}

func seedPre0018Extras(exp int64) []store.Statement {
	return []store.Statement{
		{Query: "INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, " +
			"created_at, enrollment_challenge) VALUES (?, ?, ?, ?, 0, '{}', 108, ?)",
			Args: []any{ovCred1, hashOf(21), ovUser1, hashOf(31), hashOf(61)}},
		{Query: "INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, " +
			"created_at, enrollment_challenge) VALUES (?, ?, ?, ?, 0, '{}', 108, NULL)",
			Args: []any{ovCred2, hashOf(22), ovUser2, hashOf(32)}},
		{Query: "INSERT INTO secrets VALUES (?, 'session', ?, ?, NULL, 109)", Args: []any{ovSess1, hashOf(4), exp}},
		{Query: "INSERT INTO sessions (id, kind, user_id, credential_id, granted_from) " +
			"VALUES (?, 'session', ?, ?, ?)", Args: []any{ovSess1, ovUser1, ovCred1, hashOf(71)}},
		{Query: `INSERT INTO agents (id, user_id, name, scopes, app_scopes, picture, picture_id, ` +
			`sandbox_id, created_at) VALUES (?, ?, 'Bot', '["key:read"]', '["pages:read"]', '', ?, ?, 110)`,
			Args: []any{ovAgent1, ovUser1, ovPic2, ovSandbox}},
		{Query: "INSERT INTO agent_labels VALUES (?, 'prod')", Args: []any{ovAgent1}},
		{Query: "INSERT INTO secrets VALUES (?, 'api_key', ?, ?, NULL, 111)", Args: []any{ovKey1, hashOf(5), exp}},
		{Query: `INSERT INTO api_keys VALUES (?, 'api_key', ?, ?, 'k', '["key:read"]')`,
			Args: []any{ovKey1, ovUser1, ovAgent1}},
		{Query: "INSERT INTO secrets VALUES (?, 'oauth_grant', ?, ?, NULL, 112)", Args: []any{ovGrant1, hashOf(6), exp}},
		{Query: "INSERT INTO oauth_grants_v4 VALUES (?, 'oauth_grant', ?, 'agent', ?, 'cid', 'cname', " +
			"'https://e.test/cb', 'https://e.test', 'openid', ?, NULL, 112, ?)",
			Args: []any{ovGrant1, ovUser1, ovAgent1, strings.Repeat("c", 43), hashOf(41)}},
		{Query: "INSERT INTO secrets VALUES (?, 'oauth_access', ?, ?, NULL, 113)", Args: []any{ovAccess1, hashOf(7), exp}},
		{Query: "INSERT INTO oauth_access_tokens_v4 VALUES (?, 'oauth_access', 'openid', ?, " +
			"'https://e.test', 0)", Args: []any{ovAccess1, ovGrant1}},
		{Query: "INSERT INTO approvals (id, user_id, route, request_hash, details, level, target_kind, " +
			"target_id, sealing_key, requester_kind, requester_secret_id, created_at, expires_at, approved_at, " +
			"proof_challenge, proof_credential_id) VALUES (?, ?, 'POST /x', ?, '{}', 'user', 'none', NULL, ?, " +
			"'session', ?, 114, 999, 115, ?, ?)",
			Args: []any{ovAppr1, ovUser1, hashOf(51), make([]byte, 33), ovSess1, hashOf(52), ovCred1}},
		{Query: "INSERT INTO audit_events (id, at, type, user_id, credential_kind, secret_id, target_id) " +
			"VALUES (?, 104, 'account.recover', ?, 'invitation', ?, ?)", Args: []any{ovAudit1, ovUser2, ovRec1, ovCred2}},
	}
}

func TestMigration0018SchemaOverhaul(t *testing.T) {
	t.Parallel()

	db := openDB(t, "0017_audit_invitation_backfill.sql")
	seedPre0018World(db)

	seqBefore := db.count("SELECT seq FROM sqlite_sequence WHERE name = 'profile_pending'")
	pendingBefore := db.count("SELECT count(*) FROM profile_pending")

	db.apply(migrationPath(t, "0018_schema_overhaul.sql"))

	if got := db.count("SELECT count(*) FROM pragma_foreign_key_check"); got != 0 {
		t.Fatalf("PRAGMA foreign_key_check found %d violations", got)
	}

	if got := db.count("SELECT seq FROM sqlite_sequence WHERE name = 'profile_pending'"); got != seqBefore {
		t.Errorf("profile_pending sqlite_sequence = %d, want %d", got, seqBefore)
	}

	if got := db.count("SELECT count(*) FROM profile_pending"); got != pendingBefore {
		t.Errorf("profile_pending rows = %d, want %d", got, pendingBefore)
	}

	wantCounts := map[string]int{
		tableSecrets: 7, tableOrgs: 2, tableUsers: 2, tablePictures: 2, tableOrgAdmins: 2,
		tableInvitations: 2, "invitation_orgs": 1, tableRecoveryTokens: 1,
		tableCredentials: 2, "sessions": 1, tableAgents: 1, "agent_labels": 1,
		tableAPIKeys: 1, tableOAuthGrants: 1, tableOAuthAccess: 1,
		tableApprovals: 1, "audit_events": 1,
	}
	for table, want := range wantCounts {
		if got := db.count("SELECT count(*) FROM " + table); got != want {
			t.Errorf("%s rows = %d, want %d", table, got, want)
		}
	}

	if got := db.count("SELECT uses FROM invitations WHERE id = ?", ovInv1); got != 1 {
		t.Errorf("inv1 uses = %d, want 1", got)
	}

	if got := db.count("SELECT uses FROM invitations WHERE id = ?", ovInv2); got != 1 {
		t.Errorf("inv2 uses = %d, want 1", got)
	}

	if got := db.count("SELECT count(*) FROM secrets WHERE id = ? AND kind = 'recovery'", ovRec1); got != 1 {
		t.Error("recovery secret did not migrate to kind = 'recovery'")
	}

	gotAudit := db.count("SELECT count(*) FROM audit_events WHERE id = ? AND credential_kind = 'recovery'", ovAudit1)
	if gotAudit != 1 {
		t.Error("account.recover audit event did not migrate to credential_kind = 'recovery'")
	}
}

func TestCompositeOwnershipForeignKeys(t *testing.T) {
	t.Parallel()

	db := openDB(t, "0017_audit_invitation_backfill.sql")
	seedPre0018World(db)
	db.apply(migrationPath(t, "0018_schema_overhaul.sql"))

	const (
		freshSess  = "01900000-0000-7000-8000-0000000e0101"
		freshKey   = "01900000-0000-7000-8000-0000000e0102"
		freshGrant = "01900000-0000-7000-8000-0000000e0103"
		freshAppr  = "01900000-0000-7000-8000-0000000e0104"
		freshAgent = "01900000-0000-7000-8000-0000000e0105"
	)

	db.must("INSERT INTO secrets VALUES (?, 'session', ?, ?, NULL, 100)", freshSess, hashOf(101), farFuture.Unix())
	db.must("INSERT INTO secrets VALUES (?, 'api_key', ?, ?, NULL, 100)", freshKey, hashOf(102), farFuture.Unix())
	db.must("INSERT INTO secrets VALUES (?, 'oauth_grant', ?, ?, NULL, 100)", freshGrant, hashOf(103), farFuture.Unix())

	tests := []struct {
		name  string
		query string
		args  []any
	}{
		{"users.picture_id from another user", "UPDATE users SET picture = '', picture_id = ? WHERE id = ?",
			[]any{ovPic1, ovUser2}},
		{"agents.picture_id from another user",
			`INSERT INTO agents (id, user_id, name, scopes, picture, picture_id, created_at) ` +
				`VALUES (?, ?, 'Bad', '[]', '', ?, 100)`, []any{freshAgent, ovUser2, ovPic1}},
		{"api_keys.agent_id from another user",
			`INSERT INTO api_keys VALUES (?, 'api_key', ?, ?, 'k', '[]')`, []any{freshKey, ovUser2, ovAgent1}},
		{"oauth_grants.agent_id from another user",
			"INSERT INTO oauth_grants VALUES (?, 'oauth_grant', ?, 'agent', ?, 'c', 'C', 'https://e.test/cb', " +
				"'https://e.test', 'openid', ?, NULL, 100, ?)",
			[]any{freshGrant, ovUser2, ovAgent1, strings.Repeat("d", 43), hashOf(104)}},
		{"sessions.credential_id from another user",
			"INSERT INTO sessions VALUES (?, 'session', ?, ?, ?)", []any{freshSess, ovUser1, ovCred2, hashOf(105)}},
		{"approvals.proof_credential_id from another user",
			"INSERT INTO approvals (id, user_id, route, request_hash, details, level, target_kind, target_id, " +
				"requester_kind, requester_secret_id, created_at, expires_at, approved_at, proof_challenge, " +
				"proof_credential_id) VALUES (?, ?, 'POST /x', ?, '{}', 'user', 'none', NULL, 'session', ?, " +
				"100, 200, 101, ?, ?)", []any{freshAppr, ovUser1, hashOf(106), ovSess1, hashOf(107), ovCred2}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := db.try(test.query, test.args...)
			if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
				t.Fatalf("err = %v, want FOREIGN KEY failure", err)
			}
		})
	}
}

func TestStrictTablesAndNotNullPrimaryKeys(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")

	err := db.try("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (NULL, 'session', ?, 10, 1)",
		hashOf(201))
	if err == nil || !strings.Contains(err.Error(), "NOT NULL") {
		t.Errorf("NULL secret id = %v, want NOT NULL refusal", err)
	}

	err = db.try("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'session', ?, 'never', 1)",
		ovSess1, hashOf(202))
	if err == nil || !strings.Contains(err.Error(), "cannot store TEXT") {
		t.Errorf("text expires_at = %v, want STRICT refusal", err)
	}
}

func TestDeleteExpiredSecretsOnSQLite(t *testing.T) {
	t.Parallel()

	db := openDB(t, "0017_audit_invitation_backfill.sql")
	seedPre0018World(db)
	db.apply(migrationPath(t, "0018_schema_overhaul.sql"))

	// Expire the invitation, recovery, session, api key and grant (keeping oauth_access future so we also
	// verify oauth_grants_delete_access_secrets sweeps its child access-token secret when the grant expires).
	cutoff := now.Add(time.Hour)
	db.must("UPDATE secrets SET expires_at = ? WHERE id IN (?, ?, ?, ?, ?)",
		cutoff.Unix()-1, ovInv1, ovRec1, ovSess1, ovKey1, ovGrant1)

	first, err := db.store().DeleteExpiredSecrets(t.Context(), cutoff, 2)
	checkErr(t, err, nil)

	if first != 2 {
		t.Fatalf("first batch deleted = %d, want 2", first)
	}

	rest, err := db.store().DeleteExpiredSecrets(t.Context(), cutoff, 50)
	checkErr(t, err, nil)

	if rest != 3 {
		t.Fatalf("second batch deleted = %d, want 3", rest)
	}

	// Only ovInv2 (unexpired) should remain; ovAccess1 was cleaned up by oauth_grants_delete_access_secrets.
	if got := db.count("SELECT count(*) FROM secrets"); got != 1 {
		t.Errorf("remaining secrets = %d, want 1", got)
	}

	if got := db.count("SELECT count(*) FROM users"); got != 2 {
		t.Errorf("users = %d, want 2 (sweeping invitations must keep accounts)", got)
	}
}

func TestDeleteExpiredSecretsUnit(t *testing.T) {
	t.Parallel()

	// Normal batch returns exact count of RETURNING rows.
	fake := newFake(returning(row(ovSess1), row(ovKey1)))

	deleted, err := fake.store().DeleteExpiredSecrets(context.Background(), now, 50)
	checkErr(t, err, nil)

	if deleted != 2 {
		t.Errorf("deleted = %d, want 2", deleted)
	}

	checkStatements(t, fake, wantStatement{
		fragments: []string{"DELETE FROM secrets WHERE id IN ( SELECT id FROM secrets WHERE expires_at <= ?1 " +
			"ORDER BY expires_at, id LIMIT ?2 ) RETURNING id"},
		args: []any{now.Unix(), int64(50)},
	})

	// More returned rows than the bound is a defect.
	tooMany := newFake(returning(row(ovSess1), row(ovKey1)))

	_, err = tooMany.store().DeleteExpiredSecrets(context.Background(), now, 1)
	checkErr(t, err, defectOf(store.CodeSecretCleanupRejected))

	// A defective row (non-text id) is a defect.
	badRow := newFake(returning(row(int64(1))))

	_, err = badRow.store().DeleteExpiredSecrets(context.Background(), now, 5)
	checkErr(t, err, defectOf(store.CodeSecretCleanupRejected))

	// Failure handling matches other store operations.
	runDefectFailures(t, 1, store.CodeSecretCleanupFailed, store.CodeSecretCleanupRejected,
		"sessions are temporarily unavailable",
		func(s *store.Store) error { return lastErr(s.DeleteExpiredSecrets(context.Background(), now, 50)) })
}
