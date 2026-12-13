package store_test

import (
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

func seedMigration0010(d testDB) {
	d.t.Helper()

	d.seedAll(
		store.Statement{
			Query: "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'invitation', ?, ?, 1)",
			Args:  []any{sqInvitation, hashOf(10), farFuture.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO invitations (id, kind, type, label, num_invites) VALUES (?, 'invitation', 'member', '', 1)",
			Args:  []any{sqInvitation},
		},
		store.Statement{
			Query: "INSERT INTO users (id, user_handle, role, invitation_id, profile, created_at, org_id) " +
				"VALUES (?, ?, 'member', ?, ?, 1, ?)",
			Args: []any{sqOwner, []byte{1, 2}, sqInvitation, `{"name":"Ada Lovelace","email":"ada@example.com"}`, sqOrg},
		},
		store.Statement{
			Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'Acme', ?, 1)",
			Args:  []any{sqOrg, sqOwner},
		},
		store.Statement{
			Query: "INSERT INTO agents (id, user_id, name, scopes, created_at, profile) VALUES (?, ?, 'bot', '[]', 1, ?)",
			Args:  []any{exAgent, sqOwner, `{"sprite":"courier"}`},
		},
	)
}

func TestMigration0011PicturesBackfill(t *testing.T) {
	t.Parallel()

	d := openDB(t, "0009_audit_approval_id.sql")
	seedMigration0010(d)
	d.apply("../../migrations/0011_pictures.sql")

	var gotName, gotEmail, gotUserPic, gotAgentPic string

	err := d.db.QueryRowContext(t.Context(),
		"SELECT name, email, picture FROM users WHERE id = ?", sqOwner).
		Scan(&gotName, &gotEmail, &gotUserPic)
	if err != nil {
		t.Fatalf("query user: %v", err)
	}

	if gotName != "Ada Lovelace" || gotEmail != picAdaEmail || gotUserPic != "" {
		t.Errorf("user = (%q, %q, %q)", gotName, gotEmail, gotUserPic)
	}

	err = d.db.QueryRowContext(t.Context(),
		"SELECT picture FROM agents WHERE id = ?", exAgent).
		Scan(&gotAgentPic)
	if err != nil {
		t.Fatalf("query agent: %v", err)
	}

	if gotAgentPic != exchangedPicture {
		t.Errorf("agent picture = %q, want %s", gotAgentPic, exchangedPicture)
	}

	if d.count("SELECT count(*) FROM pragma_table_info('users') WHERE name = 'profile'") != 0 {
		t.Error("users.profile column still exists")
	}

	if d.count("SELECT count(*) FROM pragma_table_info('agents') WHERE name = 'profile'") != 0 {
		t.Error("agents.profile column still exists")
	}
}

func TestMigration0011PicturesBackfillEdgeCases(t *testing.T) {
	t.Parallel()

	d := openDB(t, "0009_audit_approval_id.sql")
	seedMigration0010(d)

	tooLongName := strings.Repeat("n", 129)
	tooLongEmail := strings.Repeat("e", 257)
	tooLongSprite := strings.Repeat("s", 64)

	userCases := []struct {
		id, profile string
	}{
		{"01890000-0000-7000-8000-000000000101", `[]`},
		{"01890000-0000-7000-8000-000000000102", `123`},
		{"01890000-0000-7000-8000-000000000103", `{"name":123,"email":true}`},
		{"01890000-0000-7000-8000-000000000104", `{}`},
		{"01890000-0000-7000-8000-000000000105", `{"name":"` + tooLongName + `","email":"` + tooLongEmail + `"}`},
		{"01890000-0000-7000-8000-000000000106", `{"name":"a\u0000b","email":"c\u0000d"}`},
	}

	for i, tc := range userCases {
		d.must("INSERT INTO users (id, user_handle, role, invitation_id, profile, created_at, org_id) "+
			"VALUES (?, ?, 'member', ?, ?, 1, ?)",
			tc.id, []byte{byte(10 + i)}, sqInvitation, tc.profile, sqOrg)
	}

	agentCases := []struct {
		id, profile string
	}{
		{"01890000-0000-7000-8000-000000000201", `[]`},
		{"01890000-0000-7000-8000-000000000202", `{"sprite":123}`},
		{"01890000-0000-7000-8000-000000000203", `{"sprite":""}`},
		{"01890000-0000-7000-8000-000000000204", `{}`},
		{"01890000-0000-7000-8000-000000000205", `{"sprite":"` + tooLongSprite + `"}`},
		{"01890000-0000-7000-8000-000000000206", `{"sprite":"bot\u0000x"}`},
	}

	for i, tc := range agentCases {
		d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, profile) VALUES (?, ?, ?, '[]', 1, ?)",
			tc.id, sqOwner, "bot-"+string(rune('a'+i)), tc.profile)
	}

	d.apply("../../migrations/0011_pictures.sql")

	for _, tc := range userCases {
		assertEmptyBackfilledUser(t, d, tc.id)
	}

	for _, tc := range agentCases {
		assertEmptyBackfilledAgent(t, d, tc.id)
	}
}

func assertEmptyBackfilledUser(t *testing.T, d testDB, id string) {
	t.Helper()

	var name, email, pic string

	err := d.db.QueryRowContext(t.Context(),
		"SELECT name, email, picture FROM users WHERE id = ?", id).Scan(&name, &email, &pic)
	if err != nil {
		t.Fatalf("query user %s: %v", id, err)
	}

	if name != "" || email != "" || pic != "" {
		t.Errorf("user %s = (%q, %q, %q), want all empty", id, name, email, pic)
	}
}

func assertEmptyBackfilledAgent(t *testing.T, d testDB, id string) {
	t.Helper()

	var pic string

	err := d.db.QueryRowContext(t.Context(),
		"SELECT picture FROM agents WHERE id = ?", id).Scan(&pic)
	if err != nil {
		t.Fatalf("query agent %s: %v", id, err)
	}

	if pic != "" {
		t.Errorf("agent %s picture = %q, want empty", id, pic)
	}
}
