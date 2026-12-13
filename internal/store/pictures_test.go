package store_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	picAdaName   = "Ada"
	picAdaEmail  = "ada@example.com"
	picMonogram  = "monogram:cobalt:CL"
	picUploadOld = "upload:oldtok"
	picUploadNew = "upload:newtok"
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

func assertProfileUpdate(
	t *testing.T, got store.ProfileUpdate, err error, wantPrev, wantName, wantPic string,
) {
	t.Helper()

	if err != nil {
		t.Fatalf("profile update failed: %v", err)
	}

	if got.PreviousPicture != wantPrev || got.Profile.Name != wantName || got.Profile.Picture != wantPic {
		t.Fatalf("got (%q, %q, %q), want (%q, %q, %q)",
			got.PreviousPicture, got.Profile.Name, got.Profile.Picture, wantPrev, wantName, wantPic)
	}
}

func TestProfileStoreOnRealSchema(t *testing.T) {
	t.Parallel()

	d := openDB(t, "")
	d.seedWorld()
	d.must("UPDATE users SET name = ?, email = ?, picture = ? WHERE id = ?",
		picAdaName, picAdaEmail, picUploadOld, sqOwner)

	got, found, err := d.store().GetProfile(t.Context(), sqOwner)
	if err != nil || !found || got.Name != picAdaName || got.Email != picAdaEmail || got.Picture != picUploadOld {
		t.Fatalf("GetProfile = (%+v, %v, %v)", got, found, err)
	}

	newName := mustName(t, "Ada Byron")
	patch := store.ProfilePatch{Name: &newName, Picture: mustPicturePatch(t, new(exchangedPicture))}
	audit := anEvent(store.EventProfileUpdate)

	updated, err := d.store().UpdateProfile(t.Context(), sqOwner, patch, now, audit)
	assertProfileUpdate(t, updated, err, picUploadOld, "Ada Byron", exchangedPicture)

	setPic, err := d.store().SetUserPicture(t.Context(), sqOwner, picUploadNew, now, audit)
	assertProfileUpdate(t, setPic, err, exchangedPicture, "Ada Byron", picUploadNew)

	cleared, err := d.store().SetUserPicture(t.Context(), sqOwner, "", now, audit)
	assertProfileUpdate(t, cleared, err, picUploadNew, "Ada Byron", "")

	d.revokeAccount()

	_, found, err = d.store().GetProfile(t.Context(), sqOwner)
	if err != nil || found {
		t.Errorf("revoked GetProfile = (%v, %v), want (false, nil)", found, err)
	}

	_, err = d.store().UpdateProfile(t.Context(), sqOwner, patch, now, audit)
	if !errors.Is(err, store.ErrAccountRevoked) {
		t.Errorf("revoked UpdateProfile err = %v, want ErrAccountRevoked", err)
	}
}

func TestProfileStoreUnitErrors(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	audit := anEvent(store.EventProfileUpdate)
	patch := store.ProfilePatch{}

	runFailures(t, 1, store.CodeUserLookupFailed, store.CodeUserLookupRejected, usersDescription,
		func(s *store.Store) error { return lastErr2(s.GetProfile(ctx, userID1)) })

	runDefectFailures(t, 3, store.CodeUserUpdateFailed, store.CodeUserUpdateRejected, usersDescription,
		func(s *store.Store) error { return lastErr(s.UpdateProfile(ctx, userID1, patch, now, audit)) })

	// Lookup defect on previous picture read:
	_, err := newFake(outcome{results: []store.Result{{Rows: [][]any{row(int64(1))}}, {}, {}}}).
		store().UpdateProfile(ctx, userID1, patch, now, audit)
	checkErr(t, err, defectOf(store.CodeUserUpdateRejected))

	// Defect on returning row:
	_, err = newFake(outcome{results: []store.Result{{Rows: [][]any{row("")}}, {Rows: [][]any{row(int64(1))}}, {}}}).
		store().UpdateProfile(ctx, userID1, patch, now, audit)
	checkErr(t, err, defectOf(store.CodeUserUpdateRejected))
}

func TestSetAgentPictureAndSandboxPictures(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	audit := anEvent(store.EventAgentPictureUpdate)

	runDefectFailures(t, 4, store.CodeAgentUpdateFailed, store.CodeAgentUpdateRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.SetAgentPicture(ctx, agentOwner, mustAgentID(t), picUploadOld, now, audit))
		})

	_, err := newFake(outcome{results: []store.Result{{Rows: [][]any{row(int64(1))}}, {}, {}, {}}}).
		store().SetAgentPicture(ctx, agentOwner, mustAgentID(t), picUploadOld, now, audit)
	checkErr(t, err, defectOf(store.CodeAgentUpdateRejected))

	_, err = newFake(outcome{results: []store.Result{{Rows: nil}, {}, {}, {Rows: nil}}}).
		store().SetAgentPicture(ctx, agentOwner, mustAgentID(t), picUploadOld, now, audit)
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing agent err = %v, want ErrNotFound", err)
	}

	renamed, _ := input.ParseAgentName("renamed")
	_, err = newFake(outcome{results: []store.Result{{Rows: [][]any{row(int64(1))}}, {}, {}, {}}}).
		store().PatchAgent(
		ctx, agentOwner, mustAgentID(t), store.AgentPatch{Name: &renamed}, now, anEvent(store.EventAgentUpdate))
	checkErr(t, err, defectOf(store.CodeAgentUpdateRejected))

	_, err = newFake(outcome{results: []store.Result{{Rows: [][]any{row(int64(1))}}, {}, {}, {}, {}}}).
		store().DeleteSandbox(
		ctx, mustUserID(t, agentSandbox), store.CallerFor(sqOwner, store.OwnOrgs()), now,
		anEvent(store.EventOrgDelete))
	checkErr(t, err, defectOf(store.CodeOrgDeleteRejected))

	d := openDB(t, "")
	d.seedWorld()
	d.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'sb', ?, ?, 1)",
		agentSandbox, sqOwner, farFuture.Unix())
	d.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, 1)", agentSandbox, sqOwner)
	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, sandbox_kind) "+
		"VALUES (?, ?, 'sb-bot', '[]', 1, ?, 'sandbox')",
		agentTarget, sqOwner, agentSandbox)

	swapped, err := d.store().SetAgentPicture(ctx, sqOwner, mustAgentID(t), picUploadNew, now, audit)
	if err != nil || swapped.PreviousPicture != "" || swapped.Agent.Picture != picUploadNew {
		t.Fatalf("SetAgentPicture = (%+v, %v)", swapped, err)
	}

	gone, err := d.store().DeleteSandbox(
		ctx, mustUserID(t, agentSandbox), store.CallerFor(sqOwner, store.OwnOrgs()), now, anEvent(store.EventOrgDelete))
	if err != nil || !slices.Equal(gone.Pictures, []string{picUploadNew}) {
		t.Fatalf("DeleteSandbox = (%v, %v)", gone.Pictures, err)
	}
}

// pictureGuardState is a situation an agent picture write meets, and what must
// come of it.
type pictureGuardState struct {
	name string
	// arrange puts the world in the state; the agent starts with the sprite.
	arrange func(testDB)
	// asker is who asks for the write.
	asker string
	// writes is whether the write must take effect.
	writes bool
	// wantErr is the error the write must return, if any.
	wantErr error
}

const guardSprite = "sprite:courier"

func pictureGuardStates() []pictureGuardState {
	return []pictureGuardState{
		{name: "the owner's active agent", arrange: func(testDB) {}, asker: sqOwner, writes: true},
		{
			name: "a revoked agent", asker: sqOwner,
			arrange: func(d testDB) { d.must("UPDATE agents SET revoked_at = 5 WHERE id = ?", agentTarget) },
		},
		{name: "another user's agent", arrange: func(testDB) {}, asker: sqOther, wantErr: store.ErrNotFound},
	}
}

// holdsPicture asserts the agent's row and the audit log: the new picture and
// one event when the write took effect, and the sprite and none when it did not.
func (d testDB) holdsPicture(wrote bool, picture string) {
	d.t.Helper()

	want, audits := guardSprite, 0
	if wrote {
		want, audits = picture, 1
	}

	got := d.cells("SELECT picture FROM agents WHERE id = ?", agentTarget)
	if got[0] != want {
		d.t.Errorf("stored picture = %v, want %q", got[0], want)
	}

	if n := len(d.events(store.EventAgentPictureUpdate)); n != audits {
		d.t.Errorf("audit rows = %d, want %d", n, audits)
	}
}

// TestPictureWriteGuardsOnRealSchema runs the picture writes against real SQLite
// for every account and agent state that must refuse them, and checks the row
// and the audit log are untouched. The SQL decides these, not the Go around it.
func TestPictureWriteGuardsOnRealSchema(t *testing.T) {
	t.Parallel()

	for _, st := range pictureGuardStates() {
		for _, picture := range []string{picUploadNew, ""} {
			t.Run(st.name+" to "+picture, func(t *testing.T) {
				t.Parallel()

				d := openDB(t, "")
				d.seedWorld()
				d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, picture) "+
					"VALUES (?, ?, 'bot', '[]', 1, ?)", agentTarget, sqOwner, guardSprite)
				st.arrange(d)

				_, err := d.store().SetAgentPicture(
					t.Context(), st.asker, mustAgentID(t), picture, now, anEvent(store.EventAgentPictureUpdate))
				if !errors.Is(err, st.wantErr) {
					t.Fatalf("err = %v, want %v", err, st.wantErr)
				}

				d.holdsPicture(st.writes, picture)
			})
		}
	}
}

func TestSetUserPictureRevokedOnRealSchema(t *testing.T) {
	t.Parallel()

	d := openDB(t, "")
	d.seedWorld()
	d.must("UPDATE users SET picture = ? WHERE id = ?", picUploadOld, sqOwner)
	d.revokeAccount()

	_, err := d.store().SetUserPicture(t.Context(), sqOwner, picUploadNew, now, anEvent(store.EventProfileUpdate))
	if !errors.Is(err, store.ErrAccountRevoked) {
		t.Fatalf("SetUserPicture on a revoked account = %v, want ErrAccountRevoked", err)
	}

	if got := d.count("SELECT count(*) FROM users WHERE id = ? AND picture = ?", sqOwner, picUploadOld); got != 1 {
		t.Errorf("the revoked account's picture changed")
	}

	if got := len(d.events(store.EventProfileUpdate)); got != 0 {
		t.Errorf("audit rows = %d, want 0", got)
	}
}

func TestDirectoryAndMemberPicturesOnRealSchema(t *testing.T) {
	t.Parallel()

	d := openDB(t, "")
	d.seedWorld()
	d.must("UPDATE users SET name = 'Owner', picture = 'sprite:blazer' WHERE id = ?", sqOwner)
	d.must("INSERT INTO users (id, user_handle, role, invitation_id, name, email, picture, created_at, org_id) "+
		"VALUES (?, ?, 'member', ?, 'Colleague', 'c@example.com', ?, 2, ?)",
		sqOther, []byte{9, 9}, sqInvitation, picMonogram, sqOrg)

	pick, err := input.ParseDirectoryLookup("Co", "")
	if err != nil {
		t.Fatal(err)
	}

	dir, err := d.store().Directory(t.Context(), mustUserID(t, sqOrg), store.CallerFor(sqOwner, store.OwnOrgs()), pick)
	if err != nil || len(dir) != 1 || dir[0].Picture != picMonogram {
		t.Fatalf("Directory = (%+v, %v)", dir, err)
	}

	assertMemberPictures(t, d)
}

func assertMemberPictures(t *testing.T, d testDB) {
	t.Helper()

	limit, err := input.ParsePageLimit(nil)
	if err != nil {
		t.Fatal(err)
	}

	page, err := d.store().ListMembers(
		t.Context(), mustUserID(t, sqOrg), store.CallerFor(sqOwner, store.OwnOrgs()), input.Cursor{}, limit, true,
	)
	if err != nil || len(page.Members) != 2 {
		t.Fatalf("ListMembers(dir) = (%+v, %v)", page, err)
	}

	if page.Members[0].Picture != "sprite:blazer" || page.Members[1].Picture != picMonogram {
		t.Errorf("member pictures = (%q, %q)", page.Members[0].Picture, page.Members[1].Picture)
	}

	noDir, err := d.store().ListMembers(
		t.Context(), mustUserID(t, sqOrg), store.CallerFor(sqOwner, store.OwnOrgs()), input.Cursor{}, limit, false,
	)
	if err != nil || noDir.Members[0].Picture != "" || noDir.Members[1].Picture != "" {
		t.Fatalf("ListMembers(no-dir) = (%+v, %v)", noDir, err)
	}
}
