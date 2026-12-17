package store_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scimwire"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the outbound SCIM outbox against a real SQLite with every migration applied: which receivers a
// write marks, that a marked change is never lost, and the claim, completion and reconcile statements the drain
// is built from. The fakes of scim_test.go can only say which arguments were bound.

const (
	scReceiverAll  = "01900000-0000-7000-8000-0000000c0001"
	scReceiverOrg1 = "01900000-0000-7000-8000-0000000c0002"
	scReceiverOrg2 = "01900000-0000-7000-8000-0000000c0003"

	scOrgOne = "01900000-0000-7000-8000-0000000c0a01"
	scOrgTwo = "01900000-0000-7000-8000-0000000c0a02"

	scAdminOne = "01900000-0000-7000-8000-0000000c0b01"
	scMember   = "01900000-0000-7000-8000-0000000c0b02"
	scAdminTwo = "01900000-0000-7000-8000-0000000c0b03"

	scNoReceiver = "01900000-0000-7000-8000-0000000c00ff"
	scInvitation = "01900000-0000-7000-8000-0000000c0d01"
	scSandbox    = "01900000-0000-7000-8000-0000000c0e01"
	scAgentOne   = "01900000-0000-7000-8000-0000000c0f01"
	scAgentBox   = "01900000-0000-7000-8000-0000000c0f02"
	scAgentTwo   = "01900000-0000-7000-8000-0000000c0f03"
)

const insertScimInvitationSecret = "INSERT INTO secrets (id, kind, hash, expires_at, created_at) " +
	"VALUES (?, 'invitation', ?, ?, ?)"

func insertOrg(name string) string {
	return "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', '" + name + "', ?, ?)"
}

// scimWorld seeds two organizations, a member and an administrator in the first and an administrator in the second,
// a sandbox the first administrator made with an agent in it, an ordinary agent in each organization, and three
// receivers: one for everything and one for each organization.
func scimWorld(t *testing.T) testDB {
	t.Helper()

	db := openDB(t, "")

	db.seedAll(
		store.Statement{
			Query: insertScimInvitationSecret,
			Args:  []any{scInvitation, hashOf(70), farFuture.Unix(), now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO invitations (id, kind, type) VALUES (?, 'invitation', 'member')",
			Args:  []any{scInvitation},
		},
	)

	// An organization and the user who made it refer to each other, so neither goes first with keys enforced.
	statements := make([]store.Statement, 0, 5)
	statements = append(statements,
		store.Statement{Query: insertOrg("One"), Args: []any{scOrgOne, scAdminOne, now.Unix()}},
		store.Statement{Query: insertOrg("Two"), Args: []any{scOrgTwo, scAdminTwo, now.Unix()}})

	for _, user := range []struct{ id, org string }{{scAdminOne, scOrgOne}, {scMember, scOrgOne}, {scAdminTwo, scOrgTwo}} {
		statements = append(statements, store.Statement{
			Query: "INSERT INTO users (id, user_handle, role, invitation_id, name, email, created_at, org_id) " +
				"VALUES (?, ?, 'member', ?, ?, ?, ?, ?)",
			Args: []any{user.id, []byte(user.id), scInvitation, "n-" + user.id[len(user.id)-2:],
				user.id[len(user.id)-2:] + "@example.com", now.Unix(), user.org},
		})
	}

	db.must("PRAGMA foreign_keys = OFF")
	db.seedAll(statements...)
	db.must("PRAGMA foreign_keys = ON")

	db.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?), (?, ?, ?)",
		scOrgOne, scAdminOne, now.Unix(), scOrgTwo, scAdminTwo, now.Unix())
	db.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'Box', ?, ?, ?)",
		scSandbox, scAdminOne, farFuture.Unix(), now.Unix())
	db.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)", scSandbox, scAdminOne, now.Unix())

	db.must("INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'one', '[]', ?)",
		scAgentOne, scMember, now.Unix())
	db.must("INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id) VALUES (?, ?, 'box', '[]', ?, ?)",
		scAgentBox, scAdminOne, now.Unix(), scSandbox)
	db.must("INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'two', '[]', ?)",
		scAgentTwo, scAdminTwo, now.Unix())

	for _, receiver := range []struct {
		id    string
		scope any
	}{{scReceiverAll, nil}, {scReceiverOrg1, scOrgOne}, {scReceiverOrg2, scOrgTwo}} {
		db.must("INSERT INTO scim_receivers (id, description, base_url, scope_org_id, created_at) "+
			"VALUES (?, 'r', 'https://r.example/scim', ?, ?)",
			receiver.id, receiver.scope, now.Unix())
	}

	return db
}

// scimRow is one outbox row, read back by a test.
type scimRow struct {
	receiver, kind, entity, state string
	remote                        string
	dirtyAt, attempts, next       int64
}

func (r scimRow) String() string {
	return fmt.Sprintf("%s %s %s %s", r.receiver[len(r.receiver)-4:], r.kind, r.entity[len(r.entity)-4:], r.state)
}

// scimRows are the outbox rows, in a fixed order.
func (d testDB) scimRows() []scimRow {
	d.t.Helper()

	rows, err := d.db.QueryContext(d.t.Context(), "SELECT receiver_id, kind, entity_id, state, COALESCE(remote_id, ''), "+
		"dirty_at, attempts, next_attempt_at FROM scim_sync ORDER BY receiver_id, kind, entity_id")
	if err != nil {
		d.t.Fatalf("read the outbox: %v", err)
	}

	defer func() { _ = rows.Close() }()

	var out []scimRow

	for rows.Next() {
		var r scimRow

		err = rows.Scan(&r.receiver, &r.kind, &r.entity, &r.state, &r.remote, &r.dirtyAt, &r.attempts, &r.next)
		if err != nil {
			d.t.Fatalf("scan the outbox: %v", err)
		}

		out = append(out, r)
	}

	err = rows.Err()
	if err != nil {
		d.t.Fatalf("read the outbox: %v", err)
	}

	return out
}

// marked is the set of "receiver kind entity" the outbox holds in the state.
func (d testDB) marked(state string) []string {
	d.t.Helper()

	var out []string

	for _, row := range d.scimRows() {
		if row.state == state {
			out = append(out, row.receiver[len(row.receiver)-4:]+" "+row.kind+" "+row.entity)
		}
	}

	slices.Sort(out)

	return out
}

// want is the sorted set of "receiver kind entity" for the receivers, kinds and entities.
func scimWant(receivers []string, entities ...[2]string) []string {
	out := make([]string, 0, len(receivers)*len(entities))

	for _, receiver := range receivers {
		for _, entity := range entities {
			out = append(out, receiver[len(receiver)-4:]+" "+entity[0]+" "+entity[1])
		}
	}

	slices.Sort(out)

	return out
}

// withOrg1 and withOrg2 are the receivers that hear of the first and second organization's entities.
func withOrg1() []string { return []string{scReceiverAll, scReceiverOrg1} }
func withOrg2() []string { return []string{scReceiverAll, scReceiverOrg2} }

// TestSCIMMarksScopeToTheReceiversOrganization: each write marks exactly the receivers that are to hear of what it
// changed: the unscoped one, and the one scoped to the organization the entity belongs to, the sandbox it is
// confined to, or the organization of the user who made the sandbox; never another organization's.
func TestSCIMMarksScopeToTheReceiversOrganization(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		write func(t *testing.T, db testDB) error
		want  []string
	}{
		{name: "a profile change of a member of the first organization",
			write: func(t *testing.T, db testDB) error { t.Helper(); return updateProfile(t, db, scMember) },
			want:  scimWant(withOrg1(), [2]string{store.SCIMUser, scMember})},
		{name: "a profile change of a member of the second organization",
			write: func(t *testing.T, db testDB) error { t.Helper(); return updateProfile(t, db, scAdminTwo) },
			want:  scimWant(withOrg2(), [2]string{store.SCIMUser, scAdminTwo})},
		{name: "a rename of the first organization",
			write: func(t *testing.T, db testDB) error { t.Helper(); return renameOrg(t, db, scOrgOne, scAdminOne) },
			want:  scimWant(withOrg1(), [2]string{store.SCIMGroup, scOrgOne})},
		{name: "a rename of the sandbox reaches the organization of the user who made it",
			write: func(t *testing.T, db testDB) error { t.Helper(); return renameOrg(t, db, scSandbox, scAdminOne) },
			want:  scimWant(withOrg1(), [2]string{store.SCIMGroup, scSandbox})},
		{name: "a promotion marks the member's organization",
			write: func(t *testing.T, db testDB) error { t.Helper(); return setAdmin(t, db, scMember, true) },
			want:  scimWant(withOrg1(), [2]string{store.SCIMGroup, scOrgOne})},
		{name: "a revocation of a member marks the user, their agents and their organization",
			write: func(t *testing.T, db testDB) error { t.Helper(); return revokeUser(t, db, scMember) },
			want: scimWant(withOrg1(), [2]string{store.SCIMUser, scMember}, [2]string{store.SCIMAgent, scAgentOne},
				[2]string{store.SCIMGroup, scOrgOne})},
		{name: "a revocation of the sandbox's maker marks their sandbox agents and sandbox too",
			write: func(t *testing.T, db testDB) error { t.Helper(); return revokeUser(t, db, scAdminOne) },
			want: scimWant(withOrg1(), [2]string{store.SCIMUser, scAdminOne}, [2]string{store.SCIMAgent, scAgentBox},
				[2]string{store.SCIMGroup, scOrgOne}, [2]string{store.SCIMGroup, scSandbox})},
		{name: "an agent revocation marks the agent",
			write: func(t *testing.T, db testDB) error { t.Helper(); return revokeAgent(t, db, scAdminOne, scAgentBox) },
			want:  scimWant(withOrg1(), [2]string{store.SCIMAgent, scAgentBox})},
		{name: "an agent of the second organization is not the first's",
			write: func(t *testing.T, db testDB) error { t.Helper(); return revokeAgent(t, db, scAdminTwo, scAgentTwo) },
			want:  scimWant(withOrg2(), [2]string{store.SCIMAgent, scAgentTwo})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)

			err := tt.write(t, db)
			if err != nil {
				t.Fatal(err)
			}

			if got := db.marked("dirty"); !slices.Equal(got, tt.want) {
				t.Errorf("marked =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}

			if other := db.marked("synced"); len(other) != 0 {
				t.Errorf("synced = %v, want none", other)
			}
		})
	}
}

func updateProfile(tb testing.TB, db testDB, user string) error {
	tb.Helper()

	name := mustName(tb, "New Name")

	_, err := db.store().UpdateProfile(tb.Context(), user, store.ProfilePatch{Name: &name}, now,
		anEvent(store.EventProfileUpdate))
	if err != nil {
		return fmt.Errorf("update profile: %w", err)
	}

	return nil
}

func renameOrg(t *testing.T, db testDB, org, by string) error {
	t.Helper()

	_, err := db.store().RenameOrg(t.Context(), mustUserID(t, org), mustOrgName(t, "Renamed"),
		store.CallerFor(by, store.OwnOrgs()), now)
	if err != nil {
		return fmt.Errorf("rename org: %w", err)
	}

	return nil
}

func setAdmin(t *testing.T, db testDB, member string, admin bool) error {
	t.Helper()

	_, err := db.store().SetMemberAdmin(t.Context(), mustUserID(t, member), admin,
		store.CallerFor(scAdminOne, store.OwnOrgs()), now, anEvent(store.EventMemberUpdate))
	if err != nil {
		return fmt.Errorf("set member admin: %w", err)
	}

	return nil
}

func revokeUser(t *testing.T, db testDB, user string) error {
	t.Helper()

	// A platform administrator reaches every organization; the world's own administrators do not revoke each other.
	db.must("INSERT INTO users (id, user_handle, role, invitation_id, created_at, org_id) VALUES (?, ?, 'admin', ?, ?, ?)",
		scPlatform, []byte(scPlatform), scInvitation, now.Unix(), scOrgTwo)

	_, err := db.store().RevokeUser(t.Context(), mustUserID(t, user), store.CallerFor(scPlatform, store.AnyOrg()), now,
		anEvent(store.EventUserRevoke))
	if err != nil {
		return fmt.Errorf("revoke user: %w", err)
	}

	return nil
}

const scPlatform = "01900000-0000-7000-8000-0000000c0b09"

func revokeAgent(t *testing.T, db testDB, owner, agent string) error {
	t.Helper()

	_, err := db.store().RevokeAgent(t.Context(), owner, mustUserID(t, agent), now, anEvent(store.EventAgentRevoke))
	if err != nil {
		return fmt.Errorf("revoke agent: %w", err)
	}

	return nil
}

// TestSCIMARefusedOrMatchlessWriteMarksNothing: the mark is gated on the write having changed a row, so a refused
// or matchless change leaves the outbox as it was.
func TestSCIMARefusedOrMatchlessWriteMarksNothing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		write func(t *testing.T, db testDB) error
	}{
		{name: "a rename by someone who does not administer the organization",
			write: func(t *testing.T, db testDB) error { t.Helper(); return renameOrg(t, db, scOrgOne, scAdminTwo) }},
		{name: "a revocation of an agent the caller does not own",
			write: func(t *testing.T, db testDB) error { t.Helper(); return revokeAgent(t, db, scAdminTwo, scAgentOne) }},
		{name: "a profile change of an unknown account",
			write: func(t *testing.T, db testDB) error { t.Helper(); return updateProfile(t, db, scPlatform) }},
		{name: "a demotion of a member who is not an administrator",
			write: func(t *testing.T, db testDB) error { t.Helper(); return setAdmin(t, db, scMember, false) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)

			_ = tt.write(t, db)

			if rows := db.scimRows(); len(rows) != 0 {
				t.Errorf("the outbox holds %v after a write that changed nothing", rows)
			}
		})
	}
}

// outboxRow is the outbox row of an entity for the unscoped receiver.
func (d testDB) outboxRow(entity string) scimRow {
	d.t.Helper()

	for _, r := range d.scimRows() {
		if r.receiver == scReceiverAll && r.entity == entity {
			return r
		}
	}

	d.t.Fatalf("no outbox row for %s", entity)

	return scimRow{}
}

// TestSCIMAMarkRedirtiesAndKeepsTheRemoteID: a second change marks the row dirty again with a later time and resets
// its attempts, and keeps the receiver's id.
func TestSCIMAMarkRedirtiesAndKeepsTheRemoteID(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	err := updateProfile(t, db, scMember)
	if err != nil {
		t.Fatal(err)
	}

	db.must("UPDATE scim_sync SET state = 'synced', remote_id = 'remote-1', attempts = 7, next_attempt_at = 99, "+
		"dirty_at = 5 WHERE kind = 'user' AND entity_id = ? AND receiver_id = ?", scMember, scReceiverAll)

	later := now.Add(time.Hour)
	name := mustName(t, "Again")

	_, err = db.store().UpdateProfile(t.Context(), scMember, store.ProfilePatch{Name: &name}, later,
		anEvent(store.EventProfileUpdate))
	if err != nil {
		t.Fatal(err)
	}

	got := db.outboxRow(scMember)
	if got.state != stateDirty || got.dirtyAt != later.Unix() || got.attempts != 0 || got.next != 0 ||
		got.remote != "remote-1" {
		t.Errorf("row = %+v, want dirty at %d, no attempts, no wait and remote-1 kept", got, later.Unix())
	}
}

// TestSCIMAPatchThatChangesAfterANoOpIsMarked: each write of a patch marks the agent when it changes a row, so a first
// write that matches nothing (removing a label the agent lacks) cannot hide the write after it that does.
func TestSCIMAPatchThatChangesAfterANoOpIsMarked(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	_, err := db.store().PatchAgent(t.Context(), scAdminOne, mustUserID(t, scAgentBox),
		store.AgentPatch{Labels: mustAgentLabelPatch(t, []string{addedLabel}, []string{"absent"}), MaxLabels: 20},
		now, anEvent(store.EventAgentUpdate))
	if err != nil {
		t.Fatal(err)
	}

	if got := db.outboxRow(scAgentBox); got.state != stateDirty {
		t.Errorf("row = %+v, want the agent marked dirty", got)
	}
}

// TestSCIMAMarkInTheSameSecondOutdatesAClaim: dirty_at counts whole seconds, so a change in the second a row was last
// marked must still move it past the claim, or the send that was in flight would complete over the newer change.
func deleteSandboxAsItsAdmin(tb testing.TB, db testDB) error {
	tb.Helper()

	_, err := db.store().DeleteSandbox(tb.Context(), mustUserID(tb, scSandbox),
		store.CallerFor(scAdminOne, store.OwnOrgs()), now, anEvent(store.EventOrgDelete))
	if err != nil {
		return fmt.Errorf("delete sandbox: %w", err)
	}

	return nil
}

func TestSCIMAMarkInTheSameSecondOutdatesAClaim(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, kind, entity string
		write              func(testing.TB, testDB) error
	}{
		{name: "a mark", kind: store.SCIMUser, entity: scMember, write: func(tb testing.TB, db testDB) error {
			tb.Helper()

			return updateProfile(tb, db, scMember)
		}},
		{name: "a sandbox delete", kind: store.SCIMGroup, entity: scSandbox, write: deleteSandboxAsItsAdmin},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)
			db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at) VALUES (?, ?, ?, 'dirty', ?)",
				scReceiverAll, tt.kind, tt.entity, now.Unix())

			claims, err := db.store().ClaimSCIM(t.Context(), scReceiverAll, now, time.Minute, 1)
			if err != nil || len(claims) != 1 {
				t.Fatalf("claim = %v, %v", claims, err)
			}

			err = tt.write(t, db)
			if err != nil {
				t.Fatal(err)
			}

			ok, err := db.store().CompleteSCIM(t.Context(), scReceiverAll, claims[0], "r", 200, now)
			if err != nil {
				t.Fatal(err)
			}

			if row := db.outboxRow(tt.entity); ok || row.state == stateSynced || row.dirtyAt <= claims[0].DirtyAt {
				t.Errorf("completed = %v, row = %+v, want the claim outdated (dirty_at past %d)", ok, row, claims[0].DirtyAt)
			}
		})
	}
}

// TestSCIMAMarkNeverRevivesADeletion: a change to what is to be deleted leaves it to be deleted.
func TestSCIMAMarkNeverRevivesADeletion(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	err := updateProfile(t, db, scMember)
	if err != nil {
		t.Fatal(err)
	}

	db.must("UPDATE scim_sync SET state = 'deleted' WHERE entity_id = ?", scMember)

	err = updateProfile(t, db, scMember)
	if err != nil {
		t.Fatal(err)
	}

	if got := db.count("SELECT count(*) FROM scim_sync WHERE entity_id = ? AND state = 'deleted'", scMember); got != 2 {
		t.Errorf("deleted rows of the user = %d, want both left deleted", got)
	}
}

// TestSCIMSandboxDeleteTellsTheReceiversBeforeTheRowsAreGone: deleting a sandbox marks it and the agents inside it
// deleted, in the same batch and before the delete removes what they are read from, for the receivers in scope.
func TestSCIMSandboxDeleteTellsTheReceiversBeforeTheRowsAreGone(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	_, err := db.store().DeleteSandbox(t.Context(), mustUserID(t, scSandbox),
		store.CallerFor(scAdminOne, store.OwnOrgs()), now, anEvent(store.EventOrgDelete))
	if err != nil {
		t.Fatal(err)
	}

	want := scimWant(withOrg1(), [2]string{store.SCIMGroup, scSandbox}, [2]string{store.SCIMAgent, scAgentBox})

	if got := db.marked("deleted"); !slices.Equal(got, want) {
		t.Errorf("deleted =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if db.count("SELECT count(*) FROM orgs WHERE id = ?", scSandbox) != 0 ||
		db.count("SELECT count(*) FROM agents WHERE id = ?", scAgentBox) != 0 {
		t.Errorf("the sandbox or its agent is still there")
	}

	// The rows name what is gone, so they carry no foreign key to it.
	if got := db.foreignKeysOf("scim_sync"); got != 1 {
		t.Errorf("scim_sync has %d foreign keys, want only the receiver's", got)
	}
}

// TestSCIMRefusedSandboxDeleteMarksNothing: the mark carries the delete's own conditions, so a caller who may not
// delete the sandbox, or a standard organization, tells the outbox nothing.
func TestSCIMRefusedSandboxDeleteMarksNothing(t *testing.T) {
	t.Parallel()

	tests := map[string]struct{ org, by string }{
		"a caller who does not administer it": {org: scSandbox, by: scAdminTwo},
		caseStandardOrg:                       {org: scOrgOne, by: scAdminOne},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)

			_, err := db.store().DeleteSandbox(t.Context(), mustUserID(t, tt.org),
				store.CallerFor(tt.by, store.OwnOrgs()), now, anEvent(store.EventOrgDelete))
			if err == nil {
				t.Fatal("the delete was not refused")
			}

			if rows := db.scimRows(); len(rows) != 0 {
				t.Errorf("the outbox holds %v after a refused delete", rows)
			}
		})
	}
}

// seedOutbox inserts outbox rows of the unscoped receiver: kind, entity, state, dirty_at and next_attempt_at.
func (d testDB) seedOutbox(rows ...[5]any) {
	d.t.Helper()

	for _, r := range rows {
		d.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, next_attempt_at) "+
			"VALUES (?, ?, ?, ?, ?, ?)", scReceiverAll, r[0], r[1], r[2], r[3], r[4])
	}
}

func short(id string) string { return id[len(id)-4:] }

// TestSCIMClaimTakesDueRowsInOrder: a claim takes only the unsynced rows of its receiver that are due, users before
// groups before agents and oldest first, at most limit.
func TestSCIMClaimTakesDueRowsInOrder(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	db.seedOutbox(
		[5]any{store.SCIMAgent, scAgentOne, stateDirty, 1, 0},
		[5]any{store.SCIMGroup, scOrgOne, stateDirty, 2, 0},
		[5]any{store.SCIMUser, scMember, stateDirty, 3, 0},
		[5]any{store.SCIMUser, scAdminOne, stateDirty, 2, 0},
		[5]any{store.SCIMUser, scAdminTwo, stateDirty, 1, now.Unix() + 1},
		[5]any{store.SCIMGroup, scOrgTwo, stateSynced, 1, 0},
		[5]any{store.SCIMGroup, scSandbox, "deleted", 4, 0},
	)
	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at) VALUES (?, 'user', ?, 'dirty', 1)",
		scReceiverOrg1, scMember)

	claims, err := db.store().ClaimSCIM(t.Context(), scReceiverAll, now, time.Minute, 4)
	if err != nil {
		t.Fatal(err)
	}

	got := make([]string, len(claims))
	for i, c := range claims {
		got[i] = c.Kind + " " + short(c.EntityID)
	}

	want := []string{
		"user " + short(scAdminOne), "user " + short(scMember), "group " + short(scOrgOne), "group " + short(scSandbox),
	}

	if !slices.Equal(got, want) {
		t.Errorf("claimed %v, want %v: due, unsynced rows of this receiver, users first, oldest first, at most four",
			got, want)
	}

	if !claims[3].Deleted || claims[0].Deleted {
		t.Errorf("deleted flags = %v, want only the sandbox's", claims)
	}
}

// TestSCIMClaimIsALease: the claimed rows wait out the lease, so a second claim skips them and finds the rest, and
// once it ends they are claimable again.
func TestSCIMClaimIsALease(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	db.seedOutbox(
		[5]any{store.SCIMUser, scAdminOne, stateDirty, 1, 0},
		[5]any{store.SCIMUser, scMember, stateDirty, 2, 0},
		[5]any{store.SCIMAgent, scAgentOne, stateDirty, 3, 0},
	)

	first, err := db.store().ClaimSCIM(t.Context(), scReceiverAll, now, time.Minute, 2)
	if err != nil || len(first) != 2 {
		t.Fatalf("first claim = %v, %v, want two rows", first, err)
	}

	if got := db.count("SELECT count(*) FROM scim_sync WHERE next_attempt_at = ?", now.Add(time.Minute).Unix()); got != 2 {
		t.Errorf("rows leased = %d, want 2", got)
	}

	again, err := db.store().ClaimSCIM(t.Context(), scReceiverAll, now, time.Minute, 10)
	if err != nil || len(again) != 1 || again[0].Kind != store.SCIMAgent {
		t.Errorf("second claim = %v, %v, want only the one row the first left", again, err)
	}

	later, err := db.store().ClaimSCIM(t.Context(), scReceiverAll, now.Add(2*time.Minute), time.Minute, 10)
	if err != nil || len(later) != 3 {
		t.Errorf("claim after the lease = %d rows (%v), want all three", len(later), err)
	}
}

// TestSCIMClaimReadsOnlyWhatIsDue: a drain runs every minute, and D1 bills every row a query reads, so a claim must
// find the due rows through the partial index and reach each by its whole key, never walk the receiver's rows. The
// plan is read from a database with no statistics, which is what D1 has.
func TestSCIMClaimReadsOnlyWhatIsDue(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	rows, err := db.db.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+store.ClaimSCIMQuery,
		scReceiverAll, now.Unix(), now.Add(time.Minute).Unix(), 25)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = rows.Close() }()

	var plan []string

	for rows.Next() {
		var id, parent, unused int

		var detail string

		err = rows.Scan(&id, &parent, &unused, &detail)
		if err != nil {
			t.Fatal(err)
		}

		plan = append(plan, detail)
	}

	err = rows.Err()
	if err != nil {
		t.Fatal(err)
	}

	text := strings.Join(plan, "\n")

	// "SCAN due" is the claimed set, at most the batch; "SCAN scim_sync" would be the receiver's every row.
	if !strings.Contains(text, "SEARCH scim_sync USING INDEX scim_sync_due") ||
		!strings.Contains(text, "SEARCH scim_sync USING PRIMARY KEY (receiver_id=? AND kind=? AND entity_id=?)") ||
		strings.Contains(text, "SCAN scim_sync") {
		t.Errorf("claim plan =\n%s\nwant the due index and the whole primary key, and no scan of the table", text)
	}
}

// TestSCIMCompleteIsACompareAndSet: a send that finished after the row was marked again completes nothing and leaves
// the row dirty for the next drain; one that did not race marks it synced, keeps what the receiver answered and
// clears the failure it recorded.
func TestSCIMCompleteIsACompareAndSet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		remarked  bool
		remote    string
		wantState string
		wantOK    bool
		wantID    string
	}{
		{name: "nothing changed since the claim", remote: remoteOne, wantState: stateSynced, wantOK: true, wantID: remoteOne},
		{name: "the row was marked again meanwhile", remarked: true, remote: remoteOne, wantState: stateDirty,
			wantID: remoteZero},
		{name: "no new id keeps the one held", remote: "", wantState: stateSynced, wantOK: true, wantID: remoteZero},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)

			db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, remote_id, attempts, last_error) "+
				"VALUES (?, 'user', ?, 'dirty', 10, 'r-0', 3, 'earlier failure')", scReceiverAll, scMember)

			claims, err := db.store().ClaimSCIM(t.Context(), scReceiverAll, now, time.Minute, 1)
			if err != nil || len(claims) != 1 {
				t.Fatalf("claim = %v, %v", claims, err)
			}

			if tt.remarked {
				db.must("UPDATE scim_sync SET dirty_at = 11 WHERE entity_id = ?", scMember)
			}

			ok, err := db.store().CompleteSCIM(t.Context(), scReceiverAll, claims[0], tt.remote, 200, now)
			if err != nil {
				t.Fatal(err)
			}

			row := db.scimRows()[0]
			if ok != tt.wantOK || row.state != tt.wantState || row.remote != tt.wantID {
				t.Errorf("completed = %v, row = %+v, want %v, %s and id %s", ok, row, tt.wantOK, tt.wantState, tt.wantID)
			}

			if tt.wantOK {
				db.wantNoFailure(row)
			}
		})
	}
}

// wantNoFailure fails the test unless the row has no attempts and no recorded failure.
func (d testDB) wantNoFailure(row scimRow) {
	d.t.Helper()

	if row.attempts != 0 || d.count("SELECT count(*) FROM scim_sync WHERE last_error IS NULL") != 1 {
		d.t.Errorf("a completed row keeps its failure: %+v", row)
	}
}

// TestSCIMFailCountsAnAttemptAndDeferDoesNot: a failure counts an attempt, records what the receiver said and moves
// the next attempt; a deferral only moves it.
func TestSCIMFailCountsAnAttemptAndDeferDoesNot(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at) VALUES (?, 'user', ?, 'dirty', 10)",
		scReceiverAll, scMember)

	claim := store.SCIMClaim{Kind: store.SCIMUser, EntityID: scMember, DirtyAt: 10}
	next := now.Add(time.Hour)

	err := db.store().FailSCIM(t.Context(), scReceiverAll, claim, next, 500, "boom")
	if err != nil {
		t.Fatal(err)
	}

	row := db.scimRows()[0]
	if row.attempts != 1 || row.next != next.Unix() || row.state != stateDirty {
		t.Errorf("after a failure: %+v, want one attempt, waiting until %d", row, next.Unix())
	}

	if got := db.cells("SELECT last_status, last_error FROM scim_sync"); got[0] != int64(500) || got[1] != "boom" {
		t.Errorf("recorded %v, want 500 and boom", got)
	}

	err = db.store().DeferSCIM(t.Context(), scReceiverAll, claim, next.Add(time.Hour), "waiting for member")
	if err != nil {
		t.Fatal(err)
	}

	if row = db.scimRows()[0]; row.attempts != 1 || row.next != next.Add(time.Hour).Unix() {
		t.Errorf("after a deferral: %+v, want the attempts kept and the wait moved", row)
	}
}

// TestSCIMAFailureWithNoResponseRecordsNoStatus.
func TestSCIMAFailureWithNoResponseRecordsNoStatus(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at) VALUES (?, 'user', ?, 'dirty', 10)",
		scReceiverAll, scMember)

	err := db.store().FailSCIM(t.Context(), scReceiverAll,
		store.SCIMClaim{Kind: store.SCIMUser, EntityID: scMember, DirtyAt: 10}, now, 0, "no response")
	if err != nil {
		t.Fatal(err)
	}

	if got := db.cells("SELECT last_status FROM scim_sync"); got[0] != nil {
		t.Errorf("last_status = %v, want NULL for a failure with no response", got[0])
	}
}

// TestSCIMForgetKeepsTheRest: forgetting the receiver's id leaves the rest of the row alone.
func TestSCIMForgetKeepsTheRest(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, remote_id, attempts) "+
		"VALUES (?, 'user', ?, 'dirty', 10, 'r-0', 2)", scReceiverAll, scMember)

	err := db.store().ForgetRemoteSCIM(t.Context(), scReceiverAll,
		store.SCIMClaim{Kind: store.SCIMUser, EntityID: scMember, DirtyAt: 10})
	if err != nil {
		t.Fatal(err)
	}

	if row := db.scimRows()[0]; row.remote != "" || row.attempts != 2 || row.state != stateDirty {
		t.Errorf("after forgetting: %+v, want the receiver's id gone and the rest kept", row)
	}
}

// TestSCIMForgetOfAStaleClaimKeepsTheRemoteID: a drain that is behind must not erase an id a newer one stored.
func TestSCIMForgetOfAStaleClaimKeepsTheRemoteID(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, remote_id) "+
		"VALUES (?, 'user', ?, 'dirty', 10, 'r-0')", scReceiverAll, scMember)

	err := db.store().ForgetRemoteSCIM(t.Context(), scReceiverAll,
		store.SCIMClaim{Kind: store.SCIMUser, EntityID: scMember, DirtyAt: 9})
	if err != nil {
		t.Fatal(err)
	}

	if row := db.scimRows()[0]; row.remote != remoteZero {
		t.Errorf("a stale forget changed the row: %+v", row)
	}
}

// TestSCIMAStaleClaimWritesNothing: a row marked again since the claim is left to the next drain: neither a failure
// nor a deferral applies to it.
func TestSCIMAStaleClaimWritesNothing(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, attempts, next_attempt_at) "+
		"VALUES (?, 'user', ?, 'dirty', 10, 2, 5)", scReceiverAll, scMember)

	stale := store.SCIMClaim{Kind: store.SCIMUser, EntityID: scMember, DirtyAt: 9}

	err := db.store().FailSCIM(t.Context(), scReceiverAll, stale, now, 500, "late")
	if err != nil {
		t.Fatal(err)
	}

	err = db.store().DeferSCIM(t.Context(), scReceiverAll, stale, now, "late")
	if err != nil {
		t.Fatal(err)
	}

	if row := db.scimRows()[0]; row.attempts != 2 || row.next != 5 {
		t.Errorf("a stale write changed the row: %+v", row)
	}
}

// deletedGroup seeds a deleted outbox row of the sandbox with the given dirty_at and remote id.
func (d testDB) deletedGroup(dirty int64, remote any) {
	d.t.Helper()

	d.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, remote_id) "+
		"VALUES (?, 'group', ?, 'deleted', ?, ?)", scReceiverAll, scSandbox, dirty, remote)
}

func groupClaim(id string, dirty int64) store.SCIMClaim {
	return store.SCIMClaim{Kind: store.SCIMGroup, EntityID: id, DirtyAt: dirty}
}

// TestSCIMDropAndFinishApplyOnlyToTheRowAsClaimed: a deleted row the receiver never had is dropped, and one it deleted
// is finished, each only as claimed (a row marked again keeps its place); a live row is neither, and a row the receiver
// holds is not dropped, only finished.
func TestSCIMDropAndFinishApplyOnlyToTheRowAsClaimed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		seed     func(testDB)
		op       string
		claimed  int64
		wantOK   bool
		wantLeft int
	}{
		{name: "drop of a deleted row the receiver never had", op: opDrop, claimed: 5, wantOK: true, wantLeft: 0,
			seed: func(d testDB) { d.deletedGroup(5, nil) }},
		{name: "drop of a deleted row the receiver has", op: opDrop, claimed: 5, wantLeft: 1,
			seed: func(d testDB) { d.deletedGroup(5, remoteOne) }},
		{name: "drop of a row marked again", op: opDrop, claimed: 5, wantLeft: 1,
			seed: func(d testDB) { d.deletedGroup(6, nil) }},
		{name: "finish of a deleted row as claimed", op: opFinish, claimed: 6, wantOK: true, wantLeft: 0,
			seed: func(d testDB) { d.deletedGroup(6, remoteOne) }},
		{name: "finish of a row marked again", op: opFinish, claimed: 5, wantLeft: 1,
			seed: func(d testDB) { d.deletedGroup(6, remoteOne) }},
		{name: "drop of a live row", op: opDrop, claimed: 5, wantLeft: 1,
			seed: func(d testDB) { d.seedOutbox([5]any{store.SCIMGroup, scOrgOne, stateDirty, 5, 0}) }},
		{name: "finish of a live row", op: opFinish, claimed: 5, wantLeft: 1,
			seed: func(d testDB) { d.seedOutbox([5]any{store.SCIMGroup, scOrgOne, stateDirty, 5, 0}) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)
			tt.seed(db)

			entity := scSandbox
			if len(db.scimRows()) == 1 && db.scimRows()[0].entity == scOrgOne {
				entity = scOrgOne
			}

			claim := groupClaim(entity, tt.claimed)

			var (
				ok  bool
				err error
			)

			if tt.op == opDrop {
				ok, err = db.store().DropSCIM(t.Context(), scReceiverAll, claim)
			} else {
				ok, err = db.store().FinishDeletedSCIM(t.Context(), scReceiverAll, claim)
			}

			if err != nil || ok != tt.wantOK || len(db.scimRows()) != tt.wantLeft {
				t.Errorf("%s = %v, %v, rows %v, want %v and %d rows left", tt.op, ok, err, db.scimRows(), tt.wantOK,
					tt.wantLeft)
			}
		})
	}
}

const (
	opDrop   = "drop"
	opFinish = "finish"

	addedLabel = "added-label"
	nulInside  = "a\x00b"
)

// seedHeldRows seeds what a receiver already holds before a reconcile: a synced user with an id, attempts and a wait,
// and an organization that is to be deleted.
func (d testDB) seedHeldRows() {
	d.t.Helper()

	d.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, remote_id, attempts, next_attempt_at, "+
		"synced_at) VALUES (?, 'user', ?, 'synced', 5, 'r-1', 3, 77, 6)", scReceiverAll, scMember)
	d.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at) VALUES (?, 'group', ?, 'deleted', 5)",
		scReceiverAll, scOrgTwo)
}

// TestSCIMReconcileOnlyFillsGaps: a reconcile adds a dirty row for every user, organization and agent a receiver is
// missing, within its scope, and never updates a row that exists.
func TestSCIMReconcileOnlyFillsGaps(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	db.seedHeldRows()

	added, err := db.store().ReconcileSCIM(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}

	// Three users, three organizations and sandboxes, three agents. The first organization's receiver is in scope of
	// its own two users, its organization and sandbox, and the two agents (one in the sandbox); the second's of its
	// user, organization and agent.
	want := map[string]int{scReceiverAll: 9, scReceiverOrg1: 6, scReceiverOrg2: 3}

	total := 0

	for receiver, rows := range want {
		if got := db.count("SELECT count(*) FROM scim_sync WHERE receiver_id = ?", receiver); got != rows {
			t.Errorf("receiver %s holds %d rows, want %d", short(receiver), got, rows)
		}

		total += rows
	}

	// Two rows were already there.
	if int(added) != total-2 {
		t.Errorf("added = %d, want %d", added, total-2)
	}

	again, err := db.store().ReconcileSCIM(t.Context(), now.Add(time.Hour))
	if err != nil || again != 0 {
		t.Errorf("a second reconcile added %d (%v), want none: it is idempotent", again, err)
	}
}

// TestSCIMReconcileLeavesWhatExists: the rows a receiver already held are not touched, and a deletion is not revived.
func TestSCIMReconcileLeavesWhatExists(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	db.seedHeldRows()

	_, err := db.store().ReconcileSCIM(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}

	held := db.cells("SELECT state, remote_id, attempts, next_attempt_at, dirty_at FROM scim_sync "+
		"WHERE receiver_id = ? AND entity_id = ?", scReceiverAll, scMember)
	want := []any{stateSynced, remoteOne, int64(3), int64(77), int64(5)}
	if !slices.Equal(held, want) {
		t.Errorf("the row the receiver held was changed: %v", held)
	}

	got := db.cells("SELECT state FROM scim_sync WHERE receiver_id = ? AND entity_id = ?", scReceiverAll, scOrgTwo)
	if got[0] != "deleted" {
		t.Errorf("a deletion was revived: %v", got)
	}
}

// TestSCIMReadsGroupMembersWithThisReceiversIDs: the group read lists the unrevoked members with the receiver's id of
// each, and a sandbox's administrator; an unknown group is absent.
func TestSCIMReadsGroupMembersWithThisReceiversIDs(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, remote_id) VALUES "+
		"(?, 'user', ?, 'synced', 1, 'rm'), (?, 'user', ?, 'dirty', 1, NULL), (?, 'user', ?, 'synced', 1, 'other')",
		scReceiverAll, scMember, scReceiverAll, scAdminOne, scReceiverOrg1, scMember)

	group, ok, err := db.store().SCIMGroup(t.Context(), scOrgOne, scReceiverAll)
	if err != nil || !ok || group.Kind != store.OrgKindStandard || len(group.Members) != 2 {
		t.Fatalf("group = %+v, %v, %v, want a standard organization of two members", group, ok, err)
	}

	byID := map[string]store.SCIMMember{}
	for _, m := range group.Members {
		byID[m.UserID] = m
	}

	member, admin := byID[scMember], byID[scAdminOne]
	if member.RemoteID != "rm" || member.Admin || admin.RemoteID != "" || !admin.Admin {
		t.Errorf("members = %+v, want this receiver's ids only and the administrator flagged", byID)
	}
}

// TestSCIMGroupReads: a sandbox has no members, so its administrator is listed from org_admins; a revoked member is
// left out; an unknown group is absent.
func TestSCIMGroupReads(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		seed        func(testDB)
		group       string
		wantAbsent  bool
		wantKind    string
		wantMembers []string
		wantExpiry  bool
	}{
		{name: "a sandbox lists its administrator", group: scSandbox, wantKind: store.OrgKindSandbox,
			wantMembers: []string{scAdminOne}, wantExpiry: true},
		{name: "a revoked member is left out", group: scOrgOne, wantKind: store.OrgKindStandard,
			seed:        func(d testDB) { d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), scMember) },
			wantMembers: []string{scAdminOne}},
		{name: "an unknown group is absent", group: scMember, wantAbsent: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)
			if tt.seed != nil {
				tt.seed(db)
			}

			group, ok, err := db.store().SCIMGroup(t.Context(), tt.group, scReceiverAll)
			if err != nil || ok == tt.wantAbsent {
				t.Fatalf("group = %+v, %v, %v, want absent = %v", group, ok, err, tt.wantAbsent)
			}

			if tt.wantAbsent {
				return
			}

			got := make([]string, len(group.Members))
			for i, m := range group.Members {
				got[i] = m.UserID
			}

			if group.Kind != tt.wantKind || (group.Expires != nil) != tt.wantExpiry || !slices.Equal(got, tt.wantMembers) {
				t.Errorf("group = %+v, want kind %s, members %v, expiry %v", group, tt.wantKind, tt.wantMembers, tt.wantExpiry)
			}
		})
	}
}

// TestSCIMReadsAUserAsItIs: a user is read revoked or not, and an unknown one is absent.
func TestSCIMReadsAUserAsItIs(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	db.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), scAdminTwo)

	user, ok, err := db.store().SCIMUser(t.Context(), scAdminTwo)
	if err != nil || !ok || !user.Revoked || user.Email == "" {
		t.Errorf("revoked user = %+v, %v, %v", user, ok, err)
	}

	_, ok, err = db.store().SCIMUser(t.Context(), scSandbox)
	if err != nil || ok {
		t.Errorf("an unknown user = %v, %v, want absent", ok, err)
	}
}

// TestSCIMReadsAnAgentWithItsOwnersRemoteID: an agent is read with its labels in order and its owner's id on the
// receiver; an unknown one is absent.
func TestSCIMReadsAnAgentWithItsOwnersRemoteID(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)

	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, remote_id) VALUES "+
		"(?, 'user', ?, 'synced', 1, 'rm')", scReceiverAll, scMember)
	db.must("INSERT INTO agent_labels (agent_id, label) VALUES (?, 'b'), (?, 'a')", scAgentOne, scAgentOne)

	agent, ok, err := db.store().SCIMAgent(t.Context(), scAgentOne, scReceiverAll)
	if err != nil || !ok || agent.Owner != scMember || agent.OwnerRemoteID != "rm" ||
		!slices.Equal(agent.Labels, []string{"a", "b"}) || agent.Revoked {
		t.Errorf("agent = %+v, %v, %v", agent, ok, err)
	}

	_, ok, err = db.store().SCIMAgent(t.Context(), scSandbox, scReceiverAll)
	if err != nil || ok {
		t.Errorf("an unknown agent = %v, %v, want absent", ok, err)
	}
}

// TestSCIMReceiversAreReadUnparsed: every receiver is read, in id order; the base URL and secret name come back as
// stored, for whoever uses them to parse.
func TestSCIMReceiversAreReadUnparsed(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	db.must("UPDATE scim_receivers SET base_url = 'not a url' WHERE id = ?", scReceiverOrg2)

	got, err := db.store().SCIMReceivers(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	ids := make([]string, len(got))
	for i, r := range got {
		ids[i] = r.ID
	}

	if !slices.Equal(ids, []string{scReceiverAll, scReceiverOrg1, scReceiverOrg2}) {
		t.Errorf("receivers = %v, want the three receivers in id order", ids)
	}

	if got[2].BaseURL != "not a url" || got[0].Description != "r" {
		t.Errorf("receivers = %+v, want the stored text as it is", got)
	}
}

const (
	remoteOne = "r-1"
	// remoteZero is the id a seeded row already holds.
	remoteZero = "r-0"

	insertReceiver = "INSERT INTO scim_receivers (id, description, base_url, scope_org_id, created_at) " +
		"VALUES (?, 'r', ?, ?, 1)"
	insertSyncRow = "INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at) VALUES (?, 'user', ?, ?, 1)"

	urlA = "https://a"

	stateDirty  = "dirty"
	stateSynced = "synced"
)

// TestSCIMReceiverRules: what the migration refuses of a receiver, so a row the drain reads is one it can use.
func TestSCIMReceiverRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []any
		refused bool
	}{
		{name: "a receiver", args: []any{scReceiverAll, urlA, nil}},
		{name: "a base URL one byte too long",
			args: []any{scReceiverAll, strings.Repeat("a", input.MaxSCIMBaseURLBytes+1), nil}, refused: true},
		{name: "a scope that is no organization", args: []any{scReceiverAll, urlA, scInvitation}, refused: true},
		{name: "an id that is not an id", args: []any{"x", urlA, nil}, refused: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := scimWorld(t)
			db.must("DELETE FROM scim_receivers")

			err := db.try(insertReceiver, tt.args...)
			if (err != nil) != tt.refused {
				t.Errorf("error = %v, want refused = %v", err, tt.refused)
			}
		})
	}
}

// TestSCIMOutboxRowRules: an outbox row names a receiver, a state and an entity id the schema accepts, outlives its
// entity, and goes with its receiver.
func TestSCIMOutboxRowRules(t *testing.T) {
	t.Parallel()

	const insertRemote = "INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at, remote_id) " +
		"VALUES (?, 'user', ?, 'dirty', 1, ?)"

	tests := []struct {
		name  string
		query string
		args  []any
	}{
		{"a receiver that does not exist", insertSyncRow, []any{scNoReceiver, scMember, stateDirty}},
		{"a state that is not one", insertSyncRow, []any{scReceiverAll, scMember, "unknown"}},
		{"an entity id that is no id", insertSyncRow, []any{scReceiverAll, "not-an-id", stateDirty}},
		{"a remote id one byte too long", insertRemote,
			[]any{scReceiverAll, scMember, strings.Repeat("a", scimwire.MaxIDBytes+1)}},
		{"a remote id with a NUL", insertRemote, []any{scReceiverAll, scMember, nulInside}},
		{"an empty remote id", insertRemote, []any{scReceiverAll, scMember, ""}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := scimWorld(t).try(tt.query, tt.args...)
			if err == nil {
				t.Errorf("row %v was accepted", tt.args)
			}
		})
	}

	t.Run("the longest remote id is kept", func(t *testing.T) {
		t.Parallel()

		err := scimWorld(t).try(insertRemote, scReceiverAll, scMember, strings.Repeat("a", scimwire.MaxIDBytes))
		if err != nil {
			t.Errorf("a remote id of exactly the bound was refused: %v", err)
		}
	})
}

// TestSCIMDeletingAReceiverDeletesItsRows: the outbox rows follow their receiver.
func TestSCIMDeletingAReceiverDeletesItsRows(t *testing.T) {
	t.Parallel()

	db := scimWorld(t)
	db.must("INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at) VALUES (?, 'group', ?, 'deleted', 1)",
		scReceiverAll, "01900000-0000-7000-8000-0000000c0eff")
	db.must("DELETE FROM scim_receivers WHERE id = ?", scReceiverAll)

	if got := db.count("SELECT count(*) FROM scim_sync"); got != 0 {
		t.Errorf("rows left after deleting the receiver = %d, want the cascade to remove them", got)
	}
}
