//nolint:goconst,lll,cyclop // table-driven tests repeat case names and inputs on purpose, and a test walks a whole history; the case table is the test
package store_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file holds the real-SQLite tests of the profile pending marks (migration 0015): what writes them, what does
// not, and that the one conditional delete cannot remove a mark a later change left.

const (
	pcSandbox  = "01900000-0000-7000-8000-0000000e0001"
	pcSandbox2 = "01900000-0000-7000-8000-0000000e0002"
	pcAgent2   = "01900000-0000-7000-8000-0000000e0011"
	pcAgent3   = "01900000-0000-7000-8000-0000000e0012"
	pcSecret   = "01900000-0000-7000-8000-0000000e0021"
	pcMissing  = "01900000-0000-7000-8000-0000000eff01"
)

// mark identifies a subject.
type mark struct{ kind, id string }

// marks is the marker of every pending subject.
func (d testDB) marks() map[mark]int64 {
	d.t.Helper()

	rows, err := d.db.QueryContext(d.t.Context(), "SELECT marker, subject_kind, subject_id FROM profile_pending")
	if err != nil {
		d.t.Fatalf("read marks: %v", err)
	}

	defer func() { _ = rows.Close() }()

	out := map[mark]int64{}

	for rows.Next() {
		var (
			marker int64
			m      mark
		)

		err = rows.Scan(&marker, &m.kind, &m.id)
		if err != nil {
			d.t.Fatalf("scan mark: %v", err)
		}

		out[m] = marker
	}

	err = rows.Err()
	if err != nil {
		d.t.Fatalf("read marks: %v", err)
	}

	return out
}

// acknowledgeAll clears every pending mark, as a sender that sent them all would, so a test sees only what it does.
func (d testDB) acknowledgeAll() {
	d.t.Helper()

	for m, marker := range d.marks() {
		cleared, err := d.store().AckProfile(d.t.Context(), m.kind, m.id, marker)
		if err != nil || !cleared {
			d.t.Fatalf("clear %v: %v, %v", m, cleared, err)
		}
	}

	if left := d.marks(); len(left) != 0 {
		d.t.Fatalf("marks left after clearing all: %v", left)
	}
}

// pcWorld is the standard world with its marks cleared: an owner and an agent of the owner in a standard
// organization, a second user, and two library pictures.
func pcWorld(t *testing.T) testDB {
	t.Helper()

	d := openDB(t, "")
	d.seedWorld()
	d.must("INSERT INTO users (id, user_handle, role, invitation_id, name, created_at, org_id) "+
		"VALUES (?, ?, 'member', ?, 'Other', 2, ?)", sqOther, []byte{9, 9}, sqInvitation, sqOrg)
	d.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 1)", libPicture(1), sqOwner, libTokenA)
	d.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 2)", libPicture(2), sqOwner, libTokenB)
	d.acknowledgeAll()

	return d
}

// pcSandboxWorld adds a sandbox of the owner holding one agent, with its marks cleared too.
func pcSandboxWorld(t *testing.T, expires time.Time) testDB {
	t.Helper()

	d := pcWorld(t)
	d.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'sb', ?, ?, 1)",
		pcSandbox, sqOwner, expires.Unix())
	d.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, 1)", pcSandbox, sqOwner)
	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id) VALUES (?, ?, 'boxed', '[]', 1, ?)",
		pcAgent2, sqOwner, pcSandbox)
	d.acknowledgeAll()

	return d
}

// wantMarked fails unless exactly the given subjects are pending.
func (d testDB) wantMarked(what string, want ...mark) {
	d.t.Helper()

	got := d.marks()

	names := make([]mark, 0, len(got))

	for m := range got {
		names = append(names, m)
	}

	if len(got) != len(want) {
		d.t.Errorf("%s: pending = %v, want exactly %v", what, names, want)

		return
	}

	for _, m := range want {
		if _, ok := got[m]; !ok {
			d.t.Errorf("%s: %v is not pending, pending = %v", what, m, names)
		}
	}
}

func user(id string) mark  { return mark{store.SubjectUser, id} }
func agent(id string) mark { return mark{store.SubjectAgent, id} }
func org(id string) mark   { return mark{store.SubjectOrg, id} }

// Every creation marks its subject, and registration marks the user and its organization.
func TestCreationOfEverySubjectIsMarked(t *testing.T) {
	t.Parallel()

	d := openDB(t, "")
	d.seedWorld()
	d.wantMarked("the world", user(sqOwner), org(sqOrg), agent(grantAgent))

	d.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'sb', ?, ?, 1)",
		pcSandbox, sqOwner, farFuture.Unix())
	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id) VALUES (?, ?, 'boxed', '[]', 1, ?)",
		pcAgent2, sqOwner, pcSandbox)
	d.wantMarked("a sandbox and its agent", user(sqOwner), org(sqOrg), agent(grantAgent), org(pcSandbox), agent(pcAgent2))
}

func TestRegistrationMarksTheUserAndItsOrganization(t *testing.T) {
	t.Parallel()

	d := openDB(t, "")
	token := mustInvitationToken(t, 1)

	d.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'invitation', ?, ?, ?)",
		sqInvitation, token.Hash(), farFuture.Unix(), now.Unix())
	d.must("INSERT INTO invitations (id, kind, type, num_invites) VALUES (?, 'invitation', 'member', 5)", sqInvitation)

	err := d.store().CreateAccount(context.Background(), newAccount(t, func(a *store.NewAccount) {
		a.UserID, a.OrgID, a.Role = sqOwner, sqOrg, "member"
		a.UserHandle, a.CredentialRowID, a.CredentialID, a.PublicKey = hashOf(1), sqCredential, hashOf(2), hashOf(3)
		a.Token, a.InvitationType = token, "member"
	}))
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	d.wantMarked("registration", user(sqOwner), org(sqOrg))
}

// Each write that changes something a consumer shows marks its subject, and only it.
func TestRelevantChangesMarkTheirSubjectAndNothingElse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		write string
		args  []any
		want  []mark
	}{
		{"user name", "UPDATE users SET name = 'Grace' WHERE id = ?", []any{sqOwner}, []mark{user(sqOwner)}},
		{"user sprite", "UPDATE users SET picture = 'sprite:cat' WHERE id = ?", []any{sqOwner}, []mark{user(sqOwner)}},
		{"user library picture", "UPDATE users SET picture_id = ? WHERE id = ?", []any{libPicture(1), sqOwner}, []mark{user(sqOwner)}},
		{"user revoked", "UPDATE users SET revoked_at = 5 WHERE id = ?", []any{sqOther}, []mark{user(sqOther)}},
		{"agent name", "UPDATE agents SET name = 'renamed' WHERE id = ?", []any{grantAgent}, []mark{agent(grantAgent)}},
		{"agent picture", "UPDATE agents SET picture = 'monogram:blue:AB' WHERE id = ?", []any{grantAgent}, []mark{agent(grantAgent)}},
		{"agent library picture", "UPDATE agents SET picture_id = ? WHERE id = ?", []any{libPicture(1), grantAgent}, []mark{agent(grantAgent)}},
		{"agent revoked", "UPDATE agents SET revoked_at = 5 WHERE id = ?", []any{grantAgent}, []mark{agent(grantAgent)}},
		{"agent owner", "UPDATE agents SET user_id = ? WHERE id = ?", []any{sqOther, grantAgent}, []mark{agent(grantAgent)}},
		{"agent sandbox", "UPDATE agents SET sandbox_id = NULL WHERE id = ?", []any{pcAgent2}, []mark{agent(pcAgent2)}},
		{"org name", "UPDATE orgs SET name = 'renamed' WHERE id = ?", []any{sqOrg}, []mark{org(sqOrg)}},
		{"sandbox name", "UPDATE orgs SET name = 'renamed' WHERE id = ?", []any{pcSandbox}, []mark{org(pcSandbox)}},
		{"sandbox expiry moved", "UPDATE orgs SET expires_at = expires_at + 1 WHERE id = ?", []any{pcSandbox}, []mark{org(pcSandbox)}},
		{"sandbox agent name", "UPDATE agents SET name = 'renamed' WHERE id = ?", []any{pcAgent2}, []mark{agent(pcAgent2)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d := pcSandboxWorld(t, farFuture)
			d.must(tt.write, tt.args...)
			d.wantMarked(tt.name, tt.want...)
		})
	}
}

// A write that leaves what a consumer shows as it was marks nothing: the same value, or a column no consumer shows.
func TestIrrelevantAndNoOpWritesMarkNothing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		write string
		args  []any
	}{
		{"user rewritten with its own name", "UPDATE users SET name = name WHERE id = ?", []any{sqOwner}},
		{"user rewritten with its own revocation", "UPDATE users SET revoked_at = revoked_at WHERE id = ?", []any{sqOwner}},
		{"user role", "UPDATE users SET role = 'admin' WHERE id = ?", []any{sqOwner}},
		{"user email", "UPDATE users SET email = 'x@example.com' WHERE id = ?", []any{sqOwner}},
		{"user matched by nothing", "UPDATE users SET name = 'x' WHERE id = ?", []any{pcMissing}},
		{"agent rewritten", "UPDATE agents SET name = name, picture = picture, revoked_at = revoked_at WHERE id = ?", []any{grantAgent}},
		{"agent scopes", "UPDATE agents SET scopes = 'other' WHERE id = ?", []any{grantAgent}},
		{"agent app scopes", "UPDATE agents SET app_scopes = '[\"x\"]' WHERE id = ?", []any{grantAgent}},
		{"agent matched by nothing", "UPDATE agents SET name = 'x' WHERE id = ?", []any{pcMissing}},
		{"org rewritten", "UPDATE orgs SET name = name, kind = kind, expires_at = expires_at WHERE id = ?", []any{pcSandbox}},
		{"org creator is not shown", "UPDATE orgs SET created_at = 9 WHERE id = ?", []any{sqOrg}},
		{"org matched by nothing", "UPDATE orgs SET name = 'x' WHERE id = ?", []any{pcMissing}},
		{"a delete of nothing", "DELETE FROM agents WHERE id = ?", []any{pcMissing}},
		{"a secret", "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'invitation', ?, 9, 1)", []any{pcSecret, hashOf(7)}},
		{"a picture upload", "INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 3)",
			[]any{libPicture(3), sqOwner, "00112233445566778899aabbccddeeff"}},
		{"an agent label", "INSERT INTO agent_labels (agent_id, label) VALUES (?, 'x')", []any{grantAgent}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d := pcSandboxWorld(t, farFuture)
			sequence := d.sequence()

			d.must(tt.write, tt.args...)
			d.wantMarked(tt.name)

			if got := d.sequence(); got != sequence {
				t.Errorf("the sequence moved from %d to %d: a no-op consumed a marker", sequence, got)
			}
		})
	}
}

// sequence is the highest marker ever issued, which survives the marks being cleared.
func (d testDB) sequence() int {
	d.t.Helper()

	return d.count("SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'profile_pending'), 0)")
}

// A refused or unmatched write through the store marks nothing and leaves the sequence where it was.
func TestRefusedStoreWritesMarkNothing(t *testing.T) {
	t.Parallel()

	d := pcSandboxWorld(t, farFuture)
	sequence := d.sequence()

	// A caller that does not administer the sandbox, an unknown agent, and a patch to a revoked agent.
	_, err := d.store().DeleteSandbox(context.Background(), mustIDOf(t, pcSandbox), callerReaching(sqOther, false), now,
		anEvent(store.EventOrgDelete))
	if !errors.Is(err, store.ErrNotAdmin) && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("DeleteSandbox by a stranger = %v, want a refusal", err)
	}

	_, err = d.store().RevokeAgent(context.Background(), sqOwner, mustIDOf(t, pcMissing), now, anEvent(store.EventAgentRevoke))
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RevokeAgent of an unknown agent = %v, want not found", err)
	}

	d.wantMarked("refused writes")

	if got := d.sequence(); got != sequence {
		t.Errorf("the sequence moved from %d to %d on refused writes", sequence, got)
	}
}

// A write inside a batch that fails is rolled back with its marks, the sequence included.
func TestMarksRollBackWithAFailedBatch(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)
	sequence := d.sequence()

	_, err := d.exec(context.Background(),
		store.Statement{Query: "UPDATE users SET name = 'Gone' WHERE id = ?", Args: []any{sqOwner}},
		store.Statement{Query: "INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'a', '[]', 1)",
			Args: []any{pcAgent3, sqOwner}},
		// A duplicate primary key fails the batch.
		store.Statement{Query: "INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'a', '[]', 1)",
			Args: []any{pcAgent3, sqOwner}},
	)
	if err == nil {
		t.Fatal("the batch succeeded")
	}

	d.wantMarked("a failed batch")

	if got := d.sequence(); got != sequence {
		t.Errorf("the sequence moved from %d to %d in a rolled back batch", sequence, got)
	}
}

// The store's own writes mark the subjects they change: revoking an account marks the account and the agents it
// revokes, and a repeat marks nothing.
func TestRevokingAUserMarksTheUserAndItsActiveAgents(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)
	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'second', '[]', 1)", pcAgent3, sqOwner)
	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, revoked_at) VALUES (?, ?, 'old', '[]', 1, 3)",
		"01900000-0000-7000-8000-0000000e0031", sqOwner)
	d.must("UPDATE users SET role = 'admin' WHERE id = ?", sqOther)
	d.acknowledgeAll()

	_, err := d.store().RevokeUser(context.Background(), mustUserID(t, sqOwner), callerReaching(sqOther, true), now,
		anEvent(store.EventUserRevoke))
	if err != nil {
		t.Fatalf("RevokeUser: %v", err)
	}

	d.wantMarked("revoking an account", user(sqOwner), agent(grantAgent), agent(pcAgent3))
	d.acknowledgeAll()

	_, err = d.store().RevokeUser(context.Background(), mustUserID(t, sqOwner), callerReaching(sqOther, true),
		now.Add(time.Hour), anEvent(store.EventUserRevoke))
	if err != nil {
		t.Fatalf("RevokeUser again: %v", err)
	}

	d.wantMarked("a repeated revocation")
}

func TestRevokingAnAgentMarksItOnce(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)

	_, err := d.store().RevokeAgent(context.Background(), sqOwner, mustIDOf(t, grantAgent), now, anEvent(store.EventAgentRevoke))
	if err != nil {
		t.Fatalf("RevokeAgent: %v", err)
	}

	d.wantMarked("revoking an agent", agent(grantAgent))
	d.acknowledgeAll()

	_, err = d.store().RevokeAgent(context.Background(), sqOwner, mustIDOf(t, grantAgent), now.Add(time.Hour), anEvent(store.EventAgentRevoke))
	if err != nil {
		t.Fatalf("RevokeAgent again: %v", err)
	}

	d.wantMarked("a repeated revocation")
}

func TestDeletingASandboxMarksItsCascadedAgents(t *testing.T) {
	t.Parallel()

	d := pcSandboxWorld(t, farFuture)
	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, picture_id) VALUES (?, ?, 'two', '[]', 1, ?, ?)",
		pcAgent3, sqOwner, pcSandbox, libPicture(2))
	d.acknowledgeAll()

	_, err := d.store().DeleteSandbox(context.Background(), mustIDOf(t, pcSandbox), callerReaching(sqOwner, false), now,
		anEvent(store.EventOrgDelete))
	if err != nil {
		t.Fatalf("DeleteSandbox: %v", err)
	}

	d.wantMarked("deleting a sandbox", org(pcSandbox), agent(pcAgent2), agent(pcAgent3))

	for _, table := range []string{"agents", "orgs"} {
		for _, id := range []string{pcAgent2, pcAgent3, pcSandbox} {
			if d.count("SELECT count(*) FROM "+table+" WHERE id = ?", id) != 0 {
				t.Errorf("%s %s survived the deletion", table, id)
			}
		}
	}
}

func TestSandboxCascadeMarksRollBackWithDeletion(t *testing.T) {
	t.Parallel()

	d := pcSandboxWorld(t, farFuture)
	sequence := d.sequence()
	_, err := d.exec(context.Background(),
		store.Statement{Query: "DELETE FROM orgs WHERE id = ?", Args: []any{pcSandbox}},
		store.Statement{Query: "INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'a', '[]', 1)",
			Args: []any{grantAgent, sqOwner}},
	)
	if err == nil {
		t.Fatal("the batch succeeded")
	}

	d.wantMarked("a rolled-back sandbox deletion")
	if got := d.sequence(); got != sequence {
		t.Errorf("sequence = %d, want %d", got, sequence)
	}
	if d.count("SELECT count(*) FROM orgs WHERE id = ?", pcSandbox) != 1 ||
		d.count("SELECT count(*) FROM agents WHERE id = ? AND sandbox_id = ?", pcAgent2, pcSandbox) != 1 {
		t.Error("sandbox or its agent did not survive rollback")
	}
}

func TestDeletingEmptySandboxMarksTheSandbox(t *testing.T) {
	t.Parallel()

	d := pcSandboxWorld(t, farFuture)
	d.must("DELETE FROM agents WHERE id = ?", pcAgent2)
	d.acknowledgeAll()
	d.must("DELETE FROM orgs WHERE id = ?", pcSandbox)
	d.wantMarked("deleting an empty sandbox", org(pcSandbox))
}

// A hard delete of an account (which only tests do) cascades to its agents and pictures; each deleted subject is
// marked.
func TestDeletingAnOwnerMarksItsAgentsAndItself(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)
	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, picture_id) VALUES (?, ?, 'x', '[]', 1, ?)",
		pcAgent3, sqOwner, libPicture(1))
	d.acknowledgeAll()

	tx, err := d.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, statement := range []string{
		"PRAGMA defer_foreign_keys = on",
		"DELETE FROM org_admins",
		"DELETE FROM users WHERE id = '" + sqOwner + "'",
		"DELETE FROM users WHERE id = '" + sqOther + "'",
		"DELETE FROM orgs WHERE id = '" + sqOrg + "'",
	} {
		_, err = tx.ExecContext(context.Background(), statement)
		if err != nil {
			_ = tx.Rollback()

			t.Fatalf("%s: %v", statement, err)
		}
	}

	err = tx.Commit()
	if err != nil {
		t.Fatalf("commit: %v", err)
	}

	d.wantMarked("deleting an owner", user(sqOwner), user(sqOther), org(sqOrg), agent(grantAgent), agent(pcAgent3))
}

// Store operations of the Worker's profile routes each mark exactly what they change.
func TestStoreWritesMarkTheirSubjects(t *testing.T) {
	t.Parallel()

	d := pcSandboxWorld(t, farFuture)
	name := mustName(t, "Grace")

	_, err := d.store().UpdateProfile(context.Background(), sqOwner, store.ProfilePatch{Name: &name}, now,
		anEvent(store.EventProfileUpdate))
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}

	d.wantMarked("a rename", user(sqOwner))
	d.acknowledgeAll()

	// The same name again changes nothing.
	_, err = d.store().UpdateProfile(context.Background(), sqOwner, store.ProfilePatch{Name: &name}, now,
		anEvent(store.EventProfileUpdate))
	if err != nil {
		t.Fatalf("UpdateProfile again: %v", err)
	}

	d.wantMarked("the same name again")

	_, err = d.store().RenameOrg(context.Background(), mustIDOf(t, pcSandbox), mustOrgName(t, "renamed"),
		callerReaching(sqOwner, false), now)
	if err != nil {
		t.Fatalf("RenameOrg: %v", err)
	}

	d.wantMarked("a sandbox rename", org(pcSandbox))
}

// -- The conditional clear --

// The clear removes the mark it observed and no other.
func TestAckRemovesOnlyTheObservedMarker(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)
	d.must("UPDATE users SET name = 'one' WHERE id = ?", sqOwner)

	ctx := context.Background()
	s := d.store()

	first, found, err := s.ProfilePending(ctx, store.SubjectUser, sqOwner)
	if err != nil || !found {
		t.Fatalf("ProfilePending = %v, %v, %v", first, found, err)
	}

	// A change after the sender read the mark replaces it with a larger one.
	d.must("UPDATE users SET name = 'two' WHERE id = ?", sqOwner)

	second, _, _ := s.ProfilePending(ctx, store.SubjectUser, sqOwner)
	if second.Marker <= first.Marker {
		t.Fatalf("the later change has marker %d, not above %d", second.Marker, first.Marker)
	}

	// The stale clear removes nothing.
	cleared, err := s.AckProfile(ctx, store.SubjectUser, sqOwner, first.Marker)
	if err != nil || cleared {
		t.Fatalf("a stale ack = %v, %v, want false and no error", cleared, err)
	}

	if got, _, _ := s.ProfilePending(ctx, store.SubjectUser, sqOwner); got != second {
		t.Errorf("after the stale ack the mark is %+v, want %+v", got, second)
	}

	cleared, err = s.AckProfile(ctx, store.SubjectUser, sqOwner, second.Marker)
	if err != nil || !cleared {
		t.Fatalf("the current ack = %v, %v, want true", cleared, err)
	}

	// A second ack of the same marker is a no-op, and nothing is pending.
	cleared, err = s.AckProfile(ctx, store.SubjectUser, sqOwner, second.Marker)
	if err != nil || cleared {
		t.Fatalf("a repeated ack = %v, %v, want false", cleared, err)
	}

	d.wantMarked("after both acks")
}

// An ack names the subject as well as the marker: a marker of one subject clears nothing of another, whatever the
// ids, and an id shared by a user and its personal organization is two subjects.
func TestAckNeverCrossesSubjects(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)
	ctx := context.Background()
	s := d.store()

	d.must("UPDATE users SET name = 'one' WHERE id = ?", sqOwner)
	d.must("UPDATE orgs SET name = 'one' WHERE id = ?", sqOrg)
	d.must("UPDATE agents SET name = 'one' WHERE id = ?", grantAgent)

	marks := d.marks()
	ownerMark := marks[user(sqOwner)]

	for _, wrong := range []mark{agent(sqOwner), org(sqOwner), user(sqOrg), user(grantAgent), agent(pcMissing)} {
		cleared, err := s.AckProfile(ctx, wrong.kind, wrong.id, ownerMark)
		if err != nil || cleared {
			t.Errorf("ack of %v with another subject's marker = %v, %v", wrong, cleared, err)
		}
	}

	if got := d.marks(); len(got) != len(marks) {
		t.Errorf("a wrong ack changed the marks: %v, was %v", got, marks)
	}

	// A marker nobody issued clears nothing either.
	cleared, err := s.AckProfile(ctx, store.SubjectUser, sqOwner, ownerMark+1000)
	if err != nil || cleared {
		t.Fatalf("an unissued marker = %v, %v", cleared, err)
	}
}

// A->B->A: the sender observes the mark, clears it, the subject changes again and is marked anew, and a second
// sender that still holds the first observation cannot clear the new mark: markers are never reused, even though the
// subject's state is back to what the first observation saw.
func TestRecreatedMarkIsNeverClearedByAStaleSender(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)
	ctx := context.Background()
	s := d.store()

	d.must("UPDATE users SET name = 'B' WHERE id = ?", sqOwner)

	observedByBoth, _, _ := s.ProfilePending(ctx, store.SubjectUser, sqOwner)

	// The first sender is done: the mark is cleared.
	cleared, err := s.AckProfile(ctx, store.SubjectUser, sqOwner, observedByBoth.Marker)
	if err != nil || !cleared {
		t.Fatalf("the first ack = %v, %v", cleared, err)
	}

	// The subject goes back to its original name and a new mark is made: A -> B -> A.
	d.must("UPDATE users SET name = '' WHERE id = ?", sqOwner)

	recreated, found, _ := s.ProfilePending(ctx, store.SubjectUser, sqOwner)
	if !found || recreated.Marker <= observedByBoth.Marker {
		t.Fatalf("the recreated mark %+v is not above %d", recreated, observedByBoth.Marker)
	}

	// Not even the highest marker ever issued is reused after the table was emptied.
	if got := d.count("SELECT seq FROM sqlite_sequence WHERE name = 'profile_pending'"); int64(got) != recreated.Marker {
		t.Fatalf("sequence = %d, want the new marker %d", got, recreated.Marker)
	}

	// The second sender's clear, from the stale observation, leaves the new mark.
	cleared, err = s.AckProfile(ctx, store.SubjectUser, sqOwner, observedByBoth.Marker)
	if err != nil || cleared {
		t.Fatalf("the stale ack = %v, %v, want false", cleared, err)
	}

	if got, _, _ := s.ProfilePending(ctx, store.SubjectUser, sqOwner); got != recreated {
		t.Errorf("the mark is %+v, want %+v untouched", got, recreated)
	}

	// Deleting and recreating a subject is the same: ids are not reused in production, but the marker is not either.
	d.must("DELETE FROM agents WHERE id = ?", grantAgent)

	deleted, _, _ := s.ProfilePending(ctx, store.SubjectAgent, grantAgent)

	cleared, err = s.AckProfile(ctx, store.SubjectAgent, grantAgent, deleted.Marker)
	if err != nil || !cleared {
		t.Fatalf("the ack of a deletion = %v, %v", cleared, err)
	}

	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'bot', 's', 1)", grantAgent, sqOwner)

	again, found, _ := s.ProfilePending(ctx, store.SubjectAgent, grantAgent)
	if !found || again.Marker <= deleted.Marker {
		t.Fatalf("a recreated subject has marker %+v, not above %d", again, deleted.Marker)
	}

	cleared, _ = s.AckProfile(ctx, store.SubjectAgent, grantAgent, deleted.Marker)
	if cleared {
		t.Error("the ack of a deleted subject's marker cleared its recreation")
	}
}

// Many changes of one subject are one mark, and each change gives it a larger marker than the one before.
func TestChangesCoalesceIntoOneMarkWithAGrowingMarker(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)

	seen := make([]int64, 0, 5)

	for _, name := range []string{"a", "b", "c", "d", "e"} {
		d.must("UPDATE users SET name = ? WHERE id = ?", name, sqOwner)

		if got := d.count("SELECT count(*) FROM profile_pending WHERE subject_kind = 'user' AND subject_id = ?", sqOwner); got != 1 {
			t.Fatalf("%d marks for one subject after changing it to %q", got, name)
		}

		seen = append(seen, d.marks()[user(sqOwner)])
	}

	if !slices.IsSorted(seen) || len(slices.Compact(slices.Clone(seen))) != len(seen) {
		t.Errorf("markers %v are not strictly increasing", seen)
	}

	// Other subjects' marks are untouched by those changes.
	d.wantMarked("five renames", user(sqOwner))

	// Several subjects changed in one transaction each get their own mark, and the rest of the table is not
	// rewritten.
	other := d.marks()
	d.must("UPDATE users SET name = 'z' WHERE id = ?", sqOther)

	for m, marker := range other {
		if d.marks()[m] != marker {
			t.Errorf("a change to another subject replaced the mark of %v", m)
		}
	}
}

// Marks are paged by marker, oldest change first, and a subject changed again while a scan is under way moves to the
// end, so a scan that goes forward always sees it.
func TestPendingProfilesArePagedByMarkerAndNeverSkipAChangedSubject(t *testing.T) {
	t.Parallel()

	d := pcSandboxWorld(t, farFuture)
	ctx := context.Background()
	s := d.store()

	d.must("UPDATE users SET name = 'a' WHERE id = ?", sqOwner)
	d.must("UPDATE agents SET name = 'a' WHERE id = ?", grantAgent)
	d.must("UPDATE orgs SET name = 'a' WHERE id = ?", sqOrg)
	d.must("UPDATE agents SET name = 'a' WHERE id = ?", pcAgent2)

	page, err := s.PendingProfiles(ctx, 0, 2)
	if err != nil || len(page) != 2 {
		t.Fatalf("first page = %v, %v", page, err)
	}

	if page[0].Kind != store.SubjectUser || page[0].ID != sqOwner || page[1].ID != grantAgent {
		t.Errorf("first page = %v, want the oldest two changes in order", page)
	}

	// While the scan is under way the first subject changes again: it comes back past the cursor.
	d.must("UPDATE users SET name = 'b' WHERE id = ?", sqOwner)

	rest, err := s.PendingProfiles(ctx, page[1].Marker, 10)
	if err != nil {
		t.Fatal(err)
	}

	ids := make([]string, 0, len(rest))

	for _, p := range rest {
		ids = append(ids, p.Kind+"/"+p.ID)
	}

	want := []string{"org/" + sqOrg, "agent/" + pcAgent2, "user/" + sqOwner}
	if !slices.Equal(ids, want) {
		t.Errorf("rest of the scan = %v, want %v", ids, want)
	}

	for i := 1; i < len(rest); i++ {
		if rest[i].Marker <= rest[i-1].Marker {
			t.Errorf("markers %d then %d are not ascending", rest[i-1].Marker, rest[i].Marker)
		}
	}

	// A limit of zero or less returns nothing.
	none, err := s.PendingProfiles(ctx, 0, 0)
	if err != nil || len(none) != 0 {
		t.Errorf("limit 0 = %v, %v", none, err)
	}

	// Nothing is pending after the cursor of the last marker.
	end, err := s.PendingProfiles(ctx, rest[len(rest)-1].Marker, 10)
	if err != nil || len(end) != 0 {
		t.Errorf("past the end = %v, %v", end, err)
	}

	missing, found, err := s.ProfilePending(ctx, store.SubjectUser, pcMissing)
	if err != nil || found || missing != (store.PendingProfile{}) {
		t.Errorf("ProfilePending of nothing = %+v, %v, %v", missing, found, err)
	}
}

// Concurrent senders cannot clear a marker created after all of them observed its predecessor.
func TestConcurrentSendersNeverRemoveALaterChange(t *testing.T) {
	t.Parallel()

	// One shared in-memory connection serializes the statements, so the interleavings are those between operations,
	// which are the ones the conditional delete has to be safe against.
	d := pcWorld(t)
	ctx := context.Background()
	s := d.store()

	const senders, rounds = 6, 20

	d.must("UPDATE users SET name = 'start' WHERE id = ?", sqOwner)

	for range rounds {
		before, found, err := s.ProfilePending(ctx, store.SubjectUser, sqOwner)
		if err != nil || !found {
			t.Fatalf("initial marker = %+v, %v, %v", before, found, err)
		}

		reads := make(chan store.PendingProfile, senders)
		acks := make(chan struct{}, senders)
		release := make(chan struct{})

		for range senders {
			go func() {
				observed, found, err := s.ProfilePending(ctx, store.SubjectUser, sqOwner)
				if err != nil || !found {
					t.Errorf("sender read = %+v, %v, %v", observed, found, err)
				}
				reads <- observed
				<-release
				cleared, err := s.AckProfile(ctx, store.SubjectUser, sqOwner, observed.Marker)
				if err != nil || cleared {
					t.Errorf("stale acknowledgement = %v, %v; want false and no error", cleared, err)
				}
				acks <- struct{}{}
			}()
		}

		for range senders {
			read := <-reads
			if read != before {
				t.Errorf("sender observed %+v; want %+v", read, before)
			}
		}

		// Replace the marker only after every sender has read it and before any acknowledgement.
		_, changeErr := d.db.ExecContext(ctx, "UPDATE users SET name = name || 'x' WHERE id = ?", sqOwner)
		after, afterFound, afterErr := s.ProfilePending(ctx, store.SubjectUser, sqOwner)
		close(release)

		for range senders {
			<-acks
		}

		if changeErr != nil || afterErr != nil || !afterFound || after.Marker <= before.Marker {
			t.Fatalf("replacement = %+v, %v, %v; write error %v; before %+v", after, afterFound, afterErr, changeErr, before)
		}

		current, currentFound, currentErr := s.ProfilePending(ctx, store.SubjectUser, sqOwner)
		if currentErr != nil || !currentFound || current != after {
			t.Fatalf("marker after acknowledgements = %+v, %v, %v; want %+v", current, currentFound, currentErr, after)
		}
	}
}

// Two senders racing on the same observed mark: exactly one clear succeeds, the other is a no-op without an error.
func TestTwoSendersOfOneMarkerClearItOnce(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)
	ctx := context.Background()
	s := d.store()

	d.must("UPDATE users SET name = 'one' WHERE id = ?", sqOwner)

	observed, _, _ := s.ProfilePending(ctx, store.SubjectUser, sqOwner)

	results := make(chan bool, 8)

	var wait sync.WaitGroup

	for range 8 {
		wait.Go(func() {
			cleared, err := s.AckProfile(ctx, store.SubjectUser, sqOwner, observed.Marker)
			if err != nil {
				t.Error(err)
			}

			results <- cleared
		})
	}

	wait.Wait()
	close(results)

	won := 0

	for cleared := range results {
		if cleared {
			won++
		}
	}

	if won != 1 {
		t.Errorf("%d senders cleared the same marker, want exactly 1", won)
	}
}

// -- The migration --

func TestMigrationLeavesExistingRowsUnmarked(t *testing.T) {
	t.Parallel()

	before := openDB(t, "0014_oauth_grants_v4.sql")
	before.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'invitation', ?, ?, ?)",
		sqInvitation, hashOf(40), farFuture.Unix(), now.Unix())
	before.must("INSERT INTO invitations (id, kind, type) VALUES (?, 'invitation', 'member')", sqInvitation)
	before.seedAll(
		store.Statement{Query: "INSERT INTO users (id, user_handle, role, invitation_id, name, email, created_at, org_id) " +
			"VALUES (?, ?, 'member', ?, 'Ada', 'ada@example.com', 1, ?)", Args: []any{sqOwner, hashOf(41), sqInvitation, sqOrg}},
		store.Statement{Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'o', ?, 1)",
			Args: []any{sqOrg, sqOwner}},
	)
	before.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 1)", libPicture(1), sqOwner, libTokenA)
	before.must("UPDATE users SET picture_id = ? WHERE id = ?", libPicture(1), sqOwner)
	before.must("INSERT INTO agents (id, user_id, name, scopes, created_at, picture) VALUES (?, ?, 'bot', 's', 1, 'sprite:cat')",
		grantAgent, sqOwner)
	before.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'sb', ?, ?, 1)",
		pcSandbox, sqOwner, farFuture.Unix())
	before.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'old', ?, 99, 1)",
		pcSandbox2, sqOwner)
	before.must("INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id) VALUES (?, ?, 'stale', 's', 1, ?)",
		pcAgent3, sqOwner, pcSandbox2)
	orgColumns := before.columnsOf("orgs")
	agentColumns := before.columnsOf("agents")

	before.apply("../../migrations/0015_profile_changes.sql")

	before.wantMarked("the migration")
	if got := before.sequence(); got != 0 {
		t.Errorf("migration consumed %d markers, want none", got)
	}

	if !slices.Equal(before.columnsOf("orgs"), orgColumns) || !slices.Equal(before.columnsOf("agents"), agentColumns) {
		t.Error("migration changed subject columns")
	}
	if before.count("SELECT count(*) FROM orgs WHERE id = ? AND kind = 'standard'", sqOrg) != 1 ||
		before.count("SELECT count(*) FROM orgs WHERE id IN (?, ?) AND kind = 'sandbox'", pcSandbox, pcSandbox2) != 2 ||
		before.count("SELECT count(*) FROM agents WHERE id = ? AND sandbox_id = ?", pcAgent3, pcSandbox2) != 1 {
		t.Error("migration changed organization kinds or the agent sandbox reference")
	}

	// The marker table holds identities and nothing else: no profile column exists to hold an email or a name.
	columns := before.columnsOf("profile_pending")
	if want := []string{"marker", "subject_id", "subject_kind"}; !slices.Equal(columns, want) {
		t.Errorf("profile_pending columns = %v, want %v", columns, want)
	}

	before.must("UPDATE users SET name = 'Grace' WHERE id = ?", sqOwner)
	before.must("UPDATE agents SET name = 'renamed' WHERE id IN (?, ?)", grantAgent, pcAgent3)
	before.must("UPDATE orgs SET name = 'renamed' WHERE id IN (?, ?)", sqOrg, pcSandbox)
	before.wantMarked("changes after the migration", user(sqOwner), agent(grantAgent), agent(pcAgent3), org(sqOrg))
}

// columnsOf is the columns of a table, sorted.
func (d testDB) columnsOf(table string) []string {
	d.t.Helper()

	rows, err := d.db.QueryContext(d.t.Context(), "SELECT name FROM pragma_table_info(?) ORDER BY name", table)
	if err != nil {
		d.t.Fatal(err)
	}

	defer func() { _ = rows.Close() }()

	var out []string

	for rows.Next() {
		var name string

		err = rows.Scan(&name)
		if err != nil {
			d.t.Fatal(err)
		}

		out = append(out, name)
	}

	err = rows.Err()
	if err != nil {
		d.t.Fatal(err)
	}

	return out
}

// -- What the marks hold --

// Marks contain no profile data.
func TestMarksHoldNoProfileData(t *testing.T) {
	t.Parallel()

	d := pcSandboxWorld(t, now.Add(-time.Hour))
	d.must("UPDATE users SET name = 'Sensitive Name', email = 'secret@example.com', picture = 'sprite:private' WHERE id = ?", sqOwner)
	d.must("UPDATE agents SET name = 'Sensitive Agent', picture_id = ? WHERE id = ?", libPicture(1), grantAgent)
	d.must("UPDATE orgs SET name = 'Sensitive Org' WHERE id = ?", sqOrg)

	for _, secret := range []string{"Sensitive", "secret@example.com", "private", libTokenA, "member", "bot"} {
		if got := d.count("SELECT count(*) FROM profile_pending WHERE subject_id LIKE ? OR subject_kind LIKE ?",
			"%"+secret+"%", "%"+secret+"%"); got != 0 {
			t.Errorf("the marks hold %q", secret)
		}
	}

	if want := []string{"marker", "subject_id", "subject_kind"}; !slices.Equal(d.columnsOf("profile_pending"), want) {
		t.Errorf("profile_pending columns = %v, want %v", d.columnsOf("profile_pending"), want)
	}

	if got := d.count("SELECT count(*) FROM pragma_table_info('orgs') WHERE name = 'expiry_projected_at'"); got != 0 {
		t.Error("orgs has an expiry_projected_at column")
	}

	// No other table was created for the feature: no ledger, no snapshot log, no outbox.
	for _, gone := range []string{"profile_versions", "profile_changes"} {
		if got := d.count("SELECT count(*) FROM sqlite_master WHERE name = ?", gone); got != 0 {
			t.Errorf("table %s exists", gone)
		}
	}
}

// The mark triggers are flat: each writes only the marks, so none starts a cascade of its own for D1 to refuse, and
// the secret triggers that D1 limits are not more than before.
func TestMarkTriggersAreFlatAndWriteOnlyTheMarks(t *testing.T) {
	t.Parallel()

	d := openDB(t, "")

	if got := d.secretDeletingTriggers(); got != 4 {
		t.Errorf("%d triggers delete a secret, D1 allows four", got)
	}

	wantTriggers := map[string]string{
		"users_pending_insert": "users", "users_pending_update": "users", "users_pending_delete": "users",
		"agents_pending_insert": "agents", "agents_pending_update": "agents", "agents_pending_delete": "agents",
		"orgs_pending_insert": "orgs", "orgs_pending_update": "orgs", "orgs_pending_delete": "orgs",
	}

	if got := d.count("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE '%_pending_%'"); got != len(wantTriggers) {
		t.Errorf("%d mark triggers, want %d", got, len(wantTriggers))
	}

	for name, table := range wantTriggers {
		if got := d.count("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name = ? AND tbl_name = ?", name, table); got != 1 {
			t.Errorf("trigger %s on %s is missing", name, table)
		}
	}

	for _, other := range []string{"users", "agents", "orgs", "secrets", "pictures", "org_admins", "api_keys", "audit_events"} {
		query := "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE '%_pending_%' " +
			"AND (sql LIKE '%INSERT INTO " + other + " %' OR sql LIKE '%INSERT OR REPLACE INTO " + other + " %' " +
			"OR sql LIKE '%UPDATE " + other + " SET%' OR sql LIKE '%DELETE FROM " + other + " %')"
		if got := d.count(query); got != 0 {
			t.Errorf("%d mark triggers write to %s", got, other)
		}
	}

	// Nothing triggers on the marks themselves.
	if got := d.count("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'profile_pending'"); got != 0 {
		t.Errorf("%d triggers on profile_pending", got)
	}
}

// The ids and kinds the table accepts are the ones the schema's own subjects have, and one mark per subject is
// enforced by the table, not only by the triggers.
func TestMarkTableRefusesWhatIsNotASubject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		kind string
		id   string
	}{
		{"an unknown kind", "session", sqOwner},
		{"an empty id", store.SubjectUser, ""},
		{"a short id", store.SubjectUser, "abc"},
		{"an id with a forbidden character", store.SubjectUser, "01900000-0000-7000-8000-00000000000G"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d := openDB(t, "")

			err := d.try("INSERT INTO profile_pending (subject_kind, subject_id) VALUES (?, ?)", tt.kind, tt.id)
			if err == nil {
				t.Error("the table accepted it")
			}
		})
	}

	d := openDB(t, "")
	d.must("INSERT INTO profile_pending (subject_kind, subject_id) VALUES ('user', ?)", sqOwner)

	err := d.try("INSERT INTO profile_pending (subject_kind, subject_id) VALUES ('user', ?)", sqOwner)
	if err == nil {
		t.Error("the table holds two marks of one subject")
	}

	// A user and an organization may share an id: they are different subjects.
	d.must("INSERT INTO profile_pending (subject_kind, subject_id) VALUES ('org', ?)", sqOwner)
}

// Every statement of the feature reaches only the marks, and the sequence of AUTOINCREMENT is what makes a marker
// new: a sequence that survives clearing is why a recreated mark is above the one that was cleared.
func TestMarkerSequenceSurvivesClearingEveryMark(t *testing.T) {
	t.Parallel()

	d := pcWorld(t)
	d.must("UPDATE users SET name = 'x' WHERE id = ?", sqOwner)

	high := d.marks()[user(sqOwner)]

	d.acknowledgeAll()

	if d.count("SELECT count(*) FROM profile_pending") != 0 {
		t.Fatal("marks left")
	}

	d.must("UPDATE users SET name = 'y' WHERE id = ?", sqOwner)

	if got := d.marks()[user(sqOwner)]; got <= high {
		t.Errorf("a mark made after the table was emptied is %d, not above %d", got, high)
	}
}

// The migration contains no ledger or snapshot data.
func TestNoLedgerOrSnapshotRemainsInTheSchema(t *testing.T) {
	t.Parallel()

	text := strings.ToLower(readMigration(t, "0015_profile_changes.sql"))

	for _, forbidden := range []string{"profile_versions", "profile_changes (", "snapshot", "delivered_at", "json_object"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("migration 0015 still mentions %q", forbidden)
		}
	}
}

func TestMigration0016MarksSandboxesWithoutBackfill(t *testing.T) {
	t.Parallel()

	before := openDB(t, "0015_profile_changes.sql")
	before.seedWorld()
	before.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'sb', ?, ?, 1)",
		pcSandbox, sqOwner, farFuture.Unix())
	before.acknowledgeAll()
	sequence := before.sequence()

	before.apply("../../migrations/0016_sandbox_profile_changes.sql")

	before.wantMarked("migration 0016")
	if got := before.sequence(); got != sequence {
		t.Errorf("migration 0016 moved sequence from %d to %d", sequence, got)
	}

	cases := []struct {
		name  string
		write string
		args  []any
		want  []mark
	}{
		{
			name:  "sandbox create",
			write: "INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'new', ?, ?, 1)",
			args:  []any{pcSandbox2, sqOwner, farFuture.Unix()},
			want:  []mark{org(pcSandbox2)},
		},
		{
			name:  "sandbox rename",
			write: "UPDATE orgs SET name = 'renamed' WHERE id = ?",
			args:  []any{pcSandbox},
			want:  []mark{org(pcSandbox)},
		},
		{
			name:  "sandbox expiry update",
			write: "UPDATE orgs SET expires_at = expires_at + 60 WHERE id = ?",
			args:  []any{pcSandbox},
			want:  []mark{org(pcSandbox)},
		},
		{
			name:  "sandbox delete",
			write: "DELETE FROM orgs WHERE id = ?",
			args:  []any{pcSandbox2},
			want:  []mark{org(pcSandbox2)},
		},
	}

	for _, tc := range cases {
		before.must(tc.write, tc.args...)
		before.wantMarked(tc.name+" after 0016", tc.want...)
		before.acknowledgeAll()
	}
}

const (
	pcGrantID  = "01900000-0000-7000-8000-00000000e031"
	pcAccessID = "01900000-0000-7000-8000-00000000e032"
)

type cleanupStep struct {
	name        string
	at          time.Time
	limit       int
	wantDeleted int
	gone        []string
	kept        []string
	wantMarks   []mark
}

func seedExpiredCascade(d testDB) {
	d.must("INSERT INTO agent_labels (agent_id, label) VALUES (?, 'env')", pcAgent2)
	d.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'api_key', ?, ?, 1)",
		pcSecret, hashOf(11), farFuture.Unix())
	d.must("INSERT INTO api_keys (id, kind, user_id, agent_id, name, scope) VALUES (?, 'api_key', ?, ?, 'k', '[]')",
		pcSecret, sqOwner, pcAgent2)
	d.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'oauth_grant', ?, ?, 1)",
		pcGrantID, hashOf(12), farFuture.Unix())
	d.must("INSERT INTO oauth_grants_v4 (id, kind, user_id, held_by, agent_id, client_id, client_name, "+
		"redirect_uri, resource, scope, code_challenge, auth_time, granted_from) VALUES ("+
		"?, 'oauth_grant', ?, 'agent', ?, 'https://c.example', 'Client', 'https://c.example/cb', "+
		"'https://r.example', 'read', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, ?)",
		pcGrantID, sqOwner, pcAgent2, hashOf(13))
	d.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'oauth_access', ?, ?, 1)",
		pcAccessID, hashOf(14), farFuture.Unix())
	d.must("INSERT INTO oauth_access_tokens_v4 (id, kind, scope, grant_id, resource, exchanged) "+
		"VALUES (?, 'oauth_access', 'read', ?, 'https://r.example', 0)", pcAccessID, pcGrantID)
}

func checkExpiredCascadeGone(t *testing.T, d testDB, stepName string) {
	t.Helper()

	for _, q := range []struct {
		sql string
		arg any
	}{
		{"SELECT count(*) FROM org_admins WHERE org_id = ?", pcSandbox},
		{"SELECT count(*) FROM agents WHERE id = ?", pcAgent2},
		{"SELECT count(*) FROM agent_labels WHERE agent_id = ?", pcAgent2},
		{"SELECT count(*) FROM api_keys WHERE id = ?", pcSecret},
		{"SELECT count(*) FROM secrets WHERE id = ?", pcSecret},
		{"SELECT count(*) FROM oauth_grants_v4 WHERE id = ?", pcGrantID},
		{"SELECT count(*) FROM secrets WHERE id = ?", pcGrantID},
		{"SELECT count(*) FROM oauth_access_tokens_v4 WHERE id = ?", pcAccessID},
		{"SELECT count(*) FROM secrets WHERE id = ?", pcAccessID},
	} {
		if got := d.count(q.sql, q.arg); got != 0 {
			t.Errorf("%s: %s left %d rows", stepName, q.sql, got)
		}
	}
	if d.count("SELECT count(*) FROM agents WHERE id = ?", pcAgent3) != 1 {
		t.Errorf("%s: unexpired sandbox agent was deleted", stepName)
	}
}

func checkCleanupStep(t *testing.T, d testDB, withFullChild bool, st cleanupStep) {
	t.Helper()

	deleted, err := d.store().DeleteExpiredSandboxes(context.Background(), st.at, st.limit)
	if err != nil || deleted != st.wantDeleted {
		t.Fatalf("%s: DeleteExpiredSandboxes = %d, %v, want %d", st.name, deleted, err, st.wantDeleted)
	}

	for _, id := range st.gone {
		if d.count("SELECT count(*) FROM orgs WHERE id = ?", id) != 0 {
			t.Errorf("%s: org %s survived cleanup", st.name, id)
		}
	}
	for _, id := range st.kept {
		if d.count("SELECT count(*) FROM orgs WHERE id = ?", id) != 1 {
			t.Errorf("%s: org %s was deleted", st.name, id)
		}
	}
	if withFullChild && st.wantDeleted > 0 {
		checkExpiredCascadeGone(t, d, st.name)
	}

	d.wantMarked(st.name, st.wantMarks...)
	d.acknowledgeAll()
}

type expiredSandboxCase struct {
	name          string
	firstExpires  time.Time
	secondExpires time.Time
	withFullChild bool
	steps         []cleanupStep
}

func expiredSandboxCases() []expiredSandboxCase {
	return []expiredSandboxCase{
		{
			name:          "limit zero and sub-second cutoff with full cascade",
			firstExpires:  now,
			secondExpires: now.Add(time.Second),
			withFullChild: true,
			steps: []cleanupStep{
				{name: "limit 0", at: now, limit: 0, kept: []string{sqOrg, pcSandbox, pcSandbox2}},
				{
					name:        "sub-second now deletes expires_at <= now.Unix() only",
					at:          now.Add(999 * time.Millisecond),
					limit:       10,
					wantDeleted: 1,
					gone:        []string{pcSandbox},
					kept:        []string{sqOrg, pcSandbox2},
					wantMarks:   []mark{org(pcSandbox), agent(pcAgent2)},
				},
			},
		},
		{
			name:          "oldest first within limit",
			firstExpires:  now.Add(-10 * time.Second),
			secondExpires: now.Add(-5 * time.Second),
			steps: []cleanupStep{
				{
					name:        "first limited pass",
					at:          now,
					limit:       1,
					wantDeleted: 1,
					gone:        []string{pcSandbox},
					kept:        []string{sqOrg, pcSandbox2},
					wantMarks:   []mark{org(pcSandbox), agent(pcAgent2)},
				},
				{
					name:        "second limited pass",
					at:          now,
					limit:       1,
					wantDeleted: 1,
					gone:        []string{pcSandbox, pcSandbox2},
					kept:        []string{sqOrg},
					wantMarks:   []mark{org(pcSandbox2)},
				},
			},
		},
	}
}

func TestDeleteExpiredSandboxesSQLite(t *testing.T) {
	t.Parallel()

	for _, tc := range expiredSandboxCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := pcSandboxWorld(t, tc.firstExpires)
			d.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) "+
				"VALUES (?, 'sandbox', 'second', ?, ?, 1)", pcSandbox2, sqOwner, tc.secondExpires.Unix())
			if tc.withFullChild {
				d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id) "+
					"VALUES (?, ?, 'live-agent', '[]', 1, ?)", pcAgent3, sqOwner, pcSandbox2)
				seedExpiredCascade(d)
			}
			d.acknowledgeAll()

			for _, st := range tc.steps {
				checkCleanupStep(t, d, tc.withFullChild, st)
			}
		})
	}
}

func TestExpiredSandboxCleanupRollsBackOnFailure(t *testing.T) {
	t.Parallel()

	d := pcSandboxWorld(t, now)
	sequence := d.sequence()
	_, err := d.exec(context.Background(),
		store.Statement{
			Query: "DELETE FROM orgs WHERE id IN " +
				"(SELECT id FROM orgs WHERE kind = ?1 AND expires_at <= ?2 ORDER BY expires_at, id LIMIT ?3)",
			Args: []any{store.OrgKindSandbox, now.Unix(), int64(10)},
		},
		store.Statement{
			Query: "INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'a', '[]', 1)",
			Args:  []any{grantAgent, sqOwner},
		},
	)
	if err == nil {
		t.Fatal("the batch succeeded")
	}

	d.wantMarked("rolled-back expired sandbox cleanup")
	if got := d.sequence(); got != sequence {
		t.Errorf("sequence = %d, want %d", got, sequence)
	}
	if d.count("SELECT count(*) FROM orgs WHERE id = ?", pcSandbox) != 1 ||
		d.count("SELECT count(*) FROM agents WHERE id = ? AND sandbox_id = ?", pcAgent2, pcSandbox) != 1 {
		t.Error("expired sandbox or its agent did not survive rollback")
	}
}

// readMigration is the text of the named migration.
func readMigration(t *testing.T, name string) string {
	t.Helper()

	for _, path := range migrationPaths(t) {
		if strings.HasSuffix(path, "/"+name) {
			raw, err := os.ReadFile(path) //nolint:gosec // a migration of the repository
			if err != nil {
				t.Fatal(err)
			}

			return string(raw)
		}
	}

	t.Fatalf("no migration %s", name)

	return ""
}
