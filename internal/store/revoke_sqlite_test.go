package store_test

import (
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file holds the fixtures the real-SQLite revocation tests share, and the check that a refused
// revocation takes nothing the account holds. Who may revoke whom is policy_matrix_test.go's.

const (
	rvInvitation = "01900000-0000-7000-8000-0000000b0001"
)

// rvAccount is the n-th account of the file.
func rvAccount(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-0000000b01%02d", n) }

// rvOrg is the n-th organization of the file.
func rvOrg(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-0000000b02%02d", n) }

// TestRevokeUserTakesEverythingTheAccountHoldsOrNothing: a refused revocation leaves the target's
// sessions and agents alone, whichever caller was refused.
func TestRevokeUserTakesEverythingTheAccountHoldsOrNothing(t *testing.T) {
	t.Parallel()

	for _, overrides := range []bool{false, true} {
		t.Run("override "+strconv.FormatBool(overrides), func(t *testing.T) {
			t.Parallel()

			// The only platform administrator is a member of an organization the actor looks after.
			db := openDB(t, "")
			pmWorldOf([3]pmTrait{{administers: true}, {platform: true}, {}}, [3]int{1, 1, 1}).write(db)

			db.must("INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) "+
				"VALUES (?, ?, ?, ?, 0, '{}', ?)", sqCredential, hashOf(61), rvAccount(2), hashOf(62), now.Unix())
			db.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'session', ?, ?, ?)",
				grantSession, hashOf(63), farFuture.Unix(), now.Unix())
			db.must("INSERT INTO sessions (id, kind, user_id, credential_id, granted_from) VALUES (?, 'session', ?, ?, ?)",
				grantSession, rvAccount(2), sqCredential, hashOf(64))
			db.must("INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'bot', '[]', ?)",
				grantAgent, rvAccount(2), now.Unix())

			actor := callerReaching(rvAccount(1), overrides)

			target := mustUserID(t, rvAccount(2))

			_, err := db.store().RevokeUser(t.Context(), target, actor, now, anEvent(store.EventUserRevoke))
			if !errors.Is(err, store.ErrLastAdmin) && !errors.Is(err, store.ErrPlatformAdminTarget) {
				t.Fatalf("RevokeUser = %v, want a refusal", err)
			}

			if got := db.count("SELECT count(*) FROM secrets WHERE id = ? AND revoked_at IS NOT NULL", grantSession); got != 0 {
				t.Errorf("the refused revocation revoked %d sessions", got)
			}

			if got := db.count("SELECT count(*) FROM agents WHERE id = ? AND revoked_at IS NOT NULL", grantAgent); got != 0 {
				t.Errorf("the refused revocation revoked %d agents", got)
			}
		})
	}
}

// TestRevokingAnAccountClearsItsAgentsPictures: the agents of a revoked account show no library picture, so the
// pictures they showed can be deleted, and the account's own is left as the account chose.
func TestRevokingAnAccountClearsItsAgentsPictures(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	pmWorldOf([3]pmTrait{{administers: true}, {}, {}}, [3]int{1, 1, 1}).write(db)

	db.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 1)",
		libPicture(1), rvAccount(2), libTokenA)
	db.must("INSERT INTO agents (id, user_id, name, scopes, created_at, picture_id) VALUES (?, ?, 'bot', '[]', ?, ?)",
		grantAgent, rvAccount(2), now.Unix(), libPicture(1))

	err := userRevoke(1, false)(t, db, now)
	if err != nil {
		t.Fatal(err)
	}

	if held := db.cells("SELECT picture_id FROM agents WHERE id = ?", grantAgent)[0]; held != nil {
		t.Errorf("the revoked account's agent holds picture_id %v", held)
	}

	_, err = db.store().DeletePicture(t.Context(), rvAccount(2), mustUserID(t, libPicture(1)), now,
		anEvent(store.EventPictureDelete))
	if err != nil {
		t.Errorf("deleting the picture an agent of a revoked account showed = %v, want it deleted", err)
	}
}

// repeatCase is one write run several times by TestAcceptedRepeatsRecordAgain. A write returns its error, and
// refused says whether the case expects every call to be refused.
type repeatCase struct {
	name    string
	event   string
	refused bool
	want    int
	write   func(t *testing.T, db testDB, at time.Time) error
}

// userRevoke is a revocation of the second account by the numbered caller, through RevokeUser or RevokeMember.
func userRevoke(caller int, byMember bool) func(*testing.T, testDB, time.Time) error {
	return userRevokeUnder(caller, byMember, "")
}

// userRevokeUnder is userRevoke whose event names the approval, when there is one.
func userRevokeUnder(caller int, byMember bool, approval string) func(*testing.T, testDB, time.Time) error {
	return func(t *testing.T, db testDB, at time.Time) error {
		t.Helper()

		id, by := mustUserID(t, rvAccount(2)), store.CallerFor(rvAccount(caller), store.OwnOrgs())
		event := anEvent(store.EventUserRevoke)

		if approval != "" {
			event = event.Approved(approval)
		}

		var err error
		if byMember {
			_, err = db.store().RevokeMember(t.Context(), id, by, at, event)
		} else {
			_, err = db.store().RevokeUser(t.Context(), id, by, at, event)
		}

		if err != nil {
			return fmt.Errorf("revoke: %w", err)
		}

		return nil
	}
}

// capSet sets the invitation's cap to five.
func capSet(t *testing.T, db testDB, at time.Time) error {
	t.Helper()

	return setCap(t, db, at, "")
}

// memberUpdateUnder makes the second account an administrator of its organization, as the first, who administers it.
func memberUpdateUnder(approval string) func(*testing.T, testDB, time.Time) error {
	return func(t *testing.T, db testDB, at time.Time) error {
		t.Helper()

		event := anEvent(store.EventMemberUpdate)
		if approval != "" {
			event = event.Approved(approval)
		}

		_, err := db.store().SetMemberAdmin(
			t.Context(), mustUserID(t, rvAccount(2)), true, store.CallerFor(rvAccount(1), store.OwnOrgs()), at, event)
		if err != nil {
			return fmt.Errorf("set member admin: %w", err)
		}

		return nil
	}
}

// sandboxDeleteUnder deletes a sandbox the first account administers.
func sandboxDeleteUnder(approval string) func(*testing.T, testDB, time.Time) error {
	return func(t *testing.T, db testDB, at time.Time) error {
		t.Helper()

		const sandbox = "01900000-0000-7000-8000-0000000b0299"

		db.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 's', ?, ?, ?)",
			sandbox, rvAccount(1), farFuture.Unix(), now.Unix())
		db.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)", sandbox, rvAccount(1), now.Unix())

		event := anEvent(store.EventOrgDelete)
		if approval != "" {
			event = event.Approved(approval)
		}

		_, err := db.store().DeleteSandbox(
			t.Context(), mustUserID(t, sandbox), store.CallerFor(rvAccount(1), store.OwnOrgs()), at, event)
		if err != nil {
			return fmt.Errorf("delete sandbox: %w", err)
		}

		return nil
	}
}

// capSetUnder is capSet whose event names the approval, when there is one.
func capSetUnder(approval string) func(*testing.T, testDB, time.Time) error {
	return func(t *testing.T, db testDB, at time.Time) error {
		t.Helper()

		return setCap(t, db, at, approval)
	}
}

func setCap(t *testing.T, db testDB, at time.Time, approval string) error {
	t.Helper()

	num, err := input.ParseNumInvites(5)
	if err != nil {
		t.Fatal(err)
	}

	event := anEvent(store.EventInvitationEdit)
	if approval != "" {
		event = event.Approved(approval)
	}

	_, _, err = db.store().UpdateNumInvites(t.Context(), mustIDOf(t, rvInvitation), num, at, event)
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}

	return nil
}

// TestAcceptedRepeatsRecordAgain pins what the audit log does with a repeated request the write accepts: an
// account revoked again keeps its earlier time but is recorded again, and so is an invitation cap set to the
// value it already has. A request the write refuses records nothing.
func TestAcceptedRepeatsRecordAgain(t *testing.T) {
	t.Parallel()

	tests := []repeatCase{
		{name: "an account revoked three times", event: store.EventUserRevoke, want: 3, write: userRevoke(1, false)},
		{name: "a member revoked three times", event: store.EventUserRevoke, want: 3, write: userRevoke(1, true)},
		{name: "a cap set to its value three times", event: store.EventInvitationEdit, want: 3, write: capSet},
		{name: "a caller who may not revoke", event: store.EventUserRevoke, refused: true, write: userRevoke(2, false)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			pmWorldOf([3]pmTrait{{administers: true}, {}, {}}, [3]int{1, 1, 1}).write(db)

			for i := range 3 {
				err := test.write(t, db, now.Add(time.Duration(i)*time.Second))
				if (err != nil) != test.refused {
					t.Fatalf("call %d: err = %v, refused = %t", i, err, test.refused)
				}
			}

			if got := len(db.events(test.event)); got != test.want {
				t.Errorf("%s events = %d, want %d", test.event, got, test.want)
			}
		})
	}
}

// revokeInvitationUnder is a revocation of the invitation whose event names the approval, when there is one.
func revokeInvitationUnder(approval string) func(*testing.T, testDB, time.Time) error {
	return func(t *testing.T, db testDB, at time.Time) error {
		t.Helper()

		event := anEvent(store.EventInvitationEnd)
		if approval != "" {
			event = event.Approved(approval)
		}

		_, err := db.store().RevokeInvitation(t.Context(), mustIDOf(t, rvInvitation), at, event)
		if err != nil {
			return fmt.Errorf("revoke invitation: %w", err)
		}

		return nil
	}
}

// TestAGatedChangeRecordsTheApprovalThatAuthorisedIt: the event of each change that needs an approval is stored with
// that approval's id in the audit log's own column, which refers to no row since the approval is deleted when it is
// used; a change that names none is stored with none.
func TestAGatedChangeRecordsTheApprovalThatAuthorisedIt(t *testing.T) {
	t.Parallel()

	const approval = "01900000-0000-7000-8000-00000000abcd"

	changes := []struct {
		name  string
		event string
		write func(approval string) func(*testing.T, testDB, time.Time) error
	}{
		{"revoking an account", store.EventUserRevoke, func(a string) func(*testing.T, testDB, time.Time) error {
			return userRevokeUnder(1, false, a)
		}},
		{"changing an invitation's cap", store.EventInvitationEdit, capSetUnder},
		{"changing who administers an organization", store.EventMemberUpdate, memberUpdateUnder},
		{"deleting a sandbox", store.EventOrgDelete, sandboxDeleteUnder},
		{"revoking an invitation", store.EventInvitationEnd, revokeInvitationUnder},
	}

	for _, change := range changes {
		for _, named := range []string{approval, ""} {
			t.Run(change.name+"/named "+named, func(t *testing.T) {
				t.Parallel()

				db := openDB(t, "")
				pmWorldOf([3]pmTrait{{administers: true}, {}, {}}, [3]int{1, 1, 1}).write(db)

				err := change.write(named)(t, db, now)
				if err != nil {
					t.Fatalf("the change failed: %v", err)
				}

				events := db.events(change.event)
				if len(events) != 1 || events[0].approval != named {
					t.Errorf("%s events = %+v, want one that names approval %q", change.event, events, named)
				}
			})
		}
	}
}
