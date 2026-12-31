//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

const firstRunDescription = "first-run status is temporarily unavailable"

func TestFirstRunState(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		row  []any
		want store.FirstRunState
	}{
		{name: "an empty system", row: row(int64(0), int64(0), int64(0))},
		{name: "a first-run invitation waiting", row: row(int64(0), int64(1), int64(1)),
			want: store.FirstRunState{HasInvitations: true, HasFirstRunInvitation: true}},
		{name: "an invitation of another type and no account", row: row(int64(0), int64(1), int64(0)),
			want: store.FirstRunState{HasInvitations: true}},
		{name: "users and no invitation at all", row: row(int64(1), int64(0), int64(0)),
			want: store.FirstRunState{HasUsers: true}},
		{name: "users and an invitation of another type", row: row(int64(1), int64(1), int64(0)),
			want: store.FirstRunState{HasUsers: true, HasInvitations: true}},
		{name: "setup is over", row: row(int64(1), int64(1), int64(1)),
			want: store.FirstRunState{HasUsers: true, HasInvitations: true, HasFirstRunInvitation: true}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.row))

			got, err := fake.store().FirstRunState(context.Background())

			checkErr(t, err, nil)

			if got != test.want {
				t.Errorf("state = %+v, want %+v", got, test.want)
			}

			checkStatements(t, fake, wantStatement{
				fragments: []string{
					"SELECT EXISTS (SELECT 1 FROM users) AS has_users",
					"EXISTS (SELECT 1 FROM invitations) AS has_invitations",
					"EXISTS (SELECT 1 FROM invitations WHERE type = ?) AS has_first_run_invitation",
				},
				args: []any{store.InvitationFirstRun},
			})
		})
	}
}

func TestFirstRunStateDefects(t *testing.T) {
	t.Parallel()

	three := row(int64(0), int64(0), int64(0))

	tests := []struct {
		name string
		rows [][]any
	}{
		{name: "no row at all", rows: nil},
		{name: "two rows", rows: [][]any{three, three}},
		{name: "a count and not a boolean", rows: [][]any{row(int64(2), int64(0), int64(0))}},
		{name: "a float", rows: [][]any{row(float64(1), int64(0), int64(0))}},
		{name: "text", rows: [][]any{row(int64(0), "1", int64(0))}},
		{name: "NULL", rows: [][]any{row(nil, int64(0), int64(0))}},
		{name: "NULL in the last column", rows: [][]any{row(int64(0), int64(0), nil)}},
		{name: "a column too few", rows: [][]any{row(int64(0), int64(0))}},
		{name: "a column too many", rows: [][]any{row(int64(0), int64(0), int64(0), int64(0))}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := newFake(returning(test.rows...)).store().FirstRunState(context.Background())

			checkErr(t, err, defectOf(store.CodeFirstRunCheckRejected))

			if got != (store.FirstRunState{}) {
				t.Errorf("a defective row returned %+v", got)
			}
		})
	}
}

func TestFirstRunStateFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeFirstRunCheckFailed, store.CodeFirstRunCheckRejected, firstRunDescription,
		func(s *store.Store) error { return lastErr(s.FirstRunState(context.Background())) })
}

func TestFirstRunCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeFirstRunCheckFailed, "first_run_check_failed"},
		{store.CodeFirstRunCheckRejected, "first_run_check_rejected"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}

func newFirstRunInvitation(t *testing.T) store.NewFirstRunInvitation {
	t.Helper()

	return store.NewFirstRunInvitation{
		ID:        "01900000-0000-7000-8000-00000000f001",
		Token:     mustInvitationToken(t, 1),
		Label:     "First run: initial administrator",
		CreatedAt: now,
		ExpiresAt: farFuture,
	}
}

func TestCreateFirstRunInvitation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		changes []int64
		want    bool
	}{
		{name: "created on empty database", changes: []int64{1, 1}, want: true},
		{name: "skipped on non-empty database", changes: []int64{0, 0}, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			inv := newFirstRunInvitation(t)
			fake := newFake(resultsOf(
				store.Result{Changes: test.changes[0]},
				store.Result{Changes: test.changes[1]},
			))

			got, err := fake.store().CreateFirstRunInvitation(context.Background(), inv)

			checkErr(t, err, nil)

			if got != test.want {
				t.Errorf("created = %t, want %t", got, test.want)
			}

			checkBatch(t, fake,
				wantStatement{
					fragments: []string{
						"INSERT INTO secrets (id, kind, hash, expires_at, created_at) SELECT ?, ?, ?, ?, ?",
						"WHERE NOT EXISTS (SELECT 1 FROM users)",
						"AND NOT EXISTS (SELECT 1 FROM invitations)",
					},
					args: []any{inv.ID, store.KindInvitation, inv.Token.Hash(), inv.ExpiresAt.Unix(), inv.CreatedAt.Unix()},
				},
				wantStatement{
					fragments: []string{
						"INSERT INTO invitations (id, kind, type, label, num_invites, uses) SELECT ?, ?, ?, ?, 1, 0",
						"WHERE EXISTS (SELECT 1 FROM secrets WHERE id = ? AND kind = ?)",
						"AND NOT EXISTS (SELECT 1 FROM users)",
						"AND NOT EXISTS (SELECT 1 FROM invitations)",
					},
					args: []any{inv.ID, store.KindInvitation, store.InvitationFirstRun, inv.Label, inv.ID, store.KindInvitation},
				},
			)
		})
	}
}

func TestCreateFirstRunInvitationDefects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		changes []int64
	}{
		{name: "secret inserted without invitation", changes: []int64{1, 0}},
		{name: "invitation inserted without secret", changes: []int64{0, 1}},
		{name: "more than one row changed", changes: []int64{2, 2}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(resultsOf(
				store.Result{Changes: test.changes[0]},
				store.Result{Changes: test.changes[1]},
			))

			got, err := fake.store().CreateFirstRunInvitation(context.Background(), newFirstRunInvitation(t))

			checkErr(t, err, defectOf(store.CodeFirstRunCheckRejected))

			if got {
				t.Error("a defective change count reported created")
			}
		})
	}
}

func TestCreateFirstRunInvitationFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 2, store.CodeFirstRunCheckFailed, store.CodeFirstRunCheckRejected, firstRunDescription,
		func(s *store.Store) error {
			return lastErr(s.CreateFirstRunInvitation(context.Background(), newFirstRunInvitation(t)))
		})

	t.Run("hash collision returns ErrConflict", func(t *testing.T) {
		t.Parallel()

		fake := newFake(failing(store.ErrConflict))

		got, err := fake.store().CreateFirstRunInvitation(context.Background(), newFirstRunInvitation(t))
		if got || !errors.Is(err, store.ErrConflict) {
			t.Errorf("got (%t, %v), want (false, ErrConflict)", got, err)
		}
	})
}

//nolint:cyclop,funlen // end-to-end SQLite checks covering bootstrap, redemption and collision
func TestFirstRunInvitationSQLite(t *testing.T) {
	t.Parallel()

	const (
		invID1 = "01900000-0000-7000-8000-00000000f011"
		invID2 = "01900000-0000-7000-8000-00000000f012"
		userID = "01900000-0000-7000-8000-00000000f021"
		orgID  = "01900000-0000-7000-8000-00000000f031"
		credID = "01900000-0000-7000-8000-00000000f041"
	)

	t.Run("empty creates once, second skips, redeem creates admin and outbox markers", func(t *testing.T) {
		t.Parallel()

		db := openDB(t, "")
		tok := mustInvitationToken(t, 11)
		created, err := db.store().CreateFirstRunInvitation(t.Context(), store.NewFirstRunInvitation{
			ID: invID1, Token: tok, Label: "First run: initial administrator", CreatedAt: now, ExpiresAt: farFuture,
		})
		checkErr(t, err, nil)

		if !created {
			t.Fatal("first CreateFirstRunInvitation = false, want true")
		}

		again, err := db.store().CreateFirstRunInvitation(t.Context(), store.NewFirstRunInvitation{
			ID: invID2, Token: mustInvitationToken(t, 12), Label: "ignored", CreatedAt: now, ExpiresAt: farFuture,
		})
		checkErr(t, err, nil)

		if again {
			t.Fatal("second CreateFirstRunInvitation = true, want false")
		}

		if got := db.count("SELECT count(*) FROM invitations"); got != 1 {
			t.Fatalf("invitations = %d, want 1", got)
		}

		invType, found, err := db.store().RedeemableInvitationType(t.Context(), tok, now)
		checkErr(t, err, nil)

		if !found || invType != store.InvitationFirstRun {
			t.Fatalf("RedeemableInvitationType = (%q, %t), want (%q, true)", invType, found, store.InvitationFirstRun)
		}

		account := newAccount(t, func(a *store.NewAccount) {
			a.UserID, a.OrgID, a.CredentialRowID = userID, orgID, credID
			a.Role, a.Token, a.InvitationType = "admin", tok, store.InvitationFirstRun
			a.Audit = store.Audit{Type: store.EventAccountRegister}.ForUser(userID).Target(userID)
		})
		checkErr(t, db.store().CreateAccount(t.Context(), account), nil)

		userPending := "SELECT count(*) FROM profile_pending WHERE subject_kind = 'user' AND subject_id = ?"
		if got := db.count(userPending, userID); got != 1 {
			t.Errorf("user profile_pending = %d, want 1", got)
		}

		orgPending := "SELECT count(*) FROM profile_pending WHERE subject_kind = 'org' AND subject_id = ?"
		if got := db.count(orgPending, orgID); got != 1 {
			t.Errorf("org profile_pending = %d, want 1", got)
		}
	})

	t.Run("first_run invitation is redeemable like any other even after another user exists", func(t *testing.T) {
		t.Parallel()

		db := openDB(t, "")
		tok := mustInvitationToken(t, 13)
		db.must("INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'Existing', ?, ?)",
			"01900000-0000-7000-8000-00000000f091", "01900000-0000-7000-8000-00000000f092", now.Unix())
		db.must("INSERT INTO users (id, user_handle, role, org_id, created_at) VALUES (?, ?, 'member', ?, ?)",
			"01900000-0000-7000-8000-00000000f092", []byte{9, 9, 9}, "01900000-0000-7000-8000-00000000f091", now.Unix())
		db.must(insertInvitationSecret, invID1, tok.Hash(), farFuture.Unix(), now.Unix())
		db.must("INSERT INTO invitations (id, kind, type, label, num_invites) VALUES (?, 'invitation', ?, '', 1)",
			invID1, store.InvitationFirstRun)

		invType, found, err := db.store().RedeemableInvitationType(t.Context(), tok, now)
		checkErr(t, err, nil)

		if !found || invType != store.InvitationFirstRun {
			t.Fatalf("RedeemableInvitationType = (%q, %t), want (%q, true)", invType, found, store.InvitationFirstRun)
		}

		account := newAccount(t, func(a *store.NewAccount) {
			a.UserID, a.OrgID, a.CredentialRowID = userID, orgID, credID
			a.Role, a.Token, a.InvitationType = "admin", tok, store.InvitationFirstRun
			a.Audit = store.Audit{Type: store.EventAccountRegister}.ForUser(userID).Target(userID)
		})
		checkErr(t, db.store().CreateAccount(t.Context(), account), nil)

		if got := db.count("SELECT count(*) FROM users"); got != 2 {
			t.Errorf("users = %d, want 2", got)
		}
	})

	t.Run("secret hash collision returns ErrConflict without creating an invitation", func(t *testing.T) {
		t.Parallel()

		db := openDB(t, "")
		tok := mustInvitationToken(t, 14)
		db.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'session', ?, ?, ?)",
			invID2, tok.Hash(), farFuture.Unix(), now.Unix())

		created, err := db.store().CreateFirstRunInvitation(t.Context(), store.NewFirstRunInvitation{
			ID: invID1, Token: tok, Label: "First run: initial administrator", CreatedAt: now, ExpiresAt: farFuture,
		})
		if created || !errors.Is(err, store.ErrConflict) {
			t.Fatalf("got (%t, %v), want (false, ErrConflict)", created, err)
		}

		if got := db.count("SELECT count(*) FROM invitations"); got != 0 {
			t.Errorf("invitations = %d, want 0", got)
		}
	})
}
