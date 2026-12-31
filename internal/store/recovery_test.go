//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

const recoveryDescription = "account recovery is temporarily unavailable"

const (
	recoveryTarget = "01900000-0000-7000-8000-00000000c001"
	recoveryEmail  = "ada@example.test"
)

//nolint:gochecknoglobals // fixed events shared by the table tests
var (
	recoveryCreateEvent  = anEvent(store.EventRecoveryCreate)
	accountRecoverEvent  = anEvent(store.EventAccountRecover)
	recoveryUniqueError  = "D1_ERROR: SQLITE_CONSTRAINT_UNIQUE: UNIQUE constraint failed: secrets.hash"
	recoveryNotNullError = "D1_ERROR: NOT NULL constraint failed: recovery_tokens.target_user_id: " +
		"SQLITE_CONSTRAINT_NOTNULL"
	// recoveryCreatorError is the failure of a creator that is revoked or unknown.
	recoveryCreatorError = "D1_ERROR: NOT NULL constraint failed: recovery_tokens.kind: SQLITE_CONSTRAINT_NOTNULL"
)

func newRecovery(t *testing.T) store.NewRecovery {
	t.Helper()

	return store.NewRecovery{
		ID: invitationID, TokenHash: invHash(), TargetUserID: mustUserID(t, recoveryTarget),
		ExpiresAt: invExpiry(t, now.Unix()+3600, now), CreatedBy: "admin-1", CreatedAt: now,
		Audit: recoveryCreateEvent,
	}
}

func recoveryInvitationRow() []any {
	return with(with(invitationRow(), 1, store.InvitationRecovery), 11, recoveryTarget)
}

func TestCreateRecoveryInvitationStatements(t *testing.T) {
	t.Parallel()

	fake := newFake(readLast(4)(recoveryInvitationRow()))
	recovery := newRecovery(t)

	got, err := fake.store().CreateRecoveryInvitation(context.Background(), recovery)
	checkErr(t, err, nil)

	want := wantInvitation()
	want.Type, want.TargetUserID = store.InvitationRecovery, new(recoveryTarget)

	if !reflect.DeepEqual(got, want) {
		t.Errorf("invitation = %+v, want %+v", got, want)
	}

	checkBatch(t, fake,
		wantStatement{
			fragments: []string{
				"UPDATE secrets SET revoked_at = ?1 WHERE kind = ?2 AND revoked_at IS NULL " +
					"AND id IN (SELECT r.id FROM recovery_tokens r WHERE r.target_user_id = ?3 AND r.redeemed_at IS NULL)",
			},
			args: []any{now.Unix(), store.KindRecovery, recoveryTarget},
		},
		wantStatement{
			fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
			args:      []any{invitationID, store.KindRecovery, invHash(), now.Unix() + 3600, now.Unix()},
		},
		wantStatement{
			fragments: []string{
				"INSERT INTO recovery_tokens (id, kind, target_user_id, created_by)",
				"VALUES (?1, (SELECT ?2 FROM users c WHERE c.id = ?5 AND c.revoked_at IS NULL), " +
					"(SELECT t.id FROM users t WHERE t.id = ?3 AND t.revoked_at IS NULL AND t.role <> ?4), ?5)",
			},
			args: []any{invitationID, store.KindRecovery, recoveryTarget, store.ProtectedRole, "admin-1"},
		},
		wantStatement{
			fragments: []string{"INSERT INTO audit_events (id, at, type, user_id"},
			args:      eventArgs(recoveryCreateEvent, firstEventID, now),
		},
		wantStatement{
			fragments: []string{
				"FROM recovery_tokens r JOIN secrets s ON s.id = r.id AND s.kind = r.kind WHERE r.id = ?1",
			},
			args: []any{invitationID},
		},
	)

	if strings.Contains(squash(fake.calls[0][3].Query), "changes()") {
		t.Error("the create's event is conditional on a change count; it must be written whenever the insert applies")
	}
}

func TestCreateRecoveryInvitationRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		outcome     outcome
		unavailable bool
		revoked     bool
		defect      bool
	}{
		{name: "the target cannot be used",
			outcome: failing(store.Classify(dbError(recoveryNotNullError))), unavailable: true},
		{name: "the creator is revoked",
			outcome: failing(store.Classify(dbError(recoveryCreatorError))), revoked: true},
		{name: "another conflict is a defect, never the client's",
			outcome: failing(store.Classify(dbError(recoveryUniqueError))), defect: true},
		{name: "the row just written is missing", outcome: readLast(4)(), defect: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(test.outcome)

			got, err := fake.store().CreateRecoveryInvitation(context.Background(), newRecovery(t))

			if !reflect.DeepEqual(got, store.Invitation{}) {
				t.Errorf("a refused create returned %+v", got)
			}

			if errors.Is(err, store.ErrRecoveryTargetUnavailable) != test.unavailable {
				t.Errorf("error %v: is ErrRecoveryTargetUnavailable = %t, want %t", err, !test.unavailable,
					test.unavailable)
			}

			if errors.Is(err, store.ErrAccountRevoked) != test.revoked {
				t.Errorf("error %v: is ErrAccountRevoked = %t, want %t", err, !test.revoked, test.revoked)
			}

			if errors.Is(err, store.ErrConflict) {
				t.Errorf("error %v is a conflict; the feature must not see one", err)
			}

			if (test.unavailable || test.revoked) && !strings.Contains(err.Error(), "recovery_tokens.") {
				t.Errorf("error %v lost the database's text", err)
			}

			if test.defect {
				checkErr(t, err, defectOf(store.CodeRecoveryCreateRejected))
			}
		})
	}
}

// A conflict is a defect here, and the defect keeps the database's text but not the conflict sentinel.
func TestCreateRecoveryInvitationFailures(t *testing.T) {
	t.Parallel()

	for _, f := range defectConflicts(
		infraFailures(5, store.CodeRecoveryCreateFailed, store.CodeRecoveryCreateRejected, recoveryDescription),
		store.CodeRecoveryCreateRejected) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			_, err := fake.store().CreateRecoveryInvitation(context.Background(), newRecovery(t))
			checkErr(t, err, &f.want)

			if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrRecoveryTargetUnavailable) {
				t.Errorf("error %v is a conflict or a refusal", err)
			}
		})
	}
}

func TestCreateRecoveryInvitationDefectiveRow(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		row  []any
	}{
		{name: "target_user_id is an integer", row: with(recoveryInvitationRow(), 11, int64(1))},
		{name: "a column too few", row: recoveryInvitationRow()[:invitationColumns-1]},
		{name: "id is NULL", row: with(recoveryInvitationRow(), 0, nil)},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(readLast(4)(test.row))

			_, err := fake.store().CreateRecoveryInvitation(context.Background(), newRecovery(t))
			checkErr(t, err, defectOf(store.CodeRecoveryCreateRejected))
		})
	}
}

func recoveryAccountRow() []any { return row(recoveryTarget, []byte{7, 8}, "Ada") }

func TestFindRecoveryAccount(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rows [][]any
		want store.RecoveryAccount
		ok   bool
	}{
		{name: "redeemable", rows: [][]any{recoveryAccountRow()}, ok: true,
			want: store.RecoveryAccount{UserID: recoveryTarget, UserHandle: []byte{7, 8}, Name: "Ada"}},
		{name: "an account with no name", rows: [][]any{with(recoveryAccountRow(), 2, "")}, ok: true,
			want: store.RecoveryAccount{UserID: recoveryTarget, UserHandle: []byte{7, 8}, Name: ""}},
		{name: "not redeemable", rows: nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))
			token, email := mustInvitationToken(t, 4), mustEmail(t, recoveryEmail)

			got, ok, err := fake.store().FindRecoveryAccount(context.Background(), token, email, now)
			checkErr(t, err, nil)

			if ok != test.ok || !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %+v, %v; want %+v, %v", got, ok, test.want, test.ok)
			}

			checkStatements(t, fake, wantStatement{
				fragments: []string{
					"SELECT u.id AS id, u.user_handle AS user_handle, " +
						"u.name AS name " +
						"FROM secrets s JOIN recovery_tokens r ON r.id = s.id AND r.kind = s.kind " +
						"JOIN users u ON u.id = r.target_user_id " +
						"WHERE s.hash = ?1 AND s.kind = ?2 AND (s.revoked_at IS NULL OR s.revoked_at > ?3) " +
						"AND s.expires_at > ?3 AND r.redeemed_at IS NULL AND u.revoked_at IS NULL AND u.role <> ?4 " +
						"AND u.email = ?5",
				},
				args: []any{token.Hash(), store.KindRecovery, now.Unix(), store.ProtectedRole, recoveryEmail},
			})
		})
	}
}

func TestFindRecoveryAccountDefects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rows [][]any
	}{
		{name: "two rows", rows: [][]any{recoveryAccountRow(), recoveryAccountRow()}},
		{name: "id is NULL", rows: [][]any{with(recoveryAccountRow(), 0, nil)}},
		{name: "id is an integer", rows: [][]any{with(recoveryAccountRow(), 0, int64(1))}},
		{name: "handle is text", rows: [][]any{with(recoveryAccountRow(), 1, "handle")}},
		{name: "handle is NULL", rows: [][]any{with(recoveryAccountRow(), 1, nil)}},
		{name: "name is NULL", rows: [][]any{with(recoveryAccountRow(), 2, nil)}},
		{name: "name is a blob", rows: [][]any{with(recoveryAccountRow(), 2, []byte("Ada"))}},
		{name: "a column too few", rows: [][]any{recoveryAccountRow()[:2]}},
		{name: "a column too many", rows: [][]any{append(recoveryAccountRow(), "x")}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, ok, err := fake.store().FindRecoveryAccount(
				context.Background(), mustInvitationToken(t, 4), mustEmail(t, recoveryEmail), now)

			checkErr(t, err, defectOf(store.CodeRecoveryLookupRejected))

			if ok || !reflect.DeepEqual(got, store.RecoveryAccount{}) {
				t.Errorf("a defective row returned %+v, %v", got, ok)
			}
		})
	}
}

func TestFindRecoveryAccountFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeRecoveryLookupFailed, store.CodeRecoveryLookupRejected, recoveryDescription,
		func(s *store.Store) error {
			return lastErr2(s.FindRecoveryAccount(
				context.Background(), mustInvitationToken(t, 4), mustEmail(t, recoveryEmail), now))
		})
}

func newRecoveredPasskey(t *testing.T) store.NewRecoveredPasskey {
	t.Helper()

	return store.NewRecoveredPasskey{
		Token: mustInvitationToken(t, 4), Email: mustEmail(t, recoveryEmail), UserID: recoveryTarget,
		CredentialRowID: "recovered-row", CredentialID: []byte{6}, PublicKey: []byte{7}, Flags: 5,
		AAGUID: "aaguid", Transports: []string{"usb"}, At: now, Audit: accountRecoverEvent,
	}
}

func TestRecoverAccountStatements(t *testing.T) {
	t.Parallel()

	key := newRecoveredPasskey(t)
	fake := newFake(applied(4))

	checkErr(t, fake.store().RecoverAccount(context.Background(), key), nil)

	conditions := []any{key.Token.Hash(), store.KindRecovery, now.Unix(), store.ProtectedRole, recoveryEmail}

	checkBatch(t, fake,
		wantStatement{
			fragments: []string{
				"INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) " +
					"VALUES (?6, ?7, (SELECT u.id FROM secrets s JOIN recovery_tokens r ON r.id = s.id AND r.kind = s.kind " +
					"JOIN users u ON u.id = r.target_user_id WHERE s.hash = ?1 AND s.kind = ?2 " +
					"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3 " +
					"AND r.redeemed_at IS NULL AND u.revoked_at IS NULL AND u.role <> ?4 " +
					"AND u.email = ?5 AND u.id = ?8), ?9, ?10, ?11, ?3)",
			},
			args: append(slicesClone(conditions), "recovered-row", []byte{6}, recoveryTarget, []byte{7}, int64(5),
				`{"fmt":"none","aaguid":"aaguid","transports":["usb"]}`),
		},
		wantStatement{
			fragments: []string{"DELETE FROM credentials WHERE user_id = ?1 AND id <> ?2"},
			args:      []any{recoveryTarget, "recovered-row"},
		},
		wantStatement{
			fragments: []string{
				"UPDATE recovery_tokens SET redeemed_at = ?3 WHERE id = (SELECT r.id FROM secrets s",
				"AND u.id = ?6) AND redeemed_at IS NULL",
			},
			args: append(slicesClone(conditions), recoveryTarget),
		},
		wantStatement{
			fragments: []string{"INSERT INTO audit_events (id, at, type, user_id", secretSubselect, "WHERE changes() > 0"},
			args:      eventSecretArgs(accountRecoverEvent, firstEventID, now, store.KindRecovery, key.Token.Hash()),
		},
	)
}

func slicesClone(values []any) []any { return append([]any(nil), values...) }

func TestRecoverAccountFailures(t *testing.T) {
	t.Parallel()

	// A refused redeem is the feature's conflict, whichever constraint says so: nothing was changed.
	runFailures(t, 4, store.CodeRecoveryRedeemFailed, store.CodeRecoveryRedeemRejected, recoveryDescription,
		func(s *store.Store) error { return s.RecoverAccount(context.Background(), newRecoveredPasskey(t)) })
}

func TestRecoverAccountEncodingFailure(t *testing.T) {
	t.Parallel()

	fake := newFake()
	broken := store.NewWithMarshal(fake.exec, func(any) ([]byte, error) { return nil, dbError("encoding failed") })

	err := broken.RecoverAccount(context.Background(), newRecoveredPasskey(t))
	checkErr(t, err, defectOf(store.CodeRecoveryRedeemRejected))

	if len(fake.calls) != 0 {
		t.Errorf("exec called %d times, want none", len(fake.calls))
	}
}

func TestRecoveryCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeRecoveryCreateFailed, "recovery_create_failed"},
		{store.CodeRecoveryCreateRejected, "recovery_create_rejected"},
		{store.CodeRecoveryLookupFailed, "recovery_lookup_failed"},
		{store.CodeRecoveryLookupRejected, "recovery_lookup_rejected"},
		{store.CodeRecoveryRedeemFailed, "recovery_redeem_failed"},
		{store.CodeRecoveryRedeemRejected, "recovery_redeem_rejected"},
		{store.InvitationRecovery, "recovery"},
		{store.EventRecoveryCreate, "recovery.create"},
		{store.EventAccountRecover, "account.recover"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("got %q, want %q", test.got, test.want)
		}
	}
}
