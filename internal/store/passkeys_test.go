package store_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	enrollSessionID = "session"
	passkeyUserID   = "user"
)

const enrollmentDescription = "passkey enrollment is temporarily unavailable"

func TestPasskeyEnrollment(t *testing.T) {
	t.Parallel()

	handle, first, second := []byte{7}, []byte{8}, []byte{9}
	key := func(id []byte) []any { return row(handle, "Alice", "alice@example.test", id) }
	full := make([][]any, store.MaxAccountPasskeys)
	for i := range full {
		full[i] = key([]byte{byte(i + 1)})
	}

	tests := []struct {
		name    string
		rows    [][]any
		want    bool
		limited bool
	}{
		{name: "current account", rows: [][]any{key(first), key(second)}, want: true},
		{name: "missing recent proof"},
		{name: "account at cap", rows: full, limited: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := newFake(returning(tt.rows...))
			account, ok, err := fake.store().PasskeyEnrollment(t.Context(), passkeyUserID, enrollSessionID, now)
			if ok != tt.want || (tt.limited && !errors.Is(err, store.ErrPasskeyLimit)) || (!tt.limited && err != nil) {
				t.Fatalf("found = %v, err = %v", ok, err)
			}
			expected := store.EnrollmentAccount{}
			if tt.want {
				expected = store.EnrollmentAccount{UserHandle: handle, Name: "Alice", Email: "alice@example.test",
					CredentialIDs: [][]byte{first, second}}
			}
			if !reflect.DeepEqual(account, expected) {
				t.Fatalf("account = %+v, want %+v", account, expected)
			}
			checkBatch(t, fake, wantStatement{
				fragments: []string{"JOIN credentials proof ON proof.id = x.credential_id AND proof.user_id = u.id",
					"WHERE u.id = ?1 AND x.id = ?2 AND u.revoked_at IS NULL",
					"s.expires_at > ?3 AND (s.revoked_at IS NULL OR s.revoked_at > ?3)",
					"s.created_at > ?4 AND s.created_at <= ?3", "JOIN credentials c ON c.user_id = a.id ORDER BY c.id LIMIT ?5"},
				args: []any{passkeyUserID, enrollSessionID, now.Unix(), now.Add(-store.EnrollmentFreshness).Unix(),
					int64(store.MaxAccountPasskeys)},
			})
		})
	}
}

func TestPasskeyEnrollmentFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodePasskeyEnrollmentFailed, store.CodePasskeyEnrollmentRejected, enrollmentDescription,
		func(s *store.Store) error {
			return lastErr2(s.PasskeyEnrollment(context.Background(), passkeyUserID, enrollSessionID, now))
		})
}

func samplePasskey() store.NewAccountPasskey {
	return store.NewAccountPasskey{
		UserHandle: []byte{4}, ChallengeHash: hashOf(5), CredentialID: []byte{6}, PublicKey: []byte{7},
		CredentialRowID: "new-row", AAGUID: "aaguid", Flags: 5, Transports: []string{"internal"},
		Audit: passkeyAddEvent,
	}
}

// passkeyAddEvent is the event the enrollment tests give and expect back.
//
//nolint:gochecknoglobals // a fixed event shared by the table tests
var passkeyAddEvent = anEvent(store.EventPasskeyAdd)

func TestAddAccountPasskey(t *testing.T) {
	t.Parallel()

	key := samplePasskey()
	tests := []struct {
		name    string
		changes int64
		atCap   int64
		want    bool
		limited bool
		defect  bool
	}{
		{name: "added", changes: 1, want: true},
		{name: "filled last slot", changes: 1, atCap: 1, want: true},
		{name: "stale proof or handle mismatch"},
		{name: "full account", atCap: 1, limited: true},
		{name: "invalid change count", changes: 2, defect: true},
		{name: "malformed cap result", atCap: 2, defect: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := newFake(outcome{results: []store.Result{
				{Changes: tt.changes, Rows: nil}, {Changes: min(tt.changes, 1), Rows: nil},
				{Rows: [][]any{row(tt.atCap)}, Changes: 0},
			}, err: nil})
			ok, err := fake.store().AddAccountPasskey(t.Context(), passkeyUserID, enrollSessionID, key, now)
			switch {
			case tt.defect:
				checkErr(t, err, defectOf(store.CodePasskeyEnrollmentRejected))
			case tt.limited:
				if !errors.Is(err, store.ErrPasskeyLimit) {
					t.Fatalf("error = %v, want limit", err)
				}
			case err != nil:
				t.Fatal(err)
			}
			if ok != tt.want {
				t.Fatalf("added = %v, want %v", ok, tt.want)
			}
			args := []any{passkeyUserID, enrollSessionID, now.Unix(), now.Add(-store.EnrollmentFreshness).Unix(),
				key.UserHandle, int64(store.MaxAccountPasskeys), key.CredentialRowID, key.CredentialID, key.PublicKey,
				int64(key.Flags), `{"fmt":"none","aaguid":"aaguid","transports":["internal"]}`, key.ChallengeHash}
			checkBatch(t, fake,
				wantStatement{fragments: []string{"JOIN credentials proof ON proof.id = x.credential_id AND proof.user_id = u.id",
					"WHERE u.id = ?1 AND x.id = ?2 AND u.revoked_at IS NULL",
					"s.expires_at > ?3 AND (s.revoked_at IS NULL OR s.revoked_at > ?3)",
					"s.created_at > ?4 AND s.created_at <= ?3", "INSERT INTO credentials", "enrollment_challenge)",
					"WHERE a.user_handle = ?5 AND typeof(?12) = 'blob' AND length(?12) = 32",
					"(SELECT count(*) FROM credentials c WHERE c.user_id = a.id) < ?6"},
					args: args},
				wantEventIfChanged(passkeyAddEvent, now),
				wantStatement{fragments: []string{"WHERE a.user_handle = ?5",
					"(SELECT count(*) FROM credentials c WHERE c.user_id = a.id) >= ?6"}, args: args[:6]})
		})
	}
}

func TestAddAccountPasskeyFailures(t *testing.T) {
	t.Parallel()

	key := samplePasskey()
	runFailures(t, 3, store.CodePasskeyEnrollmentFailed, store.CodePasskeyEnrollmentRejected, enrollmentDescription,
		func(s *store.Store) error {
			return lastErr(s.AddAccountPasskey(context.Background(), passkeyUserID, enrollSessionID, key, now))
		})

	fake := newFake()
	broken := store.NewWithMarshal(fake.exec, func(any) ([]byte, error) { return nil, dbError("encoding failed") })
	_, err := broken.AddAccountPasskey(t.Context(), passkeyUserID, enrollSessionID, key, now)
	checkErr(t, err, defectOf(store.CodePasskeyEnrollmentRejected))
}
