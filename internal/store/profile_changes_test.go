//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose; the case table is the test
package store_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file covers the profile pending operations over a fake platform port: the statements and their argument
// order, the decoding of every column, the mapping of each outcome and failure. What the SQL decides is in
// profile_changes_sqlite_test.go.

func TestProfilePendingCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeProfilePendingFailed, "profile_pending_failed"},
		{store.CodeProfilePendingRejected, "profile_pending_rejected"},
		{store.CodeProfileAckFailed, "profile_ack_failed"},
		{store.CodeProfileAckRejected, "profile_ack_rejected"},
		{store.SubjectUser, "user"}, {store.SubjectAgent, "agent"}, {store.SubjectOrg, "org"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("value %q, want %q", test.got, test.want)
		}
	}
}

const profileSyncDescription = "profile synchronization is temporarily unavailable"

func pendingRow(marker int64, kind, id string) []any { return row(marker, kind, id) }

func statementsOf(fake *fakeExec) []store.Statement { return fake.calls[0] }

func argsEqual(a, b []any) bool { return slices.Equal(a, b) }

func TestProfilePending(t *testing.T) {
	t.Parallel()

	good := pendingRow(7, "user", sqOwner)

	tests := []struct {
		name      string
		rows      [][]any
		want      store.PendingProfile
		wantFound bool
		wantErr   *wantErr
	}{
		{name: "none", rows: nil},
		{name: "one", rows: [][]any{good}, wantFound: true, want: store.PendingProfile{Marker: 7, Kind: "user", ID: sqOwner}},
		{name: "a text marker", rows: [][]any{with(good, 0, "7")}, wantErr: defectOf(store.CodeProfilePendingRejected)},
		{name: "a float marker", rows: [][]any{with(good, 0, 7.0)}, wantErr: defectOf(store.CodeProfilePendingRejected)},
		{name: "a null kind", rows: [][]any{with(good, 1, nil)}, wantErr: defectOf(store.CodeProfilePendingRejected)},
		{name: "a short row", rows: [][]any{good[:2]}, wantErr: defectOf(store.CodeProfilePendingRejected)},
		{name: "two rows", rows: [][]any{good, good}, wantErr: defectOf(store.CodeProfilePendingRejected)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().ProfilePending(context.Background(), "user", sqOwner)
			checkErr(t, err, test.wantErr)

			if test.wantErr == nil && (got != test.want || found != test.wantFound) {
				t.Errorf("pending = %+v, %v, want %+v, %v", got, found, test.want, test.wantFound)
			}

			if args := statementsOf(fake)[0].Args; !argsEqual(args, []any{"user", sqOwner}) {
				t.Errorf("args = %v, want the kind then the id", args)
			}
		})
	}
}

func TestProfilePendingFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeProfilePendingFailed, store.CodeProfilePendingRejected, profileSyncDescription,
		func(s *store.Store) error { return lastErr2(s.ProfilePending(context.Background(), "user", sqOwner)) })
}

func TestPendingProfiles(t *testing.T) {
	t.Parallel()

	good := pendingRow(7, "agent", sqOwner)

	tests := []struct {
		name    string
		rows    [][]any
		want    []store.PendingProfile
		wantErr *wantErr
	}{
		{name: "none", rows: nil, want: []store.PendingProfile{}},
		{name: "two", rows: [][]any{good, pendingRow(9, "org", sqOrg)}, want: []store.PendingProfile{
			{Marker: 7, Kind: "agent", ID: sqOwner}, {Marker: 9, Kind: "org", ID: sqOrg},
		}},
		{name: "a text id", rows: [][]any{with(good, 2, 1)}, wantErr: defectOf(store.CodeProfilePendingRejected)},
		{name: "a short row", rows: [][]any{good[:1]}, wantErr: defectOf(store.CodeProfilePendingRejected)},
		{name: "a long row", rows: [][]any{append(row(good...), int64(1))}, wantErr: defectOf(store.CodeProfilePendingRejected)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, err := fake.store().PendingProfiles(context.Background(), 41, 25)
			checkErr(t, err, test.wantErr)

			if test.wantErr == nil && !pendingEqual(got, test.want) {
				t.Errorf("pending = %+v, want %+v", got, test.want)
			}

			// The cursor and the limit are the arguments, in that order, and the order is the marker's.
			statement := statementsOf(fake)[0]
			if !argsEqual(statement.Args, []any{int64(41), int64(25)}) {
				t.Errorf("args = %v, want the cursor then the limit", statement.Args)
			}

			for _, fragment := range []string{"WHERE marker > ?1", "ORDER BY marker", "LIMIT ?2"} {
				if !strings.Contains(statement.Query, fragment) {
					t.Errorf("query %q lacks %q", statement.Query, fragment)
				}
			}
		})
	}
}

func pendingEqual(a, b []store.PendingProfile) bool { return slices.Equal(a, b) }

func TestPendingProfilesBoundsItsLimit(t *testing.T) {
	t.Parallel()

	tests := []struct{ limit, want int64 }{{10, 10}, {0, 0}, {-1, 0}, {1, 1}}

	for _, test := range tests {
		fake := newFake(returning())

		_, err := fake.store().PendingProfiles(context.Background(), 0, int(test.limit))
		checkErr(t, err, nil)

		if got := statementsOf(fake)[0].Args[1]; got != test.want {
			t.Errorf("limit %d bound as %v, want %d", test.limit, got, test.want)
		}
	}
}

func TestPendingProfilesFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeProfilePendingFailed, store.CodeProfilePendingRejected, profileSyncDescription,
		func(s *store.Store) error { return lastErr(s.PendingProfiles(context.Background(), 0, 1)) })
}

func TestAckProfile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		changes int64
		want    bool
		wantErr *wantErr
	}{
		{name: "cleared", changes: 1, want: true},
		{name: "replaced by a later change or already cleared", changes: 0, want: false},
		{name: "more than one row is a defect", changes: 2, wantErr: defectOf(store.CodeProfileAckRejected)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(outcome{results: []store.Result{{Changes: test.changes}}})

			got, err := fake.store().AckProfile(context.Background(), "agent", sqOwner, 12)
			checkErr(t, err, test.wantErr)

			if got != test.want {
				t.Errorf("cleared = %v, want %v", got, test.want)
			}

			statement := statementsOf(fake)[0]

			// kind, id, marker: in that order, and all three are in the condition, so only the exact mark goes.
			if !argsEqual(statement.Args, []any{"agent", sqOwner, int64(12)}) {
				t.Errorf("args = %v, want kind, id, marker", statement.Args)
			}

			for _, fragment := range []string{"DELETE FROM profile_pending", "subject_kind = ?1", "subject_id = ?2", "marker = ?3"} {
				if !strings.Contains(statement.Query, fragment) {
					t.Errorf("query %q lacks %q", statement.Query, fragment)
				}
			}
		})
	}
}

func TestAckProfileFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeProfileAckFailed, store.CodeProfileAckRejected, profileSyncDescription,
		func(s *store.Store) error { return lastErr(s.AckProfile(context.Background(), "user", sqOwner, 1)) })
}
