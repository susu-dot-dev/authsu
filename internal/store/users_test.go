//nolint:goconst,prealloc // table-driven tests repeat case names and inputs, and append defect tables to their cases
package store_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	usersDescription = "users are temporarily unavailable"

	userAdminRole = "admin"

	userID1 = "01890000-0000-7000-8000-000000000001"
	userID2 = "01890000-0000-7000-8000-000000000002"
)

func mustUserID(tb testing.TB, raw string) input.ID {
	tb.Helper()

	id, err := input.ParseID(raw)
	if err != nil {
		tb.Fatalf("parse id %q: %v", raw, err)
	}

	return id
}

func userRowOf(id, role string, revokedAt any, createdAt int64) []any {
	return row(id, role, "inv-1", "Ada", "ada@example.com", "sprite:courier", revokedAt, createdAt)
}

func activeUserRow() []any { return userRowOf(userID1, userAdminRole, nil, 1_700_000_000) }

func revokedUserRow() []any { return userRowOf(userID2, "member", int64(1_700_000_050), 1_699_999_000) }

func userDefects() []struct {
	name string
	row  []any
} {
	return []struct {
		name string
		row  []any
	}{
		{name: "id is NULL", row: with(activeUserRow(), 0, nil)},
		{name: "id is an integer", row: with(activeUserRow(), 0, int64(1))},
		{name: "role is NULL", row: with(activeUserRow(), 1, nil)},
		{name: "role is a blob", row: with(activeUserRow(), 1, []byte("admin"))},
		{name: "invitation id is NULL", row: with(activeUserRow(), 2, nil)},
		{name: "name is NULL", row: with(activeUserRow(), 3, nil)},
		{name: "name is a blob", row: with(activeUserRow(), 3, []byte("Ada"))},
		{name: "email is NULL", row: with(activeUserRow(), 4, nil)},
		{name: "picture is NULL", row: with(activeUserRow(), 5, nil)},
		{name: "revoked_at is a float", row: with(activeUserRow(), 6, 1.7e9)},
		{name: "revoked_at is text", row: with(activeUserRow(), 6, "now")},
		{name: "created_at is NULL", row: with(activeUserRow(), 7, nil)},
		{name: "created_at is a float", row: with(activeUserRow(), 7, 1.7e9)},
		{name: "created_at is text", row: with(activeUserRow(), 7, "yesterday")},
		{name: "a column too few", row: activeUserRow()[:7]},
		{name: "a column too many", row: append(activeUserRow(), "extra")},
		{name: "an empty row", row: row()},
	}
}

// Numbered parameters may be used several times, so the parameters used must be exactly
// 1..len(args) with no unnumbered mark mixed in.
func checkNumberedStatements(t *testing.T, fake *fakeExec, want ...wantStatement) {
	t.Helper()

	if len(fake.calls) != 1 {
		t.Fatalf("exec called %d times, want exactly one batch", len(fake.calls))
	}

	got := fake.calls[0]
	if len(got) != len(want) {
		t.Fatalf("batch has %d statements, want %d", len(got), len(want))
	}

	for i, expected := range want {
		query := squash(got[i].Query)

		for _, fragment := range expected.fragments {
			if !strings.Contains(query, fragment) {
				t.Errorf("statement %d lacks %q:\n%s", i, fragment, query)
			}
		}

		if !reflect.DeepEqual(got[i].Args, expected.args) {
			t.Errorf("statement %d args = %#v, want %#v", i, got[i].Args, expected.args)
		}

		checkNumbering(t, i, query, len(got[i].Args))
	}
}

func checkNumbering(t *testing.T, at int, query string, args int) {
	t.Helper()

	numbered := regexp.MustCompile(`\?(\d+)`)
	used := map[int]bool{}

	for _, match := range numbered.FindAllStringSubmatch(query, -1) {
		number, err := strconv.Atoi(match[1])
		if err != nil {
			t.Fatalf("statement %d: parameter %q: %v", at, match[0], err)
		}

		used[number] = true
	}

	if strings.Count(query, "?") != len(numbered.FindAllString(query, -1)) {
		t.Errorf("statement %d mixes unnumbered and numbered parameters:\n%s", at, query)
	}

	for number := 1; number <= args; number++ {
		if !used[number] {
			t.Errorf("statement %d never uses ?%d:\n%s", at, number, query)
		}
	}

	if len(used) != args {
		t.Errorf("statement %d uses %d distinct parameters for %d args:\n%s", at, len(used), args, query)
	}
}

// shownUserPictureFragment is the picture a reader shows, written out: see shownAgentPictureFragment.
const shownUserPictureFragment = "COALESCE((SELECT 'upload:' || sp.token FROM pictures sp " +
	"WHERE sp.id = users.picture_id), users.picture)"

// shownColleaguePictureFragment is shownUserPictureFragment read through the alias u.
const shownColleaguePictureFragment = "COALESCE((SELECT 'upload:' || sp.token FROM pictures sp " +
	"WHERE sp.id = u.picture_id), u.picture)"

const userColumns = "id, role, invitation_id, name, email, " + shownUserPictureFragment +
	" AS picture, revoked_at, created_at"

func listUsers(t *testing.T, s *store.Store, limit string) (store.UserPage, error) {
	t.Helper()

	page, err := s.ListUsers(context.Background(), orgCursorOf(t), orgLimitOf(t, limit))
	if err != nil {
		return store.UserPage{}, fmt.Errorf("list users: %w", err)
	}

	return page, nil
}

func TestListUsersDecoding(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_050)

	active := store.User{
		ID: userID1, Role: userAdminRole, InvitationID: "inv-1",
		Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier",
		RevokedAt: nil, CreatedAt: 1_700_000_000,
	}
	revoked := store.User{
		ID: userID2, Role: "member", InvitationID: "inv-1",
		Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier",
		RevokedAt: &revokedAt, CreatedAt: 1_699_999_000,
	}

	tests := []struct {
		name  string
		limit string
		rows  [][]any
		want  store.UserPage
	}{
		{name: "no accounts is an empty page, not nil", limit: "2", rows: nil, want: store.UserPage{Users: []store.User{}}},
		{name: "an active account", limit: "2", rows: [][]any{activeUserRow()},
			want: store.UserPage{Users: []store.User{active}}},
		{name: "a revoked account", limit: "2", rows: [][]any{revokedUserRow()},
			want: store.UserPage{Users: []store.User{revoked}}},
		{name: "the order is the database's", limit: "2", rows: [][]any{revokedUserRow(), activeUserRow()},
			want: store.UserPage{Users: []store.User{revoked, active}}},
		{name: "one more than the limit has a next page, which is the last row kept", limit: "1",
			rows: [][]any{revokedUserRow(), activeUserRow()},
			want: store.UserPage{Users: []store.User{revoked}, Next: userID2}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, err := listUsers(t, fake.store(), test.limit)

			checkErr(t, err, nil)

			if got.Users == nil || !reflect.DeepEqual(got, test.want) {
				t.Errorf("page = %#v, want %#v", got, test.want)
			}
		})
	}
}

// A broken row fails the whole page; nothing partial is returned.
func TestListUsersDefects(t *testing.T) {
	t.Parallel()

	for _, defect := range userDefects() {
		t.Run(defect.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(activeUserRow(), defect.row))

			got, err := listUsers(t, fake.store(), "5")

			checkErr(t, err, defectOf(store.CodeUserListRejected))

			if got.Users != nil || got.Next != "" {
				t.Errorf("a defective page returned %#v", got)
			}
		})
	}

	t.Run("more rows than were asked for", func(t *testing.T) {
		t.Parallel()

		fake := newFake(returning(activeUserRow(), revokedUserRow(), activeUserRow()))

		got, err := listUsers(t, fake.store(), "1")

		checkErr(t, err, defectOf(store.CodeUserListRejected))

		if got.Users != nil || got.Next != "" {
			t.Errorf("a defective page returned %#v", got)
		}
	})
}

func TestListUsersStatement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		limit  string
		cursor []string
		before string
		wanted int64
	}{
		{name: "the first page", limit: "2", before: "g", wanted: 3},
		{name: "after a cursor", limit: "1", cursor: []string{userID1}, before: userID1, wanted: 2},
		{name: "the default limit", limit: "", before: "g", wanted: input.DefaultPageLimit + 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning())

			limit := []string{}
			if test.limit != "" {
				limit = []string{test.limit}
			}

			_, err := fake.store().ListUsers(
				context.Background(), orgCursorOf(t, test.cursor...), orgLimitOf(t, limit...))
			checkErr(t, err, nil)

			checkStatements(t, fake, wantStatement{
				fragments: []string{
					"SELECT " + userColumns + " FROM users WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
				},
				args: []any{test.before, test.wanted},
			})

			query := squash(fake.calls[0][0].Query)
			if strings.Contains(query, "revoked_at IS") || strings.Contains(query, "user_handle") {
				t.Errorf("list is filtered or selects the user handle:\n%s", query)
			}
		})
	}
}

func TestListUsersFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeUserListFailed, store.CodeUserListRejected, usersDescription,
		func(s *store.Store) error { return lastErr(listUsers(t, s, "5")) })
}

func TestGetUserOutcomes(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_050)

	tests := []struct {
		name     string
		rows     [][]any
		want     store.User
		notFound bool
		defect   bool
	}{
		{name: "an active account", rows: [][]any{activeUserRow()},
			want: store.User{ID: userID1, Role: userAdminRole, InvitationID: "inv-1",
				Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier",
				RevokedAt: nil, CreatedAt: 1_700_000_000}},
		{name: "a revoked account is still found", rows: [][]any{revokedUserRow()},
			want: store.User{ID: userID2, Role: "member", InvitationID: "inv-1",
				Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier",
				RevokedAt: &revokedAt, CreatedAt: 1_699_999_000}},
		{name: "no such account", rows: nil, notFound: true},
		{name: "an empty result", rows: [][]any{}, notFound: true},
		{name: "two rows for one primary key", rows: [][]any{activeUserRow(), revokedUserRow()}, defect: true},
		{name: "a row that does not decode", rows: [][]any{row()}, defect: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, err := fake.store().GetUser(context.Background(), mustUserID(t, userID1))

			switch {
			case test.notFound:
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("error = %v, want ErrNotFound", err)
				}

				if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
					t.Errorf("not found %v is classified; the feature must decide that", err)
				}
			case test.defect:
				checkErr(t, err, defectOf(store.CodeUserLookupRejected))
			default:
				checkErr(t, err, nil)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("user = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestGetUserDefects(t *testing.T) {
	t.Parallel()

	for _, defect := range userDefects() {
		t.Run(defect.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(defect.row))

			got, err := fake.store().GetUser(context.Background(), mustUserID(t, userID1))

			checkErr(t, err, defectOf(store.CodeUserLookupRejected))

			if !reflect.DeepEqual(got, store.User{}) {
				t.Errorf("a defective row returned %#v", got)
			}
		})
	}
}

func TestGetUserStatement(t *testing.T) {
	t.Parallel()

	for _, id := range []string{userID1, userID2} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning())

			_, err := fake.store().GetUser(context.Background(), mustUserID(t, id))
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("error = %v, want ErrNotFound", err)
			}

			checkStatements(t, fake, wantStatement{
				fragments: []string{"SELECT " + userColumns + " FROM users WHERE id = ?"},
				args:      []any{id},
			})
		})
	}
}

func TestGetUserFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeUserLookupFailed, store.CodeUserLookupRejected, usersDescription,
		func(s *store.Store) error { return lastErr(s.GetUser(context.Background(), mustUserID(t, userID1))) })
}

// The statement requires the account not to be revoked, so a revoked account has no row.
func TestUserIdentity(t *testing.T) {
	t.Parallel()

	want := store.Identity{Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier"}

	t.Run("an account", func(t *testing.T) {
		t.Parallel()

		fake := newFake(returning(row(want.Name, want.Email, want.Picture)))

		got, found, err := fake.store().UserIdentity(context.Background(), userID1)
		if err != nil || !found || got != want {
			t.Errorf("got %+v, %v, %v; want %+v", got, found, err, want)
		}

		checkStatements(t, fake, wantStatement{
			fragments: []string{"SELECT name, email, " + shownUserPictureFragment +
				" AS picture FROM users WHERE id = ? AND revoked_at IS NULL"},
			args: []any{userID1},
		})
	})

	t.Run("no row is no account", func(t *testing.T) {
		t.Parallel()

		got, found, err := newFake(returning()).store().UserIdentity(context.Background(), userID1)
		if err != nil || found || got != (store.Identity{}) {
			t.Errorf("got %+v, %v, %v; want empty, not found, no error", got, found, err)
		}
	})

	for name, rows := range defectResults(row(want.Name, want.Email, want.Picture), "text", "text", "text") {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, found, err := newFake(returning(rows...)).store().UserIdentity(context.Background(), userID1)

			checkErr(t, err, defectOf(store.CodeUserLookupRejected))

			if found || got != (store.Identity{}) {
				t.Errorf("a defective row returned %+v, %v", got, found)
			}
		})
	}
}

func TestUserIdentityFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeUserLookupFailed, store.CodeUserLookupRejected, usersDescription,
		func(s *store.Store) error { return lastErr2(s.UserIdentity(context.Background(), userID1)) })
}

func memberUser(revokedAt *int64) store.User {
	return store.User{ID: userID2, Role: "member", InvitationID: "inv-1",
		Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier",
		RevokedAt: revokedAt, CreatedAt: 1_699_999_000}
}

func standingOf(id string, revoked any, platform, administers, may int64) []any {
	return append(memberRowOf(id, 0, revoked), platform, administers, may)
}

// userRevokeEvent is the event the revoke tests give and expect back.
//
//nolint:gochecknoglobals // a fixed event shared by the table tests
var userRevokeEvent = anEvent(store.EventUserRevoke)

// revokeBatch is the seven results of a revoke: the standing, the secrets, the agents, the user, the event, the
// outbox mark and the caller's standing. The event's change count is that of the user write, at most one.
func revokeBatch(standing []any, rows ...[]any) outcome {
	results := map[int][][]any{3: rows}
	if standing != nil {
		results[0] = [][]any{standing}
	}

	out := batchOf(7, results)
	out.results[4].Changes = min(int64(len(rows)), 1)
	out.results[5].Changes = min(int64(len(rows)), 1)

	return out
}

func revokeStandingKinds() []string {
	return append(memberKinds(), "integer", "integer", "integer")
}

//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestRevokeUserOutcomes(t *testing.T) {
	t.Parallel()

	justNow := now.Unix()
	earlier := int64(1_700_000_050)

	revoking := func(id, caller string) func(*store.Store) (store.User, error) {
		return func(s *store.Store) (store.User, error) {
			return s.RevokeUser(
				context.Background(), mustUserID(t, id), store.CallerFor(caller, store.AnyOrg()), now, userRevokeEvent)
		}
	}

	runOpCases(t, []opCase[store.User]{
		{name: "this call revoked an account",
			out:  revokeBatch(standingOf(userID2, nil, 0, 1, 1), userRowOf(userID2, "member", justNow, 1_699_999_000)),
			want: memberUser(&justNow)},
		{name: "this call revoked an administrator who is not the last",
			out: revokeBatch(standingOf(userID2, nil, 1, 1, 1), userRowOf(userID2, userAdminRole, justNow, 1_700_000_000)),
			want: store.User{ID: userID2, Role: userAdminRole, InvitationID: "inv-1",
				Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier",
				RevokedAt: &justNow, CreatedAt: 1_700_000_000}},
		{name: "already revoked keeps the earlier time",
			out:  revokeBatch(standingOf(userID2, earlier, 0, 1, 1), revokedUserRow()),
			want: memberUser(&earlier)},
		{name: "no such account, or one the caller may not see", out: revokeBatch(nil), err: store.ErrNotFound},
		{name: "no such account, and the caller is not revoked", out: callerIs(0, revokeBatch(nil)),
			err: store.ErrNotFound},
		{name: "the caller may not see the account because they are revoked", out: callerIs(1, revokeBatch(nil)),
			err: store.ErrAccountRevoked},
		{name: "a revoked caller's standing is not read when the account was seen",
			out: callerIs(1, revokeBatch(standingOf(userID2, nil, 0, 0, 0))), err: store.ErrNotAdmin},
		{name: "a caller who does not administer the organization",
			out: revokeBatch(standingOf(userID2, nil, 0, 0, 0)), err: store.ErrNotAdmin},
		{name: "a member of the organization who does not administer it",
			out: revokeBatch(standingOf(userID2, earlier, 0, 0, 0)), err: store.ErrNotAdmin},
		{name: "an organization administrator and a platform administrator",
			out: revokeBatch(standingOf(userID2, nil, 1, 1, 0)), err: store.ErrPlatformAdminTarget},
		{name: "an organization administrator and a revoked platform administrator",
			out: revokeBatch(standingOf(userID2, earlier, 1, 1, 0)), err: store.ErrPlatformAdminTarget},
		{name: "the last active platform administrator",
			out: revokeBatch(standingOf(userID2, nil, 1, 1, 1)), err: store.ErrLastAdmin},
		{name: "nothing matched for a caller who may revoke an ordinary account",
			out: revokeBatch(standingOf(userID2, nil, 0, 1, 1)), defect: true},
		{name: "nothing matched for an organization administrator who may not, and not for a reason",
			out: revokeBatch(standingOf(userID2, nil, 0, 1, 0)), defect: true},
		{name: "two rows for one primary key", out: revokeBatch(standingOf(userID2, nil, 0, 1, 1),
			revokedUserRow(), revokedUserRow()), defect: true},
		{name: "a row returned without a standing", out: revokeBatch(nil, revokedUserRow()), err: store.ErrNotFound},
	}, store.CodeUserRevokeRejected, revoking(userID2, userID1))

	runOpCases(t, []opCase[store.User]{
		{name: "an organization administrator revoking themself",
			out: revokeBatch(standingOf(userID1, nil, 0, 1, 0)), err: store.ErrSelfRevoke},
		{name: "a platform administrator revoking themself, another remaining",
			out: revokeBatch(standingOf(userID1, nil, 1, 1, 1), userRowOf(userID1, userAdminRole, justNow, 1)),
			want: store.User{ID: userID1, Role: userAdminRole, InvitationID: "inv-1",
				Name: "Ada", Email: "ada@example.com", Picture: "sprite:courier",
				RevokedAt: &justNow, CreatedAt: 1},
		},
		{name: "the sole platform administrator revoking themself",
			out: revokeBatch(standingOf(userID1, nil, 1, 1, 1)), err: store.ErrLastAdmin},
	}, store.CodeUserRevokeRejected, revoking(userID1, userID1))

	cases := []opCase[store.User]{}

	for name, rows := range defectResults(standingOf(userID2, nil, 0, 1, 1), revokeStandingKinds()...) {
		cases = append(cases, opCase[store.User]{name: "a defective standing: " + name,
			out: batchOf(7, map[int][][]any{0: rows, 3: {revokedUserRow()}}), defect: true})
	}

	for _, defect := range userDefects() {
		cases = append(cases, opCase[store.User]{name: "a defective account row: " + defect.name,
			out: revokeBatch(standingOf(userID2, nil, 0, 1, 1), defect.row), defect: true})
	}

	cases = append(cases, callerDefectCases[store.User](6)...)

	runOpCases(t, cases, store.CodeUserRevokeRejected, revoking(userID2, userID1))
}

//nolint:gochecknoglobals // fixed lists shared by the table tests
var (
	revokeMayFragment = "AND ((tu.role <> ?4 AND tu.id <> ?2) OR EXISTS (SELECT 1 FROM users pa " +
		"WHERE pa.id = ?2 AND pa.revoked_at IS NULL AND ?3 = 1 AND pa.role = ?4))"
	revokeRemainsFragment = "AND (tu.revoked_at IS NOT NULL OR tu.role <> ?4 OR EXISTS (SELECT 1 FROM users other " +
		"WHERE other.id <> tu.id AND other.role = ?4 AND other.revoked_at IS NULL))"
)

func revokeAllowedFragments() []string {
	return append(slices.Clone(targetAdministersFragments), revokeMayFragment, revokeRemainsFragment)
}

// The protected role is bound by the store and the override by the actor; neither is written in the SQL.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestRevokeUserStatements(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		id        string
		caller    string
		overrides bool
		at        int64
	}{
		{name: "an actor that overrides", id: userID2, caller: userID1, overrides: true, at: now.Unix()},
		{name: "another account and caller", id: userID1, caller: callerID, overrides: true, at: 1_700_000_999},
		{name: "an actor with no override", id: userID2, caller: userID1, overrides: false, at: now.Unix()},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(revokeBatch(standingOf(test.id, nil, 0, 1, 1), userRowOf(test.id, "member", test.at, 1)))

			_, err := fake.store().RevokeUser(
				context.Background(), mustUserID(t, test.id), callerReaching(test.caller, test.overrides),
				time.Unix(test.at, 0), userRevokeEvent)
			checkErr(t, err, nil)

			flag := int64(0)
			if test.overrides {
				flag = 1
			}

			actorArgs := []any{test.id, test.caller, flag, store.ProtectedRole}
			exists := "EXISTS (SELECT 1 FROM users tu WHERE tu.id = ?1 AND "

			checkNumberedStatements(t, fake,
				wantStatement{
					fragments: append([]string{

						"FROM users tu WHERE tu.id = ?1 AND",
						"tu.org_id AS org_id",
						"tu.role = ?4 AS platform_admin",
						"AS administers", "AS may_revoke",
					}, append(slices.Clone(targetSeesFragments), revokeMayFragment)...),
					args: actorArgs,
				},
				wantStatement{
					fragments: append([]string{

						"UPDATE secrets SET revoked_at = ?5",
						"WHERE id IN (SELECT id FROM sessions WHERE user_id = ?1 UNION ALL SELECT id FROM api_keys " +
							"WHERE user_id = ?1 UNION ALL SELECT id FROM oauth_grants_v4 WHERE user_id = ?1 " +
							"UNION ALL SELECT t.id FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id " +
							"WHERE g.user_id = ?1)",
						"AND (revoked_at IS NULL OR revoked_at > ?5)",
						exists,
					}, revokeAllowedFragments()...),
					args: append(slices.Clone(actorArgs), test.at),
				},
				wantStatement{
					fragments: append([]string{

						"UPDATE agents SET revoked_at = ?5, picture_id = NULL",
						"WHERE user_id = ?1 AND revoked_at IS NULL",
						exists,
					}, revokeAllowedFragments()...),
					args: append(slices.Clone(actorArgs), test.at),
				},
				wantStatement{
					fragments: append([]string{

						"UPDATE users AS tu SET revoked_at = COALESCE(tu.revoked_at, ?5) WHERE tu.id = ?1 AND",
						"RETURNING " + userColumns,
					}, revokeAllowedFragments()...),
					args: append(slices.Clone(actorArgs), test.at),
				},
				wantEventIfChanged(userRevokeEvent, time.Unix(test.at, 0)),
				wantMark(time.Unix(test.at, 0),
					[]string{store.SCIMUser, store.SCIMAgent, store.SCIMGroup, store.SCIMGroup},
					test.id, test.id, test.id, test.id),
				wantStatement{
					fragments: callerStandingStatement().fragments,
					args:      []any{test.caller},
				},
			)
		})
	}
}

// Neither the protected role nor the override is written into the SQL: each is bound, and only to a
// statement that uses it, so a statement cannot compare a role the caller never chose.
func TestRevokeUserGuardIsNotABareLiteral(t *testing.T) {
	t.Parallel()

	fake := newFake(revokeBatch(standingOf(userID2, nil, 0, 1, 1), revokedUserRow()))

	by := store.CallerFor(userID1, store.AnyOrg())

	_, err := fake.store().RevokeUser(context.Background(), mustUserID(t, userID2), by, now, userRevokeEvent)
	checkErr(t, err, nil)

	for i, statement := range fake.calls[0] {
		query := squash(statement.Query)

		// The event and the outbox mark carry their own values, not the guard's.
		if strings.HasPrefix(query, "INSERT INTO audit_events") || strings.HasPrefix(query, "INSERT INTO scim_sync") {
			continue
		}

		if strings.Contains(query, "'"+store.ProtectedRole+"'") {
			t.Errorf("statement %d writes the protected role into the SQL:\n%s", i, query)
		}

		if strings.Contains(query, "?4") != slices.Contains(statement.Args, any(store.ProtectedRole)) {
			t.Errorf("statement %d binds the protected role only if it uses it: args = %#v", i, statement.Args)
		}
	}
}

// A conflict is a defect here, never the bare ErrConflict the other operations hand to their
// feature: this write can violate no constraint a client could cause.
func TestRevokeUserFailures(t *testing.T) {
	t.Parallel()

	runDefectFailures(t, 7, store.CodeUserRevokeFailed, store.CodeUserRevokeRejected, usersDescription,
		func(s *store.Store) error {
			return lastErr(s.RevokeUser(
				context.Background(), mustUserID(t, userID1), store.CallerFor(userID1, store.AnyOrg()), now, userRevokeEvent))
		})
}

func TestUserCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeUserListFailed, "user_list_failed"},
		{store.CodeUserListRejected, "user_list_rejected"},
		{store.CodeUserLookupFailed, "user_lookup_failed"},
		{store.CodeUserLookupRejected, "user_lookup_rejected"},
		{store.CodeUserRevokeFailed, "user_revoke_failed"},
		{store.CodeUserRevokeRejected, "user_revoke_rejected"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}
