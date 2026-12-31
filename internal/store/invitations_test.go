//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const invitationID = "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b"

const invitationColumns = 12

func invID(tb testing.TB) input.ID {
	tb.Helper()

	id, err := input.ParseID(invitationID)
	if err != nil {
		tb.Fatalf("parse id %q: %v", invitationID, err)
	}

	return id
}

func invLabel(tb testing.TB, raw string) input.InvitationLabel {
	tb.Helper()

	label, err := input.ParseInvitationLabel(raw)
	if err != nil {
		tb.Fatalf("parse label %q: %v", raw, err)
	}

	return label
}

func invNum(tb testing.TB, raw int64) input.NumInvites {
	tb.Helper()

	num, err := input.ParseNumInvites(raw)
	if err != nil {
		tb.Fatalf("parse num_invites %d: %v", raw, err)
	}

	return num
}

func invExpiry(tb testing.TB, unix int64, at time.Time) input.Expiry {
	tb.Helper()

	expiry, err := input.ParseExpiry(unix, at)
	if err != nil {
		tb.Fatalf("parse expiry %d: %v", unix, err)
	}

	return expiry
}

func invitationRow() []any {
	return row(invitationID, "member", "workshop", int64(5), int64(2), int64(1_800_000_000),
		nil, "admin-1", int64(1_700_000_000), nil, nil, nil)
}

const namedOrgID = "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a99"

func named(role string) []any {
	return with(with(invitationRow(), 9, namedOrgID), 10, role)
}

func wantInvitation() store.Invitation {
	return store.Invitation{
		ID: invitationID, Type: "member", Label: "workshop", NumInvites: 5, Uses: 2,
		ExpiresAt: 1_800_000_000, RevokedAt: nil, CreatedBy: new("admin-1"),
		CreatedAt: 1_700_000_000,
	}
}

type invitationOp struct {
	name string

	shape func([]any) []any

	rejected string

	outcome func(rows ...[]any) outcome

	// Creating always returns the row it inserted, so for it no row is a defect.
	notFound bool

	call func(*store.Store) (store.Invitation, error)
}

func asIs(values []any) []any { return values }

// Events the invitation tests give and expect back.
//
//nolint:gochecknoglobals // fixed events shared by the table tests
var (
	invitationCreateEvent = anEvent(store.EventInvitationAdd)
	invitationEditEvent   = anEvent(store.EventInvitationEdit)
	invitationEndEvent    = anEvent(store.EventInvitationEnd)
)

// editedRows is the update's three results: the returned row, its event, and the fallback recovery read.
func editedRows(rows ...[]any) outcome {
	events := min(int64(len(rows)), 1)

	return outcome{results: []store.Result{
		{Changes: 0, Rows: rows}, {Changes: events, Rows: nil}, {Changes: 0, Rows: nil},
	}, err: nil}
}

func readLast(writes int) func(rows ...[]any) outcome {
	return func(rows ...[]any) outcome {
		results := make([]store.Result, writes+1)
		results[writes] = store.Result{Changes: 0, Rows: rows}

		return outcome{results: results, err: nil}
	}
}

func invitationOps(t *testing.T) []invitationOp {
	t.Helper()

	ctx := context.Background()
	id := invID(t)

	return []invitationOp{
		{name: "list", shape: asIs, rejected: store.CodeInvitationListRejected, notFound: false, outcome: returning,
			call: func(s *store.Store) (store.Invitation, error) {
				list, err := s.ListInvitations(ctx)
				if err != nil {
					return store.Invitation{}, fmt.Errorf("list: %w", err)
				}

				if len(list) == 0 {
					return store.Invitation{}, nil
				}

				return list[0], nil
			}},
		{name: "get", shape: asIs, rejected: store.CodeInvitationReadRejected, notFound: true, outcome: returning,
			call: func(s *store.Store) (store.Invitation, error) { return s.GetInvitation(ctx, id) }},
		{name: "create", shape: asIs, rejected: store.CodeInvitationCreateRejected, notFound: false,
			outcome: readLast(3),
			call:    func(s *store.Store) (store.Invitation, error) { return s.CreateInvitation(ctx, newInvitation(t)) }},
		{name: "update", shape: func(values []any) []any { return withVerdict(int64(1), values) },
			rejected: store.CodeInvitationUpdateRejected, notFound: true, outcome: editedRows,
			call: func(s *store.Store) (store.Invitation, error) {
				invitation, _, err := s.UpdateNumInvites(ctx, id, invNum(t, 5), now, invitationEditEvent)
				if err != nil {
					return store.Invitation{}, fmt.Errorf("update: %w", err)
				}

				return invitation, nil
			}},
		{name: "revoke", shape: asIs, rejected: store.CodeInvitationRevokeRejected, notFound: true,
			outcome: readLast(3),
			call: func(s *store.Store) (store.Invitation, error) {
				return s.RevokeInvitation(ctx, id, now, invitationEndEvent)
			}},
	}
}

func newInvitation(t *testing.T) store.NewInvitation {
	t.Helper()

	return store.NewInvitation{
		ID: invitationID, TokenHash: invHash(), Type: "member", Label: invLabel(t, "workshop"),
		NumInvites: invNum(t, 5), ExpiresAt: invExpiry(t, now.Unix()+3600, now), CreatedBy: "admin-1", CreatedAt: now,
		Audit: invitationCreateEvent,
	}
}

func invHash() []byte { return []byte("0123456789abcdef0123456789abcdef") }

//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestInvitationDecoding(t *testing.T) {
	t.Parallel()

	revoked := wantInvitation()
	revoked.RevokedAt = new(int64(1_700_000_050))

	bare := wantInvitation()
	bare.CreatedBy = nil

	extreme := wantInvitation()
	extreme.NumInvites, extreme.Uses, extreme.CreatedAt = 1<<53-1, 1<<53-1, 1<<53-1
	extreme.ExpiresAt = 1<<53 - 1
	extreme.CreatedBy = new("admin-1")

	namedMember := wantInvitation()
	namedMember.OrgID, namedMember.OrgRole = new(namedOrgID), new("member")

	namedAdmin := wantInvitation()
	namedAdmin.OrgID, namedAdmin.OrgRole = new(namedOrgID), new("admin")

	empty := wantInvitation()
	empty.Label, empty.Uses = "", 0

	multibyte := wantInvitation()
	multibyte.Label = "naïve ☕ Ωμέγα"

	recovery := wantInvitation()
	recovery.Type, recovery.TargetUserID = store.InvitationRecovery, new("user-1")

	tests := []struct {
		name string
		row  []any
		want store.Invitation
	}{
		{name: "a recovery names its account",
			row: with(with(invitationRow(), 1, store.InvitationRecovery), 11, "user-1"), want: recovery},
		{name: "every column set", row: invitationRow(), want: wantInvitation()},
		{name: "a revoked invitation", row: with(invitationRow(), 6, int64(1_700_000_050)), want: revoked},
		{name: "no creator (the first-run invitation)", row: with(invitationRow(), 7, nil), want: bare},
		{name: "empty label and no uses", row: with(with(invitationRow(), 2, ""), 4, int64(0)), want: empty},
		{name: "a multibyte label", row: with(invitationRow(), 2, "naïve ☕ Ωμέγα"), want: multibyte},
		{name: "integers at the largest value JavaScript holds exactly",
			row: row(invitationID, "member", "workshop", int64(1<<53-1), int64(1<<53-1), int64(1<<53-1),
				nil, "admin-1", int64(1<<53-1), nil, nil, nil),
			want: extreme},
		{name: "an invitation that names an organization, as a member", row: named("member"), want: namedMember},
		{name: "an invitation that names an organization, as an administrator", row: named("admin"), want: namedAdmin},
		{name: "the organization is shown whatever the invitation's state",
			row: with(named("admin"), 6, int64(1_700_000_050)),
			want: func() store.Invitation {
				v := namedAdmin
				v.RevokedAt = new(int64(1_700_000_050))

				return v
			}()},
	}

	for _, operation := range invitationOps(t) {
		for _, test := range tests {
			t.Run(operation.name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(operation.outcome(operation.shape(test.row)))

				got, err := operation.call(fake.store())

				checkErr(t, err, nil)

				if !reflect.DeepEqual(got, test.want) {
					t.Errorf("invitation = %+v, want %+v", got, test.want)
				}
			})
		}
	}
}

// A broken row is a defect, never a partial invitation an admin could act on.
func TestInvitationDefects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		row  []any
	}{
		{name: "id is NULL", row: with(invitationRow(), 0, nil)},
		{name: "id is an integer", row: with(invitationRow(), 0, int64(1))},
		{name: "id is a blob", row: with(invitationRow(), 0, []byte(invitationID))},
		{name: "type is NULL", row: with(invitationRow(), 1, nil)},
		{name: "label is NULL", row: with(invitationRow(), 2, nil)},
		{name: "label is a blob", row: with(invitationRow(), 2, []byte("x"))},
		{name: "num_invites is a float", row: with(invitationRow(), 3, 5.0)},
		{name: "num_invites is text", row: with(invitationRow(), 3, "5")},
		{name: "num_invites is NULL", row: with(invitationRow(), 3, nil)},
		{name: "uses is a float", row: with(invitationRow(), 4, 2.0)},
		{name: "uses is NULL", row: with(invitationRow(), 4, nil)},
		{name: "expires_at is a float", row: with(invitationRow(), 5, 1.8e9)},
		{name: "expires_at is text", row: with(invitationRow(), 5, "soon")},
		{name: "expires_at is NULL: every invitation expires", row: with(invitationRow(), 5, nil)},
		{name: "revoked_at is a float", row: with(invitationRow(), 6, 1.7e9)},
		{name: "revoked_at is text", row: with(invitationRow(), 6, "yes")},
		{name: "created_by is an integer", row: with(invitationRow(), 7, int64(1))},
		{name: "created_by is a blob", row: with(invitationRow(), 7, []byte("admin-1"))},
		{name: "created_at is a float", row: with(invitationRow(), 8, 1.7e9)},
		{name: "created_at is NULL", row: with(invitationRow(), 8, nil)},
		{name: "org_id is an integer", row: with(named("member"), 9, int64(1))},
		{name: "org_id is a blob", row: with(named("member"), 9, []byte(namedOrgID))},
		{name: "org_role is an integer", row: with(named("member"), 10, int64(1))},
		{name: "org_role is a blob", row: with(named("member"), 10, []byte("member"))},
		{name: "target_user_id is an integer", row: with(invitationRow(), 11, int64(1))},
		{name: "target_user_id is a blob", row: with(invitationRow(), 11, []byte("user-1"))},
		{name: "an organization with no role", row: with(named("member"), 10, nil)},
		{name: "a role with no organization", row: with(named("member"), 9, nil)},
		{name: "a column too few", row: invitationRow()[:invitationColumns-1]},
		{name: "a column too many", row: append(invitationRow(), "extra")},
		{name: "an empty row", row: row()},
	}

	for _, operation := range invitationOps(t) {
		for _, test := range tests {
			t.Run(operation.name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(operation.outcome(operation.shape(test.row)))

				got, err := operation.call(fake.store())

				checkErr(t, err, defectOf(operation.rejected))

				if !reflect.DeepEqual(got, store.Invitation{}) {
					t.Errorf("a defective row returned %+v", got)
				}
			})
		}
	}
}

func TestInvitationRowCounts(t *testing.T) {
	t.Parallel()

	for _, operation := range invitationOps(t) {
		if operation.name == "list" {
			continue
		}

		t.Run(operation.name+"/no row", func(t *testing.T) {
			t.Parallel()

			fake := newFake(operation.outcome())

			_, err := operation.call(fake.store())

			if operation.notFound {
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("error = %v, want ErrNotFound", err)
				}

				if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
					t.Errorf("not found %v is classified; the feature must decide that", err)
				}

				return
			}

			checkErr(t, err, defectOf(operation.rejected))

			if errors.Is(err, store.ErrNotFound) {
				t.Errorf("a create that returned no row reports not found: %v", err)
			}
		})

		t.Run(operation.name+"/two rows", func(t *testing.T) {
			t.Parallel()

			fake := newFake(operation.outcome(operation.shape(invitationRow()), operation.shape(invitationRow())))

			got, err := operation.call(fake.store())

			checkErr(t, err, defectOf(operation.rejected))

			if !reflect.DeepEqual(got, store.Invitation{}) {
				t.Errorf("two rows returned %+v", got)
			}
		})
	}
}

func TestListInvitations(t *testing.T) {
	t.Parallel()

	newer := with(with(invitationRow(), 0, "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2c"), 8, int64(1_700_000_100))
	older := with(invitationRow(), 6, int64(1_700_000_050))

	tests := []struct {
		name string
		rows [][]any
		ids  []string
	}{
		{name: "none", rows: nil, ids: []string{}},
		{name: "an empty result", rows: [][]any{}, ids: []string{}},
		{name: "one", rows: [][]any{invitationRow()}, ids: []string{invitationID}},
		{name: "the order of the database is kept",
			rows: [][]any{newer, older, invitationRow()},
			ids: []string{
				"0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2c", invitationID, invitationID,
			}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, err := fake.store().ListInvitations(context.Background())
			checkErr(t, err, nil)

			if got == nil {
				t.Fatal("list is nil, want a non-nil slice")
			}

			ids := make([]string, 0, len(got))
			for _, invitation := range got {
				ids = append(ids, invitation.ID)
			}

			if !reflect.DeepEqual(ids, test.ids) {
				t.Errorf("ids = %v, want %v", ids, test.ids)
			}

			if len(got) == 3 && got[1].RevokedAt == nil {
				t.Errorf("revoked invitation lost its revocation: %+v", got[1])
			}
		})
	}
}

// One bad row fails the whole list: a partial list would look complete.
func TestListInvitationsWithADefectiveRow(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(invitationRow(), with(invitationRow(), 3, "five"), invitationRow()))

	got, err := fake.store().ListInvitations(context.Background())

	checkErr(t, err, defectOf(store.CodeInvitationListRejected))

	if got != nil {
		t.Errorf("a defective list returned %+v", got)
	}
}

func withVerdict(verdict any, invitation []any) []any {
	return append([]any{verdict}, invitation...)
}

func TestUpdateNumInvitesOutcome(t *testing.T) {
	t.Parallel()

	wantRevoked := wantInvitation()
	wantRevoked.RevokedAt = new(int64(1_700_000_050))

	wantOverCap := wantInvitation()
	wantOverCap.Uses = 7

	wantUpdated := wantInvitation()
	wantUpdated.NumInvites = 9

	tests := []struct {
		name    string
		rows    [][]any
		want    store.Invitation
		applied bool
		missing bool
	}{
		{name: "applied", want: wantUpdated, applied: true,
			rows: [][]any{withVerdict(int64(1), with(invitationRow(), 3, int64(9)))}},
		{name: "not applied: revoked", want: wantRevoked,
			rows: [][]any{withVerdict(int64(0), with(invitationRow(), 6, int64(1_700_000_050)))}},
		{name: "not applied: below the accounts already created", want: wantOverCap,
			rows: [][]any{withVerdict(int64(0), with(invitationRow(), 4, int64(7)))}},
		{name: "no such invitation", rows: nil, missing: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(editedRows(test.rows...))

			got, applied, err := fake.store().UpdateNumInvites(
				context.Background(), invID(t), invNum(t, 9), now, invitationEditEvent)

			if test.missing {
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("error = %v, want ErrNotFound", err)
				}
			} else {
				checkErr(t, err, nil)
			}

			if applied != test.applied {
				t.Errorf("applied = %v, want %v", applied, test.applied)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("invitation = %+v, want %+v", got, test.want)
			}
		})
	}
}

// A refusal must not be read as an applied change or the other way around.
func TestUpdateNumInvitesVerdictDefects(t *testing.T) {
	t.Parallel()

	updated := with(invitationRow(), 3, int64(9))

	tests := []struct {
		name string
		rows [][]any
	}{
		{name: "verdict is NULL", rows: [][]any{withVerdict(nil, updated)}},
		{name: "verdict is a float", rows: [][]any{withVerdict(1.0, updated)}},
		{name: "verdict is text", rows: [][]any{withVerdict("1", updated)}},
		{name: "verdict is 2", rows: [][]any{withVerdict(int64(2), updated)}},
		{name: "verdict is -1", rows: [][]any{withVerdict(int64(-1), updated)}},
		{name: "the verdict alone", rows: [][]any{row(int64(1))}},
		{name: "no verdict column", rows: [][]any{updated}},
		{name: "two rows", rows: [][]any{withVerdict(int64(1), updated), withVerdict(int64(1), updated)}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(editedRows(test.rows...))

			got, applied, err := fake.store().UpdateNumInvites(
				context.Background(), invID(t), invNum(t, 9), now, invitationEditEvent)

			checkErr(t, err, defectOf(store.CodeInvitationUpdateRejected))

			if applied || !reflect.DeepEqual(got, store.Invitation{}) {
				t.Errorf("a defective result returned %+v, %v", got, applied)
			}
		})
	}
}

const invitationSelect = "SELECT i.id AS id, i.type AS type, i.label AS label, i.num_invites AS num_invites, " +
	"i.uses AS uses, s.expires_at AS expires_at, s.revoked_at AS revoked_at, i.created_by AS created_by, " +
	"s.created_at AS created_at, o.org_id AS org_id, o.role AS org_role, NULL AS target_user_id " +
	"FROM invitations i JOIN secrets s ON s.id = i.id AND s.kind = i.kind " +
	"LEFT JOIN invitation_orgs o ON o.invitation_id = i.id"

const recoverySelect = "SELECT r.id AS id, 'recovery' AS type, '' AS label, 1 AS num_invites, " +
	"(r.redeemed_at IS NOT NULL) AS uses, s.expires_at AS expires_at, s.revoked_at AS revoked_at, " +
	"r.created_by AS created_by, s.created_at AS created_at, NULL AS org_id, NULL AS org_role, " +
	"r.target_user_id AS target_user_id " +
	"FROM recovery_tokens r JOIN secrets s ON s.id = r.id AND s.kind = r.kind"

func TestListInvitationsStatement(t *testing.T) {
	t.Parallel()

	fake := newFake(returning())

	_, err := fake.store().ListInvitations(context.Background())
	checkErr(t, err, nil)

	checkStatements(t, fake, wantStatement{
		fragments: []string{invitationSelect, "UNION ALL " + recoverySelect, "ORDER BY created_at DESC, id DESC"},
		args:      nil,
	})

	if strings.Contains(squash(fake.calls[0][0].Query), "WHERE i.") {
		t.Error("the list filters invitations; revoked ones must be included")
	}
}

func TestGetInvitationStatement(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(invitationRow()))

	got, err := fake.store().GetInvitation(context.Background(), invID(t))
	checkErr(t, err, nil)

	if got.ID != invitationID {
		t.Errorf("id = %q, want %q", got.ID, invitationID)
	}

	checkStatements(t, fake, wantStatement{
		fragments: []string{invitationSelect + " WHERE i.id = ?1", "UNION ALL " + recoverySelect + " WHERE r.id = ?1"},
		args:      []any{invitationID},
	})
}

//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestCreateInvitationStatements(t *testing.T) {
	t.Parallel()

	manyRunes := strings.Repeat("é", input.MaxInvitationLabelRunes)
	expires := now.Unix() + 3600

	tests := []struct {
		name   string
		change func(*store.NewInvitation)
		secret []any
		inv    []any
	}{
		{name: "a typical invitation", change: func(*store.NewInvitation) {},
			secret: []any{invitationID, store.KindInvitation, invHash(), expires, now.Unix()},
			inv:    []any{invitationID, store.KindInvitation, "member", "admin-1", "workshop", int64(5), "admin-1"}},
		{name: "an empty label is an empty string and not NULL",
			change: func(n *store.NewInvitation) { n.Label = invLabel(t, "") },
			secret: []any{invitationID, store.KindInvitation, invHash(), expires, now.Unix()},
			inv:    []any{invitationID, store.KindInvitation, "member", "admin-1", "", int64(5), "admin-1"}},
		{name: "the longest label, multibyte",
			change: func(n *store.NewInvitation) { n.Label = invLabel(t, manyRunes) },
			secret: []any{invitationID, store.KindInvitation, invHash(), expires, now.Unix()},
			inv:    []any{invitationID, store.KindInvitation, "member", "admin-1", manyRunes, int64(5), "admin-1"}},
		{name: "the largest cap",
			change: func(n *store.NewInvitation) { n.NumInvites = invNum(t, input.MaxNumInvites) },
			secret: []any{invitationID, store.KindInvitation, invHash(), expires, now.Unix()},
			inv: []any{invitationID, store.KindInvitation, "member", "admin-1", "workshop", int64(input.MaxNumInvites),
				"admin-1"}},
		{name: "the smallest cap",
			change: func(n *store.NewInvitation) { n.NumInvites = invNum(t, 1) },
			secret: []any{invitationID, store.KindInvitation, invHash(), expires, now.Unix()},
			inv:    []any{invitationID, store.KindInvitation, "member", "admin-1", "workshop", int64(1), "admin-1"}},
		{name: "another type, creator, hash and expiry",
			change: func(n *store.NewInvitation) {
				n.Type, n.CreatedBy, n.TokenHash = "guest", "admin-2", hashOf(9)
				n.ExpiresAt = invExpiry(t, now.Add(input.ExpiryHorizon).Unix(), now)
			},
			secret: []any{invitationID, store.KindInvitation, hashOf(9), now.Add(input.ExpiryHorizon).Unix(), now.Unix()},
			inv:    []any{invitationID, store.KindInvitation, "guest", "admin-2", "workshop", int64(5), "admin-2"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(readLast(3)(invitationRow()))

			invitation := newInvitation(t)
			test.change(&invitation)

			_, err := fake.store().CreateInvitation(context.Background(), invitation)
			checkErr(t, err, nil)

			checkBatch(t, fake,
				wantStatement{
					fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
					args:      test.secret,
				},
				wantStatement{
					fragments: []string{"INSERT INTO invitations (id, kind, type, label, num_invites, created_by) " +
						"VALUES (?, ?, (SELECT ? FROM users u WHERE u.id = ? AND u.revoked_at IS NULL), ?, ?, ?)"},
					args: test.inv,
				},
				// The invitation row is the write that defines the create, so its event follows it.
				wantEvent(invitationCreateEvent, now),
				wantStatement{

					fragments: []string{invitationSelect + " WHERE i.id = ?1", "UNION ALL " + recoverySelect + " WHERE r.id = ?1"},
					args:      []any{invitationID},
				},
			)
		})
	}
}

// The response to a create is the database's view of the row, not the caller's copy.
func TestCreateInvitationReturnsTheStoredRow(t *testing.T) {
	t.Parallel()

	stored := row("stored-id", "stored-type", "stored label", int64(77), int64(0), int64(99), nil, nil, int64(42),
		"stored-org", "admin", "stored-user")
	want := store.Invitation{
		ID: "stored-id", Type: "stored-type", Label: "stored label", NumInvites: 77, Uses: 0,
		ExpiresAt: 99, RevokedAt: nil, CreatedBy: nil, CreatedAt: 42, OrgID: new("stored-org"), OrgRole: new("admin"),
		TargetUserID: new("stored-user"),
	}

	fake := newFake(readLast(3)(stored))

	got, err := fake.store().CreateInvitation(context.Background(), newInvitation(t))
	checkErr(t, err, nil)

	if !reflect.DeepEqual(got, want) {
		t.Errorf("invitation = %+v, want %+v", got, want)
	}
}

func newInvitationOrg(t *testing.T, role string) *store.NewInvitationOrg {
	t.Helper()

	orgID, err := input.ParseID(namedOrgID)
	if err != nil {
		t.Fatalf("parse org id: %v", err)
	}

	parsed, err := input.ParseOrgRole(role)
	if err != nil {
		t.Fatalf("parse org role %q: %v", role, err)
	}

	return &store.NewInvitationOrg{OrgID: orgID, Role: parsed}
}

// The organization is a subselect that must find a standard organization at the write.
func TestCreateInvitationWithAnOrgStatements(t *testing.T) {
	t.Parallel()

	for _, role := range input.OrgRoles() {
		t.Run(role, func(t *testing.T) {
			t.Parallel()

			fake := newFake(readLast(4)(named(role)))

			invitation := newInvitation(t)
			invitation.Org = newInvitationOrg(t, role)

			got, err := fake.store().CreateInvitation(context.Background(), invitation)
			checkErr(t, err, nil)

			if got.OrgID == nil || *got.OrgID != namedOrgID || got.OrgRole == nil || *got.OrgRole != role {
				t.Errorf("created %+v, want the organization %s as %s", got, namedOrgID, role)
			}

			checkBatch(t, fake,
				wantStatement{
					fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
					args:      []any{invitationID, store.KindInvitation, invHash(), now.Unix() + 3600, now.Unix()},
				},
				wantStatement{
					fragments: []string{"INSERT INTO invitations (id, kind, type, label, num_invites, created_by) " +
						"VALUES (?, ?, (SELECT ? FROM users u WHERE u.id = ? AND u.revoked_at IS NULL), ?, ?, ?)"},
					args: []any{invitationID, store.KindInvitation, "member", "admin-1", "workshop", int64(5), "admin-1"},
				},
				wantEvent(invitationCreateEvent, now),
				wantStatement{
					fragments: []string{
						"INSERT INTO invitation_orgs (invitation_id, org_id, role, created_at) VALUES (?, " +
							"(SELECT g.id FROM orgs g WHERE g.id = ? AND g.kind = ?), ?, ?)",
					},
					args: []any{invitationID, namedOrgID, store.OrgKindStandard, role, now.Unix()},
				},
				wantStatement{
					fragments: []string{invitationSelect + " WHERE i.id = ?1", "UNION ALL " + recoverySelect + " WHERE r.id = ?1"},
					args:      []any{invitationID},
				},
			)
		})
	}
}

func TestCreateInvitationWithoutAnOrgWritesNoOrg(t *testing.T) {
	t.Parallel()

	fake := newFake(readLast(3)(invitationRow()))

	_, err := fake.store().CreateInvitation(context.Background(), newInvitation(t))
	checkErr(t, err, nil)

	if len(fake.calls[0]) != 4 {
		t.Fatalf("batch has %d statements, want 4: the secret, the invitation, the event and the read", len(fake.calls[0]))
	}

	for _, statement := range fake.calls[0] {
		if strings.Contains(statement.Query, "INSERT INTO invitation_orgs") {
			t.Errorf("an organization was written without one: %s", statement.Query)
		}
	}
}

// Only the NOT NULL failure of the organization is ErrInvitationOrgUnavailable (without
// ErrConflict); every other constraint failure is a defect, since every value is generated.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestCreateInvitationWithAnOrgOutcomes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		err         string
		unavailable bool
	}{
		{name: "the organization is NULL", unavailable: true,
			err: "D1_ERROR: NOT NULL constraint failed: invitation_orgs.org_id: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the organization is NULL, as the host driver words it", unavailable: true,
			err: "constraint failed: NOT NULL constraint failed: invitation_orgs.org_id (1299)  SQLITE_CONSTRAINT_NOTNULL"},
		{name: "another NOT NULL column of the invitation's organization",
			err: "D1_ERROR: NOT NULL constraint failed: invitation_orgs.role: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "a NOT NULL column of the invitation",
			err: "D1_ERROR: NOT NULL constraint failed: invitations.created_by: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "a NOT NULL failure that names nothing",
			err: "D1_ERROR: NOT NULL constraint failed: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the invitation's organization's primary key",
			err: "D1_ERROR: UNIQUE constraint failed: invitation_orgs.invitation_id: SQLITE_CONSTRAINT_PRIMARYKEY"},
		{name: "the invitation's id",
			err: "D1_ERROR: UNIQUE constraint failed: invitations.id: SQLITE_CONSTRAINT_PRIMARYKEY"},
		{name: "the secret's hash", err: "D1_ERROR: UNIQUE constraint failed: secrets.hash: SQLITE_CONSTRAINT_UNIQUE"},
		{name: "a foreign key of the invitation's organization",
			err: "D1_ERROR: FOREIGN KEY constraint failed: SQLITE_CONSTRAINT_FOREIGNKEY"},
		{name: "a check of the invitation's organization",
			err: "D1_ERROR: CHECK constraint failed: role: SQLITE_CONSTRAINT_CHECK"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(failing(store.Classify(dbError(test.err))))

			invitation := newInvitation(t)
			invitation.Org = newInvitationOrg(t, "admin")

			got, err := fake.store().CreateInvitation(context.Background(), invitation)

			if !reflect.DeepEqual(got, store.Invitation{}) {
				t.Errorf("a refused create returned %+v", got)
			}

			if errors.Is(err, store.ErrConflict) {
				t.Errorf("error %v is a conflict; the feature must not see one", err)
			}

			if test.unavailable {
				if !errors.Is(err, store.ErrInvitationOrgUnavailable) {
					t.Fatalf("error = %v, want ErrInvitationOrgUnavailable", err)
				}

				if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
					t.Errorf("%v is classified; the feature must decide that", err)
				}

				if !strings.Contains(err.Error(), "invitation_orgs.org_id") {
					t.Errorf("error %v lost the database's text", err)
				}

				return
			}

			if errors.Is(err, store.ErrInvitationOrgUnavailable) {
				t.Errorf("error %v is reported as the organization being unavailable", err)
			}

			checkErr(t, err, defectOf(store.CodeInvitationCreateRejected))
		})
	}
}

// The NOT NULL failure of invitations.type is ErrAccountRevoked, and neither ErrConflict (the
// feature would take it for a client error) nor ErrInvitationOrgUnavailable.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestCreateInvitationCreatorOutcomes(t *testing.T) {
	t.Parallel()

	const (
		revoked     = "revoked"
		unavailable = "unavailable"
		defect      = "defect"
	)

	tests := []struct {
		name string
		err  string
		want string
	}{
		{name: "the type is NULL, as D1 words it", want: revoked,
			err: "D1_ERROR: NOT NULL constraint failed: invitations.type: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the type is NULL, as the host driver words it", want: revoked,
			err: "constraint failed: NOT NULL constraint failed: invitations.type (1299)  SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the type is NULL, with text before and after", want: revoked,
			err: "D1_ERROR: batch failed: NOT NULL constraint failed: invitations.type: SQLITE_CONSTRAINT_NOTNULL: more"},
		{name: "the organization is NULL", want: unavailable,
			err: "D1_ERROR: NOT NULL constraint failed: invitation_orgs.org_id: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the label is NULL", want: defect,
			err: "D1_ERROR: NOT NULL constraint failed: invitations.label: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the cap is NULL", want: defect,
			err: "D1_ERROR: NOT NULL constraint failed: invitations.num_invites: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the kind is NULL", want: defect,
			err: "D1_ERROR: NOT NULL constraint failed: invitations.kind: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the type of something else is NULL", want: defect,
			err: "D1_ERROR: NOT NULL constraint failed: agents.type: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "the type is not a NOT NULL failure at all", want: defect,
			err: "D1_ERROR: CHECK constraint failed: invitations.type: SQLITE_CONSTRAINT_CHECK"},
		{name: "a NOT NULL failure that names nothing", want: defect,
			err: "D1_ERROR: NOT NULL constraint failed: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "an unattributed constraint failure", want: defect, err: "D1_ERROR: SQLITE_CONSTRAINT: something newer"},
	}

	for _, named := range []bool{false, true} {
		for _, test := range tests {
			t.Run(fmt.Sprintf("%s, an organization named: %t", test.name, named), func(t *testing.T) {
				t.Parallel()

				fake := newFake(failing(store.Classify(dbError(test.err))))

				invitation := newInvitation(t)
				if named {
					invitation.Org = newInvitationOrg(t, "member")
				}

				got, err := fake.store().CreateInvitation(context.Background(), invitation)

				checkCreateRefusal(t, got, err, test.want == revoked, test.want == unavailable)

				switch test.want {
				case defect:
					checkErr(t, err, defectOf(store.CodeInvitationCreateRejected))
				case revoked:
					if !strings.Contains(err.Error(), "invitations.type") {
						t.Errorf("error %v lost the database's text", err)
					}
				}
			})
		}
	}
}

func checkCreateRefusal(t *testing.T, got store.Invitation, err error, revoked, unavailable bool) {
	t.Helper()

	if !reflect.DeepEqual(got, store.Invitation{}) {
		t.Errorf("a refused create returned %+v", got)
	}

	if errors.Is(err, store.ErrConflict) {
		t.Errorf("error %v is a conflict; the feature must not see one", err)
	}

	if _, isAPI := errors.AsType[*apierr.Error](err); isAPI == (revoked || unavailable) {
		t.Errorf("error %v: classified = %t, want %t (only a defect is)", err, isAPI, !revoked && !unavailable)
	}

	if got := errors.Is(err, store.ErrAccountRevoked); got != revoked {
		t.Errorf("error %v: is ErrAccountRevoked = %t, want %t", err, got, revoked)
	}

	if got := errors.Is(err, store.ErrInvitationOrgUnavailable); got != unavailable {
		t.Errorf("error %v: is ErrInvitationOrgUnavailable = %t, want %t", err, got, unavailable)
	}
}

func TestCreateInvitationWithAnOrgFailures(t *testing.T) {
	t.Parallel()

	for _, f := range infraFailures(5, store.CodeInvitationCreateFailed, store.CodeInvitationCreateRejected,
		invitationsDescription) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			invitation := newInvitation(t)
			invitation.Org = newInvitationOrg(t, "member")

			_, err := fake.store().CreateInvitation(context.Background(), invitation)

			if f.conflict {
				checkErr(t, err, defectOf(store.CodeInvitationCreateRejected))

				return
			}

			checkFailure(t, err, f)
		})
	}
}

func TestCreateInvitationWithAnOrgNeedsTheRowBack(t *testing.T) {
	t.Parallel()

	fake := newFake(readLast(4)())

	invitation := newInvitation(t)
	invitation.Org = newInvitationOrg(t, "member")

	_, err := fake.store().CreateInvitation(context.Background(), invitation)

	checkErr(t, err, defectOf(store.CodeInvitationCreateRejected))
}

// The cap is bound twice (?1 the value, ?2 compared with the count), and the verdict repeats
// the SET's conditions.
func TestUpdateNumInvitesStatement(t *testing.T) {
	t.Parallel()

	const notRevoked = "EXISTS (SELECT 1 FROM secrets s WHERE s.id = invitations.id " +
		"AND s.kind = invitations.kind AND (s.revoked_at IS NULL OR s.revoked_at > ?4))"

	for _, n := range []int64{1, 5, input.MaxNumInvites} {
		t.Run(strconv.FormatInt(n, 10), func(t *testing.T) {
			t.Parallel()

			fake := newFake(editedRows())

			_, _, err := fake.store().UpdateNumInvites(context.Background(), invID(t), invNum(t, n), now, invitationEditEvent)
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("error = %v, want ErrNotFound", err)
			}

			checkBatch(t, fake, wantStatement{
				fragments: []string{
					"UPDATE invitations SET num_invites = CASE " +
						"WHEN " + notRevoked + " " +
						"AND uses <= ?2 " +
						"THEN ?1 ELSE num_invites END WHERE id = ?3",
					"RETURNING (" + notRevoked + " " +
						"AND uses <= ?2) AS applied, " +
						"id, type, label, num_invites, uses, " +
						"(SELECT s.expires_at FROM secrets s WHERE s.id = invitations.id AND s.kind = invitations.kind) " +
						"AS expires_at, " +
						"(SELECT s.revoked_at FROM secrets s WHERE s.id = invitations.id AND s.kind = invitations.kind) " +
						"AS revoked_at, created_by, " +
						"(SELECT s.created_at FROM secrets s WHERE s.id = invitations.id AND s.kind = invitations.kind) " +
						"AS created_at, " +
						"(SELECT o.org_id FROM invitation_orgs o WHERE o.invitation_id = invitations.id) AS org_id, " +
						"(SELECT o.role FROM invitation_orgs o WHERE o.invitation_id = invitations.id) AS org_role, " +
						"NULL AS target_user_id",
				},
				args: []any{n, n, invitationID, now.Unix()},
			}, wantStatement{
				fragments: []string{
					"INSERT INTO audit_events (id, at, type, user_id", "WHERE changes() > 0",
					"EXISTS (SELECT 1 FROM invitations i JOIN secrets s ON s.id = i.id AND s.kind = i.kind " +
						"WHERE i.id = ?16 AND i.num_invites = ?17 " +
						"AND (s.revoked_at IS NULL OR s.revoked_at > ?18))",
				},
				args: append(eventArgs(invitationEditEvent, firstEventID, now), invitationID, n, now.Unix()),
			}, wantStatement{
				fragments: []string{recoverySelect + " WHERE r.id = ?1"},
				args:      []any{invitationID},
			})
		})
	}
}

// The secret is matched by id and the invitation/recovery kinds, so nothing else's secret is revoked.
func TestRevokeInvitationStatements(t *testing.T) {
	t.Parallel()

	fake := newFake(readLast(3)())

	_, err := fake.store().RevokeInvitation(context.Background(), invID(t), now, invitationEndEvent)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}

	checkBatch(t, fake,
		wantStatement{
			fragments: []string{"UPDATE secrets SET revoked_at = ?1 WHERE id = ?2 AND kind IN (?3, ?4) AND revoked_at IS NULL"},
			args:      []any{now.Unix(), invitationID, store.KindInvitation, store.KindRecovery},
		},
		wantEventIfChanged(invitationEndEvent, now),
		wantStatement{
			fragments: []string{
				"UPDATE secrets SET revoked_at = min(COALESCE(revoked_at, ?1), ?1) WHERE id = ?2 AND kind IN (?3, ?4)",
			},
			args: []any{now.Unix(), invitationID, store.KindInvitation, store.KindRecovery},
		},
		wantStatement{
			fragments: []string{invitationSelect + " WHERE i.id = ?1", "UNION ALL " + recoverySelect + " WHERE r.id = ?1"},
			args:      []any{invitationID},
		},
	)
}

func TestRevokeInvitationReturnsTheRowAsLeft(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		row  []any
		at   int64
	}{
		{name: "revoked now", row: with(invitationRow(), 6, now.Unix()), at: now.Unix()},
		{name: "already revoked earlier keeps the earlier time",
			row: with(invitationRow(), 6, int64(1_600_000_000)), at: 1_600_000_000},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(readLast(3)(test.row))

			got, err := fake.store().RevokeInvitation(context.Background(), invID(t), now, invitationEndEvent)
			checkErr(t, err, nil)

			if got.RevokedAt == nil || *got.RevokedAt != test.at {
				t.Errorf("RevokedAt = %v, want %d", got.RevokedAt, test.at)
			}
		})
	}
}

// A token is shown once, in the response that created it.
func TestInvitationQueriesNeverReturnTheToken(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)

	for _, name := range []string{
		"listInvitationsQuery", "readInvitationQuery", "insertInvitationQuery",
		"updateNumInvitesQuery", "revokeInvitationSecretQuery", "firstRevokeInvitationSecretQuery",
	} {
		query, ok := queries[name]
		if !ok {
			t.Fatalf("query %s was not found", name)
		}

		for _, list := range columnLists(query) {
			if strings.Contains(list, "hash") || strings.Contains(list, "token") {
				t.Errorf("%s returns %q", name, list)
			}
		}
	}
}

func TestInvitationFailures(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	id := invID(t)

	tests := []struct {
		name             string
		failed, rejected string
		run              func(*store.Store) error
	}{
		{name: "list", failed: store.CodeInvitationListFailed, rejected: store.CodeInvitationListRejected,
			run: func(s *store.Store) error { return lastErr(s.ListInvitations(ctx)) }},
		{name: "get", failed: store.CodeInvitationReadFailed, rejected: store.CodeInvitationReadRejected,
			run: func(s *store.Store) error { return lastErr(s.GetInvitation(ctx, id)) }},
		{name: "update", failed: store.CodeInvitationUpdateFailed, rejected: store.CodeInvitationUpdateRejected,
			run: func(s *store.Store) error {
				return lastErr2(s.UpdateNumInvites(ctx, id, invNum(t, 3), now, invitationEditEvent))
			}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			statements := 1
			if test.name == "update" {
				statements = 3
			}

			runFailures(t, statements, test.failed, test.rejected, invitationsDescription, test.run)
		})
	}
}

const invitationsDescription = "invitations are temporarily unavailable"

func TestRevokeInvitationFailures(t *testing.T) {
	t.Parallel()

	runDefectFailures(t, 4, store.CodeInvitationRevokeFailed, store.CodeInvitationRevokeRejected,
		invitationsDescription, func(s *store.Store) error {
			return lastErr(s.RevokeInvitation(context.Background(), invID(t), now, invitationEndEvent))
		})
}

// A UNIQUE or NOT NULL failure is a defect, not a conflict: the values are generated.
func TestCreateInvitationFailures(t *testing.T) {
	t.Parallel()

	for _, f := range infraFailures(4, store.CodeInvitationCreateFailed, store.CodeInvitationCreateRejected,
		invitationsDescription) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			_, err := fake.store().CreateInvitation(context.Background(), newInvitation(t))

			if f.conflict {
				checkErr(t, err, defectOf(store.CodeInvitationCreateRejected))

				if !strings.Contains(err.Error(), f.outcome.err.Error()) {
					t.Errorf("error %v lost the database's text %v", err, f.outcome.err)
				}
			} else {
				checkFailure(t, err, f)
			}

			if errors.Is(err, store.ErrConflict) {
				t.Errorf("a create reports a conflict: %v", err)
			}

			if len(fake.calls) != 1 {
				t.Errorf("exec called %d times, want 1", len(fake.calls))
			}
		})
	}
}

func TestInvitationCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeInvitationListFailed, "invitation_list_failed"},
		{store.CodeInvitationListRejected, "invitation_list_rejected"},
		{store.CodeInvitationCreateFailed, "invitation_create_failed"},
		{store.CodeInvitationCreateRejected, "invitation_create_rejected"},
		{store.CodeInvitationUpdateFailed, "invitation_update_failed"},
		{store.CodeInvitationUpdateRejected, "invitation_update_rejected"},
		{store.CodeInvitationRevokeFailed, "invitation_revoke_failed"},
		{store.CodeInvitationRevokeRejected, "invitation_revoke_rejected"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}
