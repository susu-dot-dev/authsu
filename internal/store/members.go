package store

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes of the member operations.
const (
	CodeMemberListFailed     = "member_list_failed"
	CodeMemberListRejected   = "member_list_rejected"
	CodeMemberUpdateFailed   = "member_update_failed"
	CodeMemberUpdateRejected = "member_update_rejected"
	CodeMemberRevokeFailed   = "member_revoke_failed"
	CodeMemberRevokeRejected = "member_revoke_rejected"
)

// Member is a user of a standard organization as it is shown to those who may see it.
type Member struct {
	// Name and Picture are set only in a roster read by an active
	// directory-permitted member of the organization, for an active account.
	Name    string
	Picture string

	ID string

	OrgID string

	// Admin is whether the user administers the organization.
	Admin bool

	// RevokedAt (Unix seconds) is nil unless the account is revoked. A revoked
	// member stays as a record and does not count as an administrator.
	RevokedAt *int64

	CreatedAt int64
}

func readMember(r *row) Member {
	// Fields are evaluated in order, which is the column order.
	return Member{ID: r.text(), OrgID: r.text(), Admin: r.boolean(), RevokedAt: r.optInteger(), CreatedAt: r.integer()}
}

type memberStanding struct {
	member     Member
	administer bool
}

func readMemberStanding(r *row) memberStanding {
	member := readMember(r)

	return memberStanding{member: member, administer: r.boolean()}
}

// The orgs.go caller conditions over the user's own organization (tu.org_id), with
// ?1 the user, ?2 the caller, ?3 whether the caller's reach is any organization and ?4 the
// protected role (Caller.callerArgs). They stay in the write and require an unrevoked caller.
const (
	callerAdministersTargetOrg = orgSubjectFrom + `tu.org_id` + callerAdministersOrgTo

	callerSeesTargetOrg = orgSubjectFrom + `tu.org_id` + callerSeesOrgTo

	// otherAdminRemains keeps an organization from losing its last unrevoked
	// administrator. See docs/orgs_design.md.
	otherAdminRemains = `(tu.revoked_at IS NOT NULL
    OR EXISTS (SELECT 1 FROM org_admins oa2 JOIN users u2 ON u2.id = oa2.user_id
               WHERE oa2.org_id = tu.org_id AND oa2.user_id <> tu.id AND u2.revoked_at IS NULL))`
)

// listMembersQuery keeps visibility in the match, so a caller who may not see the
// organization gets no member. ?7 is the caller for directory names, or empty.
const listMembersQuery = `
SELECT u.id AS id, u.org_id AS org_id,
       EXISTS (SELECT 1 FROM org_admins ma WHERE ma.org_id = u.org_id AND ma.user_id = u.id) AS is_admin,
       u.revoked_at AS revoked_at, u.created_at AS created_at,
       CASE WHEN u.revoked_at IS NULL AND EXISTS (
         SELECT 1 FROM users reader WHERE reader.id = ?7 AND reader.org_id = u.org_id AND reader.revoked_at IS NULL
       ) AND ` + visibleProfileName + ` THEN ` + profileName + ` ELSE '' END AS name,
       CASE WHEN u.revoked_at IS NULL AND EXISTS (
         SELECT 1 FROM users reader WHERE reader.id = ?7 AND reader.org_id = u.org_id AND reader.revoked_at IS NULL
       ) THEN ` + shownColleaguePicture + ` ELSE '' END AS picture
FROM users u
WHERE u.org_id = ?1 AND u.id < ?5 AND ` + callerSeesOrg + `
ORDER BY u.id DESC
LIMIT ?6`

// MemberPage is one page of the members of an organization, newest first.
type MemberPage struct {
	Members []Member

	// Next is empty on the last page.
	Next string
}

// ListMembers returns a page of the members of a standard organization the caller
// may see, newest first. It returns ErrNotFound when the caller may not see the
// organization and ErrNotStandard for a sandbox.
func (s *Store) ListMembers(
	ctx context.Context, id input.ID, by Caller, cursor input.Cursor, limit input.PageLimit,
	directoryNames bool,
) (MemberPage, error) {
	o := op{failed: CodeMemberListFailed, rejected: CodeMemberListRejected, description: orgsDescription}

	before, size := pageWindow(cursor, limit)
	var reader string
	if directoryNames {
		reader = by.id
	}

	return outcome(result.Of(s.run(ctx, o,
		Statement{Query: listMembersQuery, Args: append(by.callerArgs(id.String()), before, int64(size+1), reader)},
		Statement{Query: getOrgQuery, Args: by.callerArgs(id.String())},
	)).
		Then(func(results []Result) (MemberPage, error) {
			return pageOf(o,
				lookup(results[1].Rows, o, readOrg).
					Then(found[Org].orNotFound).
					Check(standardOrg).
					Then(func(Org) ([]Member, error) { return all(results[0].Rows, o, readListedMember) }),
				size, func(member Member) string { return member.ID },
				func(members []Member, next string) MemberPage { return MemberPage{Members: members, Next: next} })
		}),
	)
}

func readListedMember(r *row) Member {
	member := readMember(r)
	member.Name = r.text()
	member.Picture = r.text()

	return member
}

func standardOrg(org Org) error {
	if org.Kind != OrgKindStandard {
		return ErrNotStandard
	}

	return nil
}

// memberStandingQuery is read in the same batch as the write, under the same
// conditions. No row is an unknown user or one the caller may not see.
const memberStandingQuery = `
SELECT tu.id AS id, tu.org_id AS org_id,
       EXISTS (SELECT 1 FROM org_admins ta WHERE ta.org_id = tu.org_id AND ta.user_id = tu.id) AS is_admin,
       tu.revoked_at AS revoked_at, tu.created_at AS created_at,
       ` + callerAdministersTargetOrg + ` AS administers
FROM users tu
WHERE tu.id = ?1 AND ` + callerSeesTargetOrg

// promoteMemberQuery is idempotent (the upsert changes nothing for an existing
// administrator) and never promotes a revoked member.
const promoteMemberQuery = `
INSERT INTO org_admins (org_id, user_id, created_at)
SELECT tu.org_id, tu.id, ?5
FROM users tu
WHERE tu.id = ?1
  AND tu.revoked_at IS NULL
  AND ` + callerAdministersTargetOrg + `
ON CONFLICT (org_id, user_id) DO UPDATE SET created_at = org_admins.created_at
RETURNING user_id`

// demoteMemberQuery keeps otherAdminRemains in the delete: two administrators
// demoting each other would each see the other still there if it were a prior
// read. The standing statement tells a matchless result apart.
const demoteMemberQuery = `
DELETE FROM org_admins
WHERE user_id = ?1
  AND EXISTS (SELECT 1 FROM users tu
              WHERE tu.id = ?1 AND tu.org_id = org_admins.org_id
                AND ` + callerAdministersTargetOrg + `
                AND ` + otherAdminRemains + `)
RETURNING user_id`

// SetMemberAdmin promotes or demotes a member as one batch and returns the member
// as left; a no-op change succeeds. The caller must administer the member's
// organization or reach every organization. The change is recorded with audit when it
// changes a row. It returns ErrNotFound, ErrAccountRevoked, ErrNotAdmin, ErrMemberRevoked or
// ErrLastOrgAdmin.
func (s *Store) SetMemberAdmin(
	ctx context.Context, id input.ID, admin bool, by Caller, now time.Time, audit Audit,
) (Member, error) {
	o := op{failed: CodeMemberUpdateFailed, rejected: CodeMemberUpdateRejected, description: orgsDescription}

	args := by.callerArgs(id.String())

	change := Write(demoteMemberQuery, args...).Audited(audit, now).Marked(now, MarkUserOrg(id.String()))
	if admin {
		change = Write(promoteMemberQuery, append(slices.Clone(args), now.Unix())...).Audited(audit, now).
			Marked(now, MarkUserOrg(id.String()))
	}

	return outcome(s.runChecked(ctx, o,
		Statement{Query: memberStandingQuery, Args: args}, change, Statement{Query: callerStandingQuery, Args: []any{by.id}},
	).
		Then(func(results []Result) (Member, error) {
			return memberBefore(o, results[0].Rows, results[2].Rows).
				Check(callerAdministers).
				Then(func(before memberStanding) (Member, error) {
					return applied(o, results[1].Rows).
						Then(func(took bool) (Member, error) { return memberChanged(o, before.member, admin, took) }).
						Get()
				}).
				Get()
		}),
	)
}

// memberChanged is the member as left, or why a change that returned no row was refused.
func memberChanged(o op, member Member, admin, took bool) (Member, error) {
	was := member.Admin
	member.Admin = admin

	switch {
	case took, !admin && !was:
		return member, nil
	case !admin:
		return Member{}, ErrLastOrgAdmin
	case member.RevokedAt != nil:
		return Member{}, ErrMemberRevoked
	default:
		return Member{}, o.defect(fmt.Errorf("%w: a promotion matched nothing for a caller who administers", errChanges))
	}
}

// applied reports whether a write returning one text column took effect.
func applied(o op, rows [][]any) result.Result[bool] {
	return lookup(rows, o, func(r *row) string { return r.text() }).
		Map(func(wrote found[string]) bool { return wrote.ok })
}

// memberBefore reads the standing statement; no row is ErrAccountRevoked for a revoked caller, else ErrNotFound.
func memberBefore(o op, rows, callerRows [][]any) result.Result[memberStanding] {
	return lookup(rows, o, readMemberStanding).
		Then(func(standing found[memberStanding]) (memberStanding, error) {
			if !standing.ok {
				return memberStanding{}, unseen(o, callerRows)
			}

			return standing.value, nil
		})
}

func callerAdministers(before memberStanding) error {
	if !before.administer {
		return ErrNotAdmin
	}

	return nil
}

// RevokeMember revokes a member's account, with its secrets and agents, as one
// batch and returns the member as left. It is idempotent and a refused call
// changes nothing. It returns ErrNotFound, ErrNotAdmin, ErrPlatformAdminTarget,
// ErrSelfRevoke or ErrLastAdmin. See docs/orgs_design.md.
func (s *Store) RevokeMember(
	ctx context.Context, id input.ID, by Caller, now time.Time, audit Audit,
) (Member, error) {
	o := op{failed: CodeMemberRevokeFailed, rejected: CodeMemberRevokeRejected, description: orgsDescription}

	return outcome(result.Of(s.revoke(ctx, o, id, by, now, audit)).
		Map(func(done revocation) Member {
			member := done.member
			member.RevokedAt = done.user.RevokedAt

			return member
		}))
}
