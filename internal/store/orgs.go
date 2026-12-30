package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes of the organization operations.
const (
	CodeOrgCreateFailed   = "org_create_failed"
	CodeOrgCreateRejected = "org_create_rejected"
	CodeOrgListFailed     = "org_list_failed"
	CodeOrgListRejected   = "org_list_rejected"
	CodeOrgLookupFailed   = "org_lookup_failed"
	CodeOrgLookupRejected = "org_lookup_rejected"
	CodeOrgUpdateFailed   = "org_update_failed"
	CodeOrgUpdateRejected = "org_update_rejected"
	CodeOrgDeleteFailed   = "org_delete_failed"
	CodeOrgDeleteRejected = "org_delete_rejected"
)

const orgsDescription = "organizations are temporarily unavailable"

// orgsFirstPage sorts above every id, so it is the cursor of a first page.
const orgsFirstPage = "g"

// Outcomes of the organization and member operations that are the state the
// request met, not failures; a feature maps each to a client code.
var (
	// ErrAccountRevoked means the acting account was revoked after authentication.
	ErrAccountRevoked = errors.New("the account is revoked")

	ErrSandboxLimit = errors.New("the account has reached the limit of sandboxes")

	// ErrNotAdmin means the caller can see the organization but does not administer it.
	ErrNotAdmin = errors.New("the caller does not administer the organization")

	ErrExpired = errors.New("the sandbox has expired")

	// ErrNotStandard means the organization is a sandbox, which has no members.
	ErrNotStandard = errors.New("the organization is a sandbox")

	// ErrNotSandbox means the organization is standard, which is never deleted.
	ErrNotSandbox = errors.New("the organization is not a sandbox")

	ErrMemberRevoked = errors.New("a revoked member cannot be made an administrator")

	ErrLastOrgAdmin = errors.New("the last unrevoked administrator of the organization cannot be demoted")

	// ErrPlatformAdminTarget means only a platform administrator may revoke a platform administrator.
	ErrPlatformAdminTarget = errors.New("only a platform administrator may revoke a platform administrator")

	// ErrSelfRevoke means an organization administrator may not revoke themself.
	ErrSelfRevoke = errors.New("an organization administrator may not revoke themself")
)

// Org is an organization or a sandbox as stored.
type Org struct {
	ID string

	// Kind is OrgKindStandard or OrgKindSandbox.
	Kind string
	Name string

	CreatedBy string

	// ExpiresAt (Unix seconds) is nil for a standard organization.
	ExpiresAt *int64

	CreatedAt int64
}

// Active reports whether the organization works at now: a standard one always does.
func (o Org) Active(now time.Time) bool {
	return o.ExpiresAt == nil || *o.ExpiresAt > now.Unix()
}

func readOrg(r *row) Org {
	// Fields are evaluated in order, which is the column order.
	return Org{
		ID: r.text(), Kind: r.text(), Name: r.text(), CreatedBy: r.text(),
		ExpiresAt: r.optInteger(), CreatedAt: r.integer(),
	}
}

type orgStanding struct {
	org        Org
	administer bool
}

func readOrgStanding(r *row) orgStanding {
	org := readOrg(r)

	return orgStanding{org: org, administer: r.boolean()}
}

// The conditions of who may see and who may administer an organization, stated once
// and built into every statement that asks, as two halves around the expression
// naming the organization. They stay in the write (D1 has no interactive
// transaction) and require an unrevoked caller (?2); ?3 is 1 for a caller whose reach is
// any organization, which counts only while that account is a platform administrator.
const (
	// platformReach holds only for a caller whose reach is any organization and who still is a
	// platform administrator. ?4 is ProtectedRole, bound by the store and never by a caller.
	platformReach = `(?3 = 1 AND actor.role = ?4)`

	// orgSubjectFrom opens both conditions; the subject expression follows it.
	orgSubjectFrom = `EXISTS (SELECT 1 FROM (SELECT `

	// callerSeesOrgTo holds for a member, an administrator (a sandbox's
	// administrator does not belong to it) or a platform administrator.
	callerSeesOrgTo = ` AS org_id) subject, users actor WHERE actor.id = ?2 AND actor.revoked_at IS NULL
    AND (` + platformReach + ` OR actor.org_id = subject.org_id
         OR EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = subject.org_id AND oa.user_id = actor.id)))`

	// callerAdministersOrgTo requires an org_admins row or a platform administrator.
	callerAdministersOrgTo = ` AS org_id) subject, users actor WHERE actor.id = ?2 AND actor.revoked_at IS NULL
    AND (` + platformReach + `
         OR EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = subject.org_id AND oa.user_id = actor.id)))`

	callerSeesOrg        = orgSubjectFrom + `?1` + callerSeesOrgTo
	callerAdministersOrg = orgSubjectFrom + `?1` + callerAdministersOrgTo
)

// insertSandboxQuery requires an unrevoked creator under the limit of unexpired
// sandboxes, counted in the write so two creates at the limit cannot both pass.
// Only the sandbox kind is counted, not the creator's own organization.
const insertSandboxQuery = `
INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at)
SELECT ?1, ?5, ?2, u.id, ?3, ?4
FROM users u
WHERE u.id = ?7
  AND u.revoked_at IS NULL
  AND (SELECT count(*) FROM orgs g
       WHERE g.created_by = u.id AND g.kind = ?5 AND g.expires_at > ?4) < ?6
RETURNING id, kind, name, created_by, expires_at, created_at`

// insertCreatorAdminQuery applies only when insertSandboxQuery wrote the sandbox.
const insertCreatorAdminQuery = `
INSERT INTO org_admins (org_id, user_id, created_at)
SELECT o.id, o.created_by, ?2 FROM orgs o WHERE o.id = ?1`

// callerStandingQuery ends a refusable write's batch so a matchless write can tell a
// revoked caller from one who may not see the subject; the write's conditions cannot.
const callerStandingQuery = `
SELECT u.revoked_at IS NOT NULL AS revoked FROM users u WHERE u.id = ?1`

// NewSandbox is a sandbox to create.
type NewSandbox struct {
	ID   string
	Name input.OrgName

	// Creator administers the sandbox and keeps its own organization.
	Creator string

	ExpiresAt time.Time

	// Limit is how many unexpired sandboxes the creator may hold.
	Limit int

	CreatedAt time.Time
}

// CreateSandbox creates a sandbox and its creator's administration of it as one
// batch. It returns ErrAccountRevoked or ErrSandboxLimit, writing nothing. A
// conflict is a defect, since the ids are fresh.
func (s *Store) CreateSandbox(ctx context.Context, sandbox NewSandbox) (Org, error) {
	o := op{failed: CodeOrgCreateFailed, rejected: CodeOrgCreateRejected, description: orgsDescription}

	created := sandbox.CreatedAt.Unix()

	return outcome(s.runChecked(ctx, o,
		Statement{Query: insertSandboxQuery, Args: []any{
			sandbox.ID, sandbox.Name.String(), sandbox.ExpiresAt.Unix(), created, OrgKindSandbox, int64(sandbox.Limit),
			sandbox.Creator,
		}},
		Statement{Query: insertCreatorAdminQuery, Args: []any{sandbox.ID, created}},
		Statement{Query: callerStandingQuery, Args: []any{sandbox.Creator}},
	).
		Then(func(results []Result) (Org, error) {
			return wroteOr(o, results[0].Rows, readOrg, func() (Org, error) {
				return refusedBy[bool, Org](o, results[2].Rows, readCallerRevoked, refusedCreate)
			})
		}),
	)
}

func readCallerRevoked(r *row) bool { return r.boolean() }

// unseen is why a standing statement found no row: ErrAccountRevoked for a revoked
// caller, else ErrNotFound, the same whether or not the subject exists.
func unseen(o op, rows [][]any) error {
	revoked, ok, err := findRow(rows, o, readCallerRevoked)

	switch {
	case err != nil:
		return err
	case ok && revoked:
		return ErrAccountRevoked
	default:
		return ErrNotFound
	}
}

func refusedCreate(why found[bool]) error {
	if !why.ok || why.value {
		return ErrAccountRevoked
	}

	return ErrSandboxLimit
}

// defectOnConflict turns a conflict into a defect for writes that cannot collide with data.
func defectOnConflict(o op, err error) error {
	if errors.Is(err, ErrConflict) {
		return o.defect(err)
	}

	return err
}

func conflictIsDefect(o op) func(error) error {
	return func(err error) error { return defectOnConflict(o, err) }
}

// getOrgQuery finds nothing for an organization the caller may not see, as for an unknown id.
const getOrgQuery = `
SELECT o.id AS id, o.kind AS kind, o.name AS name, o.created_by AS created_by, o.expires_at AS expires_at,
       o.created_at AS created_at
FROM orgs o
WHERE o.id = ?1 AND ` + callerSeesOrg

// GetOrg returns an organization the caller may see, or ErrNotFound (the same for an
// unknown id).
func (s *Store) GetOrg(ctx context.Context, id input.ID, by Caller) (Org, error) {
	o := op{failed: CodeOrgLookupFailed, rejected: CodeOrgLookupRejected, description: orgsDescription}

	return queryOne(ctx, s, o, Statement{Query: getOrgQuery, Args: by.callerArgs(id.String())}, readOrg)
}

// listOrgsQuery unions three id sources (all, for a platform administrator; those
// the caller administers; their own), each cut to a page by its index, rather than
// testing callerSeesOrg per organization. A test holds it to callerSeesOrg's rule.
const listOrgsQuery = `
SELECT o.id AS id, o.kind AS kind, o.name AS name, o.created_by AS created_by, o.expires_at AS expires_at,
       o.created_at AS created_at
FROM orgs o
WHERE o.id IN (
    SELECT id FROM (SELECT g.id AS id FROM orgs g
                    WHERE g.id < ?2
                      AND EXISTS (SELECT 1 FROM users a
                                  WHERE a.id = ?1 AND a.revoked_at IS NULL AND ?4 = 1 AND a.role = ?5)
                    ORDER BY g.id DESC LIMIT ?3)
    UNION
    SELECT id FROM (SELECT oa.org_id AS id FROM org_admins oa
                    WHERE oa.user_id = ?1 AND oa.org_id < ?2
                      AND EXISTS (SELECT 1 FROM users a WHERE a.id = ?1 AND a.revoked_at IS NULL)
                    ORDER BY oa.org_id DESC LIMIT ?3)
    UNION
    SELECT a.org_id FROM users a WHERE a.id = ?1 AND a.revoked_at IS NULL AND a.org_id < ?2)
ORDER BY o.id DESC
LIMIT ?3`

// OrgPage is one page of organizations, newest first.
type OrgPage struct {
	Orgs []Org

	// Next is empty on the last page.
	Next string
}

// ListOrgs returns a page of the organizations the caller may see, newest first.
func (s *Store) ListOrgs(
	ctx context.Context, by Caller, cursor input.Cursor, limit input.PageLimit,
) (OrgPage, error) {
	o := op{failed: CodeOrgListFailed, rejected: CodeOrgListRejected, description: orgsDescription}

	before, size := pageWindow(cursor, limit)

	return pageOf(o,
		result.Of(queryAll(ctx, s, o,
			Statement{Query: listOrgsQuery, Args: listOrgsArgs(by, before, size+1)}, readOrg)),
		size, func(org Org) string { return org.ID },
		func(orgs []Org, next string) OrgPage { return OrgPage{Orgs: orgs, Next: next} })
}

// listOrgsArgs binds listOrgsQuery: the account, the page's start and size, the reach and the protected role.
func listOrgsArgs(by Caller, before string, size int) []any {
	return []any{by.id, before, int64(size), by.reachArg(), ProtectedRole}
}

// pageWindow is where a keyset page starts and how many rows it holds; a zero PageLimit reads as 1.
func pageWindow(cursor input.Cursor, limit input.PageLimit) (string, int) {
	before := orgsFirstPage
	if id, ok := cursor.ID(); ok {
		before = id.String()
	}

	return before, max(limit.Int(), 1)
}

// renameOrgQuery changes only an active organization; an expired sandbox is final.
// No row means nothing matched, and orgStandingQuery says why.
const renameOrgQuery = `
UPDATE orgs SET name = ?5
WHERE id = ?1
  AND (expires_at IS NULL OR expires_at > ?6)
  AND ` + callerAdministersOrg + `
RETURNING id, kind, name, created_by, expires_at, created_at`

// orgStandingQuery reads why a write matched nothing from the state the write saw.
const orgStandingQuery = `
SELECT o.id AS id, o.kind AS kind, o.name AS name, o.created_by AS created_by, o.expires_at AS expires_at,
       o.created_at AS created_at, ` + callerAdministersOrg + ` AS administers
FROM orgs o
WHERE o.id = ?1 AND ` + callerSeesOrg

// RenameOrg renames an organization or sandbox the caller administers and returns it
// as left. It returns ErrNotFound, ErrAccountRevoked, ErrNotAdmin or ErrExpired.
func (s *Store) RenameOrg(
	ctx context.Context, id input.ID, name input.OrgName, by Caller, now time.Time,
) (Org, error) {
	o := op{failed: CodeOrgUpdateFailed, rejected: CodeOrgUpdateRejected, description: orgsDescription}

	return outcome(s.runChecked(ctx, o,
		Statement{Query: renameOrgQuery, Args: append(by.callerArgs(id.String()), name.String(), now.Unix())},
		Statement{Query: orgStandingQuery, Args: by.callerArgs(id.String())},
		Statement{Query: callerStandingQuery, Args: []any{by.id}},
	).
		Then(func(results []Result) (Org, error) {
			return wroteOr(o, results[0].Rows, readOrg, func() (Org, error) {
				return refusedRename(o, results[1].Rows, results[2].Rows, now)
			})
		}),
	)
}

func refusedRename(o op, rows, callerRows [][]any, now time.Time) (Org, error) {
	return refusedBy[orgStanding, Org](o, rows, readOrgStanding, func(standing found[orgStanding]) error {
		switch {
		case !standing.ok:
			return unseen(o, callerRows)
		case !standing.value.administer:
			return ErrNotAdmin
		case !standing.value.org.Active(now):
			return ErrExpired
		default:
			return o.defect(fmt.Errorf("%w: nothing matched for a caller who administers", errChanges))
		}
	})
}

// deleteSandboxQuery is the whole deletion: foreign keys and triggers remove the
// agents and everything behind them. See docs/orgs_design.md.
const deleteSandboxQuery = `
DELETE FROM orgs
WHERE id = ?1 AND kind = ?5 AND ` + callerAdministersOrg + `
RETURNING id, kind, name, created_by, expires_at, created_at`

// DeleteSandbox deletes a sandbox the caller administers, with everything that
// belonged to it, and returns the row as it was. It returns ErrNotFound,
// ErrAccountRevoked, ErrNotAdmin or ErrNotSandbox.
func (s *Store) DeleteSandbox(
	ctx context.Context, id input.ID, by Caller, now time.Time, audit Audit,
) (Org, error) {
	o := op{failed: CodeOrgDeleteFailed, rejected: CodeOrgDeleteRejected, description: orgsDescription}

	args := by.callerArgs(id.String())
	withKind := slices.Concat(args, []any{OrgKindSandbox})

	return outcome(s.runChecked(ctx, o,
		Write(deleteSandboxQuery, withKind...).Audited(audit, now),
		Read(orgStandingQuery, args...),
		Read(callerStandingQuery, by.id),
	).
		Then(func(results []Result) (Org, error) {
			return wroteOr(o, results[0].Rows, readOrg, func() (Org, error) {
				return refusedDelete(o, results[1].Rows, results[2].Rows)
			})
		}),
	)
}

func refusedDelete(o op, rows, callerRows [][]any) (Org, error) {
	return refusedBy[orgStanding, Org](o, rows, readOrgStanding, func(standing found[orgStanding]) error {
		switch {
		case !standing.ok:
			return unseen(o, callerRows)
		case !standing.value.administer:
			return ErrNotAdmin
		case standing.value.org.Kind != OrgKindSandbox:
			return ErrNotSandbox
		default:
			return o.defect(fmt.Errorf("%w: nothing matched for a caller who administers a sandbox", errChanges))
		}
	})
}

// deleteExpiredSandboxesQuery deletes expired sandboxes; foreign keys and triggers remove
// their agents and everything behind them and mark the deleted subjects. See docs/orgs_design.md.
const deleteExpiredSandboxesQuery = `
DELETE FROM orgs
WHERE id IN (
    SELECT id FROM orgs
    WHERE kind = ?1 AND expires_at <= ?2
    ORDER BY expires_at, id
    LIMIT ?3
)
RETURNING id`

// DeleteExpiredSandboxes deletes up to limit sandboxes expired at now and returns how many were removed.
func (s *Store) DeleteExpiredSandboxes(ctx context.Context, now time.Time, limit int) (int, error) {
	o := op{failed: CodeOrgDeleteFailed, rejected: CodeOrgDeleteRejected, description: orgsDescription}
	bounded := min(int64(max(limit, 0)), input.MaxSafeInteger)

	return outcome(s.runChecked(ctx, o,
		Write(deleteExpiredSandboxesQuery, OrgKindSandbox, now.Unix(), bounded),
	).
		Then(func(results []Result) (int, error) {
			// Count RETURNING rows rather than Changes: D1's meta.changes includes trigger and cascade writes.
			ids, err := all(results[0].Rows, o, func(r *row) string { return r.text() })
			if err != nil {
				return 0, err
			}
			if int64(len(ids)) > bounded {
				return 0, o.defect(fmt.Errorf("%w: deleted %d rows, limit %d", errChanges, len(ids), bounded))
			}

			return len(ids), nil
		}))
}
