package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes of the invitation operations.
const (
	CodeInvitationListFailed     = "invitation_list_failed"
	CodeInvitationListRejected   = "invitation_list_rejected"
	CodeInvitationReadFailed     = "invitation_read_failed"
	CodeInvitationReadRejected   = "invitation_read_rejected"
	CodeInvitationCreateFailed   = "invitation_create_failed"
	CodeInvitationCreateRejected = "invitation_create_rejected"
	CodeInvitationUpdateFailed   = "invitation_update_failed"
	CodeInvitationUpdateRejected = "invitation_update_rejected"
	CodeInvitationRevokeFailed   = "invitation_revoke_failed"
	CodeInvitationRevokeRejected = "invitation_revoke_rejected"
)

const invitationsDescription = "invitations are temporarily unavailable"

// MaxInvitationTypeLen is the longest type the invitations.type CHECK accepts.
const MaxInvitationTypeLen = 128

// Invitation is one invitation as an admin sees it. It never carries the token or its hash.
type Invitation struct {
	ID    string
	Type  string
	Label string

	NumInvites int64

	// Uses is the number of accounts that point at it, or 1 for a recovery that was redeemed.
	Uses int64

	// Times are Unix seconds.
	ExpiresAt int64

	// CreatedBy is nil for the first-run invitation.
	RevokedAt *int64
	CreatedBy *string

	CreatedAt int64

	// OrgID and OrgRole are both nil or both set. See docs/orgs_design.md.
	OrgID   *string
	OrgRole *string

	// TargetUserID is the account a recovery invitation restores, and nil for any other invitation.
	TargetUserID *string
}

// readInvitation reads the columns every invitation statement returns.
func readInvitation(r *row) Invitation {
	// Fields are evaluated in order, which is the column order.
	invitation := Invitation{
		ID: r.text(), Type: r.text(), Label: r.text(),
		NumInvites: r.integer(), Uses: r.integer(),
		ExpiresAt: r.integer(), RevokedAt: r.optInteger(), CreatedBy: r.optText(),
		CreatedAt: r.integer(), OrgID: r.optText(), OrgRole: r.optText(), TargetUserID: r.optText(),
	}

	if (invitation.OrgID == nil) != (invitation.OrgRole == nil) {
		r.failf("the invitation has an organization or a role but not both")
	}

	return invitation
}

// listInvitationsQuery never selects the token or its hash. It unions registration invitations with recovery tokens so
// administrators see both in one newest-first list; id (UUIDv7) breaks same-second ties.
const listInvitationsQuery = `
SELECT id, type, label, num_invites, uses, expires_at, revoked_at, created_by, created_at, org_id, org_role,
       target_user_id
FROM (
    SELECT i.id AS id, i.type AS type, i.label AS label, i.num_invites AS num_invites, i.uses AS uses,
           s.expires_at AS expires_at, s.revoked_at AS revoked_at, i.created_by AS created_by,
           s.created_at AS created_at, o.org_id AS org_id, o.role AS org_role, NULL AS target_user_id
    FROM invitations i
    JOIN secrets s ON s.id = i.id AND s.kind = i.kind
    LEFT JOIN invitation_orgs o ON o.invitation_id = i.id
    UNION ALL
    SELECT r.id AS id, 'recovery' AS type, '' AS label, 1 AS num_invites, (r.redeemed_at IS NOT NULL) AS uses,
           s.expires_at AS expires_at, s.revoked_at AS revoked_at, r.created_by AS created_by,
           s.created_at AS created_at, NULL AS org_id, NULL AS org_role, r.target_user_id AS target_user_id
    FROM recovery_tokens r
    JOIN secrets s ON s.id = r.id AND s.kind = r.kind
)
ORDER BY created_at DESC, id DESC`

// ListInvitations returns every invitation, revoked ones included, newest first. It is not paged.
func (s *Store) ListInvitations(ctx context.Context) ([]Invitation, error) {
	o := op{failed: CodeInvitationListFailed, rejected: CodeInvitationListRejected,
		description: invitationsDescription}

	return queryAll(ctx, s, o, Statement{Query: listInvitationsQuery, Args: nil}, readInvitation)
}

// GetInvitation returns the invitation with the id, or ErrNotFound.
func (s *Store) GetInvitation(ctx context.Context, id input.ID) (Invitation, error) {
	o := op{failed: CodeInvitationReadFailed, rejected: CodeInvitationReadRejected,
		description: invitationsDescription}

	return queryOne(ctx, s, o, Statement{Query: readInvitationQuery, Args: []any{id.String()}}, readInvitation)
}

// readInvitationQuery is the last statement of a create and revoke batch, reading the
// invitation or recovery token as the batch left it.
const readInvitationQuery = `
SELECT i.id AS id, i.type AS type, i.label AS label, i.num_invites AS num_invites, i.uses AS uses,
       s.expires_at AS expires_at, s.revoked_at AS revoked_at, i.created_by AS created_by,
       s.created_at AS created_at, o.org_id AS org_id, o.role AS org_role, NULL AS target_user_id
FROM invitations i
JOIN secrets s ON s.id = i.id AND s.kind = i.kind
LEFT JOIN invitation_orgs o ON o.invitation_id = i.id
WHERE i.id = ?1
UNION ALL
SELECT r.id AS id, 'recovery' AS type, '' AS label, 1 AS num_invites, (r.redeemed_at IS NOT NULL) AS uses,
       s.expires_at AS expires_at, s.revoked_at AS revoked_at, r.created_by AS created_by,
       s.created_at AS created_at, NULL AS org_id, NULL AS org_role, r.target_user_id AS target_user_id
FROM recovery_tokens r
JOIN secrets s ON s.id = r.id AND s.kind = r.kind
WHERE r.id = ?1`

// readRecoveryInvitationQuery reads a single recovery token in the Invitation shape so UpdateNumInvites can report
// that a recovery token is not editable without mixing recovery rows into invitations.
const readRecoveryInvitationQuery = `
SELECT r.id AS id, 'recovery' AS type, '' AS label, 1 AS num_invites, (r.redeemed_at IS NOT NULL) AS uses,
       s.expires_at AS expires_at, s.revoked_at AS revoked_at, r.created_by AS created_by,
       s.created_at AS created_at, NULL AS org_id, NULL AS org_role, r.target_user_id AS target_user_id
FROM recovery_tokens r
JOIN secrets s ON s.id = r.id AND s.kind = r.kind
WHERE r.id = ?1`

// insertInvitationOrgQuery requires the organization to exist and be standard at this
// write: the subselect is NULL otherwise, org_id's NOT NULL fails, and the batch
// rolls back.
const insertInvitationOrgQuery = `
INSERT INTO invitation_orgs (invitation_id, org_id, role, created_at)
VALUES (?,
        (SELECT g.id FROM orgs g WHERE g.id = ? AND g.kind = ?),
        ?, ?)`

// insertInvitationQuery requires the creator to be unrevoked at this write: the type
// is NULL otherwise, its NOT NULL fails and rolls the secret back. Without this the
// batch would commit a secret with no invitation.
const insertInvitationQuery = `
INSERT INTO invitations (id, kind, type, label, num_invites, created_by)
VALUES (?, ?, (SELECT ? FROM users u WHERE u.id = ? AND u.revoked_at IS NULL), ?, ?, ?)`

var errGeneratedValueTaken = errors.New("a generated invitation id or token hash is already taken")

// NewInvitation is an invitation to create; the token arrives as its hash.
type NewInvitation struct {
	// ID is a UUIDv7, also the secret's id.
	ID string

	TokenHash []byte

	// Type is what the invitation grants; the caller decides which types it may create.
	Type string

	Label input.InvitationLabel

	NumInvites input.NumInvites

	ExpiresAt input.Expiry

	CreatedBy string

	CreatedAt time.Time

	// Org is the organization the invitation names, or nil.
	Org *NewInvitationOrg

	// Audit is the create's event, written in the same batch.
	Audit Audit
}

// NewInvitationOrg is the organization an invitation names.
type NewInvitationOrg struct {
	OrgID input.ID

	// Role is what whoever registers with the invitation becomes there.
	Role input.OrgRole
}

// ErrInvitationOrgUnavailable means a create named an organization that does not
// exist or is a sandbox as of the write, and nothing was created. It deliberately
// does not wrap ErrConflict.
var ErrInvitationOrgUnavailable = errors.New("the organization named is not a standard organization")

// invitationCreatorFailure is the NOT NULL failure text that identifies a revoked creator.
const invitationCreatorFailure = "NOT NULL constraint failed: invitations.type"

// invitationOrgFailure is the NOT NULL failure text that identifies a refused organization.
const invitationOrgFailure = "NOT NULL constraint failed: invitation_orgs.org_id"

// CreateInvitation writes the invitation and returns it as stored, creating nothing
// and returning ErrAccountRevoked or ErrInvitationOrgUnavailable when the creator or
// the named organization is unusable as of the write. A collision on a generated
// value is a defect, not a conflict.
func (s *Store) CreateInvitation(ctx context.Context, invitation NewInvitation) (Invitation, error) {
	o := op{failed: CodeInvitationCreateFailed, rejected: CodeInvitationCreateRejected,
		description: invitationsDescription}

	statements := []Statement{
		insertSecret(invitation.ID, KindInvitation, invitation.TokenHash,
			invitation.ExpiresAt.Unix(), invitation.CreatedAt.Unix()),
		{Query: insertInvitationQuery, Args: []any{
			invitation.ID, KindInvitation, invitation.Type, invitation.CreatedBy, invitation.Label.String(),
			invitation.NumInvites.Int64(), invitation.CreatedBy,
		}},
	}

	if org := invitation.Org; org != nil {
		statements = append(statements, Statement{Query: insertInvitationOrgQuery, Args: []any{
			invitation.ID, org.OrgID.String(), OrgKindStandard, org.Role.String(), invitation.CreatedAt.Unix(),
		}})
	}

	statements[1] = statements[1].AlwaysAudited(invitation.Audit, invitation.CreatedAt)
	statements = append(statements, Read(readInvitationQuery, invitation.ID))

	return outcome(result.Of(s.run(ctx, o, statements...)).
		MapErr(func(err error) error { return invitationCreateRefused(o, err) }).
		Then(func(results []Result) (Invitation, error) {
			return one(results[len(results)-1].Rows, o, readInvitation)
		}).
		MapErr(func(err error) error {
			if errors.Is(err, ErrNotFound) {
				return o.defect(fmt.Errorf("%w: the invitation just written was not found", errRowCount))
			}

			return err
		}),
	)
}

func invitationCreateRefused(o op, err error) error {
	switch {
	case !errors.Is(err, ErrConflict):
		return err
	case failedOn(err, invitationCreatorFailure):
		return fmt.Errorf("%w: %s", ErrAccountRevoked, err.Error())
	case failedOn(err, invitationOrgFailure):
		return fmt.Errorf("%w: %s", ErrInvitationOrgUnavailable, err.Error())
	default:
		// The sentinel is not kept: a feature must not see this as the client's conflict.
		return o.defect(fmt.Errorf("%w: %s", errGeneratedValueTaken, err.Error()))
	}
}

// updateNumInvitesQuery applies the new cap only if the invitation is not revoked
// and the cap is not below its uses, both read in the write itself. The row is
// matched by id alone so RETURNING reports why nothing changed; "applied" repeats
// the CASE test because an unchanged cap would look like a refusal.
const updateNumInvitesQuery = `
UPDATE invitations
SET num_invites = CASE
      WHEN EXISTS (SELECT 1 FROM secrets s
                   WHERE s.id = invitations.id AND s.kind = invitations.kind
                     AND (s.revoked_at IS NULL OR s.revoked_at > ?4))
       AND uses <= ?2
      THEN ?1
      ELSE num_invites
    END
WHERE id = ?3
RETURNING
  (EXISTS (SELECT 1 FROM secrets s
           WHERE s.id = invitations.id AND s.kind = invitations.kind
             AND (s.revoked_at IS NULL OR s.revoked_at > ?4))
   AND uses <= ?2) AS applied,
  id, type, label, num_invites, uses,
  (SELECT s.expires_at FROM secrets s WHERE s.id = invitations.id AND s.kind = invitations.kind) AS expires_at,
  (SELECT s.revoked_at FROM secrets s WHERE s.id = invitations.id AND s.kind = invitations.kind) AS revoked_at,
  created_by,
  (SELECT s.created_at FROM secrets s WHERE s.id = invitations.id AND s.kind = invitations.kind) AS created_at,
  (SELECT o.org_id FROM invitation_orgs o WHERE o.invitation_id = invitations.id) AS org_id,
  (SELECT o.role FROM invitation_orgs o WHERE o.invitation_id = invitations.id) AS org_role,
  NULL AS target_user_id`

// UpdateNumInvites sets an invitation's cap and returns the invitation as left and
// whether the change applied. It returns ErrNotFound for an unknown invitation.
func (s *Store) UpdateNumInvites(
	ctx context.Context, id input.ID, n input.NumInvites, now time.Time, audit Audit,
) (Invitation, bool, error) {
	o := op{failed: CodeInvitationUpdateFailed, rejected: CodeInvitationUpdateRejected,
		description: invitationsDescription}

	type verdict struct {
		applied    bool
		invitation Invitation
	}

	// The update matches a refused change too, since that is how it reports why, so its change count cannot say
	// whether it applied. The event also requires the invitation to now hold the asked cap and not be revoked.
	// A trailing read on recovery_tokens reports a recovery id as uneditable rather than missing.
	results, err := s.run(ctx, o,
		Write(updateNumInvitesQuery, n.Int64(), n.Int64(), id.String(), now.Unix()).
			AuditedIf(audit, now, numInvitesApplied, id.String(), n.Int64(), now.Unix()),
		Read(readRecoveryInvitationQuery, id.String()),
	)
	if err != nil {
		return Invitation{}, false, err
	}

	if len(results[0].Rows) == 0 {
		recovery, recErr := one(results[len(results)-1].Rows, o, readInvitation)
		if recErr != nil {
			return Invitation{}, false, recErr
		}

		return recovery, false, nil
	}

	got, err := one(results[0].Rows, o, func(r *row) verdict {
		return verdict{applied: r.boolean(), invitation: readInvitation(r)}
	})
	if err != nil {
		return Invitation{}, false, err
	}

	return got.invitation, got.applied, nil
}

// numInvitesApplied holds when the cap update just before an event applied: the invitation is not revoked and
// holds the cap that was asked for. An update to the cap it already held is applied too. Its parameters are the
// invitation's id, the cap and the instant.
const numInvitesApplied = `EXISTS (SELECT 1 FROM invitations i JOIN secrets s ON s.id = i.id AND s.kind = i.kind
              WHERE i.id = ?1 AND i.num_invites = ?2
                AND (s.revoked_at IS NULL OR s.revoked_at > ?3))`

// revokeInvitationSecretQuery keeps the earlier of the stored time and now, so a
// revoke is never moved later and always takes effect at once. The kind in the
// WHERE stops it revoking any other secret.
const revokeInvitationSecretQuery = `
UPDATE secrets
SET revoked_at = min(COALESCE(revoked_at, ?1), ?1)
WHERE id = ?2 AND kind IN (?3, ?4)`

// firstRevokeInvitationSecretQuery revokes the invitation only if it is not revoked yet, so its
// change count says whether this call is the one that revoked it.
const firstRevokeInvitationSecretQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE id = ?2 AND kind IN (?3, ?4) AND revoked_at IS NULL`

// RevokeInvitation revokes an invitation as of now and returns it as left. It is
// idempotent and returns ErrNotFound for an unknown invitation.
func (s *Store) RevokeInvitation(ctx context.Context, id input.ID, now time.Time, audit Audit) (Invitation, error) {
	o := op{failed: CodeInvitationRevokeFailed, rejected: CodeInvitationRevokeRejected,
		description: invitationsDescription}

	results, err := s.run(ctx, o,
		Write(firstRevokeInvitationSecretQuery, now.Unix(), id.String(), KindInvitation, KindRecovery).
			Audited(audit, now),
		Write(revokeInvitationSecretQuery, now.Unix(), id.String(), KindInvitation, KindRecovery),
		Read(readInvitationQuery, id.String()),
	)
	if errors.Is(err, ErrConflict) {
		return Invitation{}, o.defect(err)
	}

	if err != nil {
		return Invitation{}, err
	}

	return one(results[2].Rows, o, readInvitation)
}
