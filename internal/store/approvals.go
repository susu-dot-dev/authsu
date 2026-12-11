package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
)

// Error codes of the approval operations.
const (
	CodeApprovalCreateFailed   = "approval_create_failed"
	CodeApprovalCreateRejected = "approval_create_rejected"
	CodeApprovalLookupFailed   = "approval_lookup_failed"
	CodeApprovalLookupRejected = "approval_lookup_rejected"
	CodeApprovalApproveFailed  = "approval_approve_failed"
	CodeApprovalApproveReject  = "approval_approve_rejected"
	CodeApprovalRejectFailed   = "approval_reject_failed"
	CodeApprovalRejectRejected = "approval_reject_rejected"
	CodeApprovalMatchFailed    = "approval_match_failed"
	CodeApprovalMatchRejected  = "approval_match_rejected"
	CodeApprovalRedeemFailed   = "approval_redeem_failed"
	CodeApprovalRedeemRejected = "approval_redeem_rejected"
)

const approvalsDescription = "approvals are temporarily unavailable"

// The level and target names the SQL compares with, written as text so a query is one constant a test can read.
// TestApprovalNamesAreInputs holds each to its definition in internal/input.
const (
	levelUser          = "user"
	levelOrgAdmin      = "org_admin"
	levelPlatformAdmin = "platform_admin"

	targetNone     = "none"
	targetKey      = "key"
	targetAgent    = "agent"
	targetMember   = "account"
	targetOrg      = "org"
	targetPlatform = "platform"
)

const (
	// ApprovalPendingTTL is how long an approval waits to be decided.
	ApprovalPendingTTL = 10 * time.Minute

	// ApprovalValidFor is how long an approval stays valid once approved.
	ApprovalValidFor = 5 * time.Minute

	// MaxOpenApprovals is the most approvals one account may have unexpired at once, so a stolen key cannot fill
	// the table.
	MaxOpenApprovals = 20

	// approvalSweep is the most expired rows one write deletes.
	approvalSweep = 50
)

var (
	// ErrApprovalDecided means the approval is already approved, so it can be neither approved nor rejected.
	ErrApprovalDecided = errors.New("approval is already approved")

	// ErrApprovalStanding means the owner does not hold the standing the approval asks for, or what it targets is
	// not theirs to ask about. It is one answer whether the target does not exist or belongs to someone else, so
	// asking for an approval reveals nothing the route itself would not.
	ErrApprovalStanding = errors.New("the account does not hold the standing the approval needs")

	// ErrApprovalTargetHidden is ErrApprovalStanding for a target the owner may not even see, or that does not exist:
	// the route answers it as it answers any subject it does not show.
	ErrApprovalTargetHidden = errors.New("the approval's target is not one the account may see")

	// ErrApprovalLimit means the account already has the most open approvals it may have.
	ErrApprovalLimit = errors.New("the account has the most open approvals it may have")

	errNoRequester = errors.New("an approval needs the credential that asked for it")

	errMisdeclared = errors.New("an approval's level and target do not make a request")
)

// Approval is a stored approval as its owner may read it.
type Approval struct {
	ID     string
	UserID string

	// Route, RequestHash and Details are what it covers, as stored; Details is a JSON object.
	Route       string
	RequestHash []byte
	Details     string

	// Level is the standing the owner must hold, and TargetKind and TargetID what the request acts on; TargetID
	// is "" for a kind that names nothing.
	Level      string
	TargetKind string
	TargetID   string

	// CreatedAt and ExpiresAt are Unix seconds; ExpiresAt ends the current state, pending or approved.
	CreatedAt int64
	ExpiresAt int64
	// ApprovedAt is nil while the approval is pending.
	ApprovedAt *int64

	// The Requester fields are the credential that asked, and what the connection showed of it; "" when unknown.
	RequesterKind      string
	RequesterSecretID  string
	RequesterAgentID   string
	RequesterIP        string
	RequesterUserAgent string
	RequesterCountry   string

	// The Approver fields are what the connection showed of the approval; "" while pending or unknown.
	ApproverIP        string
	ApproverUserAgent string
	ApproverCountry   string

	// SealingKey is the recipient the requester asked a later secret to be sealed to, in seal's wire form; nil when
	// there is none.
	SealingKey []byte
}

// readApproval reads a stored approval, and fails the row if its level and target are not a pairing that can be
// meant, so a damaged row is the service's failure and is never acted on.
func readApproval(r *row) Approval {
	// Fields are evaluated in order, which is the column order.
	approval := Approval{
		ID: r.text(), UserID: r.text(), Route: r.text(), RequestHash: r.blob(), Details: r.text(),
		CreatedAt: r.integer(), ExpiresAt: r.integer(), ApprovedAt: r.optInteger(),
		RequesterKind: r.text(), RequesterSecretID: r.text(), RequesterAgentID: r.optString(),
		RequesterIP: r.optString(), RequesterUserAgent: r.optString(), RequesterCountry: r.optString(),
		ApproverIP: r.optString(), ApproverUserAgent: r.optString(), ApproverCountry: r.optString(),
		SealingKey: r.optBlob(), Level: r.text(), TargetKind: r.text(), TargetID: r.optString(),
	}

	if r.err == nil {
		r.checkScope(approval.Level, approval.TargetKind, approval.TargetID)
	}

	return approval
}

// checkScope fails the row unless the level and the target, parsed as they are written, are a pairing that can be
// meant.
func (r *row) checkScope(rawLevel, kind, id string) {
	level, err := input.ParseApprovalLevel(rawLevel)
	if err == nil {
		var target input.ApprovalTarget

		target, err = input.ParseApprovalTarget(kind, id)
		if err == nil {
			err = input.CheckApprovalScope(level, target)
		}
	}

	if err != nil {
		r.failf("the stored approval is misdeclared: %v", err)
	}
}

// The standing an approval's owner must hold, read from the approval's own row so that what it was asked at is what
// it is checked at: an unrevoked account at the user level, a platform administrator at the platform level, and an
// administrator of the organization of its target at the org level. Every write that decides or uses an approval
// holds it, so an account demoted or revoked after asking can neither decide nor use what it asked.
//
// One text, spelled for the alias of the approvals row and the placeholder of the protected role each statement has;
// TestStandingSpellingsAreOneText holds them to it.
const (
	standingA = `EXISTS (SELECT 1 FROM users ou WHERE ou.id = a.user_id AND ou.revoked_at IS NULL
    AND (a.level = '` + levelUser + `'
         OR (a.level = '` + levelPlatformAdmin + `' AND ou.role = ?4)
         OR (a.level = '` + levelOrgAdmin + `'
             AND EXISTS (SELECT 1 FROM org_admins oa WHERE oa.user_id = ou.id AND oa.org_id =
                 CASE a.target_kind
                      WHEN '` + targetOrg + `' THEN a.target_id
                      WHEN '` + targetMember + `'
                          THEN (SELECT tu.org_id FROM users tu WHERE tu.id = a.target_id)
                 END))))`

	standingRow4 = `EXISTS (SELECT 1 FROM users ou WHERE ou.id = approvals.user_id AND ou.revoked_at IS NULL
    AND (approvals.level = '` + levelUser + `'
         OR (approvals.level = '` + levelPlatformAdmin + `' AND ou.role = ?4)
         OR (approvals.level = '` + levelOrgAdmin + `'
             AND EXISTS (SELECT 1 FROM org_admins oa WHERE oa.user_id = ou.id AND oa.org_id =
                 CASE approvals.target_kind
                      WHEN '` + targetOrg + `' THEN approvals.target_id
                      WHEN '` + targetMember + `'
                          THEN (SELECT tu.org_id FROM users tu WHERE tu.id = approvals.target_id)
                 END))))`

	standingRow5 = `EXISTS (SELECT 1 FROM users ou WHERE ou.id = approvals.user_id AND ou.revoked_at IS NULL
    AND (approvals.level = '` + levelUser + `'
         OR (approvals.level = '` + levelPlatformAdmin + `' AND ou.role = ?5)
         OR (approvals.level = '` + levelOrgAdmin + `'
             AND EXISTS (SELECT 1 FROM org_admins oa WHERE oa.user_id = ou.id AND oa.org_id =
                 CASE approvals.target_kind
                      WHEN '` + targetOrg + `' THEN approvals.target_id
                      WHEN '` + targetMember + `'
                          THEN (SELECT tu.org_id FROM users tu WHERE tu.id = approvals.target_id)
                 END))))`

	standingRow11 = `EXISTS (SELECT 1 FROM users ou WHERE ou.id = approvals.user_id AND ou.revoked_at IS NULL
    AND (approvals.level = '` + levelUser + `'
         OR (approvals.level = '` + levelPlatformAdmin + `' AND ou.role = ?11)
         OR (approvals.level = '` + levelOrgAdmin + `'
             AND EXISTS (SELECT 1 FROM org_admins oa WHERE oa.user_id = ou.id AND oa.org_id =
                 CASE approvals.target_kind
                      WHEN '` + targetOrg + `' THEN approvals.target_id
                      WHEN '` + targetMember + `'
                          THEN (SELECT tu.org_id FROM users tu WHERE tu.id = approvals.target_id)
                 END))))`
)

// sweepApprovalsQuery deletes a bounded number of expired rows. It runs first in every write, so the table is
// kept small without a job.
const sweepApprovalsQuery = `
DELETE FROM approvals WHERE id IN (SELECT id FROM approvals WHERE expires_at <= ?1 ORDER BY expires_at LIMIT ?2)`

// approvalReadQuery matches only an unexpired approval of this owner, who still holds the standing it was asked
// at, so another owner's, an expired one and an unknown id are one answer.
const approvalReadQuery = `
SELECT a.id AS id, a.user_id AS user_id, a.route AS route, a.request_hash AS request_hash, a.details AS details,
       a.created_at AS created_at, a.expires_at AS expires_at, a.approved_at AS approved_at,
       a.requester_kind AS requester_kind, a.requester_secret_id AS requester_secret_id,
       a.requester_agent_id AS requester_agent_id, a.requester_ip AS requester_ip,
       a.requester_user_agent AS requester_user_agent, a.requester_country AS requester_country,
       a.approver_ip AS approver_ip, a.approver_user_agent AS approver_user_agent,
       a.approver_country AS approver_country, a.sealing_key AS sealing_key,
       a.level AS level, a.target_kind AS target_kind, a.target_id AS target_id
FROM approvals a
WHERE a.id = ?1 AND a.user_id = ?2 AND a.expires_at > ?3
  AND ` + standingA

func approvalReadArgs(userID string, id input.ID, now time.Time) []any {
	return []any{id.String(), userID, now.Unix(), ProtectedRole}
}

// GetApproval returns the unexpired approval id of the account userID, or ErrNotFound.
func (s *Store) GetApproval(ctx context.Context, userID string, id input.ID, now time.Time) (Approval, error) {
	o := op{failed: CodeApprovalLookupFailed, rejected: CodeApprovalLookupRejected, description: approvalsDescription}

	return queryOne(ctx, s, o, Statement{Query: approvalReadQuery, Args: approvalReadArgs(userID, id, now)}, readApproval)
}

// A create's two statements each number their placeholders without a gap, so each has its own spelling of the
// conditions: the insert's has the owner at ?2, the protected role at ?15, the level at ?17, the target id at ?18 and
// its kind at ?19, the standing read's has them at ?1, ?3, ?5, ?6 and ?7. Two spellings of one policy are held to one
// meaning by TestTheCreateReadAgreesWithThePolicy.
//
// A key or an agent is the owner's when it exists and is theirs, revoked or not: the write the approval gates is the
// final gate. A member or an organization is theirs when they administer it, or at the platform level.
const (
	targetOwnedInsert = `(
  ?19 IN ('` + targetNone + `', '` + targetPlatform + `')
  OR (?19 = '` + targetKey + `'
      AND EXISTS (SELECT 1 FROM api_keys k
                  WHERE k.id = ?18 AND k.user_id = ?2 AND k.agent_id IS NULL))
  OR (?19 = '` + targetAgent + `'
      AND EXISTS (SELECT 1 FROM agents g WHERE g.id = ?18 AND g.user_id = ?2))
  OR (?19 IN ('` + targetMember + `', '` + targetOrg + `') AND ?17 = '` + levelPlatformAdmin + `')
  OR (?19 IN ('` + targetMember + `', '` + targetOrg + `')
      AND EXISTS (SELECT 1 FROM org_admins oa
                  WHERE oa.user_id = ?2
                    AND oa.org_id = CASE ?19
                        WHEN '` + targetOrg + `' THEN ?18
                        ELSE (SELECT tu.org_id FROM users tu WHERE tu.id = ?18) END)))`

	// levelHeldInsert is the level the owner holds. The org-admin level is held only over an account or an
	// organization, which targetOwnedInsert then requires the owner to administer.
	levelHeldInsert = `(?17 = '` + levelUser + `'
  OR (?17 = '` + levelOrgAdmin + `' AND ?19 IN ('` + targetMember + `', '` + targetOrg + `'))
  OR (?17 = '` + levelPlatformAdmin + `' AND u.role = ?15))`

	targetOwnedStanding = `(
  ?7 IN ('` + targetNone + `', '` + targetPlatform + `')
  OR (?7 = '` + targetKey + `'
      AND EXISTS (SELECT 1 FROM api_keys k
                  WHERE k.id = ?6 AND k.user_id = ?1 AND k.agent_id IS NULL))
  OR (?7 = '` + targetAgent + `'
      AND EXISTS (SELECT 1 FROM agents g WHERE g.id = ?6 AND g.user_id = ?1))
  OR (?7 IN ('` + targetMember + `', '` + targetOrg + `') AND ?5 = '` + levelPlatformAdmin + `')
  OR (?7 IN ('` + targetMember + `', '` + targetOrg + `')
      AND EXISTS (SELECT 1 FROM org_admins oa
                  WHERE oa.user_id = ?1
                    AND oa.org_id = CASE ?7
                        WHEN '` + targetOrg + `' THEN ?6
                        ELSE (SELECT tu.org_id FROM users tu WHERE tu.id = ?6) END)))`

	// targetSeenStanding says whether the owner may see the target even if they may not administer it, to tell a
	// hidden target from one that is seen and not theirs.
	targetSeenStanding = `(
  ?7 IN ('` + targetNone + `', '` + targetPlatform + `', '` + targetKey + `', '` + targetAgent + `')
  OR (?7 IN ('` + targetMember + `', '` + targetOrg + `') AND ?5 = '` + levelPlatformAdmin + `')
  OR (?7 IN ('` + targetMember + `', '` + targetOrg + `')
      AND EXISTS (SELECT 1 FROM users me WHERE me.id = ?1 AND (
          me.org_id = CASE ?7
              WHEN '` + targetOrg + `' THEN ?6
              ELSE (SELECT tu.org_id FROM users tu WHERE tu.id = ?6) END
          OR EXISTS (SELECT 1 FROM org_admins oa
                     WHERE oa.user_id = me.id AND oa.org_id = CASE ?7
                         WHEN '` + targetOrg + `' THEN ?6
                         ELSE (SELECT tu.org_id FROM users tu WHERE tu.id = ?6) END)))))`

	levelHeldStanding = `(?5 = '` + levelUser + `'
  OR (?5 = '` + levelOrgAdmin + `' AND ?7 IN ('` + targetMember + `', '` + targetOrg + `'))
  OR (?5 = '` + levelPlatformAdmin + `' AND u.role = ?3))`
)

// createApprovalQuery inserts only for an unrevoked account that holds the standing the level asks for, over a
// target that is its own to ask about, under the open-approval limit, counted in the write so two creates at the
// limit cannot both pass. Otherwise it inserts nothing, and createStandingQuery, which runs in the same batch,
// says which refused it.
const createApprovalQuery = `
INSERT INTO approvals (id, user_id, route, request_hash, details, sealing_key, requester_kind,
                       requester_secret_id, requester_agent_id, requester_ip, requester_user_agent,
                       requester_country, created_at, expires_at, level, target_kind, target_id)
SELECT ?1, u.id, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?17, ?19, ?18
FROM users u
WHERE u.id = ?2 AND u.revoked_at IS NULL AND ` + levelHeldInsert + ` AND ` + targetOwnedInsert + `
  AND (SELECT count(*) FROM approvals a WHERE a.user_id = u.id AND a.expires_at > ?13) < ?16`

// createStandingQuery runs after createApprovalQuery in its batch and reports the owner's state as the write saw
// it: whether the account is unrevoked, whether it holds the level, whether the target is its own, and whether it
// is under the limit. It is read only when the insert matched nothing, to choose which refusal to give. Its
// arguments are createStandingArgs: the owner, the instant, the protected role, the limit, the level, the target
// id and its kind.
const createStandingQuery = `
SELECT u.revoked_at IS NULL AS live,
       ` + levelHeldStanding + ` AS level_held,
       ` + targetOwnedStanding + ` AS target_owned,
       ` + targetSeenStanding + ` AS target_seen,
       (SELECT count(*) FROM approvals a WHERE a.user_id = u.id AND a.expires_at > ?2) < ?4 AS under_limit
FROM users u
WHERE u.id = ?1`

// NewApproval is a request that needs its owner's approval.
type NewApproval struct {
	// ID is the approval's id, from the caller's entropy.
	ID string
	// UserID is the account that must approve.
	UserID string

	Route       input.ApprovalRoute
	RequestHash input.RequestHash
	Details     input.ApprovalDetails

	// Level is the standing the owner must hold and Target what the request acts on. Both are bound into
	// RequestHash by the caller, and are checked here against the owner as the write sees them.
	Level  input.ApprovalLevel
	Target input.ApprovalTarget

	// SealingKey is the recipient the requester asked for, or the zero value.
	SealingKey input.PublicKey

	CreatedAt time.Time

	// Audit is the create's event, written in the same batch. Its credential, agent and client are what the
	// approval records of the requester, so it must name the credential the request presented, as Call.Audit does.
	Audit Audit
}

// createArgs are the arguments both statements of the create bind, in the order of their placeholders.
func createArgs(approval NewApproval, who Audit, created time.Time) []any {
	return []any{
		approval.ID, approval.UserID, approval.Route.String(), approval.RequestHash.Bytes(),
		approval.Details.String(), nullableBytes(approval.SealingKey.Recipient()), who.CredentialKind, who.SecretID,
		nullable(who.ActorAgentID), nullable(who.Client.IP()), nullable(who.Client.UserAgent()),
		nullable(who.Client.Country()), created.Unix(), expiryUnix(created, ApprovalPendingTTL), ProtectedRole,
		int64(MaxOpenApprovals), approval.Level.String(), nullable(approval.Target.ID()), approval.Target.Kind(),
	}
}

// createStandingArgs are the arguments of createStandingQuery.
func createStandingArgs(approval NewApproval, created time.Time) []any {
	return []any{
		approval.UserID, created.Unix(), ProtectedRole, int64(MaxOpenApprovals), approval.Level.String(),
		nullable(approval.Target.ID()), approval.Target.Kind(),
	}
}

type createStanding struct {
	live, levelHeld, targetOwned, targetSeen, underLimit bool
}

func readCreateStanding(r *row) createStanding {
	return createStanding{
		live: r.boolean(), levelHeld: r.boolean(), targetOwned: r.boolean(), targetSeen: r.boolean(),
		underLimit: r.boolean(),
	}
}

// CreateApproval stores a pending approval that expires ApprovalPendingTTL after CreatedAt. It returns
// ErrAccountRevoked for an account that is revoked or unknown, ErrApprovalStanding when the account does not hold
// the level or the target is not its own to ask about, and ErrApprovalLimit when it already has
// MaxOpenApprovals unexpired approvals. Nothing is written for any of them. A level and a target that
// input.CheckApprovalScope refuses are a defect of the caller, not a refusal of the account.
func (s *Store) CreateApproval(ctx context.Context, approval NewApproval) error {
	o := op{failed: CodeApprovalCreateFailed, rejected: CodeApprovalCreateRejected, description: approvalsDescription}
	who := approval.Audit

	if who.CredentialKind == "" || who.SecretID == "" {
		return o.defect(errNoRequester)
	}

	err := input.CheckApprovalScope(approval.Level, approval.Target)
	if err != nil {
		// The parser classes it as the client's mistake, but the level and the target were the server's own, so only
		// its text is kept: a wrapped refusal would be answered as the 400 it is.
		return o.defect(fmt.Errorf("%w: %s", errMisdeclared, err.Error()))
	}

	created := approval.CreatedAt
	args := createArgs(approval, who, created)

	results, err := s.run(ctx, o,
		Write(sweepApprovalsQuery, created.Unix(), int64(approvalSweep)),
		Write(createApprovalQuery, args...).Audited(who.Target(approval.ID), created),
		Read(createStandingQuery, createStandingArgs(approval, created)...),
	)
	if err != nil {
		return err
	}

	added, err := changedOnce(o, results[1])
	if err != nil || added {
		return err
	}

	return refusedApproval(o, results[2].Rows)
}

// refusedApproval is why an insert that matched nothing was refused, read off the standing the write saw.
func refusedApproval(o op, rows [][]any) error {
	standing, found, err := findRow(rows, o, readCreateStanding)

	switch {
	case err != nil:
		return err
	case !found, !standing.live:
		return ErrAccountRevoked
	case !standing.levelHeld:
		return ErrApprovalStanding
	case !standing.targetOwned && !standing.targetSeen:
		return ErrApprovalTargetHidden
	case !standing.targetOwned:
		return ErrApprovalStanding
	case !standing.underLimit:
		return ErrApprovalLimit
	default:
		return o.defect(fmt.Errorf("%w: an approval matched nothing for an account that may ask", errChanges))
	}
}

// expiryUnix is the end of a window of length d from at, in Unix seconds, never beyond what a JavaScript number
// holds exactly.
func expiryUnix(at time.Time, d time.Duration) int64 {
	return min(at.Add(d).Unix(), input.MaxSafeInteger)
}

// nullableBytes is b, or nil when b is empty, so an unset value is stored as NULL.
func nullableBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}

	return b
}

// approveQuery is the one write that approves. Every condition is in the WHERE: the owner, the request the
// challenge was bound to, a pending and unexpired row that exists by the approval time (the schema refuses an
// approval before its creation, so a clock that reads earlier is a refusal here and not a failed write), an owner
// who still holds the standing the approval was asked at, and a passkey of the same account, so no read before it
// can be raced. The expiry is moved to the end of the approved window.
const approveQuery = `
UPDATE approvals
SET approved_at = ?1, expires_at = ?2, proof_challenge = ?3, proof_credential_id = ?4,
    approver_ip = ?5, approver_user_agent = ?6, approver_country = ?7
WHERE id = ?8 AND user_id = ?9 AND request_hash = ?10 AND approved_at IS NULL AND created_at <= ?1 AND expires_at > ?1
  AND ` + standingRow11 + `
  AND EXISTS (SELECT 1 FROM credentials c WHERE c.id = ?4 AND c.user_id = approvals.user_id)`

// Approve is a passkey's approval of one approval.
type Approve struct {
	// UserID and ID name the approval; UserID must be its owner.
	UserID string
	ID     input.ID
	// RequestHash is the hash the signed challenge was bound to; the approval must still hold it.
	RequestHash input.RequestHash
	// ChallengeHash is the SHA-256 of the challenge the passkey signed; one challenge approves one approval.
	ChallengeHash []byte
	// CredentialRowID is the passkey that signed, which must belong to UserID.
	CredentialRowID string
	// At is when the approval is made, and the start of its validity.
	At time.Time
	// Audit is the approve's event, written with the change; its client is what the approval records of the approver.
	Audit Audit
}

// ApproveApproval approves a pending approval and returns it as left, valid until ApprovalValidFor after At. It
// returns ErrNotFound for an approval that is unknown, expired or another owner's, ErrApprovalDecided when it is
// already approved, and ErrConflict when it is still pending but the write could not stand (a replayed
// challenge, or a passkey that is no longer the owner's).
func (s *Store) ApproveApproval(ctx context.Context, in Approve) (Approval, error) {
	o := op{failed: CodeApprovalApproveFailed, rejected: CodeApprovalApproveReject, description: approvalsDescription}
	client := in.Audit.Client

	return s.decide(ctx, o, in.UserID, in.ID, in.At,
		Write(approveQuery, in.At.Unix(), expiryUnix(in.At, ApprovalValidFor), in.ChallengeHash, in.CredentialRowID,
			nullable(client.IP()), nullable(client.UserAgent()), nullable(client.Country()), in.ID.String(), in.UserID,
			in.RequestHash.Bytes(), ProtectedRole).Audited(in.Audit.Target(in.ID.String()), in.At))
}

// rejectQuery deletes only a pending, unexpired approval of its owner, who still holds its standing.
const rejectQuery = `
DELETE FROM approvals
WHERE id = ?1 AND user_id = ?2 AND approved_at IS NULL AND expires_at > ?3
  AND ` + standingRow4

// RejectApproval deletes a pending approval. It returns ErrNotFound for one that is unknown, expired or another
// owner's, and ErrApprovalDecided for one already approved.
func (s *Store) RejectApproval(
	ctx context.Context, userID string, id input.ID, now time.Time, audit Audit,
) error {
	o := op{failed: CodeApprovalRejectFailed, rejected: CodeApprovalRejectRejected, description: approvalsDescription}

	_, err := s.decide(ctx, o, userID, id, now,
		Write(rejectQuery, id.String(), userID, now.Unix(), ProtectedRole).Audited(audit.Target(id.String()), now))

	return err
}

// decide runs a write that decides an approval, with the sweep before it and a read of the row after it in the
// same batch. A write that matched nothing is explained by that read: no row is not found, an approved row is
// decided, and a pending one is a write that could not stand.
func (s *Store) decide(
	ctx context.Context, o op, userID string, id input.ID, now time.Time, write Statement,
) (Approval, error) {
	results, err := s.run(ctx, o,
		Write(sweepApprovalsQuery, now.Unix(), int64(approvalSweep)),
		write,
		Read(approvalReadQuery, approvalReadArgs(userID, id, now)...),
	)
	if err != nil {
		return Approval{}, err
	}

	applied, err := changedOnce(o, results[1])
	if err != nil {
		return Approval{}, err
	}

	left, standing, err := findRow(results[2].Rows, o, readApproval)
	if err != nil {
		return Approval{}, err
	}

	switch {
	case applied:
		return left, nil
	case !standing:
		return Approval{}, ErrNotFound
	case left.ApprovedAt != nil:
		return Approval{}, ErrApprovalDecided
	default:
		return Approval{}, ErrConflict
	}
}

// matchApprovalQuery finds the owner's unexpired approval of exactly this request. The hash binds the
// administrator, the route and the parsed request, so the id, the owner and the hash together are one request. An
// approved row sorts before a pending one, and the newest first within each, so a request that was approved is
// found rather than a duplicate that was made while it waited.
const matchApprovalQuery = `
SELECT a.id AS id, a.approved_at AS approved_at
FROM approvals a
WHERE a.user_id = ?1 AND a.request_hash = ?2 AND a.expires_at > ?3
  AND ` + standingA + `
ORDER BY a.approved_at IS NULL, a.created_at DESC, a.id DESC
LIMIT 1`

// ApprovalMatch is the approval a request found: the one that covers it, or the one waiting for its administrator.
type ApprovalMatch struct {
	// ID is the approval.
	ID string
	// Approved is whether the administrator has approved it. An approved match is redeemed before the attempt it covers.
	Approved bool
}

// MatchApproval finds the unexpired approval the administrator userID holds for exactly the request hash, and
// reports false when there is none. It reads; RedeemApproval uses it up.
func (s *Store) MatchApproval(
	ctx context.Context, userID string, hash input.RequestHash, now time.Time,
) (ApprovalMatch, bool, error) {
	o := op{failed: CodeApprovalMatchFailed, rejected: CodeApprovalMatchRejected, description: approvalsDescription}

	return find(ctx, s, o,
		Read(matchApprovalQuery, userID, hash.Bytes(), now.Unix(), ProtectedRole),
		func(r *row) ApprovalMatch {
			id, approvedAt := r.text(), r.optInteger()

			return ApprovalMatch{ID: id, Approved: approvedAt != nil}
		})
}

// redeemApprovalQuery deletes the one approved, unexpired approval of this owner for this request, who must still
// hold the standing it was asked at, so an approval is used once and only while its owner still holds the standing
// it was given for.
const redeemApprovalQuery = `
DELETE FROM approvals
WHERE id = ?1 AND user_id = ?2 AND request_hash = ?3 AND approved_at IS NOT NULL AND expires_at > ?4
  AND ` + standingRow5

// Redeem is an approved approval being used for the one attempt it covers.
type Redeem struct {
	// ID and UserID name the approval and its owner.
	ID     string
	UserID string
	// RequestHash is the request the approval covers; the attempt holds the same one.
	RequestHash input.RequestHash
	// At is the instant of the attempt.
	At time.Time
	// Audit is the use's event, written only if the approval was there to delete. It names the credential that
	// presents the approval.
	Audit Audit
}

// RedeemApproval deletes an approved approval and records its use, in one batch of its own, before the attempt it
// covers. It reports whether the approval was there: false means it was used by another request, expired, or its
// administrator was demoted or revoked, and the caller treats that as having no approval.
func (s *Store) RedeemApproval(ctx context.Context, in Redeem) (bool, error) {
	o := op{failed: CodeApprovalRedeemFailed, rejected: CodeApprovalRedeemRejected, description: approvalsDescription}

	results, err := s.run(ctx, o,
		Write(redeemApprovalQuery, in.ID, in.UserID, in.RequestHash.Bytes(), in.At.Unix(), ProtectedRole).
			Audited(in.Audit.Approved(in.ID).Target(in.ID), in.At))
	if err != nil {
		return false, err
	}

	return changedOnce(o, results[0])
}
