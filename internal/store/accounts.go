package store

import (
	"context"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
)

// Error codes of the account operations.
const (
	CodeInvitationCheckFailed      = "registration_invitation_check_failed"
	CodeInvitationCheckRejected    = "registration_invitation_check_rejected"
	CodeRegistrationAcceptFailed   = "registration_accept_failed"
	CodeRegistrationAcceptRejected = "registration_accept_rejected"
	CodeCredentialLookupFailed     = "login_credential_lookup_failed"   //nolint:gosec // an error code, not a credential
	CodeCredentialLookupRejected   = "login_credential_lookup_rejected" //nolint:gosec // an error code, not a credential
)

const descRegistrationUnavailable = "registration is temporarily unavailable"

// invitationQuery is an advisory read; CreateAccount's write re-checks everything.
// The first-run invitation need not be stored yet (see insertFirstRunSecretQuery),
// and a NULL configured hash never matches. See docs/first_run_design.md.
const invitationQuery = `
SELECT type FROM (
  SELECT i.type AS type
  FROM secrets s
  JOIN invitations i ON i.id = s.id AND i.kind = s.kind
  WHERE s.hash = ?
    AND s.kind = ?
    AND ` + activeSecretPredicate + `
    AND i.uses < i.num_invites
    AND (i.type <> ? OR NOT EXISTS (SELECT 1 FROM users))
  UNION ALL
  SELECT ? AS type
  WHERE ? = ?
    AND NOT EXISTS (SELECT 1 FROM invitations)
    AND NOT EXISTS (SELECT 1 FROM users)
)`

// RedeemableInvitationType returns the type of the invitation the token names
// when it is redeemable at now, and false otherwise (unknown, spent, revoked and
// expired are indistinguishable). firstRun is the configured first-run token, or
// nil. It is advisory: CreateAccount re-checks in its write.
func (s *Store) RedeemableInvitationType(
	ctx context.Context, token input.InvitationToken, firstRun *input.InvitationToken, now time.Time,
) (string, bool, error) {
	o := op{failed: CodeInvitationCheckFailed, rejected: CodeInvitationCheckRejected,
		description: descRegistrationUnavailable}

	unix := now.Unix()

	return find(ctx, s, o,
		Statement{Query: invitationQuery, Args: []any{
			token.Hash(), KindInvitation, unix, unix, InvitationFirstRun,
			InvitationFirstRun, token.Hash(), configuredHash(firstRun),
		}},
		func(r *row) string { return r.text() })
}

// configuredHash is nil (SQL NULL, which equals nothing) when no first-run token is configured.
func configuredHash(firstRun *input.InvitationToken) any {
	if firstRun == nil {
		return nil
	}

	return firstRun.Hash()
}

// preRegisterQuery is invitationQuery plus the organization and role the invitation
// names; the redeemable conditions must stay identical to it.
const preRegisterQuery = `
SELECT type, org_name, org_role FROM (
  SELECT i.type AS type, g.name AS org_name, o.role AS org_role
  FROM secrets s
  JOIN invitations i ON i.id = s.id AND i.kind = s.kind
  LEFT JOIN invitation_orgs o ON o.invitation_id = i.id
  LEFT JOIN orgs g ON g.id = o.org_id AND g.kind = o.kind
  WHERE s.hash = ?
    AND s.kind = ?
    AND ` + activeSecretPredicate + `
    AND i.uses < i.num_invites
    AND (i.type <> ? OR NOT EXISTS (SELECT 1 FROM users))
  UNION ALL
  SELECT ? AS type, NULL AS org_name, NULL AS org_role
  WHERE ? = ?
    AND NOT EXISTS (SELECT 1 FROM invitations)
    AND NOT EXISTS (SELECT 1 FROM users)
)`

// InvitationOffer is what a redeemable invitation offers the person who registers with it.
type InvitationOffer struct {
	Type string

	// OrgName and OrgRole are nil when the invitation names no organization.
	OrgName *string
	OrgRole *string
}

// InvitationOffer is RedeemableInvitationType returning the whole offer. It is advisory.
func (s *Store) InvitationOffer(
	ctx context.Context, token input.InvitationToken, firstRun *input.InvitationToken, now time.Time,
) (InvitationOffer, bool, error) {
	o := op{failed: CodeInvitationCheckFailed, rejected: CodeInvitationCheckRejected,
		description: descRegistrationUnavailable}

	unix := now.Unix()

	return find(ctx, s, o,
		Statement{Query: preRegisterQuery, Args: []any{
			token.Hash(), KindInvitation, unix, unix, InvitationFirstRun,
			InvitationFirstRun, token.Hash(), configuredHash(firstRun),
		}},
		func(r *row) InvitationOffer {
			// Fields are evaluated in order, which is the column order.
			return InvitationOffer{Type: r.text(), OrgName: r.optText(), OrgRole: r.optText()}
		})
}

// insertFirstRunSecretQuery creates the first-run invitation's secret only for the
// configured token on an empty database. The conditions stay in the insert so two
// racing first registrations cannot both pass. See docs/first_run_design.md.
//
//nolint:gosec // SQL naming the secrets table, not a credential
const insertFirstRunSecretQuery = `
INSERT INTO secrets (id, kind, hash, expires_at, created_at)
SELECT ?, ?, ?, ?, ?
WHERE ? = ?
  AND NOT EXISTS (SELECT 1 FROM invitations)
  AND NOT EXISTS (SELECT 1 FROM users)`

// insertFirstRunInvitationQuery writes the invitation row only if the previous
// statement wrote this call's secret (the id is fresh per call), so the two stand
// or fall together.
const insertFirstRunInvitationQuery = `
INSERT INTO invitations (id, kind, type, label, num_invites)
SELECT ?, ?, ?, ?, 1
WHERE EXISTS (SELECT 1 FROM secrets WHERE id = ? AND kind = ?)`

// insertPersonalOrgQuery runs before insertUserQuery so the immediate foreign
// key on users.(org_id, org_kind) is satisfied when the invitation names no
// organization. If a later statement fails, the batch rolls this insert back.
const insertPersonalOrgQuery = `
INSERT INTO orgs (id, kind, name, created_by, created_at)
SELECT ?, ?, ?, ?, ?
FROM secrets s
JOIN invitations i ON i.id = s.id AND i.kind = s.kind
WHERE s.hash = ?
  AND s.kind = ?
  AND i.type = ?
  AND ` + activeSecretPredicate + `
  AND i.uses < i.num_invites
  AND (i.type <> ? OR NOT EXISTS (SELECT 1 FROM users))
  AND NOT EXISTS (SELECT 1 FROM invitation_orgs o WHERE o.invitation_id = i.id)`

// insertUserQuery is the point of acceptance: the invitation's conditions, plus the
// type the caller read, stay in the insert so concurrent redemptions cannot both pass.
// See docs/registration_design.md.
const insertUserQuery = `
INSERT INTO users (id, user_handle, role, name, email, picture, created_at, org_id)
SELECT ?, ?, ?, ?, ?, ?, ?,
       COALESCE((SELECT o.org_id FROM invitation_orgs o WHERE o.invitation_id = i.id), ?)
FROM secrets s
JOIN invitations i ON i.id = s.id AND i.kind = s.kind
WHERE s.hash = ?
  AND s.kind = ?
  AND i.type = ?
  AND ` + activeSecretPredicate + `
  AND i.uses < i.num_invites
  AND (i.type <> ? OR NOT EXISTS (SELECT 1 FROM users))`

// redeemInvitationQuery increments the invitation's uses counter once insertUserQuery
// has written the account.
const redeemInvitationQuery = `
UPDATE invitations
SET uses = uses + 1
WHERE id = (SELECT s.id FROM secrets s WHERE s.hash = ? AND s.kind = ?)
  AND uses < num_invites
  AND EXISTS (SELECT 1 FROM users u WHERE u.id = ?)`

// insertOrgAdminQuery makes the new user an administrator only if they created their
// organization or the invitation used to register names it with the administrator role.
const insertOrgAdminQuery = `
INSERT INTO org_admins (org_id, user_id, created_at)
SELECT u.org_id, u.id, ?
FROM users u
WHERE u.id = ?
  AND (EXISTS (SELECT 1 FROM orgs g WHERE g.id = u.org_id AND g.created_by = u.id)
       OR EXISTS (SELECT 1 FROM secrets s
                  JOIN invitation_orgs o ON o.invitation_id = s.id
                  WHERE s.hash = ? AND s.kind = ? AND o.org_id = u.org_id AND o.role = ?))`

// insertCredentialQuery stores the passkey for the user just created. When the user
// insert matched nothing the subselect is NULL, user_id's NOT NULL fails, and the
// whole batch rolls back.
//
//nolint:gosec // SQL naming the credentials table, not a credential
const insertCredentialQuery = `
INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at)
VALUES (?, ?, (SELECT id FROM users WHERE user_handle = ?), ?, ?, ?, ?)`

// credentialMetadata is credentials.metadata.
type credentialMetadata struct {
	Format     string   `json:"fmt"`
	AAGUID     string   `json:"aaguid"`
	Transports []string `json:"transports"`
}

func passkeyMetadata(aaguid string, transports []string) credentialMetadata {
	if transports == nil {
		transports = []string{}
	}
	return credentialMetadata{Format: attestationFormat, AAGUID: aaguid, Transports: transports}
}

const attestationFormat = "none"

// NewAccount is an account and its first passkey, as registration finishes.
type NewAccount struct {
	UserID string

	UserHandle []byte

	// Role is chosen from the invitation's type.
	Role string

	// OrgID and OrgName are the personal organization created when the
	// invitation names none; unused otherwise.
	OrgID   string
	OrgName input.OrgName

	Name input.AccountName

	Email input.Email

	// Picture is the account's initial built-in picture descriptor, or zero for none.
	Picture input.Picture

	// InvitationType is the type read with RedeemableInvitationType; the write
	// refuses an invitation that no longer has it.
	Token          input.InvitationToken
	InvitationType string

	// FirstRun is the configured first-run token, or nil. When Token equals it
	// on an empty database, the write creates the first-run invitation from the
	// FirstRun fields.
	FirstRun          *input.InvitationToken
	FirstRunID        string
	FirstRunLabel     string
	FirstRunExpiresAt time.Time

	// The authenticator's report; AAGUID is in canonical text form.
	CredentialRowID string
	CredentialID    []byte
	PublicKey       []byte
	Flags           uint8
	AAGUID          string
	Transports      []string

	// CreatedAt is also the time the invitation's expiry is checked against.
	CreatedAt time.Time

	// Audit is the registration's event, written in the same batch.
	Audit Audit
}

// CreateAccount creates the account, its organization and its passkey in one
// batch, creating the first-run invitation first when the token is the configured
// one. It returns ErrConflict when the invitation cannot be redeemed or the
// registration was already submitted. See docs/registration_design.md.
func (s *Store) CreateAccount(ctx context.Context, account NewAccount) error {
	o := op{failed: CodeRegistrationAcceptFailed, rejected: CodeRegistrationAcceptRejected,
		description: descRegistrationUnavailable}

	metadataJSON, err := s.marshal(passkeyMetadata(account.AAGUID, account.Transports))
	if err != nil {
		return o.defect(fmt.Errorf("encode credential metadata: %w", err))
	}

	created := account.CreatedAt.Unix()

	_, err = s.run(ctx, o,
		Statement{Query: insertFirstRunSecretQuery, Args: []any{
			account.FirstRunID, KindInvitation, account.Token.Hash(), account.FirstRunExpiresAt.Unix(), created,
			account.Token.Hash(), configuredHash(account.FirstRun),
		}},
		Statement{Query: insertFirstRunInvitationQuery, Args: []any{
			account.FirstRunID, KindInvitation, InvitationFirstRun, account.FirstRunLabel,
			account.FirstRunID, KindInvitation,
		}},
		Statement{Query: insertPersonalOrgQuery, Args: []any{
			account.OrgID, OrgKindStandard, account.OrgName.String(), account.UserID, created,
			account.Token.Hash(), KindInvitation, account.InvitationType, created, created, InvitationFirstRun,
		}},
		Statement{Query: insertUserQuery, Args: []any{
			account.UserID, account.UserHandle, account.Role, account.Name.String(), account.Email.String(),
			account.Picture.Stored().Descriptor, created, account.OrgID,
			account.Token.Hash(), KindInvitation, account.InvitationType, created, created, InvitationFirstRun,
		}},
		Statement{Query: redeemInvitationQuery, Args: []any{
			account.Token.Hash(), KindInvitation, account.UserID,
		}},
		Statement{Query: insertOrgAdminQuery, Args: []any{
			created, account.UserID, account.Token.Hash(), KindInvitation, OrgRoleAdmin,
		}},
		// The credential insert fails the batch when no account was written, so it is the one the event follows.
		Write(insertCredentialQuery, account.CredentialRowID, account.CredentialID, account.UserHandle,
			account.PublicKey, int64(account.Flags), string(metadataJSON), created).
			AlwaysAudited(account.Audit, account.CreatedAt).
			withSecretHash(KindInvitation, account.Token.Hash()),
	)

	return err
}

// credentialQuery excludes revoked accounts so login cannot tell them from an
// unknown credential.
//
//nolint:gosec // SQL naming the credentials table, not a credential
const credentialQuery = `
SELECT c.id AS id, c.user_id AS user_id, c.public_key AS public_key, c.flags AS flags,
       u.user_handle AS user_handle, u.role AS role
FROM credentials c
JOIN users u ON u.id = c.user_id
WHERE c.credential_id = ?
  AND u.revoked_at IS NULL`

// Credential is a passkey with what login needs of its account.
type Credential struct {
	ID string

	UserID string

	PublicKey []byte

	Flags uint8

	UserHandle []byte

	Role string
}

// CredentialByID finds the passkey a credential id names; false when unknown or its account is revoked.
func (s *Store) CredentialByID(ctx context.Context, credentialID []byte) (Credential, bool, error) {
	o := op{failed: CodeCredentialLookupFailed, rejected: CodeCredentialLookupRejected,
		description: "login is temporarily unavailable"}

	return find(ctx, s, o, Statement{Query: credentialQuery, Args: []any{credentialID}},
		func(r *row) Credential {
			// Fields are evaluated in order, which is the column order.
			return Credential{
				ID: r.text(), UserID: r.text(), PublicKey: r.blob(), Flags: r.octet(),
				UserHandle: r.blob(), Role: r.text(),
			}
		})
}
