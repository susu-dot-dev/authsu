package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes of the recovery operations.
const (
	CodeRecoveryCreateFailed   = "recovery_create_failed"
	CodeRecoveryCreateRejected = "recovery_create_rejected"
	CodeRecoveryLookupFailed   = "recovery_lookup_failed"
	CodeRecoveryLookupRejected = "recovery_lookup_rejected"
	CodeRecoveryRedeemFailed   = "recovery_redeem_failed"
	CodeRecoveryRedeemRejected = "recovery_redeem_rejected"
)

const descRecoveryUnavailable = "account recovery is temporarily unavailable"

// ErrRecoveryTargetUnavailable means a recovery was asked for an account that does not exist, is revoked or is a
// platform administrator as of the write, and nothing was created. It deliberately does not wrap ErrConflict.
var ErrRecoveryTargetUnavailable = errors.New("the account cannot be recovered")

// recoveryTargetFailure is the NOT NULL failure text that identifies a target that cannot be recovered.
const recoveryTargetFailure = "NOT NULL constraint failed: recovery_tokens.target_user_id"

// recoveryCreatorFailure is the NOT NULL failure text that identifies a revoked or unknown creator.
const recoveryCreatorFailure = "NOT NULL constraint failed: recovery_tokens.kind"

// revokeOpenRecoveryQuery revokes the recovery tokens of an account that are neither redeemed nor already
// revoked, so a new one replaces them in the same batch.
const revokeOpenRecoveryQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE kind = ?2 AND revoked_at IS NULL
  AND id IN (SELECT r.id FROM recovery_tokens r WHERE r.target_user_id = ?3 AND r.redeemed_at IS NULL)`

// insertRecoveryQuery requires the creator to be unrevoked and the target to be unrevoked and not a platform
// administrator at this write. A creator that fails leaves kind NULL and a target that fails leaves target_user_id
// NULL; either NOT NULL fails and rolls the batch back, secret and revocations included, and the column it names
// says which.
const insertRecoveryQuery = `
INSERT INTO recovery_tokens (id, kind, target_user_id, created_by)
VALUES (?1,
        (SELECT ?2 FROM users c WHERE c.id = ?5 AND c.revoked_at IS NULL),
        (SELECT t.id FROM users t WHERE t.id = ?3 AND t.revoked_at IS NULL AND t.role <> ?4),
        ?5)`

// NewRecovery is a recovery invitation to create; the token arrives as its hash.
type NewRecovery struct {
	// ID is a UUIDv7, also the secret's id.
	ID string

	TokenHash []byte

	// TargetUserID is the account the recovery restores.
	TargetUserID input.ID

	ExpiresAt input.Expiry

	CreatedBy string

	CreatedAt time.Time

	// Audit is the create's event, written in the same batch.
	Audit Audit
}

// CreateRecoveryInvitation writes the recovery invitation, revoking the account's earlier open one, and returns it
// as stored. It creates nothing and returns ErrRecoveryTargetUnavailable when the account cannot be recovered as of
// the write, or ErrAccountRevoked when the creator is revoked.
func (s *Store) CreateRecoveryInvitation(ctx context.Context, recovery NewRecovery) (Invitation, error) {
	o := op{failed: CodeRecoveryCreateFailed, rejected: CodeRecoveryCreateRejected, description: descRecoveryUnavailable}

	created := recovery.CreatedAt.Unix()

	return outcome(result.Of(s.run(ctx, o,
		Write(revokeOpenRecoveryQuery, created, KindRecovery, recovery.TargetUserID.String()),
		insertSecret(recovery.ID, KindRecovery, recovery.TokenHash, recovery.ExpiresAt.Unix(), created),
		Write(insertRecoveryQuery, recovery.ID, KindRecovery, recovery.TargetUserID.String(),
			ProtectedRole, recovery.CreatedBy).
			AlwaysAudited(recovery.Audit, recovery.CreatedAt),
		Read(readRecoveryInvitationQuery, recovery.ID),
	)).
		MapErr(func(err error) error { return recoveryCreateRefused(o, err) }).
		Then(func(results []Result) (Invitation, error) {
			return one(results[len(results)-1].Rows, o, readInvitation)
		}).
		MapErr(func(err error) error {
			if errors.Is(err, ErrNotFound) {
				return o.defect(fmt.Errorf("%w: the recovery just written was not found", errRowCount))
			}

			return err
		}),
	)
}

func recoveryCreateRefused(o op, err error) error {
	switch {
	case !errors.Is(err, ErrConflict):
		return err
	case failedOn(err, recoveryCreatorFailure):
		return fmt.Errorf("%w: %s", ErrAccountRevoked, err.Error())
	case failedOn(err, recoveryTargetFailure):
		return fmt.Errorf("%w: %s", ErrRecoveryTargetUnavailable, err.Error())
	default:
		// The sentinel is not kept: a feature must not see this as the client's conflict.
		return o.defect(fmt.Errorf("%w: %s", errGeneratedValueTaken, err.Error()))
	}
}

// recoverable is what every statement about redeeming a recovery shares: the invitation the code names is
// unredeemed and active, and its account is unrevoked, not a platform administrator, and holds the email. ?1 is the
// code's hash, ?2 the secret kind, ?3 the instant, ?4 the protected role and ?5 the email. A caller appends its
// own conditions and numbers its own values from ?6.
const recoverable = `
FROM secrets s
JOIN recovery_tokens r ON r.id = s.id AND r.kind = s.kind
JOIN users u ON u.id = r.target_user_id
WHERE s.hash = ?1 AND s.kind = ?2
  AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3
  AND r.redeemed_at IS NULL
  AND u.revoked_at IS NULL AND u.role <> ?4
  AND u.email = ?5`

const recoveryAccountQuery = `
SELECT u.id AS id, u.user_handle AS user_handle, u.name AS name` + recoverable

// RecoveryAccount is the account a redeemable recovery code and email name.
type RecoveryAccount struct {
	UserID string

	// UserHandle is the WebAuthn user handle every passkey of the account carries.
	UserHandle []byte

	Name string
}

// FindRecoveryAccount returns the account the recovery code names when the code is redeemable at now and email is
// the account's own, and false otherwise (unknown, redeemed, revoked, expired and a different email are
// indistinguishable). It is advisory: RecoverAccount re-checks in its write.
func (s *Store) FindRecoveryAccount(
	ctx context.Context, token input.InvitationToken, email input.Email, now time.Time,
) (RecoveryAccount, bool, error) {
	o := op{failed: CodeRecoveryLookupFailed, rejected: CodeRecoveryLookupRejected, description: descRecoveryUnavailable}

	return find(ctx, s, o,
		Statement{Query: recoveryAccountQuery, Args: []any{
			token.Hash(), KindRecovery, now.Unix(), ProtectedRole, email.String(),
		}},
		func(r *row) RecoveryAccount {
			// Fields are evaluated in order, which is the column order.
			return RecoveryAccount{UserID: r.text(), UserHandle: r.blob(), Name: r.text()}
		})
}

// insertRecoveredCredentialQuery stores the new passkey for the account the recovery names. When the recovery is not
// redeemable the subselect is NULL, user_id's NOT NULL fails, and the whole batch rolls back.
const insertRecoveredCredentialQuery = `
INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at)
VALUES (?6, ?7, (SELECT u.id` + recoverable + ` AND u.id = ?8), ?9, ?10, ?11, ?3)`

// deleteOtherCredentialsQuery removes every passkey of the account but the new one. Its sessions go with them.
const deleteOtherCredentialsQuery = `DELETE FROM credentials WHERE user_id = ?1 AND id <> ?2`

// redeemRecoveryQuery marks the recovery used. It stands in the batch after the credential insert, which has
// already failed the batch unless the same conditions held.
const redeemRecoveryQuery = `
UPDATE recovery_tokens SET redeemed_at = ?3
WHERE id = (SELECT r.id` + recoverable + ` AND u.id = ?6) AND redeemed_at IS NULL`

// NewRecoveredPasskey is the passkey that replaces all others, as a recovery finishes.
type NewRecoveredPasskey struct {
	Token input.InvitationToken

	Email input.Email

	// UserID is the account FindRecoveryAccount returned; the write refuses a recovery that no longer names it.
	UserID string

	CredentialRowID string
	CredentialID    []byte
	PublicKey       []byte
	Flags           uint8
	AAGUID          string
	Transports      []string

	// At is also the instant the recovery's expiry is checked against.
	At time.Time

	// Audit is the recovery's event, written in the same batch.
	Audit Audit
}

// RecoverAccount stores the passkey, deletes the account's other passkeys and the sessions they started, and marks
// the recovery used, in one batch. It returns ErrConflict when the recovery cannot be redeemed.
func (s *Store) RecoverAccount(ctx context.Context, key NewRecoveredPasskey) error {
	o := op{failed: CodeRecoveryRedeemFailed, rejected: CodeRecoveryRedeemRejected, description: descRecoveryUnavailable}

	metadataJSON, err := s.marshal(passkeyMetadata(key.AAGUID, key.Transports))
	if err != nil {
		return o.defect(fmt.Errorf("encode credential metadata: %w", err))
	}

	at := key.At.Unix()
	conditions := []any{key.Token.Hash(), KindRecovery, at, ProtectedRole, key.Email.String()}

	_, err = s.run(ctx, o,
		Write(insertRecoveredCredentialQuery, append(conditions,
			key.CredentialRowID, key.CredentialID, key.UserID, key.PublicKey, int64(key.Flags), string(metadataJSON))...),
		Write(deleteOtherCredentialsQuery, key.UserID, key.CredentialRowID),
		Write(redeemRecoveryQuery, append(conditions, key.UserID)...).
			Audited(key.Audit, key.At).
			withSecretHash(KindRecovery, key.Token.Hash()),
	)

	return err
}
