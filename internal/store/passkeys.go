package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const (
	// EnrollmentFreshness bounds the age of the passkey login that authorizes enrollment.
	EnrollmentFreshness = 5 * time.Minute
	// MaxAccountPasskeys counts the first credential as well as additional ones.
	MaxAccountPasskeys = 10

	// CodePasskeyEnrollmentFailed identifies an unavailable store.
	CodePasskeyEnrollmentFailed = "passkey_enrollment_failed"
	// CodePasskeyEnrollmentRejected identifies a malformed database result.
	CodePasskeyEnrollmentRejected = "passkey_enrollment_rejected"
)

// ErrPasskeyLimit means a current authorized account is already at its credential limit.
var ErrPasskeyLimit = errors.New("account has reached its passkey limit")

// The login ceremony requires user verification. Its session and the credential
// that proved it must still belong to the same active user at the time of the
// write. A secret of any other kind cannot satisfy this join.
const enrollmentAccount = `WITH account AS (
  SELECT u.id AS id, u.user_handle AS user_handle, u.profile AS profile
  FROM sessions x JOIN secrets s ON s.id = x.id AND s.kind = x.kind
  JOIN users u ON u.id = x.user_id
  JOIN credentials proof ON proof.id = x.credential_id AND proof.user_id = u.id
  WHERE u.id = ?1 AND x.id = ?2 AND u.revoked_at IS NULL
    AND s.expires_at > ?3 AND (s.revoked_at IS NULL OR s.revoked_at > ?3)
    AND s.created_at > ?4 AND s.created_at <= ?3
) `

const enrollmentOptionsQuery = enrollmentAccount + `
SELECT a.user_handle AS user_handle,
       coalesce(json_extract(a.profile, '$.name'), '') AS name,
       coalesce(json_extract(a.profile, '$.email'), '') AS email, c.credential_id AS credential_id
FROM account a JOIN credentials c ON c.user_id = a.id ORDER BY c.id LIMIT ?5`

// EnrollmentAccount supplies WebAuthn's existing user handle and exclusion list.
type EnrollmentAccount struct {
	UserHandle    []byte
	CredentialIDs [][]byte
	Name          string
	Email         string
}

type enrollmentRow struct {
	handle     []byte
	name       string
	email      string
	credential []byte
}

func enrollmentOp() op {
	return op{failed: CodePasskeyEnrollmentFailed, rejected: CodePasskeyEnrollmentRejected,
		description: "passkey enrollment is temporarily unavailable"}
}

// PasskeyEnrollment describes the account named by a recent login. A stale
// session learns neither the account's credentials nor whether it is at its cap.
func (s *Store) PasskeyEnrollment(
	ctx context.Context, userID, sessionID string, now time.Time,
) (EnrollmentAccount, bool, error) {
	rows, err := queryAll(ctx, s, enrollmentOp(), Statement{Query: enrollmentOptionsQuery,
		Args: []any{userID, sessionID, now.Unix(), now.Add(-EnrollmentFreshness).Unix(), int64(MaxAccountPasskeys)}},
		func(r *row) enrollmentRow {
			return enrollmentRow{handle: r.blob(), name: r.text(), email: r.text(), credential: r.blob()}
		})
	if err != nil || len(rows) == 0 {
		return EnrollmentAccount{}, false, err
	}
	if len(rows) >= MaxAccountPasskeys {
		return EnrollmentAccount{}, false, ErrPasskeyLimit
	}
	account := EnrollmentAccount{UserHandle: rows[0].handle, Name: rows[0].name, Email: rows[0].email,
		CredentialIDs: make([][]byte, 0, len(rows))}
	for _, credential := range rows {
		account.CredentialIDs = append(account.CredentialIDs, credential.credential)
	}

	return account, true, nil
}

// NewAccountPasskey is the credential verified in an authenticated creation
// ceremony, its account handle and the digest of the ceremony's signed challenge.
type NewAccountPasskey struct {
	UserHandle, ChallengeHash, CredentialID, PublicKey []byte
	CredentialRowID, AAGUID                            string
	Flags                                              uint8
	Transports                                         []string
}

const enrollmentCount = "(SELECT count(*) FROM credentials c WHERE c.user_id = a.id)"
const addAccountPasskeyQuery = enrollmentAccount + `
INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at, enrollment_challenge)
SELECT ?7, ?8, a.id, ?9, ?10, ?11, ?3, ?12 FROM account a
WHERE a.user_handle = ?5 AND typeof(?12) = 'blob' AND length(?12) = 32 AND ` + enrollmentCount + ` < ?6`

const enrollmentAtLimitQuery = enrollmentAccount + `
SELECT EXISTS (SELECT 1 FROM account a WHERE a.user_handle = ?5 AND ` + enrollmentCount + ` >= ?6) AS at_limit`

// AddAccountPasskey writes the credential and consumes its unique challenge in
// one statement. The following read in the same D1 batch distinguishes capacity
// from a stale caller; the write repeats every condition regardless of begin.
func (s *Store) AddAccountPasskey(
	ctx context.Context, userID, sessionID string, key NewAccountPasskey, now time.Time,
) (bool, error) {
	o := enrollmentOp()
	meta, err := s.marshal(passkeyMetadata(key.AAGUID, key.Transports))
	if err != nil {
		return false, o.defect(fmt.Errorf("encode credential metadata: %w", err))
	}

	args := []any{userID, sessionID, now.Unix(), now.Add(-EnrollmentFreshness).Unix(),
		key.UserHandle, int64(MaxAccountPasskeys)}
	results, err := s.run(ctx, o,
		Statement{Query: addAccountPasskeyQuery, Args: append(args, key.CredentialRowID, key.CredentialID, key.PublicKey,
			int64(key.Flags), string(meta), key.ChallengeHash)},
		Statement{Query: enrollmentAtLimitQuery, Args: args})
	if err != nil {
		return false, err
	}
	added, err := changedOnce(o, results[0])
	if err != nil || added {
		return added, err
	}
	atLimit, err := one(results[1].Rows, o, func(r *row) bool { return r.boolean() })
	if atLimit {
		return false, ErrPasskeyLimit
	}

	return false, err
}
