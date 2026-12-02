package store

import (
	"context"
	"time"
)

const updateFlagsQuery = `UPDATE credentials SET flags = ? WHERE id = ?`

// user_id is read from the credential's own row inside the write: a deleted
// passkey or revoked account leaves the subselect NULL and fails the batch as a
// conflict instead of a foreign-key defect. granted_from is UNIQUE, which makes
// a login single use.
const insertSessionQuery = `
INSERT INTO sessions (id, kind, user_id, credential_id, granted_from)
VALUES (?, ?, (SELECT c.user_id FROM credentials c JOIN users u ON u.id = c.user_id
               WHERE c.id = ? AND u.revoked_at IS NULL), ?, ?)`

// NewSession is a session a login has just earned; only the token's hash is stored.
type NewSession struct {
	ID string

	Hash []byte

	CredentialRowID string

	GrantedFrom []byte

	Flags uint8

	ExpiresAt time.Time

	CreatedAt time.Time

	// Audit is the login's event, written in the same batch.
	Audit Audit
}

// CreateSession records the login's flags and issues the session atomically.
// It returns ErrConflict when the login cannot stand: a replayed challenge, or
// a passkey deleted or account revoked since the caller looked it up.
func (s *Store) CreateSession(ctx context.Context, session NewSession) error {
	o := op{failed: CodeLoginAcceptFailed, rejected: CodeLoginAcceptRejected,
		description: "login is temporarily unavailable"}

	_, err := s.run(ctx, o,
		Statement{Query: updateFlagsQuery, Args: []any{int64(session.Flags), session.CredentialRowID}},
		insertSecret(session.ID, KindSession, session.Hash, session.ExpiresAt.Unix(), session.CreatedAt.Unix()),
		Statement{Query: insertSessionQuery, Args: []any{
			session.ID, KindSession, session.CredentialRowID, session.CredentialRowID, session.GrantedFrom,
		}},
		session.Audit.event(),
	)

	return err
}
