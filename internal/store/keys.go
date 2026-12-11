package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Error codes of the key operations.
const (
	CodeKeyListFailed     = "key_list_failed"
	CodeKeyListRejected   = "key_list_rejected"
	CodeKeyLookupFailed   = "key_lookup_failed"
	CodeKeyLookupRejected = "key_lookup_rejected"
	CodeKeyCreateFailed   = "key_create_failed"
	CodeKeyCreateRejected = "key_create_rejected"
	CodeKeyUpdateFailed   = "key_update_failed"
	CodeKeyUpdateRejected = "key_update_rejected"
	CodeKeyRevokeFailed   = "key_revoke_failed"
	CodeKeyRevokeRejected = "key_revoke_rejected"
)

const keysDescription = "keys are temporarily unavailable"

// keysFirstPage sorts above every id (lowercase hex and dashes).
const keysFirstPage = "g"

// Key is one of a user's own API keys. It never carries the token or its hash,
// and an agent's key is never one.
type Key struct {
	ID   string
	Name string

	// Scope is the key's scope list as stored (JSON text).
	Scope string

	// The times are the secret's, in Unix seconds; RevokedAt is nil when not revoked.
	ExpiresAt int64
	RevokedAt *int64
	CreatedAt int64
}

func readKey(r *row) Key {
	// Fields are evaluated in order, which is the column order.
	return Key{
		ID: r.text(), Name: r.text(), Scope: r.text(),
		ExpiresAt: r.integer(), RevokedAt: r.optInteger(), CreatedAt: r.integer(),
	}
}

// keyListQuery pages by UUIDv7 id. The owner and agent_id IS NULL must stay in the
// match so a page never holds another user's or an agent's key.
const keyListQuery = `
SELECT k.id AS id, k.name AS name, k.scope AS scope, s.expires_at AS expires_at, s.revoked_at AS revoked_at,
       s.created_at AS created_at
FROM api_keys k
JOIN secrets s ON s.id = k.id AND s.kind = k.kind
WHERE k.user_id = ?1 AND k.agent_id IS NULL AND k.id < ?2
ORDER BY k.id DESC
LIMIT ?3`

// KeyPage is one page of a user's own keys, newest first.
type KeyPage struct {
	Keys []Key

	// Next is empty on the last page.
	Next string
}

// ListKeys returns a page of the user's own keys, revoked and expired included, newest first.
func (s *Store) ListKeys(
	ctx context.Context, owner string, cursor input.Cursor, limit input.PageLimit,
) (KeyPage, error) {
	o := op{failed: CodeKeyListFailed, rejected: CodeKeyListRejected, description: keysDescription}

	before := keysFirstPage
	if id, ok := cursor.ID(); ok {
		before = id.String()
	}

	size := max(limit.Int(), 1)
	wanted := size + 1

	keys, err := queryAll(ctx, s, o,
		Statement{Query: keyListQuery, Args: []any{owner, before, int64(wanted)}}, readKey)
	if err != nil {
		return KeyPage{}, err
	}

	if len(keys) > wanted {
		return KeyPage{}, o.defect(fmt.Errorf("%w: %d rows, want at most %d", errRowCount, len(keys), wanted))
	}

	if len(keys) < wanted {
		return KeyPage{Keys: keys, Next: ""}, nil
	}

	keys = keys[:size]

	return KeyPage{Keys: keys, Next: keys[len(keys)-1].ID}, nil
}

// keyGetQuery keeps the owner and agent_id IS NULL in the match so another user's or
// an agent's key is indistinguishable from an unknown id.
const keyGetQuery = `
SELECT k.id AS id, k.name AS name, k.scope AS scope, s.expires_at AS expires_at, s.revoked_at AS revoked_at,
       s.created_at AS created_at
FROM api_keys k
JOIN secrets s ON s.id = k.id AND s.kind = k.kind
WHERE k.id = ?1 AND k.user_id = ?2 AND k.agent_id IS NULL`

// GetKey returns one of the user's own keys, or ErrNotFound.
func (s *Store) GetKey(ctx context.Context, owner string, id input.ID) (Key, error) {
	o := op{failed: CodeKeyLookupFailed, rejected: CodeKeyLookupRejected, description: keysDescription}

	return queryOne(ctx, s, o, Statement{Query: keyGetQuery, Args: []any{id.String(), owner}}, readKey)
}

// insertUserKeyQuery requires an unrevoked owner under the active-key limit, counted
// in the write so two creates at the limit cannot both pass. The active predicate is
// activeSecretPredicate's. Otherwise user_id is NULL, its NOT NULL fails and the
// secret rolls back, so no secret is committed without a key.
const insertUserKeyQuery = `
INSERT INTO api_keys (id, kind, user_id, agent_id, name, scope)
VALUES (?1, ?2,
        (SELECT u.id FROM users u
         WHERE u.id = ?7
           AND u.revoked_at IS NULL
           AND (SELECT count(*) FROM api_keys a JOIN secrets s ON s.id = a.id AND s.kind = a.kind
                WHERE a.user_id = u.id AND a.agent_id IS NULL
                  AND (s.revoked_at IS NULL OR s.revoked_at > ?6) AND s.expires_at > ?6) < ?5),
        NULL, ?3, ?4)`

// NewKey is a user's own API key as a create writes it; the token arrives as its hash.
type NewKey struct {
	// ID is also the secret's id.
	ID    string
	Owner string

	Name input.KeyName

	// Scope is the scope list, already bounded by its issuer; nothing updates it afterwards.
	Scope scope.Issued

	Hash      []byte
	ExpiresAt time.Time

	// MaxActive is the most active keys a user may have.
	MaxActive int

	// CreatedAt is also the instant "active" is judged at for the limit.
	CreatedAt time.Time

	// Audit is the create's event, written in the same batch.
	Audit Audit
}

// CreateKey writes a user's own key and its secret as one batch. It returns
// ErrConflict when the owner is at MaxActive or was revoked; the write cannot tell which.
func (s *Store) CreateKey(ctx context.Context, key NewKey) error {
	o := op{failed: CodeKeyCreateFailed, rejected: CodeKeyCreateRejected, description: keysDescription}

	secret := insertSecret(key.ID, KindAPIKey, key.Hash, key.ExpiresAt.Unix(), key.CreatedAt.Unix())

	row := Write(insertUserKeyQuery, key.ID, KindAPIKey, key.Name.String(), key.Scope.JSON(), int64(key.MaxActive),
		key.CreatedAt.Unix(), key.Owner).AlwaysAudited(key.Audit, key.CreatedAt)

	_, err := s.run(ctx, o, secret, row)

	return err
}

// keyRenameQuery keeps the owner, agent_id IS NULL and an active secret in the
// UPDATE itself; a dead key is final and keeps its name.
const keyRenameQuery = `
UPDATE api_keys
SET name = ?1
WHERE id = ?2 AND user_id = ?3 AND agent_id IS NULL
  AND id IN (SELECT s.id FROM secrets s
             WHERE s.id = ?2 AND (s.revoked_at IS NULL OR s.revoked_at > ?4) AND s.expires_at > ?4)`

// RenameKey renames one of the user's own keys and returns it as left, recording audit only when it changed a row. A
// key that is no longer active comes back unchanged for the caller to refuse; an unknown key is ErrNotFound.
func (s *Store) RenameKey(
	ctx context.Context, owner string, id input.ID, name input.KeyName, now time.Time, audit Audit,
) (Key, error) {
	o := op{failed: CodeKeyUpdateFailed, rejected: CodeKeyUpdateRejected, description: keysDescription}

	results, err := s.run(ctx, o,
		Write(keyRenameQuery, name.String(), id.String(), owner, now.Unix()).Audited(audit, now),
		Read(keyGetQuery, id.String(), owner),
	)
	if err != nil {
		return Key{}, rejectKeyConflict(o, err)
	}

	return one(results[1].Rows, o, readKey)
}

// keyRevokeQuery must keep the ownership and agent_id IS NULL match in the write, and
// exclude the presented secret (?4): ending the current credential is logout's, not
// a second route's. An earlier revocation time is kept.
const keyRevokeQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE id = ?2 AND id <> ?4
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT id FROM api_keys WHERE id = ?2 AND user_id = ?3 AND agent_id IS NULL)`

// keyRevokeReadQuery excludes the presented secret as the write does, so it is
// answered as an unknown id.
const keyRevokeReadQuery = `
SELECT k.id AS id, k.name AS name, k.scope AS scope, s.expires_at AS expires_at, s.revoked_at AS revoked_at,
       s.created_at AS created_at
FROM api_keys k
JOIN secrets s ON s.id = k.id AND s.kind = k.kind
WHERE k.id = ?1 AND k.user_id = ?2 AND k.agent_id IS NULL AND k.id <> ?3`

// RevokeKey revokes one of the user's own keys as of now and returns it as left. It
// is idempotent. except is the presented secret's id, which is answered as ErrNotFound
// like an unknown key.
func (s *Store) RevokeKey(
	ctx context.Context, owner string, id input.ID, except string, now time.Time, audit Audit,
) (Key, error) {
	o := op{failed: CodeKeyRevokeFailed, rejected: CodeKeyRevokeRejected, description: keysDescription}

	results, err := s.run(ctx, o,
		Write(keyRevokeQuery, now.Unix(), id.String(), owner, except).Audited(audit, now),
		Read(keyRevokeReadQuery, id.String(), owner, except),
	)
	if err != nil {
		return Key{}, rejectKeyConflict(o, err)
	}

	return one(results[1].Rows, o, readKey)
}

// rejectKeyConflict turns a conflict into a defect, since these writes cannot collide with data.
func rejectKeyConflict(o op, err error) error {
	if errors.Is(err, ErrConflict) {
		return o.defect(err)
	}

	return err
}
