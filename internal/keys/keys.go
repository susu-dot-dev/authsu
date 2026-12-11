// Package keys implements the API for a user's own API keys: list, issue, read,
// rename and revoke. The routes act only on keys that belong to no agent. See
// docs/permissions_design.md and docs/secrets_design.md.
package keys

import (
	"context"
	"io"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// MaxKeysPerUser is how many active keys of their own one user may have.
const MaxKeysPerUser = 50

// DefaultScopes is the scope list a create gives a key when the request names
// none (docs/permissions_design.md).
func DefaultScopes() scope.List { return scope.List{scope.DefaultUser} }

// Store is the part of the database the key routes use, scoped to one owner and
// to keys that belong to no agent. A failure must come back classified, because
// it is sent as is.
type Store interface {
	// ListKeys returns a page of the owner's own keys, newest first.
	ListKeys(ctx context.Context, owner string, cursor input.Cursor, limit input.PageLimit) (store.KeyPage, error)
	// GetKey returns one of the owner's own keys, or store.ErrNotFound.
	GetKey(ctx context.Context, owner string, id input.ID) (store.Key, error)
	// CreateKey writes a key and its secret as one batch, or writes nothing and
	// returns store.ErrConflict.
	CreateKey(ctx context.Context, key store.NewKey) error
	// RenameKey returns the key as the write left it (an inactive key is
	// unchanged), or store.ErrNotFound. The event is recorded only when the write changed the key.
	RenameKey(
		ctx context.Context, owner string, id input.ID, name input.KeyName, now time.Time, audit store.Audit,
	) (store.Key, error)
	// RevokeKey revokes a key other than except, the secret the request
	// presented, or returns store.ErrNotFound (which includes except).
	RevokeKey(
		ctx context.Context, owner string, id input.ID, except string, now time.Time, audit store.Audit,
	) (store.Key, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	Store Store

	Now func() time.Time

	// NewID returns a fresh UUIDv7 in canonical text form.
	NewID func() string

	// Entropy is the randomness a key's token is generated from.
	Entropy io.Reader

	IssueUserAPIKey func(r io.Reader, newID func() string, now time.Time, lifetime time.Duration) (auth.Issued, error)

	// Seal seals a new key's token to the caller's public key: a credential never reaches anything but a browser
	// in the clear (docs/secrets_design.md).
	Seal auth.Sealer
}

// Status is derived from the row and the clock, never stored.
type Status string

// Statuses.
const (
	StatusActive Status = "active"

	StatusRevoked Status = "revoked"

	// StatusExpired is a key that reached its expiry without being revoked.
	StatusExpired Status = "expired"
)

// Key is one of a user's own keys. It never carries the token or its hash.
type Key struct {
	ID string `json:"id"`

	Name string `json:"name"`

	Scopes []string `json:"scopes"`

	// Status is revoked before expired.
	Status Status `json:"status"`

	// ExpiresAt and CreatedAt are in Unix seconds.
	ExpiresAt int64  `json:"expiresAt"`
	RevokedAt *int64 `json:"revokedAt,omitempty"`
	CreatedAt int64  `json:"createdAt"`
}

// present is the client's view of a stored key at now. A revocation set for
// later leaves the key active until then, as the store judges it.
func present(stored store.Key, now time.Time) Key {
	status := StatusActive

	switch {
	case stored.RevokedAt != nil && *stored.RevokedAt <= now.Unix():
		status = StatusRevoked
	case stored.ExpiresAt <= now.Unix():
		status = StatusExpired
	}

	return Key{
		ID: stored.ID, Name: stored.Name, Scopes: scope.Read(stored.Scope).Claim(), Status: status,
		ExpiresAt: stored.ExpiresAt, RevokedAt: stored.RevokedAt, CreatedAt: stored.CreatedAt,
	}
}
