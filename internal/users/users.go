// Package users is the platform administrators' API for accounts: list, read
// one, read their own, and revoke one. See docs/users_design.md.
package users

import (
	"context"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Paths of the routes.
const (
	collectionPath = "/api/user"
	selfPath       = "/api/user/me"
	itemPath       = "/api/user/{id}"
)

// maxBody bounds a request body; no route reads one.
const maxBody = 1024

// Store is the part of the account store the routes use. Failures must come back
// classified, as the store's do.
type Store interface {
	// ListUsers returns a page of the accounts, revoked ones included, newest first.
	ListUsers(ctx context.Context, cursor input.Cursor, limit input.PageLimit) (store.UserPage, error)
	// GetUser returns the account id, or store.ErrNotFound.
	GetUser(ctx context.Context, id input.ID) (store.User, error)
	// RevokeUser revokes the account on behalf of the caller and returns it as the
	// write left it. It reports store.ErrNotFound, store.ErrNotAdmin,
	// store.ErrPlatformAdminTarget, store.ErrSelfRevoke and store.ErrLastAdmin.
	RevokeUser(ctx context.Context, id input.ID, by store.Actor, now time.Time, audit store.Audit) (store.User, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	// Store holds the accounts.
	Store Store
	// Now is the clock, read once per revocation.
	Now func() time.Time
	// NewID returns a fresh UUIDv7 for the revocation's audit event.
	NewID func() string
	// Log records an account whose stored profile is not a JSON object.
	Log httpapi.Logger
}

// Routes returns the account routes. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	if deps.Store == nil {
		panic("users: Deps.Store is required")
	}

	if deps.Now == nil {
		panic("users: Deps.Now is required")
	}

	if deps.NewID == nil {
		panic("users: Deps.NewID is required")
	}

	if deps.Log == nil {
		panic("users: Deps.Log is required")
	}

	api := handlers{store: deps.Store, now: deps.Now, newID: deps.NewID, log: deps.Log}

	return []auth.Route{
		{
			Method: http.MethodGet, Path: collectionPath, MaxBody: maxBody,
			Credential: auth.Authenticated, Access: auth.Needs(scope.UserRead).FromOAuth(), Handle: api.list,
		},
		{
			Method: http.MethodGet, Path: selfPath, MaxBody: maxBody,
			Credential: auth.Authenticated, Access: auth.Needs(scope.UserRead).FromOAuth(), Handle: api.self,
		},
		{
			Method: http.MethodGet, Path: itemPath, MaxBody: maxBody,
			Credential: auth.Authenticated, Access: auth.Needs(scope.UserRead).FromOAuth(), Handle: api.get,
		},
		{
			Method: http.MethodDelete, Path: itemPath, MaxBody: maxBody,
			Credential: auth.Authenticated, Access: auth.Needs(scope.UserRevoke).WithoutAgents().FromOAuth(), Handle: api.revoke,
		},
	}
}
