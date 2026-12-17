// Package scimreceivers is the platform administrator's API for the outbound SCIM receivers (docs/scim_design.md):
// list and read them, register one, and remove one. Every change needs the administrator's
// approval of the exact request and is audited, since a receiver is told about every person it is scoped to.
package scimreceivers

import (
	"context"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The routes' paths.
const (
	CollectionPath = "/api/scim/receiver"
	ItemPath       = CollectionPath + "/{id}"
)

// MaxBody is the largest request body any receiver route reads, in bytes: an address, a description and an id fit
// in a fraction of it.
const MaxBody = 4 << 10

// Store is the part of the database the routes use. Failures come back already classified.
type Store interface {
	// ListSCIMReceivers returns every receiver, newest first.
	ListSCIMReceivers(ctx context.Context) ([]store.SCIMReceiverRow, error)
	// GetSCIMReceiver returns one receiver, or store.ErrNotFound.
	GetSCIMReceiver(ctx context.Context, id input.ID) (store.SCIMReceiverRow, error)
	// CreateSCIMReceiver registers a receiver and returns the stored row. It reports store.ErrSCIMScopeUnavailable.
	CreateSCIMReceiver(ctx context.Context, receiver store.NewSCIMReceiver) (store.SCIMReceiverRow, error)
	// RemoveSCIMReceiver deletes a receiver and its outbox and returns what it held, or store.ErrNotFound.
	RemoveSCIMReceiver(ctx context.Context, id input.ID, now time.Time, audit store.Audit) (store.SCIMReceiverRow, error)
}

// Deps are the collaborators of the routes. All are required.
type Deps struct {
	Store Store
	// Now is the clock.
	Now func() time.Time
	// NewID returns a fresh UUIDv7 in canonical text form.
	NewID func() string
}

// Routes returns the receiver routes. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	handlers := newHandlers(deps)

	return []auth.Route{
		route(http.MethodGet, CollectionPath, auth.Needs(scope.SCIMRead).FromOAuth(), handlers.list),
		gated(http.MethodPost, CollectionPath, auth.Needs(scope.SCIMCreate).FromOAuth(),
			auth.WithApproval(auth.LevelPlatformAdmin(), parseCreateRequest, auth.RefuseNotAdmin, handlers.create)),
		route(http.MethodGet, ItemPath, auth.Needs(scope.SCIMRead).FromOAuth(), handlers.get),
		gated(http.MethodDelete, ItemPath, auth.Needs(scope.SCIMRevoke).FromOAuth(),
			auth.WithApproval(auth.LevelPlatformAdmin(), parseRemoveRequest, auth.RefuseNotAdmin, handlers.remove)),
	}
}

// route declares one admin route: the scope is an admin scope, so the boundary requires the administrator role as
// well.
func route(
	method, path string, access auth.Access, handle func(*auth.Call) result.Result[httpapi.Response],
) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: MaxBody,
		Credential: auth.Authenticated, Access: access, Handle: handle,
	}
}

// gated declares an admin route that runs only with the administrator's approval of the exact request. It exempts
// no one: an administrator's reach over what other people are told is what a stolen session is exactly after.
func gated(method, path string, access auth.Access, approved *auth.Gate) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: MaxBody,
		Credential: auth.Authenticated, Access: access, Approved: approved,
	}
}

type handlers struct {
	store Store
	now   func() time.Time
	newID func() string
}

func newHandlers(deps Deps) *handlers {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "NewID": deps.NewID == nil,
	} {
		if missing {
			panic("scimreceivers: Deps." + name + " is required")
		}
	}

	return &handlers{store: deps.Store, now: deps.Now, newID: deps.NewID}
}
