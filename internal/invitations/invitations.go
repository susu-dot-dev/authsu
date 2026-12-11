// Package invitations is the admin API for invitations: list, create, read,
// change the number of accounts one may create, and revoke. A created token is
// returned once, sealed to the caller's key when one is given. It also creates
// the recovery invitation that restores an existing account. See
// docs/invitations_design.md.
package invitations

import (
	"context"
	"io"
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
	CollectionPath = "/api/invitation"
	ItemPath       = CollectionPath + "/{id}"
)

// MaxBody is the largest request body any invitation route reads, in bytes.
const MaxBody = 4 << 10

// Store is the part of the database the routes use. Failures come back already
// classified.
type Store interface {
	// ListInvitations returns every invitation, newest first.
	ListInvitations(ctx context.Context) ([]store.Invitation, error)
	// GetInvitation returns one invitation as the list shows it.
	GetInvitation(ctx context.Context, id input.ID) (store.Invitation, error)
	// CreateInvitation inserts an invitation and returns the stored row. It reports
	// store.ErrAccountRevoked and store.ErrInvitationOrgUnavailable.
	CreateInvitation(ctx context.Context, invitation store.NewInvitation) (store.Invitation, error)
	// CreateRecoveryInvitation inserts a recovery invitation for an account, replacing its open one, and returns
	// the stored row. It reports store.ErrRecoveryTargetUnavailable and store.ErrAccountRevoked.
	CreateRecoveryInvitation(ctx context.Context, recovery store.NewRecovery) (store.Invitation, error)
	// UpdateNumInvites sets the cap and returns the row as the write left it and
	// whether it applied.
	UpdateNumInvites(
		ctx context.Context, id input.ID, n input.NumInvites, now time.Time, audit store.Audit,
	) (store.Invitation, bool, error)
	// RevokeInvitation revokes as of now and returns the row as the write left it.
	RevokeInvitation(ctx context.Context, id input.ID, now time.Time, audit store.Audit) (store.Invitation, error)
}

// Deps are the collaborators of the routes. All are required.
type Deps struct {
	Store Store
	// Now is the clock.
	Now func() time.Time
	// Entropy supplies the random bytes of a token.
	Entropy io.Reader
	// NewID returns a fresh UUIDv7 in canonical text form.
	NewID func() string
	// Seal seals the invitation's token to the caller's public key.
	Seal auth.Sealer
}

// Routes returns the invitation routes. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	handlers := newHandlers(deps)

	return []auth.Route{
		route(http.MethodGet, CollectionPath, auth.Needs(scope.InvitationRead).FromOAuth(), handlers.list),
		gated(http.MethodPost, CollectionPath, auth.Needs(scope.InvitationCreate).FromOAuth(),
			auth.WithApproval(auth.LevelPlatformAdmin(), handlers.parseCreateRequest, auth.RefuseNotAdmin, handlers.create)),
		route(http.MethodGet, ItemPath, auth.Needs(scope.InvitationRead).FromOAuth(), handlers.get),
		gated(http.MethodPatch, ItemPath, auth.Needs(scope.InvitationUpdate).FromOAuth(),
			auth.WithApproval(auth.LevelPlatformAdmin(), parseUpdateRequest, auth.RefuseNotAdmin, handlers.update)),
		gated(http.MethodDelete, ItemPath, auth.Needs(scope.InvitationRevoke).FromOAuth(),
			auth.WithApproval(auth.LevelPlatformAdmin(), parseRevokeRequest, auth.RefuseNotAdmin, handlers.revoke)),
		gated(http.MethodPost, RecoveryPath, auth.Needs(scope.InvitationCreate).FromOAuth(),
			auth.WithApproval(
				auth.LevelPlatformAdmin(), handlers.parseRecoveryRequest, auth.RefuseNotAdmin, handlers.createRecovery)),
	}
}

// route declares one admin route: the scope is an admin scope, so the boundary
// requires the administrator role as well.
func route(
	method, path string, access auth.Access, handle func(*auth.Call) result.Result[httpapi.Response],
) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: MaxBody,
		Credential: auth.Authenticated, Access: access, Handle: handle,
	}
}

// gated declares an admin route that runs only with the administrator's approval of the exact request.
func gated(method, path string, access auth.Access, approved *auth.Gate) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: MaxBody,
		Credential: auth.Authenticated, Access: access, Approved: approved,
	}
}

type handlers struct {
	store   Store
	now     func() time.Time
	entropy io.Reader
	newID   func() string
	seal    auth.Sealer
}

func newHandlers(deps Deps) *handlers {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "Entropy": deps.Entropy == nil, "NewID": deps.NewID == nil,
		"Seal": deps.Seal == nil,
	} {
		if missing {
			panic("invitations: Deps." + name + " is required")
		}
	}

	return &handlers{store: deps.Store, now: deps.Now, entropy: deps.Entropy, newID: deps.NewID, seal: deps.Seal}
}
