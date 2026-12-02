// Package session implements logout, the one route a signed-in caller uses to
// end their own session (docs/login_design.md).
package session

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// PathLogout is the path of POST /api/logout.
const PathLogout = "/api/logout"

// Store is the part of the database the session routes write. Failures must come
// back classified, as the store's do.
type Store interface {
	// RevokeSecret ends the user's secret id, a session or an API key. It reports
	// false when it was already revoked.
	RevokeSecret(ctx context.Context, userID, id string, now time.Time, audit store.Audit) (bool, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	// Store revokes the presented session or API key on logout.
	Store Store
	// Now is the time a logout takes effect.
	Now func() time.Time
	// NewID returns a fresh UUIDv7 for the logout's audit event.
	NewID func() string
}

var errRevokedFirst = errors.New("session was revoked by another request")

// Routes returns the session routes. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	if deps.Store == nil || deps.Now == nil || deps.NewID == nil {
		panic("session: Deps.Store, Deps.Now and Deps.NewID are required")
	}

	return []auth.Route{
		{
			Method: http.MethodPost, Path: PathLogout, MaxBody: 0,
			Credential: auth.Authenticated, Access: auth.Open(), Handle: deps.logout,
		},
	}
}

// logout answers POST /api/logout by revoking the secret the request presented.
// A revocation that changes nothing means a concurrent request got there first,
// and is answered as any request without a credential.
func (d Deps) logout(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()
	event := call.AuditOf(store.EventSessionRevoke, d.NewID(), now, call.Principal.SecretID)

	user, secret := call.Principal.UserID, call.Principal.SecretID

	return result.Of(d.Store.RevokeSecret(call.Request.Context, user, secret, now, event)).
		Then(func(revoked bool) (httpapi.Response, error) {
			if !revoked {
				return httpapi.Response{}, auth.Unauthenticated(errRevokedFirst)
			}

			return httpapi.Response{Status: http.StatusNoContent, Body: nil, Cookies: nil}.
				WithCookies(auth.ClearSessionCookie()), nil
		})
}
