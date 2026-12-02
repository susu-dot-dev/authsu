// Package session handles logout and account picture changes.
package session

import (
	"context"
	"errors"
	"net/http"
	"time"
	"uuid"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// PathLogout is the path of POST /api/logout.
const PathLogout = "/api/logout"

// Store is the part of the database the session routes write. Failures must come
// back classified, as the store's do.
type Store interface {
	ReadPicture(ctx context.Context, id input.ID) ([]byte, error)
	SavePicture(
		ctx context.Context, userID, sessionID string, now time.Time, pictureID, url string, picture input.Picture,
	) (bool, error)
	ClearPicture(ctx context.Context, userID, sessionID string, now time.Time) (bool, error)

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
	// NewPictureID returns a fresh random identifier for each upload.
	NewPictureID func() uuid.UUID
}

var errRevokedFirst = errors.New("session was revoked by another request")

// Routes returns the session routes. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	if deps.Store == nil || deps.Now == nil || deps.NewPictureID == nil {
		panic("session: Deps.Store, Deps.Now and Deps.NewPictureID are required")
	}

	return []auth.Route{
		{
			Method: http.MethodPost, Path: PathLogout, MaxBody: 0,
			Credential: auth.Authenticated, Access: auth.Open(), Handle: deps.logout,
		},
		{Method: http.MethodPost, Path: picturePath, MaxBody: pictureUploadLimit,
			Credential: auth.Authenticated, Access: auth.Open().Sessions(), Handle: deps.savePicture},
		{Method: http.MethodDelete, Path: picturePath, MaxBody: pictureReadLimit,
			Credential: auth.Authenticated, Access: auth.Open().Sessions(), Handle: deps.clearPicture},
		{Method: http.MethodGet, Path: picturePrefix + "{id}", MaxBody: pictureReadLimit,
			Credential: auth.None, Handle: deps.readPicture},
	}
}

// logout answers POST /api/logout by revoking the secret the request presented.
// A revocation that changes nothing means a concurrent request got there first,
// and is answered as any request without a credential.
func (d Deps) logout(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()
	event := call.Audit(store.EventSessionRevoke).Target(call.Principal.SecretID)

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
