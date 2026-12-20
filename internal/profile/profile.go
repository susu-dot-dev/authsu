// Package profile serves the authenticated user's own profile endpoints. See docs/pictures_design.md.
package profile

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

const (
	profilePath = "/api/profile"

	maxJSONBody  = 4096
	maxEmptyBody = 1024
)

// Error codes returned by this package.
const (
	CodeNotFound        = "profile_not_found"
	CodeRevoked         = "account_revoked"
	CodeNothingToChange = "profile_nothing_to_change"
	CodePictureNotFound = store.CodePictureNotFound
)

// Store is the persistence port required by profile routes.
type Store interface {
	// GetProfile returns the active user's profile, or found=false when missing/revoked.
	GetProfile(ctx context.Context, userID string) (store.Profile, bool, error)
	// UpdateProfile updates the active user's name and/or picture.
	UpdateProfile(
		ctx context.Context, userID string, patch store.ProfilePatch, now time.Time, audit store.Audit,
	) (store.Profile, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	Store Store
	Now   func() time.Time
	// Notify is told of the user whose profile a successful update changed.
	Notify syncout.Notifier
}

// Profile is the JSON representation of the caller's own profile.
type Profile struct {
	ID      string `json:"id"`
	OrgID   string `json:"orgId"`
	Role    string `json:"role"`
	Name    string `json:"name,omitempty"`
	Email   string `json:"email,omitempty"`
	Picture string `json:"picture,omitempty"`
}

type patchBody struct {
	Name    *string                  `json:"name"`
	Picture httpapi.Nullable[string] `json:"picture"`
}

// Routes returns the profile routes. It panics when any dependency is nil.
func Routes(deps Deps) []auth.Route {
	checkDeps(deps)

	return []auth.Route{
		{
			Method: http.MethodGet, Path: profilePath, MaxBody: maxEmptyBody,
			Credential: auth.Authenticated, Access: auth.Needs(scope.ProfileRead).WithoutAgents().FromOAuth(), Handle: deps.get,
		},
		{
			Method: http.MethodPatch, Path: profilePath, MaxBody: maxJSONBody,
			Credential: auth.Authenticated, Handle: deps.patch,
			Access: auth.Needs(scope.ProfileUpdate).WithoutAgents().FromOAuth(),
		},
	}
}

func checkDeps(deps Deps) {
	switch {
	case deps.Store == nil:
		panic("profile: Deps.Store is required")
	case deps.Now == nil:
		panic("profile: Deps.Now is required")
	case deps.Notify == nil:
		panic("profile: Deps.Notify is required")
	}
}

func (d Deps) get(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		stored, found, err := d.Store.GetProfile(call.Request.Context, call.Principal.UserID)

		return result.Found(stored, found, err, apierr.New(apierr.NotFound, CodeNotFound, "profile not found")).
			Map(func(stored store.Profile) httpapi.Response {
				return httpapi.JSON(http.StatusOK, present(cfg.API.String, stored))
			}).
			Get()
	})
}

func (d Deps) patch(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return httpapi.Decode[patchBody](call.Request).
			Then(parsePatch).
			Then(func(p store.ProfilePatch) (store.Profile, error) {
				return d.Store.UpdateProfile(
					call.Request.Context, call.Principal.UserID, p, d.Now(), call.Audit(store.EventProfileUpdate),
				)
			}).
			MapErr(mapWriteErr).
			Map(func(updated store.Profile) httpapi.Response {
				d.Notify(call.Request.Context, syncout.User(updated.ID))

				return httpapi.JSON(http.StatusOK, present(cfg.API.String, updated))
			}).
			Get()
	})
}

func pictureNotFound(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodePictureNotFound, "no such picture").WithCause(cause)
}

func newErr(kind apierr.Kind, code, desc string) *apierr.Error {
	return apierr.New(kind, code, desc)
}

func parsePatch(body patchBody) (store.ProfilePatch, error) {
	//nolint:wrapcheck // every error in the chain is already the classified client error
	return parsePatchName(body, store.ProfilePatch{}).
		Then(func(p store.ProfilePatch) (store.ProfilePatch, error) {
			return result.Of(input.ParsePicturePatch(body.Picture.Present(), body.Picture.Value())).
				MapErr(wrapParse("parse profile picture")).
				Map(func(pic input.PicturePatch) store.ProfilePatch { p.Picture = pic; return p }).
				Get()
		}).
		Check(func(p store.ProfilePatch) error {
			if p.Name == nil && p.Picture.State() == input.PatchAbsent {
				return newErr(apierr.BadRequest, CodeNothingToChange, "at least one profile field is required")
			}

			return nil
		}).
		Get()
}

func parsePatchName(body patchBody, p store.ProfilePatch) result.Result[store.ProfilePatch] {
	if body.Name == nil {
		return result.Ok(p)
	}

	return result.Of(input.ParseAccountName(*body.Name)).
		MapErr(wrapParse("parse profile name")).
		Map(func(name input.AccountName) store.ProfilePatch { p.Name = &name; return p })
}

// wrapParse adds what was being parsed to a parser's refusal, which stays the
// classified client error underneath.
func wrapParse(what string) func(error) error {
	return func(err error) error { return fmt.Errorf("%s: %w", what, err) }
}

func mapWriteErr(err error) error {
	switch {
	case errors.Is(err, store.ErrAccountRevoked):
		return newErr(apierr.Conflict, CodeRevoked, "the account is revoked and cannot be changed")
	case errors.Is(err, store.ErrPictureNotFound):
		return pictureNotFound(err)
	default:
		return err
	}
}

func present(apiOrigin string, p store.Profile) Profile {
	return Profile{
		ID:      p.ID,
		OrgID:   p.OrgID,
		Role:    p.Role,
		Name:    p.Name,
		Email:   p.Email,
		Picture: media.FormatURL(apiOrigin, p.Picture),
	}
}
