// Package profile serves the authenticated user's own profile endpoints and the
// public immutable picture endpoints. See docs/pictures_design.md.
package profile

import (
	"context"
	"errors"
	"fmt"
	"io"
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
)

const (
	profilePath        = "/api/profile"
	profilePicturePath = "/api/profile/picture"

	maxJSONBody  = 4096
	maxEmptyBody = 1024

	// profileRoutes is how many routes there are besides the picture variants.
	profileRoutes = 4
)

// Error codes returned by this package.
const (
	CodeNotFound          = "profile_not_found"
	CodeRevoked           = "account_revoked"
	CodeNothingToChange   = "profile_nothing_to_change"
	CodePictureNotFound   = "picture_not_found"
	CodePictureReadFailed = "picture_read_failed"
)

// Store is the persistence port required by profile routes.
type Store interface {
	// GetProfile returns the active user's profile, or found=false when missing/revoked.
	GetProfile(ctx context.Context, userID string) (store.Profile, bool, error)
	// UpdateProfile updates the active user's name and/or picture, returning the previous picture value.
	UpdateProfile(
		ctx context.Context, userID string, patch store.ProfilePatch, now time.Time, audit store.Audit,
	) (store.ProfileUpdate, error)
	// SetUserPicture atomically replaces or clears the active user's picture descriptor.
	SetUserPicture(
		ctx context.Context, userID, picture string, now time.Time, audit store.Audit,
	) (store.ProfileUpdate, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	Store   Store
	Blobs   media.BlobStore
	Images  media.ImageProcessor
	Now     func() time.Time
	Entropy io.Reader
	Log     httpapi.Logger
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

// Routes returns the profile and public picture routes. It panics when any dependency is nil.
func Routes(deps Deps) []auth.Route {
	checkDeps(deps)

	routes := make([]auth.Route, 0, profileRoutes+2*len(media.Sizes()))
	routes = append(routes,
		auth.Route{
			Method: http.MethodGet, Path: profilePath, MaxBody: maxEmptyBody,
			Credential: auth.Authenticated, Access: auth.Needs(scope.ProfileRead).WithoutAgents(), Handle: deps.get,
		},
		auth.Route{
			Method: http.MethodPatch, Path: profilePath, MaxBody: maxJSONBody,
			Credential: auth.Authenticated, Access: auth.Needs(scope.ProfileUpdate).WithoutAgents(), Handle: deps.patch,
		},
		auth.Route{
			Method: http.MethodPut, Path: profilePicturePath, MaxBody: media.MaxUploadBytes,
			Media: httpapi.MediaImage, Credential: auth.Authenticated,
			Access: auth.Needs(scope.ProfileUpdate).WithoutAgents(), Handle: deps.putPicture,
		},
		auth.Route{
			Method: http.MethodDelete, Path: profilePicturePath, MaxBody: maxEmptyBody,
			Credential: auth.Authenticated, Access: auth.Needs(scope.ProfileUpdate).WithoutAgents(),
			Handle: deps.deletePicture,
		},
	)

	for _, size := range media.Sizes() {
		path := media.RoutePattern(size)

		routes = append(routes,
			auth.Route{
				Method: http.MethodGet, Path: path, MaxBody: maxEmptyBody,
				Credential: auth.None, Handle: deps.serveSize(size, false),
			},
			auth.Route{
				Method: http.MethodHead, Path: path, MaxBody: maxEmptyBody,
				Credential: auth.None, Handle: deps.serveSize(size, true),
			},
		)
	}

	return routes
}

func checkDeps(deps Deps) {
	switch {
	case deps.Store == nil:
		panic("profile: Deps.Store is required")
	case deps.Blobs == nil:
		panic("profile: Deps.Blobs is required")
	case deps.Images == nil:
		panic("profile: Deps.Images is required")
	case deps.Now == nil:
		panic("profile: Deps.Now is required")
	case deps.Entropy == nil:
		panic("profile: Deps.Entropy is required")
	case deps.Log == nil:
		panic("profile: Deps.Log is required")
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
			Then(func(p store.ProfilePatch) (store.ProfileUpdate, error) {
				return d.Store.UpdateProfile(
					call.Request.Context, call.Principal.UserID, p, d.Now(), call.Audit(store.EventProfileUpdate),
				)
			}).
			MapErr(mapWriteErr).
			Map(d.replaced(call, cfg)).
			Get()
	})
}

func (d Deps) putPicture(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return media.Upload(d.pictures(), call.Request, func(descriptor string) (store.ProfileUpdate, error) {
			return d.setPicture(call, descriptor)
		}).
			MapErr(mapWriteErr).
			Map(d.replaced(call, cfg)).
			Get()
	})
}

func (d Deps) deletePicture(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return result.Of(d.setPicture(call, "")).
			MapErr(mapWriteErr).
			Map(d.replaced(call, cfg)).
			Get()
	})
}

func (d Deps) setPicture(call *auth.Call, picture string) (store.ProfileUpdate, error) {
	return d.Store.SetUserPicture( //nolint:wrapcheck // the store's error is already classified
		call.Request.Context, call.Principal.UserID, picture, d.Now(), call.Audit(store.EventProfileUpdate),
	)
}

func (d Deps) pictures() media.Pictures {
	return media.Pictures{Blobs: d.Blobs, Images: d.Images, Entropy: d.Entropy, Log: d.Log}
}

// replaced answers with the updated profile, after deleting the uploaded
// picture the write replaced, if there was one.
func (d Deps) replaced(call *auth.Call, cfg config.Config) func(store.ProfileUpdate) httpapi.Response {
	return func(updated store.ProfileUpdate) httpapi.Response {
		d.pictures().Replaced(call.Request, updated.PreviousPicture, updated.Profile.Picture)

		return httpapi.JSON(http.StatusOK, present(cfg.API.String, updated.Profile))
	}
}

// pictureHeaders are on every served variant: the object never changes, and it
// must never be rendered as anything but an image.
func pictureHeaders() map[string]string {
	return map[string]string{
		"Cache-Control":                media.CacheControlImmutable,
		"X-Content-Type-Options":       "nosniff",
		"Content-Security-Policy":      "default-src 'none'; sandbox",
		"Cross-Origin-Resource-Policy": "cross-origin",
	}
}

// serveSize serves one variant. A HEAD reads no object body.
func (d Deps) serveSize(size int, head bool) func(*auth.Call) result.Result[httpapi.Response] {
	return func(call *auth.Call) result.Result[httpapi.Response] {
		key := media.ObjectKey(call.Token().String(), size)

		read := d.Blobs.Get
		if head {
			read = d.Blobs.Head
		}

		obj, found, err := read(call.Request.Context, key)

		return result.Found(obj, found, err, apierr.New(apierr.NotFound, CodePictureNotFound, "picture not found")).
			Check(isWebP(key)).
			MapErr(unlessMissing(key)).
			Map(func(obj media.Object) httpapi.Response {
				return httpapi.Bytes(http.StatusOK, media.ContentTypeWebP, obj.Body).WithHeaders(pictureHeaders())
			})
	}
}

// isWebP refuses an object whose stored media type is not exactly WebP, which is
// all this service ever writes: anything else did not come from an upload, and
// is not served under an image type on a public, cached URL.
func isWebP(key string) func(media.Object) error {
	return func(obj media.Object) error {
		if obj.ContentType != media.ContentTypeWebP {
			return fmt.Errorf("%w: %s has type %q", errNotWebP, key, obj.ContentType)
		}

		return nil
	}
}

// unlessMissing classifies a failed read as storage being unavailable, and leaves
// the not-found answer as it is.
func unlessMissing(key string) func(error) error {
	return func(err error) error {
		if _, classified := errors.AsType[*apierr.Error](err); classified {
			return err
		}

		return apierr.New(apierr.Unavailable, CodePictureReadFailed, "picture storage is unavailable").
			WithCause(fmt.Errorf("read picture %s: %w", key, err))
	}
}

// errNotWebP is the cause when a stored picture is not typed as WebP.
var errNotWebP = errors.New("stored picture is not image/webp")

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
	if errors.Is(err, store.ErrAccountRevoked) {
		return newErr(apierr.Conflict, CodeRevoked, "the account is revoked and cannot be changed")
	}

	return err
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
