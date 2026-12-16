// Package pictures serves a user's picture library (upload, list, read, delete) and the public immutable picture
// URLs. A picture is uploaded on its own and used later by naming it. See docs/pictures_design.md.
package pictures

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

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

// MaxPerUser is how many pictures one library may hold.
const MaxPerUser = 50

// Error codes of the picture routes. They are stable: clients may match on them.
const (
	CodeNotFound       = store.CodePictureNotFound
	CodeLimit          = "picture_limit_reached"
	CodeInUse          = "picture_in_use"
	CodeAccountRevoked = "account_revoked"
	CodeReadFailed     = "picture_read_failed"
)

const (
	collectionPath = "/api/pictures"
	itemPath       = "/api/pictures/{id}"

	maxEmptyBody = 1024

	// libraryRoutes is how many routes the library itself has, before the public ones.
	libraryRoutes = 4
	builtinRoutes = 4
)

// Store is the persistence port required by the picture routes.
type Store interface {
	// ListPictures returns a page of the owner's pictures, newest first.
	ListPictures(ctx context.Context, owner string, cursor input.Cursor, limit input.PageLimit) (store.PicturePage, error)
	// GetPicture returns one of the owner's pictures, or store.ErrPictureNotFound.
	GetPicture(ctx context.Context, owner string, id input.ID) (store.Picture, error)
	// CreatePicture records an uploaded picture, or returns store.ErrAccountRevoked or store.ErrPictureLimit.
	CreatePicture(ctx context.Context, picture store.NewPicture) (store.Picture, error)
	// DeletePicture removes a picture nothing shows and returns it as it was, or store.ErrPictureNotFound or
	// store.ErrPictureInUse.
	DeletePicture(ctx context.Context, owner string, id input.ID, now time.Time, audit store.Audit) (store.Picture, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	Store   Store
	Blobs   media.BlobStore
	Images  media.ImageProcessor
	Now     func() time.Time
	NewID   func() string
	Entropy io.Reader
	Log     httpapi.Logger
}

// Picture is the JSON representation of one picture of the library.
type Picture struct {
	ID string `json:"id"`

	// URL is the public address of the picture at its standard size.
	URL string `json:"url"`

	// Descriptor is what to send as a profile's or an agent's picture to show this one.
	Descriptor string `json:"descriptor"`

	// InUse is how many profiles and agents show the picture. A picture in use cannot be deleted.
	InUse int64 `json:"inUse"`

	CreatedAt int64 `json:"createdAt"`
}

// ListResponse is the body of GET /api/pictures: one page, newest first.
type ListResponse struct {
	Pictures []Picture `json:"pictures"`

	// Next is the cursor of the following page; absent on the last.
	Next string `json:"next,omitempty"`
}

// Routes returns the picture library routes and the public picture routes. It panics when any dependency is nil.
func Routes(deps Deps) []auth.Route {
	checkDeps(deps)

	own := auth.Needs(scope.ProfileRead).WithoutAgents().FromOAuth()
	write := auth.Needs(scope.ProfileUpdate).WithoutAgents().FromOAuth()

	routes := make([]auth.Route, 0, libraryRoutes+builtinRoutes+2*len(media.Sizes()))
	routes = append(routes,
		auth.Route{
			Method: http.MethodGet, Path: collectionPath, MaxBody: maxEmptyBody,
			Credential: auth.Authenticated, Access: own, Handle: deps.list,
		},
		auth.Route{
			Method: http.MethodPost, Path: collectionPath, MaxBody: media.MaxUploadBytes, Media: httpapi.MediaImage,
			Credential: auth.Authenticated, Access: write, Handle: deps.create,
		},
		auth.Route{
			Method: http.MethodGet, Path: itemPath, MaxBody: maxEmptyBody,
			Credential: auth.Authenticated, Access: own, Handle: deps.get,
		},
		auth.Route{
			Method: http.MethodDelete, Path: itemPath, MaxBody: maxEmptyBody,
			Credential: auth.Authenticated, Access: write, Handle: deps.remove,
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

	routes = append(routes,
		auth.Route{
			Method: http.MethodGet, Path: media.SpritePath, MaxBody: maxEmptyBody,
			Credential: auth.None, Handle: deps.serveSprite,
		},
		auth.Route{
			Method: http.MethodHead, Path: media.SpritePath, MaxBody: maxEmptyBody,
			Credential: auth.None, Handle: deps.serveSprite,
		},
		auth.Route{
			Method: http.MethodGet, Path: media.MonogramPath, MaxBody: maxEmptyBody,
			Credential: auth.None, Handle: deps.serveMonogram(false),
		},
		auth.Route{
			Method: http.MethodHead, Path: media.MonogramPath, MaxBody: maxEmptyBody,
			Credential: auth.None, Handle: deps.serveMonogram(true),
		},
	)

	return routes
}

func checkDeps(deps Deps) {
	switch {
	case deps.Store == nil:
		panic("pictures: Deps.Store is required")
	case deps.Blobs == nil:
		panic("pictures: Deps.Blobs is required")
	case deps.Images == nil:
		panic("pictures: Deps.Images is required")
	case deps.Now == nil:
		panic("pictures: Deps.Now is required")
	case deps.NewID == nil:
		panic("pictures: Deps.NewID is required")
	case deps.Entropy == nil:
		panic("pictures: Deps.Entropy is required")
	case deps.Log == nil:
		panic("pictures: Deps.Log is required")
	}
}

func (d Deps) pictures() media.Pictures {
	return media.Pictures{Blobs: d.Blobs, Images: d.Images, Entropy: d.Entropy, Log: d.Log}
}

type page struct {
	cursor input.Cursor
	limit  input.PageLimit
}

func parsePage(query map[string][]string) result.Result[page] {
	return result.Of(input.ParsePageLimit(query["limit"])).
		Map(func(limit input.PageLimit) page { return page{limit: limit} }).
		Then(func(p page) (page, error) {
			return result.Of(input.ParseCursor(query["cursor"])).
				Map(func(cursor input.Cursor) page { p.cursor = cursor; return p }).
				Get()
		})
}

func (d Deps) list(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return parsePage(call.Request.Query).
			Then(func(p page) (store.PicturePage, error) {
				return d.Store.ListPictures(call.Request.Context, call.Principal.UserID, p.cursor, p.limit)
			}).
			Map(func(stored store.PicturePage) ListResponse {
				out := ListResponse{Pictures: make([]Picture, 0, len(stored.Pictures)), Next: stored.Next}

				for _, picture := range stored.Pictures {
					out.Pictures = append(out.Pictures, present(cfg.API.String, picture))
				}

				return out
			}).
			Map(func(out ListResponse) httpapi.Response { return httpapi.JSON(http.StatusOK, out) }).
			Get()
	})
}

func (d Deps) get(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return result.Of(d.Store.GetPicture(call.Request.Context, call.Principal.UserID, call.ID())).
			MapErr(mapErr).
			Map(func(stored store.Picture) httpapi.Response {
				return httpapi.JSON(http.StatusOK, present(cfg.API.String, stored))
			}).
			Get()
	})
}

// create stores the upload and records it in the caller's library. Nothing else changes: the picture is shown only
// once a profile or an agent is told to.
func (d Deps) create(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return media.Upload(d.pictures(), call.Request, func(token string) (store.Picture, error) {
			id := d.NewID()
			audit := call.Audit(store.EventPictureCreate).Target(id)

			return d.Store.CreatePicture(call.Request.Context, store.NewPicture{
				ID: id, Owner: call.Principal.UserID, Token: token, MaxHeld: MaxPerUser, CreatedAt: d.Now(), Audit: audit,
			})
		}).
			MapErr(mapErr).
			Map(func(stored store.Picture) httpapi.Response {
				return httpapi.JSON(http.StatusCreated, present(cfg.API.String, stored))
			}).
			Get()
	})
}

// remove deletes a picture nothing shows and answers with it as it was.
func (d Deps) remove(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		id := call.ID()
		audit := call.Audit(store.EventPictureDelete).Target(id.String())

		return result.Of(d.Store.DeletePicture(call.Request.Context, call.Principal.UserID, id, d.Now(), audit)).
			MapErr(mapErr).
			Map(func(gone store.Picture) httpapi.Response {
				// The row is gone, so the objects are unreachable whether or not deleting them succeeds.
				d.pictures().Remove(call.Request, gone.Token)

				return httpapi.JSON(http.StatusOK, present(cfg.API.String, gone))
			}).
			Get()
	})
}

func present(apiOrigin string, stored store.Picture) Picture {
	return Picture{
		ID:         stored.ID,
		URL:        media.FormatURL(apiOrigin, media.UploadPrefix+stored.Token),
		Descriptor: input.LibraryPrefix + stored.ID,
		InUse:      stored.InUse,
		CreatedAt:  stored.CreatedAt,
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

func (d Deps) serveSprite(call *auth.Call) result.Result[httpapi.Response] {
	picture, err := builtinPicture(call.Request.Query, "sprite")
	if err != nil {
		return result.Fail[httpapi.Response](err)
	}

	cfg, err := call.Config()
	if err != nil {
		return result.Fail[httpapi.Response](err)
	}

	variant := strings.TrimPrefix(picture.String(), "sprite:")
	location := cfg.UI.String + "/soots/sumi/" + url.PathEscape(variant) + "-160.webp"

	return result.Ok(httpapi.Redirect(http.StatusFound, location).WithHeaders(pictureHeaders()))
}

func (d Deps) serveMonogram(head bool) func(*auth.Call) result.Result[httpapi.Response] {
	return func(call *auth.Call) result.Result[httpapi.Response] {
		picture, err := builtinPicture(call.Request.Query, "monogram")
		if err != nil {
			return result.Fail[httpapi.Response](err)
		}

		body := monogramSVG(picture.String())
		if head {
			body = nil
		}

		return result.Ok(httpapi.Bytes(http.StatusOK, media.ContentTypeSVG, body).WithHeaders(pictureHeaders()))
	}
}

func builtinPicture(query map[string][]string, kind string) (input.Picture, error) {
	value := func(name string) (string, bool) {
		values, ok := query[name]
		if !ok || len(values) != 1 {
			return "", false
		}

		return values[0], true
	}

	var descriptor string
	if kind == "sprite" {
		variant, ok := value("variant")
		if !ok || len(query) != 1 {
			return input.Picture{}, invalidPictureQuery()
		}

		descriptor = "sprite:" + variant
	} else {
		theme, hasTheme := value("theme")
		text, hasText := value("text")
		if !hasTheme || !hasText || len(query) != 2 {
			return input.Picture{}, invalidPictureQuery()
		}

		descriptor = "monogram:" + theme + ":" + text
	}

	return input.ParsePicture(descriptor) //nolint:wrapcheck // the parser's refusal is the classified client error
}

func invalidPictureQuery() error {
	_, err := input.ParsePicture("")
	return err //nolint:wrapcheck // the parser's refusal is the classified client error
}

type monogramTheme struct {
	start, end, ink string
}

const monogramHashMultiplier uint32 = 31

func monogramSVG(descriptor string) []byte {
	rest := strings.TrimPrefix(descriptor, "monogram:")
	theme, text, _ := strings.Cut(rest, ":")
	colors := monogramColor(theme)
	fontSize := 72
	if utf8.RuneCountInString(text) == input.MaxMonogramTextRunes {
		fontSize = 50
	}

	const template = `<svg xmlns="http://www.w3.org/2000/svg" width="160" height="160" viewBox="0 0 160 160">` +
		`<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">` +
		`<stop stop-color="%s"/><stop offset="1" stop-color="%s"/></linearGradient></defs>` +
		`<circle cx="80" cy="80" r="80" fill="url(#g)"/>` +
		`<text x="80" y="80" fill="%s" font-family="system-ui,sans-serif" font-size="%d" ` +
		`font-weight="700" letter-spacing="1.5" text-anchor="middle" dominant-baseline="central">%s</text></svg>`

	return []byte(fmt.Sprintf(template, colors.start, colors.end, colors.ink, fontSize, html.EscapeString(text)))
}

func monogramColor(theme string) monogramTheme {
	themes := [...]monogramTheme{
		{start: "#d85a3f", end: "#9f2d1b", ink: "#fdf8f0"},
		{start: "#3c5d87", end: "#1f334f", ink: "#f6f2e9"},
		{start: "#4b7858", end: "#2b4c35", ink: "#f6f3ea"},
		{start: "#cf8a32", end: "#8d5518", ink: "#fdf8ef"},
		{start: "#7d4a68", end: "#4d293e", ink: "#fbf4f0"},
		{start: "#525d6b", end: "#2b323b", ink: "#f5f2eb"},
	}
	ids := [...]string{"vermilion", "indigo", "moss", "ochre", "plum", "slate"}
	for i, id := range ids {
		if theme == id {
			return themes[i]
		}
	}

	var hash uint32
	for i := range len(theme) {
		hash = hash*monogramHashMultiplier + uint32(theme[i])
	}

	return themes[hash%uint32(len(themes))]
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

		return result.Found(obj, found, err, apierr.New(apierr.NotFound, CodeNotFound, "picture not found")).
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

		return apierr.New(apierr.Unavailable, CodeReadFailed, "picture storage is unavailable").
			WithCause(fmt.Errorf("read picture %s: %w", key, err))
	}
}

// errNotWebP is the cause when a stored picture is not typed as WebP.
var errNotWebP = errors.New("stored picture is not image/webp")

func mapErr(err error) error {
	switch {
	case isErr(err, store.ErrPictureNotFound):
		return notFound(err)
	case isErr(err, store.ErrPictureInUse):
		return inUse(err)
	case isErr(err, store.ErrPictureLimit):
		return atLimit(err)
	case isErr(err, store.ErrAccountRevoked):
		return revoked(err)
	default:
		return err
	}
}

func notFound(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodeNotFound, "no such picture").WithCause(cause)
}

func inUse(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeInUse, "the picture is in use and cannot be deleted").WithCause(cause)
}

func atLimit(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeLimit, "the account has reached the limit of pictures").WithCause(cause)
}

func revoked(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeAccountRevoked, "the account is revoked and cannot be changed").
		WithCause(cause)
}

func isErr(err, target error) bool { return errors.Is(err, target) }
