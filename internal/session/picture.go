package session

import (
	"errors"
	"net/http"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The upload allows the base64 representation plus its small JSON envelope.
const pictureUploadLimit = 132 * 1024
const pictureReadLimit = 1024

const picturePath = "/api/profile/picture"
const picturePrefix = "/api/pictures/"

type clearBody struct {
	ExpectedUserID string `json:"expectedUserId"`
}

type uploadBody struct {
	ExpectedUserID string `json:"expectedUserId"`
	PNG            string `json:"png"`
}
type pictureResponse struct {
	Picture string `json:"picture"`
}

func expectedAccount(call *auth.Call, raw string) error {
	//nolint:wrapcheck // the boundary renders the parser or account-change error as classified
	return result.Of(input.ParseID(raw)).Check(func(expected input.ID) error {
		if expected.String() != call.Principal.UserID {
			return apierr.New(apierr.Conflict, "account_changed", "the signed-in account changed")
		}
		return nil
	}).Err()
}

func (d Deps) savePicture(call *auth.Call) result.Result[httpapi.Response] {
	return httpapi.Decode[uploadBody](call.Request).
		Check(func(body uploadBody) error { return expectedAccount(call, body.ExpectedUserID) }).
		Then(func(body uploadBody) (input.Picture, error) { return input.ParsePicture(body.PNG) }).
		Then(func(picture input.Picture) (httpapi.Response, error) {
			cfg, err := call.Config()
			if err != nil {
				//nolint:wrapcheck // the response boundary consumes this classified failure
				return httpapi.Response{}, err
			}
			principal := call.Principal
			pictureID := d.NewPictureID().String()
			url := cfg.API.String + picturePrefix + pictureID
			wrote, err := d.Store.SavePicture(call.Request.Context, principal.UserID, principal.SecretID,
				d.Now(), pictureID, url, picture)
			if err != nil {
				//nolint:wrapcheck // the response boundary consumes this classified failure
				return httpapi.Response{}, err
			}
			if !wrote {
				return httpapi.Response{}, auth.Unauthenticated(errRevokedFirst)
			}
			return httpapi.JSON(http.StatusOK, pictureResponse{Picture: url}), nil
		})
}

func (d Deps) clearPicture(call *auth.Call) result.Result[httpapi.Response] {
	return httpapi.Decode[clearBody](call.Request).
		Check(func(body clearBody) error { return expectedAccount(call, body.ExpectedUserID) }).
		Then(func(clearBody) (httpapi.Response, error) {
			p := call.Principal
			return result.Of(d.Store.ClearPicture(call.Request.Context, p.UserID, p.SecretID, d.Now())).
				Then(func(live bool) (httpapi.Response, error) {
					if !live {
						return httpapi.Response{}, auth.Unauthenticated(errRevokedFirst)
					}
					return httpapi.Response{Status: http.StatusNoContent}, nil
				}).Get()
		})
}

func (d Deps) readPicture(call *auth.Call) result.Result[httpapi.Response] {
	image, err := d.Store.ReadPicture(call.Request.Context, call.ID())
	if errors.Is(err, store.ErrNotFound) {
		err = apierr.New(apierr.NotFound, "picture_not_found", "profile picture not found")
	}
	return result.Of(httpapi.Response{Status: http.StatusOK, Body: httpapi.PNG(image)}, err)
}
