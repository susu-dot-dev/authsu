package oauth

import (
	"net/http"
	"slices"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// UserInfo is the body of /oauth/userinfo: the ID token's identity claims,
// driven by the credential's scope alone.
type UserInfo = identityClaims

// userinfo answers GET and POST /oauth/userinfo for a session or an access token
// of any resource whose scope holds openid; a token without it is a 403.
func (d Deps) userinfo(call *auth.Call) result.Result[httpapi.Response] {
	who := call.Principal
	held := strings.Split(who.OAuthScope, " ")

	if !slices.Contains(held, scope.OpenID) {
		return result.Fail[httpapi.Response](httpapi.BearerInsufficient())
	}

	if !slices.Contains(held, string(scope.Profile)) && !slices.Contains(held, string(scope.Email)) {
		return result.Ok(claimsResponse(who, held, "", store.Identity{}))
	}

	stored, found, err := d.Store.UserIdentity(call.Request.Context, who.UserID)

	return result.Found(stored, found, err, auth.Unauthenticated(errUserGone)).
		Then(func(id store.Identity) (httpapi.Response, error) {
			// The origin is needed only to link an uploaded picture under the profile scope,
			// so an email-only token or a user with no uploaded picture succeeds even when
			// API_ORIGIN is invalid.
			if !slices.Contains(held, string(scope.Profile)) || !strings.HasPrefix(id.Picture, media.UploadPrefix) {
				return claimsResponse(who, held, "", id), nil
			}

			return result.Of(call.Config()).
				Map(func(cfg config.Config) httpapi.Response { return claimsResponse(who, held, cfg.API.String, id) }).
				Get()
		})
}

func claimsResponse(who auth.Principal, held []string, apiOrigin string, id store.Identity) httpapi.Response {
	return httpapi.JSON(http.StatusOK, newIdentityClaims(who.UserID, who.AgentID, who.OrgID, apiOrigin, held, id))
}
