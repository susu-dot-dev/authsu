package oauth

import (
	"net/http"
	"slices"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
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

	profile := "{}"

	if slices.Contains(held, string(scope.Profile)) || slices.Contains(held, string(scope.Email)) {
		stored, found, err := d.Store.UserProfile(call.Request.Context, who.UserID)
		if err != nil {
			return result.Fail[httpapi.Response](err)
		}

		if !found {
			return result.Fail[httpapi.Response](auth.Unauthenticated(errUserGone))
		}

		profile = stored
	}

	return result.Ok(httpapi.JSON(http.StatusOK, newIdentityClaims(who.UserID, who.AgentID, who.OrgID, held, profile)))
}
