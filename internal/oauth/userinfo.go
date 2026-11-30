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

// UserInfo is the body of GET and POST /oauth/userinfo (OpenID Connect Core
// section 5.3): the claims about the person the credential speaks for, which are
// the ID token's identity claims (identityClaims) and are the same for every
// credential, driven by its scope alone:
//
//   - sub, the user's id, and oid, the id of their organization, always;
//   - act, whose sub is the agent's id, only when an agent holds the grant;
//   - name, when the scope holds profile;
//   - email and email_verified (always false: authsu does not verify an address),
//     when the scope holds email.
//
// It carries no role, no capability and no expiry: what a person may do at authsu
// is the boundary's to decide at each request, and a relying party reads it nowhere
// else. A member that has no value (a name the person never gave) is absent and
// never sent empty.
type UserInfo = identityClaims

// userinfo answers GET and POST /oauth/userinfo (OpenID Connect Core section
// 5.3). It is OpenID Connect's resource, hosted by the authorization server, and
// so is the one place an access token of ANY resource of this server is read
// (auth.Identified): a token issued for the Pages app is as good here as one for
// authsu's own API, because the question is whose token it is and what it was
// issued for, which this server answers for everything it issued. It is not a
// credential of authsu's own API, and nothing it returns can be used to act.
//
// The credential is one of two, never both and never an API key (the boundary
// refuses both and every other kind, 401 invalid_token alike):
//
//   - an OAuth access token as a bearer token, live and of any resource, whose
//     scope holds openid: UserInfo is what the openid scope opens, so a token that
//     was not issued with it (an exchange's, which carries org:read and
//     directory:read, or a grant for the App resource that asked for Pages scopes
//     alone) is 403 insufficient_scope, and says nothing else of the token. The
//     claims it gets are those of its own scope.
//   - the session cookie, which holds openid, profile and email (auth.SessionOAuthScope):
//     a person who is signed in may ask who they are, which is what the UI does.
//
// The POST is for a client that sends a form and is accepted only with a bearer
// token: a form is a CORS-safelisted type, so it is no defence against a forged
// cross-site request, and a cookie must not authenticate one. The boundary
// refuses a cookie on that route as no credential. A client that posts the token
// as the access_token parameter (RFC 6750 section 2.2) is not served: the header
// is the one way a token is presented, as everywhere else.
//
// The profile is read in one statement that is also conditional on the account
// not being revoked (store.UserProfile), so a user revoked between the credential's
// resolution and the read is not described. The answer is never cached.
func (d Deps) userinfo(call *auth.Call) result.Result[httpapi.Response] {
	who := call.Principal
	held := strings.Split(who.OAuthScope, " ")

	if !slices.Contains(held, scope.OpenID) {
		return result.Fail[httpapi.Response](httpapi.BearerInsufficient())
	}

	// A profile is read only for the claims that need it.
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
