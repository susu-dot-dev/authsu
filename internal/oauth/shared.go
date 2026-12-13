package oauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Names of the parameters that more than one file reads or writes.
const (
	paramError = "error"
	paramState = "state"
	paramCode  = "code"

	paramClientID = "client_id"
)

// Error codes of the /api routes of this package. They are stable: clients and
// dashboards may match on them.
const (
	// CodeInvalidPending is the one answer to a pending request that cannot be
	// used, whatever the cause, which is only in the log.
	CodeInvalidPending = "invalid_oauth_request"

	// CodeInvalidConsent is a consent body that is not an answer.
	CodeInvalidConsent = "invalid_consent"

	// CodeConsentReplayed is an approval of a request already approved.
	CodeConsentReplayed = "consent_replayed"

	// CodeAgentLimit is an approval that would exceed the user's agent limit; its
	// value is agents' CodeLimit.
	CodeAgentLimit = "agent_limit_reached"

	// CodeAgentNotFound is an approval that names an agent the user does not have;
	// its value is agents' CodeNotFound.
	CodeAgentNotFound = "agent_not_found"

	// CodePictureNotFound is an approval of a new agent whose picture is not one of the user's library; its value is
	// store.CodePictureNotFound.
	CodePictureNotFound = "picture_not_found"

	// CodeIssueFailed is an authorization code that could not be issued.
	CodeIssueFailed = "oauth_code_issue_failed"

	// CodeConsentFailed is a consent write the database refused for no nameable
	// reason.
	CodeConsentFailed = "oauth_consent_failed"
)

// The OAuth error codes written to a client and to the UI.
const (
	oauthInvalidRequest      = httpapi.OAuthInvalidRequest
	oauthInvalidClient       = httpapi.OAuthInvalidClient
	oauthInvalidGrant        = httpapi.OAuthInvalidGrant
	oauthUnsupportedGrant    = httpapi.OAuthUnsupportedGrantType
	oauthInvalidScope        = httpapi.OAuthInvalidScope
	oauthInvalidTarget       = httpapi.OAuthInvalidTarget
	oauthServerError         = httpapi.OAuthServerError
	oauthTemporarilyDown     = httpapi.OAuthTemporarilyUnavailable
	oauthAccessDenied        = "access_denied"
	oauthUnsupportedResponse = "unsupported_response_type"

	// oauthInvalidRedirectURI is not an RFC 6749 code: only the UI ever shows it.
	oauthInvalidRedirectURI = "invalid_redirect_uri"
)

// describe is the fixed text of an OAuth error code. It never holds anything from
// the request, because it is written into a URL the client reads.
func describe(code string) string {
	text, known := descriptions()[code]
	if !known {
		return "the server could not complete the request"
	}

	return text
}

func descriptions() map[string]string {
	return map[string]string{
		oauthInvalidRequest: "the request is missing a parameter, repeats one, or has one that is not valid",
		oauthInvalidClient:  "the client could not be identified",
		oauthInvalidGrant: "the code or refresh token is not valid, or was issued to another client, " +
			"or the redirect URI or code verifier does not match",
		oauthUnsupportedGrant:    "the grant type is not supported",
		oauthInvalidRedirectURI:  "the redirect URI is missing or is not one the client registered",
		oauthInvalidScope:        "the scope is not valid for the resource",
		oauthInvalidTarget:       "the resource is missing or is not one this server issues tokens for",
		oauthUnsupportedResponse: "the response type is not supported",
		oauthAccessDenied:        "the user denied the request",
		oauthTemporarilyDown:     "the client's metadata could not be fetched; try again",
	}
}

// failure is the classified error for an OAuth error code; the cause is only in
// the log.
func failure(code string, cause error) *apierr.Error {
	kind := apierr.BadRequest

	switch code {
	case oauthServerError:
		kind = apierr.Internal
	case oauthTemporarilyDown:
		kind = apierr.Unavailable
	}

	return apierr.New(kind, code, describe(code)).WithCause(cause)
}

func refusing(code string) func(error) error {
	return func(cause error) error { return failure(code, cause) }
}

// oauthCode is the OAuth code a failure is reported under: server_error for any
// internal failure, so an unclassified one never leaks its code.
func oauthCode(err error) string {
	found := apierr.As(err)
	if found.Kind == apierr.Internal {
		return oauthServerError
	}

	return found.Code
}

func open(path string, maxBody int64, handle func(*auth.Call) result.Result[httpapi.Response]) auth.Route {
	return auth.Route{
		Method: http.MethodGet, Path: path, MaxBody: maxBody, Credential: auth.None, Handle: handle,
	}
}

func openOAuth(path string, maxBody int64, handle func(*auth.Call) result.Result[httpapi.Response]) auth.Route {
	return auth.Route{
		Method: http.MethodGet, Path: path, MaxBody: maxBody, Credential: auth.None, Errors: httpapi.ErrorsOAuth,
		Handle: handle,
	}
}

// form declares a POST route of the token endpoints: a form, no credential, the
// RFC 6749 error format.
func form(path string, maxBody int64, handle func(*auth.Call) result.Result[httpapi.Response]) auth.Route {
	return auth.Route{
		Method: http.MethodPost, Path: path, MaxBody: maxBody, Media: httpapi.MediaForm, Errors: httpapi.ErrorsOAuth,
		Credential: auth.None, Handle: handle,
	}
}

var errUserGone = errors.New("the account was revoked while its profile was read")

// identified declares a UserInfo route. A POST carries a form, which is no CSRF
// defence, so it takes a bearer token and no cookie.
func identified(
	method string, credential auth.Credential, maxBody int64, handle func(*auth.Call) result.Result[httpapi.Response],
) auth.Route {
	media := httpapi.MediaJSON
	if method == http.MethodPost {
		media = httpapi.MediaForm
	}

	return auth.Route{
		Method: method, Path: PathUserInfo, MaxBody: maxBody, Media: media, Errors: httpapi.ErrorsBearer,
		Credential: credential, Handle: handle,
	}
}

func requiredAs[T any](
	params httpapi.Params, name, invalid string, parse func(string) (T, error),
) result.Result[T] {
	return required(params, name).
		MapErr(refusing(oauthInvalidRequest)).
		Then(func(raw string) (T, error) {
			return result.Of(parse(raw)).MapErr(refusing(invalid)).Get()
		})
}

func (d Deps) table(cfg config.Config) audience.Table {
	return d.Resources(cfg.API.String)
}

// withQuery appends params to base, keeping any query a registered redirect URI
// already has (RFC 6749 section 3.1.2).
func withQuery(base string, params url.Values) string {
	separator := "?"

	switch {
	case strings.HasSuffix(base, "?") || strings.HasSuffix(base, "&"):
		separator = ""
	case strings.Contains(base, "?"):
		separator = "&"
	}

	return base + separator + params.Encode()
}

func uiPage(cfg config.Config, path string, params url.Values) string {
	return withQuery(cfg.UI.String+path, params)
}

func redirect(location string) httpapi.Response {
	return httpapi.Redirect(http.StatusFound, location)
}

// encode writes v as JSON without HTML escaping, which the sealed request's size
// budget assumes (input's TestPendingRequestFitsItsPayload).
func encode(v any) []byte {
	var out bytes.Buffer

	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)

	err := encoder.Encode(v)
	// coverage:ignore: a struct of strings and integers always encodes
	if err != nil {
		panic("oauth: encode: " + err.Error())
	}

	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

func hashOf(b []byte) []byte {
	sum := sha256.Sum256(b)

	return sum[:]
}
