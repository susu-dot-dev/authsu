package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/susu-dot-dev/authsu/internal/apierr"
)

// The OAuth error codes a handler may emit through OAuthError (RFC 6749 section
// 5.2, RFC 7009, RFC 8707).
const (
	// OAuthInvalidRequest is a request that is missing a parameter, repeats one, or is malformed. 400.
	OAuthInvalidRequest = "invalid_request"
	// OAuthInvalidClient is a client that could not be identified or
	// authenticated. 400, or 401 (apierr.Unauthorized) with OAuthChallenge.
	OAuthInvalidClient = "invalid_client"
	// OAuthInvalidGrant is an invalid, expired or revoked code or refresh token, or a PKCE mismatch. 400.
	OAuthInvalidGrant = "invalid_grant"
	// OAuthUnauthorizedClient is a client that may not use the grant type. 400.
	OAuthUnauthorizedClient = "unauthorized_client"
	// OAuthUnsupportedGrantType is a grant_type authsu does not implement. 400.
	OAuthUnsupportedGrantType = "unsupported_grant_type"
	// OAuthInvalidScope is a scope that is unknown, repeated or beyond the grant. 400.
	OAuthInvalidScope = "invalid_scope"
	// OAuthUnsupportedTokenType is a token_type_hint authsu does not implement. 400.
	OAuthUnsupportedTokenType = "unsupported_token_type"
	// OAuthInvalidTarget is a resource that is not one authsu issues tokens for. 400.
	OAuthInvalidTarget = "invalid_target"
	// OAuthServerError is an unexpected failure. 500, with a fixed description.
	OAuthServerError = "server_error"
	// OAuthTemporarilyUnavailable is a service that cannot answer now. 503.
	OAuthTemporarilyUnavailable = "temporarily_unavailable"
)

// OAuthChallenge is the WWW-Authenticate value of a 401 on an ErrorsOAuth route: HTTP Basic.
const OAuthChallenge = `Basic realm="authsu", charset="UTF-8"`

// Bearer is the scheme of a protected resource's challenge (RFC 6750).
const bearerScheme = "Bearer"

// The error codes of a protected resource (RFC 6750 section 3.1).
const (
	// BearerInvalidToken is a credential that is not accepted. 401.
	BearerInvalidToken = "invalid_token"
	// BearerInsufficientScope is a valid token that lacks what the resource needs. 403.
	BearerInsufficientScope = "insufficient_scope"
)

// BearerChallenge is the WWW-Authenticate value of a 401 on an ErrorsBearer
// route. It is always invalid_token, even for a request with no credential, so
// the response is no oracle for whether one was sent.
const BearerChallenge = bearerScheme + ` realm="authsu", error="` + BearerInvalidToken + `"`

// BearerInsufficientScopeChallenge is the WWW-Authenticate value of a 403 insufficient_scope.
const BearerInsufficientScopeChallenge = bearerScheme + ` realm="authsu", error="` + BearerInsufficientScope + `"`

// bearerChallenge is the WWW-Authenticate value a failure carries on an
// ErrorsBearer route: a challenge for a 401 and for insufficient_scope, none otherwise.
func bearerChallenge(failure *apierr.Error, format ErrorFormat) string {
	switch {
	case format != ErrorsBearer:
		return ""
	case failure.Kind == apierr.Unauthorized:
		return BearerChallenge
	case failure.Kind == apierr.Forbidden && failure.Code == BearerInsufficientScope:
		return BearerInsufficientScopeChallenge
	default:
		return ""
	}
}

// BearerInsufficient is the failure a handler on an ErrorsBearer route returns
// for a valid token that lacks what the route needs.
func BearerInsufficient() *apierr.Error {
	return apierr.New(apierr.Forbidden, BearerInsufficientScope, "the access token does not carry the scope this needs")
}

// oauthKinds is every error code OAuthError accepts, with the apierr kind that gives its status.
func oauthKinds() map[string]apierr.Kind {
	return map[string]apierr.Kind{
		OAuthInvalidRequest:         apierr.BadRequest,
		OAuthInvalidClient:          apierr.BadRequest,
		OAuthInvalidGrant:           apierr.BadRequest,
		OAuthUnauthorizedClient:     apierr.BadRequest,
		OAuthUnsupportedGrantType:   apierr.BadRequest,
		OAuthInvalidScope:           apierr.BadRequest,
		OAuthUnsupportedTokenType:   apierr.BadRequest,
		OAuthInvalidTarget:          apierr.BadRequest,
		OAuthServerError:            apierr.Internal,
		OAuthTemporarilyUnavailable: apierr.Unavailable,
	}
}

// errUnknownOAuthCode is the cause when OAuthError is given an unknown code.
var errUnknownOAuthCode = errors.New("unknown OAuth error code")

// OAuthError returns the failure a handler on an ErrorsOAuth route returns to
// answer with a specific OAuth error code and fixed, client-safe description. An
// unknown code is a programming error and comes back Internal, so a typo fails closed.
func OAuthError(code, description string) *apierr.Error {
	kind, known := oauthKinds()[code]
	if !known {
		return apierr.New(apierr.Internal, "unknown_oauth_error", "internal error").
			WithCause(fmt.Errorf("%w: %q", errUnknownOAuthCode, code))
	}

	return apierr.New(kind, code, description)
}

// bearerCodeOf is the code of failure on an ErrorsBearer route, when that format gives it one.
func bearerCodeOf(failure *apierr.Error, format ErrorFormat) (string, bool) {
	switch {
	case format != ErrorsBearer:
		return "", false
	case failure.Kind == apierr.Unauthorized:
		return BearerInvalidToken, true
	case failure.Kind == apierr.Forbidden && failure.Code == BearerInsufficientScope:
		return BearerInsufficientScope, true
	default:
		return "", false
	}
}

// oauthCodeOf is the OAuth error code failure is sent under in format. The
// bearer-only insufficient_scope is not among oauthKinds, so an ErrorsOAuth
// route sends it as the code of its kind.
func oauthCodeOf(failure *apierr.Error, format ErrorFormat) string {
	if failure.Kind == apierr.Internal {
		return OAuthServerError
	}

	if code, ok := bearerCodeOf(failure, format); ok {
		return code
	}

	if _, known := oauthKinds()[failure.Code]; known {
		return failure.Code
	}

	switch failure.Kind { //nolint:exhaustive // Internal is handled above, and a kind this does not know fails closed
	case apierr.BadRequest, apierr.NotFound, apierr.MethodNotAllowed, apierr.Conflict, apierr.PayloadTooLarge,
		apierr.UnsupportedMediaType:
		return OAuthInvalidRequest
	case apierr.Unauthorized:
		return OAuthInvalidClient
	case apierr.Forbidden:
		return OAuthUnauthorizedClient
	case apierr.RateLimited, apierr.Unavailable:
		return OAuthTemporarilyUnavailable
	default:
		return OAuthServerError
	}
}

// oauthBody is the JSON shape of an RFC 6749 section 5.2 error response.
type oauthBody struct {
	Error       string `json:"error"`
	Description string `json:"error_description"` //nolint:tagliatelle // RFC 6749 section 5.2 names this member
}

// marshalOAuthError builds the RFC 6749 error body. Internal errors expose no description.
func marshalOAuthError(failure *apierr.Error, format ErrorFormat) []byte {
	body := oauthBody{Error: oauthCodeOf(failure, format), Description: failure.Description}
	if failure.Kind == apierr.Internal {
		body.Description = "internal error"
	}

	data, err := json.Marshal(body)
	// coverage:ignore: a struct of two strings always encodes
	if err != nil {
		return []byte(`{"error":"server_error","error_description":"internal error"}` + "\n")
	}

	return append(data, '\n')
}
