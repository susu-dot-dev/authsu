package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/susu-dot-dev/authsu/internal/apierr"
)

// The OAuth error codes a handler may emit through OAuthError, from RFC 6749
// section 5.2 (the token endpoint), RFC 7009 section 2.2.1 (revocation) and RFC
// 8707 section 2 (resource indicators).
const (
	// OAuthInvalidRequest is a request that is missing a parameter, repeats
	// one, or is otherwise malformed. 400.
	OAuthInvalidRequest = "invalid_request"
	// OAuthInvalidClient is a client that could not be identified or
	// authenticated. 400 for a client_id that is not valid: authsu's public
	// clients never authenticate. A handler may give it the 401 kind instead
	// (apierr.Unauthorized), for the one confidential client that fails to
	// authenticate, and the response then carries OAuthChallenge.
	OAuthInvalidClient = "invalid_client"
	// OAuthInvalidGrant is an authorization code or refresh token that is
	// invalid, expired, revoked, or issued to another client or redirect URI,
	// or a PKCE verifier that does not match. 400.
	OAuthInvalidGrant = "invalid_grant"
	// OAuthUnauthorizedClient is a client that may not use the grant type. 400.
	OAuthUnauthorizedClient = "unauthorized_client"
	// OAuthUnsupportedGrantType is a grant_type authsu does not implement. 400.
	OAuthUnsupportedGrantType = "unsupported_grant_type"
	// OAuthInvalidScope is a scope that is unknown, repeated or beyond what the
	// grant allows. 400.
	OAuthInvalidScope = "invalid_scope"
	// OAuthUnsupportedTokenType is a token_type_hint authsu does not implement
	// (RFC 7009). 400.
	OAuthUnsupportedTokenType = "unsupported_token_type"
	// OAuthInvalidTarget is a resource that is not one authsu issues tokens
	// for (RFC 8707). 400.
	OAuthInvalidTarget = "invalid_target"
	// OAuthServerError is an unexpected failure. 500; the description is
	// always the fixed "internal error".
	OAuthServerError = "server_error"
	// OAuthTemporarilyUnavailable is a service that cannot answer now, a
	// database that is down or a deployment that is not configured. 503.
	OAuthTemporarilyUnavailable = "temporarily_unavailable"
)

// OAuthChallenge is the WWW-Authenticate value of a 401 on an ErrorsOAuth route
// (RFC 6749 section 5.2, RFC 7235 section 4.1): the one scheme a client may
// authenticate with at the token endpoint, HTTP Basic.
const OAuthChallenge = `Basic realm="authsu", charset="UTF-8"`

// Bearer is the scheme of a protected resource's challenge (RFC 6750).
const bearerScheme = "Bearer"

// The error codes of a protected resource (RFC 6750 section 3.1). The invalid_request
// code is OAuthInvalidRequest, which the same section names too.
const (
	// BearerInvalidToken is a credential that is not accepted: missing, malformed,
	// unknown, expired, revoked, or of a kind the resource does not take. 401.
	BearerInvalidToken = "invalid_token"
	// BearerInsufficientScope is a token that is valid and does not carry what the
	// resource needs. 403.
	BearerInsufficientScope = "insufficient_scope"
)

// BearerChallenge is the WWW-Authenticate value of a 401 on an ErrorsBearer route:
// the Bearer scheme with the realm and the error (RFC 6750 section 3). The
// error is always invalid_token, and it is sent even to a request that carried no
// credential at all, which the RFC would leave without one: telling those apart is
// the oracle the boundary's one answer to a credential that is not valid exists to
// avoid.
const BearerChallenge = bearerScheme + ` realm="authsu", error="` + BearerInvalidToken + `"`

// BearerInsufficientScopeChallenge is the WWW-Authenticate value of a 403
// insufficient_scope on an ErrorsBearer route (RFC 6750 section 3.1).
const BearerInsufficientScopeChallenge = bearerScheme + ` realm="authsu", error="` + BearerInsufficientScope + `"`

// bearerChallenge is the WWW-Authenticate value a failure carries on an
// ErrorsBearer route: BearerChallenge for every 401, and the insufficient_scope one
// for a 403 whose code is BearerInsufficientScope. Anything else carries none: a
// 405, a 413 or a 503 is not a verdict on the token.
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

// BearerInsufficient is the failure a handler on an ErrorsBearer route returns for
// a token that is valid and lacks what the route needs: 403 insufficient_scope
// (RFC 6750 section 3.1), with fixed, client-safe text.
func BearerInsufficient() *apierr.Error {
	return apierr.New(apierr.Forbidden, BearerInsufficientScope, "the access token does not carry the scope this needs")
}

// oauthKinds is every error code OAuthError accepts, with the apierr kind that
// gives its status. It is also the set of codes a failure may carry to be shown
// as itself on an ErrorsOAuth route.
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

// errUnknownOAuthCode is the cause when OAuthError is given a code that is not
// one of the constants above.
var errUnknownOAuthCode = errors.New("unknown OAuth error code")

// OAuthError returns the failure a handler on an ErrorsOAuth route returns to
// answer with a specific OAuth error code: code is one of the OAuth constants of
// this package and description is fixed, client-safe text (printable ASCII
// without quotes or backslashes, as RFC 6749 section 5.2 requires; never
// err.Error()). Its status is the standard one for the code, and its apierr
// code is the OAuth code, so the log and the response agree.
//
// A code that is not one of the constants is a programming error and comes back
// as an Internal error, which is sent as server_error, so a typo fails closed.
//
// What an ErrorsOAuth route sends for any failure, not only these:
//
//   - an Internal failure is {"error":"server_error","error_description":"internal
//     error"} with 500, whatever its code and description;
//   - a failure whose Code is one of the OAuth codes is sent as that code with
//     its own status and description;
//   - any other failure is sent under the OAuth code of its kind, with its own
//     status and description: BadRequest, NotFound, MethodNotAllowed, Conflict,
//     PayloadTooLarge and UnsupportedMediaType are invalid_request (so the
//     parameter errors of ParseParams, a 413 and a 415 are), Unauthorized is
//     invalid_client, Forbidden is unauthorized_client, RateLimited and
//     Unavailable (a store failure, 503 not_configured) are
//     temporarily_unavailable;
//   - an Unauthorized failure also carries WWW-Authenticate: OAuthChallenge.
//
// The detailed apierr code (body_too_large, duplicate_parameter) is in the log,
// not in this format, which has nowhere to put it.
func OAuthError(code, description string) *apierr.Error {
	kind, known := oauthKinds()[code]
	if !known {
		return apierr.New(apierr.Internal, "unknown_oauth_error", "internal error").
			WithCause(fmt.Errorf("%w: %q", errUnknownOAuthCode, code))
	}

	return apierr.New(kind, code, description)
}

// bearerCodeOf is the code of failure on an ErrorsBearer route, when that format
// gives it one: invalid_token for a 401, insufficient_scope for a 403 that carries
// BearerInsufficientScope.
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

// oauthCodeOf is the OAuth error code failure is sent under in format. On an
// ErrorsBearer route a 401 is invalid_token (RFC 6750 section 3.1), whatever its
// own code, and not the token endpoint's invalid_client; a 403 carrying
// BearerInsufficientScope is insufficient_scope (section 3.1). That code is a
// protected resource's alone, so it is not among oauthKinds: OAuthError refuses
// it, and an ErrorsOAuth route (RFC 6749 section 5.2 has no such code) sends it
// as the code of its kind.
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

// marshalOAuthError builds the RFC 6749 error body. Internal errors expose no
// description, as in marshalError. It cannot fail: it encodes two strings.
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
