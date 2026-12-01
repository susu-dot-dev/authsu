package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// This file authenticates the one confidential client, the Pages app
// (AppClientID), at the token exchange and at introspection.

// Why a client was refused, for the log only.
var (
	errNoAppSecret      = errors.New("the app client's secret is not configured")
	errBadAppSecret     = errors.New("the app client's secret is not a valid secret")
	errNoClientSecret   = errors.New("the request carries no client secret")
	errTwoClientSecrets = errors.New("the request authenticates the client in more than one way")
	errBasicMalformed   = errors.New("the Authorization header is not a well-formed Basic credential")
	errSecretMismatch   = errors.New("the client secret does not match")
	errWrongClient      = errors.New("the client is not the app client")
)

const paramClientSecret = "client_secret"

// authenticateApp authenticates the app client by its secret, by Basic or in the
// body. The params must have been parsed with paramClientID and paramClientSecret
// among the names.
func (d Deps) authenticateApp(call *auth.Call, params httpapi.Params) result.Result[struct{}] {
	return configuredSecret(d.AppClientSecret()).
		Then(func(want input.ClientSecret) (struct{}, error) {
			got, err := presentedSecret(call.Request.Authorization, params).Get()
			if err != nil {
				return struct{}{}, unauthorizedClient(err)
			}

			if !sameSecret(want, got) {
				return struct{}{}, unauthorizedClient(errSecretMismatch)
			}

			return struct{}{}, nil
		})
}

// configuredSecret parses the configured secret. Without a usable one the service
// is broken, not the client, so it is a 503 and never a match.
func configuredSecret(configured string) result.Result[input.ClientSecret] {
	parsed, err := input.ParseClientSecret(configured)
	if err == nil {
		return result.Ok(parsed)
	}

	cause := errBadAppSecret
	if configured == "" {
		cause = errNoAppSecret
	}

	return result.Fail[input.ClientSecret](notConfigured(cause))
}

// unauthorizedClient is the 401 invalid_client; the cause is only in the log.
func unauthorizedClient(cause error) *apierr.Error {
	return apierr.New(apierr.Unauthorized, oauthInvalidClient, describe(oauthInvalidClient)).WithCause(cause)
}

func notConfigured(cause error) *apierr.Error {
	return apierr.New(apierr.Unavailable, oauthTemporarilyDown, "the service is not configured").WithCause(cause)
}

// sameSecret compares in constant time; hashing first hides the secret's length.
func sameSecret(want, got input.ClientSecret) bool {
	a := sha256.Sum256([]byte(want.String()))
	b := sha256.Sum256([]byte(got.String()))

	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// presentedSecret reads the secret from the Authorization header or the body, and
// refuses a request that has neither or both. A named client_id must be the app's.
func presentedSecret(header []string, params httpapi.Params) result.Result[input.ClientSecret] {
	body, hasBody := params.Get(paramClientSecret)
	id, hasID := params.Get(paramClientID)

	switch {
	case len(header) > 1:
		return result.Fail[input.ClientSecret](errBasicMalformed)
	case len(header) == 1 && hasBody:
		return result.Fail[input.ClientSecret](errTwoClientSecrets)
	case len(header) == 1:
		return basicSecret(header[0], id, hasID)
	case !hasBody:
		return result.Fail[input.ClientSecret](errNoClientSecret)
	case !hasID || id != AppClientID:
		return result.Fail[input.ClientSecret](errWrongClient)
	}

	return result.Of(input.ParseClientSecret(body))
}

// basicSecret reads "Basic base64(client_id:client_secret)" (RFC 6749 section
// 2.3.1): the id and secret are form-decoded after splitting on the first colon,
// and an id in the body must agree.
func basicSecret(header, bodyID string, hasBodyID bool) result.Result[input.ClientSecret] {
	encoded, ok := cutScheme(header, basicScheme)
	if !ok {
		return result.Fail[input.ClientSecret](errBasicMalformed)
	}

	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return result.Fail[input.ClientSecret](errBasicMalformed)
	}

	rawID, rawSecret, found := strings.Cut(string(decoded), ":")
	if !found {
		return result.Fail[input.ClientSecret](errBasicMalformed)
	}

	id := formDecode(rawID)
	if id != AppClientID || (hasBodyID && bodyID != id) {
		return result.Fail[input.ClientSecret](errWrongClient)
	}

	return result.Of(input.ParseClientSecret(formDecode(rawSecret)))
}

const basicScheme = "Basic "

// cutScheme returns what follows scheme at the start of header, matching the
// scheme case-insensitively.
func cutScheme(header, scheme string) (string, bool) {
	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return "", false
	}

	return header[len(scheme):], true
}

// formDecode returns a part that is not validly encoded as it is, so it then
// fails to be the app's id or a valid secret.
func formDecode(raw string) string {
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return raw
	}

	return decoded
}
