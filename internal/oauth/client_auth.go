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

// This file is the authentication of the confidential client, the Pages app
// (AppClientID): the one client that has a secret (APP_CLIENT_SECRET). It
// authenticates at the two endpoints that are for software that holds one, the
// token exchange (exchange.go) and introspection (introspect.go), with exactly
// the same rules: client_secret_basic (RFC 6749 section 2.3.1) or
// client_secret_post, never both, the client_id the app's, the secret compared in
// constant time. No other client has a secret, so no other client authenticates.

// Why a client was refused, for the log. None reaches the client.
var (
	errNoAppSecret      = errors.New("the app client's secret is not configured")
	errBadAppSecret     = errors.New("the app client's secret is not a valid secret")
	errNoClientSecret   = errors.New("the request carries no client secret")
	errTwoClientSecrets = errors.New("the request authenticates the client in more than one way")
	errBasicMalformed   = errors.New("the Authorization header is not a well-formed Basic credential")
	errSecretMismatch   = errors.New("the client secret does not match")
	errWrongClient      = errors.New("the client is not the app client")
)

// paramClientSecret is the client_secret parameter of client_secret_post.
const paramClientSecret = "client_secret"

// authenticateApp authenticates the app client: its secret, by Basic or in the
// body, compared in constant time with the configured one. It is the one
// authentication of the confidential client, used by the token exchange and by
// introspection alike, so the two cannot disagree about who the app is or how it
// proves it. The params must have been parsed with paramClientID and
// paramClientSecret among the names (a request that does not name them is read
// as one that sent neither).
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

// configuredSecret parses the secret the deployment is configured with. A
// deployment without a usable one cannot authenticate anyone: it is the service
// that is broken, not the client, so it is a 503 and never a secret that matches.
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

// unauthorizedClient is the 401 invalid_client of a client that failed to
// authenticate (RFC 6749 section 5.2). Its description is fixed and says nothing
// of why, and the cause is only in the log.
func unauthorizedClient(cause error) *apierr.Error {
	return apierr.New(apierr.Unauthorized, oauthInvalidClient, describe(oauthInvalidClient)).WithCause(cause)
}

// notConfigured is the 503 of a deployment whose configuration this grant type
// needs and does not have.
func notConfigured(cause error) *apierr.Error {
	return apierr.New(apierr.Unavailable, oauthTemporarilyDown, "the service is not configured").WithCause(cause)
}

// sameSecret compares two secrets in constant time. Each is hashed first, so
// the comparison is over two values of one length whatever was sent, and a
// presented secret of another length takes as long to refuse as one of the same.
func sameSecret(want, got input.ClientSecret) bool {
	a := sha256.Sum256([]byte(want.String()))
	b := sha256.Sum256([]byte(got.String()))

	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// presentedSecret reads the secret the client authenticated with, from the
// Authorization header (client_secret_basic) or the body (client_secret_post),
// and refuses a request that has neither or both. The client_id, when named
// either way, must be the app's (AppClientID), the one name the app client has.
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
// 2.3.1). The scheme is matched without regard to case, as RFC 7235 section 2.1
// says of every authentication scheme, and followed by exactly one space (the
// credentials are not trimmed: a doubled space or a tab is malformed). The id and
// the secret are form-urlencoded before they are joined, as the RFC says (so a
// "+" is a space and a ":" in the secret is its own, because only the first colon
// separates), and the id must be the app's, also when the body names one: the two
// cannot disagree.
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

// basicScheme is the authentication scheme of client_secret_basic, followed in the
// header by one space.
const basicScheme = "Basic "

// cutScheme returns what follows scheme at the start of header, comparing the
// scheme without regard to case (RFC 7235 section 2.1), and whether header began
// with it.
func cutScheme(header, scheme string) (string, bool) {
	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return "", false
	}

	return header[len(scheme):], true
}

// formDecode undoes the application/x-www-form-urlencoded encoding of a Basic
// credential's parts. A part that is not validly encoded is returned as it is,
// which then fails to be the app's id or a valid secret.
func formDecode(raw string) string {
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return raw
	}

	return decoded
}
