package input

import (
	"encoding/base64"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/secret"
)

// Error codes of the token types. The route boundary maps a refused session
// token or API key to an unauthenticated response.
const (
	CodeInvalidInvitation   = "invalid_invitation"
	CodeInvalidSessionToken = "invalid_session_token"
	CodeInvalidAPIKey       = "invalid_api_key"

	CodeInvalidAuthorizationCode = "invalid_authorization_code"
	CodeInvalidRefreshToken      = "invalid_refresh_token"
	CodeInvalidAccessToken       = "invalid_access_token"
)

const (
	descInvalidInvitation   = "invitation token must be susu_inv_ followed by 43 base64url characters"
	descInvalidSessionToken = "session token must be susu_ses_ followed by 43 base64url characters"
	descInvalidKey          = "API key must be susu_key_ followed by 43 base64url characters"

	descInvalidAuthorizationCode = "authorization code must be susu_code_ followed by 43 base64url characters"
	descInvalidRefreshToken      = "refresh token must be susu_rt_ followed by 43 base64url characters"
	descInvalidAccessToken       = "access token must be susu_at_ followed by 43 base64url characters"
)

// The token types are the bearer secrets a client presents; each accepts exactly
// one kind, by its prefix. Each Hash is the 32 bytes stored in secrets.hash
// (migration 0001). See docs/secrets_design.md.

// InvitationToken is the secret an invitee presents to register.
type InvitationToken struct{ v string }

// ParseInvitationToken accepts only a canonical invitation token.
func ParseInvitationToken(raw string) (InvitationToken, error) {
	v, err := parseToken(raw, secret.TagInvitation, CodeInvalidInvitation, descInvalidInvitation)

	return InvitationToken{v: v}, err
}

// FirstRunSecret returns the configured FIRST_RUN_SECRET as an invitation token,
// or nil when it is unset or not a valid token. A rejected value is never
// described, so the secret cannot leak.
func FirstRunSecret(getenv func(string) string) *InvitationToken {
	token, err := ParseInvitationToken(config.FirstRunSecret(getenv))
	if err != nil {
		return nil
	}

	return &token
}

// String returns the token exactly as it was parsed.
func (t InvitationToken) String() string { return t.v }

// Hash returns the SHA-256 of the whole token, prefix included, as the 32
// bytes stored in secrets.hash. Each call returns a new slice.
func (t InvitationToken) Hash() []byte { return hashOf(t.v) }

// SessionToken is the secret a browser presents in the session cookie.
type SessionToken struct{ v string }

// ParseSessionToken accepts only a canonical session token.
func ParseSessionToken(raw string) (SessionToken, error) {
	v, err := parseToken(raw, secret.TagSession, CodeInvalidSessionToken, descInvalidSessionToken)

	return SessionToken{v: v}, err
}

// String returns the token exactly as it was parsed.
func (t SessionToken) String() string { return t.v }

// Hash returns the SHA-256 of the whole token, prefix included, as the 32
// bytes stored in secrets.hash. Each call returns a new slice.
func (t SessionToken) Hash() []byte { return hashOf(t.v) }

// APIKeyToken is the secret a caller presents as `Authorization: Bearer`.
type APIKeyToken struct{ v string }

// ParseAPIKeyToken accepts only a canonical API key.
func ParseAPIKeyToken(raw string) (APIKeyToken, error) {
	v, err := parseToken(raw, secret.TagAPIKey, CodeInvalidAPIKey, descInvalidKey)

	return APIKeyToken{v: v}, err
}

// String returns the token exactly as it was parsed.
func (t APIKeyToken) String() string { return t.v }

// Hash returns the SHA-256 of the whole token, prefix included, as the 32
// bytes stored in secrets.hash. Each call returns a new slice.
func (t APIKeyToken) Hash() []byte { return hashOf(t.v) }

// AuthorizationCode is the one-time code a client exchanges at the token
// endpoint.
type AuthorizationCode struct{ v string }

// ParseAuthorizationCode accepts only a canonical authorization code.
func ParseAuthorizationCode(raw string) (AuthorizationCode, error) {
	v, err := parseToken(raw, secret.TagOAuthCode, CodeInvalidAuthorizationCode, descInvalidAuthorizationCode)

	return AuthorizationCode{v: v}, err
}

// String returns the code exactly as it was parsed.
func (t AuthorizationCode) String() string { return t.v }

// Hash returns the SHA-256 of the whole token, prefix included, as the 32
// bytes stored in secrets.hash. Each call returns a new slice.
func (t AuthorizationCode) Hash() []byte { return hashOf(t.v) }

// RefreshToken is the secret a client exchanges for a new access token.
type RefreshToken struct{ v string }

// ParseRefreshToken accepts only a canonical refresh token.
func ParseRefreshToken(raw string) (RefreshToken, error) {
	v, err := parseToken(raw, secret.TagOAuthRefresh, CodeInvalidRefreshToken, descInvalidRefreshToken)

	return RefreshToken{v: v}, err
}

// String returns the token exactly as it was parsed.
func (t RefreshToken) String() string { return t.v }

// Hash returns the SHA-256 of the whole token, prefix included, as the 32
// bytes stored in secrets.hash. Each call returns a new slice.
func (t RefreshToken) Hash() []byte { return hashOf(t.v) }

// AccessToken is the secret a client presents to a resource server, and a
// resource server presents to introspection.
type AccessToken struct{ v string }

// ParseAccessToken accepts only a canonical access token.
func ParseAccessToken(raw string) (AccessToken, error) {
	v, err := parseToken(raw, secret.TagOAuthAccess, CodeInvalidAccessToken, descInvalidAccessToken)

	return AccessToken{v: v}, err
}

// String returns the token exactly as it was parsed.
func (t AccessToken) String() string { return t.v }

// Hash returns the SHA-256 of the whole token, prefix included, as the 32
// bytes stored in secrets.hash. Each call returns a new slice.
func (t AccessToken) Hash() []byte { return hashOf(t.v) }

// parseToken accepts raw only as the prefix of tag followed by a canonical
// secret.BodyLen-character body. The alphabet is checked before the strict
// decoder, which would otherwise skip '\r' and '\n'.
func parseToken(raw string, tag secret.Tag, code, description string) (string, error) {
	body, ok := strings.CutPrefix(raw, secret.Prefix(tag))
	if !ok || len(body) != secret.BodyLen || !base64URL(body) || !canonicalBody(body) {
		return "", refuse(code, description)
	}

	return raw, nil
}

func canonicalBody(body string) bool {
	_, err := base64.RawURLEncoding.Strict().DecodeString(body)

	return err == nil
}

func hashOf(token string) []byte {
	sum := secret.Hash(token)

	return sum[:]
}
