package input

import (
	"slices"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// The values of the RFC 8693 token exchange request (docs/oauth_design.md,
// "Token exchange"): the grant type, the token type and client assertion type
// identifiers, the secret the one exchanging client authenticates with, and the
// audience it asks for.

// The identifiers of the token exchange request. They are compared whole.
//
//nolint:gosec // URNs that name a token type and an assertion type, not credentials
const (
	// GrantTokenExchange is the grant_type of a token exchange request (RFC 8693
	// section 2.1).
	GrantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

	// TokenTypeAccessToken is the one token type identifier that is accepted as a
	// subject_token_type and sent as the issued_token_type (RFC 8693 section 3):
	// an OAuth 2.0 access token. authsu's access tokens are opaque, so the type
	// says what the token is and nothing about its encoding.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"

	// ClientAssertionTypeAccessToken is the client_assertion_type that says the
	// client_assertion is the user's access token. RFC 7521 section 4.2 lets a
	// profile define its own assertion type as an absolute URI, and this is that:
	// a private-use URN under the "authsu" name, never a JWT, because authsu does
	// not read JWTs (docs/oauth_design.md, "The ID token is the only JWT").
	ClientAssertionTypeAccessToken = "urn:authsu:params:oauth:client-assertion-type:access-token"
)

// Bounds of ClientSecret.
const (
	// MinClientSecretBytes is the shortest shared secret accepted: 32 random bytes
	// are 43 base64url characters, the same as every generated secret
	// (config.MinSecretLen), so anything shorter is not a generated value.
	MinClientSecretBytes = 32

	// MaxClientSecretBytes is the longest. It only stops a runaway value from
	// being compared: the secret is never stored, so no schema CHECK applies. A
	// form-encoded secret as long as this is well inside the token endpoint's
	// body cap (oauth.MaxTokenBody).
	MaxClientSecretBytes = 256
)

// CodeInvalidClientSecret is the error code of ParseClientSecret. The token
// endpoint reports it as invalid_client, and never says why.
const CodeInvalidClientSecret = "invalid_client_secret"

const descInvalidClientSecret = "client secret must be 32 to 256 printable ASCII characters"

// ClientSecret is a secret a client presented to authenticate: the shared secret
// of the app client at the token endpoint. It can only be built by its parser.
type ClientSecret struct{ v string }

// ParseClientSecret accepts 32 to 256 printable ASCII characters (0x21 to 0x7E:
// no space, control character or non-ASCII byte), which is every spelling of a
// secret that `openssl rand -base64 32` or a password manager makes and that a
// header or a form carries without ambiguity. It is kept as it is: nothing is
// trimmed, so a secret with a trailing space or newline is refused rather than
// matched.
func ParseClientSecret(raw string) (ClientSecret, error) {
	if len(raw) < MinClientSecretBytes || len(raw) > MaxClientSecretBytes || !onlyBytes(raw, isVisibleASCII) {
		return ClientSecret{}, refuse(CodeInvalidClientSecret, descInvalidClientSecret)
	}

	return ClientSecret{v: raw}, nil
}

// isVisibleASCII is a printable ASCII character that is not a space.
func isVisibleASCII(c byte) bool { return c > 0x20 && c < 0x7f }

// String returns the secret exactly as it was parsed. It is for the one
// comparison that needs the bytes (a constant-time compare in the token
// endpoint): it must never reach a log or a response.
func (s ClientSecret) String() string { return s.v }

// ExchangeAudience is the audience (RFC 8693 section 2.1 "audience", and RFC
// 8707 "resource") a token exchange asks for. Only the Auth resource is valid.
type ExchangeAudience struct{ r audience.Resource }

// CodeInvalidExchangeAudience is the error code of ParseExchangeAudience. The
// token endpoint reports it as invalid_target.
const CodeInvalidExchangeAudience = "invalid_exchange_audience"

const descInvalidExchangeAudience = "audience must be exactly the URI of this server's own API"

// ParseExchangeAudience accepts exactly the identifier of the table's Auth
// resource (audience.Table.Parse compares it whole) and refuses every other
// value: the App resource, a bare host, a trailing slash, another case.
func ParseExchangeAudience(raw string, table audience.Table) (ExchangeAudience, error) {
	parsed, err := table.Parse(raw)
	if err != nil || !parsed.IsAuth() {
		return ExchangeAudience{}, refuse(CodeInvalidExchangeAudience, descInvalidExchangeAudience)
	}

	return ExchangeAudience{r: parsed}, nil
}

// Resource returns the audience.
func (a ExchangeAudience) Resource() audience.Resource { return a.r }

// Bounds of ExchangeScopes.
const (
	// MaxExchangeScopeBytes bounds the text of the scope parameter of an exchange.
	// The longest legitimate value is every name of the allow-list, which is far
	// smaller; the bound only keeps a runaway value from being split. The scope
	// is never stored by the exchange itself: it becomes the scope of the issued
	// key, whose column allows 1024 bytes (api_keys.scope, which holds the JSON
	// array), and the names are bounded by MaxExchangeScopeEntries.
	MaxExchangeScopeBytes = 256

	// MaxExchangeScopeEntries bounds the names of one ExchangeScopes.
	MaxExchangeScopeEntries = 16
)

// CodeInvalidExchangeScope is the error code of ParseExchangeScopes. The token
// endpoint reports it as invalid_scope.
const CodeInvalidExchangeScope = "invalid_exchange_scope"

const descInvalidExchangeScope = "scope must be 1 to 256 characters of scope names that this exchange may issue, " +
	"each given once and separated by a single space"

// ExchangeScopes is the scope an exchanged token carries: names of the Auth
// resource that the exchange allows, each once, in the order they were asked for.
type ExchangeScopes struct{ names []string }

// ParseExchangeScopes reads the "scope" parameter of a token exchange request.
// present is whether it was sent, target is the audience the exchange is for,
// and allowed is the exchange's allow-list: the names it may issue, in order,
// which must all be scopes of the Auth resource (audience.CheckNames). Absent is
// allowed, written out in full, so the token never carries "whatever the default
// is".
//
// A present value is the names of RFC 6749 section 3.3, separated by a single
// space, and is refused whole if it is empty, has a leading, trailing or doubled
// space or any other separator, names a scope that is not in allowed (whether it
// belongs to the App resource, to no resource, or to the Auth resource but is
// not one the exchange issues), names the same scope twice, or is longer than
// MaxExchangeScopeBytes or has more than MaxExchangeScopeEntries names. It
// refuses and never repairs: nothing is trimmed, reordered or dropped. The
// openid and offline_access names are not scopes of the Auth resource and are
// refused, because an exchange issues no ID token and no refresh token.
func ParseExchangeScopes(
	raw string, present bool, target ExchangeAudience, allowed []scope.Scope,
) (ExchangeScopes, error) {
	if !present {
		return exchangeScopesOf(allowed), nil
	}

	if raw == "" || len(raw) > MaxExchangeScopeBytes {
		return ExchangeScopes{}, refuse(CodeInvalidExchangeScope, descInvalidExchangeScope)
	}

	names := strings.Split(raw, " ")
	if len(names) > MaxExchangeScopeEntries || audience.CheckNames(target.r, names) != nil {
		return ExchangeScopes{}, refuse(CodeInvalidExchangeScope, descInvalidExchangeScope)
	}

	for _, name := range names {
		if !slices.Contains(allowed, scope.Scope(name)) {
			return ExchangeScopes{}, refuse(CodeInvalidExchangeScope, descInvalidExchangeScope)
		}
	}

	return ExchangeScopes{names: names}, nil
}

// exchangeScopesOf is the ExchangeScopes of scopes that are already allowed.
func exchangeScopesOf(allowed []scope.Scope) ExchangeScopes {
	names := make([]string, len(allowed))
	for i, name := range allowed {
		names[i] = string(name)
	}

	return ExchangeScopes{names: names}
}

// Names returns the names in order. It is a copy.
func (s ExchangeScopes) Names() []string { return slices.Clone(s.names) }

// String returns the names joined by single spaces: the scope of the response.
func (s ExchangeScopes) String() string { return strings.Join(s.names, " ") }
