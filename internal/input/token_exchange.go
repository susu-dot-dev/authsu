package input

import (
	"slices"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// The values of the RFC 8693 token exchange request. See docs/oauth_design.md.

//nolint:gosec // URNs that name a token type and an assertion type, not credentials
const (
	// GrantTokenExchange is the grant_type of a token exchange request.
	GrantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

	// TokenTypeAccessToken is the one accepted subject_token_type and sent
	// issued_token_type.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"

	// ClientAssertionTypeAccessToken says the client_assertion is the user's
	// access token, never a JWT.
	ClientAssertionTypeAccessToken = "urn:authsu:params:oauth:client-assertion-type:access-token"
)

const (
	// MinClientSecretBytes is the shortest shared secret accepted (config.MinSecretLen).
	MinClientSecretBytes = 32

	// MaxClientSecretBytes is the longest. The secret is never stored, so no
	// schema CHECK applies.
	MaxClientSecretBytes = 256
)

// CodeInvalidClientSecret is the error code of ParseClientSecret.
const CodeInvalidClientSecret = "invalid_client_secret"

const descInvalidClientSecret = "client secret must be 32 to 256 printable ASCII characters"

// ClientSecret is the shared secret the app client authenticates with at the
// token endpoint.
type ClientSecret struct{ v string }

// ParseClientSecret accepts 32 to 256 printable ASCII characters, none a space.
func ParseClientSecret(raw string) (ClientSecret, error) {
	if len(raw) < MinClientSecretBytes || len(raw) > MaxClientSecretBytes || !onlyBytes(raw, isVisibleASCII) {
		return ClientSecret{}, refuse(CodeInvalidClientSecret, descInvalidClientSecret)
	}

	return ClientSecret{v: raw}, nil
}

func isVisibleASCII(c byte) bool { return c > 0x20 && c < 0x7f }

// String returns the secret for the token endpoint's constant-time compare only;
// it must never reach a log or a response.
func (s ClientSecret) String() string { return s.v }

// ExchangeAudience is the audience a token exchange asks for. Only the Auth
// resource is valid.
type ExchangeAudience struct{ r audience.Resource }

// CodeInvalidExchangeAudience is the error code of ParseExchangeAudience.
const CodeInvalidExchangeAudience = "invalid_exchange_audience"

const descInvalidExchangeAudience = "audience must be exactly the URI of this server's own API"

// ParseExchangeAudience accepts exactly the identifier of the table's Auth resource.
func ParseExchangeAudience(raw string, table audience.Table) (ExchangeAudience, error) {
	parsed, err := table.Parse(raw)
	if err != nil || !parsed.IsAuth() {
		return ExchangeAudience{}, refuse(CodeInvalidExchangeAudience, descInvalidExchangeAudience)
	}

	return ExchangeAudience{r: parsed}, nil
}

// Resource returns the audience.
func (a ExchangeAudience) Resource() audience.Resource { return a.r }

const (
	// MaxExchangeScopeBytes bounds the scope parameter's text. The names become
	// the issued key's scope, which must fit within api_keys.scope's 1024 bytes.
	MaxExchangeScopeBytes = 256

	// MaxExchangeScopeEntries bounds the names of one ExchangeScopes.
	MaxExchangeScopeEntries = 16
)

// CodeInvalidExchangeScope is the error code of ParseExchangeScopes.
const CodeInvalidExchangeScope = "invalid_exchange_scope"

const descInvalidExchangeScope = "scope must be 1 to 256 characters of scope names that this exchange may issue, " +
	"each given once and separated by a single space"

// ExchangeScopes is the scope an exchanged token carries: allowed Auth resource
// names, each once, in the order asked.
type ExchangeScopes struct{ names []string }

// ParseExchangeScopes reads the "scope" parameter of a token exchange request.
// Absent means allowed, written out in full; a present value must be single-space
// separated names, each in allowed, none repeated. openid and offline_access are
// refused because an exchange issues no ID token or refresh token.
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

func exchangeScopesOf(allowed []scope.Scope) ExchangeScopes {
	names := make([]string, len(allowed))
	for i, name := range allowed {
		names[i] = string(name)
	}

	return ExchangeScopes{names: names}
}

// Names returns a copy of the names in order.
func (s ExchangeScopes) Names() []string { return slices.Clone(s.names) }

func (s ExchangeScopes) String() string { return strings.Join(s.names, " ") }
