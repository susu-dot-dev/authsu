// Package config reads the deployment's configuration: the root secret and the
// two origins everything else is derived from. API_ORIGIN is where this Worker
// is served; UI_ORIGIN is where the UI is served, whose host is the relying party
// ID and which is the one origin CORS allows (see httpapi.CORS).
//
// The OAuth signing key is not part of Config: parsing an RSA key is expensive
// under wasm, so LoadSigningKey is its own loader.
package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/webauthn"
)

// Environment names read by the handlers.
const (
	// SecretHMAC is the Worker secret that is the root key material. Each purpose
	// derives its own key from it; it is never used directly.
	SecretHMAC = "AUTH_HMAC_SECRET" //nolint:gosec // the name of a secret, not its value
	// SecretFirstRun is the Worker secret whose value becomes the first-run invitation token.
	SecretFirstRun = "FIRST_RUN_SECRET"
	// SecretAppClient is the Worker secret app.susu.dev authenticates with at the
	// token endpoint to exchange a user's token (RFC 8693).
	SecretAppClient = "APP_CLIENT_SECRET" //nolint:gosec // the name of a secret, not its value
	// VarAPIOrigin is the origin this Worker is served from.
	VarAPIOrigin = "API_ORIGIN"
	// VarUIOrigin is the origin the UI is served from.
	VarUIOrigin = "UI_ORIGIN"
)

// MinSecretLen is the shortest AUTH_HMAC_SECRET accepted: 32 random bytes in base64url.
const MinSecretLen = 32

// Errors Load returns. They describe the deployment, not the request.
var (
	// ErrSecret means the root secret is missing or too short.
	ErrSecret = errors.New("signing secret is missing or too short")
	// ErrOrigin means an origin setting is missing or is not a bare origin.
	ErrOrigin = errors.New("origin configuration is missing or invalid")
)

// Origin is a validated bare origin: a scheme, a host and an optional port.
type Origin struct {
	// String is the origin exactly as configured, as a browser sends it in an Origin header.
	String string
	// Host is the hostname alone: no scheme and no port.
	Host string
}

// ParseOrigin validates value as a bare origin: a scheme and a host, with an
// optional numeric port and nothing else. https is accepted for any host; plain
// http only for "localhost". The value must round-trip through url.URL
// unchanged, since a browser's Origin header is compared as a whole string.
func ParseOrigin(value string) (Origin, error) {
	parsed, err := url.Parse(value)
	if err != nil || !bare(parsed) || parsed.String() != value || value != strings.ToLower(value) {
		return Origin{}, fmt.Errorf("%w: %q", ErrOrigin, value)
	}

	if parsed.Scheme != "https" && !LocalHTTP(parsed.Scheme, parsed.Hostname()) {
		return Origin{}, fmt.Errorf("%w: %q", ErrOrigin, value)
	}

	return Origin{String: value, Host: parsed.Hostname()}, nil
}

// LocalHost is the one host plain http is accepted for.
const LocalHost = "localhost"

// LocalHTTP reports whether a URL with this scheme and hostname is the
// developer's own machine over plain http. It is the one localhost rule, so the
// allowances elsewhere (audience.Select, the CIMD client_id rules) cannot drift apart.
func LocalHTTP(scheme, hostname string) bool {
	return scheme == "http" && hostname == LocalHost
}

// Local reports whether the origin is http://localhost, with or without a port.
func (o Origin) Local() bool {
	return o.Host == LocalHost && strings.HasPrefix(o.String, "http://")
}

// bare reports whether u is a scheme, a host and an optional port, with nothing after the authority.
func bare(u *url.URL) bool {
	return u.Hostname() != "" && u.User == nil && noTrailer(u) && validPort(u)
}

// noTrailer reports whether u has nothing after its authority.
func noTrailer(u *url.URL) bool {
	return u.Opaque == "" && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

// validPort reports whether u has no port or a numeric one. url.Parse accepts
// "host:" with an empty port, so the colon is checked on the host itself.
func validPort(u *url.URL) bool {
	if strings.HasSuffix(u.Host, ":") {
		return false
	}

	return strings.Trim(u.Port(), "0123456789") == ""
}

// Derivation contexts, one per derived key, so a challenge created for one
// ceremony can never open as another. They carry a version suffix because
// changing one invalidates the challenges in flight.
const (
	registrationContext = "authsu/registration-challenge/v1"
	loginContext        = "authsu/login-challenge/v1"
	oauthRequestContext = "authsu/oauth-request/v1"
	approvalContext     = "authsu/approval-challenge/v1"
)

// derivationContexts is the one registry of contexts; the tests assert that no two are equal.
func derivationContexts() []string {
	return []string{registrationContext, loginContext, oauthRequestContext, approvalContext}
}

// Config is the deployment configuration for one request.
type Config struct {
	// RegistrationKey signs and opens registration challenges.
	RegistrationKey []byte
	// LoginKey signs and opens login challenges.
	LoginKey []byte
	// OAuthRequestKey seals and opens the pending authorization request that
	// travels through the UI between /oauth/authorize and consent.
	OAuthRequestKey []byte
	// ApprovalKey signs and opens the challenges of an approval's passkey ceremony.
	ApprovalKey []byte
	// API is the origin this Worker is served from.
	API Origin
	// UI is the origin the UI is served from.
	UI Origin
	// RP is the relying party: the UI's host as the ID, and the UI's origin as the one origin ceremonies are accepted
	// from.
	RP webauthn.RelyingParty
	// RPName is shown by the browser. It is the relying party ID.
	RPName string
}

// Load reads and validates the configuration. getenv is called per request,
// because the Worker's environment only exists while a request is handled.
func Load(getenv func(string) string) (Config, error) {
	secret := getenv(SecretHMAC)
	if len(secret) < MinSecretLen {
		return Config{}, ErrSecret
	}

	api, err := ParseOrigin(getenv(VarAPIOrigin))
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", VarAPIOrigin, err)
	}

	ui, err := ParseOrigin(getenv(VarUIOrigin))
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", VarUIOrigin, err)
	}

	return Config{
		RegistrationKey: deriveKey(secret, registrationContext),
		LoginKey:        deriveKey(secret, loginContext),
		OAuthRequestKey: deriveKey(secret, oauthRequestContext),
		ApprovalKey:     deriveKey(secret, approvalContext),
		API:             api,
		UI:              ui,
		RP:              webauthn.RelyingParty{ID: ui.Host, Origin: ui.String},
		RPName:          ui.Host,
	}, nil
}

// deriveKey derives the key for one purpose from the root secret.
func deriveKey(root, context string) []byte {
	mac := hmac.New(sha256.New, []byte(root))
	mac.Write([]byte(context))

	return mac.Sum(nil)
}

// AppClientSecret reads APP_CLIENT_SECRET, or "" when it is not set. It does not
// judge the value: the caller parses it with input.ParseClientSecret. It is not
// part of Config, so only the token exchange reads it.
func AppClientSecret(getenv func(string) string) string {
	return getenv(SecretAppClient)
}

// FirstRunSecret reads FIRST_RUN_SECRET, or "" when it is not set. It does not
// judge the value: the caller parses it with input.ParseInvitationToken.
func FirstRunSecret(getenv func(string) string) string {
	return getenv(SecretFirstRun)
}
