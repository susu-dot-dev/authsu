// Package oauth is the OAuth 2.1 authorization server: discovery, the key set,
// the authorization endpoint, the consent API the UI calls, the token,
// revocation, introspection and UserInfo endpoints, and the user's grant routes.
// Each route lives in its own file; shared.go and pending.go hold what they
// share.
//
// See docs/oauth_design.md.
package oauth

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/fetch"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// The routes' paths, named once because the discovery documents repeat them.
const (
	// PathMetadata is the RFC 8414 authorization server metadata.
	PathMetadata = "/.well-known/oauth-authorization-server"
	// PathOpenIDConfiguration is the OpenID Connect discovery document.
	PathOpenIDConfiguration = "/.well-known/openid-configuration"
	// PathJWKS is the key set the ID token is verified with.
	PathJWKS = "/.well-known/jwks.json"
	// PathAuthorize is the authorization endpoint.
	PathAuthorize = "/oauth/authorize"
	// PathToken is the token endpoint.
	PathToken = "/oauth/token" //nolint:gosec // a path, not a credential
	// PathRevoke is the revocation endpoint (RFC 7009).
	PathRevoke = "/oauth/revoke"
	// PathIntrospect is the introspection endpoint (RFC 7662).
	PathIntrospect = "/oauth/introspect"
	// PathUserInfo is the OpenID Connect UserInfo endpoint.
	PathUserInfo = "/oauth/userinfo"
	// PathRequest is the UI's read of a pending authorization request.
	PathRequest = "/api/oauth/request"
	// PathConsent is the UI's answer to one.
	PathConsent = "/api/oauth/consent"
	// PathGrants is the user's list of grants, and PathGrant one of them.
	PathGrants = "/api/grant"
	PathGrant  = "/api/grant/{id}"
)

// The UI pages the browser is sent to, relative to UI_ORIGIN.
const (
	uiConsentPath = "/oauth/consent"
	uiLoginPath   = "/oauth/login"
	uiErrorPath   = "/oauth/error"
)

// Limits of the routes, in bytes of the request's query string or body.
const (
	// MaxDiscoveryBody caps the request to a discovery document or the key set.
	MaxDiscoveryBody = 1 << 10

	// MaxQuery caps the query string of the authorization endpoint and of the
	// read of a pending request.
	MaxQuery = 8 << 10

	// MaxConsentBody caps the consent body (TestConsentBodyBound).
	MaxConsentBody = 12 << 10

	// MaxTokenBody caps the token request.
	MaxTokenBody = 8 << 10

	// MaxRevokeBody caps the revocation request; the token may be any text.
	MaxRevokeBody = 4 << 10

	// MaxIntrospectBody caps the introspection request; the token may be any text.
	MaxIntrospectBody = 2 << 10

	// MaxUserInfoBody caps the request to UserInfo, which reads no body.
	MaxUserInfoBody = 1 << 10

	// MaxGrantQuery caps the query string of the grant routes.
	MaxGrantQuery = 1 << 10
)

// PendingLifetime is how long a pending authorization request can be approved.
const PendingLifetime = 10 * time.Minute

// Store is the part of the database the routes use. Failures must come back
// classified, because they are sent as they are.
//
//nolint:interfacebloat // one method per atomic store operation, and a grant is made two ways (a user's and an agent's)
type Store interface {
	// CreateUserGrant writes the grant of a trusted client, held by the user, as
	// one batch; a store refusal writes nothing.
	CreateUserGrant(ctx context.Context, grant store.UserGrant) error
	// CreateAgentGrant writes the grant held by an agent, with the agent when the
	// user chose to create one, as one batch; a store refusal writes nothing.
	CreateAgentGrant(ctx context.Context, grant store.AgentGrant) error

	// ExchangeCode spends an authorization code and gives the grant its first
	// refresh and access tokens, as one atomic write; a refusal writes nothing.
	ExchangeCode(ctx context.Context, exchange store.CodeExchange, now time.Time) (store.Exchanged, error)
	// Refresh rotates a refresh token and replaces the grant's access token. A
	// refusal writes nothing and the token stays good.
	Refresh(ctx context.Context, exchange store.RefreshExchange, now time.Time) (store.Exchanged, error)
	// CreateExchangedToken writes the access token of a token exchange as a token
	// of the subject's own grant, conditional on the subject still being live;
	// otherwise it returns store.ErrSubjectInactive and writes nothing.
	CreateExchangedToken(ctx context.Context, token store.ExchangedToken) error
	// UserIdentity returns the stored identity fields of an account that is not
	// revoked, and reports false otherwise.
	UserIdentity(ctx context.Context, id string) (store.Identity, bool, error)
	// IntrospectAccessToken reads a live access token for exactly one of these
	// identifiers of one resource, and reports false for any other.
	IntrospectAccessToken(
		ctx context.Context, token input.AccessToken, identifiers []input.ResourceID, now time.Time,
	) (store.ActiveAccessToken, bool, error)
	// RevokeRefreshToken revokes the grant a refresh token belongs to, if it is
	// the client's. A token that is not one is no error.
	RevokeRefreshToken(
		ctx context.Context, token input.RefreshToken, client input.ClientID, now time.Time, audit store.Audit,
	) error
	// RevokeAccessToken revokes an access token alone, if it is the client's.
	RevokeAccessToken(
		ctx context.Context, token input.AccessToken, client input.ClientID, now time.Time, audit store.Audit,
	) error

	// ListGrants returns a page of the owner's grants, newest first.
	ListGrants(
		ctx context.Context, owner string, cursor input.Cursor, limit input.PageLimit,
	) (store.GrantPage, error)
	// GetGrant returns one of the owner's grants, or store.ErrNotFound.
	GetGrant(ctx context.Context, owner string, id input.ID) (store.Grant, error)
	// RevokeGrant revokes one of the owner's grants and returns it as the write
	// left it, or store.ErrNotFound.
	RevokeGrant(ctx context.Context, owner string, id input.ID, now time.Time, audit store.Audit) (store.Grant, error)
}

// Deps are the collaborators of Routes. All are required: Routes panics on a
// missing one, so a handler never meets a nil dependency.
type Deps struct {
	// Store holds the grants.
	Store Store

	// Resources selects the table of resources for an API_ORIGIN
	// (audience.Select in production).
	Resources func(apiOrigin string) audience.Table

	// Fetch sends the request for a client's metadata document. It must not
	// follow redirects.
	Fetch fetch.Doer

	// Now is the clock.
	Now func() time.Time

	// Entropy is the source of the pending request's random value and the
	// authorization code (crypto/rand.Reader in production).
	Entropy io.Reader

	// NewID returns a fresh UUIDv7 in canonical text form.
	NewID func() string

	// MaxAgents is how many active agents a user may have (agents.MaxAgentsPerUser
	// in production); passed in because features do not import each other.
	MaxAgents int

	// Notify is told of the agent a successful consent created.
	Notify syncout.Notifier

	// AppClientSecret returns the secret the app client authenticates the token
	// exchange and introspection with. It is a function because the Worker's
	// environment only exists while a request is handled.
	AppClientSecret func() string

	// Log records the cause of a request answered with a redirect.
	Log httpapi.Logger
}

// PublicPaths are the exact paths that get the credential-less CORS policy
// (httpapi.CORS): called from a browser on any origin, never with a cookie.
func PublicPaths() []string {
	return []string{PathMetadata, PathOpenIDConfiguration, PathJWKS, PathToken, PathRevoke}
}

// SplitPaths are the exact paths whose CORS policy depends on the credential the
// request carries (httpapi.CORS): any origin with a bearer token, only the UI's
// origin with the session cookie.
func SplitPaths() []string {
	return []string{PathUserInfo}
}

// NoCORSPaths are the exact paths that get no CORS at all (httpapi.CORS), so the
// UI's credentialed policy never lets a page on its origin call them.
func NoCORSPaths() []string {
	return []string{PathAuthorize, PathIntrospect}
}

// Routes returns the OAuth routes. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Resources": deps.Resources == nil, "Fetch": deps.Fetch == nil,
		"Now": deps.Now == nil, "Entropy": deps.Entropy == nil, "NewID": deps.NewID == nil,
		"MaxAgents": deps.MaxAgents <= 0, "AppClientSecret": deps.AppClientSecret == nil, "Log": deps.Log == nil,
		"Notify": deps.Notify == nil,
	} {
		if missing {
			panic("oauth: Deps." + name + " is required")
		}
	}

	return []auth.Route{
		open(PathMetadata, MaxDiscoveryBody, deps.metadata),
		open(PathOpenIDConfiguration, MaxDiscoveryBody, deps.openIDConfiguration),
		open(PathJWKS, MaxDiscoveryBody, deps.jwks),
		openOAuth(PathAuthorize, MaxQuery, deps.authorize),
		open(PathRequest, MaxQuery, deps.request),
		{
			Method: http.MethodPost, Path: PathConsent, MaxBody: MaxConsentBody,
			Credential: auth.Authenticated, Access: auth.Open().Sessions().WithoutAgents(), Handle: deps.consent,
		},
		form(PathToken, MaxTokenBody, deps.token),
		form(PathRevoke, MaxRevokeBody, deps.revoke),
		form(PathIntrospect, MaxIntrospectBody, deps.introspect),
		identified(http.MethodGet, auth.Identified, MaxUserInfoBody, deps.userinfo),
		identified(http.MethodPost, auth.IdentifiedBearer, MaxUserInfoBody, deps.userinfo),
		grantRoute(http.MethodGet, PathGrants, auth.Needs(scope.GrantRead), deps.listGrants),
		grantRoute(http.MethodGet, PathGrant, auth.Needs(scope.GrantRead), deps.getGrant),
		grantRoute(http.MethodDelete, PathGrant, auth.Needs(scope.GrantRevoke).WithoutAgents(), deps.revokeGrant),
	}
}
