package oauth

import (
	"net/http"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// metadataDocument is the authorization server metadata of RFC 8414, with
// the members RFC 9207 (authorization_response_iss_parameter_supported) and the
// Client ID Metadata Document draft (client_id_metadata_document_supported) add.
// Every member is derived from the request's configuration, so the document says
// what the deployment does and cannot drift from it: the endpoints are under
// API_ORIGIN, the scopes are the selected resource table's.
//
//nolint:tagliatelle // RFC 8414 names the members, in snake case
type metadataDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	RevocationEndpoint    string `json:"revocation_endpoint"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
	JWKSURI               string `json:"jwks_uri"`

	ScopesSupported                           []string `json:"scopes_supported"`
	ResponseTypesSupported                    []string `json:"response_types_supported"`
	ResponseModesSupported                    []string `json:"response_modes_supported"`
	GrantTypesSupported                       []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported             []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported         []string `json:"token_endpoint_auth_methods_supported"`
	RevocationEndpointAuthMethodsSupported    []string `json:"revocation_endpoint_auth_methods_supported"`
	IntrospectionEndpointAuthMethodsSupported []string `json:"introspection_endpoint_auth_methods_supported"`

	ClientIDMetadataDocumentSupported          bool `json:"client_id_metadata_document_supported"`
	AuthorizationResponseIssParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
}

// openIDDocument is the same document with what OpenID Connect Discovery 1.0
// requires on top: the UserInfo endpoint, the subject types, the ID token's
// signing algorithm, and the claims the ID token and UserInfo carry. The UserInfo
// endpoint is a member of this document only: RFC 8414 has no such member, and the
// endpoint is OpenID Connect's.
//
//nolint:tagliatelle // OpenID Connect Discovery names the members, in snake case
type openIDDocument struct {
	metadataDocument

	UserInfoEndpoint                 string   `json:"userinfo_endpoint"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported                  []string `json:"claims_supported"`
}

// idTokenClaims are the claims of the ID token and of UserInfo (docs/oauth_design.md): who
// signed in and when, for whom the token is, the request's nonce, the agent
// acting for the user (act, when an agent holds the grant) and the user's
// organization (oid), and the user's name (profile scope) and email (email scope),
// with email_verified false because authsu does not verify addresses. The token
// grants nothing.
func idTokenClaims() []string {
	return []string{
		"iss", "sub", "aud", "iat", "exp", "auth_time", "nonce", "act", "oid", "name", "email", "email_verified",
	}
}

// document builds the metadata for cfg's deployment. The "none" client
// authentication is what a public client uses at the token and revocation
// endpoints: neither authenticates it, which is why they are a request's own
// proof (a code with its verifier, a token) and never a credential. The token
// endpoint also lists the two secret methods of the one confidential client, the
// app's token exchange (exchange.go). Introspection is a separate endpoint of the
// resource server, not part of that exchange, and lists the same two methods
// because it authenticates the same client with the same secret (RFC 7662
// section 2.1 requires the caller to authenticate); "none" is absent from it.
// response_modes_supported is query only: a response is never
// sent in a fragment or a form post, and the default (query and fragment) would
// say it is.
func (d Deps) document(cfg config.Config) metadataDocument {
	none := []string{"none"}
	scopes := []string{input.OpenIDScope}

	// Both resources define the OpenID Connect scopes and no other scope: the
	// document lists each name once, the claims first, then the own scopes of
	// each resource in the table's order.
	for _, name := range audience.Claims() {
		scopes = append(scopes, string(name))
	}

	for _, kind := range []audience.Kind{audience.KindApp, audience.KindAuth} {
		for _, name := range audience.OwnOf(kind) {
			scopes = append(scopes, string(name))
		}
	}

	// Every resource accepts offline_access (input.ParseOAuthScopes), so it is
	// listed once, for every client.
	scopes = append(scopes, input.OfflineAccessScope)

	return metadataDocument{
		Issuer:                cfg.API.String,
		AuthorizationEndpoint: cfg.API.String + PathAuthorize,
		TokenEndpoint:         cfg.API.String + PathToken,
		RevocationEndpoint:    cfg.API.String + PathRevoke,
		IntrospectionEndpoint: cfg.API.String + PathIntrospect,
		JWKSURI:               cfg.API.String + PathJWKS,

		ScopesSupported:        scopes,
		ResponseTypesSupported: []string{paramCode},
		ResponseModesSupported: []string{"query"},
		GrantTypesSupported: []string{
			input.GrantAuthorizationCode, input.GrantRefreshToken, input.GrantTokenExchange,
		},
		CodeChallengeMethodsSupported:             []string{"S256"},
		TokenEndpointAuthMethodsSupported:         []string{"none", "client_secret_basic", "client_secret_post"},
		RevocationEndpointAuthMethodsSupported:    none,
		IntrospectionEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post"},

		ClientIDMetadataDocumentSupported:          true,
		AuthorizationResponseIssParameterSupported: true,
	}
}

// metadata answers GET /.well-known/oauth-authorization-server.
func (d Deps) metadata(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).
		Map(d.document).
		Map(func(doc metadataDocument) httpapi.Response { return httpapi.JSON(http.StatusOK, doc) })
}

// openIDConfiguration answers GET /.well-known/openid-configuration.
func (d Deps) openIDConfiguration(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).
		Map(func(cfg config.Config) openIDDocument {
			return openIDDocument{
				metadataDocument:                 d.document(cfg),
				UserInfoEndpoint:                 cfg.API.String + PathUserInfo,
				SubjectTypesSupported:            []string{"public"},
				IDTokenSigningAlgValuesSupported: []string{"RS256"},
				ClaimsSupported:                  idTokenClaims(),
			}
		}).
		Map(func(doc openIDDocument) httpapi.Response { return httpapi.JSON(http.StatusOK, doc) })
}
