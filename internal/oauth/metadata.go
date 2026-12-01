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

// metadataDocument is the RFC 8414 authorization server metadata.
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

// openIDDocument is the metadata plus what OpenID Connect Discovery requires.
//
//nolint:tagliatelle // OpenID Connect Discovery names the members, in snake case
type openIDDocument struct {
	metadataDocument

	UserInfoEndpoint                 string   `json:"userinfo_endpoint"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported                  []string `json:"claims_supported"`
}

// idTokenClaims are the claims the ID token and UserInfo may carry.
func idTokenClaims() []string {
	return []string{
		"iss", "sub", "aud", "iat", "exp", "auth_time", "nonce", "act", "oid", "name", "email", "email_verified",
	}
}

// document builds the metadata for cfg's deployment. response_modes_supported is
// stated as query only because the default would also claim fragment.
func (d Deps) document(cfg config.Config) metadataDocument {
	none := []string{"none"}
	scopes := []string{input.OpenIDScope}

	for _, name := range audience.Claims() {
		scopes = append(scopes, string(name))
	}

	for _, kind := range []audience.Kind{audience.KindApp, audience.KindAuth} {
		for _, name := range audience.OwnOf(kind) {
			scopes = append(scopes, string(name))
		}
	}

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

func (d Deps) metadata(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).
		Map(d.document).
		Map(func(doc metadataDocument) httpapi.Response { return httpapi.JSON(http.StatusOK, doc) })
}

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
