// Package mcp is the MCP endpoint: one POST route, /mcp, that speaks JSON-RPC
// 2.0 and offers tools, each of which is one of authsu's own REST routes under
// a name and a schema, and the protected resource metadata (RFC 9728) that lets
// a client find the authorization server. A tool call is sent through the route
// table in process with the caller's own Authorization header, so the route's
// own declaration is the only access rule. An API key or an OAuth access token
// is accepted. See docs/mcp_design.md.
package mcp

import (
	"context"
	"net/http"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Path is the endpoint.
const Path = "/mcp"

// PathResourceMetadata is the protected resource metadata (RFC 9728) of authsu's
// API, by its origin. PathEndpointMetadata is that of the endpoint: the well-known
// path with the endpoint's path appended (RFC 9728 section 3.1), which a client
// that was given the endpoint's address asks for first.
const (
	PathResourceMetadata = "/.well-known/oauth-protected-resource"
	PathEndpointMetadata = PathResourceMetadata + Path
)

// MaxDiscoveryBody caps the request to the metadata, which reads no body.
const MaxDiscoveryBody = 1 << 10

// MaxBody is the largest JSON-RPC message the route reads, in bytes.
const MaxBody = 16 << 10

// ServerName and ServerVersion identify the server to a client. The version is
// that of the tool surface.
const (
	ServerName    = "authsu"
	ServerVersion = "2"
)

// CodeSessionRefused refuses a session: the routes a tool reaches see only the
// Authorization header, so a cookie would pass here and fail inside.
const CodeSessionRefused = "session_not_accepted"

// Do sends a request through the REST routes and returns the answer
// (httpapi.Local in production).
type Do func(
	ctx context.Context, method, path string, body []byte, authorization []string,
) (httpapi.LocalResponse, error)

// Deps are the collaborators of Routes. Both are required.
type Deps struct {
	// Do sends a tool's request through the route table.
	Do Do

	// Resources selects the table of resources for an API_ORIGIN (audience.Select in
	// production). The metadata names its Auth resource, the audience of every token.
	Resources func(apiOrigin string) audience.Table
}

// PublicPaths are the exact paths that get the credential-less CORS policy
// (httpapi.CORS): the resource metadata, which a browser-based client reads
// from any origin. The endpoint itself keeps the credentialed policy.
func PublicPaths() []string { return []string{PathResourceMetadata, PathEndpointMetadata} }

// Routes returns the endpoint and its resource metadata. It panics on a missing dependency.
func Routes(deps Deps) []auth.Route {
	if deps.Do == nil || deps.Resources == nil {
		panic("mcp: Deps.Do and Deps.Resources are required")
	}

	h := &handlers{do: deps.Do, resources: deps.Resources}

	return []auth.Route{
		{
			Method: http.MethodPost, Path: Path, MaxBody: MaxBody, Media: httpapi.MediaJSON, Errors: httpapi.ErrorsAPI,
			Credential: auth.Authenticated, Access: auth.Open().FromOAuth(), Challenge: challenge, Handle: h.serve,
		},
		{
			Method: http.MethodGet, Path: PathResourceMetadata, MaxBody: MaxDiscoveryBody, Credential: auth.None,
			Handle: h.resourceMetadata(audience.Table.Auth),
		},
		{
			Method: http.MethodGet, Path: PathEndpointMetadata, MaxBody: MaxDiscoveryBody, Credential: auth.None,
			Handle: h.resourceMetadata(audience.Table.AuthMCP),
		},
	}
}

// resourceMetadata is the RFC 9728 document. Its resource is the identifier of
// authsu's own API that the document was asked for, which RFC 9728 section 3.3
// requires to be the one the well-known address was built from, and its
// authorization server is the issuer of the tokens. Either identifier is the same
// resource, so a token bound to either is accepted at the endpoint.
//
//nolint:tagliatelle // RFC 9728 names the members, in snake case
type resourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// resourceMetadata answers the metadata for the identifier that name selects.
func (h *handlers) resourceMetadata(
	name func(audience.Table) audience.Resource,
) func(*auth.Call) result.Result[httpapi.Response] {
	return func(call *auth.Call) result.Result[httpapi.Response] {
		return result.Of(call.Config()).
			Map(func(cfg config.Config) httpapi.Response {
				scopes := make([]string, 0, len(toolScopes()))
				for _, scopeName := range toolScopes() {
					scopes = append(scopes, string(scopeName))
				}

				return httpapi.JSON(http.StatusOK, resourceMetadata{
					Resource: name(h.resources(cfg.API.String)).String(), AuthorizationServers: []string{cfg.API.String},
					ScopesSupported: scopes, BearerMethodsSupported: []string{"header"},
				})
			})
	}
}

// toolScopes are the scopes the tools need that an access token may hold: what the
// metadata advertises, which a harness asks for all at once (TestAdvertisedScopesAreOneAuthorizationRequest).
func toolScopes() []scope.Scope {
	return []scope.Scope{
		scope.InvitationRead, scope.InvitationCreate, scope.InvitationUpdate, scope.InvitationRevoke,
		scope.UserRead, scope.UserRevoke,
		scope.SCIMRead, scope.SCIMCreate, scope.SCIMRevoke,
		scope.OrgRead, scope.OrgUpdate, scope.SandboxRevoke,
		scope.MemberRead, scope.MemberUpdate, scope.MemberRevoke,
		scope.KeyRead, scope.KeyCreate, scope.KeyUpdate, scope.KeyRevoke,
		scope.AgentRead, scope.AgentCreate, scope.AgentUpdate, scope.AgentRevoke,
	}
}

// challenge is the WWW-Authenticate value of a 401 at the endpoint: Bearer, with
// the location of the endpoint's resource metadata (RFC 9728 section 5.1). It is the same
// whether no credential was sent or one was refused, so it is no oracle.
func challenge(getenv func(string) string) string {
	origin, err := config.ParseOrigin(getenv(config.VarAPIOrigin))
	if err != nil {
		return "Bearer"
	}

	return `Bearer resource_metadata="` + origin.String + PathEndpointMetadata + `"`
}

type handlers struct {
	do        Do
	resources func(apiOrigin string) audience.Table
}

func (h *handlers) serve(call *auth.Call) result.Result[httpapi.Response] {
	if call.Principal.Kind == auth.KindSession {
		return result.Fail[httpapi.Response](
			apierr.New(apierr.Forbidden, CodeSessionRefused, "the MCP endpoint is called with an API key or an access token"))
	}

	msg, err := httpapi.Decode[message](call.Request).Get()
	if err != nil {
		return result.Ok(undecodable(err))
	}

	if refused := msg.refusal(); refused != nil {
		return result.Ok(*refused)
	}

	// A notification is never answered, whatever it names.
	if msg.ID == nil {
		return result.Ok(httpapi.Response{Status: http.StatusAccepted, Body: nil, Location: "", Cookies: nil})
	}

	switch msg.Method {
	case "initialize":
		return result.Ok(initialize(msg))
	case "ping":
		return result.Ok(answer(msg.ID, struct{}{}))
	case "tools/list":
		return result.Ok(answer(msg.ID, toolList()))
	case "tools/call":
		return h.callTool(call, msg)
	default:
		return result.Ok(protocolFailure(http.StatusOK, msg.ID, codeMethodNotFound, "method not found"))
	}
}

func undecodable(err error) httpapi.Response {
	switch apierr.As(err).Code {
	case "invalid_json", "empty_body", "trailing_data":
		return protocolFailure(http.StatusBadRequest, nil, codeParseError, "parse error")
	default:
		return protocolFailure(http.StatusBadRequest, nil, codeInvalidRequest, "invalid request")
	}
}
