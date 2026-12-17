package mcp_test

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/mcp"
)

// TestEndpointIsDeclared pins what the boundary is told: the endpoint is one POST route that needs a
// credential and nothing more, and an OAuth token may use it. Its declaration is not the access
// rule (each tool's REST route is), so this table is also the record that the looseness is deliberate.
func TestEndpointIsDeclared(t *testing.T) {
	t.Parallel()

	endpoint := mcp.Routes(mcp.Deps{Do: newHarness(t).rest.do, Resources: audience.Select})[0]

	got := map[string]bool{
		"POST":                             endpoint.Method == http.MethodPost,
		"the path":                         endpoint.Path == "/mcp",
		"a credential":                     endpoint.Credential == auth.Authenticated,
		"nothing more, and an OAuth token": endpoint.Access == auth.Open().FromOAuth(),
		"the body limit":                   endpoint.MaxBody == mcp.MaxBody,
		"JSON":                             endpoint.Media == httpapi.MediaJSON,
		"the API's errors":                 endpoint.Errors == httpapi.ErrorsAPI,
		"a handler":                        endpoint.Handle != nil,
		"a challenge":                      endpoint.Challenge != nil,
	}

	for what, ok := range got {
		if !ok {
			t.Errorf("the endpoint does not declare %s: %+v", what, endpoint)
		}
	}
}

// TestMetadataIsDeclared: each resource metadata document is open to anyone, takes no body, and is a
// path the endpoint publishes to any origin.
func TestMetadataIsDeclared(t *testing.T) {
	t.Parallel()

	routes := mcp.Routes(mcp.Deps{Do: newHarness(t).rest.do, Resources: audience.Select})
	if len(routes) != 3 {
		t.Fatalf("%d routes, want the endpoint and its two metadata documents", len(routes))
	}

	for i, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		metadata := routes[i+1]

		got := map[string]bool{
			"GET":           metadata.Method == http.MethodGet,
			"the path":      metadata.Path == path,
			"no credential": metadata.Credential == auth.None,
			"no access":     metadata.Access == auth.Access{},
			"a handler":     metadata.Handle != nil,
			"no challenge":  metadata.Challenge == nil,
			"a small limit": metadata.MaxBody == mcp.MaxDiscoveryBody,
			"to be public":  slices.Contains(mcp.PublicPaths(), metadata.Path),
		}

		for what, ok := range got {
			if !ok {
				t.Errorf("the metadata at %s does not declare %s: %+v", path, what, metadata)
			}
		}
	}

	if len(mcp.PublicPaths()) != 2 {
		t.Errorf("public paths = %v, want exactly the two metadata documents", mcp.PublicPaths())
	}
}

// TestRoutesRefuseAMissingDependency: a deployment without Do is not an MCP
// server with a degraded mode, it fails when it is built.
func TestRoutesRefuseAMissingDependency(t *testing.T) {
	t.Parallel()

	rest := newHarness(t).rest

	for name, deps := range map[string]mcp.Deps{
		"no Do":        {Do: nil, Resources: audience.Select},
		"no Resources": {Do: rest.do, Resources: nil},
		"neither":      {Do: nil, Resources: nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			mcp.Routes(deps)
		})
	}
}

const (
	// unauthenticatedCode is the one code of every 401.
	unauthenticatedCode = "unauthenticated"
	// developmentOrigin is the origin of the development table.
	developmentOrigin = "http://localhost:8787"
	// metadataChallenge is the WWW-Authenticate value of a 401 under apiOrigin.
	metadataChallenge = `Bearer resource_metadata="` + apiOrigin + `/.well-known/oauth-protected-resource/mcp"`
	// pingMessage is a message that needs no tool.
	pingMessage = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	// absentKey is a well-formed key no one holds.
	absentKey = "Bearer susu_key_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	// absentToken is a well-formed access token no one holds.
	absentToken = "Bearer susu_oat_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

// callerCase is a caller of the endpoint and what the boundary answers.
type callerCase struct {
	name      string
	request   func(*harness) request
	status    int
	code      string
	challenge string
}

// ping is a request of the protocol carrying what a caller presents.
func ping(authorization string, cookie func(*harness) *http.Cookie) func(*harness) request {
	return func(h *harness) request {
		req := request{method: http.MethodPost, body: pingMessage, contentType: jsonType, authorization: authorization}
		if cookie != nil {
			req.cookie = cookie(h)
		}

		return req
	}
}

// callerCases are everything a caller may present at the endpoint. A key or an OAuth token is let
// through whatever its scopes; a session is refused; every 401 carries the same challenge.
func callerCases() []callerCase {
	session := (*harness).session
	granted := func(agent string) func(*harness) request {
		return func(h *harness) request { return ping(h.oauthToken(agent), nil)(h) }
	}

	// signedOut is a caller the boundary answers with the one 401 and its challenge.
	signedOut := func(name string, req func(*harness) request) callerCase {
		return callerCase{name, req, http.StatusUnauthorized, unauthenticatedCode, metadataChallenge}
	}

	return []callerCase{
		signedOut("no credential", ping("", nil)),
		{"a session", ping("", session), http.StatusForbidden, mcp.CodeSessionRefused, ""},
		signedOut("a session with a bogus key header", ping(absentKey, session)),
		signedOut("a key that does not exist", ping(absentKey, nil)),
		signedOut("an access token that does not exist", ping(absentToken, nil)),
		signedOut("another scheme", ping("Basic eDp5", nil)),
		{"an OAuth token the user holds", granted(""), http.StatusOK, "", ""},
		{"an OAuth token an agent holds", granted(adminID), http.StatusOK, "", ""},
		{"an API key with no scopes", func(h *harness) request { return ping(h.key(), nil)(h) }, http.StatusOK, "", ""},
	}
}

// TestWhoMayCall: a session is refused because the REST routes see only the
// Authorization header; a key or an OAuth token is let through whatever its
// scopes, since the route a tool reaches decides. A 401 carries the challenge
// that points a client at the resource metadata, whether or not it sent anything.
func TestWhoMayCall(t *testing.T) {
	t.Parallel()

	for _, tt := range callerCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.do(tt.request(harn))

			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.status, rec.Body.String())
			}

			if tt.code != "" && !strings.Contains(rec.Body.String(), `"code":"`+tt.code+`"`) {
				t.Errorf("body = %s, want code %s", rec.Body.String(), tt.code)
			}

			if got := rec.Header().Get("WWW-Authenticate"); got != tt.challenge {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tt.challenge)
			}

			if len(harn.rest.calls) != 0 {
				t.Errorf("reached the routes: %+v", harn.rest.calls)
			}
		})
	}
}

// TestChallengeNeedsAValidOrigin: with API_ORIGIN missing or not a bare origin the 401 is still a
// Bearer challenge, but names no location it cannot vouch for.
func TestChallengeNeedsAValidOrigin(t *testing.T) {
	t.Parallel()

	for name, origin := range map[string]string{
		"missing": "", "not an origin": "https://auth.example.com/x", "upper case": "HTTPS://AUTH.EXAMPLE.COM",
		"plain http": "http://auth.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.env[config.VarAPIOrigin] = origin

			rec := harn.do(request{method: http.MethodPost, body: `{}`, contentType: jsonType})

			if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("= %d %q, want 401 with a bare Bearer challenge", rec.Code, rec.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

// TestRefusalsAfterAuthenticationCarryNoChallenge: a 403 is no sign-out, so it says nothing about
// where to sign in.
func TestRefusalsAfterAuthenticationCarryNoChallenge(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	rec := harn.do(request{method: http.MethodPost, body: `{}`, contentType: jsonType, cookie: harn.session()})

	if rec.Code != http.StatusForbidden || rec.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("= %d %q, want a 403 with no challenge", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

// TestResourceMetadata is the RFC 9728 document: the resource is the identifier of authsu's own API
// the document was asked for (RFC 9728 section 3.3), the origin at the root and the endpoint's address
// at the endpoint's path, and the authorization server is the issuer, the origin the service is served
// from. The issuer and the resource are the same text only in development.
func TestResourceMetadata(t *testing.T) {
	t.Parallel()

	wantScopes := []any{
		"invitation:read", "invitation:create", "invitation:update", "invitation:revoke", "user:read", "user:revoke",
		"scim:read", "scim:create", "scim:revoke",
		"org:read", "org:update", "sandbox:revoke", "member:read", "member:update", "member:revoke",
		"key:read", "key:create", "key:update", "key:revoke",
		"agent:read", "agent:create", "agent:update", "agent:revoke",
	}

	document := func(resource, issuer string) map[string]any {
		return map[string]any{
			"resource": resource, "authorization_servers": []any{issuer},
			"scopes_supported": wantScopes, "bearer_methods_supported": []any{"header"},
		}
	}

	tests := map[string]struct {
		origin string
		path   string
		want   map[string]any
	}{
		"production, by origin": {
			apiOrigin, mcp.PathResourceMetadata, document(audience.ProductionAuth, apiOrigin),
		},
		"production, by the endpoint": {
			apiOrigin, mcp.PathEndpointMetadata, document(audience.ProductionAuthMCP, apiOrigin),
		},
		"development, by origin": {
			developmentOrigin, mcp.PathResourceMetadata, document(developmentOrigin, developmentOrigin),
		},
		"development, by the endpoint": {
			developmentOrigin, mcp.PathEndpointMetadata, document(developmentOrigin+"/mcp", developmentOrigin),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.env[config.VarAPIOrigin] = tt.origin

			rec := harn.do(request{method: http.MethodGet, path: tt.path})

			if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != jsonType {
				t.Fatalf("= %d %v: %s", rec.Code, rec.Header(), rec.Body.String())
			}

			if got := decode(t, rec.Body.String()); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("document = %v\nwant %v", got, tt.want)
			}

			if len(harn.rest.calls) != 0 {
				t.Errorf("reached the routes: %+v", harn.rest.calls)
			}
		})
	}
}

// TestAdvertisedScopesAreOneAuthorizationRequest: a harness asks for every scope the metadata advertises,
// at once and with offline_access, and the authorization endpoint must take that as one request for the API.
// A harness that follows the metadata cannot be turned away by it.
func TestAdvertisedScopesAreOneAuthorizationRequest(t *testing.T) {
	t.Parallel()

	rec := newHarness(t).do(request{method: http.MethodGet, path: mcp.PathResourceMetadata})
	if rec.Code != http.StatusOK {
		t.Fatalf("= %d: %s", rec.Code, rec.Body.String())
	}

	document, ok := decode(t, rec.Body.String()).(map[string]any)
	if !ok {
		t.Fatalf("not an object: %s", rec.Body.String())
	}

	advertised, ok := document["scopes_supported"].([]any)
	if !ok || len(advertised) == 0 {
		t.Fatalf("no scopes_supported in %s", rec.Body.String())
	}

	names := make([]string, 0, len(advertised)+1)
	for _, name := range advertised {
		names = append(names, name.(string)) //nolint:forcetypeassert // decoded from the document under test
	}

	request := strings.Join(append(names, input.OfflineAccessScope), " ")

	_, err := input.ParseOAuthScopes(request, true, audience.Select(apiOrigin).Auth())
	if err != nil {
		t.Errorf("%d scopes, %d bytes, are refused as one request: %v", len(names), len(request), err)
	}
}

// TestResourceMetadataIsOnlyTheDocument: it takes no credential, so one is never read, and it
// answers only GET, at either path.
func TestResourceMetadataIsOnlyTheDocument(t *testing.T) {
	t.Parallel()

	for _, path := range []string{mcp.PathResourceMetadata, mcp.PathEndpointMetadata} {
		t.Run(path+": a credential is not read", func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.do(request{
				method: http.MethodGet, path: path,
				authorization: "Bearer susu_key_" + strings.Repeat("A", 43), cookie: harn.session(),
			})

			if rec.Code != http.StatusOK {
				t.Errorf("= %d, want 200", rec.Code)
			}
		})

		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			t.Run(path+": "+method, func(t *testing.T) {
				t.Parallel()

				rec := newHarness(t).do(request{method: method, path: path, contentType: jsonType})

				if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET" {
					t.Errorf("= %d Allow %q, want 405 allowing GET", rec.Code, rec.Header().Get("Allow"))
				}
			})
		}

		t.Run(path+": an unconfigured deployment is 503", func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			delete(harn.env, config.SecretHMAC)

			rec := harn.do(request{method: http.MethodGet, path: path})
			if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "not_configured") {
				t.Errorf("= %d %s, want 503 not_configured", rec.Code, rec.Body.String())
			}
		})
	}
}

// TestRequestsTheBoundaryRefuses: the method, the media type and the size are
// the boundary's, in the API's own error format.
func TestRequestsTheBoundaryRefuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		req    func(*harness) request
		status int
		code   string
	}{
		{"GET (there is no stream)", func(h *harness) request {
			return request{method: http.MethodGet, authorization: h.key()}
		}, http.StatusMethodNotAllowed, "method_not_allowed"},
		{"another media type", func(h *harness) request {
			return request{method: http.MethodPost, body: "{}", contentType: "text/plain", authorization: h.key()}
		}, http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"a body over the limit", func(h *harness) request {
			return request{
				method: http.MethodPost, body: strings.Repeat(" ", mcp.MaxBody+1), contentType: jsonType,
				authorization: h.key(),
			}
		}, http.StatusRequestEntityTooLarge, "body_too_large"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.do(tt.req(harn))

			if rec.Code != tt.status || !strings.Contains(rec.Body.String(), `"code":"`+tt.code+`"`) {
				t.Errorf("response = %d %s, want %d %s", rec.Code, rec.Body.String(), tt.status, tt.code)
			}

			if len(harn.rest.calls) != 0 {
				t.Errorf("reached the routes: %+v", harn.rest.calls)
			}
		})
	}
}

// protocolCase is a message in, and the status and JSON body out.
type protocolCase struct {
	name   string
	body   string
	status int
	want   string
}

// Answers the protocol tests repeat.
const (
	invalidParams = `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid params"}}`
	invalidFrame  = `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}`
	parseFailure  = `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`
)

// runProtocol sends each case's body and compares the status and the JSON body,
// as JSON so spelling and member order do not matter. The REST routes are never
// reached by a message of the protocol.
func runProtocol(t *testing.T, tests []protocolCase) {
	t.Helper()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.post(tt.body)

			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.status, rec.Body.String())
			}

			if !reflect.DeepEqual(decode(t, rec.Body.String()), decode(t, tt.want)) {
				t.Errorf("body = %s\nwant %s", rec.Body.String(), tt.want)
			}

			if len(harn.rest.calls) != 0 {
				t.Errorf("reached the routes: %+v", harn.rest.calls)
			}
		})
	}
}

// TestInitialize: the version the client asks for is answered when the server
// speaks it, and the newest the server speaks when it does not.
func TestInitialize(t *testing.T) {
	t.Parallel()

	initialized := func(version string) string {
		return `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"` + version + `",` +
			`"capabilities":{"tools":{}},"serverInfo":{"name":"authsu","version":"2"}}}`
	}

	initial := func(params string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"initialize","params":` + params + `}`
	}

	full := func(version string) string {
		return initial(`{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"c","version":"1"}}`)
	}

	runProtocol(t, []protocolCase{
		{"the newest version", full("2025-11-25"), 200, initialized("2025-11-25")},
		{"the middle version", full("2025-06-18"), 200, initialized("2025-06-18")},
		{"the oldest version", full("2025-03-26"), 200, initialized("2025-03-26")},
		{"a version it does not speak gets the newest", full("2024-11-05"), 200, initialized("2025-11-25")},
		{"a version from the future gets the newest", full("2099-01-01"), 200, initialized("2025-11-25")},
		{"_meta is accepted", initial(`{"protocolVersion":"2025-06-18","_meta":{"a":1}}`), 200, initialized("2025-06-18")},
		{"no version", initial(`{}`), 200, invalidParams},
		{"no params", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, 200, invalidParams},
		{"a member it does not know", initial(`{"protocolVersion":"2025-06-18","x":1}`), 200, invalidParams},
	})
}

// TestMethods: the other methods a client may send with an id.
func TestMethods(t *testing.T) {
	t.Parallel()

	runProtocol(t, []protocolCase{
		{"ping", `{"jsonrpc":"2.0","id":"abc","method":"ping"}`, 200, `{"jsonrpc":"2.0","id":"abc","result":{}}`},
		{"a negative number id is an id", `{"jsonrpc":"2.0","id":-3,"method":"ping"}`, 200,
			`{"jsonrpc":"2.0","id":-3,"result":{}}`},
		{"a method it does not have", `{"jsonrpc":"2.0","id":7,"method":"resources/list"}`, 200,
			`{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"method not found"}}`},
	})
}

// TestFraming: what is not a request or notification of the protocol is refused
// with 400 and a null id, and text that is not JSON at all is a parse error.
func TestFraming(t *testing.T) {
	t.Parallel()

	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`

	runProtocol(t, []protocolCase{
		{"not JSON", `nope`, 400, parseFailure},
		{"an empty body", ``, 400, parseFailure},
		{"trailing data", `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`, 400, parseFailure},
		{"a batch", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, 400, invalidFrame},
		{"another version of the framing", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, 400, invalidFrame},
		{"no version of the framing", `{"id":1,"method":"ping"}`, 400, invalidFrame},
		{"no method", `{"jsonrpc":"2.0","id":1}`, 400, invalidFrame},
		{"an empty method", `{"jsonrpc":"2.0","id":1,"method":""}`, 400, invalidFrame},
		{"a null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, 400, invalidFrame},
		{"an object id", `{"jsonrpc":"2.0","id":{},"method":"ping"}`, 400, invalidFrame},
		{"a boolean id", `{"jsonrpc":"2.0","id":true,"method":"ping"}`, 400, invalidFrame},
		{"an unknown member", `{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}`, 400, invalidFrame},
		{"a response, not a request", `{"jsonrpc":"2.0","id":1,"result":{}}`, 400, invalidFrame},
		{"a repeated member", `{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}`, 400, invalidFrame},
		{"a member repeated inside the arguments",
			call + `{"name":"get_invitation","arguments":{"id":"a","id":"b"}}}`, 400, invalidFrame},
		{"a member that is not the right type", `{"jsonrpc":2,"id":1,"method":"ping"}`, 400, invalidFrame},
	})
}

// TestNotificationsAreAcceptedAndNeverAnswered: a message without an id is 202
// with no body, whatever it names, including the one a client sends after
// "initialize".
func TestNotificationsAreAcceptedAndNeverAnswered(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"initialized":           `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		"cancelled with params": `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		"a method it lacks":     `{"jsonrpc":"2.0","method":"nope"}`,
		"a call with no id":     `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"list_invitations"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.post(body)

			if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
				t.Errorf("response = %d %q, want 202 with no body", rec.Code, rec.Body.String())
			}

			if len(harn.rest.calls) != 0 {
				t.Errorf("a notification reached the routes: %+v", harn.rest.calls)
			}
		})
	}
}
