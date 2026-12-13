//go:build e2e

//nolint:goconst,funlen,cyclop,gocognit // route x case sweeps nest loops and repeat case names on purpose
package e2e_test

// Only UI_ORIGIN is ever answered with Access-Control-* headers. Unit tests prove the
// rule with httptest; here workerd's header handling (it can fold duplicate Origin
// headers) and TinyGo's header map decide.

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	corsAllowOrigin  = "Access-Control-Allow-Origin"
	corsAllowCreds   = "Access-Control-Allow-Credentials"
	corsAllowMethods = "Access-Control-Allow-Methods"
	corsAllowHeaders = "Access-Control-Allow-Headers"
	corsMaxAge       = "Access-Control-Max-Age"
	corsReqMethod    = "Access-Control-Request-Method"
	corsReqHeaders   = "Access-Control-Request-Headers"
	corsExposeHdrs   = "Access-Control-Expose-Headers"
	corsVaryPreflig  = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
)

// corsHeaders returns every Access-Control-* header of r, canonical name to value.
func corsHeaders(r reply) map[string]string {
	out := map[string]string{}

	for name, values := range r.header {
		if strings.HasPrefix(strings.ToLower(name), "access-control-") {
			out[name] = strings.Join(values, ",")
		}
	}

	return out
}

// corsVary returns the Vary header values of r joined, "" when none.
func corsVary(r reply) string { return strings.Join(r.header.Values("Vary"), ",") }

// corsPreflight sends the preflight a browser sends for a request.
func corsPreflight(t *testing.T, path, origin, method, headers string) reply {
	t.Helper()

	h := map[string]string{}
	if origin != "" {
		h["Origin"] = origin
	}

	if method != "" {
		h[corsReqMethod] = method
	}

	if headers != "" {
		h[corsReqHeaders] = headers
	}

	return send(t, request{method: http.MethodOptions, path: path, headers: h})
}

// corsNoACHeaders fails when r carries any Access-Control-* header.
func corsNoACHeaders(t *testing.T, what string, r reply) {
	t.Helper()

	if got := corsHeaders(r); len(got) != 0 {
		t.Errorf("%s carries CORS headers %v, want none", what, got)
	}
}

// corsForeignOrigins are Origin values that are not UI_ORIGIN and must be treated as strangers.
func corsForeignOrigins() []struct{ name, origin string } {
	ui := target.origin

	return []struct{ name, origin string }{
		{"evil origin", "https://evil.example"},
		{"null origin", "null"},
		{"the API's own origin", target.apiOrigin},
		{"UI different port", "http://localhost:3001"},
		{"UI port omitted", "http://localhost"},
		{"UI default port", "http://localhost:80"},
		{"UI https scheme", "https://localhost:3000"},
		{"UI subdomain", "http://sub.localhost:3000"},
		{"UI parent-looking suffix", "http://evil-localhost:3000"},
		{"UI as a subdomain of evil", "http://localhost:3000.evil.example"},
		{"UI with trailing slash", ui + "/"},
		{"UI with a path", ui + "/path"},
		{"UI with a query", ui + "?x=1"},
		{"UI with a fragment", ui + "#x"},
		{"UI upper-case host", "http://LOCALHOST:3000"},
		{"UI upper-case scheme", "HTTP://localhost:3000"},
		{"UI mixed case", "Http://Localhost:3000"},
		{"UI with userinfo", "http://user@localhost:3000"},
		{"UI ip address", "http://127.0.0.1:3000"},
		{"UI ipv6 loopback", "http://[::1]:3000"},
		{"UI zero-width joiner", "http://local\u200dhost:3000"},
		{"UI homoglyph", "http://l\u043ecalhost:3000"},
		{"origin list b, a", "https://evil.example, " + ui},
		{"origin list b,a no space", "https://evil.example," + ui},
		{"origin list with semicolon", ui + ";x"},
		{"origin list with space only", ui + " " + ui},
		{"wildcard", "*"},
		{"wildcard scheme", "http://*"},
		{"file origin", "file://"},
		{"chrome extension", "chrome-extension://abcdefghijklmnop"},
		{"opaque literal", "undefined"},
		{"scheme only", "http://"},
		{"just the host", "localhost:3000"},
		{"empty-ish dot", "."},
		{"very long", "https://" + strings.Repeat("a", 8000) + ".example"},
	}
}

// corsRoutePaths returns one request path per route (an id filled in).
func corsRoutePaths() []bndRoute { return bndRoutes() }

// TestCORSPreflightFromTheUIOriginOnEveryRoute: a preflight from UI_ORIGIN is answered
// 204 for every route before routing: no credential, no content type, an invalid id.
//
//nolint:paralleltest // shares one database
func TestCORSPreflightFromTheUIOriginOnEveryRoute(t *testing.T) {
	reset(t)

	for _, route := range corsRoutePaths() {
		t.Run(route.name, func(t *testing.T) {
			got := corsPreflight(t, route.path("not-an-id"), target.origin, route.method, "content-type")

			if got.status != http.StatusNoContent || got.body != "" {
				t.Fatalf("preflight = %d %q, want 204 with no body", got.status, got.body)
			}

			want := map[string]string{
				corsAllowOrigin:  target.origin,
				corsAllowCreds:   "true",
				corsAllowMethods: route.method,
				corsAllowHeaders: "Content-Type",
				corsMaxAge:       "600",
			}

			for name, value := range want {
				if got.header.Get(name) != value {
					t.Errorf("%s = %q, want %q", name, got.header.Get(name), value)
				}
			}

			if extra := len(corsHeaders(got)); extra != len(want) {
				t.Errorf("preflight has %d CORS headers %v, want exactly %d", extra, corsHeaders(got), len(want))
			}

			if got.header.Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got.header.Get("Cache-Control"))
			}

			vary := corsVary(got)
			for _, part := range []string{"Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers"} {
				if !strings.Contains(vary, part) {
					t.Errorf("Vary = %q, lacks %s", vary, part)
				}
			}

			if got.header.Get(corsExposeHdrs) != "" {
				t.Errorf("Expose-Headers = %q: nothing is exposed", got.header.Get(corsExposeHdrs))
			}

			bndNoCookies(t, "preflight", got)
		})
	}
}

// TestCORSPreflightVariants: a bare OPTIONS (no Access-Control-Request-Method) is not a
// preflight and falls through to the route's 405.
//
//nolint:paralleltest // shares one database
func TestCORSPreflightVariants(t *testing.T) {
	reset(t)

	const path = "/api/agent"

	tests := []struct {
		name        string
		method      string
		headers     string
		wantStatus  int
		wantMethods string // "" = header absent
		wantHeaders string // "" = header absent
	}{
		{"GET", "GET", "", 204, "GET", ""},
		{"POST", "POST", "content-type", 204, "POST", "Content-Type"},
		{"PATCH", "PATCH", "content-type", 204, "PATCH", "Content-Type"},
		{"DELETE", "DELETE", "content-type", 204, "DELETE", "Content-Type"},
		{"PUT", "PUT", "content-type", 204, "PUT", "Content-Type"},
		{"TRACE is not an API method", "TRACE", "content-type", 204, "", "Content-Type"},
		{"HEAD is not echoed", "HEAD", "", 204, "", ""},
		{"OPTIONS is not echoed", "OPTIONS", "", 204, "", ""},
		{"TRACE is not echoed", "TRACE", "", 204, "", ""},
		{"lower-case post is not post", "post", "content-type", 204, "", "Content-Type"},
		{"mixed-case Post", "Post", "content-type", 204, "", "Content-Type"},
		{"method with trailing space is trimmed by the HTTP layer", "POST ", "", 204, "POST", ""},
		{"unknown method", "BREW", "", 204, "", ""},
		{"Content-Type upper case", "POST", "CONTENT-TYPE", 204, "POST", "Content-Type"},
		{"Content-Type mixed case with spaces", "POST", " Content-Type ", 204, "POST", "Content-Type"},
		{"Content-Type twice", "POST", "content-type, content-type", 204, "POST", "Content-Type"},
		{"empty items are ignored", "POST", "content-type,,", 204, "POST", "Content-Type"},
		{"Authorization is refused", "POST", "authorization", 204, "POST", ""},
		{"authorization and content-type", "POST", "authorization, content-type", 204, "POST", ""},
		{"X-Custom is refused", "POST", "x-custom", 204, "POST", ""},
		{"Cookie is refused", "POST", "cookie", 204, "POST", ""},
		{"Content-Type-X is refused", "POST", "content-type-x", 204, "POST", ""},
		{"no request headers", "POST", "", 204, "POST", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := corsPreflight(t, path, target.origin, tt.method, tt.headers)

			if got.status != tt.wantStatus {
				t.Fatalf("status = %d %q, want %d", got.status, got.body, tt.wantStatus)
			}

			if got.header.Get(corsAllowMethods) != tt.wantMethods {
				t.Errorf("Allow-Methods = %q, want %q", got.header.Get(corsAllowMethods), tt.wantMethods)
			}

			wantHeaders := tt.wantHeaders
			if tt.headers == "" {
				wantHeaders = "Content-Type"
			}

			if got.header.Get(corsAllowHeaders) != wantHeaders {
				t.Errorf("Allow-Headers = %q, want %q", got.header.Get(corsAllowHeaders), wantHeaders)
			}

			if got.header.Get(corsAllowOrigin) != target.origin || got.header.Get(corsAllowCreds) != "true" {
				t.Errorf("origin/credentials = %q/%q", got.header.Get(corsAllowOrigin), got.header.Get(corsAllowCreds))
			}
		})
	}

	t.Run("a bare OPTIONS is not a preflight", func(t *testing.T) {
		got := corsPreflight(t, path, target.origin, "", "")
		got.expect(t, "bare OPTIONS", http.StatusMethodNotAllowed, codeMethodNotAllow)

		if got.header.Get("Allow") != "GET, POST" {
			t.Errorf("Allow = %q, want GET, POST", got.header.Get("Allow"))
		}

		if got.header.Get(corsAllowOrigin) != target.origin || got.header.Get(corsAllowCreds) != "true" {
			t.Errorf("a real response to the UI origin lacks its CORS headers: %v", corsHeaders(got))
		}

		if got.header.Get(corsAllowMethods) != "" || got.header.Get(corsMaxAge) != "" {
			t.Errorf("a bare OPTIONS carries preflight headers: %v", corsHeaders(got))
		}
	})

	t.Run("Access-Control-Request-Method with an empty value is not a preflight", func(t *testing.T) {
		got := send(t, request{method: http.MethodOptions, path: path, headers: map[string]string{"Origin": target.origin}})
		got.expect(t, "OPTIONS no request method", http.StatusMethodNotAllowed, codeMethodNotAllow)
	})

	t.Run("a preflight needs an Origin", func(t *testing.T) {
		got := corsPreflight(t, path, "", "POST", "content-type")
		got.expect(t, "preflight without Origin", http.StatusMethodNotAllowed, codeMethodNotAllow)
		corsNoACHeaders(t, "preflight without Origin", got)

		if corsVary(got) != "" {
			t.Errorf("Vary = %q without an Origin", corsVary(got))
		}
	})
}

// TestCORSForeignOriginsGetNothing: a foreign origin's preflight is answered as with no
// CORS at all, with Vary: Origin so no shared cache can serve it to the UI.
//
//nolint:paralleltest // shares one database
func TestCORSForeignOriginsGetNothing(t *testing.T) {
	reset(t)

	for _, route := range corsRoutePaths() {
		for _, foreign := range corsForeignOrigins() {
			t.Run(route.name+"/"+foreign.name, func(t *testing.T) {
				got := corsPreflight(t, route.path(idMissing), foreign.origin, route.method, "content-type")

				got.expect(t, "foreign preflight", http.StatusMethodNotAllowed, codeMethodNotAllow)

				if got.header.Get("Allow") != bndAllowed(route.pattern) {
					t.Errorf("Allow = %q, want %q", got.header.Get("Allow"), bndAllowed(route.pattern))
				}

				corsNoACHeaders(t, "foreign preflight from "+foreign.origin, got)

				if !strings.Contains(corsVary(got), "Origin") {
					t.Errorf("Vary = %q, want Origin", corsVary(got))
				}
			})
		}
	}

	t.Run("preflight to an unknown path from a foreign origin", func(t *testing.T) {
		for _, foreign := range corsForeignOrigins() {
			got := corsPreflight(t, "/nope", foreign.origin, "POST", "content-type")
			got.expect(t, "foreign preflight to /nope "+foreign.name, http.StatusNotFound, codeNotFound)
			corsNoACHeaders(t, "foreign preflight to /nope", got)
		}
	})
}

// TestCORSOriginHeaderShapesOverTheWire: Origin values net/http's client would refuse or
// normalise are sent raw, to see what workerd does with duplicates and lists.
//
//nolint:paralleltest // shares one database
func TestCORSOriginHeaderShapesOverTheWire(t *testing.T) {
	reset(t)

	ui := target.origin
	evil := "https://evil.example"

	tests := []struct {
		name    string
		origins []string // Origin header lines
		want    string   // Allow-Origin expected, "" for none
	}{
		{"exactly the UI", []string{ui}, ui},
		{"stranger", []string{evil}, ""},
		{"list evil then ui", []string{evil + ", " + ui}, ""},
		{"list evil then ui, no space", []string{evil + "," + ui}, ""},
		{"space separated", []string{ui + " " + evil}, ""},
		{"empty value", []string{""}, ""},
		{"two lines, evil first", []string{evil, ui}, ""},
		{"null", []string{"null"}, ""},
		{"UI with a parameter", []string{ui + ";x"}, ""},
	}

	for _, tt := range tests {
		for _, preflight := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/preflight=%v", tt.name, preflight), func(t *testing.T) {
				var head strings.Builder

				method := "GET"
				if preflight {
					method = "OPTIONS"
				}

				head.WriteString(method + " /healthz HTTP/1.1\r\nHost: x\r\n")

				for _, origin := range tt.origins {
					head.WriteString("Origin: " + origin + "\r\n")
				}

				if preflight {
					head.WriteString(corsReqMethod + ": GET\r\n")
				}

				head.WriteString("Connection: close\r\n\r\n")

				got := bndRaw(t, head.String())

				if got.header.Get(corsAllowOrigin) != tt.want {
					t.Errorf("Allow-Origin = %q, want %q (headers %v)", got.header.Get(corsAllowOrigin), tt.want, corsHeaders(got))
				}

				if tt.want == "" {
					corsNoACHeaders(t, tt.name, got)
				}
			})
		}
	}

	// workerd hands the Worker only the first item of a comma-list or repeated Origin.
	// A browser sends one value and a page cannot set it, so no stranger can use this.
	t.Run("a list or repeat that starts with the UI origin is trusted (QUIRK-BOUNDARY-1)", func(t *testing.T) {
		for _, origins := range [][]string{{ui + ", " + evil}, {ui + "," + evil}, {ui, evil}, {ui, ui}} {
			var head strings.Builder

			head.WriteString("GET /healthz HTTP/1.1\r\nHost: x\r\n")

			for _, origin := range origins {
				head.WriteString("Origin: " + origin + "\r\n")
			}

			head.WriteString("Connection: close\r\n\r\n")

			got := bndRaw(t, head.String())
			if allow := got.header.Get(corsAllowOrigin); allow != "" && allow != ui {
				t.Errorf("Origin %q: Allow-Origin = %q, want empty or exactly %q (never a list or a stranger)", origins, allow, ui)
			}
		}
	})

	t.Run("a list is a stranger", func(t *testing.T) {
		t.Skip("QUIRK-BOUNDARY-1: workerd passes only the first item of a list or repeated Origin header to the Worker")

		got := bndRaw(t, "GET /healthz HTTP/1.1\r\nHost: x\r\nOrigin: "+ui+", "+evil+"\r\nConnection: close\r\n\r\n")
		if got.header.Get(corsAllowOrigin) != "" {
			t.Errorf("a list was trusted: %v", corsHeaders(got))
		}
	})
}

// TestCORSOnRealResponsesOfEveryKind: a real response carries the allowance only for
// UI_ORIGIN, whatever its status, and nothing beyond Allow-Origin and Allow-Credentials.
//
//nolint:paralleltest // shares one database
func TestCORSOnRealResponsesOfEveryKind(t *testing.T) {
	world := bndNewWorld(t)

	cases := []struct {
		name   string
		req    request
		status int
	}{
		{"200 healthz", request{path: "/healthz"}, 200},
		{"200 agent list", request{path: pathAgent, token: world.adminToken}, 200},
		{"200 first-run", request{path: pathFirstRun}, 200},
		{"401 invalid id, signed out", request{path: "/api/agent/x"}, 401},
		{
			"400 invalid body",
			request{method: http.MethodPost, path: "/api/agent", token: world.adminToken, body: []byte(`{`)},
			400,
		},
		{"401 no session", request{path: pathAgent}, 401},
		{"401 garbage session", request{path: pathAgent, token: "garbage"}, 401},
		{"403 member on admin route", request{path: "/api/user", token: world.memberToken}, 403},
		{"404 unknown path", request{path: "/nope"}, 404},
		{"404 missing agent", request{path: "/api/agent/" + idMissing, token: world.adminToken}, 404},
		{"405 wrong method", request{method: http.MethodPut, path: pathLogout}, 405},
		{"405 OPTIONS", request{method: http.MethodOptions, path: pathLogout}, 405},
		{"413 too large", request{method: http.MethodPost, path: "/api/login/begin", body: bndBodyOfLen(1025)}, 413},
		{"415 wrong type", request{method: http.MethodPost, path: "/api/login/begin", noType: true}, 415},
		{"204 logout", request{method: http.MethodPost, path: pathLogout, token: world.memberToken}, 204},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			withOrigin := func(origin string) request {
				r := tt.req
				r.headers = map[string]string{}

				if origin != "" {
					r.headers["Origin"] = origin
				}

				return r
			}

			ui := send(t, withOrigin(target.origin))
			if ui.status != tt.status {
				t.Fatalf("status = %d %q, want %d", ui.status, ui.body, tt.status)
			}

			if ui.header.Get(corsAllowOrigin) != target.origin || ui.header.Get(corsAllowCreds) != "true" {
				t.Errorf("UI origin response lacks its CORS headers: %v", corsHeaders(ui))
			}

			if got := corsHeaders(ui); len(got) != 2 {
				t.Errorf("UI origin response has CORS headers %v, want exactly Allow-Origin and Allow-Credentials", got)
			}

			if !strings.Contains(corsVary(ui), "Origin") {
				t.Errorf("Vary = %q, want Origin", corsVary(ui))
			}

			if ui.header.Get(corsAllowOrigin) == "*" {
				t.Errorf("a wildcard origin was sent")
			}

			evil := send(t, withOrigin("https://evil.example"))
			corsNoACHeaders(t, "evil origin "+tt.name, evil)

			if !strings.Contains(corsVary(evil), "Origin") {
				t.Errorf("stranger Vary = %q, want Origin", corsVary(evil))
			}

			none := send(t, withOrigin(""))
			corsNoACHeaders(t, "no origin "+tt.name, none)

			if corsVary(none) != "" {
				t.Errorf("Vary = %q on a request with no Origin", corsVary(none))
			}
		})
	}
}

// TestCORSForeignOriginsOnRealResponses: a foreign origin gets no CORS header even when
// authenticated, so a hostile page cannot read a credentialed response.
//
//nolint:paralleltest // shares one database
func TestCORSForeignOriginsOnRealResponses(t *testing.T) {
	world := bndNewWorld(t)

	reqs := []request{
		{path: "/healthz"},
		{path: pathAgent, token: world.adminToken},
		{path: "/api/agent", token: world.adminToken},
		{path: "/api/user", token: world.adminToken},
		{path: "/nope"},
		{method: http.MethodPut, path: pathLogout},
	}

	for _, foreign := range corsForeignOrigins() {
		for _, base := range reqs {
			t.Run(foreign.name+"/"+base.method+base.path, func(t *testing.T) {
				plain := send(t, base)

				r := base
				r.headers = map[string]string{"Origin": foreign.origin}
				got := send(t, r)

				if got.status != plain.status || got.body != plain.body {
					t.Errorf("an Origin changed the answer: %d %q vs %d %q", got.status, got.body, plain.status, plain.body)
				}

				corsNoACHeaders(t, "foreign origin "+foreign.origin, got)
			})
		}
	}
}

// TestCORSNeverAWildcardAndCredentialsOnlyWithAConcreteOrigin sweeps every route and
// Origin: Allow-Origin is never "*", a list or "null", and Allow-Credentials only
// accompanies the concrete UI origin.
//
//nolint:paralleltest // shares one database
func TestCORSNeverAWildcardAndCredentialsOnlyWithAConcreteOrigin(t *testing.T) {
	world := bndNewWorld(t)

	origins := []string{"", target.origin, "https://evil.example", "null", "*", target.apiOrigin, target.origin + ", *"}

	for _, route := range corsRoutePaths() {
		for _, origin := range origins {
			for _, preflight := range []bool{false, true} {
				name := fmt.Sprintf("%s/origin=%q/preflight=%v", route.name, origin, preflight)

				t.Run(name, func(t *testing.T) {
					headers := map[string]string{}
					if origin != "" {
						headers["Origin"] = origin
					}

					r := request{
						method:  route.method,
						path:    route.path(idMissing),
						token:   world.adminToken,
						headers: headers,
						body:    bndBodyOf(route),
					}

					if preflight {
						r = request{method: http.MethodOptions, path: route.path(idMissing), headers: headers}
						r.headers[corsReqMethod] = route.method
					}

					got := send(t, r)

					allow := got.header.Get(corsAllowOrigin)
					if allow == "*" || strings.Contains(allow, ",") || allow == "null" {
						t.Errorf("Allow-Origin = %q", allow)
					}

					if creds := got.header.Get(corsAllowCreds); creds != "" && (creds != "true" || allow != target.origin) {
						t.Errorf("Allow-Credentials = %q with Allow-Origin %q", creds, allow)
					}

					if allow != "" && allow != target.origin {
						t.Errorf("Allow-Origin = %q, want empty or the UI origin", allow)
					}

					if (allow == "") != (got.header.Get(corsAllowCreds) == "") {
						t.Errorf("Allow-Origin %q and Allow-Credentials %q must come together", allow, got.header.Get(corsAllowCreds))
					}
				})
			}
		}
	}
}

// TestCORSBeforeRouting: CORS is outermost, so errors produced before any route is
// chosen get the same treatment, and a preflight to an unknown path is still 204 for the UI.
//
//nolint:paralleltest // shares one database
func TestCORSBeforeRouting(t *testing.T) {
	reset(t)

	t.Run("preflight to an unknown path from the UI is answered", func(t *testing.T) {
		got := corsPreflight(t, "/nope", target.origin, "POST", "content-type")
		if got.status != http.StatusNoContent || got.header.Get(corsAllowOrigin) != target.origin {
			t.Errorf("preflight /nope = %d %v, want 204 for the UI", got.status, corsHeaders(got))
		}
	})

	t.Run("preflight to a deep unknown path from the UI is answered", func(t *testing.T) {
		got := corsPreflight(t, "/api/nope/deeper/still", target.origin, "DELETE", "content-type")
		if got.status != http.StatusNoContent {
			t.Errorf("preflight = %d, want 204", got.status)
		}
	})

	t.Run("404 for the UI carries the allowance", func(t *testing.T) {
		got := send(t, request{path: "/nope", headers: map[string]string{"Origin": target.origin}})
		got.expect(t, "GET /nope", http.StatusNotFound, codeNotFound)

		if got.header.Get(corsAllowOrigin) != target.origin {
			t.Errorf("404 lacks the UI allowance: %v", corsHeaders(got))
		}
	})

	t.Run("405 for the UI carries the allowance", func(t *testing.T) {
		got := send(t, request{method: http.MethodPut, path: "/healthz", headers: map[string]string{"Origin": target.origin}})
		got.expect(t, "PUT /healthz", http.StatusMethodNotAllowed, codeMethodNotAllow)

		if got.header.Get(corsAllowOrigin) != target.origin || got.header.Get("Allow") != "GET" {
			t.Errorf("405 headers = %v Allow=%q", corsHeaders(got), got.header.Get("Allow"))
		}
	})

	t.Run("a redirect by the mux for the UI carries the allowance and none for strangers", func(t *testing.T) {
		ui := bndRaw(t, "GET //healthz HTTP/1.1\r\nHost: x\r\nOrigin: "+target.origin+"\r\nConnection: close\r\n\r\n")
		if ui.status != http.StatusMovedPermanently || ui.header.Get(corsAllowOrigin) != target.origin {
			t.Errorf("redirect for the UI = %d %v", ui.status, corsHeaders(ui))
		}

		evil := bndRaw(t, "GET //healthz HTTP/1.1\r\nHost: x\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n")
		corsNoACHeaders(t, "redirect for a stranger", evil)
	})
}

// TestCORSAllowedOriginsDoNotBypassTheContentTypeRule: a stranger that skips the
// preflight (a form post, a no-cors fetch) is refused 415 with no side effect, and
// the UI origin gets the same 415. This pair is the CSRF defence.
//
//nolint:paralleltest // shares one database
func TestCORSAllowedOriginsDoNotBypassTheContentTypeRule(t *testing.T) {
	world := bndNewWorld(t)
	before := bndSnapshot(t)

	origins := []string{"", target.origin, "https://evil.example", "null"}
	types := []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"}

	for _, route := range bndUnsafeRoutes() {
		for _, origin := range origins {
			for _, ct := range types {
				t.Run(fmt.Sprintf("%s/origin=%q/type=%q", route.name, origin, ct), func(t *testing.T) {
					headers := map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Content-Type": ct}
					if origin != "" {
						headers["Origin"] = origin
					}

					got := send(t, request{
						method: route.method, path: route.path(world.agentID), token: world.adminToken,
						headers: headers, body: bndBodyOf(route), noType: true,
					})

					if got.status != http.StatusUnsupportedMediaType || got.body != bndErrUnsupported {
						t.Errorf("= %d %q, want 415", got.status, got.body)
					}

					bndNoCookies(t, "415", got)
				})
			}
		}
	}

	if after := bndSnapshot(t); after != before {
		t.Errorf("a cross-site simple request changed the database:\n before %s\n after  %s", before, after)
	}
}

// TestCORSSessionCookieIsNotSetOrReadCrossOrigin: a stranger's request carrying a valid
// session cookie is answered like any other, and its response is never readable.
//
//nolint:paralleltest // shares one database
func TestCORSSessionCookieIsNotSetOrReadCrossOrigin(t *testing.T) {
	world := bndNewWorld(t)

	t.Run("a stranger's authenticated GET is not readable", func(t *testing.T) {
		got := send(
			t,
			request{path: pathAgent, token: world.adminToken, headers: map[string]string{"Origin": "https://evil.example"}},
		)
		got.expect(t, "session", http.StatusOK, "")
		corsNoACHeaders(t, "stranger's session read", got)
	})

	t.Run("a stranger's logout as text/plain is refused and the session lives", func(t *testing.T) {
		got := send(t, request{
			method: http.MethodPost, path: pathLogout, token: world.adminToken, noType: true,
			headers: map[string]string{"Origin": "https://evil.example", "Content-Type": "text/plain"},
		})
		got.expect(t, "logout", http.StatusUnsupportedMediaType, codeUnsupportedType)
		bndNoCookies(t, "refused logout", got)
		get(t, pathAgent, world.adminToken).expect(t, "session after the refused logout", http.StatusOK, "")
	})

	t.Run("a stranger's JSON logout is not readable", func(t *testing.T) {
		got := send(t, request{
			method: http.MethodPost, path: pathLogout, token: world.memberToken,
			headers: map[string]string{"Origin": "https://evil.example"},
		})

		corsNoACHeaders(t, "stranger's logout", got)
	})

	t.Run("the UI's logout response clears the cookie and is readable", func(t *testing.T) {
		got := send(t, request{
			method: http.MethodPost, path: pathLogout, token: world.adminToken,
			headers: map[string]string{"Origin": target.origin},
		})
		got.expect(t, "logout", http.StatusNoContent, "")

		if got.header.Get(corsAllowOrigin) != target.origin || got.header.Get(corsAllowCreds) != "true" {
			t.Errorf("logout for the UI lacks CORS headers: %v", corsHeaders(got))
		}

		if len(got.setCookies) != 1 || !strings.Contains(got.setCookies[0], cookieName+"=;") {
			t.Errorf("logout Set-Cookie = %v, want the cleared session cookie", got.setCookies)
		}
	})
}
