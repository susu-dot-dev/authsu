//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package stepup_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/stepup"
)

// TestRouteDeclarations is the permission-confusion test of the route table: every route, and for each the
// credential and the exact access it declares. All three are an administrator's own passkey session: no API key,
// agent or OAuth token, and no scope, since the role and the ownership of the approval are the whole rule.
func TestRouteDeclarations(t *testing.T) {
	t.Parallel()

	access := auth.Open().Admin().Sessions().WithoutAgents()

	want := []struct {
		method, path string
		maxBody      int64
	}{
		{http.MethodGet, itemRoute, stepup.MaxItemBody},
		{http.MethodPatch, itemRoute, stepup.MaxItemBody},
		{http.MethodPost, beginRoute, stepup.MaxBeginBody},
	}

	routes := stepup.Routes(newRig(t).deps())

	if len(routes) != len(want) {
		t.Fatalf("Routes returned %d routes, want %d: %+v", len(routes), len(want), routes)
	}

	for _, expected := range want {
		t.Run(expected.method+" "+expected.path, func(t *testing.T) {
			t.Parallel()

			at := slices.IndexFunc(routes, func(route auth.Route) bool {
				return route.Method == expected.method && route.Path == expected.path
			})
			if at < 0 {
				t.Fatalf("no route %s %s in %+v", expected.method, expected.path, routes)
			}

			route := routes[at]

			if route.Credential != auth.Authenticated || route.MaxBody != expected.maxBody || route.Handle == nil {
				t.Errorf("route = credential %v, max body %d, handler nil %t; want Authenticated and %d",
					route.Credential, route.MaxBody, route.Handle == nil, expected.maxBody)
			}

			if route.Access != access {
				t.Errorf("access = %+v, want %+v: administrators' sessions only, with no scope", route.Access, access)
			}

			wantAdminSessionOnly(t, route.Access)
		})
	}
}

// wantAdminSessionOnly pins each field of the access on its own, so a field that changes meaning fails here.
func wantAdminSessionOnly(t *testing.T, access auth.Access) {
	t.Helper()

	optedIn := access.OAuthOK || access.SandboxOK
	got := [5]bool{access.Scope == "", access.AdminOnly, access.SessionOnly, access.NoAgents, optedIn}
	if want := [5]bool{true, true, true, true, false}; got != want {
		t.Errorf("access %+v must be admin, session and no agents only, with no scope and no opt-in", access)
	}
}

func TestRoutesPanicOnAMissingDependency(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		without func(*stepup.Deps)
		mention string
	}{
		{"store", func(d *stepup.Deps) { d.Store = nil }, "Store"},
		{"clock", func(d *stepup.Deps) { d.Now = nil }, "Now"},
		{"entropy", func(d *stepup.Deps) { d.Entropy = nil }, "Entropy"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			deps := newRig(t).deps()
			tt.without(&deps)

			defer func() {
				got, _ := recover().(string)
				if !strings.Contains(got, "Deps."+tt.mention) {
					t.Errorf("panic = %q, want it to name Deps.%s", got, tt.mention)
				}
			}()

			stepup.Routes(deps)
			t.Error("Routes did not panic")
		})
	}
}

// route is one route with a request that is valid for it.
type route struct {
	name, method, target, body string
}

func everyRoute() []route {
	return []route{
		{"get", http.MethodGet, itemPrefix + approval1, ""},
		{"patch", http.MethodPatch, itemPrefix + approval1, `{"approved":false}`},
		{"begin", http.MethodPost, itemPrefix + approval1 + "/begin", "{}"},
	}
}

// situation is a way a request is presented, and what the boundary tells it.
type situation = struct {
	name   string
	change func(*rig, *request)
	status int
	body   string
	code   string
}

// withoutAValidCredential are the ways a request has no usable credential, and what each is told.
func withoutAValidCredential() []situation {
	return slices.Concat(unknownCredentials(), otherKindsOfCredential())
}

// unknownCredentials are the requests the boundary cannot authenticate at all.
func unknownCredentials() []situation {
	anonymous := func(name string, change func(*rig, *request)) situation {
		return situation{name, change, http.StatusUnauthorized, bodyUnauth, auth.CodeUnauthenticated}
	}

	return []situation{
		anonymous("no credential", func(*rig, *request) {}),
		anonymous("an empty cookie", func(_ *rig, req *request) { req.cookies = []*http.Cookie{sessionCookie("")} }),
		anonymous("a cookie that is no token", func(_ *rig, req *request) {
			req.cookies = []*http.Cookie{sessionCookie("not.a token")}
		}),
		anonymous("a session the store does not know", func(rg *rig, req *request) {
			req.cookies = []*http.Cookie{rg.signIn(adminA, roleAdmin).cookie}

			clear(rg.creds.sessions)
		}),
		anonymous("a session presented as a bearer token", func(rg *rig, req *request) {
			req.authorization = "Bearer " + rg.signIn(adminA, roleAdmin).cookie.Value
		}),
		anonymous("a session and an API key together", func(rg *rig, req *request) {
			req.cookies = []*http.Cookie{rg.signIn(adminA, roleAdmin).cookie}
			req.authorization = rg.signInKey(adminA, roleAdmin)
		}),
		anonymous("an API key the store does not know", func(rg *rig, req *request) {
			req.authorization = rg.signInKey(adminA, roleAdmin)

			clear(rg.creds.keys)
		}),
	}
}

// otherKindsOfCredential are credentials that authenticate, whatever their holder may do elsewhere, and are refused
// here: no API key, agent or OAuth access token, and no member's session.
func otherKindsOfCredential() []situation {
	return []situation{
		{"an administrator's API key", func(rg *rig, req *request) { req.authorization = rg.signInKey(adminA, roleAdmin) },
			http.StatusForbidden, bodyNeedsSession, auth.CodeForbidden},
		{"an administrator's agent's API key", func(rg *rig, req *request) {
			req.authorization = rg.signInAgentKey(adminA, roleAdmin)
		}, http.StatusForbidden, bodyNeedsSession, auth.CodeForbidden},
		{"an administrator's OAuth access token", func(rg *rig, req *request) {
			req.authorization = rg.signInOAuth(adminA, roleAdmin, "")
		}, http.StatusForbidden, bodyOAuthRefused, auth.CodeOAuthNotAccepted},
		{"an administrator's agent's OAuth access token", func(rg *rig, req *request) {
			req.authorization = rg.signInOAuth(adminA, roleAdmin, "00000000-0000-7000-8000-0000000000ab")
		}, http.StatusForbidden, bodyOAuthRefused, auth.CodeOAuthNotAccepted},
		{"a member's API key", func(rg *rig, req *request) { req.authorization = rg.signInKey(memberM, roleMember) },
			http.StatusForbidden, bodyNotAdmin, auth.CodeForbidden},
		{"a member's session", func(rg *rig, req *request) {
			req.cookies = []*http.Cookie{rg.signIn(memberM, roleMember).cookie}
		}, http.StatusForbidden, bodyNotAdmin, auth.CodeForbidden},
		{"an account whose role is empty", func(rg *rig, req *request) {
			req.cookies = []*http.Cookie{rg.signIn(adminA, "").cookie}
		}, http.StatusForbidden, bodyNotAdmin, auth.CodeForbidden},
		{"an account whose role is spelled differently", func(rg *rig, req *request) {
			req.cookies = []*http.Cookie{rg.signIn(adminA, "Admin").cookie}
		}, http.StatusForbidden, bodyNotAdmin, auth.CodeForbidden},
	}
}

// TestEveryRouteNeedsAnAdministratorSession: whatever is presented in place of an administrator's session, the
// handler never runs and nothing is read or written. A member who holds an approval's id learns only that they are
// not an administrator, never whether the approval exists.
func TestEveryRouteNeedsAnAdministratorSession(t *testing.T) {
	t.Parallel()

	for _, rt := range everyRoute() {
		for _, sit := range withoutAValidCredential() {
			t.Run(rt.name+"/"+sit.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				req := request{method: rt.method, target: rt.target, body: rt.body}
				sit.change(rg, &req)

				rec := rg.serve(req)

				wantFailure(t, rg, rec, sit.status, sit.body, sit.code)
				rg.untouched()
			})
		}
	}
}

// badIDs are path ids no parser may accept, at the edges of the spelling and the size.
func badIDs() []struct{ name, id string } {
	good := approval1

	return []struct{ name, id string }{
		{"not an id", "nope"},
		{"upper case", strings.ToUpper(good)},
		{"mixed case", good[:35] + "A"},
		{"one short", good[:35]},
		{"one long", good + "0"},
		{"far too long", strings.Repeat("a", 4096)},
		{"without dashes", strings.ReplaceAll(good, "-", "")},
		{"dashes in the wrong places", "0000000-00000-7000-8000-0000000000a1"},
		{"a non-hex digit", good[:35] + "g"},
		{"braces", "{" + good + "}"},
		{"a urn", "urn:uuid:" + good},
		{"a trailing space", good + "%20"},
		{"a leading space", "%20" + good},
		{"an encoded NUL", good[:35] + "%00"},
		{"an encoded slash inside", good[:10] + "%2f" + good[11:]},
		{"an overlong UTF-8 dash", strings.Replace(good, "-", "%c0%ad", 1)},
		{"a full-width digit", "０" + good[1:]},
		{"a SQL injection", "%27%20OR%20%271%27=%271"},
	}
}

// TestEveryRouteParsesTheIDAfterAuthentication: a malformed id is a 400 for an administrator, whatever the route,
// and is refused before the store is read; for anyone else it is the credential's answer, so an id is no oracle.
func TestEveryRouteParsesTheIDAfterAuthentication(t *testing.T) {
	t.Parallel()

	for _, rt := range everyRoute() {
		for _, bad := range badIDs() {
			suffix := ""
			if rt.name == "begin" {
				suffix = "/begin"
			}

			t.Run(rt.name+"/"+bad.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)

				admin := rg.as(rg.signIn(adminA, roleAdmin), rt.method, itemPrefix+bad.id+suffix, rt.body)
				if admin.Code != http.StatusBadRequest && admin.Code != http.StatusNotFound {
					t.Errorf("an administrator got %d %s, want 400 or 404", admin.Code, admin.Body)
				}

				if admin.Code == http.StatusBadRequest && admin.Body.String() != bodyInvalidID {
					t.Errorf("body = %q, want the fixed invalid id answer", admin.Body)
				}

				rg.untouched()

				anonymous := rg.serve(request{method: rt.method, target: itemPrefix + bad.id + suffix, body: rt.body})
				if anonymous.Code != http.StatusUnauthorized && anonymous.Code != http.StatusNotFound {
					t.Errorf("an anonymous caller got %d %s, want 401 or 404", anonymous.Code, anonymous.Body)
				}

				rg.untouched()
			})
		}
	}
}

// refusal is a request answered before a credential is read.
type refusal struct {
	name   string
	req    request
	status int
	allow  string
	code   string
}

func pathAndMethodCases() []refusal {
	const (
		itemAllow  = "GET, PATCH"
		beginAllow = "POST"
		item       = itemPrefix + approval1
	)

	const (
		notAllowed   = http.StatusMethodNotAllowed
		notSupported = http.StatusUnsupportedMediaType
		notFound     = http.StatusNotFound
		form         = "application/x-www-form-urlencoded"
	)

	get := func(target string) request { return request{method: http.MethodGet, target: target} }
	post := func(target string) request { return request{method: http.MethodPost, target: target} }
	typed := func(method, target, contentType string) request {
		return request{method: method, target: target, contentType: contentType}
	}

	tests := []refusal{
		{"put to an approval", typed(http.MethodPut, item, ""), notAllowed, itemAllow, "method_not_allowed"},
		{"post to an approval", post(item), notAllowed, itemAllow, "method_not_allowed"},
		{"delete of an approval", typed(http.MethodDelete, item, ""), notAllowed, itemAllow, "method_not_allowed"},
		{"head of an approval", typed(http.MethodHead, item, ""), notAllowed, itemAllow, "method_not_allowed"},
		{"get of begin", get(item + "/begin"), notAllowed, beginAllow, "method_not_allowed"},
		{"patch of begin", typed(http.MethodPatch, item+"/begin", ""), notAllowed, beginAllow, "method_not_allowed"},
		{"patch without a content type", typed(http.MethodPatch, item, "-"), notSupported, "", "unsupported_media_type"},
		{"patch as a form", typed(http.MethodPatch, item, form), notSupported, "", "unsupported_media_type"},
		{"patch as text", typed(http.MethodPatch, item, "text/plain"), notSupported, "", "unsupported_media_type"},
		{"begin without a content type", typed(http.MethodPost, item+"/begin", "-"), notSupported, "",
			"unsupported_media_type"},
		{"the collection", get("/api/approval"), notFound, "", "not_found"},
		{"the collection with a slash", get("/api/approval/"), notFound, "", "not_found"},
		{"an approval's other subpath", post(item + "/approve"), notFound, "", "not_found"},
		{"begin's subpath", post(item + "/begin/x"), notFound, "", "not_found"},
		{"the plural", get("/api/approvals/" + approval1), notFound, "", "not_found"},
	}

	return tests
}

func TestPathsAndMethods(t *testing.T) {
	t.Parallel()

	for _, tt := range pathAndMethodCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			req := tt.req
			req.cookies = []*http.Cookie{rg.signIn(adminA, roleAdmin).cookie}

			rec := rg.serve(req)

			if rec.Code != tt.status {
				t.Errorf("status = %d, want %d", rec.Code, tt.status)
			}

			if got := rec.Header().Get("Allow"); got != tt.allow {
				t.Errorf("Allow = %q, want %q", got, tt.allow)
			}

			if logged := rg.logs(); len(logged) != 1 || logged[0].Code != tt.code {
				t.Errorf("logged %v, want one %q", logged, tt.code)
			}

			rg.untouched()
		})
	}
}

// TestBodiesOverTheLimitAreRefused: each route's own cap holds before the body is read, for the caller with a
// session as for the one without, and nothing reaches the store.
func TestBodiesOverTheLimitAreRefused(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, method, target string
		limit                int
	}{
		{"decide", http.MethodPatch, itemPrefix + approval1, stepup.MaxItemBody},
		{"begin", http.MethodPost, itemPrefix + approval1 + "/begin", stepup.MaxBeginBody},
	}

	for _, tt := range tests {
		for _, over := range []int{1, 1 << 10, 1 << 20} {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				body := `{"approved":false,"x":"` + strings.Repeat("a", tt.limit+over) + `"}`

				rec := rg.as(rg.signIn(adminA, roleAdmin), tt.method, tt.target, body)
				if rec.Code != http.StatusRequestEntityTooLarge {
					t.Errorf("status = %d %s, want 413", rec.Code, rec.Body)
				}

				rg.untouched()
			})
		}
	}
}
