package registration_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/registration"
)

// TestRoutesDeclarations: registration has no session, so the first five routes must be open with no requirement.
//
//nolint:cyclop // each check is one assertion about one route
func TestRoutesDeclarations(t *testing.T) {
	t.Parallel()

	want := []struct {
		name       string
		method     string
		path       string
		maxBody    int64
		credential auth.Credential
		// gated is whether the route needs the owner's approval, at the user level, in place of a handler.
		gated bool
	}{
		{"pre-register", http.MethodPost, "/api/pre-register", 1 << 10, auth.None, false},
		{"begin", http.MethodPost, "/api/register/begin", 16 << 10, auth.None, false},
		{"finish", http.MethodPost, "/api/register/finish", 32 << 10, auth.None, false},
		{"recover begin", http.MethodPost, "/api/recover/begin", 16 << 10, auth.None, false},
		{"recover finish", http.MethodPost, "/api/recover/finish", 32 << 10, auth.None, false},
		{"enroll begin", http.MethodPost, "/api/account/passkeys/begin", 16 << 10, auth.Authenticated, false},
		{"enroll finish", http.MethodPost, "/api/account/passkeys/finish", 32 << 10, auth.Authenticated, true},
	}

	got := registration.Routes(newRig(t).deps())

	if len(got) != len(want) {
		t.Fatalf("Routes returned %d routes, want %d", len(got), len(want))
	}

	for i, tc := range want {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			route := got[i]

			if route.Method != tc.method || route.Path != tc.path {
				t.Errorf("route = %s %s, want %s %s", route.Method, route.Path, tc.method, tc.path)
			}

			if route.MaxBody != tc.maxBody {
				t.Errorf("MaxBody = %d, want %d", route.MaxBody, tc.maxBody)
			}

			if route.Credential != tc.credential {
				t.Errorf("Credential = %d, want %d", route.Credential, tc.credential)
			}

			var access auth.Access
			if tc.credential == auth.Authenticated {
				access = auth.Open().Sessions().WithoutAgents()
			}
			if route.Access != access {
				t.Error("unexpected route access")
			}

			if (route.Handle == nil) == (route.Approved == nil) {
				t.Error("exactly one of Handle and Approved must be declared")
			}

			if (route.Approved != nil) != tc.gated || route.Approved != nil && route.Approved.Level() != "user" {
				t.Errorf("gated = %t, want %t at the user level", route.Approved != nil, tc.gated)
			}
		})
	}
}

// TestRoutesPanicOnMissingDependency: a missing dependency is found at start, never by a request.
func TestRoutesPanicOnMissingDependency(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		remove func(*registration.Deps)
	}{
		{"Store", func(d *registration.Deps) { d.Store = nil }},
		{"Now", func(d *registration.Deps) { d.Now = nil }},
		{"Entropy", func(d *registration.Deps) { d.Entropy = nil }},
		{"NewID", func(d *registration.Deps) { d.NewID = nil }},
		{"Notify", func(d *registration.Deps) { d.Notify = nil }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			deps := newRig(t).deps()
			tc.remove(&deps)

			defer func() {
				recovered := recover()

				message, _ := recovered.(string)
				if !strings.Contains(message, "Deps."+tc.name) {
					t.Errorf("panic = %v, want one naming Deps.%s", recovered, tc.name)
				}
			}()

			registration.Routes(deps)

			t.Error("Routes did not panic")
		})
	}
}

// TestRoutesAreServedByTheBoundary pins the boundary's method, content type and body limit answers.
func TestRoutesAreServedByTheBoundary(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		req     request
		status  int
		body    string
		allow   string
		logCode string
	}{
		{
			name:    "begin refuses GET",
			req:     request{method: http.MethodGet, target: registration.PathBegin},
			status:  http.StatusMethodNotAllowed,
			body:    errorBody("method_not_allowed", "method not allowed"),
			allow:   "POST",
			logCode: "method_not_allowed",
		},
		{
			name:    "finish refuses PUT",
			req:     request{method: http.MethodPut, target: registration.PathFinish, body: "{}"},
			status:  http.StatusMethodNotAllowed,
			body:    errorBody("method_not_allowed", "method not allowed"),
			allow:   "POST",
			logCode: "method_not_allowed",
		},
		{
			name:    "begin needs a JSON content type",
			req:     request{target: registration.PathBegin, body: beginJSON(testCode, testName), contentType: "text/plain"},
			status:  http.StatusUnsupportedMediaType,
			body:    errorBody("unsupported_media_type", "request Content-Type must be application/json"),
			logCode: "unsupported_media_type",
		},
		{
			name:    "finish needs a content type",
			req:     request{target: registration.PathFinish, body: "{}", contentType: "-"},
			status:  http.StatusUnsupportedMediaType,
			body:    errorBody("unsupported_media_type", "request Content-Type must be application/json"),
			logCode: "unsupported_media_type",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			rec := r.serve(tc.req)

			wantFailure(t, r, rec, tc.status, tc.body, tc.logCode)

			if got := rec.Header().Get("Allow"); got != tc.allow {
				t.Errorf("Allow = %q, want %q", got, tc.allow)
			}

			if len(r.store.redeemed)+len(r.store.created) != 0 {
				t.Error("the store was used for a request the boundary refused")
			}
		})
	}
}

// TestSessionCookiesAreIgnored: an open route never reads the cookie or the key store (noKeys fails the test if it
// does).
func TestSessionCookiesAreIgnored(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	rec := r.serve(request{
		target: registration.PathBegin, body: beginJSON(testCode, testName),
		cookies: []*http.Cookie{
			requestCookie(auth.CookieName, "not.a.token"),
			requestCookie(auth.CookieName, "another"),
		},
	})

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d (%s), want 200", rec.Code, rec.Body)
	}
}
