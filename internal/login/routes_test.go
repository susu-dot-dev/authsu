package login_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/login"
)

// TestRoutesDeclarations: login happens before there is a session, so both routes must be open with no requirement.
func TestRoutesDeclarations(t *testing.T) {
	t.Parallel()

	want := []struct {
		name       string
		method     string
		path       string
		maxBody    int64
		credential auth.Credential
	}{
		{"begin", http.MethodPost, "/api/login/begin", 1 << 10, auth.None},
		{"finish", http.MethodPost, "/api/login/finish", 16 << 10, auth.None},
	}

	got := login.Routes(newRig(t).deps())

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

			if route.Access != (auth.Access{}) {
				t.Error("a route with no credential declares an access")
			}

			if route.Handle == nil {
				t.Error("Handle is nil")
			}
		})
	}
}

// TestRoutesPanicOnMissingDependency: a missing dependency is found at start, never by a request.
func TestRoutesPanicOnMissingDependency(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		remove func(*login.Deps)
	}{
		{"Store", func(d *login.Deps) { d.Store = nil }},
		{"Now", func(d *login.Deps) { d.Now = nil }},
		{"Entropy", func(d *login.Deps) { d.Entropy = nil }},
		{"NewID", func(d *login.Deps) { d.NewID = nil }},
		{"IssueSession", func(d *login.Deps) { d.IssueSession = nil }},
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

			login.Routes(deps)

			t.Error("Routes did not panic")
		})
	}
}

// TestRoutesAreServedByTheBoundary pins the boundary's method and content type answers, with the store untouched.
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
			req:     request{method: http.MethodGet, target: login.PathBegin},
			status:  http.StatusMethodNotAllowed,
			body:    errorBody("method_not_allowed", "method not allowed"),
			allow:   "POST",
			logCode: "method_not_allowed",
		},
		{
			name:    "finish refuses DELETE",
			req:     request{method: http.MethodDelete, target: login.PathFinish, body: "{}"},
			status:  http.StatusMethodNotAllowed,
			body:    errorBody("method_not_allowed", "method not allowed"),
			allow:   "POST",
			logCode: "method_not_allowed",
		},
		{
			name:    "begin needs a JSON content type",
			req:     request{target: login.PathBegin, body: "{}", contentType: "text/plain"},
			status:  http.StatusUnsupportedMediaType,
			body:    errorBody("unsupported_media_type", "request Content-Type must be application/json"),
			logCode: "unsupported_media_type",
		},
		{
			name:    "finish needs a content type",
			req:     request{target: login.PathFinish, body: "{}", contentType: "-"},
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

			if len(r.store.looked)+len(r.store.created)+len(r.issues) != 0 {
				t.Error("the store was used for a request the boundary refused")
			}
		})
	}
}

// TestSessionCookiesAreIgnored: an open route never reads the cookie or credential store (noCredentials fails if it
// does), so a caller with a session can log in again.
func TestSessionCookiesAreIgnored(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	cookies := []*http.Cookie{requestCookie(auth.CookieName, "not.a.token"), requestCookie(auth.CookieName, "another")}

	rec := r.serve(request{target: login.PathBegin, body: "{}", cookies: cookies})

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d (%s), want 200", rec.Code, rec.Body)
	}
}
