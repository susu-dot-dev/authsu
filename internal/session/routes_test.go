package session_test

import (
	"net/http"
	"testing"
	"time"
	"uuid"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/session"
)

// TestRouteDeclarations: logout needs a session or key and no role, so a requirement added here would lock members out
// of logging out.
func TestRouteDeclarations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		method     string
		path       string
		credential auth.Credential
		access     auth.Access
	}{
		{name: "logout", method: http.MethodPost, path: "/api/logout", credential: auth.Authenticated, access: auth.Open()},
		{name: "save picture", method: http.MethodPost, path: "/api/profile/picture",
			credential: auth.Authenticated, access: auth.Open().Sessions()},
		{name: "clear picture", method: http.MethodDelete, path: "/api/profile/picture",
			credential: auth.Authenticated, access: auth.Open().Sessions()},
		{name: "read picture", method: http.MethodGet, path: "/api/pictures/{id}", credential: auth.None},
	}

	routes := newRig(t).routes()

	if len(routes) != len(tests) {
		t.Fatalf("Routes returned %d routes, want %d", len(routes), len(tests))
	}

	for index, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			route := routes[index]

			if route.Method != tt.method || route.Path != tt.path {
				t.Errorf("route = %s %s, want %s %s", route.Method, route.Path, tt.method, tt.path)
			}

			if route.Credential != tt.credential {
				t.Errorf("Credential = %v, want %v", route.Credential, tt.credential)
			}

			if route.Access != tt.access {
				t.Errorf("Access = %+v, want %+v", route.Access, tt.access)
			}

			if route.Path == session.PathLogout && route.MaxBody != 0 {
				t.Errorf("MaxBody = %d, want the default", route.MaxBody)
			}

			if route.Handle == nil {
				t.Error("Handle is nil")
			}
		})
	}
}

func TestPathConstants(t *testing.T) {
	t.Parallel()

	if session.PathLogout != "/api/logout" {
		t.Errorf("path = %q", session.PathLogout)
	}
}

// TestRoutesRequireEveryDependency: a missing dependency is found when the routes are built.
func TestRoutesRequireEveryDependency(t *testing.T) {
	t.Parallel()

	complete := newRig(t)
	deps := session.Deps{Store: complete.store, NewPictureID: uuid.NewV4,
		Now: func() time.Time { return complete.logoutNow }}

	tests := []struct {
		name   string
		mutate func(*session.Deps)
	}{
		{name: "no store", mutate: func(d *session.Deps) { d.Store = nil }},
		{name: "no ID source", mutate: func(d *session.Deps) { d.NewPictureID = nil }},
		{name: "no clock", mutate: func(d *session.Deps) { d.Now = nil }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			broken := deps
			tt.mutate(&broken)

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			session.Routes(broken)
		})
	}
}
