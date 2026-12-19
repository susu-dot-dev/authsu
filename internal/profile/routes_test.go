package profile_test

import (
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/profile"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

type wantRoute struct {
	name       string
	method     string
	path       string
	credential auth.Credential
	access     auth.Access
	media      httpapi.Media
	maxBody    int64
}

func wantRoutes() []wantRoute {
	return []wantRoute{
		{
			name: "get profile", method: http.MethodGet, path: "/api/profile",
			credential: auth.Authenticated, access: auth.Needs(scope.ProfileRead).WithoutAgents().FromOAuth(), maxBody: 1024,
		},
		{
			name: "patch profile", method: http.MethodPatch, path: "/api/profile",
			credential: auth.Authenticated, access: auth.Needs(scope.ProfileUpdate).WithoutAgents().FromOAuth(), maxBody: 4096,
		},
	}
}

func TestRouteDeclarations(t *testing.T) {
	t.Parallel()

	cases := wantRoutes()

	declared := profile.Routes(profile.Deps{Store: &fakeStore{}, Now: time.Now, Notify: ignoreNotice})

	if len(declared) != len(cases) {
		t.Fatalf("Routes declared %d routes, want %d", len(declared), len(cases))
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := declared[i]
			if got.Method != tc.method || got.Path != tc.path {
				t.Errorf("route = %s %s, want %s %s", got.Method, got.Path, tc.method, tc.path)
			}

			if got.Credential != tc.credential || !reflect.DeepEqual(got.Access, tc.access) {
				t.Errorf("access = (%v, %+v), want (%v, %+v)", got.Credential, got.Access, tc.credential, tc.access)
			}

			if got.Media != tc.media || got.MaxBody != tc.maxBody {
				t.Errorf("media/maxBody = (%v, %d), want (%v, %d)", got.Media, got.MaxBody, tc.media, tc.maxBody)
			}
		})
	}
}

func TestRoutesRefuseMissingDependencies(t *testing.T) {
	t.Parallel()

	base := func() profile.Deps { return profile.Deps{Store: &fakeStore{}, Now: time.Now, Notify: ignoreNotice} }

	cases := []struct {
		name string
		edit func(*profile.Deps)
	}{
		{name: "no store", edit: func(d *profile.Deps) { d.Store = nil }},
		{name: "no clock", edit: func(d *profile.Deps) { d.Now = nil }},
		{name: "no notifier", edit: func(d *profile.Deps) { d.Notify = nil }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			deps := base()
			tc.edit(&deps)

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			profile.Routes(deps)
		})
	}
}
