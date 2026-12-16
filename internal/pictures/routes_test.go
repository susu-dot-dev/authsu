package pictures_test

import (
	"bytes"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/pictures"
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

// wantRoutes is the permission-confusion table: the library is the signed-in person's own content, so no route takes
// an agent or an OAuth token, and a picture is only ever read or written under the profile scopes.
func wantRoutes() []wantRoute {
	read := auth.Needs(scope.ProfileRead).WithoutAgents().FromOAuth()
	write := auth.Needs(scope.ProfileUpdate).WithoutAgents().FromOAuth()

	return []wantRoute{
		{
			name: "list pictures", method: http.MethodGet, path: "/api/pictures",
			credential: auth.Authenticated, access: read, maxBody: 1024,
		},
		{
			name: "upload a picture", method: http.MethodPost, path: "/api/pictures",
			credential: auth.Authenticated, access: write, media: httpapi.MediaImage, maxBody: media.MaxUploadBytes,
		},
		{
			name: "get a picture", method: http.MethodGet, path: "/api/pictures/{id}",
			credential: auth.Authenticated, access: read, maxBody: 1024,
		},
		{
			name: "delete a picture", method: http.MethodDelete, path: "/api/pictures/{id}",
			credential: auth.Authenticated, access: write, maxBody: 1024,
		},
		{
			name: "get small picture", method: http.MethodGet, path: "/picture/{token}/64",
			credential: auth.None, maxBody: 1024,
		},
		{
			name: "head small picture", method: http.MethodHead, path: "/picture/{token}/64",
			credential: auth.None, maxBody: 1024,
		},
		{
			name: "get large picture", method: http.MethodGet, path: "/picture/{token}/256",
			credential: auth.None, maxBody: 1024,
		},
		{
			name: "head large picture", method: http.MethodHead, path: "/picture/{token}/256",
			credential: auth.None, maxBody: 1024,
		},
		{
			name: "get sprite", method: http.MethodGet, path: media.SpritePath,
			credential: auth.None, maxBody: 1024,
		},
		{
			name: "head sprite", method: http.MethodHead, path: media.SpritePath,
			credential: auth.None, maxBody: 1024,
		},
		{
			name: "get monogram", method: http.MethodGet, path: media.MonogramPath,
			credential: auth.None, maxBody: 1024,
		},
		{
			name: "head monogram", method: http.MethodHead, path: media.MonogramPath,
			credential: auth.None, maxBody: 1024,
		},
	}
}

func baseDeps() pictures.Deps {
	return pictures.Deps{
		Store: &fakeStore{}, Blobs: &fakeBlobs{}, Images: &fakeImages{}, Now: time.Now,
		NewID: func() string { return "" }, Entropy: bytes.NewReader(nil), Log: noLog,
	}
}

func TestRouteDeclarations(t *testing.T) {
	t.Parallel()

	cases := wantRoutes()
	declared := pictures.Routes(baseDeps())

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

			if got.Approved != nil {
				t.Errorf("a library route is gated by an approval; only attaching a picture to an agent is")
			}
		})
	}
}

func TestRoutesRefuseMissingDependencies(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		edit func(*pictures.Deps)
	}{
		{name: "no store", edit: func(d *pictures.Deps) { d.Store = nil }},
		{name: "no blobs", edit: func(d *pictures.Deps) { d.Blobs = nil }},
		{name: "no images", edit: func(d *pictures.Deps) { d.Images = nil }},
		{name: "no clock", edit: func(d *pictures.Deps) { d.Now = nil }},
		{name: "no id source", edit: func(d *pictures.Deps) { d.NewID = nil }},
		{name: "no entropy", edit: func(d *pictures.Deps) { d.Entropy = nil }},
		{name: "no log", edit: func(d *pictures.Deps) { d.Log = nil }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			deps := baseDeps()
			tc.edit(&deps)

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			pictures.Routes(deps)
		})
	}
}
