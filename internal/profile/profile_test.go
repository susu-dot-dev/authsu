package profile_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/profile"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	pathProfile = "/api/profile"
	pathPicture = "/api/profile/picture"
	jsonType    = "application/json"
	pngType     = "image/png"
)

// uploaded is the descriptor of a user who already has an uploaded picture.
const uploaded = "upload:" + testToken

// handlerCase is one request to the profile routes and what must come of it.
type handlerCase struct {
	name        string
	method      string
	path        string
	body        func(*testing.T) []byte
	contentType string
	// arrange adjusts the rig before the request.
	arrange func(*rig)
	status  int
	// check inspects the rig and the response after a request that answered as wanted.
	check func(*testing.T, *rig, []byte)
}

func text(s string) func(*testing.T) []byte { return func(*testing.T) []byte { return []byte(s) } }

func pngBody(t *testing.T) []byte { t.Helper(); return makeTestPNG(t) }

func withUpload(r *rig) {
	r.store.prof.Picture = uploaded
	r.blobs.items[media.ObjectKey(testToken, media.SizeSmall)] = media.Object{Body: []byte(testWebP)}
	r.blobs.items[media.ObjectKey(testToken, media.SizeLarge)] = media.Object{Body: []byte(testWebP)}
}

func badConfig(r *rig) { r.env[config.VarAPIOrigin] = "not-a-url" }

// deletedBoth asserts both variants of the replaced upload were deleted.
func deletedBoth(t *testing.T, r *rig, _ []byte) {
	t.Helper()

	if len(r.blobs.deleted) != len(media.ObjectKeys(testToken)) {
		t.Errorf("deleted = %v, want both variants of %s", r.blobs.deleted, testToken)
	}
}

// droppedNewObjects checks that a write that failed after the upload took back both objects it stored.
func droppedNewObjects(t *testing.T, r *rig, _ []byte) {
	t.Helper()

	if len(r.blobs.deleted) != len(media.Sizes()) || len(r.blobs.items) != 0 {
		t.Errorf("deleted = %v, left = %d; want both new objects deleted and none left", r.blobs.deleted, len(r.blobs.items))
	}
}

func deletedNone(t *testing.T, r *rig, _ []byte) {
	t.Helper()

	if len(r.blobs.deleted) != 0 {
		t.Errorf("deleted = %v, want none", r.blobs.deleted)
	}
}

func getCases() []handlerCase {
	return []handlerCase{
		{
			name: "get presents the upload as a url", method: http.MethodGet, path: pathProfile,
			arrange: func(r *rig) { r.store.prof.Picture = uploaded }, status: http.StatusOK,
			check: func(t *testing.T, _ *rig, body []byte) {
				t.Helper()

				var got profile.Profile

				err := json.Unmarshal(body, &got)
				if err != nil {
					t.Fatal(err)
				}

				want := "https://auth.example.com/picture/" + testToken + "/256"
				if got.Picture != want || got.Name != "Ada" || got.Email != "ada@example.com" {
					t.Errorf("got %+v, want picture %q", got, want)
				}
			},
		},
		{
			name: "get of a missing profile", method: http.MethodGet, path: pathProfile,
			arrange: func(r *rig) { r.store.found = false }, status: http.StatusNotFound,
		},
		{
			name: "get with the store down", method: http.MethodGet, path: pathProfile,
			arrange: func(r *rig) { r.store.getErr = apierr.New(apierr.Unavailable, "db_down", "down") },
			status:  http.StatusServiceUnavailable,
		},
		{
			name: "get with a bad config", method: http.MethodGet, path: pathProfile,
			arrange: badConfig, status: http.StatusServiceUnavailable,
		},
	}
}

func patchCases() []handlerCase {
	return []handlerCase{
		{
			name: "patch name and sprite replaces the upload", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada Byron","picture":"sprite:courier"}`), contentType: jsonType,
			arrange: withUpload, status: http.StatusOK, check: deletedBoth,
		},
		{
			name: "patch null clears the upload", method: http.MethodPatch, path: pathProfile,
			body: text(`{"picture":null}`), contentType: jsonType, arrange: withUpload,
			status: http.StatusOK,
			check: func(t *testing.T, r *rig, body []byte) {
				t.Helper()
				deletedBoth(t, r, body)

				if r.store.prof.Picture != "" {
					t.Errorf("picture = %q, want cleared", r.store.prof.Picture)
				}
			},
		},
		{
			name: "patch of the name alone keeps the upload", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada Byron"}`), contentType: jsonType, arrange: withUpload,
			status: http.StatusOK, check: deletedNone,
		},
		{
			name: "patch with nothing", method: http.MethodPatch, path: pathProfile,
			body: text(`{}`), contentType: jsonType, status: http.StatusBadRequest,
		},
		{
			name: "patch with an empty name", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":""}`), contentType: jsonType, status: http.StatusBadRequest,
		},
		{
			name: "patch cannot set an upload", method: http.MethodPatch, path: pathProfile,
			body: text(`{"picture":"upload:abc"}`), contentType: jsonType, status: http.StatusBadRequest,
			check: func(t *testing.T, r *rig, _ []byte) {
				t.Helper()

				if r.store.lastPatch.Picture.State() != 0 {
					t.Errorf("the store saw a picture patch %v", r.store.lastPatch.Picture)
				}
			},
		},
		{
			name: "patch of a revoked account", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			arrange: func(r *rig) { r.store.updateErr = store.ErrAccountRevoked }, status: http.StatusConflict,
		},
		{
			name: "patch with a bad config", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType, arrange: badConfig,
			status: http.StatusServiceUnavailable,
		},
	}
}

func putCases() []handlerCase {
	return []handlerCase{
		{
			name: "put stores the upload and deletes the old one", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: pngType, arrange: withUpload, status: http.StatusOK,
			check: func(t *testing.T, r *rig, body []byte) {
				t.Helper()
				deletedBoth(t, r, body)

				if !strings.HasPrefix(r.store.prof.Picture, media.UploadPrefix) || r.store.prof.Picture == uploaded {
					t.Errorf("picture = %q, want a new upload", r.store.prof.Picture)
				}

				if len(r.blobs.items) != len(media.ObjectKeys(testToken)) {
					t.Errorf("objects = %d, want the new two", len(r.blobs.items))
				}
			},
		},
		{
			name: "put of a file that is not an image", method: http.MethodPut, path: pathPicture,
			body: text("not-an-image"), contentType: pngType,
			arrange: func(r *rig) { r.images.infoErr = errNotAnImage },
			status:  http.StatusBadRequest, check: deletedNone,
		},
		{
			name: "put with a media type that is not allowed", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: "image/gif", status: http.StatusUnsupportedMediaType,
		},
		{
			name: "put of a revoked account drops the new objects", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: pngType, arrange: func(r *rig) { r.store.setErr = store.ErrAccountRevoked },
			status: http.StatusConflict,
			check: func(t *testing.T, r *rig, _ []byte) {
				t.Helper()

				if len(r.blobs.deleted) != 2 || len(r.blobs.items) != 0 {
					t.Errorf("deleted = %v, left = %d", r.blobs.deleted, len(r.blobs.items))
				}
			},
		},
	}
}

// putFailureCases are the uploads whose write fails or replaces something else, so what is stored or deleted matters.
func putFailureCases() []handlerCase {
	return []handlerCase{
		{
			name: "put with the store down drops the new objects", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: pngType,
			arrange: func(r *rig) { r.store.setErr = apierr.New(apierr.Unavailable, "db_down", "down") },
			status:  http.StatusServiceUnavailable, check: droppedNewObjects,
		},
		{
			// A concurrent replacement can leave the write replacing a picture other than the one this request read.
			// Whatever the store says was replaced is deleted, and the objects this request just stored are not.
			name: "put deletes what the store says it replaced, and keeps the new objects", method: http.MethodPut,
			path: pathPicture, body: pngBody, contentType: pngType,
			arrange: func(r *rig) { r.store.prevPic = media.UploadPrefix + otherToken }, status: http.StatusOK,
			check: func(t *testing.T, r *rig, _ []byte) {
				t.Helper()

				got := slices.Sorted(slices.Values(r.blobs.deleted))
				if !slices.Equal(got, slices.Sorted(slices.Values(media.ObjectKeys(otherToken)))) {
					t.Errorf("deleted = %v, want exactly the keys of %s", r.blobs.deleted, otherToken)
				}

				if len(r.blobs.items) != len(media.Sizes()) {
					t.Errorf("objects = %d, want the two new ones", len(r.blobs.items))
				}

				for key := range r.blobs.items {
					if slices.Contains(media.ObjectKeys(otherToken), key) {
						t.Errorf("object %s of the replaced picture is still stored", key)
					}
				}
			},
		},
		{
			name: "put with a bad config", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: pngType, arrange: badConfig, status: http.StatusServiceUnavailable,
		},
	}
}

func deleteCases() []handlerCase {
	return []handlerCase{
		{
			name: "delete clears the upload", method: http.MethodDelete, path: pathPicture,
			contentType: jsonType, arrange: withUpload, status: http.StatusOK,
			check: func(t *testing.T, r *rig, body []byte) {
				t.Helper()
				deletedBoth(t, r, body)

				if r.store.prof.Picture != "" {
					t.Errorf("picture = %q, want cleared", r.store.prof.Picture)
				}
			},
		},
		{
			name: "delete with the store down", method: http.MethodDelete, path: pathPicture,
			contentType: jsonType,
			arrange:     func(r *rig) { r.store.setErr = apierr.New(apierr.Unavailable, "db_down", "down") },
			status:      http.StatusServiceUnavailable, check: deletedNone,
		},
		{
			name: "delete with a bad config", method: http.MethodDelete, path: pathPicture,
			contentType: jsonType, arrange: badConfig, status: http.StatusServiceUnavailable,
		},
	}
}

func handlerCases() []handlerCase {
	return slices.Concat(getCases(), patchCases(), putCases(), putFailureCases(), deleteCases())
}

func TestProfileHandlers(t *testing.T) {
	t.Parallel()

	for _, tc := range handlerCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			if tc.arrange != nil {
				tc.arrange(r)
			}

			var body []byte
			if tc.body != nil {
				body = tc.body(t)
			}

			rec := r.do(t, tc.method, tc.path, bytes.NewReader(body), tc.contentType, true)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d, body = %s", rec.Code, tc.status, rec.Body.String())
			}

			if tc.check != nil {
				tc.check(t, r, rec.Body.Bytes())
			}
		})
	}
}

// pictureCase is one request to the public picture routes.
type pictureCase struct {
	name    string
	method  string
	path    string
	arrange func(*rig)
	status  int
	// body is the object body a GET returns; a HEAD must return none and read none.
	body bool
}

func pictureCases() []pictureCase {
	have := func(r *rig) {
		r.blobs.items[media.ObjectKey(testToken, media.SizeSmall)] = media.Object{
			Body: []byte(testWebP), ContentType: media.ContentTypeWebP,
		}
		r.blobs.items[media.ObjectKey(testToken, media.SizeLarge)] = media.Object{
			Body: []byte(testWebP), ContentType: media.ContentTypeWebP,
		}
	}
	down := func(r *rig) { have(r); r.blobs.getErr = errR2Down }
	typed := func(contentType string) func(*rig) {
		return func(r *rig) {
			have(r)

			key := media.ObjectKey(testToken, media.SizeLarge)
			obj := r.blobs.items[key]
			obj.ContentType = contentType
			r.blobs.items[key] = obj
		}
	}

	small, large := variantPath(testToken, "64"), variantPath(testToken, "256")
	missing := variantPath("ffffffffffffffffffffffffffffffff", "256")
	ok, unavailable := http.StatusOK, http.StatusServiceUnavailable

	return slices.Concat(mistypedCases(typed, large), []pictureCase{
		{name: "get small", method: http.MethodGet, path: small, arrange: have, status: ok, body: true},
		{name: "get large", method: http.MethodGet, path: large, arrange: have, status: ok, body: true},
		{name: "head small", method: http.MethodHead, path: small, arrange: have, status: ok},
		{name: "head large", method: http.MethodHead, path: large, arrange: have, status: ok},
		{name: "get missing", method: http.MethodGet, path: missing, status: http.StatusNotFound},
		{name: "head missing", method: http.MethodHead, path: missing, status: http.StatusNotFound},
		{name: "get with storage down", method: http.MethodGet, path: large, arrange: down, status: unavailable},
		{name: "head with storage down", method: http.MethodHead, path: large, arrange: down, status: unavailable},
		{name: "a size not served", method: http.MethodGet, path: variantPath(testToken, "128"), status: http.StatusNotFound},
		{
			name: "an upper case token", method: http.MethodGet,
			path: variantPath(strings.ToUpper(testToken), "256"), status: http.StatusBadRequest,
		},
		{name: "a short token", method: http.MethodGet, path: variantPath("abc", "256"), status: http.StatusBadRequest},
	})
}

// mistypedCases are objects whose stored type is not exactly image/webp, which is all this service writes. They are
// refused rather than relabelled or guessed from their bytes, and a HEAD agrees with a GET without reading a body.
// A parameter or a different case is not the exact value Put writes.
func mistypedCases(typed func(string) func(*rig), path string) []pictureCase {
	stored := []string{"text/html", "image/png", "", "image/webp; x=y", "IMAGE/WEBP", "image/webp "}
	methods := []string{http.MethodGet, http.MethodHead}
	cases := make([]pictureCase, 0, len(stored)*len(methods))

	for _, stored := range stored {
		for _, method := range methods {
			cases = append(cases, pictureCase{
				name:   method + " of an object typed " + strconv.Quote(stored),
				method: method, path: path, arrange: typed(stored), status: http.StatusServiceUnavailable,
			})
		}
	}

	return cases
}

func variantPath(token, size string) string { return "/picture/" + token + "/" + size }

func TestServePublicPictures(t *testing.T) {
	t.Parallel()

	for _, tc := range pictureCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			if tc.arrange != nil {
				tc.arrange(r)
			}

			rec := r.do(t, tc.method, tc.path, nil, "", false)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}

			head := tc.method == http.MethodHead
			if head && r.blobs.gets != 0 {
				t.Errorf("a HEAD read %d object bodies", r.blobs.gets)
			}

			if !head && r.blobs.heads != 0 {
				t.Errorf("a GET made %d head reads", r.blobs.heads)
			}

			if tc.status == http.StatusOK {
				assertServed(t, rec, tc.body)
			}
		})
	}
}

// assertServed checks a served variant's headers, and that it has a body only
// when the request was a GET.
func assertServed(t *testing.T, rec *httptest.ResponseRecorder, wantBody bool) {
	t.Helper()

	wantHeaders := map[string]string{
		"Content-Type":                 media.ContentTypeWebP,
		"Cache-Control":                media.CacheControlImmutable,
		"X-Content-Type-Options":       "nosniff",
		"Content-Security-Policy":      "default-src 'none'; sandbox",
		"Cross-Origin-Resource-Policy": "cross-origin",
	}

	for name, want := range wantHeaders {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("header %s = %q, want %q", name, got, want)
		}
	}

	if wantBody != bytes.Equal(rec.Body.Bytes(), []byte(testWebP)) {
		t.Errorf("body = %q, want it present: %v", rec.Body.String(), wantBody)
	}
}

type accessCase struct {
	name        string
	method      string
	path        string
	body        func(*testing.T) []byte
	contentType string
	cred        func(*testing.T, *rig) string
	want        int
}

func profileAccessCases() []accessCase {
	agentID := "01890000-0000-7000-8000-000000000009"
	readList := scope.List{string(scope.ProfileRead)}
	updateList := scope.List{string(scope.ProfileUpdate)}
	otherList := scope.List{string(scope.AgentRead)}

	return []accessCase{
		{
			name: "get unauthenticated", method: http.MethodGet, path: pathProfile,
			cred: func(*testing.T, *rig) string { return "" }, want: http.StatusUnauthorized,
		},
		{
			name: "get oauth token with profile:read is refused", method: http.MethodGet, path: pathProfile,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.oauthToken(t, string(scope.ProfileRead)) },
			want: http.StatusForbidden,
		},
		{
			name: "get agent api key with profile:read is refused", method: http.MethodGet, path: pathProfile,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, agentID, readList, readList) },
			want: http.StatusForbidden,
		},
		{
			name: "get user api key without profile:read is refused", method: http.MethodGet, path: pathProfile,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, "", otherList, nil) },
			want: http.StatusForbidden,
		},
		{
			name: "get user api key with profile:read succeeds", method: http.MethodGet, path: pathProfile,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, "", readList, nil) },
			want: http.StatusOK,
		},
		{
			name: "patch unauthenticated", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			cred: func(*testing.T, *rig) string { return "" }, want: http.StatusUnauthorized,
		},
		{
			name: "patch oauth token is refused", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.oauthToken(t, string(scope.ProfileUpdate)) },
			want: http.StatusForbidden,
		},
		{
			name: "patch agent api key is refused", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, agentID, updateList, updateList) },
			want: http.StatusForbidden,
		},
		{
			name: "patch user api key without profile:update is refused", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, "", otherList, nil) },
			want: http.StatusForbidden,
		},
	}
}

func pictureAccessCases() []accessCase {
	agentID := "01890000-0000-7000-8000-000000000009"
	updateList := scope.List{string(scope.ProfileUpdate)}
	otherList := scope.List{string(scope.AgentRead)}

	return []accessCase{
		{
			name: "put picture unauthenticated", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: pngType,
			cred: func(*testing.T, *rig) string { return "" }, want: http.StatusUnauthorized,
		},
		{
			name: "put picture oauth token is refused", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: pngType,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.oauthToken(t, string(scope.ProfileUpdate)) },
			want: http.StatusForbidden,
		},
		{
			name: "put picture agent api key is refused", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: pngType,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, agentID, updateList, updateList) },
			want: http.StatusForbidden,
		},
		{
			name: "put picture user api key without profile:update is refused", method: http.MethodPut, path: pathPicture,
			body: pngBody, contentType: pngType,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, "", otherList, nil) },
			want: http.StatusForbidden,
		},
		{
			name: "delete picture unauthenticated", method: http.MethodDelete, path: pathPicture,
			contentType: jsonType, cred: func(*testing.T, *rig) string { return "" }, want: http.StatusUnauthorized,
		},
		{
			name: "delete picture oauth token is refused", method: http.MethodDelete, path: pathPicture,
			contentType: jsonType,
			cred:        func(t *testing.T, r *rig) string { t.Helper(); return r.oauthToken(t, string(scope.ProfileUpdate)) },
			want:        http.StatusForbidden,
		},
		{
			name: "delete picture agent api key is refused", method: http.MethodDelete, path: pathPicture,
			contentType: jsonType,
			cred:        func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, agentID, updateList, updateList) },
			want:        http.StatusForbidden,
		},
		{
			name: "delete picture user api key without profile:update is refused", method: http.MethodDelete, path: pathPicture,
			contentType: jsonType,
			cred:        func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, "", otherList, nil) },
			want:        http.StatusForbidden,
		},
	}
}

func TestProfileAccess(t *testing.T) {
	t.Parallel()

	for _, tc := range slices.Concat(profileAccessCases(), pictureAccessCases()) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)

			var body io.Reader
			if tc.body != nil {
				body = bytes.NewReader(tc.body(t))
			}

			rec := r.doBearer(t, tc.method, tc.path, body, tc.contentType, tc.cred(t, r))
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
