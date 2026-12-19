package profile_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/profile"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	pathProfile = "/api/profile"
	jsonType    = "application/json"

	testToken = "0123456789abcdef0123456789abcdef"
	libraryID = "01890000-0000-7000-8000-0000000000a1"
)

// shown is the descriptor a reader shows of a library picture: the store resolves "picture:<id>" to its token.
const shown = "upload:" + testToken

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
	code    string
	// check inspects the rig and the response after a request that answered as wanted.
	check func(*testing.T, *rig, []byte)
}

func text(s string) func(*testing.T) []byte { return func(*testing.T) []byte { return []byte(s) } }

func badConfig(r *rig) { r.env[config.VarAPIOrigin] = "not-a-url" }

func checkPictureURL(want string) func(*testing.T, *rig, []byte) {
	return func(t *testing.T, _ *rig, body []byte) {
		t.Helper()

		var got profile.Profile
		err := json.Unmarshal(body, &got)
		if err != nil {
			t.Fatal(err)
		}

		if got.Picture != want {
			t.Errorf("picture = %q, want %q", got.Picture, want)
		}
	}
}

func getCases() []handlerCase {
	return []handlerCase{
		{
			name: "get presents an uploaded picture as a url", method: http.MethodGet, path: pathProfile,
			arrange: func(r *rig) { r.store.prof.Picture = shown }, status: http.StatusOK,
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
			name: "get presents a sprite as an image url", method: http.MethodGet, path: pathProfile,
			arrange: func(r *rig) { r.store.prof.Picture = "sprite:courier" }, status: http.StatusOK,
			check: checkPictureURL("https://auth.example.com/picture/sprite?variant=courier"),
		},
		{
			name: "get presents a monogram as an image url", method: http.MethodGet, path: pathProfile,
			arrange: func(r *rig) { r.store.prof.Picture = "monogram:cobalt:AK" }, status: http.StatusOK,
			check: checkPictureURL("https://auth.example.com/picture/monogram?text=AK&theme=cobalt"),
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

func patchSetCases() []handlerCase {
	return []handlerCase{
		{
			name: "patch name and sprite", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada Byron","picture":"sprite:courier"}`), contentType: jsonType, status: http.StatusOK,
			check: func(t *testing.T, r *rig, body []byte) {
				t.Helper()

				if r.store.prof.Name != "Ada Byron" || r.store.prof.Picture != "sprite:courier" {
					t.Errorf("stored %+v", r.store.prof)
				}

				var got profile.Profile
				err := json.Unmarshal(body, &got)
				if err != nil {
					t.Fatal(err)
				}

				if got.Picture != "https://auth.example.com/picture/sprite?variant=courier" {
					t.Errorf("picture = %q", got.Picture)
				}
			},
		},
		{
			name: "patch to a library picture hands the store its descriptor", method: http.MethodPatch, path: pathProfile,
			body: text(`{"picture":"picture:` + libraryID + `"}`), contentType: jsonType, status: http.StatusOK,
			check: func(t *testing.T, r *rig, _ []byte) {
				t.Helper()

				if got, want := r.store.lastPatch.Picture.Value(), "picture:"+libraryID; got != want {
					t.Errorf("the store saw %q, want the library descriptor %q", got, want)
				}
			},
		},
		{
			name: "patch null clears the picture", method: http.MethodPatch, path: pathProfile,
			body: text(`{"picture":null}`), contentType: jsonType,
			arrange: func(r *rig) { r.store.prof.Picture = shown }, status: http.StatusOK,
			check: func(t *testing.T, r *rig, _ []byte) {
				t.Helper()

				if r.store.prof.Picture != "" || r.store.lastPatch.Picture.State() != input.PatchNull {
					t.Errorf("picture = %q, patch = %v, want it cleared", r.store.prof.Picture, r.store.lastPatch.Picture.State())
				}
			},
		},
		{
			name: "patch of the name alone leaves the picture", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada Byron"}`), contentType: jsonType,
			arrange: func(r *rig) { r.store.prof.Picture = shown }, status: http.StatusOK,
			check: func(t *testing.T, r *rig, _ []byte) {
				t.Helper()

				if r.store.prof.Picture != shown || r.store.lastPatch.Picture.State() != input.PatchAbsent {
					t.Errorf("picture = %q, patch = %v", r.store.prof.Picture, r.store.lastPatch.Picture.State())
				}
			},
		},
	}
}

func patchRefusedCases() []handlerCase {
	return []handlerCase{
		{
			name: "patch with nothing", method: http.MethodPatch, path: pathProfile,
			body: text(`{}`), contentType: jsonType, status: http.StatusBadRequest,
		},
		{
			name: "patch with an empty name", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":""}`), contentType: jsonType, status: http.StatusBadRequest,
		},
		{
			name: "patch cannot name the stored object", method: http.MethodPatch, path: pathProfile,
			body: text(`{"picture":"upload:` + testToken + `"}`), contentType: jsonType, status: http.StatusBadRequest,
			code: input.CodeInvalidPicture,
			check: func(t *testing.T, r *rig, _ []byte) {
				t.Helper()

				if r.store.lastPatch.Picture.State() != input.PatchAbsent {
					t.Errorf("the store saw a picture patch %v", r.store.lastPatch.Picture)
				}
			},
		},
		{
			name: "patch with a library id that is not an id", method: http.MethodPatch, path: pathProfile,
			body: text(`{"picture":"picture:` + testToken + `"}`), contentType: jsonType, status: http.StatusBadRequest,
			code: input.CodeInvalidPicture,
		},
		{
			name: "patch to a picture that is not the caller's", method: http.MethodPatch, path: pathProfile,
			body: text(`{"picture":"picture:` + libraryID + `"}`), contentType: jsonType,
			arrange: func(r *rig) { r.store.updateErr = store.ErrPictureNotFound }, status: http.StatusNotFound,
			code: profile.CodePictureNotFound,
		},
		{
			name: "patch of a revoked account", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			arrange: func(r *rig) { r.store.updateErr = store.ErrAccountRevoked }, status: http.StatusConflict,
			code: profile.CodeRevoked,
		},
		{
			name: "patch with the store down", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			arrange: func(r *rig) { r.store.updateErr = apierr.New(apierr.Unavailable, "db_down", "down") },
			status:  http.StatusServiceUnavailable,
		},
		{
			name: "patch with a bad config", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType, arrange: badConfig,
			status: http.StatusServiceUnavailable,
		},
	}
}

func TestProfileHandlers(t *testing.T) {
	t.Parallel()

	for _, tc := range slices.Concat(getCases(), patchSetCases(), patchRefusedCases()) {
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

			if tc.code != "" {
				var got struct {
					Error struct {
						Code string `json:"code"`
					} `json:"error"`
				}

				err := json.Unmarshal(rec.Body.Bytes(), &got)
				if err != nil || got.Error.Code != tc.code {
					t.Errorf("error code = %q (%v), want %q", got.Error.Code, err, tc.code)
				}
			}

			if tc.check != nil {
				tc.check(t, r, rec.Body.Bytes())
			}

			r.wantNotified(t, tc.method == http.MethodPatch && tc.status == http.StatusOK)
		})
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
	return append(profileReadCases(), profileWriteCases()...)
}

func profileReadCases() []accessCase {
	agentID := "01890000-0000-7000-8000-000000000009"
	readList := scope.List{string(scope.ProfileRead)}
	otherList := scope.List{string(scope.AgentRead)}

	return []accessCase{
		{
			name: "get unauthenticated", method: http.MethodGet, path: pathProfile,
			cred: func(*testing.T, *rig) string { return "" }, want: http.StatusUnauthorized,
		},
		{
			name: "get oauth token with profile:read succeeds", method: http.MethodGet, path: pathProfile,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.oauthToken(t, string(scope.ProfileRead)) },
			want: http.StatusOK,
		},
		{
			name: "get oauth token without profile:read is refused", method: http.MethodGet, path: pathProfile,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.oauthToken(t, string(scope.AgentRead)) },
			want: http.StatusForbidden,
		},
		{
			name: "get oauth token held by an agent is refused", method: http.MethodGet, path: pathProfile,
			cred: func(t *testing.T, r *rig) string {
				t.Helper()

				return r.agentOAuthToken(t, string(scope.ProfileRead), agentID)
			},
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
	}
}

func profileWriteCases() []accessCase {
	agentID := "01890000-0000-7000-8000-000000000009"
	updateList := scope.List{string(scope.ProfileUpdate)}
	otherList := scope.List{string(scope.AgentRead)}

	return []accessCase{
		{
			name: "patch unauthenticated", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			cred: func(*testing.T, *rig) string { return "" }, want: http.StatusUnauthorized,
		},
		{
			name: "patch oauth token with profile:update succeeds", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.oauthToken(t, string(scope.ProfileUpdate)) },
			want: http.StatusOK,
		},
		{
			name: "patch oauth token without profile:update is refused", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			cred: func(t *testing.T, r *rig) string { t.Helper(); return r.oauthToken(t, string(scope.ProfileRead)) },
			want: http.StatusForbidden,
		},
		{
			name: "patch oauth token held by an agent is refused", method: http.MethodPatch, path: pathProfile,
			body: text(`{"name":"Ada"}`), contentType: jsonType,
			cred: func(t *testing.T, r *rig) string {
				t.Helper()

				return r.agentOAuthToken(t, string(scope.ProfileUpdate), agentID)
			},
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

func TestProfileAccess(t *testing.T) {
	t.Parallel()

	for _, tc := range profileAccessCases() {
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
