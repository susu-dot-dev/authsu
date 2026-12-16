package pictures_test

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
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/pictures"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	pathPictures = "/api/pictures"
	jsonType     = "application/json"
	pngType      = "image/png"

	firstID  = "01890000-0000-7000-8000-0000000000a1"
	secondID = "01890000-0000-7000-8000-0000000000a2"
	unknown  = "01890000-0000-7000-8000-0000000000ff"
)

// handlerCase is one request to the library routes and what must come of it.
type handlerCase struct {
	name        string
	method      string
	path        string
	body        func(*testing.T) []byte
	contentType string
	// arrange adjusts the rig before the request.
	arrange func(*rig)
	status  int
	// code is the error code the response must carry, when it is a refusal.
	code string
	// check inspects the rig and the response after a request that answered as wanted.
	check func(*testing.T, *rig, []byte)
}

func text(s string) func(*testing.T) []byte { return func(*testing.T) []byte { return []byte(s) } }

func pngBody(t *testing.T) []byte { t.Helper(); return makeTestPNG(t) }

func badConfig(r *rig) { r.env[config.VarAPIOrigin] = "not-a-url" }

func holding(pics ...store.Picture) func(*rig) {
	return func(r *rig) { r.store.pictures = slices.Clone(pics) }
}

func picture(id, token string, inUse int64) store.Picture {
	return store.Picture{ID: id, Token: token, CreatedAt: 1_700_000_000, InUse: inUse}
}

func storedBoth(token string) func(*rig) {
	return func(r *rig) {
		for _, key := range media.ObjectKeys(token) {
			r.blobs.items[key] = media.Object{Body: []byte(testWebP), ContentType: media.ContentTypeWebP}
		}
	}
}

func decode[T any](t *testing.T, body []byte) T {
	t.Helper()

	var out T

	err := json.Unmarshal(body, &out)
	if err != nil {
		t.Fatalf("response %s: %v", body, err)
	}

	return out
}

func errorCode(t *testing.T, body []byte) string {
	t.Helper()

	return decode[struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}](t, body).Error.Code
}

func checkListShown(t *testing.T, r *rig, body []byte) {
	t.Helper()

	got := decode[pictures.ListResponse](t, body)
	if len(got.Pictures) != 2 {
		t.Fatalf("pictures = %+v", got.Pictures)
	}

	want := pictures.Picture{
		ID: firstID, URL: "https://auth.example.com/picture/" + testToken + "/256",
		Descriptor: "picture:" + firstID, InUse: 2, CreatedAt: 1_700_000_000,
	}
	if got.Pictures[0] != want {
		t.Errorf("first = %+v, want %+v", got.Pictures[0], want)
	}

	if !strings.Contains(string(body), "/picture/"+testToken) || strings.Contains(string(body), `"`+testToken+`"`) {
		t.Errorf("the picture is shown by its url, never by the bare token: %s", body)
	}

	if r.store.lastOwner != testUserID {
		t.Errorf("listed for %q, want the caller %q", r.store.lastOwner, testUserID)
	}
}

func checkListEmpty(t *testing.T, _ *rig, body []byte) {
	t.Helper()

	if !strings.Contains(string(body), `"pictures":[]`) {
		t.Errorf("body = %s, want an empty array, not null", body)
	}
}

func checkListPaged(t *testing.T, r *rig, body []byte) {
	t.Helper()

	if id, ok := r.store.lastCursor.ID(); !ok || id.String() != secondID || r.store.lastLimit.Int() != 1 {
		t.Errorf("cursor, limit = %v, %d", r.store.lastCursor, r.store.lastLimit.Int())
	}

	if got := decode[pictures.ListResponse](t, body); got.Next != firstID {
		t.Errorf("next = %q, want %q", got.Next, firstID)
	}
}

func checkGotOne(t *testing.T, _ *rig, body []byte) {
	t.Helper()

	if got := decode[pictures.Picture](t, body); got.ID != firstID || got.InUse != 1 {
		t.Errorf("got %+v", got)
	}
}

func downErr() error { return error(apierr.New(apierr.Unavailable, "db_down", "down")) }

func listCases() []handlerCase {
	return []handlerCase{
		{
			name: "list shows each picture as a url and a descriptor", method: http.MethodGet, path: pathPictures,
			arrange: holding(picture(firstID, testToken, 2), picture(secondID, otherToken, 0)), status: http.StatusOK,
			check: checkListShown,
		},
		{
			name: "list of an empty library is an empty array", method: http.MethodGet, path: pathPictures,
			status: http.StatusOK, check: checkListEmpty,
		},
		{
			name: "list passes the limit and cursor on", method: http.MethodGet,
			path:    pathPictures + "?limit=1&cursor=" + secondID,
			arrange: holding(picture(firstID, testToken, 0)), status: http.StatusOK, check: checkListPaged,
		},
		{name: "list with a bad limit", method: http.MethodGet, path: pathPictures + "?limit=0",
			status: http.StatusBadRequest},
		{name: "list with a bad cursor", method: http.MethodGet, path: pathPictures + "?cursor=x",
			status: http.StatusBadRequest},
		{
			name: "list with the store down", method: http.MethodGet, path: pathPictures,
			arrange: func(r *rig) { r.store.listErr = downErr() }, status: http.StatusServiceUnavailable,
		},
		{name: "list with a bad config", method: http.MethodGet, path: pathPictures, arrange: badConfig,
			status: http.StatusServiceUnavailable},
	}
}

func getCases() []handlerCase {
	return []handlerCase{
		{
			name: "get one", method: http.MethodGet, path: pathPictures + "/" + firstID,
			arrange: holding(picture(firstID, testToken, 1)), status: http.StatusOK, check: checkGotOne,
		},
		{
			name: "get of a picture that is not the caller's", method: http.MethodGet, path: pathPictures + "/" + unknown,
			arrange: holding(picture(firstID, testToken, 0)), status: http.StatusNotFound, code: pictures.CodeNotFound,
		},
		{name: "get with a malformed id", method: http.MethodGet, path: pathPictures + "/" + testToken,
			status: http.StatusBadRequest},
		{
			name: "get with the store down", method: http.MethodGet, path: pathPictures + "/" + firstID,
			arrange: func(r *rig) { r.store.getErr = downErr() }, status: http.StatusServiceUnavailable,
		},
		{name: "get with a bad config", method: http.MethodGet, path: pathPictures + "/" + firstID,
			arrange: badConfig, status: http.StatusServiceUnavailable},
	}
}

func checkUploaded(t *testing.T, r *rig, body []byte) {
	t.Helper()

	got := decode[pictures.Picture](t, body)
	if got.ID != r.store.lastNew.ID || got.InUse != 0 || got.Descriptor != "picture:"+got.ID {
		t.Errorf("got %+v, recorded %+v", got, r.store.lastNew)
	}

	if r.store.lastNew.Owner != testUserID || r.store.lastNew.MaxHeld != pictures.MaxPerUser {
		t.Errorf("recorded %+v, want the caller's, under the limit", r.store.lastNew)
	}

	if r.store.lastAudit.Type != store.EventPictureCreate || r.store.lastAudit.TargetID != got.ID {
		t.Errorf("audit = %+v", r.store.lastAudit)
	}

	checkBothVariantsStored(t, r, r.store.lastNew.Token)
}

func checkBothVariantsStored(t *testing.T, r *rig, token string) {
	t.Helper()

	if len(r.blobs.items) != len(media.Sizes()) || len(r.blobs.deleted) != 0 {
		t.Errorf("objects = %d, deleted = %v; want both variants stored", len(r.blobs.items), r.blobs.deleted)
	}

	for _, key := range media.ObjectKeys(token) {
		_, ok := r.blobs.items[key]
		if !ok {
			t.Errorf("object %s was not stored", key)
		}
	}
}

func checkNothingKept(t *testing.T, r *rig, _ []byte) {
	t.Helper()

	if len(r.blobs.items) != 0 || len(r.store.pictures) != 0 {
		t.Errorf("objects = %d, pictures = %d; want none", len(r.blobs.items), len(r.store.pictures))
	}
}

func checkNothingRecorded(t *testing.T, r *rig, _ []byte) {
	t.Helper()

	if len(r.store.pictures) != 0 {
		t.Errorf("a picture was recorded though its objects were not stored")
	}
}

func uploadCases() []handlerCase {
	upload := func(name string, status int) handlerCase {
		return handlerCase{
			name: name, method: http.MethodPost, path: pathPictures, body: pngBody, contentType: pngType, status: status,
		}
	}

	stored := upload("upload stores the objects and records the picture", http.StatusCreated)
	stored.check = checkUploaded

	notImage := upload("upload of a file that is not an image stores nothing", http.StatusBadRequest)
	notImage.body = text("not-an-image")
	notImage.arrange = func(r *rig) { r.images.infoErr = errNotAnImage }
	notImage.code = media.CodeInvalidImage
	notImage.check = checkNothingKept

	badType := upload("upload with a media type that is not allowed", http.StatusUnsupportedMediaType)
	badType.contentType = "image/gif"

	empty := upload("upload with an empty body", http.StatusBadRequest)
	empty.body = text("")

	full := upload("upload with the library full drops the new objects", http.StatusConflict)
	full.arrange = func(r *rig) { r.store.createErr = store.ErrPictureLimit }
	full.code, full.check = pictures.CodeLimit, droppedNewObjects

	revoked := upload("upload by a revoked account drops the new objects", http.StatusConflict)
	revoked.arrange = func(r *rig) { r.store.createErr = store.ErrAccountRevoked }
	revoked.code, revoked.check = pictures.CodeAccountRevoked, droppedNewObjects

	storeDown := upload("upload with the store down drops the new objects", http.StatusServiceUnavailable)
	storeDown.arrange = func(r *rig) { r.store.createErr = downErr() }
	storeDown.check = droppedNewObjects

	blobsDown := upload("upload with storage down", http.StatusServiceUnavailable)
	blobsDown.arrange = func(r *rig) { r.blobs.putErr = errR2Down }
	blobsDown.check = checkNothingRecorded

	badCfg := upload("upload with a bad config", http.StatusServiceUnavailable)
	badCfg.arrange = badConfig

	return []handlerCase{stored, notImage, badType, empty, full, revoked, storeDown, blobsDown, badCfg}
}

// droppedNewObjects checks that an upload whose recording failed took back both objects it stored.
func droppedNewObjects(t *testing.T, r *rig, _ []byte) {
	t.Helper()

	if len(r.blobs.deleted) != len(media.Sizes()) || len(r.blobs.items) != 0 {
		t.Errorf("deleted = %v, left = %d; want both new objects deleted and none left", r.blobs.deleted, len(r.blobs.items))
	}
}

func checkRemoved(t *testing.T, r *rig, body []byte) {
	t.Helper()

	if got := decode[pictures.Picture](t, body); got.ID != firstID {
		t.Errorf("answered %+v", got)
	}

	if len(r.store.pictures) != 0 || len(r.blobs.items) != 0 {
		t.Errorf("pictures = %d, objects = %d; want none", len(r.store.pictures), len(r.blobs.items))
	}

	if !slices.Equal(slices.Sorted(slices.Values(r.blobs.deleted)),
		slices.Sorted(slices.Values(media.ObjectKeys(testToken)))) {
		t.Errorf("deleted = %v, want both variants of %s", r.blobs.deleted, testToken)
	}

	if r.store.lastAudit.Type != store.EventPictureDelete || r.store.lastAudit.TargetID != firstID {
		t.Errorf("audit = %+v", r.store.lastAudit)
	}
}

func checkAllKept(t *testing.T, r *rig, _ []byte) {
	t.Helper()

	if len(r.store.pictures) > 1 || len(r.blobs.items) != len(media.Sizes()) || len(r.blobs.deleted) != 0 {
		t.Errorf("pictures = %d, objects = %d, deleted = %v; want all kept",
			len(r.store.pictures), len(r.blobs.items), r.blobs.deleted)
	}
}

func checkNothingDeleted(t *testing.T, r *rig, _ []byte) {
	t.Helper()

	if len(r.blobs.deleted) != 0 {
		t.Errorf("deleted = %v, want none", r.blobs.deleted)
	}
}

func deleteCases() []handlerCase {
	path := pathPictures + "/" + firstID

	remove := func(name string, status int) handlerCase {
		return handlerCase{name: name, method: http.MethodDelete, path: path, contentType: jsonType, status: status}
	}

	removed := remove("delete removes the row and both objects", http.StatusOK)
	removed.arrange = func(r *rig) { holding(picture(firstID, testToken, 0))(r); storedBoth(testToken)(r) }
	removed.check = checkRemoved

	busy := remove("delete of a picture in use is refused and keeps everything", http.StatusConflict)
	busy.arrange = func(r *rig) { holding(picture(firstID, testToken, 1))(r); storedBoth(testToken)(r) }
	busy.code, busy.check = pictures.CodeInUse, checkAllKept

	notMine := remove("delete of a picture that is not the caller's", http.StatusNotFound)
	notMine.code, notMine.check = pictures.CodeNotFound, checkNothingDeleted

	malformed := remove("delete with a malformed id", http.StatusBadRequest)
	malformed.path = pathPictures + "/nope"

	storeDown := remove("delete with the store down keeps the objects", http.StatusServiceUnavailable)
	storeDown.arrange = func(r *rig) { storedBoth(testToken)(r); r.store.deleteErr = downErr() }
	storeDown.check = checkAllKept

	blobsDown := remove("delete answers though the objects cannot be removed", http.StatusOK)
	blobsDown.arrange = func(r *rig) { holding(picture(firstID, testToken, 0))(r); r.blobs.delErr = errR2Down }

	badCfg := remove("delete with a bad config", http.StatusServiceUnavailable)
	badCfg.arrange = badConfig

	return []handlerCase{removed, busy, notMine, malformed, storeDown, blobsDown, badCfg}
}

func handlerCases() []handlerCase {
	return slices.Concat(listCases(), getCases(), uploadCases(), deleteCases())
}

func TestLibraryHandlers(t *testing.T) {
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

			if tc.code != "" {
				if got := errorCode(t, rec.Body.Bytes()); got != tc.code {
					t.Errorf("error code = %q, want %q", got, tc.code)
				}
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

type builtinPictureCase struct {
	name, method, path, location, contentType, contains, code string
	status                                                    int
	arrange                                                   func(*rig)
}

func TestServeBuiltinPictures(t *testing.T) {
	t.Parallel()

	for _, tc := range builtinPictureCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			if tc.arrange != nil {
				tc.arrange(r)
			}

			rec := r.do(t, tc.method, tc.path, nil, "", false)
			assertBuiltinPictureResponse(t, tc, rec)
		})
	}
}

func builtinPictureCases() []builtinPictureCase {
	return slices.Concat(builtinSpriteCases(), builtinMonogramCases())
}

func builtinSpriteCases() []builtinPictureCase {
	return []builtinPictureCase{
		{
			name:   "sprite redirects to the matching public image",
			method: http.MethodGet, path: media.SpritePath + "?variant=courier",
			location: "https://example.com/soots/sumi/courier-160.webp", status: http.StatusFound,
		},
		{
			name:   "sprite HEAD keeps the redirect and has no body",
			method: http.MethodHead, path: media.SpritePath + "?variant=coat",
			location: "https://example.com/soots/sumi/coat-160.webp", status: http.StatusFound,
		},
		{
			name:   "unknown sprite is refused",
			method: http.MethodGet, path: media.SpritePath + "?variant=retired",
			code: input.CodeInvalidPicture, status: http.StatusBadRequest,
		},
		{
			name:   "missing sprite query is refused",
			method: http.MethodGet, path: media.SpritePath, code: input.CodeInvalidPicture, status: http.StatusBadRequest,
		},
		{
			name:   "duplicate sprite query is refused",
			method: http.MethodGet, path: media.SpritePath + "?variant=coat&variant=sari",
			code: input.CodeInvalidPicture, status: http.StatusBadRequest,
		},
		{
			name:   "sprite route refuses invalid configuration",
			method: http.MethodGet, path: media.SpritePath + "?variant=courier",
			status: http.StatusServiceUnavailable, code: auth.CodeNotConfigured,
			arrange: func(r *rig) { r.env[config.VarUIOrigin] = "not-a-url" },
		},
	}
}

func builtinMonogramCases() []builtinPictureCase {
	return []builtinPictureCase{
		{
			name:   "monogram is a cached SVG image",
			method: http.MethodGet, path: media.MonogramPath + "?theme=vermilion&text=AK",
			contentType: media.ContentTypeSVG, contains: `<text x="80" y="80"`, status: http.StatusOK,
		},
		{
			name:   "monogram text keeps unicode",
			method: http.MethodGet, path: media.MonogramPath + "?theme=plum&text=%C3%A9",
			contentType: media.ContentTypeSVG, contains: `>é</text>`, status: http.StatusOK,
		},
		{
			name:   "unknown theme and three initials render",
			method: http.MethodGet, path: media.MonogramPath + "?theme=cobalt&text=AI2",
			contentType: media.ContentTypeSVG, contains: `font-size="50"`, status: http.StatusOK,
		},
		{
			name:   "monogram HEAD has metadata and no body",
			method: http.MethodHead, path: media.MonogramPath + "?theme=slate&text=AK",
			contentType: media.ContentTypeSVG, status: http.StatusOK,
		},
		{
			name:   "extra monogram query is refused",
			method: http.MethodGet, path: media.MonogramPath + "?theme=plum&text=AK&size=64",
			code: input.CodeInvalidPicture, status: http.StatusBadRequest,
		},
		{
			name:   "markup in monogram text is refused",
			method: http.MethodGet, path: media.MonogramPath + "?theme=plum&text=%3Cscript%3E",
			code: input.CodeInvalidPicture, status: http.StatusBadRequest,
		},
	}
}

func assertBuiltinPictureResponse(t *testing.T, tc builtinPictureCase, rec *httptest.ResponseRecorder) {
	t.Helper()

	if rec.Code != tc.status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
	}

	if tc.code != "" {
		if got := errorCode(t, rec.Body.Bytes()); got != tc.code {
			t.Errorf("error code = %q, want %q", got, tc.code)
		}

		return
	}

	assertBuiltinPictureOutput(t, tc, rec)
}

func assertBuiltinPictureOutput(t *testing.T, tc builtinPictureCase, rec *httptest.ResponseRecorder) {
	t.Helper()

	if tc.location != "" && rec.Header().Get("Location") != tc.location {
		t.Errorf("Location = %q, want %q", rec.Header().Get("Location"), tc.location)
	}

	if tc.contentType != "" && rec.Header().Get("Content-Type") != tc.contentType {
		t.Errorf("Content-Type = %q, want %q", rec.Header().Get("Content-Type"), tc.contentType)
	}

	assertBuiltinPictureHeaders(t, rec)

	if tc.contains != "" && !strings.Contains(rec.Body.String(), tc.contains) {
		t.Errorf("body %q does not contain %q", rec.Body.String(), tc.contains)
	}

	if tc.method == http.MethodHead && rec.Body.Len() != 0 {
		t.Errorf("HEAD body = %q, want empty", rec.Body.String())
	}
}

func assertBuiltinPictureHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()

	wantHeaders := map[string]string{
		"Cache-Control":                media.CacheControlImmutable,
		"X-Content-Type-Options":       "nosniff",
		"Content-Security-Policy":      "default-src 'none'; sandbox",
		"Cross-Origin-Resource-Policy": "cross-origin",
	}
	for name, want := range wantHeaders {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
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

// accessKinds is how many credentials accessCases presents to each route.
const accessKinds = 7

// accessRoute is a library route and the scope that opens it.
type accessRoute struct {
	name, method, path string
	body               func(*testing.T) []byte
	contentType        string
	scopes             scope.List
	okStatus           int
}

func accessRoutes() []accessRoute {
	readList := scope.List{string(scope.ProfileRead)}
	updateList := scope.List{string(scope.ProfileUpdate)}

	return []accessRoute{
		{"list", http.MethodGet, pathPictures, nil, "", readList, http.StatusOK},
		{"get", http.MethodGet, pathPictures + "/" + firstID, nil, "", readList, http.StatusNotFound},
		{"upload", http.MethodPost, pathPictures, pngBody, pngType, updateList, http.StatusCreated},
		{"delete", http.MethodDelete, pathPictures + "/" + firstID, nil, jsonType, updateList, http.StatusNotFound},
	}
}

// accessFor is one route presented with each kind of credential.
func accessFor(rt accessRoute) []accessCase {
	const agentID = "01890000-0000-7000-8000-000000000009"

	otherList := scope.List{string(scope.AgentRead)}

	with := func(what string, want int, cred func(*testing.T, *rig) string) accessCase {
		return accessCase{
			name: rt.name + " " + what, method: rt.method, path: rt.path, body: rt.body,
			contentType: rt.contentType, cred: cred, want: want,
		}
	}

	return []accessCase{
		with("unauthenticated", http.StatusUnauthorized, func(*testing.T, *rig) string { return "" }),
		with("oauth token with the scope is let in", rt.okStatus, func(t *testing.T, r *rig) string {
			t.Helper()

			return r.oauthToken(t, rt.scopes[0])
		}),
		with("oauth token without the scope is refused", http.StatusForbidden, func(t *testing.T, r *rig) string {
			t.Helper()

			return r.oauthToken(t, otherList[0])
		}),
		with("oauth token held by an agent is refused", http.StatusForbidden, func(t *testing.T, r *rig) string {
			t.Helper()

			return r.agentOAuthToken(t, rt.scopes[0], agentID)
		}),
		with("agent api key is refused", http.StatusForbidden, func(t *testing.T, r *rig) string {
			t.Helper()

			return r.apiKey(t, agentID, rt.scopes, rt.scopes)
		}),
		with("user api key without the scope is refused", http.StatusForbidden,
			func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, "", otherList, nil) }),
		with("user api key with the scope is let in", rt.okStatus,
			func(t *testing.T, r *rig) string { t.Helper(); return r.apiKey(t, "", rt.scopes, nil) }),
	}
}

// accessCases: the library is the person's own content, so only they reach it. Anything an agent holds, and a
// credential without the profile scope, is refused on every route.
func accessCases() []accessCase {
	routes := accessRoutes()
	cases := make([]accessCase, 0, len(routes)*accessKinds)

	for _, rt := range routes {
		cases = append(cases, accessFor(rt)...)
	}

	return cases
}

func TestLibraryAccess(t *testing.T) {
	t.Parallel()

	for _, tc := range accessCases() {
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
