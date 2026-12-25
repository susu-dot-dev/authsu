//go:build e2e

//nolint:goconst // table-driven tests repeat small literals across cases
package e2e_test

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"strings"
	"testing"
)

const (
	pathProfile  = "/api/profile"
	pathPictures = "/api/pictures"
)

type picProfileView struct {
	ID      string `json:"id"`
	OrgID   string `json:"orgId"`
	Role    string `json:"role"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Picture string `json:"picture"`
}

func makeE2EPNG(t *testing.T, w, h int) []byte {
	t.Helper()

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{R: 40, G: 120, B: 220, A: 255})
		}
	}

	var buf bytes.Buffer

	err := png.Encode(&buf, img)
	if err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func makeE2EJPEGWithEXIF(t *testing.T, w, h int) []byte {
	t.Helper()

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{R: 200, G: 80, B: 60, A: 255})
		}
	}

	var raw bytes.Buffer

	err := jpeg.Encode(&raw, img, &jpeg.Options{Quality: 90})
	if err != nil {
		t.Fatal(err)
	}

	b := raw.Bytes()
	if len(b) < 2 || b[0] != 0xFF || b[1] != 0xD8 {
		t.Fatalf("unexpected JPEG SOI")
	}

	// Insert an APP1 Exif segment right after SOI to verify EXIF is stripped on output.
	payload := []byte("Exif\x00\x00MM\x00*\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00")
	segLen := uint16(len(payload) + 2)

	var out bytes.Buffer
	out.Write(b[:2])
	out.Write([]byte{0xFF, 0xE1, byte(segLen >> 8), byte(segLen)})
	out.Write(payload)
	out.Write(b[2:])

	return out.Bytes()
}

func postImageReq(t *testing.T, path string, body []byte, contentType, token string) reply {
	t.Helper()

	return send(t, request{
		method:  http.MethodPost,
		path:    path,
		body:    body,
		token:   token,
		headers: map[string]string{"Content-Type": contentType},
	})
}

func decodeProfile(t *testing.T, body string) picProfileView {
	t.Helper()

	var p picProfileView

	err := json.Unmarshal([]byte(body), &p)
	if err != nil {
		t.Fatalf("decode profile: %v\n%s", err, body)
	}

	return p
}

func assertPictureServed(t *testing.T, urlPath string) []byte {
	t.Helper()

	got := send(t, request{method: http.MethodGet, path: urlPath})
	got.expect(t, "GET "+urlPath, http.StatusOK, "")

	wantHeaders := map[string]string{
		"Content-Type":                 "image/webp",
		"Cache-Control":                "public, max-age=31536000, immutable",
		"X-Content-Type-Options":       "nosniff",
		"Content-Security-Policy":      "default-src 'none'; sandbox",
		"Cross-Origin-Resource-Policy": "cross-origin",
	}
	for k, v := range wantHeaders {
		if gotVal := got.header.Get(k); gotVal != v {
			t.Errorf("%s header %s = %q, want %q", urlPath, k, gotVal, v)
		}
	}

	data := []byte(got.body)
	if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		t.Fatalf("%s is not a valid WebP (%d bytes)", urlPath, len(data))
	}

	if bytes.Contains(data, []byte("EXIF")) || bytes.Contains(data, []byte("XMP ")) {
		t.Errorf("%s still contains EXIF/XMP metadata", urlPath)
	}

	head := send(t, request{method: http.MethodHead, path: urlPath})
	head.expect(t, "HEAD "+urlPath, http.StatusOK, "")

	if len(head.body) != 0 || head.header.Get("Cache-Control") != wantHeaders["Cache-Control"] {
		t.Errorf("HEAD %s body=%d headers=%v", urlPath, len(head.body), head.header)
	}

	return data
}

func picturePathFromURL(t *testing.T, fullURL string) string {
	t.Helper()

	idx := strings.Index(fullURL, "/picture/")
	if idx < 0 || !strings.HasSuffix(fullURL, "/256") {
		t.Fatalf("unexpected picture URL %q", fullURL)
	}

	return fullURL[idx:]
}

// picView is a picture of the library as the API shows it.
type picView struct {
	ID         string `json:"id"`
	URL        string `json:"url"`
	Descriptor string `json:"descriptor"`
	InUse      int64  `json:"inUse"`
}

type picList struct {
	Pictures []picView `json:"pictures"`
	Next     string    `json:"next"`
}

func uploadPicture(t *testing.T, body []byte, contentType, token string) picView {
	t.Helper()

	got := postImageReq(t, pathPictures, body, contentType, token)
	got.expect(t, "upload a picture", http.StatusCreated, "")

	var view picView

	err := json.Unmarshal([]byte(got.body), &view)
	if err != nil {
		t.Fatalf("decode picture: %v\n%s", err, got.body)
	}

	return view
}

func listPictures(t *testing.T, token string) picList {
	t.Helper()

	got := get(t, pathPictures, token)
	got.expect(t, "list pictures", http.StatusOK, "")

	var list picList

	err := json.Unmarshal([]byte(got.body), &list)
	if err != nil {
		t.Fatalf("decode list: %v\n%s", err, got.body)
	}

	return list
}

// TestProfileAndPictureLifecycle: an image is uploaded and checked on its own, then named by a profile.
//
//nolint:paralleltest // shares one database
func TestProfileAndPictureLifecycle(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	spriteURL := assertBuiltinProfilePictures(t, token)

	patch(t, pathProfile, []byte(`{}`), token).expect(t, "empty patch", http.StatusBadRequest, "")
	patch(t, pathProfile, []byte(`{"picture":"upload:0123456789abcdef0123456789abcdef"}`), token).
		expect(t, "the stored object's descriptor is refused", http.StatusBadRequest, "invalid_picture")

	// Uploading attaches nothing: the profile is as it was.
	png256 := uploadPicture(t, makeE2EPNG(t, 80, 60), "image/png", token)
	if got := decodeProfile(t, get(t, pathProfile, token).body).Picture; got != spriteURL {
		t.Fatalf("an upload changed the profile picture to %q", got)
	}

	if png256.InUse != 0 || png256.Descriptor != "picture:"+png256.ID {
		t.Fatalf("uploaded = %+v", png256)
	}

	pngPath256 := picturePathFromURL(t, png256.URL)
	pngPath64 := strings.TrimSuffix(pngPath256, "/256") + "/64"
	webp256 := assertPictureServed(t, pngPath256)
	_ = assertPictureServed(t, pngPath64)

	// A JPEG with EXIF and a real WebP go through the same upload.
	jpg := uploadPicture(t, makeE2EJPEGWithEXIF(t, 64, 96), "image/jpeg", token)
	_ = assertPictureServed(t, picturePathFromURL(t, jpg.URL))

	webp := uploadPicture(t, webp256, "image/webp", token)
	_ = assertPictureServed(t, picturePathFromURL(t, webp.URL))

	if got := len(listPictures(t, token).Pictures); got != 3 {
		t.Fatalf("the library holds %d pictures, want 3", got)
	}

	assertAttachDeleteAndFree(t, admin, token, png256, jpg)
}

func assertBuiltinProfilePictures(t *testing.T, token string) string {
	t.Helper()

	// A profile accepts built-ins, and its public URL points to an image.
	initProf := decodeProfile(t, get(t, pathProfile, token).body)
	wantInitPicture := target.apiOrigin + "/picture/monogram?text=AD&theme=vermilion"
	if initProf.Name != "Admin" || initProf.Email != testEmail || initProf.Picture != wantInitPicture {
		t.Fatalf("initial profile = %+v, want picture %q", initProf, wantInitPicture)
	}

	patched := patch(t, pathProfile, []byte(`{"name":"Ada","picture":"sprite:courier"}`), token)
	patched.expect(t, "patch sprite", http.StatusOK, "")

	spriteURL := target.apiOrigin + "/picture/sprite?variant=courier"
	if p := decodeProfile(t, patched.body); p.Name != "Ada" || p.Picture != spriteURL {
		t.Fatalf("patched = %+v", p)
	}

	assertSpriteImageRedirect(t)
	assertMonogramImage(t)

	return spriteURL
}

func assertSpriteImageRedirect(t *testing.T) {
	t.Helper()

	redirect := sendRaw(t, request{method: http.MethodGet, path: "/picture/sprite?variant=courier", keepRedirect: true})
	if redirect.status != http.StatusFound ||
		redirect.header.Get("Location") != target.origin+"/soots/sumi/courier-160.webp" {
		t.Fatalf("sprite response = %d %q, want a redirect to the public image", redirect.status,
			redirect.header.Get("Location"))
	}
}

func assertMonogramImage(t *testing.T) {
	t.Helper()

	monogram := sendRaw(t, request{method: http.MethodGet, path: "/picture/monogram?theme=plum&text=AK"})
	if monogram.status != http.StatusOK || monogram.header.Get("Content-Type") != "image/svg+xml" ||
		!strings.Contains(monogram.body, ">AK</text>") {
		t.Fatalf("monogram response = %d %q %q", monogram.status, monogram.header.Get("Content-Type"), monogram.body)
	}
}

// assertAttachDeleteAndFree names a picture from the profile, shows that it then cannot be deleted, and that clearing
// the profile frees it.
func assertAttachDeleteAndFree(t *testing.T, admin passkey, token string, png256, jpg picView) {
	t.Helper()

	pngPath256 := picturePathFromURL(t, png256.URL)

	// Name one: the profile shows its url, and the library says it is in use.
	attached := patch(t, pathProfile, []byte(`{"picture":"`+png256.Descriptor+`"}`), token)
	attached.expect(t, "attach", http.StatusOK, "")

	if got := decodeProfile(t, attached.body).Picture; got != png256.URL {
		t.Fatalf("profile picture = %q, want %q", got, png256.URL)
	}

	const held = "SELECT ifnull(picture_id, '') || '|' || picture FROM users WHERE id = ?"

	if got := scalar(t, held, admin.userID); got != png256.ID+"|" {
		t.Errorf("stored picture = %q, want the id %q and no built-in descriptor (never the token)", got, png256.ID)
	}

	// An attached picture cannot be deleted; an unused one can, and its objects go.
	del(t, pathPictures+"/"+png256.ID, token).expect(t, "delete in use", http.StatusConflict, "picture_in_use")
	_ = assertPictureServed(t, pngPath256)

	del(t, pathPictures+"/"+jpg.ID, token).expect(t, "delete unused", http.StatusOK, "")
	get(t, picturePathFromURL(t, jpg.URL), "").expect(t, "deleted objects", http.StatusNotFound, "picture_not_found")
	get(t, pathPictures+"/"+jpg.ID, token).expect(t, "deleted row", http.StatusNotFound, "picture_not_found")

	// Clearing the profile frees the picture, which stays in the library for the next choice.
	patch(t, pathProfile, []byte(`{"picture":null}`), token).expect(t, "clear", http.StatusOK, "")
	_ = assertPictureServed(t, pngPath256)

	one := get(t, pathPictures+"/"+png256.ID, token)
	one.expect(t, "read one", http.StatusOK, "")

	if !strings.Contains(one.body, `"inUse":0`) {
		t.Errorf("after clearing: %s, want it unused", one.body)
	}

	del(t, pathPictures+"/"+png256.ID, token).expect(t, "delete freed", http.StatusOK, "")
	get(t, pngPath256, "").expect(t, "freed objects gone", http.StatusNotFound, "picture_not_found")
}

//nolint:paralleltest // shares one database
func TestPictureUploadRejections(t *testing.T) {
	token := login(t, newAdmin(t))

	// What the bytes are is the Images service's to say: the Worker refuses
	// only by size and claimed type, and otherwise by the code the service gives.
	cases := []struct {
		name   string
		ct     string
		body   []byte
		status int
	}{
		{"svg", "image/svg+xml", []byte("<svg></svg>"), http.StatusUnsupportedMediaType},
		{"wrong content type", "application/json", []byte("{}"), http.StatusUnsupportedMediaType},
		{"gif", "image/gif", []byte("GIF89a"), http.StatusUnsupportedMediaType},
		{"empty", "image/png", nil, http.StatusBadRequest},
		// The simulator reports bytes it cannot decode as 9523, the service's
		// generic failure, where the real service says 9412 (not an image). 9523 is
		// also what a real outage looks like, so it is not taken as the client's
		// fault: this is a 503 here and a 400 against the real service.
		{"bad png bytes", "image/png", []byte("not-a-png"), http.StatusServiceUnavailable},
		{"png bytes claimed as jpeg", "image/jpeg", makeE2EPNG(t, 32, 32), http.StatusBadRequest},
		{"too small", "image/png", makeE2EPNG(t, 8, 8), http.StatusBadRequest},
		{"too thin", "image/png", makeE2EPNG(t, 16, 128), http.StatusBadRequest},
		{"oversized", "image/png", bytes.Repeat([]byte{1}, (1<<20)+1), http.StatusRequestEntityTooLarge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			postImageReq(t, pathPictures, tc.body, tc.ct, token).expect(t, tc.name, tc.status, "")
		})
	}

	// A refusal leaves nothing in the library for the picker to show.
	if got := len(listPictures(t, token).Pictures); got != 0 {
		t.Errorf("refused uploads left %d pictures in the library", got)
	}
}

// TestPictureLibraryIsThePersonsOwn: another account can neither see, name nor delete a picture, whatever it learned
// of it. The routes are for the person's own session or key, never an agent's.
//
//nolint:paralleltest // shares one database
func TestPictureLibraryIsThePersonsOwn(t *testing.T) {
	owner := newAdmin(t)
	token := login(t, owner)
	pic := uploadPicture(t, makeE2EPNG(t, 64, 64), "image/png", token)

	orgID := scalar(t, "SELECT org_id FROM users WHERE id = ?", owner.userID)
	otherID := idN("0f60", 1)
	seedUserIn(t, otherID, roleMember, orgID)
	other := seedSession(t, idN("0f61", 1), otherID)

	get(t, pathPictures+"/"+pic.ID, other).expect(t, "read", http.StatusNotFound, "picture_not_found")
	del(t, pathPictures+"/"+pic.ID, other).expect(t, "delete", http.StatusNotFound, "picture_not_found")
	patch(t, pathProfile, []byte(`{"picture":"`+pic.Descriptor+`"}`), other).
		expect(t, "attach to a profile", http.StatusNotFound, "picture_not_found")

	if got := len(listPictures(t, other).Pictures); got != 0 {
		t.Errorf("another account lists %d pictures, want none", got)
	}

	// The public url is a capability for the bytes only: it names no picture of the library.
	patch(t, pathProfile, []byte(`{"picture":"picture:`+picturePathToken(t, pic.URL)+`"}`), other).
		expect(t, "a token for an id", http.StatusBadRequest, "invalid_picture")

	if got := scalar(t, "SELECT ifnull(picture_id, '') || '|' || picture FROM users WHERE id = ?", otherID); got != "|" {
		t.Errorf("a refused attach left picture %q", got)
	}

	get(t, pathPictures, "").expect(t, "no credential", http.StatusUnauthorized, "")
}

func picturePathToken(t *testing.T, url string) string {
	t.Helper()

	return strings.Split(picturePathFromURL(t, url), "/")[2]
}

//nolint:paralleltest // shares one database
func TestPictureLibraryLimit(t *testing.T) {
	token := login(t, newAdmin(t))

	body := makeE2EPNG(t, 32, 32)
	for range 50 {
		_ = uploadPicture(t, body, "image/png", token)
	}

	postImageReq(t, pathPictures, body, "image/png", token).
		expect(t, "the 51st", http.StatusConflict, "picture_limit_reached")

	if got := scalar(t, "SELECT count(*) FROM pictures"); got != "50" {
		t.Errorf("library holds %s pictures, want 50", got)
	}

	assertEveryPictureListsOnce(t, token, 50)
}

// assertEveryPictureListsOnce pages through the library and checks that each of its pictures is on exactly one page.
func assertEveryPictureListsOnce(t *testing.T, token string, want int) {
	t.Helper()

	first := listPictures(t, token)
	if first.Next == "" || len(first.Pictures) >= want {
		t.Fatalf("first page holds %d pictures with next %q, want a partial page", len(first.Pictures), first.Next)
	}

	seen := map[string]bool{}
	for _, p := range first.Pictures {
		seen[p.ID] = true
	}

	for next := first.Next; next != ""; {
		page := get(t, pathPictures+"?cursor="+next, token)
		page.expect(t, "next page", http.StatusOK, "")

		var list picList

		err := json.Unmarshal([]byte(page.body), &list)
		if err != nil {
			t.Fatal(err)
		}

		for _, p := range list.Pictures {
			if seen[p.ID] {
				t.Fatalf("picture %s is on two pages", p.ID)
			}

			seen[p.ID] = true
		}

		next = list.Next
	}

	if len(seen) != want {
		t.Errorf("the pages hold %d pictures in all, want %d", len(seen), want)
	}
}

//nolint:paralleltest // shares one database
func TestPictureDiscoveryAndAgentAttach(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	patch(t, pathProfile, []byte(`{"name":"Ada Lovelace"}`), token).
		expect(t, "set admin display name", http.StatusOK, "")

	pic := uploadPicture(t, makeE2EPNG(t, 32, 32), "image/png", token)
	patch(t, pathProfile, []byte(`{"picture":"`+pic.Descriptor+`"}`), token).
		expect(t, "attach", http.StatusOK, "")

	wantURL := pic.URL

	// Discovery on /api/user/me and /api/user/{id}.
	if got := usrOne(t, token, admin.userID).Picture; got != wantURL {
		t.Errorf("/api/user/{id} picture = %q, want %q", got, wantURL)
	}

	me := decodeProfile(t, get(t, "/api/user/me", token).body)
	if me.Picture != wantURL {
		t.Errorf("/api/user/me picture = %q, want %q", me.Picture, wantURL)
	}

	// Discovery on /api/org/{id}/directory and /api/org/{id}/member.
	orgID := scalar(t, "SELECT org_id FROM users WHERE id = ?", admin.userID)
	colleagueID := idN("0f50", 1)
	seedUserIn(t, colleagueID, roleMember, orgID)
	colleagueToken := seedSession(t, idN("0f51", 1), colleagueID)

	dir := post(t, orgItem(orgID)+"/directory", []byte(`{"memberId":"`+admin.userID+`"}`), colleagueToken)
	dir.expect(t, "directory", http.StatusOK, "")

	if !strings.Contains(dir.body, wantURL) {
		t.Errorf("directory = %s, want %q", dir.body, wantURL)
	}

	members := get(t, orgItem(orgID)+"/member", token)
	members.expect(t, "list members", http.StatusOK, "")

	if !strings.Contains(members.body, wantURL) {
		t.Errorf("members = %s, want %q", members.body, wantURL)
	}

	// Discovery on OIDC /oauth/userinfo.
	userInfo := get(t, pathUserInfo, token)
	userInfo.expect(t, "userinfo", http.StatusOK, "")

	if !strings.Contains(userInfo.body, wantURL) {
		t.Errorf("userinfo = %s, want %q", userInfo.body, wantURL)
	}

	assertAgentAttachesAndSandboxLeavesLibrary(t, token, pic)
}

// assertAgentAttachesAndSandboxLeavesLibrary: an agent is created with a library picture, or given one later; a
// picture is shared by the profile and the agents; and deleting an agent's sandbox leaves the library whole.
func assertAgentAttachesAndSandboxLeavesLibrary(t *testing.T, token string, pic picView) {
	t.Helper()

	sbRes := post(t, pathOrg, []byte(`{"name":"pic-sb"}`), token)
	sbRes.expect(t, "create sandbox", http.StatusCreated, "")

	sbID := agDecode[struct {
		ID string `json:"id"`
	}](t, sbRes).ID

	agRes := post(t, pathAgent,
		[]byte(`{"name":"pic-bot","sandboxId":"`+sbID+`","picture":"`+pic.Descriptor+`"}`), token)
	agRes.expect(t, "create agent with a library picture", http.StatusCreated, "")

	agent := agDecode[struct {
		Agent struct {
			ID      string `json:"id"`
			Picture string `json:"picture"`
		} `json:"agent"`
	}](t, agRes).Agent

	if agent.Picture != pic.URL {
		t.Errorf("created agent picture = %q, want %q", agent.Picture, pic.URL)
	}

	if got := agShownPicture(t, get(t, agItem(agent.ID), token)); got != pic.URL {
		t.Errorf("GET agent picture = %q, want %q", got, pic.URL)
	}

	// One picture is shown by the profile and the agent: the library counts both.
	if got := decodeLibraryPicture(t, token, pic.ID).InUse; got != 2 {
		t.Errorf("in use = %d, want 2", got)
	}

	// The old routes are gone.
	send(t, request{method: http.MethodPut, path: agItem(agent.ID) + "/picture", body: makeE2EPNG(t, 32, 32),
		token: token, headers: map[string]string{"Content-Type": "image/png"}}).
		expect(t, "the old agent picture route", http.StatusNotFound, "")

	// A picture the owner does not hold, or that does not exist, cannot be named.
	patch(t, agItem(agent.ID), []byte(`{"picture":"picture:`+idN("0f70", 1)+`"}`), token).
		expect(t, "an unknown picture", http.StatusNotFound, "picture_not_found")

	// Deleting the sandbox deletes the agent and frees its hold; the library keeps the picture for the next agent.
	del(t, orgItem(sbID), token).expect(t, "delete sandbox", http.StatusOK, "")
	_ = assertPictureServed(t, picturePathFromURL(t, pic.URL))

	if got := decodeLibraryPicture(t, token, pic.ID).InUse; got != 1 {
		t.Errorf("after the sandbox is gone, in use = %d, want 1 (the profile)", got)
	}
}

func decodeLibraryPicture(t *testing.T, token, id string) picView {
	t.Helper()

	got := get(t, pathPictures+"/"+id, token)
	got.expect(t, "read a picture", http.StatusOK, "")

	var view picView

	err := json.Unmarshal([]byte(got.body), &view)
	if err != nil {
		t.Fatalf("decode picture: %v\n%s", err, got.body)
	}

	return view
}
