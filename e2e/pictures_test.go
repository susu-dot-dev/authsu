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
	pathProfile        = "/api/profile"
	pathProfilePicture = "/api/profile/picture"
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

func putImageReq(t *testing.T, path string, body []byte, contentType, token string) reply {
	t.Helper()

	return send(t, request{
		method:  http.MethodPut,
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

//nolint:paralleltest // shares one database
func TestProfileAndPictureLifecycle(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	// 1. GET/PATCH /api/profile with sprite and monogram.
	initProf := decodeProfile(t, get(t, pathProfile, token).body)
	if initProf.Name != "Admin" || initProf.Email != testEmail || initProf.Picture != "" {
		t.Fatalf("initial profile = %+v", initProf)
	}

	patched := patch(t, pathProfile, []byte(`{"name":"Ada","picture":"sprite:courier"}`), token)
	patched.expect(t, "patch sprite", http.StatusOK, "")

	if p := decodeProfile(t, patched.body); p.Name != "Ada" || p.Picture != "sprite:courier" {
		t.Fatalf("patched = %+v", p)
	}

	mono := patch(t, pathProfile, []byte(`{"picture":"monogram:cobalt:AK"}`), token)
	mono.expect(t, "patch monogram", http.StatusOK, "")

	if p := decodeProfile(t, mono.body); p.Picture != "monogram:cobalt:AK" {
		t.Fatalf("monogram = %+v", p)
	}

	// Empty patch and client-supplied upload: are refused.
	patch(t, pathProfile, []byte(`{}`), token).expect(t, "empty patch", http.StatusBadRequest, "")
	patch(t, pathProfile, []byte(`{"picture":"upload:0123456789abcdef0123456789abcdef"}`), token).
		expect(t, "client upload rejected", http.StatusBadRequest, "invalid_picture")

	// 2. Upload PNG, verify /256 and /64 WebP + headers.
	putPNG := putImageReq(t, pathProfilePicture, makeE2EPNG(t, 80, 60), "image/png", token)
	putPNG.expect(t, "put png", http.StatusOK, "")
	pngPath256 := picturePathFromURL(t, decodeProfile(t, putPNG.body).Picture)
	pngPath64 := strings.TrimSuffix(pngPath256, "/256") + "/64"
	webp256 := assertPictureServed(t, pngPath256)
	_ = assertPictureServed(t, pngPath64)

	// 3. Upload JPEG with EXIF -> replaces PNG and cleans up old R2 objects.
	putJPG := putImageReq(t, pathProfilePicture, makeE2EJPEGWithEXIF(t, 64, 96), "image/jpeg", token)
	putJPG.expect(t, "put jpeg", http.StatusOK, "")
	jpgPath256 := picturePathFromURL(t, decodeProfile(t, putJPG.body).Picture)
	_ = assertPictureServed(t, jpgPath256)
	get(t, pngPath256, "").expect(t, "old png 256 deleted", http.StatusNotFound, "picture_not_found")
	get(t, pngPath64, "").expect(t, "old png 64 deleted", http.StatusNotFound, "picture_not_found")

	// 4. Upload real WebP -> replaces JPEG.
	putWebP := putImageReq(t, pathProfilePicture, webp256, "image/webp", token)
	putWebP.expect(t, "put webp", http.StatusOK, "")
	webpPath256 := picturePathFromURL(t, decodeProfile(t, putWebP.body).Picture)
	_ = assertPictureServed(t, webpPath256)
	get(t, jpgPath256, "").expect(t, "old jpeg 256 deleted", http.StatusNotFound, "picture_not_found")

	// 5. DELETE /api/profile/picture clears and deletes R2 objects.
	del(t, pathProfilePicture, token).expect(t, "delete picture", http.StatusOK, "")
	if got := decodeProfile(t, get(t, pathProfile, token).body).Picture; got != "" {
		t.Errorf("after delete picture = %q, want empty", got)
	}

	get(t, webpPath256, "").expect(t, "deleted webp 256 gone", http.StatusNotFound, "picture_not_found")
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
			putImageReq(t, pathProfilePicture, tc.body, tc.ct, token).
				expect(t, tc.name, tc.status, "")
		})
	}
}

//nolint:paralleltest // shares one database
func TestPictureDiscoveryAndAgentSandboxCleanup(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	patch(t, pathProfile, []byte(`{"name":"Ada Lovelace"}`), token).
		expect(t, "set admin display name", http.StatusOK, "")

	putRes := putImageReq(t, pathProfilePicture, makeE2EPNG(t, 32, 32), "image/png", token)
	putRes.expect(t, "upload user picture", http.StatusOK, "")
	wantURL := decodeProfile(t, putRes.body).Picture

	// Discovery on /api/user/me and /api/user/{id}.
	if got := usrOne(t, token, admin.userID).Picture; got != wantURL {
		t.Errorf("/api/user/{id} picture = %q, want %q", got, wantURL)
	}

	me := decodeProfile(t, get(t, "/api/user/me", token).body)
	if me.Picture != wantURL {
		t.Errorf("/api/user/me picture = %q, want %q", me.Picture, wantURL)
	}

	// Discovery on /api/org/{id}/directory and /api/org/{id}/member.
	// Directory excludes the caller, so query as a second member in the same org.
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

	// Discovery on OIDC /oauth/userinfo and id_token.
	userInfo := get(t, pathUserInfo, token)
	userInfo.expect(t, "userinfo", http.StatusOK, "")
	if !strings.Contains(userInfo.body, wantURL) {
		t.Errorf("userinfo = %s, want %q", userInfo.body, wantURL)
	}

	// Agent picture upload, read, and sandbox delete cleanup.
	assertAgentAndSandboxPictures(t, token)
}

func assertAgentAndSandboxPictures(t *testing.T, token string) {
	t.Helper()

	sbRes := post(t, pathOrg, []byte(`{"name":"pic-sb"}`), token)
	sbRes.expect(t, "create sandbox", http.StatusCreated, "")
	sbID := agDecode[struct {
		ID string `json:"id"`
	}](t, sbRes).ID

	agRes := post(t, pathAgent, []byte(`{"name":"pic-bot","sandboxId":"`+sbID+`"}`), token)
	agRes.expect(t, "create agent", http.StatusCreated, "")
	agID := agDecode[struct {
		Agent struct {
			ID string `json:"id"`
		} `json:"agent"`
	}](t, agRes).Agent.ID

	agPut := putImageReq(t, agItem(agID)+"/picture", makeE2EPNG(t, 48, 48), "image/png", token)
	agPut.expect(t, "put agent picture", http.StatusOK, "")
	agURL := agShownPicture(t, agPut)
	agPath256 := picturePathFromURL(t, agURL)
	_ = assertPictureServed(t, agPath256)

	if got := agShownPicture(t, get(t, agItem(agID), token)); got != agURL {
		t.Errorf("GET agent picture = %q, want %q", got, agURL)
	}

	del(t, orgItem(sbID), token).expect(t, "delete sandbox", http.StatusOK, "")
	get(t, agPath256, "").expect(t, "sandbox delete cleaned up agent picture", http.StatusNotFound, "picture_not_found")
}
