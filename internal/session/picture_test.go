package session_test

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPictureRoutes(t *testing.T) {
	t.Parallel()
	const path = "/api/profile/picture"
	const prefix = "/api/pictures/"
	r := newRig(t)
	var file bytes.Buffer
	err := png.Encode(&file, image.NewGray(image.Rect(0, 0, 128, 128)))
	if err != nil {
		t.Fatal(err)
	}
	body := `{"expectedUserId":"` + userID + `","png":"` + base64.StdEncoding.EncodeToString(file.Bytes()) + `"}`
	cookie, _ := r.activeSession(userID, roleMember, r.authNow.Add(time.Hour))
	req := request{method: http.MethodPost, target: path, body: body, cookies: []*http.Cookie{cookie}}
	expect := func(req request, status int) {
		t.Helper()
		got := r.serve(req)
		if got.Code != status {
			t.Fatalf("%s %s = %d (%s), want %d", req.method, req.target, got.Code, got.Body, status)
		}
	}
	expect(req, http.StatusServiceUnavailable)
	r.env = map[string]string{"API_ORIGIN": "https://auth.example.org", "UI_ORIGIN": "https://example.org",
		"AUTH_HMAC_SECRET": strings.Repeat("a", 43)}
	r.store.err = errPlain
	expect(req, http.StatusInternalServerError)
	r.store.err = nil
	r.store.pictureDenied = true
	expect(req, http.StatusUnauthorized)
	r.store.pictureDenied = false
	expect(req, http.StatusOK)
	picturePath := strings.TrimPrefix(r.store.pictureURL, "https://auth.example.org")
	if !strings.HasPrefix(picturePath, prefix) || strings.Contains(picturePath, userID) {
		t.Fatal("missing picture URL")
	}
	expect(request{target: picturePath, method: http.MethodGet}, http.StatusOK)
	req.body = `{"expectedUserId":"` + userID + `","png":"bad"}`
	expect(req, http.StatusBadRequest)
	req.method = http.MethodDelete
	req.body = `{"expectedUserId":"` + userID + `"}`
	r.store.pictureDenied = true
	expect(req, http.StatusUnauthorized)
	r.store.pictureDenied = false
	expect(req, http.StatusNoContent)
	expect(request{target: picturePath, method: http.MethodGet}, http.StatusNotFound)
}

func TestPictureAccessAndAccountChanges(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	const path = "/api/profile/picture"
	cookie, _ := r.activeSession(userID, roleMember, r.authNow.Add(time.Hour))
	body := `{"expectedUserId":"` + userID + `"}`
	expect := func(req request, status int) {
		t.Helper()
		got := r.serve(req)
		if got.Code != status {
			t.Fatalf("got %d %s; want %d", got.Code, got.Body, status)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		checkAccount := request{method: method, target: path, cookies: []*http.Cookie{cookie}, body: `{}`}
		expect(checkAccount, http.StatusBadRequest)
		checkAccount.body = `{"expectedUserId":"` + otherUserID + `"}`
		expect(checkAccount, http.StatusConflict)
		key, _ := r.liveKey(roleAdmin, "", r.authNow.Add(time.Hour))
		expect(request{method: method, target: path, body: body, authorization: []string{bearer(key)}}, http.StatusForbidden)
		expect(request{method: method, target: path, body: body}, http.StatusUnauthorized)
	}
}
