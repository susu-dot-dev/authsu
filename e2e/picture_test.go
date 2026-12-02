//go:build e2e

package e2e_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"strings"
	"testing"
)

const profilePicturePath = "/api/profile/picture"

// uploadPicture exercises the browser contract and returns the URL collaborators can read.
func uploadPicture(t *testing.T, userID, token string) string {
	t.Helper()
	var file bytes.Buffer
	thumbnail := image.NewGray(image.Rect(0, 0, 128, 128))
	thumbnail.SetGray(0, 0, color.Gray{Y: 1})
	err := png.Encode(&file, thumbnail)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"expectedUserId":"` + userID + `","png":"` + base64.StdEncoding.EncodeToString(file.Bytes()) + `"}`)
	got := post(t, profilePicturePath, body, token)
	got.expect(t, "upload", http.StatusOK, "")
	var out struct {
		Picture string `json:"picture"`
	}
	err = json.Unmarshal([]byte(got.body), &out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.Picture, target.apiOrigin+"/api/pictures/") {
		t.Fatalf("unexpected URL %q", out.Picture)
	}
	return out.Picture
}

//nolint:paralleltest // shares one Worker and database
func TestProfilePictureLifecycle(t *testing.T) {
	pk := newAdmin(t)
	session := login(t, pk)
	first := uploadPicture(t, pk.userID, session)
	latest := uploadPicture(t, pk.userID, session)
	if first == latest {
		t.Fatal("replacement did not change the URL")
	}
	oldPath := strings.TrimPrefix(first, target.apiOrigin)
	get(t, oldPath, "").expect(t, "replaced URL", http.StatusNotFound, "picture_not_found")
	get(t, "/api/pictures/"+pk.userID, "").expect(t, "user ID lookup", http.StatusNotFound, "picture_not_found")
	path := strings.TrimPrefix(latest, target.apiOrigin)
	got := get(t, path, "")
	got.expect(t, "public thumbnail", http.StatusOK, "")
	img, err := png.Decode(strings.NewReader(got.body))
	if err != nil || got.header.Get("Content-Type") != "image/png" ||
		color.GrayModel.Convert(img.At(0, 0)) != (color.Gray{Y: 1}) {
		t.Fatalf("image = %v, %v", got.header, err)
	}
	if !strings.Contains(get(t, pathUserInfo, session).body, latest) {
		t.Error("UserInfo is missing the latest picture")
	}
	remove := request{method: http.MethodDelete, path: profilePicturePath, token: session,
		body: []byte(`{"expectedUserId":"` + pk.userID + `"}`)}
	// An open picker for a different signed-in account cannot replace or remove this thumbnail.
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		mismatch := request{method: method, path: profilePicturePath, token: session,
			body: []byte(`{"expectedUserId":"` + idMissing + `"}`)}
		send(t, mismatch).expect(t, "switched account", http.StatusConflict, "account_changed")
	}
	get(t, path, "").expect(t, "retained picture", http.StatusOK, "")
	send(t, remove).expect(t, "remove", http.StatusNoContent, "")
	send(t, remove).expect(t, "remove again", http.StatusNoContent, "")
	get(t, path, "").expect(t, "removed image", http.StatusNotFound, "picture_not_found")
	if strings.Contains(get(t, pathUserInfo, session).body, `"picture":`) {
		t.Error("UserInfo returned the removed picture")
	}
}
