//nolint:goconst // table-driven tests repeat small literals across cases
package agents_test

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	testPicToken = "0123456789abcdef0123456789abcdef"
	jsonNull     = "null"
)

func makeAgentTestPNG(t *testing.T) []byte {
	t.Helper()

	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 10, G: 20, B: 30, A: 255})

	var buf bytes.Buffer

	err := png.Encode(&buf, img)
	if err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func TestCreateWithPicture(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, body, want string
	}{
		{"absent", `{"name":"a"}`, ""},
		{"null", `{"name":"a","picture":null}`, ""},
		{"sprite", `{"name":"a","picture":"sprite:courier"}`, "sprite:courier"},
		{"monogram", `{"name":"a","picture":"monogram:cobalt:AK"}`, "monogram:cobalt:AK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, tc.body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}

			if got := created(t, rec.Body.Bytes()).Agent.Picture; got != tc.want {
				t.Errorf("created picture = %q, want %q", got, tc.want)
			}

			read := rg.as(rg.signIn(userA, roleMember), http.MethodGet, itemPrefix+newAgentID, "")
			if got := agentFrom(t, read).Picture; got != tc.want {
				t.Errorf("read picture = %q, want %q", got, tc.want)
			}
		})
	}

	for _, bad := range []string{`{"name":"a","picture":""}`, `{"name":"a","picture":"upload:abc"}`} {
		rg := newRig(t)
		rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, bad)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("create %s status = %d, want 400", bad, rec.Code)
		}
	}
}

func TestPatchWithPicture(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(userA, roleMember)
	row := stored(agentA1, "a", 1_700_000_000, nil)
	row.Picture = media.UploadPrefix + testPicToken
	rg.seed(userA, row)
	rg.blobs.items[media.ObjectKey(testPicToken, 64)] = media.Object{Body: []byte("s")}
	rg.blobs.items[media.ObjectKey(testPicToken, 256)] = media.Object{Body: []byte("l")}

	rec := rg.as(cookie, http.MethodPatch, itemPrefix+agentA1, `{"picture":"sprite:cat"}`)
	if rec.Code != http.StatusOK || agentFrom(t, rec).Picture != "sprite:cat" || len(rg.blobs.deleted) != 2 {
		t.Fatalf("patch sprite: code=%d deleted=%v", rec.Code, rg.blobs.deleted)
	}

	rec = rg.as(cookie, http.MethodPatch, itemPrefix+agentA1, `{"picture":null}`)
	if rec.Code != http.StatusOK || agentFrom(t, rec).Picture != "" {
		t.Fatalf("patch null: code=%d pic=%q", rec.Code, agentFrom(t, rec).Picture)
	}

	rec = rg.as(cookie, http.MethodPatch, itemPrefix+agentA1, `{"picture":"upload:abc"}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("patch upload prefix status = %d, want 400", rec.Code)
	}
}

func (r *rig) putImage(cookie *http.Cookie, target string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(r.t.Context(), http.MethodPut, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "image/png")

	req.AddCookie(cookie)

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)

	return rec
}

func TestPutAgentPicture(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(userA, roleMember)
	row := stored(agentA1, "a", 1_700_000_000, nil)
	row.Picture = media.UploadPrefix + testPicToken
	rg.seed(userA, row)
	pngBytes := makeAgentTestPNG(t)

	rec := rg.putImage(cookie, itemPrefix+agentA1+"/picture", pngBytes)
	if rec.Code != http.StatusOK || !strings.Contains(agentFrom(t, rec).Picture, "/picture/") ||
		len(rg.blobs.deleted) != 2 {
		t.Fatalf("put picture: code=%d body=%s deleted=%v", rec.Code, rec.Body.String(), rg.blobs.deleted)
	}

	rec = rg.putImage(cookie, itemPrefix+agentA1+"/picture", []byte("bad"))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad image status = %d, want 400", rec.Code)
	}

	rg.blobs.deleted = nil
	rec = rg.putImage(cookie, itemPrefix+agentB1+"/picture", pngBytes)
	if rec.Code != http.StatusNotFound || len(rg.blobs.deleted) != 2 {
		t.Errorf("missing agent put: code=%d deleted=%v", rec.Code, rg.blobs.deleted)
	}

	revoked := stored(agentB1, "rev", 1_700_000_000, new(int64(1_700_000_050)))
	rg.seed(userA, revoked)
	rg.blobs.deleted = nil
	rec = rg.putImage(cookie, itemPrefix+agentB1+"/picture", pngBytes)
	if rec.Code != http.StatusConflict || len(rg.blobs.deleted) != 2 {
		t.Errorf("revoked put: code=%d deleted=%v", rec.Code, rg.blobs.deleted)
	}
}

// TestAgentPictureStoreDown pins that a store failure on either picture route is
// answered as one, and that an upload which was stored first is taken back.
func TestAgentPictureStoreDown(t *testing.T) {
	t.Parallel()

	down := apierr.New(apierr.Unavailable, "db_down", "down")
	target := itemPrefix + agentA1 + "/picture"

	tests := []struct {
		name string
		do   func(rg *rig, cookie *http.Cookie) *httptest.ResponseRecorder
		// wantDeleted is how many objects must have been deleted: the two the failed upload stored, or none for a
		// clear, which deletes only after the write succeeds.
		wantDeleted int
	}{
		{
			"put", func(rg *rig, cookie *http.Cookie) *httptest.ResponseRecorder {
				return rg.putImage(cookie, target, makeAgentTestPNG(t))
			}, len(media.Sizes()),
		},
		{
			"delete", func(rg *rig, cookie *http.Cookie) *httptest.ResponseRecorder {
				return rg.as(cookie, http.MethodDelete, target, "")
			}, 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			cookie := rg.signIn(userA, roleMember)
			row := stored(agentA1, "a", 1_700_000_000, nil)
			row.Picture = media.UploadPrefix + testPicToken
			rg.seed(userA, row)
			rg.store.failures[methodPicture] = down

			rec := tt.do(rg, cookie)
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("status = %d, want 503: %s", rec.Code, rec.Body.String())
			}

			if len(rg.blobs.deleted) != tt.wantDeleted {
				t.Errorf("deleted = %v, want %d objects", rg.blobs.deleted, tt.wantDeleted)
			}

			if len(rg.blobs.items) != 0 {
				t.Errorf("%d objects left stored: a failed write must leave none", len(rg.blobs.items))
			}

			if got := rg.store.rows[0].agent.Picture; got != media.UploadPrefix+testPicToken {
				t.Errorf("picture = %q, want the existing one untouched", got)
			}
		})
	}
}

func TestDeleteAgentPicture(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(userA, roleMember)
	row := stored(agentA1, "a", 1_700_000_000, nil)
	row.Picture = media.UploadPrefix + testPicToken
	rg.seed(userA, row)

	rec := rg.as(cookie, http.MethodDelete, itemPrefix+agentA1+"/picture", "")
	if rec.Code != http.StatusOK || agentFrom(t, rec).Picture != "" || len(rg.blobs.deleted) != 2 {
		t.Errorf("delete picture: code=%d deleted=%v", rec.Code, rg.blobs.deleted)
	}

	rec = rg.as(cookie, http.MethodDelete, itemPrefix+agentB1+"/picture", "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("delete missing status = %d, want 404", rec.Code)
	}

	revoked := stored(agentB1, "rev", 1_700_000_000, new(int64(1_700_000_050)))
	rg.seed(userA, revoked)
	rec = rg.as(cookie, http.MethodDelete, itemPrefix+agentB1+"/picture", "")
	if rec.Code != http.StatusConflict {
		t.Errorf("revoked delete status = %d, want 409", rec.Code)
	}
}

func TestAgentBadConfig(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(userA, roleMember)
	rg.seed(userA, stored(agentA1, "a", 1_700_000_000, nil))
	rg.env[config.VarAPIOrigin] = "not-a-url"

	for _, tc := range []struct {
		method, target, body string
	}{
		{http.MethodGet, collection, ""},
		{http.MethodGet, itemPrefix + agentA1, ""},
		{http.MethodPatch, itemPrefix + agentA1, `{"name":"b"}`},
		{http.MethodDelete, itemPrefix + agentA1 + "/picture", ""},
		{http.MethodDelete, itemPrefix + agentA1, ""},
	} {
		if r := rg.as(cookie, tc.method, tc.target, tc.body); r.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s bad config = %d, want 503", tc.method, tc.target, r.Code)
		}
	}

	if r := rg.putImage(cookie, itemPrefix+agentA1+"/picture", makeAgentTestPNG(t)); r.Code != 503 {
		t.Errorf("put bad config = %d, want 503", r.Code)
	}

	_ = store.EventAgentPictureUpdate
	_ = input.PatchAbsent
}
