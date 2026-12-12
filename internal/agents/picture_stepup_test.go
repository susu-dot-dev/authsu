package agents_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/media"
)

const (
	pictureSuffix = "/picture"
	pictureTarget = itemPrefix + agentA1 + pictureSuffix
	agentKind     = "agent"
)

// putImageAs sends an image as a session, a key or a token would, with the image media type.
func (r *rig) putImageAs(req request, image []byte) *httptest.ResponseRecorder {
	r.t.Helper()

	httpReq := httptest.NewRequestWithContext(r.t.Context(), req.method, req.target, bytes.NewReader(image))
	httpReq.Header.Set("Content-Type", "image/png")

	for _, cookie := range req.cookies {
		httpReq.AddCookie(cookie)
	}

	if req.authorization != "" {
		httpReq.Header.Set("Authorization", req.authorization)
	}

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, httpReq)

	return rec
}

// TestEveryPictureWriteNeedsTheOwnersApproval: a picture is shown to the owner and to whoever the agent is shown to,
// so setting or clearing it is a write like any other of the agent: without an approval, whoever asks stores one at the
// user level over the one agent, and nothing is written, processed or stored.
func TestEveryPictureWriteNeedsTheOwnersApproval(t *testing.T) {
	t.Parallel()

	routes := []gatedAgentRoute{
		{name: "upload", method: http.MethodPut, target: pictureTarget, kind: agentKind, id: agentA1},
		{name: "clear", method: http.MethodDelete, target: pictureTarget, kind: agentKind, id: agentA1},
	}

	image := makeAgentTestPNG(t)

	for _, route := range routes {
		for _, who := range presenters() {
			t.Run(route.name+"/"+who.name, func(t *testing.T) {
				t.Parallel()

				rg := sandboxRig(t)
				rg.seed(userA, stored(agentA1, "alpha", 1, nil))
				rg.approvals.none()

				req := who.sign(rg)
				req.method, req.target = route.method, route.target

				var rec *httptest.ResponseRecorder
				if route.method == http.MethodPut {
					rec = rg.putImageAs(req, image)
				} else {
					rec = rg.serve(req)
				}

				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
					t.Fatalf("response = %d %.200s, want 403 approval_needed", rec.Code, rec.Body)
				}

				if rg.writes() != 0 {
					t.Errorf("a request without an approval wrote %d times", rg.writes())
				}

				if len(rg.blobs.items) != 0 || len(rg.blobs.deleted) != 0 {
					t.Errorf("a request without an approval touched storage: %v, deleted %v", rg.blobs.items, rg.blobs.deleted)
				}

				wantAsked(t, rg, route)
			})
		}
	}
}

// TestAnApprovalCoversExactlyThePictureAsked: an approval to upload one image is not one to upload another, to clear
// the picture, or to change another agent's.
func TestAnApprovalCoversExactlyThePictureAsked(t *testing.T) {
	t.Parallel()

	hash := func(method, agent string, image []byte) string {
		rg := newRig(t)
		rg.seed(userA, stored(agentA1, "alpha", 1, nil), stored(agentA2, "beta", 2, nil))
		rg.approvals.none()

		req := request{
			method: method, target: itemPrefix + agent + pictureSuffix,
			cookies: []*http.Cookie{rg.signIn(userA, roleMember)},
		}

		if method == http.MethodPut {
			rg.putImageAs(req, image)
		} else {
			rg.serve(req)
		}

		if len(rg.approvals.matched) != 1 {
			t.Fatalf("matched = %d approvals, want one", len(rg.approvals.matched))
		}

		return string(rg.approvals.matched[0])
	}

	one, another := makeAgentTestPNG(t), append(makeAgentTestPNG(t), 0)
	base := hash(http.MethodPut, agentA1, one)

	rows := []struct {
		name string
		got  string
		same bool
	}{
		{"the same image for the same agent", hash(http.MethodPut, agentA1, one), true},
		{"another image", hash(http.MethodPut, agentA1, another), false},
		{"another agent", hash(http.MethodPut, agentA2, one), false},
		{"clearing instead", hash(http.MethodDelete, agentA1, nil), false},
	}

	for _, row := range rows {
		if (row.got == base) != row.same {
			t.Errorf("%s: hash equals the upload's = %t, want %t", row.name, row.got == base, row.same)
		}
	}
}

// TestAnApprovedPictureWriteTakesEffect: with the approval used up, the write is the same as before it was gated.
func TestAnApprovedPictureWriteTakesEffect(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(userA, roleMember)
	row := stored(agentA1, "a", 1_700_000_000, nil)
	row.Picture = media.UploadPrefix + testPicToken
	rg.seed(userA, row)

	rec := rg.as(cookie, http.MethodDelete, itemPrefix+agentA1+pictureSuffix, "")
	if rec.Code != http.StatusOK || agentFrom(t, rec).Picture != "" || len(rg.blobs.deleted) != 2 {
		t.Fatalf("approved clear: code=%d deleted=%v", rec.Code, rg.blobs.deleted)
	}

	if rg.writes() != 1 {
		t.Errorf("writes = %d, want 1", rg.writes())
	}
}
