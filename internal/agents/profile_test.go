//nolint:goconst // table-driven tests repeat small literals across cases
package agents_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/agents"
	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/input"
)

const (
	libPic1  = "01890000-0000-7000-8000-0000000000b1"
	libPic2  = "01890000-0000-7000-8000-0000000000b2"
	libTok1  = "0123456789abcdef0123456789abcdef"
	libTok2  = "fedcba9876543210fedcba9876543210"
	jsonNull = "null"
)

// libraryOf gives owner's library one picture: id and its token.
func (r *rig) libraryOf(owner string, pictures map[string]string) {
	if r.store.library == nil {
		r.store.library = map[string]map[string]string{}
	}

	r.store.library[owner] = pictures
}

func TestCreateWithPicture(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, body, want string
	}{
		{"absent", `{"name":"a"}`, ""},
		{"null", `{"name":"a","picture":null}`, ""},
		{
			"sprite", `{"name":"a","picture":"sprite:courier"}`,
			"https://auth.example.com/picture/sprite?variant=courier",
		},
		{
			"monogram", `{"name":"a","picture":"monogram:cobalt:AK"}`,
			"https://auth.example.com/picture/monogram?text=AK&theme=cobalt",
		},
		{
			"a library picture is shown as its url", `{"name":"a","picture":"picture:` + libPic1 + `"}`,
			"https://auth.example.com/picture/" + libTok1 + "/256",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.libraryOf(userA, map[string]string{libPic1: libTok1})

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
}

// TestCreateRefusesWhatItCannotShow: a picture is a descriptor the parser knows, and a library picture is one of the
// owner's own. Nothing is written, and no key is issued, for any other.
func TestCreateRefusesWhatItCannotShow(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, picture string
		status        int
		code          string
	}{
		{"an empty string", ``, http.StatusBadRequest, input.CodeInvalidPicture},
		{"the stored object's descriptor", `upload:` + libTok1, http.StatusBadRequest, input.CodeInvalidPicture},
		{"a token for an id", `picture:` + libTok1, http.StatusBadRequest, input.CodeInvalidPicture},
		{"another account's picture", `picture:` + libPic2, http.StatusNotFound, agents.CodePictureNotFound},
		{"an unknown picture", `picture:01890000-0000-7000-8000-0000000000ff`, http.StatusNotFound,
			agents.CodePictureNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.libraryOf(userA, map[string]string{libPic1: libTok1})
			rg.libraryOf(userB, map[string]string{libPic2: libTok2})

			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection,
				`{"name":"a","picture":"`+tc.picture+`"}`)
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.code) {
				t.Fatalf("status = %d, body = %s; want %d %s", rec.Code, rec.Body.String(), tc.status, tc.code)
			}

			if len(rg.store.rows) != 0 || len(rg.issueCalls) > 1 {
				t.Errorf("rows = %d, keys issued = %d; a refused create writes nothing", len(rg.store.rows), len(rg.issueCalls))
			}
		})
	}
}

func TestPatchWithPicture(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(userA, roleMember)
	rg.seed(userA, stored(agentA1, "a", 1_700_000_000, nil))
	rg.libraryOf(userA, map[string]string{libPic1: libTok1})
	rg.libraryOf(userB, map[string]string{libPic2: libTok2})

	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{"a library picture", `{"picture":"picture:` + libPic1 + `"}`, "https://auth.example.com/picture/" + libTok1 + "/256",
			http.StatusOK},
		{
			"a sprite replaces it", `{"picture":"sprite:sari"}`,
			"https://auth.example.com/picture/sprite?variant=sari", http.StatusOK,
		},
		{"null clears it", `{"picture":` + jsonNull + `}`, "", http.StatusOK},
		{"another account's picture", `{"picture":"picture:` + libPic2 + `"}`, "", http.StatusNotFound},
		{"the stored object's descriptor", `{"picture":"upload:` + libTok1 + `"}`, "", http.StatusBadRequest},
	} {
		rec := rg.as(cookie, http.MethodPatch, itemPrefix+agentA1, tc.body)
		if rec.Code != tc.status {
			t.Fatalf("%s: status = %d, body = %s", tc.name, rec.Code, rec.Body.String())
		}

		if tc.status == http.StatusOK && agentFrom(t, rec).Picture != tc.want {
			t.Errorf("%s: picture = %q, want %q", tc.name, agentFrom(t, rec).Picture, tc.want)
		}
	}

	if got := rg.store.rows[0].agent.Picture; got != "" {
		t.Errorf("stored picture = %q after refused attaches and a clear, want none", got)
	}
}

// TestPatchOfARevokedAgentKeepsItsPicture: a revoked agent is final, picture included.
func TestPatchOfARevokedAgentKeepsItsPicture(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, "gone", 1_700_000_000, new(int64(1_700_000_050))))
	rg.libraryOf(userA, map[string]string{libPic1: libTok1})

	rec := rg.as(rg.signIn(userA, roleMember), http.MethodPatch, itemPrefix+agentA1, `{"picture":"picture:`+libPic1+`"}`)
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409: %s", rec.Code, rec.Body.String())
	}
}

func TestPatchWithPictureStoreFailure(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, "a", 1_700_000_000, nil))
	rg.store.failures[methodPatch] = apierr.New(apierr.Unavailable, "db_down", "down")

	rec := rg.as(rg.signIn(userA, roleMember), http.MethodPatch, itemPrefix+agentA1, `{"picture":"sprite:courier"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503: %s", rec.Code, rec.Body.String())
	}
}

// TestThePictureRoutesAreGone: an agent's picture is set by naming a library picture in a create or a patch, so no
// route of its own remains.
func TestThePictureRoutesAreGone(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(userA, roleMember)
	rg.seed(userA, stored(agentA1, "a", 1_700_000_000, nil))

	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodPost, http.MethodGet} {
		rec := rg.as(cookie, method, itemPrefix+agentA1+"/picture", "")
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /picture status = %d, want 404 or 405", method, rec.Code)
		}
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
		{http.MethodPost, collection, `{"name":"b"}`},
		{http.MethodDelete, itemPrefix + agentA1, ""},
	} {
		if r := rg.as(cookie, tc.method, tc.target, tc.body); r.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s bad config = %d, want 503", tc.method, tc.target, r.Code)
		}
	}
}
