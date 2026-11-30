package registration_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/registration"
	"github.com/susu-dot-dev/authsu/internal/store"
)

func TestEnrollPasskey(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.enrolling()
	options := r.enrollOptions().PublicKey
	account := r.store.enrollment
	if options.User.ID != b64(account.UserHandle) || options.User.Name != testEmail ||
		options.User.DisplayName != testName {
		t.Fatalf("wrong account entity: %+v", options.User)
	}
	if len(options.ExcludeCredentials) != 1 || options.ExcludeCredentials[0].Type != "public-key" ||
		options.ExcludeCredentials[0].ID != b64(account.CredentialIDs[0]) {
		t.Fatalf("excludeCredentials = %+v", options.ExcludeCredentials)
	}
}

func TestEnrollSavesCredential(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.enrolling()
	options := r.enrollOptions().PublicKey
	issued, err := base64.RawURLEncoding.DecodeString(options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(issued)
	authenticator := newAuthenticator(t)
	answer := authenticator.respond(t, creationOptions{PublicKey: options})
	reply := r.enroll(registration.PathEnrollFinish, jsonBody{memberCredential: answer[memberCredential]})
	if reply.Code != http.StatusOK || !strings.Contains(reply.Body.String(), `"added":true`) || len(r.store.added) != 1 {
		t.Fatalf("finish = %d %s", reply.Code, reply.Body)
	}
	checkSavedPasskey(t, r.store.added[0], r.store.enrollment.UserHandle, authenticator.credID, digest[:])
	if len(r.store.created) != 0 || len(r.store.redeemed) != 0 || len(reply.Result().Cookies()) != 0 {
		t.Fatal("enrollment registered another account or replaced the session")
	}
}

func TestEnrollLegacyProfile(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.enrolling()
	r.store.enrollment.Email = ""
	r.store.enrollment.Name = ""
	options := r.enrollOptions()
	if options.PublicKey.User.Name != enrollUserID || options.PublicKey.User.DisplayName != enrollUserID {
		t.Fatalf("user = %+v", options.PublicKey.User)
	}
}

func TestEnrollBeginRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		body   jsonBody
		setup  func(*rig)
		code   int
		reason string
	}{
		{"account switch", jsonBody{memberExpectedUser: "0192a1b2-c3d4-7000-8000-0123456789ac"}, nil, 409, "account_changed"},
		{"missing account", jsonBody{}, nil, 400, "invalid_id"},
		{"email linking", jsonBody{memberExpectedUser: enrollUserID, "email": testEmail}, nil, 400, ""},
		{"expired proof", nil, func(r *rig) {
			r.store.live = false
		}, 403, "recent_sign_in_required"},
		{"at limit", nil, func(r *rig) {
			r.store.readErr = store.ErrPasskeyLimit
		}, 409, "passkey_limit"},
		{"store failure", nil, func(r *rig) {
			r.store.readErr = errDB
		}, 503, "registration_failed"},
		{"entropy failure", nil, func(r *rig) {
			r.entropy = brokenEntropy()
		}, 500, "internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.enrolling()
			body := tc.body
			if body == nil {
				body = jsonBody{memberExpectedUser: enrollUserID}
			}
			if tc.setup != nil {
				tc.setup(r)
			}
			reply := r.enroll(registration.PathEnrollBegin, body)
			if reply.Code != tc.code || !strings.Contains(reply.Body.String(), tc.reason) {
				t.Fatalf("begin = %d %s", reply.Code, reply.Body)
			}
		})
	}
}

func TestEnrollFinishRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*rig, *enrollmentSession, jsonBody)
		code   int
		reason string
	}{
		{"other session", func(_ *rig, s *enrollmentSession, _ jsonBody) {
			s.principal.ID = "another-session"
		}, 400, codeInvalidChallenge},
		{"other account", func(_ *rig, s *enrollmentSession, _ jsonBody) {
			s.principal.UserID = "0192a1b2-c3d4-7000-8000-0123456789ac"
		}, 400, codeInvalidChallenge},
		{"other handle", func(r *rig, _ *enrollmentSession, _ jsonBody) {
			r.store.enrollment.UserHandle = []byte("other")
		}, 400, codeInvalidChallenge},
		{"other ceremony", func(r *rig, _ *enrollmentSession, b jsonBody) {
			b[memberCredential] = r.ceremony(newAuthenticator(r.t))[memberCredential]
		}, 400, codeInvalidChallenge},
		{"attestation rejected", func(_ *rig, _ *enrollmentSession, b jsonBody) {
			b.set("credential.type", "wrong")
		}, 400, "invalid_credential"},
		{"revoked before write", func(r *rig, _ *enrollmentSession, _ jsonBody) {
			r.store.addLive = false
		}, 403, "recent_sign_in_required"},
		{"credential or challenge collision", func(r *rig, _ *enrollmentSession, _ jsonBody) {
			r.store.addErr = store.ErrConflict
		}, 409, "credential_conflict"},
		{"reached cap", func(r *rig, _ *enrollmentSession, _ jsonBody) {
			r.store.addErr = store.ErrPasskeyLimit
		}, 409, "passkey_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			s := r.enrolling()
			body := r.enrollmentAnswer()
			tc.change(r, s, body)
			reply := r.enroll(registration.PathEnrollFinish, body)
			if reply.Code != tc.code || !strings.Contains(reply.Body.String(), tc.reason) {
				t.Fatalf("finish = %d %s", reply.Code, reply.Body)
			}
		})
	}
}

func TestEnrollRequiresBrowserSession(t *testing.T) {
	t.Parallel()
	for _, path := range []string{registration.PathEnrollBegin, registration.PathEnrollFinish} {
		for _, tc := range []struct {
			prefix string
			status int
		}{{"", 401}, {"susu_key_", 403}, {"susu_at_", 403}} {
			r := newRig(t)
			r.enrolling()
			var bearer string
			if tc.prefix != "" {
				bearer = tc.prefix + strings.Repeat("A", 43)
			}
			response := r.serve(request{target: path, body: "{}", bearer: bearer})
			if response.Code != tc.status {
				t.Fatalf("%s %s: %d %s", path, tc.prefix, response.Code, response.Body)
			}
			if len(r.store.added) != 0 {
				t.Fatal("credential added without a browser session")
			}
		}
	}
}
