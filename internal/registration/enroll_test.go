package registration_test

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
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

// TestEnrollFinishNeedsTheOwnersApproval: adding a passkey is a way into the account, so finishing the ceremony
// stores an approval at the user level and adds nothing until the owner approves exactly this passkey. Beginning the
// ceremony makes nothing and needs none.
func TestEnrollFinishNeedsTheOwnersApproval(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.enrolling()
	r.approvals.none()

	body := r.enrollmentAnswer()

	if len(r.approvals.matched) != 0 || len(r.approvals.created) != 0 {
		t.Fatalf("beginning asked for an approval: matched %d created %d", len(r.approvals.matched),
			len(r.approvals.created))
	}

	reply := r.enroll(registration.PathEnrollFinish, body)

	if reply.Code != http.StatusForbidden || !strings.Contains(reply.Body.String(), `"code":"approval_needed"`) {
		t.Fatalf("finish = %d %s, want 403 approval_needed", reply.Code, reply.Body)
	}

	if len(r.store.added) != 0 {
		t.Error("a passkey was added without an approval")
	}

	if len(r.approvals.created) != 1 {
		t.Fatalf("approvals created = %d, want one", len(r.approvals.created))
	}

	made := r.approvals.created[0]
	if made.Level.String() != "user" || made.Target.Kind() != "none" || made.UserID != enrollUserID {
		t.Errorf("approval = level %q target %q for %q, want a user-level approval over none for %q",
			made.Level.String(), made.Target.Kind(), made.UserID, enrollUserID)
	}
}

// TestEnrollApprovalCoversOnePasskey: the passkey being added is part of the request, so an approval to add one
// passkey is not one to add another, and the same one asked twice is the same request.
func TestEnrollApprovalCoversOnePasskey(t *testing.T) {
	t.Parallel()

	ask := func(credentialID string) string {
		r := newRig(t)
		r.enrolling()
		r.approvals.none()

		options := r.enrollOptions()
		authenticator := newAuthenticator(t)
		authenticator.credID = []byte(credentialID)

		answer := authenticator.respond(t, options)
		r.enroll(registration.PathEnrollFinish, jsonBody{memberCredential: answer[memberCredential]})

		if len(r.approvals.matched) != 1 {
			t.Fatalf("matched = %d approvals, want one", len(r.approvals.matched))
		}

		return string(r.approvals.matched[0])
	}

	const base = "credential-one-0123456789"

	cases := []struct {
		name         string
		credentialID string
		same         bool
	}{
		{"the same passkey again", base, true},
		{"the passkey", "credential-two-0123456789", false},
		{"the passkey's length", base + "0", false},
	}

	want := ask(base)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := ask(tc.credentialID) == want; got != tc.same {
				t.Errorf("hash equals the base request's = %t, want %t", got, tc.same)
			}
		})
	}
}

// TestEnrollWithAnApprovalAddsThePasskeyOnceAndUsesItUp: with the owner's approval the passkey is added and the
// approval is used up, and the event names the approval.
func TestEnrollWithAnApprovalAddsThePasskeyOnceAndUsesItUp(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.enrolling()

	reply := r.enroll(registration.PathEnrollFinish, r.enrollmentAnswer())

	if reply.Code != http.StatusOK || len(r.store.added) != 1 {
		t.Fatalf("finish = %d %s, added %d", reply.Code, reply.Body, len(r.store.added))
	}

	if len(r.approvals.redeemed) != 1 || r.approvals.redeemed[0].ID != approvalID {
		t.Errorf("redeemed = %+v, want %s used once", r.approvals.redeemed, approvalID)
	}

	if got := r.store.added[0].Audit.ApprovalID; got != approvalID {
		t.Errorf("event names approval %q, want %q", got, approvalID)
	}
}

// TestEnrollApprovalAskedByAnAccountWithoutStandingAsksForASignIn: an owner the store says may not ask is told to sign
// in again, as every other refusal of a passkey add is, and nothing is stored or added.
func TestEnrollApprovalAskedByAnAccountWithoutStandingAsksForASignIn(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.enrolling()
	r.approvals.none()
	r.approvals.createErr = store.ErrApprovalStanding

	reply := r.enroll(registration.PathEnrollFinish, r.enrollmentAnswer())

	if reply.Code != http.StatusForbidden || !strings.Contains(reply.Body.String(), "recent_sign_in_required") {
		t.Fatalf("finish = %d %s, want 403 recent_sign_in_required", reply.Code, reply.Body)
	}

	if len(r.store.added) != 0 {
		t.Error("a passkey was added")
	}
}

// TestEnrollFinishRefusesABodyThatIsNotACeremonyBeforeAskingForAnApproval: a request that does not parse is the
// client's mistake and asks for no approval.
func TestEnrollFinishRefusesABodyThatIsNotACeremonyBeforeAskingForAnApproval(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.enrolling()
	r.approvals.none()

	reply := r.enroll(registration.PathEnrollFinish, jsonBody{"credential": "not an object"})

	if reply.Code != http.StatusBadRequest {
		t.Fatalf("finish = %d %s, want 400", reply.Code, reply.Body)
	}

	if len(r.approvals.matched) != 0 || len(r.approvals.created) != 0 {
		t.Error("a request that did not parse asked for an approval")
	}
}

// TestEnrollFinishFromAStaleSessionAsksForNoApproval: a session that is no longer a recent sign-in is told to sign in
// again before an approval is opened, so a stale session cannot fill the owner's approvals, and nothing is added.
func TestEnrollFinishFromAStaleSessionAsksForNoApproval(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.enrolling()
	r.approvals.none()

	body := r.enrollmentAnswer()
	r.store.live = false

	reply := r.enroll(registration.PathEnrollFinish, body)

	if reply.Code != http.StatusForbidden || !strings.Contains(reply.Body.String(), "recent_sign_in_required") {
		t.Fatalf("finish = %d %s, want 403 recent_sign_in_required", reply.Code, reply.Body)
	}

	if len(r.approvals.matched) != 0 || len(r.approvals.created) != 0 || len(r.store.added) != 0 {
		t.Errorf("a stale session matched %d approvals, created %d and added %d passkeys, want none",
			len(r.approvals.matched), len(r.approvals.created), len(r.store.added))
	}
}

// TestTheLargestLegitimateEnrollmentStoresDetailsTheApprovalAccepts: the approval names the new passkey by a digest,
// so a credential id as long as the finish body admits is stored as details of the same small size, and the
// approval's own parser accepts them.
func TestTheLargestLegitimateEnrollmentStoresDetailsTheApprovalAccepts(t *testing.T) {
	t.Parallel()

	for _, size := range []int{1, 1 << 10, registration.MaxFinishBody - 1<<10} {
		t.Run(fmt.Sprintf("a credential id of %d bytes", size), func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			r.enrolling()
			r.approvals.none()

			reply := r.enroll(registration.PathEnrollFinish,
				jsonBody{memberCredential: jsonBody{"rawId": strings.Repeat("A", size)}})

			if reply.Code != http.StatusForbidden || len(r.approvals.created) != 1 {
				t.Fatalf("finish = %d %.200s with %d approvals created, want 403 and one", reply.Code, reply.Body,
					len(r.approvals.created))
			}

			details := r.approvals.created[0].Details.String()

			_, err := input.ParseApprovalDetails(details)
			if err != nil {
				t.Errorf("stored details of %d bytes (bound %d) are refused: %v", len(details),
					input.MaxApprovalDetailsBytes, err)
			}
		})
	}
}
