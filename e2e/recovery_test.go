//go:build e2e

package e2e_test

import (
	"net/http"
	"testing"
)

const (
	pathRecoverBegin  = "/api/recover/begin"
	pathRecoverFinish = "/api/recover/finish"
)

// recoveryCreated is the part of a created recovery the tests read.
type recoveryCreated struct {
	ID     string `json:"id"`
	Code   string `json:"code"`
	Status string `json:"status"`
	UserID string `json:"userId"`
}

func createRecovery(t *testing.T, session, userID string) reply {
	t.Helper()

	return post(t, pathUser+"/"+userID+"/recovery", []byte(`{}`), session)
}

func recoverBody(code, email string, credential map[string]any) map[string]any {
	body := map[string]any{"recoveryCode": code, memberEmail: email}
	if credential != nil {
		body[memberCredential] = credential
	}

	return body
}

// A recovery replaces every passkey of the account and the sessions they started, leaves the other accounts alone
// and issues no session, and its code works once.
//
//nolint:paralleltest // the scenario registers accounts in a shared Worker
func TestRecoverAccount(t *testing.T) {
	admin := newAdmin(t)
	adminSession := login(t, admin)

	invite := post(t, pathInvitation, []byte(`{"type":"member","numInvites":2,"label":"two people"}`), adminSession)
	invite.expect(t, "create invitation", http.StatusCreated, "")

	var invitation struct {
		Code string `json:"code"`
	}
	accountJSON(t, invite, &invitation)

	member, bystander := registerWithCode(t, invitation.Code, "Member"), registerWithCode(t, invitation.Code, "Other")
	memberSession, bystanderSession := login(t, member), login(t, bystander)

	second := createReplacedRecovery(t, adminSession, admin.userID, member.userID)

	post(t, pathRecoverBegin, mustJSON(t, recoverBody(second.Code, "someone@else.example", nil)), "").
		expect(t, "wrong email", http.StatusForbidden, "invalid_recovery")

	// A registration cannot redeem a recovery code, and a recovery code is no registration.
	beginRegistrationForOrg(t, second.Code, "Member", testEmail, "").
		expect(t, "register with a recovery code", http.StatusForbidden, "invalid_invitation")

	phone, body := finishRecovery(t, second.Code, member)

	post(t, pathRecoverFinish, body, "").expect(t, "reuse the code", http.StatusForbidden, "invalid_recovery")
	post(t, pathRecoverBegin, mustJSON(t, recoverBody(second.Code, testEmail, nil)), "").
		expect(t, "begin with a used code", http.StatusForbidden, "invalid_recovery")

	get(t, "/api/key", memberSession).expect(t, "old session", http.StatusUnauthorized, "")
	get(t, "/api/key", bystanderSession).expect(t, "another account's session", http.StatusOK, "")
	expectCount(t, "credentials WHERE user_id = ?", "1", member.userID)
	expectCount(t, "credentials WHERE user_id = ?", "1", bystander.userID)
	expectCount(t, "recovery_tokens WHERE id = ? AND redeemed_at IS NOT NULL", "1", second.ID)
	expectCount(t,
		"audit_events WHERE type = 'account.recover' AND user_id = ? AND credential_kind = 'recovery' AND secret_id = ?",
		"1", member.userID, second.ID)

	lgExpectRefused(t, member.assertion().sign(t, beginLogin(t), nil).body(t, nil))

	recovered := passkey{priv: phone.priv, credID: phone.credID, handle: member.handle, userID: member.userID}
	for _, key := range []passkey{recovered, bystander} {
		var identity registered
		accountJSON(t, lgLogin(t, key), &identity)

		if identity.UserID != key.userID {
			t.Fatalf("login returned user %q, want %q", identity.UserID, key.userID)
		}
	}

	expectUsedRecovery(t, adminSession, second.ID, member.userID)
}

// createReplacedRecovery checks what an administrator may not recover, creates a recovery and then a second one,
// and returns the second, which has replaced the first.
func createReplacedRecovery(t *testing.T, adminSession, adminID, memberID string) recoveryCreated {
	t.Helper()

	const unavailable = "recovery_unavailable"

	createRecovery(t, adminSession, adminID).expect(t, "recover a platform admin", http.StatusConflict, unavailable)
	createRecovery(t, adminSession, idN("0e00", 1)).expect(t, "recover an unknown account", http.StatusConflict,
		unavailable)

	var first, second recoveryCreated

	got := createRecovery(t, adminSession, memberID)
	got.expect(t, "create recovery", http.StatusCreated, "")
	accountJSON(t, got, &first)

	if first.UserID != memberID || first.Status != invStatusActive || first.Code == "" {
		t.Fatalf("created recovery = %+v", first)
	}

	got = createRecovery(t, adminSession, memberID)
	got.expect(t, "replace recovery", http.StatusCreated, "")
	accountJSON(t, got, &second)

	post(t, pathRecoverBegin, mustJSON(t, recoverBody(first.Code, testEmail, nil)), "").
		expect(t, "replaced code", http.StatusForbidden, "invalid_recovery")

	return second
}

// expectUsedRecovery checks that an administrator sees a redeemed recovery as exhausted and cannot change it.
func expectUsedRecovery(t *testing.T, adminSession, id, userID string) {
	t.Helper()

	listed := get(t, pathInvitation+"/"+id, adminSession)
	listed.expect(t, "read the used recovery", http.StatusOK, "")

	var used recoveryCreated
	accountJSON(t, listed, &used)

	if used.Status != "exhausted" || used.UserID != userID {
		t.Fatalf("used recovery = %+v", used)
	}

	patch(t, pathInvitation+"/"+id, []byte(`{"numInvites":2}`), adminSession).
		expect(t, "raise a recovery's cap", http.StatusConflict, "invitation_not_editable")
}

// finishRecovery begins and finishes a recovery with a new authenticator, and returns it with the finish body so a
// test can replay it.
func finishRecovery(t *testing.T, code string, member passkey) (authenticator, []byte) {
	t.Helper()

	begin := post(t, pathRecoverBegin, mustJSON(t, recoverBody(code, testEmail, nil)), "")
	begin.expect(t, "begin recovery", http.StatusOK, "")

	var options creationOptions
	accountJSON(t, begin, &options)

	if user := options.PublicKey.User; user.ID != b64(member.handle) || user.Name != testEmail {
		t.Fatalf("creation options identify the wrong account: %+v", user)
	}

	phone := newAuthenticator()
	phone.priv = newKey(t)
	body := mustJSON(t, recoverBody(code, testEmail, phone.creationCredential(t, options)))

	finish := post(t, pathRecoverFinish, body, "")
	finish.expect(t, "finish recovery", http.StatusOK, "")

	if finish.session() != "" {
		t.Fatalf("recovery issued a session: %v", finish.setCookies)
	}

	return phone, body
}
