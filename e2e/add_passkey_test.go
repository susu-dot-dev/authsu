//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

const (
	pathAddPasskeyBegin  = "/api/account/passkeys/begin"
	pathAddPasskeyFinish = "/api/account/passkeys/finish"

	// memberExpectedUser is the member of a begin that names the account the person believes they are signed in as.
	memberExpectedUser = "expectedUserId"
)

// accountJSON reads only the response fields the account client uses.
func accountJSON(t *testing.T, got reply, out any) {
	t.Helper()

	err := json.Unmarshal([]byte(got.body), out)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
}

// Two invitation registrations use the same unverified email. A person who adds
// their phone to the first account keeps that account and its role on both devices.
//
//nolint:paralleltest // the scenario registers accounts in a shared Worker
func TestAddPasskeyFromAccount(t *testing.T) {
	original := newAdmin(t)
	session := login(t, original)
	invite := post(t, pathInvitation, []byte(`{"type":"member","numInvites":1,"label":"second person"}`), session)
	invite.expect(t, "create invitation", http.StatusCreated, "")

	var invitation struct {
		Code string `json:"code"`
	}
	accountJSON(t, invite, &invitation)
	other := registerWithCode(t, invitation.Code, "Admin")

	beginBody := mustJSON(t, map[string]string{memberExpectedUser: original.userID})
	post(t, pathAddPasskeyBegin, beginBody, login(t, other)).
		expect(t, "different signed-in account", http.StatusConflict, "account_changed")
	begin := post(t, pathAddPasskeyBegin, beginBody, session)
	begin.expect(t, "add phone", http.StatusOK, "")

	var options creationOptions
	accountJSON(t, begin, &options)
	if user := options.PublicKey.User; user.ID != b64(original.handle) || user.Name != testEmail {
		t.Fatalf("creation options identify the wrong account: %+v", user)
	}
	excluded := options.PublicKey.ExcludeCredentials
	if len(excluded) != 1 || excluded[0].ID != b64(original.credID) {
		t.Fatalf("existing credential missing from exclusions: %+v", excluded)
	}

	phone := newAuthenticator()
	phone.priv = newKey(t)
	finish := mustJSON(t, map[string]any{memberCredential: phone.creationCredential(t, options)})
	post(t, pathAddPasskeyFinish, finish, session).expect(t, "finish adding phone", http.StatusOK, "")
	post(t, pathAddPasskeyFinish, finish, session).expect(t, "repeat finish", http.StatusConflict, "credential_conflict")

	added := passkey{priv: phone.priv, credID: phone.credID, handle: original.handle, userID: original.userID}
	for _, key := range []passkey{original, added, other} {
		got := lgLogin(t, key)
		var identity registered
		accountJSON(t, got, &identity)
		if identity.UserID != key.userID {
			t.Fatalf("login returned user %q, want %q", identity.UserID, key.userID)
		}
	}
	expectCount(t, "users", "2")
	expectCount(t, "credentials WHERE user_id = ?", "2", original.userID)
	expectCount(t, "credentials WHERE user_id = ?", "1", other.userID)
}

// With distinct credential IDs and key material, only the enrollment digest
// distinguishes a completed ceremony from a fresh one.
//
//nolint:paralleltest // seeds the shared local database
func TestSchemaOneCredentialPerEnrollment(t *testing.T) {
	schemaWorld(t)

	const insert = "INSERT INTO credentials " +
		"(id, credential_id, user_id, public_key, flags, metadata, created_at, enrollment_challenge) " +
		"VALUES (?, randomblob(32), ?, randomblob(77), 0, '{}', 1, ?)"
	digest := tokenHash("first enrollment")
	seed(t, insert, idN("0f00", 2), idUserB, digest)
	if !refused(t, insert, idN("0f00", 3), idUserB, digest) {
		t.Fatal("two distinct credentials recorded for one enrollment")
	}
	seed(t, insert, idN("0f00", 3), idUserB, tokenHash("second enrollment"))
}

// Signing in again does not transfer a pending enrollment to the new session.
// An open account tab can also age out while the user is choosing a device.
//
//nolint:paralleltest // the test advances a session's stored timestamp in the local Worker
func TestAddPasskeyRequiresSameRecentSession(t *testing.T) {
	account := newAdmin(t)
	first := login(t, account)
	beginBody := mustJSON(t, map[string]string{memberExpectedUser: account.userID})
	begin := post(t, pathAddPasskeyBegin, beginBody, first)
	begin.expect(t, "start enrollment", http.StatusOK, "")

	var options creationOptions
	accountJSON(t, begin, &options)
	body := mustJSON(t, map[string]any{memberCredential: newAuthenticator().creationCredential(t, options)})
	second := login(t, account)
	post(t, pathAddPasskeyFinish, body, second).expect(t, "session changed", http.StatusBadRequest, "invalid_challenge")

	seed(t, "UPDATE secrets SET created_at = strftime('%s','now') - 301 WHERE id = ?", idOfToken(t, first))
	post(t, pathAddPasskeyBegin, beginBody, first).
		expect(t, "stale begin", http.StatusForbidden, "recent_sign_in_required")
	post(t, pathAddPasskeyFinish, body, first).expect(t, "stale finish", http.StatusForbidden, "recent_sign_in_required")
	expectCount(t, "credentials WHERE user_id = ?", "1", account.userID)
}
