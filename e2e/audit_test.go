//go:build e2e

package e2e_test

// The audit log against the real Worker and D1: each credential change is recorded in the same batch as the
// change, and what is recorded is only what the server chose or observed. The Worker's cf adapter, which host
// tests cannot run, is exercised here.

import (
	"net/http"
	"strings"
	"testing"
)

// auditEvents reads the stored events of a type as "user_id|actor_user_id|credential_kind|target_id|ip|country".
func auditEvents(t *testing.T, kind string) []string {
	t.Helper()

	rows, err := database(t).QueryContext(t.Context(),
		"SELECT user_id||'|'||ifnull(actor_user_id,'')||'|'||ifnull(credential_kind,'')||'|'||ifnull(target_id,'')||'|'||"+
			"ifnull(ip,'')||'|'||ifnull(country,'') FROM audit_events WHERE type = ? ORDER BY id", kind)
	if err != nil {
		t.Fatalf("read events: %v", err)
	}

	defer func() { _ = rows.Close() }()

	var out []string

	for rows.Next() {
		var line string

		err = rows.Scan(&line)
		if err != nil {
			t.Fatalf("scan: %v", err)
		}

		out = append(out, line)
	}

	err = rows.Err()
	if err != nil {
		t.Fatalf("read events: %v", err)
	}

	return out
}

// expectCleanClientFacts checks what Cloudflare reported of the connection reached the stored login event through
// the Worker's adapter. A local run reports a data centre and TLS facts, and the fingerprint hashes only when the
// platform sends them, so the check is that the JSON is well formed and holds no placeholder for a property the
// platform did not send.
func expectCleanClientFacts(t *testing.T) {
	t.Helper()

	client := scalar(t, "SELECT ifnull(client, '') FROM audit_events WHERE type = 'session.create'")
	if strings.Contains(client, "<undefined>") {
		t.Errorf("login event client = %q, holds a placeholder for a property the platform did not send", client)
	}

	if client != "" && scalar(t, "SELECT json_valid(?)", client) != "1" {
		t.Errorf("login event client = %q, want valid JSON", client)
	}
}

// TestAuditLoginIsRecordedWithTheSession: a login writes its event in the batch of the session, in the
// history of the account whose passkey was used, naming the session.
//
//nolint:paralleltest // shares one database
func TestAuditLoginIsRecordedWithTheSession(t *testing.T) {
	admin := newAdmin(t)

	token := login(t, admin)
	session := idOfToken(t, token)

	got := auditEvents(t, "session.create")
	if len(got) != 1 {
		t.Fatalf("login events = %v, want exactly one for the one login", got)
	}

	fields := strings.Split(got[0], "|")
	if fields[0] != admin.userID || fields[1] != "" || fields[2] != "" || fields[3] != session {
		t.Errorf("login event = %q, want the admin's history, no actor, no credential, naming session %s", got[0], session)
	}

	// The connection's address is observed (a local run reports a loopback one), and nothing the client
	// chose beyond that.
	if fields[4] == "" {
		t.Errorf("login event has no address: %q", got[0])
	}

	expectCleanClientFacts(t)

	// Registration is its own event, in the new account's history, naming the invitation it spent.
	invitationID := scalar(t, "SELECT invitation_id FROM users WHERE id = ?", admin.userID)

	reg := auditEvents(t, "account.register")
	if len(reg) != 1 || !strings.HasPrefix(reg[0], admin.userID+"||invitation|"+admin.userID+"|") {
		t.Errorf("registration events = %v, want one in the new account's history by invitation", reg)
	}

	secretID := scalar(t, "SELECT ifnull(secret_id, '') FROM audit_events WHERE type = 'account.register'")
	if secretID != invitationID {
		t.Errorf("registration event secret_id = %q, want %q", secretID, invitationID)
	}
}

// TestAuditAdminActionsAreRecordedWithTheAction: an invitation created and revoked by an administrator is in
// the administrator's history, and an account revoked by one is in the revoked account's history with the
// administrator as the actor.
//
//nolint:paralleltest // shares one database
func TestAuditAdminActionsAreRecordedWithTheAction(t *testing.T) {
	world := agNewPair(t, roleMember)

	created := post(t, pathInvitation, []byte(`{"type":"member","numInvites":1,"label":"audited"}`), world.tokenA)
	created.expect(t, "create an invitation", http.StatusCreated, "")

	var inv struct {
		Code string `json:"code"`
	}
	accountJSON(t, created, &inv)

	own := world.a.userID + "||session|"

	if got := auditEvents(t, "invitation.create"); len(got) != 1 || !strings.HasPrefix(got[0], own) {
		t.Fatalf("invitation.create events = %v, want one in the administrator's own history, by a session", got)
	}

	invitation := scalar(t, "SELECT id FROM invitations WHERE label = 'audited'")

	member := registerWithCode(t, inv.Code, "Invited")
	expectCount(t,
		"audit_events WHERE type = 'account.register' AND user_id = ? AND credential_kind = 'invitation' AND secret_id = ?",
		"1", member.userID, invitation)

	del(t, pathInvitation+"/"+invitation, world.tokenA).expect(t, "revoke it", http.StatusOK, "")

	// Revoking an invitation again matches nothing, so it records nothing.
	del(t, pathInvitation+"/"+invitation, world.tokenA).expect(t, "revoke it again", http.StatusOK, "")

	if got := auditEvents(t, "invitation.revoke"); len(got) != 1 {
		t.Errorf("invitation.revoke events = %v, want one: the repeat matched nothing", got)
	}

	del(t, "/api/user/"+world.b.userID, world.tokenA).expect(t, "revoke the member", http.StatusOK, "")

	got := auditEvents(t, "user.revoke")
	if len(got) != 1 || !strings.HasPrefix(got[0], world.b.userID+"|"+world.a.userID+"|session|"+world.b.userID+"|") {
		t.Errorf("user.revoke events = %v, want the member's history, the administrator as actor, naming the member", got)
	}
}

// TestAuditLogoutAndKeysAreRecorded: creating and revoking an API key and logging out are each recorded once, and
// a failed or repeated one is not.
//
//nolint:paralleltest // shares one database
func TestAuditLogoutAndKeysAreRecorded(t *testing.T) {
	world := agNewPair(t, roleMember)

	kCreate(t, world.tokenB, kNamed(t, "audited")).expect(t, "create a key", http.StatusCreated, "")

	if got := auditEvents(t, "apikey.create"); len(got) != 1 || !strings.HasPrefix(got[0], world.b.userID+"||session|") {
		t.Fatalf("apikey.create events = %v, want one in the owner's history", got)
	}

	id := scalar(t, "SELECT id FROM api_keys WHERE name = 'audited'")

	del(t, pathKey+"/"+id, world.tokenB).expect(t, "revoke the key", http.StatusOK, "")
	del(t, pathKey+"/"+id, world.tokenB).expect(t, "revoke it again", http.StatusOK, "")

	if got := auditEvents(t, "apikey.revoke"); len(got) != 1 {
		t.Errorf("apikey.revoke events = %v, want one", got)
	}

	post(t, pathLogout, nil, world.tokenB).expect(t, "logout", http.StatusNoContent, "")
	post(t, pathLogout, nil, world.tokenB).expect(t, "a second logout", http.StatusUnauthorized, codeUnauthenticated)

	if got := auditEvents(t, "session.revoke"); len(got) != 1 {
		t.Errorf("session.revoke events = %v, want one: the second logout had no session to end", got)
	}
}

// TestAuditNeverStoresASecret: no token, cookie or key the test used appears in any column of any event.
//
//nolint:paralleltest // shares one database
func TestAuditNeverStoresASecret(t *testing.T) {
	world := agNewPair(t, roleMember)

	key := agMustCreate(t, world.tokenB, "secret holder").Key.Token

	kCreate(t, world.tokenB, kNamed(t, "another")).expect(t, "create a key", http.StatusCreated, "")
	post(t, pathLogout, nil, world.tokenB).expect(t, "logout", http.StatusNoContent, "")

	if count(t, "audit_events") == "0" {
		t.Fatal("no events were recorded, so the check below proves nothing")
	}

	for _, secret := range []string{world.tokenA, world.tokenB, key} {
		// The body is what follows the "susu_<kind>_" prefix, and may itself contain underscores, so cutting at the
		// last underscore can leave a few characters that match ordinary text.
		_, raw, _ := strings.Cut(strings.TrimPrefix(secret, "susu_"), "_")

		found := scalar(t, "SELECT count(*) FROM audit_events WHERE instr(type||user_id||ifnull(actor_user_id,'')||"+
			"ifnull(credential_kind,'')||ifnull(secret_id,'')||ifnull(target_id,'')||ifnull(ip,'')||ifnull(user_agent,'')||"+
			"ifnull(ray_id,'')||ifnull(country,'')||ifnull(client,''), ?) > 0", raw)
		if found != "0" {
			t.Errorf("a secret's body appears in %s events", found)
		}
	}
}
