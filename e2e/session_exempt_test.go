//go:build e2e

package e2e_test

// Drives the routes a person at a passkey session is not asked to approve against the real Worker and D1: the
// person's own keys, agents and sandboxes. The other e2e tests approve whenever they are asked, so they cannot see
// that a session was not. Every request here is sent with noApprove, so an approval the gate asked for would be
// the answer. See docs/approval_design.md.

import (
	"net/http"
	"testing"
)

// TestASessionIsNotAskedToApproveItsOwnThings: the person at a session creates, renames and revokes their own keys
// and agents, and creates and deletes their own sandbox, with no approval asked for, stored or used, while the same
// changes by a key of the same account are asked.
//
//nolint:paralleltest // shares one database
func TestASessionIsNotAskedToApproveItsOwnThings(t *testing.T) {
	world := agNewPair(t, roleMember)
	session := world.tokenB

	exempt := func(name string, r request) reply {
		t.Helper()

		r.token, r.noApprove = session, true

		got := send(t, r)
		if got.status >= http.StatusBadRequest {
			t.Fatalf("%s as a session = %d %s, want it made with no approval", name, got.status, got.body)
		}

		return got
	}

	key := kDecode[kCreated](t, exempt("create a key", request{
		method: http.MethodPost, path: pathKey, body: []byte(`{"name":"mine"}`),
	}))
	exempt("rename a key", request{method: http.MethodPatch, path: kItem(key.ID), body: []byte(`{"name":"renamed"}`)})
	exempt("revoke a key", request{method: http.MethodDelete, path: kItem(key.ID)})

	agent := exempt("create an agent", request{
		method: http.MethodPost, path: pathAgent, body: agJSONName(t, "mine"),
	})
	agentID := agDecode[agCreated](t, agent).Agent.ID
	exempt("change an agent", request{method: http.MethodPatch, path: agItem(agentID), body: agJSONName(t, "renamed")})
	exempt("revoke an agent", request{method: http.MethodDelete, path: agItem(agentID)})

	sandbox := exempt("create a sandbox", request{
		method: http.MethodPost, path: pathOrg, body: orgCreateBody(t, "Scratch"),
	})
	exempt("delete a sandbox", request{method: http.MethodDelete, path: orgItem(orgDecode[orgView](t, sandbox).ID)})

	expectCount(t, "approvals", "0")
	expectCount(t, "audit_events WHERE approval_id IS NOT NULL", "0")
	expectCount(t, "audit_events WHERE user_id = ? AND type = 'apikey.create'", "1", world.b.userID)
}

// TestTheSameChangesByAKeyAreStillAsked: exempting the session exempts nothing else. A key of the account and an
// agent's key are each told to get the approval for the same changes, and nothing is changed.
//
//nolint:paralleltest // shares one database
func TestTheSameChangesByAKeyAreStillAsked(t *testing.T) {
	world := agNewPair(t, roleMember)
	userKey := kMustCreate(t, world.tokenB, `{"name":"holder","scopes":["default:session"]}`)

	seedAgent(t, idAgentA, world.b.userID, "bot")
	agentKey := seedAPIKey(t, idN(keyIDPrefix, 91), world.b.userID, idAgentA)
	seed(t, "UPDATE agents SET scopes = '[\"default:session\"]' WHERE id = ?", idAgentA)
	seed(t, "UPDATE api_keys SET scope = '[\"default:session\"]' WHERE id = ?", idN(keyIDPrefix, 91))

	sandbox := orgDecode[orgView](t, orgCreate(t, world.tokenB, "Scratch"))

	calls := []struct {
		name string
		r    request
	}{
		{"create a key", request{method: http.MethodPost, path: pathKey, body: []byte(`{"name":"child"}`)}},
		{"revoke a key", request{method: http.MethodDelete, path: kItem(userKey.ID)}},
		{"create an agent", request{method: http.MethodPost, path: pathAgent, body: agJSONName(t, "child")}},
		{"revoke an agent", request{method: http.MethodDelete, path: agItem(idAgentA)}},
		{"delete a sandbox", request{method: http.MethodDelete, path: orgItem(sandbox.ID)}},
	}

	for _, bearer := range []struct{ name, token string }{{"a user's key", userKey.Token}, {"an agent's key", agentKey}} {
		for _, call := range calls {
			r := call.r
			r.bearer, r.noApprove = bearer.token, true

			send(t, r).expect(t, call.name+" by "+bearer.name, http.StatusForbidden, codeApprovalNeeded)
		}
	}

	expectCount(t, "secrets WHERE id = ? AND revoked_at IS NOT NULL", "0", userKey.ID)
	expectCount(t, "agents WHERE id = ? AND revoked_at IS NULL", "1", idAgentA)
	expectCount(t, "orgs WHERE id = ?", "1", sandbox.ID)
}

// TestAdministeringSomeoneElseIsStillAskedOfASession: a session is spared only what is the person's own. Deleting
// another's sandbox on the platform copy, and every other platform and organization administration, is asked of an
// administrator's session as before, and the sandbox stays.
//
//nolint:paralleltest // shares one database
func TestAdministeringSomeoneElseIsStillAskedOfASession(t *testing.T) {
	world := agNewPair(t, roleMember)
	sandbox := orgDecode[orgView](t, orgCreate(t, world.tokenB, "Theirs"))

	send(t, request{
		method: http.MethodDelete, path: adminOrgItem(sandbox.ID), token: world.tokenA, noApprove: true,
	}).expect(t, "an administrator deleting another's sandbox", http.StatusForbidden, codeApprovalNeeded)

	expectCount(t, "orgs WHERE id = ?", "1", sandbox.ID)
	expectCount(t, "approvals WHERE level = 'platform_admin'", "1")
}

// TestAddingAPasskeyIsStillAskedOfASession: enrolling a passkey is a boundary of authentication itself, and is asked of
// the person at a session as it always was.
//
//nolint:paralleltest // shares one database
func TestAddingAPasskeyIsStillAskedOfASession(t *testing.T) {
	account := newAdmin(t)
	session := login(t, account)
	beginBody := mustJSON(t, map[string]string{memberExpectedUser: account.userID})

	begin := post(t, pathAddPasskeyBegin, beginBody, session)
	begin.expect(t, "start enrollment", http.StatusOK, "")

	var options creationOptions
	accountJSON(t, begin, &options)

	body := mustJSON(t, map[string]any{memberCredential: newAuthenticator().creationCredential(t, options)})

	send(t, request{
		method: http.MethodPost, path: pathAddPasskeyFinish, body: body, token: session, noApprove: true,
	}).expect(t, "finishing without an approval", http.StatusForbidden, codeApprovalNeeded)

	expectCount(t, "credentials WHERE user_id = ?", "1", account.userID)
	expectCount(t, "approvals WHERE level = 'user'", "1")
}
