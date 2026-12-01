//go:build e2e

//nolint:goconst,funlen,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// This file drives what every secret kind has in common through the Worker:
// shown once, stored only as a hash, and revoked at once by something other than
// itself. See docs/secrets_design.md.

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestTokensAreStoredNowhere checks that no column holds any token, its body or
// its bytes, only the SHA-256 of the whole token (prefix included).
//
//nolint:paralleltest // shares one database
func TestTokensAreStoredNowhere(t *testing.T) {
	admin := newAdmin(t)
	session := login(t, admin)

	invited := post(t, pathInvitation, []byte(`{"type":"member","numInvites":1}`), session)
	invited.expect(t, "create an invitation", http.StatusCreated, "")

	var invitation struct {
		ID   string `json:"id"`
		Code string `json:"code"`
	}

	err := json.Unmarshal([]byte(invited.body), &invitation)
	if err != nil {
		t.Fatalf("parse %s: %v", invited.body, err)
	}

	made := agMustCreate(t, session, "holder")

	tokens := []struct {
		name  string
		token string
		tag   string
		kind  string
		id    string
	}{
		{"invitation code", invitation.Code, tagInvitation, kindInvitation, invitation.ID},
		{"session", session, tagSession, kindSession, ""},
		{"agent key", made.Key.Token, tagAPIKey, kindAPIKey, made.Key.ID},
		{"first-run token", firstRunSecret, tagInvitation, kindInvitation, ""},
	}

	all := make([]string, 0, len(tokens))

	for _, tok := range tokens {
		all = append(all, tok.token)

		t.Run(tok.name, func(t *testing.T) {
			expectToken(t, tok.token, tok.tag)

			stored := mustSecretOf(t, tok.token)
			if stored.kind != tok.kind || !stored.kindRow || stored.revoked || (tok.id != "" && stored.id != tok.id) {
				t.Errorf("secret = %+v, want an active %s with its own row (id %q)", stored, tok.kind, tok.id)
			}

			body := tok.token[len(tokenPrefix(tok.tag)):]
			for _, other := range []string{body, tokenPrefix(tagSession) + body, tokenPrefix(tagAPIKey) + body, tokenPrefix(tagInvitation) + body} {
				if other == tok.token {
					continue
				}

				if secretOf(t, other).found {
					t.Errorf("a secret is stored under the hash of %.18s...: the prefix is not part of what is hashed", other)
				}
			}

			if got := scalar(t, "SELECT lower(hex(hash)) FROM secrets WHERE id = ?", stored.id); got != hex.EncodeToString(tokenHash(tok.token)) {
				t.Errorf("secrets.hash = %s, want sha256 of the whole token", got)
			}
		})
	}

	expectStoredNowhere(t, all...)
	expectNoOrphanSecrets(t)

	expectCount(t, "secrets", "4")
	expectCount(t, "secrets WHERE kind = 'invitation'", "2")
	expectCount(t, "secrets WHERE kind = 'session'", "1")
	expectCount(t, "secrets WHERE kind = 'api_key'", "1")
}

// TestLogoutOfAnAPIKey: a key signs itself out and nothing else the user holds is touched.
//
//nolint:paralleltest // shares one database
func TestLogoutOfAnAPIKey(t *testing.T) {
	world := agNewPair(t, roleMember)

	own := seedAPIKey(t, idN("0e20", 1), world.b.userID, "")
	other := seedAPIKey(t, idN("0e20", 2), world.b.userID, "")
	agentKey := agMustCreate(t, world.tokenB, "bystander").Key.Token

	scBearer(t, http.MethodGet, pathAgent, nil, own).expect(t, "the key before", http.StatusOK, "")

	got := scBearer(t, http.MethodPost, pathLogout, nil, own)
	got.expect(t, "logout by the key", http.StatusNoContent, "")

	stored := mustSecretOf(t, own)
	if !stored.revoked || !stored.kindRow || stored.kind != kindAPIKey {
		t.Errorf("the key's secret after its logout = %+v, want revoked and kept with its api_keys row", stored)
	}

	scBearer(t, http.MethodGet, pathAgent, nil, own).
		expect(t, "the key after its logout", http.StatusUnauthorized, codeUnauthenticated)
	scBearer(t, http.MethodPost, pathLogout, nil, own).
		expect(t, "a second logout by the key", http.StatusUnauthorized, codeUnauthenticated)

	scBearer(t, http.MethodGet, pathAgent, nil, other).expect(t, "another key of the user", http.StatusOK, "")
	scBearer(t, http.MethodGet, pathAgent, nil, agentKey).expect(t, "the agent's key", http.StatusOK, "")
	get(t, pathUserInfo, world.tokenB).expect(t, "the user's session", http.StatusOK, "")
	expectCount(t, "secrets WHERE revoked_at IS NOT NULL", "1")
}

// TestLogoutRevokesTheSessionAndKeepsItsRows: a revoked secret is removed only
// once it has expired, and the user's other credentials keep working.
//
//nolint:paralleltest // shares one database
func TestLogoutRevokesTheSessionAndKeepsItsRows(t *testing.T) {
	world := agNewPair(t, roleMember)

	second := login(t, world.b)
	key := agMustCreate(t, world.tokenB, "keeps working").Key.Token
	before := mustSecretOf(t, world.tokenB)

	post(t, pathLogout, nil, world.tokenB).expect(t, "logout", http.StatusNoContent, "")

	after := mustSecretOf(t, world.tokenB)
	if !after.revoked || after.id != before.id || !after.kindRow || after.expiresAt != before.expiresAt {
		t.Errorf("the session's secret after logout = %+v, was %+v: want it revoked and otherwise as it was", after, before)
	}

	get(t, pathUserInfo, world.tokenB).expectOAuth(t, "the session after logout", http.StatusUnauthorized, "invalid_token")
	get(t, pathUserInfo, second).expect(t, "another session", http.StatusOK, "")
	scBearer(t, http.MethodGet, pathAgent, nil, key).expect(t, "the agent's key", http.StatusOK, "")
	expectCount(t, "secrets WHERE revoked_at IS NOT NULL", "1")
}

// TestUserRevocationEndsEveryCredentialItHolds: a revoked member's session, own
// key and agent key are all refused on the next request; nobody else's are.
//
//nolint:paralleltest // shares one database
func TestUserRevocationEndsEveryCredentialItHolds(t *testing.T) {
	world := agNewPair(t, roleMember)

	owned := struct{ session, own, agent string }{
		session: world.tokenB,
		own:     seedAPIKey(t, idN("0e30", 1), world.b.userID, ""),
		agent:   agMustCreate(t, world.tokenB, "doomed").Key.Token,
	}

	seedUser(t, idUserC, roleMember)

	bystander := struct{ session, key string }{
		session: seedSession(t, idN("0e30", 2), idUserC),
		key:     seedAPIKey(t, idN("0e30", 3), idUserC, ""),
	}

	adminKey := agMustCreate(t, world.tokenA, "admin's").Key.Token

	live := func(what string, want int) {
		t.Helper()

		if got := get(t, pathUserInfo, owned.session); got.status != want {
			t.Errorf("%s: the member's session = %d %s, want %d", what, got.status, got.body, want)
		}

		for name, token := range map[string]string{"own key": owned.own, "agent key": owned.agent} {
			if got := scBearer(t, http.MethodGet, pathAgent, nil, token); got.status != want {
				t.Errorf("%s: the member's %s = %d %s, want %d", what, name, got.status, got.body, want)
			}
		}
	}

	live("before", http.StatusOK)

	del(t, pathUser+"/"+world.b.userID, world.tokenA).expect(t, "revoke the member", http.StatusOK, "")

	live("after", http.StatusUnauthorized)

	for _, token := range []string{owned.session, owned.own, owned.agent} {
		if stored := secretOf(t, token); !stored.found || !stored.revoked || !stored.kindRow {
			t.Errorf("a revoked member's secret = %+v, want kept and revoked", stored)
		}
	}

	get(t, pathUserInfo, world.tokenA).expect(t, "the administrator's session", http.StatusOK, "")
	scBearer(t, http.MethodGet, pathAgent, nil, adminKey).expect(t, "the administrator's agent key", http.StatusOK, "")
	get(t, pathUserInfo, bystander.session).expect(t, "another member's session", http.StatusOK, "")
	scBearer(t, http.MethodGet, pathAgent, nil, bystander.key).expect(t, "another member's key", http.StatusOK, "")
}

// TestAgentRevocationEndsOnlyItsKeys: revoking an agent ends every key of that
// agent on the next request and nothing else.
//
//nolint:paralleltest // shares one database
func TestAgentRevocationEndsOnlyItsKeys(t *testing.T) {
	world := agNewPair(t, roleMember)

	doomed := agMustCreate(t, world.tokenB, "doomed")
	spared := agMustCreate(t, world.tokenB, "spared")
	foreign := agMustCreate(t, world.tokenA, "foreign")

	// Creation issues one key per agent, so the second is seeded.
	second := seedAPIKey(t, idN("0e40", 1), world.b.userID, doomed.Agent.ID)
	own := seedAPIKey(t, idN("0e40", 2), world.b.userID, "")

	bearers := map[string]string{
		"doomed key": doomed.Key.Token, "doomed second key": second,
		"spared key": spared.Key.Token, "own key": own, "foreign key": foreign.Key.Token,
	}

	for name, token := range bearers {
		scBearer(t, http.MethodGet, pathAgent, nil, token).expect(t, name+" before", http.StatusOK, "")
	}

	del(t, agItem(doomed.Agent.ID), world.tokenB).expect(t, "revoke the agent", http.StatusOK, "")

	for name, token := range bearers {
		want := http.StatusOK
		if strings.HasPrefix(name, "doomed") {
			want = http.StatusUnauthorized
		}

		scBearer(t, http.MethodGet, pathAgent, nil, token).expect(t, name+" after", want, "")
	}

	get(t, pathUserInfo, world.tokenB).expect(t, "the user's session", http.StatusOK, "")

	expectCount(t, keyRows+" WHERE k.agent_id = ? AND revoked_at IS NOT NULL", "2", doomed.Agent.ID)
	expectCount(t, keyRows+" WHERE k.agent_id <> ? AND revoked_at IS NOT NULL", "0", doomed.Agent.ID)
	expectCount(t, "secrets WHERE kind = 'api_key' AND revoked_at IS NOT NULL", "2")
}
