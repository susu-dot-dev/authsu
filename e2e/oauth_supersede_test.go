//go:build e2e

//nolint:funlen,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// oauth_supersede_test.go: exchanging a newer grant ends the user's older grants of the same
// client and resource. Order is the order of consent (a UUIDv7 id), not of exchange.

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"
)

// supersedeNull is what revokedAtOf reports for a secret that is not revoked.
const supersedeNull = "NULL"

// consentFor approves a request of the client for the session; consents get increasing ids.
func consentFor(t *testing.T, client *oauthClient, session string, agent map[string]any) approved {
	t.Helper()

	return approve(t, client, session, agent)
}

// revokedAtOf is the revoked_at of a secret, or supersedeNull.
func revokedAtOf(t *testing.T, id string) string {
	t.Helper()

	return scalar(t, "SELECT ifnull(revoked_at, '"+supersedeNull+"') FROM secrets WHERE id = ?", id)
}

// accessSecretOf is the id of the access token's secret of a grant, or "".
func accessSecretOf(t *testing.T, grant string) string {
	t.Helper()

	if count(t, tableOAuthAccess+" WHERE grant_id = ?", grant) == "0" {
		return ""
	}

	return scalar(t, "SELECT id FROM "+tableOAuthAccess+" WHERE grant_id = ?", grant)
}

// TestOAuthSupersedeOrder: grants of one user, client and resource are exchanged in every order;
// the newest consent always stays, and an older code exchanged late never ends it.
//
//nolint:paralleltest // shares one database
func TestOAuthSupersedeOrder(t *testing.T) {
	tests := []struct {
		name string
		// exchange lists the grants (0 oldest) in the order their codes are exchanged.
		exchange []int
		// refused are the grants a newer one already ended before their exchange.
		refused []int
		live    []int
	}{
		{name: "oldest then newest", exchange: []int{0, 1, 2}, live: []int{2}},
		{name: "newest then oldest", exchange: []int{2, 0, 1}, refused: []int{0, 1}, live: []int{2}},
		{name: "newest, middle, oldest", exchange: []int{2, 1, 0}, refused: []int{0, 1}, live: []int{2}},
		{name: "middle, oldest, newest", exchange: []int{1, 0, 2}, refused: []int{0}, live: []int{2}},
		{name: "the middle ends the oldest only", exchange: []int{1, 0}, refused: []int{0}, live: []int{1}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			holder := newOAuthHolder(t)
			client := newOAuthClient(t)

			grants := make([]approved, 3)
			ids := make([]string, 3)

			for i := range grants {
				grants[i] = consentFor(t, client, holder.session, newAgentChoice("agent "+strconv.Itoa(i)))
				ids[i] = idOfToken(t, grants[i].code)

				if i > 0 && ids[i] <= ids[i-1] {
					t.Fatalf("grant ids %s then %s are not in consent order", ids[i-1], ids[i])
				}
			}

			issued := map[int]tokens{}

			for _, i := range test.exchange {
				got := grants[i].exchange(t)

				if slices.Contains(test.refused, i) {
					got.expectOAuth(t, "the exchange of a superseded grant", http.StatusBadRequest, "invalid_grant")

					continue
				}

				issued[i] = mustTokens(t, got)
			}

			for i, tok := range issued {
				expectLiveOrEnded(t, grants[i], tok, slices.Contains(test.live, i))
			}

			for i := range grants {
				ended := !slices.Contains(test.live, i) && slices.Contains(test.exchange, i)
				if ended && revokedAtOf(t, ids[i]) == supersedeNull {
					t.Errorf("grant %d is not revoked in the database", i)
				}
			}

			expectNoOrphanSecrets(t)
		})
	}
}

// expectLiveOrEnded holds that a grant's tokens either both work or neither does.
func expectLiveOrEnded(t *testing.T, a approved, tok tokens, live bool) {
	t.Helper()

	if got, _ := introspect(t, tok.AccessToken); got.Active != live {
		t.Errorf("access token active = %v, want %v", got.Active, live)
	}

	refreshed := a.refresh(t, tok.RefreshToken)
	if live {
		mustTokens(t, refreshed)

		return
	}

	refreshed.expectOAuth(t, "the refresh token of a superseded grant", http.StatusBadRequest, "invalid_grant")
}

// TestOAuthSupersedeScopedToUserClientAndResource: a grant of another client, user or resource
// is not touched, nor is the agent.
//
//nolint:paralleltest // shares one database
func TestOAuthSupersedeScopedToUserClientAndResource(t *testing.T) {
	holder := newOAuthHolder(t)
	_, otherSession := secondUser(t)
	client := newOAuthClient(t)
	otherClient := newOAuthClient(t)

	seedAgent(t, idAgentA, holder.userID, "shared")

	// Older first: three must stay and one must go.
	anotherClient := consentFor(t, otherClient, holder.session, agentChoiceID(idAgentA))
	anotherUser := consentFor(t, client, otherSession, newAgentChoice("theirs"))
	target := consentFor(t, client, holder.session, agentChoiceID(idAgentA))
	newest := consentFor(t, client, holder.session, agentChoiceID(idAgentA))

	keep := map[string]tokens{
		"another client's": anotherClient.mustExchange(t),
		"another user's":   anotherUser.mustExchange(t),
	}
	older := target.mustExchange(t)

	// Stands in for a grant of another resource.
	elsewhere := consentFor(t, client, holder.session, agentChoiceID(idAgentA))
	elsewhereID := idOfToken(t, elsewhere.code)
	seed(t, "UPDATE oauth_grants_v3 SET resource = ?, scope = ? WHERE id = ?", oauthAuthResource, "profile", elsewhereID)

	newest.mustExchange(t)

	if got, _ := introspect(t, older.AccessToken); got.Active {
		t.Error("the older grant of the same user, client and resource is still active")
	}

	for name, tok := range keep {
		if got, _ := introspect(t, tok.AccessToken); !got.Active {
			t.Errorf("%s grant was ended", name)
		}
	}

	if got := revokedAtOf(t, elsewhereID); got != supersedeNull {
		t.Errorf("a grant of another resource has revoked_at %s, want NULL", got)
	}

	if got := scalar(t, "SELECT revoked_at IS NULL FROM agents WHERE id = ?", idAgentA); got != "1" {
		t.Errorf("the shared agent was revoked")
	}
}

// TestOAuthSupersedeFailedExchangeEndsNothing: an exchange the write refuses ends no other grant.
//
//nolint:paralleltest // shares one database
func TestOAuthSupersedeFailedExchangeEndsNothing(t *testing.T) {
	tests := []struct {
		name string
		// spoil makes the newer grant's exchange refused and returns the form to send.
		spoil func(t *testing.T, holder oauthHolder, newer approved) url.Values
	}{
		{name: "a wrong verifier", spoil: func(_ *testing.T, _ oauthHolder, newer approved) url.Values {
			form := newer.codeForm()
			form.Set("code_verifier", newPKCE().verifier)

			return form
		}},
		{name: "a wrong redirect URI", spoil: func(_ *testing.T, _ oauthHolder, newer approved) url.Values {
			form := newer.codeForm()
			form.Set(paramRedirectURI, newer.client.redirect+"/other")

			return form
		}},
		{name: "another client", spoil: func(t *testing.T, _ oauthHolder, newer approved) url.Values {
			t.Helper()

			form := newer.codeForm()
			form.Set(paramClientID, newOAuthClient(t).id)

			return form
		}},
		{name: "a revoked code", spoil: func(t *testing.T, holder oauthHolder, newer approved) url.Values {
			t.Helper()

			del(t, pathGrant+"/"+idOfToken(t, newer.code), holder.session).expect(t, "revoke", http.StatusOK, "")

			return newer.codeForm()
		}},
		{name: "a code past its life", spoil: func(t *testing.T, _ oauthHolder, newer approved) url.Values {
			t.Helper()

			seed(t, "UPDATE secrets SET created_at = created_at - ? WHERE id = ?", oauthCodeSeconds+60, idOfToken(t, newer.code))

			return newer.codeForm()
		}},
		{name: "a revoked agent", spoil: func(t *testing.T, _ oauthHolder, newer approved) url.Values {
			t.Helper()

			seed(t, "UPDATE agents SET revoked_at = strftime('%s','now') WHERE id = (SELECT agent_id FROM oauth_grants_v3 WHERE id = ?)",
				idOfToken(t, newer.code))

			return newer.codeForm()
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			holder := newOAuthHolder(t)
			client := newOAuthClient(t)

			older := consentFor(t, client, holder.session, newAgentChoice("older"))
			olderTokens := older.mustExchange(t)
			olderID := idOfToken(t, olderTokens.RefreshToken)

			newer := consentFor(t, client, holder.session, newAgentChoice("newer"))
			form := test.spoil(t, holder, newer)

			postForm(t, pathOAuthToken, form).expectOAuth(t, "the refused exchange", http.StatusBadRequest, "invalid_grant")

			if got := revokedAtOf(t, olderID); got != supersedeNull {
				t.Errorf("the older grant has revoked_at %s after a refused exchange, want NULL", got)
			}

			if got := revokedAtOf(t, accessSecretOf(t, olderID)); got != supersedeNull {
				t.Errorf("the older grant's access token has revoked_at %s after a refused exchange, want NULL", got)
			}

			if got, _ := introspect(t, olderTokens.AccessToken); !got.Active {
				t.Error("the older grant's access token stopped after a refused exchange")
			}

			mustTokens(t, older.refresh(t, olderTokens.RefreshToken))
		})
	}

	t.Run("a spent code", func(t *testing.T) {
		holder := newOAuthHolder(t)
		client := newOAuthClient(t)

		second := consentFor(t, client, holder.session, newAgentChoice("second"))
		second.mustExchange(t)

		third := consentFor(t, client, holder.session, newAgentChoice("third"))
		thirdTokens := third.mustExchange(t)

		second.exchange(t).expectOAuth(t, "a replayed code", http.StatusBadRequest, "invalid_grant")

		if got, _ := introspect(t, thirdTokens.AccessToken); !got.Active {
			t.Error("a replayed older code ended the newest grant")
		}
	})
}

// TestOAuthSupersedeEndsBothSecretsAndKeepsEarlierTimes: both secrets of an older grant are
// revoked, earlier revocation times are kept, and never-exchanged and expired grants are ended too.
//
//nolint:paralleltest // shares one database
func TestOAuthSupersedeEndsBothSecretsAndKeepsEarlierTimes(t *testing.T) {
	holder := newOAuthHolder(t)
	client := newOAuthClient(t)

	revokedAlready := consentFor(t, client, holder.session, newAgentChoice("revoked"))
	revokedTokens := revokedAlready.mustExchange(t)
	revokedID := idOfToken(t, revokedTokens.RefreshToken)

	accessRevoked := consentFor(t, client, holder.session, newAgentChoice("access revoked"))
	accessRevokedTokens := accessRevoked.mustExchange(t)
	accessRevokedID := idOfToken(t, accessRevokedTokens.RefreshToken)

	live := consentFor(t, client, holder.session, newAgentChoice("live"))
	liveTokens := live.mustExchange(t)
	liveID := idOfToken(t, liveTokens.RefreshToken)

	unexchanged := consentFor(t, client, holder.session, newAgentChoice("unexchanged"))
	unexchangedID := idOfToken(t, unexchanged.code)

	// Earlier revocation times are set behind the Worker's back, after the earlier exchanges
	// and before the last, so they are known.
	newest := consentFor(t, client, holder.session, newAgentChoice("newest"))
	newestID := idOfToken(t, newest.code)

	const early = 1_000_000_000

	seed(t, "UPDATE secrets SET revoked_at = ? WHERE id = ?", early, revokedID)
	seed(t, "UPDATE secrets SET revoked_at = ? WHERE id = ?", early, accessSecretOf(t, revokedID))
	seed(t, "UPDATE secrets SET revoked_at = NULL WHERE id IN (?, ?)", accessRevokedID, accessSecretOf(t, accessRevokedID))
	seed(t, "UPDATE secrets SET revoked_at = ? WHERE id = ?", early+1, accessSecretOf(t, accessRevokedID))

	_ = revokedTokens
	_ = accessRevokedTokens
	_ = liveTokens

	newest.mustExchange(t)

	for _, check := range []struct {
		what, id, want string
	}{
		{"an already revoked grant keeps its time", revokedID, strconv.Itoa(early)},
		{"its access token keeps its time", accessSecretOf(t, revokedID), strconv.Itoa(early)},
		{"an access token revoked alone keeps its time", accessSecretOf(t, accessRevokedID), strconv.Itoa(early + 1)},
	} {
		if got := revokedAtOf(t, check.id); got != check.want {
			t.Errorf("%s: revoked_at = %s, want %s", check.what, got, check.want)
		}
	}

	now := time.Now().Unix()

	for _, check := range []struct {
		what, id string
	}{
		{"a live grant", liveID}, {"its access token", accessSecretOf(t, liveID)},
		{"a grant whose access token was revoked alone", accessRevokedID},
		{"a grant that was never exchanged", unexchangedID},
	} {
		got := revokedAtOf(t, check.id)
		if got == supersedeNull {
			t.Errorf("%s was not revoked", check.what)

			continue
		}

		if at := parseInt(t, got); at < now-120 || at > now+5 {
			t.Errorf("%s: revoked_at = %d, want about now (%d)", check.what, at, now)
		}
	}

	if got := revokedAtOf(t, newestID); got != supersedeNull {
		t.Errorf("the newest grant has revoked_at %s, want NULL", got)
	}

	if got := revokedAtOf(t, accessSecretOf(t, newestID)); got != supersedeNull {
		t.Errorf("the newest grant's access token has revoked_at %s, want NULL", got)
	}

	unexchanged.exchange(t).expectOAuth(t, "an unexchanged code of a superseded grant", http.StatusBadRequest, "invalid_grant")
	expectNoOrphanSecrets(t)
}

// TestOAuthSupersedeFirstPartyLogins: signing in again at the trusted client ends the earlier
// login's grant and access token, with no agent involved.
//
//nolint:paralleltest // shares one database
func TestOAuthSupersedeFirstPartyLogins(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)

	signIn := func() (approved, tokens) {
		pair := newPKCE()
		query := loginQuery(client, pair)

		pending := loginPage(t, authorize(t, query))
		code := consentRedirect(t, consent(t, holder.session, pending, true, nil)).Query().Get("code")
		a := approved{client: client, pkce: pair, query: query, code: code}

		return a, a.mustExchange(t)
	}

	first, firstTokens := signIn()
	firstID := idOfToken(t, firstTokens.RefreshToken)

	if got, _ := introspect(t, firstTokens.AccessToken); !got.Active {
		t.Error("the first login's access token is not live")
	}

	second, secondTokens := signIn()
	secondID := idOfToken(t, secondTokens.RefreshToken)

	if got, _ := introspect(t, secondTokens.AccessToken); !got.Active {
		t.Error("the new login's access token is not live")
	}

	expectInactive(t, "the earlier login's access token", firstTokens.AccessToken)
	first.refresh(t, firstTokens.RefreshToken).expectOAuth(t, "the earlier login's refresh token", http.StatusBadRequest, "invalid_grant")

	if got := revokedAtOf(t, firstID); got == supersedeNull {
		t.Error("the earlier login's grant is not revoked")
	}

	if got := revokedAtOf(t, secondID); got != supersedeNull {
		t.Errorf("the new login's grant has revoked_at %s", got)
	}

	if got := scalar(t, "SELECT count(*) FROM oauth_grants_v3 WHERE id IN (?, ?) AND agent_id IS NOT NULL", firstID, secondID); got != "0" {
		t.Error("a login is held by an agent")
	}

	mustTokens(t, second.refresh(t, secondTokens.RefreshToken))
	expectNoOrphanSecrets(t)
}

// TestOAuthSupersedeRace: whichever of two newer grants' simultaneous exchanges finishes first,
// the newest consent is the only live grant afterwards.
//
//nolint:paralleltest // shares one database
func TestOAuthSupersedeRace(t *testing.T) {
	holder := newOAuthHolder(t)

	for round := range oaRaceRounds {
		client := newOAuthClient(t)

		oldest := consentFor(t, client, holder.session, newAgentChoice("oldest "+strconv.Itoa(round)))
		middle := consentFor(t, client, holder.session, newAgentChoice("middle "+strconv.Itoa(round)))
		newest := consentFor(t, client, holder.session, newAgentChoice("newest "+strconv.Itoa(round)))
		newestID := idOfToken(t, newest.code)

		all := []approved{oldest, middle, newest}
		allIDs := []string{idOfToken(t, oldest.code), idOfToken(t, middle.code), newestID}
		replies := oaRace(len(all), func(i int) reply { return all[i].exchange(t) })

		oaNo5xx(t, "an exchange", replies)

		if replies[2].status != http.StatusOK {
			t.Fatalf("round %d: the newest grant's exchange = %d %s, want 200", round, replies[2].status, replies[2].body)
		}

		tok := mustTokens(t, replies[2])

		if got, _ := introspect(t, tok.AccessToken); !got.Active {
			t.Errorf("round %d: the newest grant is not live", round)
		}

		if got := revokedAtOf(t, newestID); got != supersedeNull {
			t.Errorf("round %d: the newest grant has revoked_at %s", round, got)
		}

		for i := range all[:2] {
			if got := revokedAtOf(t, allIDs[i]); got == supersedeNull {
				t.Errorf("round %d: the older grant %d was not ended", round, i)
			}

			if replies[i].status == http.StatusOK {
				got, _ := introspect(t, mustTokens(t, replies[i]).AccessToken)
				if got.Active {
					t.Errorf("round %d: the older grant %d's access token is live after the newest was exchanged", round, i)
				}
			}
		}

		expectNoOrphanSecrets(t)
	}
}
