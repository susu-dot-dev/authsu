//go:build e2e

//nolint:goconst,funlen,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// What a grant carries and how it can change: refresh may narrow its scope but never
// widen it, and the ID token exists only when asked for. See docs/oauth_design.md.

import (
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestOAuthRefreshScope: a refresh may ask for the grant's scope or less; anything else is
// invalid_scope and rotates nothing, so the same refresh token works afterwards.
//
//nolint:paralleltest // shares one database
func TestOAuthRefreshScope(t *testing.T) {
	holder := newOAuthHolder(t)
	client := newOAuthClient(t)

	a := approve(t, client, holder.session, newAgentChoice("scoped"))
	current := a.mustExchange(t)

	refresh := func(scope string, extra url.Values) reply {
		form := a.refreshForm(current.RefreshToken)
		if scope != "" {
			form.Set("scope", scope)
		}

		maps.Copy(form, extra)

		return postForm(t, pathOAuthToken, form)
	}

	for _, tt := range []struct{ name, scope string }{
		{"a scope of another resource", "default:user"},
		{"an unknown scope", "mcp:delete"},
		{"only openid", "openid"},
		{"a repeated scope", strings.Repeat("mcp:read ", 2)},
		{"a scope that is a lookalike", "mcp:read2"},
	} {
		refresh(tt.scope, nil).expectOAuth(t, tt.name, http.StatusBadRequest, "invalid_scope")
	}

	refresh("", url.Values{paramResource: {"https://elsewhere.example/mcp"}}).
		expectOAuth(t, "a resource that is not the grant's", http.StatusBadRequest, "invalid_target")

	if got := mustTokens(t, refresh("", nil)); got.Scope != oauthScopes {
		t.Errorf("a refresh with no scope = %q, want the grant's %q", got.Scope, oauthScopes)
	} else {
		current = got
	}

	narrow := mustTokens(t, refresh("mcp:read", nil))
	if narrow.Scope != "mcp:read" {
		t.Errorf("a refresh for mcp:read answered with scope %q", narrow.Scope)
	}

	if got, _ := introspect(t, narrow.AccessToken); !got.Active || got.Scope != "mcp:read" {
		t.Errorf("the narrowed access token introspects as %+v, want active with mcp:read", got)
	}

	expectInactive(t, "the access token that was replaced by the narrower one", current.AccessToken)

	current = narrow

	// A narrowed access token does not narrow the grant.
	wide := postRaw(t, pathOAuthToken,
		"grant_type=refresh_token&client_id="+url.QueryEscape(client.id)+"&refresh_token="+url.QueryEscape(current.RefreshToken)+
			"&scope=mcp:write+mcp:read&resource="+url.QueryEscape(oauthResource))
	widened := mustTokens(t, wide)

	if got, _ := introspect(t, widened.AccessToken); !got.Active || strings.Fields(got.Scope)[0] != "mcp:write" || len(strings.Fields(got.Scope)) != 2 {
		t.Errorf("a refresh for both scopes introspects as %+v", got)
	}

	only := approveWith(t, newOAuthClient(t), holder.session, newAgentChoice("read only"),
		func(q url.Values) { q.Set("scope", "mcp:read") })
	first := only.mustExchange(t)

	if first.Scope != "mcp:read" || first.IDToken != "" {
		t.Errorf("the exchange of an mcp:read grant = scope %q, id_token %q", first.Scope, first.IDToken)
	}

	form := only.refreshForm(first.RefreshToken)
	form.Set("scope", "mcp:read mcp:write")
	postForm(t, pathOAuthToken, form).expectOAuth(t, "a refresh for more than the grant holds", http.StatusBadRequest, "invalid_scope")

	form.Set("scope", "mcp:write")
	postForm(t, pathOAuthToken, form).expectOAuth(t, "a refresh for a scope the grant lacks", http.StatusBadRequest, "invalid_scope")

	form.Set("scope", "mcp:read openid")
	if got := postForm(t, pathOAuthToken, form); got.status == http.StatusOK && !strings.Contains(got.body, `"scope":"mcp:read`) {
		t.Errorf("a refresh naming openid on a grant without it = %d %s", got.status, got.body)
	}

	again := only.refreshForm(first.RefreshToken)
	if got := postForm(t, pathOAuthToken, again); got.status != http.StatusOK && got.oauthError() != "invalid_grant" {
		t.Errorf("a refresh after refusals = %d %s", got.status, got.body)
	}
}

// TestOAuthIDTokenVariants: the ID token exists only when openid was asked for and carries
// a nonce only if one was sent (TinyGo's encoding of an absent member).
//
//nolint:paralleltest // shares one database
func TestOAuthIDTokenVariants(t *testing.T) {
	holder := newOAuthHolder(t)
	pub, kid := oaPublicKey(t)

	for _, tt := range []struct {
		name    string
		mutate  func(url.Values)
		scope   string
		idToken bool // an ID token is issued
		claims  int  // how many claims it has
	}{
		{"openid and a nonce", nil, oauthScopes, true, idTokenBase + 1},
		{"openid and no nonce", func(q url.Values) { q.Del(paramNonce) }, oauthScopes, true, idTokenBase},
		{"a nonce and no openid", func(q url.Values) { q.Set("scope", "mcp:read mcp:write") }, "mcp:read mcp:write", false, 0},
		{"no scope at all", func(q url.Values) { q.Del("scope") }, oauthDefaultScopes, false, 0},
		{"only one scope and openid", func(q url.Values) { q.Set("scope", "openid mcp:write") }, "openid mcp:write", true, idTokenBase + 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := approveWith(t, newOAuthClient(t), holder.session, newAgentChoice("id token"), tt.mutate)
			got := a.mustExchange(t)

			if got.Scope != tt.scope {
				t.Errorf("scope = %q, want %q", got.Scope, tt.scope)
			}

			if !tt.idToken {
				if got.IDToken != "" || strings.Contains(a.exchange(t).body, "id_token") {
					t.Errorf("an ID token was issued without openid: %q", got.IDToken)
				}

				return
			}

			claims := oaVerifyJWT(t, got.IDToken, pub, kid)
			if len(claims) != tt.claims {
				t.Errorf("claims = %v, want %d", claims, tt.claims)
			}

			if want := scalar(t, "SELECT org_id FROM users WHERE id = ?", holder.userID); claims["oid"] != want || want == "" {
				t.Errorf("oid claim = %v, want the user's org %q", claims["oid"], want)
			}

			_, hasNonce := claims["nonce"]
			if want := a.query.Get(paramNonce) != ""; hasNonce != want {
				t.Errorf("nonce claim present = %v, want %v", hasNonce, want)
			}

			if refreshed := mustTokens(t, a.refresh(t, got.RefreshToken)); refreshed.IDToken != "" {
				t.Errorf("a refresh issued an ID token")
			}
		})
	}
}

// TestOAuthGrantBeforeExchange: a grant the user revokes before its code is
// exchanged is listed, revoked, and never yields a token.
//
//nolint:paralleltest // shares one database
func TestOAuthGrantBeforeExchange(t *testing.T) {
	holder := newOAuthHolder(t)
	a := approve(t, newOAuthClient(t), holder.session, newAgentChoice("unexchanged"))
	grant := idOfToken(t, a.code)

	list := get(t, pathGrant, holder.session)
	if list.status != http.StatusOK || !strings.Contains(list.body, grant) {
		t.Fatalf("the grant of an unexchanged code is not listed: %d %s", list.status, list.body)
	}

	del(t, pathGrant+"/"+grant, holder.session).expect(t, "revoking an unexchanged grant", http.StatusOK, "")
	a.exchange(t).expectOAuth(t, "the code of a revoked grant", http.StatusBadRequest, "invalid_grant")
	expectCount(t, "secrets WHERE kind = ?", "0", kindOAuthAccess)
}

// idTokenBase is how many claims every ID token has; a nonce is one more.
const idTokenBase = 8

// TestOAuthOrganizationClaimIsTheUsers: the oid of an ID token and of an introspection
// answer is the signed-in account's organization, never another account's.
//
//nolint:paralleltest // shares one database
func TestOAuthOrganizationClaimIsTheUsers(t *testing.T) {
	holder := newOAuthHolder(t)
	other, otherSession := secondUser(t)
	pub, kid := oaPublicKey(t)

	orgOf := func(user string) string { return scalar(t, "SELECT org_id FROM users WHERE id = ?", user) }

	if orgOf(holder.userID) == orgOf(other) {
		t.Fatalf("both users belong to organization %s: the test cannot tell them apart", orgOf(other))
	}

	for name, tt := range map[string]struct{ session, user string }{
		"the first user":  {holder.session, holder.userID},
		"the second user": {otherSession, other},
	} {
		t.Run(name, func(t *testing.T) {
			a := approveWith(t, newOAuthClient(t), tt.session, newAgentChoice("org claim"), nil)
			got := a.mustExchange(t)
			want := orgOf(tt.user)

			if claims := oaVerifyJWT(t, got.IDToken, pub, kid); claims["sub"] != tt.user || claims["oid"] != want || want == "" {
				t.Errorf("ID token sub %v, oid %v, want %s and %q", claims["sub"], claims["oid"], tt.user, want)
			}

			if live, _ := introspect(t, got.AccessToken); live.Sub != tt.user || live.Oid != want {
				t.Errorf("introspection sub %q, oid %q, want %s and %q", live.Sub, live.Oid, tt.user, want)
			}
		})
	}
}
