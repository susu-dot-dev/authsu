//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose; a constant or a line break per row would hide the table
package oauth_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/oauth"
	"github.com/susu-dot-dev/authsu/internal/secret"
)

// This file drives OpenID Connect's UserInfo endpoint (userinfo.go) through the
// real route boundary: GET and POST /oauth/userinfo, with the session cookie or an
// access token of any resource, over the fake store and real tokens issued by real
// logins and consents through the routes.

const (
	// challengeInvalid and challengeScope are the exact WWW-Authenticate values of
	// RFC 6750 section 3 that UserInfo's refusals carry.
	challengeInvalid = `Bearer realm="authsu", error="invalid_token"`
	challengeScope   = `Bearer realm="authsu", error="insufficient_scope"`

	// bodyInvalidToken and bodyInsufficient are the exact bodies of those refusals.
	bodyInvalidToken = `{"error":"invalid_token","error_description":"not signed in"}` + "\n"
	bodyInsufficient = `{"error":"insufficient_scope","error_description":"the access token does not carry the scope this needs"}` + "\n"
)

// requestCookieOf is the session cookie as a browser returns it: a name and a value.
func requestCookieOf(value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: "__Host-session", Value: value}
}

// userInfoRequest sends the UserInfo request of method with the credentials given.
func (r *rig) userInfo(method, authorization string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r.t.Helper()

	req := request{method: method, target: oauth.PathUserInfo, authorization: authorization, cookies: cookies, contentType: "-"}
	if method == http.MethodPost {
		req.contentType = formType
	}

	return r.serve(req)
}

// wantUserInfo asserts a 200 answer with exactly these members, not cached.
func wantUserInfo(t *testing.T, rec *httptest.ResponseRecorder, want map[string]any) {
	t.Helper()

	wantNotCachedJSON(t, rec, http.StatusOK)

	got := decodeObject(t, rec)

	if len(got) != len(want) {
		t.Errorf("claims = %v, want exactly %v", got, want)
	}

	for member, value := range want {
		if !reflect.DeepEqual(got[member], value) {
			t.Errorf("claim %s = %v, want %v", member, got[member], value)
		}
	}
}

// wantRefused asserts a refusal in RFC 6750's format: the status, the challenge
// and the exact body.
func wantRefused(t *testing.T, rec *httptest.ResponseRecorder, status int, challenge, body string) {
	t.Helper()

	if rec.Code != status || rec.Header().Get("WWW-Authenticate") != challenge || rec.Body.String() != body ||
		rec.Header().Get("Content-Type") != jsonType || rec.Header().Get("Cache-Control") != noStore {
		t.Errorf("= %d %q %q %q, want %d %q %q", rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body,
			rec.Header().Get("Content-Type"), status, challenge, body)
	}
}

// loginAt runs a whole first-party login (a grant the user holds) for the resource
// with scopes, and returns its tokens.
func loginAt(t *testing.T, r *rig, target, scopes string) tokenBody {
	t.Helper()

	params := trustedParams(target)
	params.Set("scope", scopes)

	return loginTokens(t, r, params)
}

// consentAt runs a whole third-party grant (held by an agent) for the resource with
// scopes, and returns its tokens.
func consentAt(t *testing.T, r *rig, target, scopes string) tokenBody {
	t.Helper()

	params := authorizeParams()
	params.Set("resource", target)
	params.Set("scope", scopes)

	cookie, _ := r.signIn(userA)
	code := redirectOf(t, r.consent(cookie, approval(t, wantConsentRedirect(t, r, r.authorize(params)), "A")),
		redirectURL).Get("code")

	return wantTokens(t, r.postForm(oauth.PathToken, codeForm(code)))
}

// userInfoClaims is the claims an access token of a login with the scope gets, for
// userA, whose organization is orgA and whose profile is profileBoth.
func userInfoClaims(held string, agent bool) map[string]any {
	claims := map[string]any{"sub": userA, "oid": orgA}

	if agent {
		claims["act"] = map[string]any{"sub": newAgentID}
	}

	if strings.Contains(" "+held+" ", " profile ") {
		claims["name"] = "Alice A"
	}

	if strings.Contains(" "+held+" ", " email ") {
		claims["email"], claims["email_verified"] = "alice@example.com", false
	}

	return claims
}

// TestUserInfoClaimsFollowTheScope: for an access token of any resource, of a
// grant the user holds or one an agent holds, the claims are exactly sub and oid,
// act only when an agent holds the grant, name only with profile, and email with
// email_verified false only with email: nothing else is ever sent, and the answer
// is the same by GET and by POST.
func TestUserInfoClaimsFollowTheScope(t *testing.T) {
	t.Parallel()

	scopes := map[string]string{
		"openid and a scope of the resource": "openid %s",
		"openid and profile":                 "openid profile %s",
		"openid and email":                   "openid email %s",
		"openid, profile and email":          "openid profile email %s",
		"the claims first":                   "email profile openid %s",
	}

	for _, target := range []string{appResourceURL, authResourceURL} {
		for _, agent := range []bool{false, true} {
			for name, held := range scopes {
				for _, method := range []string{http.MethodGet, http.MethodPost} {
					t.Run(strings.Join([]string{target, map[bool]string{true: "agent", false: "user"}[agent], name, method}, " "), func(t *testing.T) {
						t.Parallel()

						held := strings.ReplaceAll(held, "%s", ownScope(target))

						r := trustedRig(t)

						var tokens tokenBody
						if agent {
							tokens = consentAt(t, r, target, held)
						} else {
							tokens = loginAt(t, r, target, held)
						}

						rec := r.userInfo(method, "Bearer "+tokens.access)

						wantUserInfo(t, rec, userInfoClaims(held, agent))

						if len(r.logged) != 0 {
							t.Errorf("logged %v", r.loggedCodes())
						}
					})
				}
			}
		}
	}
}

// TestUserInfoOfASession: the session cookie holds openid, profile and email: a
// person who is signed in is described by every claim, and there is never an act.
// The POST takes no cookie.
func TestUserInfoOfASession(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	cookie, _ := r.signIn(userA)

	wantUserInfo(t, r.userInfo(http.MethodGet, "", cookie), userInfoClaims("openid profile email", false))

	// A cookie cannot authenticate a form POST: it is refused as no credential.
	rec := r.userInfo(http.MethodPost, "", cookie)
	wantRefused(t, rec, http.StatusUnauthorized, challengeInvalid, bodyInvalidToken)
}

// TestUserInfoReadsTheProfileLive: the name and email are the stored profile's, so
// a profile that cannot be used is no claim and not a failure, as for an ID token.
func TestUserInfoReadsTheProfileLive(t *testing.T) {
	t.Parallel()

	for name, tt := range profileCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			r.store.profiles[userA] = tt.profile
			cookie, _ := r.signIn(userA)

			rec := r.userInfo(http.MethodGet, "", cookie)

			wantNotCachedJSON(t, rec, http.StatusOK)

			claims := decodeObject(t, rec)
			if claims["sub"] != userA || claims["oid"] != orgA {
				t.Errorf("claims = %v", claims)
			}

			wantClaims(t, claims, tt.want, tt.absent)
		})
	}
}

// TestUserInfoOpenIDOnlyNeedsNoProfile: an access token whose scope holds neither
// profile nor email reads no profile at all, so the claims are the subject and the
// organization without the store being asked.
func TestUserInfoOpenIDOnlyNeedsNoProfile(t *testing.T) {
	t.Parallel()

	r := trustedRig(t)
	tokens := loginAt(t, r, appResourceURL, "openid pages:read")

	before := len(r.store.calls)

	wantUserInfo(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access), userInfoClaims("openid", false))

	for _, call := range r.store.calls[before:] {
		if call.op == opUserProfile {
			t.Error("the profile was read for a token that holds neither profile nor email")
		}
	}
}

// TestUserInfoWithoutOpenID: UserInfo is what the openid scope opens. A live token
// that was not issued with it, of either resource, a grant's own or an exchange's,
// is 403 insufficient_scope with the challenge that says so.
func TestUserInfoWithoutOpenID(t *testing.T) {
	t.Parallel()

	issuing := map[string]func(*rig) string{
		"an app token without openid": func(r *rig) string {
			return loginAt(r.t, r, appResourceURL, "profile email pages:read").access
		},
		"an app token of an agent's grant": func(r *rig) string { return consentAt(r.t, r, appResourceURL, "pages:read").access },
		"an auth token without openid":     func(r *rig) string { return loginAt(r.t, r, authResourceURL, "email org:read").access },
		"an agent's auth token":            func(r *rig) string { return consentAt(r.t, r, authResourceURL, "profile org:read").access },
		"an exchanged token (org:read ...)": func(r *rig) string {
			subject := loginAt(r.t, r, appResourceURL, "openid profile email pages:read").access
			ex := &exchangeRig{rig: r, subject: subject}

			return wantExchange(r.t, ex.post(ex.exchangeForm(), ""), allowedScopes)
		},
	}

	for name, issue := range issuing {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(name+" "+method, func(t *testing.T) {
				t.Parallel()

				r := trustedRig(t)
				token := issue(r)

				before := len(r.store.calls)
				rec := r.userInfo(method, "Bearer "+token)

				wantRefused(t, rec, http.StatusForbidden, challengeScope, bodyInsufficient)

				// A refusal says nothing about the token and reads no profile.
				for _, call := range r.store.calls[before:] {
					if call.op == opUserProfile {
						t.Error("the profile was read for a token that may not ask")
					}
				}
			})
		}
	}
}

// TestUserInfoRefusesWhatIsNotLive: an unknown token, a refresh token, a code, a
// made-up token of each kind, a token that expired, one that was revoked, one whose
// grant, agent or account was revoked, and an API key are all the one answer of a
// credential that is not valid, 401 invalid_token, byte for byte what no credential
// at all is told, so UserInfo is no oracle.
func TestUserInfoRefusesWhatIsNotLive(t *testing.T) {
	t.Parallel()

	type endIt func(*testing.T, *rig, tokenBody)

	endings := map[string]endIt{
		"the token expires": func(_ *testing.T, r *rig, _ tokenBody) { r.now = r.now.Add(auth.AccessTokenLifetime + time.Second) },
		"the client revokes the access token": func(t *testing.T, r *rig, b tokenBody) {
			t.Helper()

			wantRevoked(t, r.postForm(oauth.PathRevoke, revokeForm(b.access, clientURL)))
		},
		"the client revokes the refresh token": func(t *testing.T, r *rig, b tokenBody) {
			t.Helper()

			wantRevoked(t, r.postForm(oauth.PathRevoke, revokeForm(b.refresh, clientURL)))
		},
		"the user revokes the grant": func(t *testing.T, r *rig, _ tokenBody) {
			t.Helper()

			cookie, _ := r.signIn(userA)
			if rec := r.as(cookie, http.MethodDelete, grantPath(r.store.rows[0].grant.ID)); rec.Code != http.StatusOK {
				t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
			}
		},
		"the agent is revoked":   func(_ *testing.T, r *rig, _ tokenBody) { r.store.revokedAgents[r.store.rows[0].grant.AgentID] = true },
		"the account is revoked": func(_ *testing.T, r *rig, _ tokenBody) { r.store.inactiveUsers[userA] = true },
	}

	for name, end := range endings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			tokens := consentAt(t, r, authResourceURL, "openid profile email org:read")

			wantUserInfo(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access), userInfoClaims("openid profile email", true))

			end(t, r, tokens)

			wantRefused(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access), http.StatusUnauthorized, challengeInvalid, bodyInvalidToken)
			wantRefused(t, r.userInfo(http.MethodPost, "Bearer "+tokens.access), http.StatusUnauthorized, challengeInvalid, bodyInvalidToken)
		})
	}

	// A user-held grant too, and a grant for the app.
	t.Run("a revoked account of a login", func(t *testing.T) {
		t.Parallel()

		r := trustedRig(t)
		tokens := loginAt(t, r, appResourceURL, "openid profile")
		r.store.inactiveUsers[userA] = true

		wantRefused(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access), http.StatusUnauthorized, challengeInvalid, bodyInvalidToken)
	})
}

// TestUserInfoIsNotNarrowedByTheAgent: what an agent's token learns at UserInfo is
// the token's own scope and nothing the agent's stored list says. An agent whose
// list is empty, holds none of the scopes the token names, was narrowed after the
// grant or is damaged still gets the claims of the token's scope, with act naming
// it, because UserInfo reads OAuth words (openid, profile, email) and no authsu
// scope, and the agent's list limits what it may do at authsu's API alone.
func TestUserInfoIsNotNarrowedByTheAgent(t *testing.T) {
	t.Parallel()

	const held = "openid profile email org:read"

	lists := map[string]func(*rig, string){
		"an empty list":      func(r *rig, agent string) { r.store.agentScopes[agent] = nil },
		"a list of others":   func(r *rig, agent string) { r.store.agentScopes[agent] = []string{"agent:read"} },
		"a damaged list":     func(r *rig, agent string) { r.creds.damaged = map[string]string{agent: "not json"} },
		"a narrowed list":    func(r *rig, agent string) { r.store.agentScopes[agent] = []string{"directory:read"} },
		"the list unchanged": func(*rig, string) {},
	}

	for name, narrow := range lists {
		for _, target := range []string{appResourceURL, authResourceURL} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				t.Run(strings.Join([]string{name, target, method}, " "), func(t *testing.T) {
					t.Parallel()

					r := newRig(t)
					tokens := consentAt(t, r, target, strings.ReplaceAll(held, "org:read", ownScope(target)))

					narrow(r, r.store.rows[0].grant.AgentID)

					wantUserInfo(t, r.userInfo(method, "Bearer "+tokens.access), userInfoClaims(held, true))
				})
			}
		}
	}
}

// TestUserInfoNamesTheAgentOnlyForItsOwnGrant: act is the agent that holds the
// grant of the presented token and no other: the agent an existing grant was made
// for is named by its own token, a grant the user holds names none, and a session
// names none, whatever agents the user has.
func TestUserInfoNamesTheAgentOnlyForItsOwnGrant(t *testing.T) {
	t.Parallel()

	held := "openid profile " + ownScope(authResourceURL)

	t.Run("a new agent", func(t *testing.T) {
		t.Parallel()

		r := newRig(t)
		tokens := consentAt(t, r, authResourceURL, held)

		wantUserInfo(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access), userInfoClaims("openid profile", true))

		if r.store.rows[0].grant.AgentID != newAgentID {
			t.Errorf("the grant's agent = %q, want %q", r.store.rows[0].grant.AgentID, newAgentID)
		}
	})

	t.Run("a grant the user holds, with an agent that exists", func(t *testing.T) {
		t.Parallel()

		r := trustedRig(t)
		tokens := loginAt(t, r, authResourceURL, held)

		wantUserInfo(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access), userInfoClaims("openid profile", false))

		if r.store.rows[0].grant.AgentID != "" {
			t.Errorf("a grant the user holds has agent %q", r.store.rows[0].grant.AgentID)
		}
	})

	t.Run("a session", func(t *testing.T) {
		t.Parallel()

		r := newRig(t)
		cookie, _ := r.signIn(userA)

		wantUserInfo(t, r.userInfo(http.MethodGet, "", cookie), userInfoClaims("openid profile email", false))
	})
}

// TestUserInfoRefusesEveryOtherCredential: no credential, a malformed header, an
// API key, a session or a refresh token in the header, a made-up token, a token
// of another kind, both a cookie and a token, and a cookie that names nothing are
// the one 401 invalid_token, and none asks the store for a profile.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestUserInfoRefusesEveryOtherCredential(t *testing.T) {
	t.Parallel()

	type attempt struct {
		authorization string
		cookies       func(*rig) []*http.Cookie
	}

	live := func(r *rig) string { return "Bearer " + consentAt(t, r, authResourceURL, "openid profile").access }
	signed := func(r *rig) []*http.Cookie { c, _ := r.signIn(userA); return []*http.Cookie{c} }

	tests := map[string]func(*rig) attempt{
		"no credential":      func(*rig) attempt { return attempt{} },
		"an API key":         func(r *rig) attempt { return attempt{authorization: r.signInKey(userA, "")} },
		"an agent's API key": func(r *rig) attempt { return attempt{authorization: r.signInKey(userA, agentA1)} },
		"a made-up access token": func(*rig) attempt {
			return attempt{authorization: "Bearer " + tokenOf2(secret.TagOAuthAccess)}
		},
		"a refresh token": func(*rig) attempt {
			return attempt{authorization: "Bearer " + tokenOf2(secret.TagOAuthRefresh)}
		},
		"a code": func(*rig) attempt { return attempt{authorization: "Bearer " + tokenOf2(secret.TagOAuthCode)} },
		"a session token in the header": func(*rig) attempt {
			return attempt{authorization: "Bearer " + tokenOf2(secret.TagSession)}
		},
		"garbage":         func(*rig) attempt { return attempt{authorization: "Bearer not-a-token"} },
		"another scheme":  func(r *rig) attempt { return attempt{authorization: "Basic " + strings.TrimPrefix(live(r), "Bearer ")} },
		"an empty header": func(*rig) attempt { return attempt{authorization: "Bearer "} },
		"a cookie and a live token": func(r *rig) attempt {
			return attempt{authorization: live(r), cookies: signed}
		},
		"a cookie and an API key": func(r *rig) attempt {
			return attempt{authorization: r.signInKey(userA, ""), cookies: signed}
		},
		"a cookie that names no session": func(*rig) attempt {
			return attempt{cookies: func(*rig) []*http.Cookie {
				return []*http.Cookie{requestCookieOf(tokenOf2(secret.TagSession))}
			}}
		},
		"an access token in the cookie": func(*rig) attempt {
			return attempt{cookies: func(*rig) []*http.Cookie {
				return []*http.Cookie{requestCookieOf(tokenOf2(secret.TagOAuthAccess))}
			}}
		},
	}

	for name, build := range tests {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(name+" "+method, func(t *testing.T) {
				t.Parallel()

				r := newRig(t)
				got := build(r)

				var cookies []*http.Cookie
				if got.cookies != nil {
					cookies = got.cookies(r)
				}

				before := len(r.store.calls)
				rec := r.userInfo(method, got.authorization, cookies...)

				wantRefused(t, rec, http.StatusUnauthorized, challengeInvalid, bodyInvalidToken)

				for _, call := range r.store.calls[before:] {
					if call.op == opUserProfile {
						t.Error("the profile was read for a request without a valid credential")
					}
				}
			})
		}
	}
}

// TestUserInfoRefusesTwoAuthorizationHeaders: a request that sends the header twice
// is ambiguous and is refused, as everywhere.
func TestUserInfoRefusesTwoAuthorizationHeaders(t *testing.T) {
	t.Parallel()

	r := trustedRig(t)
	token := "Bearer " + loginAt(t, r, authResourceURL, "openid org:read").access

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, oauth.PathUserInfo, nil)
	req.Header.Add("Authorization", token)
	req.Header.Add("Authorization", token)

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)

	wantRefused(t, rec, http.StatusUnauthorized, challengeInvalid, bodyInvalidToken)
}

// TestUserInfoMethodsAndMedia: only GET and POST answer, with Allow naming both and
// the failure in the route's format; the POST needs a form, and a JSON body is
// refused before the credential is read.
func TestUserInfoMethodsAndMedia(t *testing.T) {
	t.Parallel()

	// Each case has a rig of its own: a rig is no more than one request at a time.
	sendTo := func(t *testing.T, req request) *httptest.ResponseRecorder {
		t.Helper()

		r := trustedRig(t)
		req.target, req.authorization = oauth.PathUserInfo, "Bearer "+loginAt(t, r, authResourceURL, "openid org:read").access

		return r.serve(req)
	}

	for _, method := range []string{http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			rec := sendTo(t, request{method: method, contentType: "-"})

			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, POST" ||
				rec.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("= %d Allow %q Authenticate %q, want 405 with GET, POST and no challenge",
					rec.Code, rec.Header().Get("Allow"), rec.Header().Get("WWW-Authenticate"))
			}
		})
	}

	t.Run("a POST as JSON", func(t *testing.T) {
		t.Parallel()

		rec := sendTo(t, request{method: http.MethodPost, contentType: jsonType, body: "{}"})

		if rec.Code != http.StatusUnsupportedMediaType || rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("= %d %q, want 415 and no challenge", rec.Code, rec.Body)
		}
	})

	t.Run("a POST as a form with a body", func(t *testing.T) {
		t.Parallel()

		// The token is read from the header alone: a body parameter is ignored.
		rec := sendTo(t, request{
			method: http.MethodPost, contentType: formType, body: url.Values{"access_token": {"x"}}.Encode(),
		})

		wantUserInfo(t, rec, map[string]any{"sub": userA, "oid": orgA})
	})

	t.Run("a body too large", func(t *testing.T) {
		t.Parallel()

		rec := sendTo(t, request{
			method: http.MethodPost, contentType: formType, body: strings.Repeat("a", oauth.MaxUserInfoBody+1),
		})

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("= %d %q, want 413", rec.Code, rec.Body)
		}
	})
}

// TestUserInfoOutages: a failure of the store while the credential is read is 503
// and never a sign-out, and a failure of the profile read is the store's own
// classified failure, with no cause in the response. An account revoked between the
// two reads is a 401.
func TestUserInfoOutages(t *testing.T) {
	t.Parallel()

	t.Run("the profile read fails", func(t *testing.T) {
		t.Parallel()

		r := newRig(t)
		cookie, _ := r.signIn(userA)
		r.store.failure = apierr.New(apierr.Unavailable, "user_lookup_failed", "users are temporarily unavailable")

		rec := r.userInfo(http.MethodGet, "", cookie)

		if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "database") {
			t.Errorf("= %d %q, want 503 without a cause", rec.Code, rec.Body)
		}

		if rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("a 503 carries the challenge %q", rec.Header().Get("WWW-Authenticate"))
		}
	})

	t.Run("the account is revoked between the credential and the profile", func(t *testing.T) {
		t.Parallel()

		r := newRig(t)
		cookie, _ := r.signIn(userA)

		// The session still resolves (the credential store is its own), and the
		// profile read, which carries the revocation condition, finds nobody.
		r.store.inactiveUsers[userA] = true

		wantRefused(t, r.userInfo(http.MethodGet, "", cookie), http.StatusUnauthorized, challengeInvalid, bodyInvalidToken)
	})
}

// TestUserInfoNeverCarriesAuthority: the claims hold no role, no capability and no
// expiry, whatever the credential.
func TestUserInfoNeverCarriesAuthority(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	cookie, _ := r.signIn(userA)

	claims := decodeObject(t, r.userInfo(http.MethodGet, "", cookie))
	for _, member := range []string{"role", "capabilities", "expiresAt", "exp", "iat", "scope", "userId", "orgId"} {
		if _, found := claims[member]; found {
			t.Errorf("UserInfo carries %s: %v", member, claims)
		}
	}
}
