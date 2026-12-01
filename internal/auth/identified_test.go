//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test
package auth_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file holds the Identified and IdentifiedBearer credentials: the route that
// asks only who a credential speaks for (OpenID Connect's UserInfo), which takes
// the session cookie or an OAuth access token of ANY resource and never an API key,
// and an access token alone when a form is posted. What the credential resolves to
// is the OAuth scope it holds, which the principal carries as OAuthScope.

const (
	pathWho     = "/who"
	pathWhoForm = "/who-form"

	nameSession = "a session"

	bodyBearerUnauth = `{"error":"invalid_token","error_description":"not signed in"}` + "\n"
)

// identifiedRoutes is a GET that takes a session or a token and a POST of a form
// that takes a token alone, both answering failures in a protected resource's format.
func (r *rig) identifiedRoutes() []auth.Route {
	return []auth.Route{
		{
			Method: http.MethodGet, Path: pathWho, MaxBody: 0, Credential: auth.Identified,
			Errors: httpapi.ErrorsBearer, Handle: r.capture,
		},
		{
			Method: http.MethodPost, Path: pathWhoForm, MaxBody: 1 << 10, Credential: auth.IdentifiedBearer,
			Media: httpapi.MediaForm, Errors: httpapi.ErrorsBearer, Handle: r.capture,
		},
	}
}

// identifiedGet sends a GET of pathWho (or a form POST of pathWhoForm when form)
// presenting what a request carries.
func (r *rig) identifiedAt(path string, presented carried) *httptest.ResponseRecorder {
	r.t.Helper()

	method, contentType := http.MethodGet, "-"
	if path == pathWhoForm {
		method, contentType = http.MethodPost, "application/x-www-form-urlencoded"
	}

	httpReq := httptest.NewRequestWithContext(r.t.Context(), method, path, nil)
	if contentType != "-" {
		httpReq.Header.Set("Content-Type", contentType)
	}

	for _, value := range presented.headers {
		httpReq.Header.Add("Authorization", value)
	}

	for _, cookie := range presented.cookies {
		httpReq.AddCookie(cookie)
	}

	rec := httptest.NewRecorder()
	auth.Handler(r.identifiedRoutes(), r.deps()).ServeHTTP(rec, httpReq)

	return rec
}

// TestIdentifiedPrincipal: what a route sees for each credential it takes: the
// user, the agent (none for a session or a grant the user holds), the organization,
// the secret's kind and the OAuth scope: the token's own, as stored and never
// narrowed, whatever resource it is for, or the session's three words. A token holds
// no scope of authsu's API at this route.
//
//nolint:cyclop,funlen // the case table is the test; splitting it would only scatter the cases
func TestIdentifiedPrincipal(t *testing.T) {
	t.Parallel()

	type want struct {
		kind       string
		agent      string
		org        string
		oauthScope string
	}

	tests := map[string]struct {
		carry func(*rig) carried
		want  want
	}{
		nameSession: {
			func(r *rig) carried {
				issued := r.session()
				r.setSession(issued, func(row *store.ActiveSession) { row.OrgID = "org-1" })

				return carried{cookies: []*http.Cookie{sessionCookie(issued)}}
			},
			want{auth.KindSession, "", "org-1", auth.SessionOAuthScope},
		},
		"a token for the Auth resource": {
			func(r *rig) carried {
				issued := r.grant(grantSpec{scope: "openid profile org:read", org: "org-1", agentScopes: none})

				return carried{headers: []string{bearer(issued)}}
			},
			want{auth.KindOAuthAccess, agentOne, "org-1", "openid profile org:read"},
		},
		"a token for the App resource": {
			func(r *rig) carried {
				issued := r.grant(grantSpec{
					scope: "openid email pages:read", org: "org-2", resource: audience.ProductionApp, agentScopes: none,
				})

				return carried{headers: []string{bearer(issued)}}
			},
			want{auth.KindOAuthAccess, agentOne, "org-2", "openid email pages:read"},
		},
		"a token of a grant the user holds": {
			func(r *rig) carried {
				issued := r.grant(grantSpec{scope: "openid pages:read", org: "org-3", noAgent: true, resource: audience.ProductionApp})

				return carried{headers: []string{bearer(issued)}}
			},
			want{auth.KindOAuthAccess, "", "org-3", "openid pages:read"},
		},
		"a token whose scope the agent does not hold": {
			func(r *rig) carried {
				issued := r.grant(grantSpec{scope: "openid profile", agentScopes: none, org: "org-1"})

				return carried{headers: []string{bearer(issued)}}
			},
			want{auth.KindOAuthAccess, agentOne, "org-1", "openid profile"},
		},
	}

	for name, tt := range tests {
		for _, path := range []string{pathWho, pathWhoForm} {
			if path == pathWhoForm && name == nameSession {
				continue
			}

			t.Run(name+" at "+path, func(t *testing.T) {
				t.Parallel()

				r := newRig(t)
				rec := r.identifiedAt(path, tt.carry(r))

				if rec.Code != http.StatusOK || len(r.handled) != 1 {
					t.Fatalf("= %d %s after %d handled, want 200 and the route run once", rec.Code, rec.Body, len(r.handled))
				}

				got := r.handled[0].Principal

				if got.Kind != tt.want.kind || got.UserID != userID || got.AgentID != tt.want.agent ||
					got.OrgID != tt.want.org || got.OAuthScope != tt.want.oauthScope {
					t.Errorf("principal = %+v, want kind %s, agent %q, org %q and OAuth scope %q",
						got, tt.want.kind, tt.want.agent, tt.want.org, tt.want.oauthScope)
				}

				if tt.want.kind == auth.KindOAuthAccess && len(got.Scope) != 0 {
					t.Errorf("a token holds the scope list %v at an Identified route, want none", got.Scope)
				}
			})
		}
	}
}

// TestIdentifiedReadsWhatItShould: an Identified route resolves a token with the
// read of any resource and a session with the session's, never the read of authsu's
// API, and the form route never reads a session.
func TestIdentifiedReadsWhatItShould(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	issued := r.grant(grantSpec{scope: "openid", resource: audience.ProductionApp, agentScopes: none})

	if rec := r.identifiedAt(pathWho, carried{headers: []string{bearer(issued)}}); rec.Code != http.StatusOK {
		t.Fatalf("= %d %s", rec.Code, rec.Body)
	}

	if len(r.creds.calls) != 1 || r.creds.calls[0].kind != auth.KindOAuthAccess || r.creds.calls[0].resource != "" {
		t.Errorf("reads = %+v, want one read of a token that names no resource", r.creds.calls)
	}

	// The read of authsu's own API names the resource, and finds nothing of the app's.
	r2 := newRig(t)
	app := r2.grant(grantSpec{scope: "openid", resource: audience.ProductionApp, agentScopes: none})

	rec := r2.serveWith([]auth.Route{r2.getRoute(pathMe, auth.Authenticated, auth.Open())}, pathMe,
		[]string{bearer(app)}, nil)
	if rec.Code != http.StatusUnauthorized || len(r2.creds.calls) != 1 || r2.creds.calls[0].resource != authResourceURI {
		t.Errorf("= %d, reads %+v, want 401 after one read that names the Auth resource", rec.Code, r2.creds.calls)
	}
}

// TestIdentifiedRefusals: everything else is the one 401 of the route's format with
// its challenge: nothing, an API key, a session token in the header, a made-up token,
// both carriers, a token the store does not know, another scheme, and, on the form
// route, a cookie. The store is read only for a token or a session that is well-formed.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestIdentifiedRefusals(t *testing.T) {
	t.Parallel()

	type attempt struct {
		path  string
		carry func(*rig) carried
		reads []string
	}

	grantCarry := func(r *rig) carried {
		return carried{headers: []string{bearer(r.grant(grantSpec{scope: "openid", agentScopes: none}))}}
	}
	sessionCarry := func(r *rig) carried { return carried{cookies: []*http.Cookie{sessionCookie(r.session())}} }

	tests := map[string]attempt{
		"nothing": {pathWho, func(*rig) carried { return carried{} }, nil},
		"an API key": {pathWho, func(r *rig) carried {
			return carried{headers: []string{bearer(r.apiKey(bearerSpec{}))}}
		}, nil},
		"a session token in the header": {pathWho, func(r *rig) carried {
			return carried{headers: []string{"Bearer " + r.session().Token}}
		}, nil},
		"a refresh token in the header": {pathWho, func(r *rig) carried {
			return carried{headers: []string{"Bearer " + r.foreign(secret.TagOAuthRefresh)}}
		}, nil},
		"a code in the header": {pathWho, func(r *rig) carried {
			return carried{headers: []string{"Bearer " + r.foreign(secret.TagOAuthCode)}}
		}, nil},
		"garbage in the header": {pathWho, func(*rig) carried { return carried{headers: []string{"Bearer nope"}} }, nil},
		"another scheme": {pathWho, func(r *rig) carried {
			return carried{headers: []string{"Basic " + r.grant(grantSpec{scope: "openid", agentScopes: none}).Token}}
		}, nil},
		"two headers": {pathWho, func(r *rig) carried {
			h := bearer(r.grant(grantSpec{scope: "openid", agentScopes: none}))

			return carried{headers: []string{h, h}}
		}, nil},
		"a cookie and a token": {pathWho, func(r *rig) carried {
			c := grantCarry(r)
			c.cookies = []*http.Cookie{sessionCookie(r.session())}

			return c
		}, nil},
		"an access token in the cookie": {pathWho, func(r *rig) carried {
			return carried{cookies: []*http.Cookie{requestCookie(auth.CookieName, r.grant(grantSpec{scope: "openid", agentScopes: none}).Token)}}
		}, nil},
		"a token the store does not know": {pathWho, func(r *rig) carried {
			return carried{headers: []string{"Bearer " + r.foreign(secret.TagOAuthAccess)}}
		}, []string{auth.KindOAuthAccess}},
		"a session the store does not know": {pathWho, func(r *rig) carried {
			issued := r.session()
			r.unstore(issued)

			return carried{cookies: []*http.Cookie{sessionCookie(issued)}}
		}, []string{auth.KindSession}},
		"a cookie at the form route": {pathWhoForm, sessionCarry, nil},
		"a cookie and a token at the form route": {pathWhoForm, func(r *rig) carried {
			c := grantCarry(r)
			c.cookies = []*http.Cookie{sessionCookie(r.session())}

			return c
		}, nil},
		"an API key at the form route": {pathWhoForm, func(r *rig) carried {
			return carried{headers: []string{bearer(r.apiKey(bearerSpec{}))}}
		}, nil},
		"nothing at the form route": {pathWhoForm, func(*rig) carried { return carried{} }, nil},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			rec := r.identifiedAt(tt.path, tt.carry(r))

			if rec.Code != http.StatusUnauthorized || rec.Body.String() != bodyBearerUnauth ||
				rec.Header().Get("WWW-Authenticate") != httpapi.BearerChallenge {
				t.Errorf("= %d %q %q, want the one 401 in the bearer format with its challenge",
					rec.Code, rec.Body, rec.Header().Get("WWW-Authenticate"))
			}

			if len(r.handled) != 0 {
				t.Error("the route ran")
			}

			reads := make([]string, 0, len(r.creds.calls))
			for _, call := range r.creds.calls {
				reads = append(reads, call.kind)
			}

			if !slices.Equal(reads, tt.reads) {
				t.Errorf("reads = %v, want %v", reads, tt.reads)
			}
		})
	}
}

// TestIdentifiedOutage: a store that fails is a 503 in the route's format and with
// no challenge (it is no verdict on the credential), for a session and a token.
func TestIdentifiedOutage(t *testing.T) {
	t.Parallel()

	for name, carry := range map[string]func(*rig) carried{
		nameSession: func(r *rig) carried { return carried{cookies: []*http.Cookie{sessionCookie(r.session())}} },
		"a token": func(r *rig) carried {
			return carried{headers: []string{bearer(r.grant(grantSpec{scope: "openid", agentScopes: none}))}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			presented := carry(r)
			r.creds.err = apierr.Wrap(errDB, apierr.Unavailable, store.CodeSessionVerifyFailed, "sessions are temporarily unavailable")

			rec := r.identifiedAt(pathWho, presented)

			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("WWW-Authenticate") != "" ||
				!strings.Contains(rec.Body.String(), `"error":"temporarily_unavailable"`) {
				t.Errorf("= %d %v %q, want 503 in the bearer format with no challenge", rec.Code, rec.Header(), rec.Body)
			}
		})
	}
}

// TestIdentifiedNeedsNoDeploymentConfiguration: no origin is read to resolve a
// session or a token for UserInfo, since the token's own resource is not compared.
func TestIdentifiedNeedsNoDeploymentConfiguration(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.env = map[string]string{}
	issued := r.grant(grantSpec{scope: "openid", resource: audience.ProductionApp, agentScopes: none})

	rec := r.identifiedAt(pathWho, carried{headers: []string{bearer(issued)}})

	if rec.Code != http.StatusOK || r.envReads != 0 {
		t.Errorf("= %d %s after %d configuration reads, want 200 with none", rec.Code, rec.Body, r.envReads)
	}
}
