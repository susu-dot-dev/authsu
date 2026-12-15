//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package auth_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
)

var errBoom = errors.New("something nobody classified")

// patternItemTarget is a request to the route that declares no challenge.
const patternItemTarget = "/items/00000000-0000-7000-8000-000000000001"

// bearerOf is the Authorization header that presents a credential.
func bearerOf(issued auth.Issued) string { return "Bearer " + issued.Token }

// challengeOf is a Challenge that always answers text.
func challengeOf(text string) func(func(string) string) string {
	return func(func(string) string) string { return text }
}

// TestChallengeIsSentOnlyWithTheRoutes401: a route's Challenge rides on a 401 of the boundary and
// on nothing else, so a 403 or a 404 never says where to sign in.
func TestChallengeIsSentOnlyWithTheRoutes401(t *testing.T) {
	t.Parallel()

	const challenge = `Bearer resource_metadata="https://auth.example.com/x"`

	routes := func(r *rig) []auth.Route {
		open := r.getRoute(pathMe, auth.Authenticated, auth.Open())
		open.Challenge = challengeOf(challenge)

		scoped := r.getRoute(pathAdmin, auth.Authenticated, auth.Open().Sessions())
		scoped.Challenge = challengeOf(challenge)

		plain := r.getRoute(patternItem, auth.Authenticated, auth.Open())

		return []auth.Route{open, scoped, plain}
	}

	tests := map[string]struct {
		target string
		// carry is what the request presents.
		carry  func(*rig) request
		status int
		want   string
	}{
		"no credential": {pathMe, nil, http.StatusUnauthorized, challenge},
		"a cookie that names no session": {pathMe, func(*rig) request {
			return request{cookies: []*http.Cookie{requestCookie(auth.CookieName, "nope")}}
		}, http.StatusUnauthorized, challenge},
		"a credential the route refuses is a 403": {pathAdmin, func(r *rig) request {
			return request{authorization: bearerOf(r.apiKey(bearerSpec{}))}
		}, http.StatusForbidden, ""},
		"a route with none declared": {patternItemTarget, nil, http.StatusUnauthorized, ""},
		"a path that is no route":    {"/nowhere", nil, http.StatusNotFound, ""},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)

			req := request{method: "", target: "", body: "", contentType: "", cookies: nil, authorization: "", cancelled: false}
			if tt.carry != nil {
				req = tt.carry(r)
			}

			req.method, req.target = http.MethodGet, tt.target

			rec := r.serve(routes(r), req)

			if rec.Code != tt.status || rec.Header().Get("WWW-Authenticate") != tt.want {
				t.Errorf("= %d %q, want %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"), tt.status, tt.want)
			}
		})
	}
}

// TestChallengeReadsTheRequestsEnvironment: the route builds its challenge from the deployment's
// settings of the request, so it is never stale.
func TestChallengeReadsTheRequestsEnvironment(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	route := r.getRoute(pathMe, auth.Authenticated, auth.Open())
	route.Challenge = func(getenv func(string) string) string { return "Bearer " + getenv("API_ORIGIN") }

	rec := r.serve([]auth.Route{route}, request{method: http.MethodGet, target: pathMe})

	if got := rec.Header().Get("WWW-Authenticate"); !strings.HasSuffix(got, apiOrigin) {
		t.Errorf("WWW-Authenticate = %q, want it built from API_ORIGIN %q", got, apiOrigin)
	}
}

// TestAHandlerRefusalIsNotChallenged: the challenge belongs to the boundary's own refusals, which
// say a credential is missing. A 401 the handler raises (an account revoked after the credential was
// read) is the handler's and carries none, and so does any other refusal it raises.
func TestAHandlerRefusalIsNotChallenged(t *testing.T) {
	t.Parallel()

	const challenge = `Bearer resource_metadata="https://auth.example.com/x"`

	tests := map[string]struct {
		refusal error
		status  int
	}{
		"a 401 the handler raises":    {auth.Unauthenticated(errRevoked), http.StatusUnauthorized},
		"a 403 the handler raises":    {apierr.New(apierr.Forbidden, "no", "no"), http.StatusForbidden},
		"a 404 the handler raises":    {apierr.New(apierr.NotFound, "no", "no"), http.StatusNotFound},
		"an unclassified failure":     {errBoom, http.StatusInternalServerError},
		"a classified 401 of its own": {apierr.New(apierr.Unauthorized, "no", "no"), http.StatusUnauthorized},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)

			route := r.getRoute(pathMe, auth.Authenticated, auth.Open())
			route.Challenge = challengeOf(challenge)
			route.Handle = func(*auth.Call) result.Result[httpapi.Response] {
				return result.Fail[httpapi.Response](tt.refusal)
			}

			rec := r.serve([]auth.Route{route}, request{
				method: http.MethodGet, target: pathMe, cookies: []*http.Cookie{sessionCookie(r.session())},
			})

			if rec.Code != tt.status || rec.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("= %d %q, want %d and no challenge", rec.Code, rec.Header().Get("WWW-Authenticate"), tt.status)
			}
		})
	}
}
