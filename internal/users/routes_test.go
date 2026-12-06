package users_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/users"
)

// TestRouteDeclarations: a route that lost its requirement would be open to every signed-in
// account.
func TestRouteDeclarations(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		method string
		path   string
		scope  scope.Scope
		// noAgents: revoking an account is for a person.
		noAgents bool
		// stepUp: revoking an account is permanent, so it needs an administrator's approval of the exact request.
		stepUp bool
	}{
		{name: opList, method: http.MethodGet, path: "/api/user", scope: scope.UserRead},
		{name: opSelf, method: http.MethodGet, path: "/api/user/me", scope: scope.UserRead},
		{name: "get", method: http.MethodGet, path: "/api/user/{id}", scope: scope.UserRead},
		{
			name: "revoke", method: http.MethodDelete, path: "/api/user/{id}", scope: scope.UserRevoke,
			noAgents: true, stepUp: true,
		},
	}

	declared := users.Routes(users.Deps{Store: &fakeStore{}, Now: time.Now, Log: noLog})

	if len(declared) != len(cases) {
		t.Fatalf("Routes declares %d routes, want %d", len(declared), len(cases))
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			checkDeclared(t, declared[i], tc.method, tc.path, tc.scope, tc.noAgents, tc.stepUp)
		})
	}
}

func checkDeclared(t *testing.T, got auth.Route, method, path string, needs scope.Scope, noAgents, stepUp bool) {
	t.Helper()

	if got.Method != method || got.Path != path {
		t.Errorf("route = %s %s, want %s %s", got.Method, got.Path, method, path)
	}

	want := wantedAccess(needs, noAgents)

	if got.Credential != auth.Authenticated || got.Access != want {
		t.Errorf("Credential = %v, Access = %+v, want Authenticated and %+v", got.Credential, got.Access, want)
	}

	if !scope.IsAdmin(needs) {
		t.Errorf("%s is not an admin scope: a member could use the route", needs)
	}

	// A gated route has its approved handler and no plain one, so it cannot be reached without the approval.
	if (got.Approved != nil) != stepUp || (got.Handle != nil) == stepUp {
		t.Errorf("Approved set = %t, Handle set = %t, want a gated handler = %t",
			got.Approved != nil, got.Handle != nil, stepUp)
	}

	if got.MaxBody <= 0 || got.MaxBody > 1024 {
		t.Errorf("MaxBody = %d, want a small positive cap", got.MaxBody)
	}
}

// wantedAccess is the access a route that needs the scope is declared with.
func wantedAccess(needs scope.Scope, noAgents bool) auth.Access {
	want := auth.Needs(needs).FromOAuth()
	if noAgents {
		want = want.WithoutAgents()
	}

	return want
}

func TestRoutesRefuseMissingDependencies(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		deps users.Deps
	}{
		{name: "no store", deps: users.Deps{Store: nil, Now: time.Now, Log: noLog}},
		{name: "no clock", deps: users.Deps{Store: &fakeStore{}, Now: nil, Log: noLog}},
		{name: "no log", deps: users.Deps{Store: &fakeStore{}, Now: time.Now, Log: nil}},
		{name: "nothing", deps: users.Deps{Store: nil, Now: nil, Log: nil}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			users.Routes(tc.deps)
		})
	}
}

func noLog(httpapi.Request, *apierr.Error) {}
