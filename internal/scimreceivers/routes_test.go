package scimreceivers_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scimreceivers"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// itemPattern is the item routes' path as declared.
const itemPattern = "/api/scim/receiver/{id}"

// TestRouteDeclarations is the permission-confusion test: a route that lost its requirement would be open to every
// signed-in account, and a write that lost its gate would change who is told about whom with no one deciding.
func TestRouteDeclarations(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		method, path string
		scope        scope.Scope
		// gated: every change needs a platform administrator's approval of the exact request.
		gated bool
	}{
		{name: opList, method: http.MethodGet, path: "/api/scim/receiver", scope: scope.SCIMRead},
		{name: opCreate, method: http.MethodPost, path: "/api/scim/receiver", scope: scope.SCIMCreate, gated: true},
		{name: opGet, method: http.MethodGet, path: itemPattern, scope: scope.SCIMRead},
		{name: opRemove, method: http.MethodDelete, path: itemPattern, scope: scope.SCIMRevoke, gated: true},
	}

	declared := scimreceivers.Routes(scimreceivers.Deps{
		Store: &fakeStore{}, Now: time.Now, NewID: func() string { return newReceiverID },
	})

	if len(declared) != len(cases) {
		t.Fatalf("Routes declares %d routes, want %d", len(declared), len(cases))
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			checkDeclared(t, declared[i], tc.method, tc.path, tc.scope, tc.gated)
		})
	}
}

func checkDeclared(t *testing.T, got auth.Route, method, path string, needs scope.Scope, gated bool) {
	t.Helper()

	if got.Method != method || got.Path != path {
		t.Errorf("route = %s %s, want %s %s", got.Method, got.Path, method, path)
	}

	want := auth.Needs(needs).FromOAuth()
	if got.Credential != auth.Authenticated || got.Access != want {
		t.Errorf("Credential = %v, Access = %+v, want Authenticated and %+v", got.Credential, got.Access, want)
	}

	if !scope.IsAdmin(needs) {
		t.Errorf("%s is not an admin scope: a member could use the route", needs)
	}

	if got.MaxBody != scimreceivers.MaxBody {
		t.Errorf("MaxBody = %d, want %d", got.MaxBody, scimreceivers.MaxBody)
	}

	checkGate(t, got, gated)
}

// checkGate holds that a gated route has its approved handler and no plain one, so it cannot be reached without the
// approval, and that the approval is a platform administrator's and no caller is spared it: it is the reach over
// what other people are told that a stolen session is after.
func checkGate(t *testing.T, got auth.Route, gated bool) {
	t.Helper()

	if (got.Approved != nil) != gated || (got.Handle != nil) == gated {
		t.Errorf("Approved set = %t, Handle set = %t, want a gated handler = %t",
			got.Approved != nil, got.Handle != nil, gated)
	}

	if !gated || got.Approved == nil {
		return
	}

	if got.Approved.Level() != "platform_admin" || got.Approved.SessionExempt() || got.Approved.FirstPartyExempt() {
		t.Errorf("approval level = %q, session exempt = %t, first party exempt = %t, want platform_admin and neither",
			got.Approved.Level(), got.Approved.SessionExempt(), got.Approved.FirstPartyExempt())
	}
}

func TestRoutesRefuseMissingDependencies(t *testing.T) {
	t.Parallel()

	newID := func() string { return newReceiverID }

	cases := []struct {
		name string
		deps scimreceivers.Deps
	}{
		{name: "no store", deps: scimreceivers.Deps{Store: nil, Now: time.Now, NewID: newID}},
		{name: "no clock", deps: scimreceivers.Deps{Store: &fakeStore{}, Now: nil, NewID: newID}},
		{name: "no id source", deps: scimreceivers.Deps{Store: &fakeStore{}, Now: time.Now, NewID: nil}},
		{name: "nothing", deps: scimreceivers.Deps{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			scimreceivers.Routes(tc.deps)
		})
	}
}
