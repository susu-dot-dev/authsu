//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package orgs_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/orgs"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// catalogRoute is one route as a client calls it.
type catalogRoute struct {
	name   string
	method string
	// path is the declared path, with its {id} wildcard.
	path string
	// target is the request target, called for the ids of the fixtures.
	target string
	// body is a body the route accepts, or "".
	body  string
	scope scope.Scope
	// grant is true for a route an OAuth access token may use.
	grant bool
	// limit is the body cap the route must declare.
	limit int64
	// admin is true for a route of the platform administrator: for administrators only, and acting with their reach.
	admin bool
	// level is the standing a gated route needs, "" for a route that is not gated.
	level string
	// audited is true for a gated route whose write records the approval that allowed it.
	audited bool
	// sessionExempt is true for a gated route the person at a session is not asked to approve: it acts on their own.
	sessionExempt bool
	// firstPartyExempt is true for a gated route the trusted app is not asked to approve.
	firstPartyExempt bool
}

const (
	bodyCap  = 8 << 10
	smallCap = 1 << 10
)

// catalog is every route the package declares: the plain routes, then the same routes under /api/admin.
func catalog() []catalogRoute {
	return append(plainCatalog(), adminCatalog()...)
}

func plainCatalog() []catalogRoute {
	return []catalogRoute{
		{name: "get org", method: http.MethodGet, path: "/api/org/{id}", target: "/api/org/" + orgID,
			scope: scope.OrgRead, grant: true, limit: smallCap},
		{name: "list orgs", method: http.MethodGet, path: "/api/org", target: "/api/org",
			scope: scope.OrgRead, grant: true, limit: smallCap},
		{name: "rename org", method: http.MethodPatch, path: "/api/org/{id}", target: "/api/org/" + orgID,
			body: `{"name":"New"}`, scope: scope.OrgUpdate, grant: true, limit: bodyCap,
			level: input.ApprovalLevelOrgAdmin},
		{name: "delete sandbox", method: http.MethodDelete, path: "/api/org/{id}", target: "/api/org/" + orgID,
			scope: scope.SandboxRevoke, grant: true, limit: smallCap, level: input.ApprovalLevelUser, audited: true,
			sessionExempt: true, firstPartyExempt: true},
		{name: "directory", method: http.MethodPost, path: "/api/org/{id}/directory",
			target: "/api/org/" + orgID + "/directory",
			body:   `{"query":"Pe"}`, scope: scope.DirectoryRead, grant: true, limit: smallCap},
		{name: "list members", method: http.MethodGet, path: "/api/org/{id}/member", target: "/api/org/" + orgID + "/member",
			scope: scope.MemberRead, grant: true, limit: smallCap},
		{name: "set member admin", method: http.MethodPatch, path: "/api/member/{id}", target: "/api/member/" + otherID,
			body: `{"admin":true}`, scope: scope.MemberUpdate, grant: true, limit: smallCap, level: input.ApprovalLevelOrgAdmin,
			audited: true},
		{name: "revoke member", method: http.MethodDelete, path: "/api/member/{id}", target: "/api/member/" + otherID,
			scope: scope.MemberRevoke, grant: true, limit: smallCap, level: input.ApprovalLevelOrgAdmin,
			audited: true},
		{name: "create sandbox", method: http.MethodPost, path: "/api/org", target: "/api/org",
			body: `{"name":"Scratch"}`, scope: scope.SandboxCreate, grant: true, limit: bodyCap},
	}
}

// adminCatalog is the platform administrator's copy of the routes, which has no create route.
func adminCatalog() []catalogRoute {
	var out []catalogRoute

	for _, plain := range plainCatalog() {
		if plain.name == "create sandbox" {
			continue
		}

		admin := plain
		admin.name = "admin " + plain.name
		admin.path = "/api/admin" + strings.TrimPrefix(plain.path, "/api")
		admin.target = "/api/admin" + strings.TrimPrefix(plain.target, "/api")
		admin.admin = true
		admin.sessionExempt, admin.firstPartyExempt = false, false

		if plain.level != "" {
			admin.level = input.ApprovalLevelPlatformAdmin
		}

		out = append(out, admin)
	}

	return out
}

// TestRouteDeclarations is the permission-confusion test: each route needs a credential and exactly its own scope,
// and never opts in to a sandbox. A route under /api/admin is for administrators only and a plain route is for no
// role in particular, because the store decides who looks after an organization.
func TestRouteDeclarations(t *testing.T) {
	t.Parallel()

	declared := orgs.Routes(orgs.Deps{
		Store: &fakeStore{}, Now: time.Now, NewID: func() string { return newID },
		Notify: ignoreNotice, NotifyAndDrain: ignoreNotice,
	})

	cases := catalog()
	if len(declared) != len(cases) {
		t.Fatalf("Routes declares %d routes, want %d", len(declared), len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			at := slices.IndexFunc(declared, func(route auth.Route) bool {
				return route.Method == tc.method && route.Path == tc.path
			})
			if at < 0 {
				t.Fatalf("no route %s %s declared", tc.method, tc.path)
			}

			checkDeclared(t, declared[at], tc)
		})
	}
}

// wantAccess is the access a catalog entry must declare.
func wantAccess(tc catalogRoute) auth.Access {
	want := auth.Needs(tc.scope)

	if tc.grant {
		want = want.FromOAuth()
	}

	if tc.admin {
		want = want.Admin()
	}

	return want
}

// checkDeclared checks one declared route against its catalog entry.
func checkDeclared(t *testing.T, got auth.Route, tc catalogRoute) {
	t.Helper()

	want := wantAccess(tc)
	if got.Credential != auth.Authenticated || got.Access != want {
		t.Errorf("Credential = %v, Access = %+v, want Authenticated and %+v", got.Credential, got.Access, want)
	}

	if got.Access.SandboxOK || scope.IsAdmin(tc.scope) {
		t.Errorf("%s: opts in to a sandbox (%t) or needs an admin scope (%t), which no organization route may",
			tc.scope, got.Access.SandboxOK, scope.IsAdmin(tc.scope))
	}

	if got.MaxBody != tc.limit {
		t.Errorf("MaxBody = %d, want %d", got.MaxBody, tc.limit)
	}

	checkGate(t, got, tc)
}

// checkExemptions checks who a gate does not ask, as declared.
func checkExemptions(t *testing.T, gate *auth.Gate, tc catalogRoute) {
	t.Helper()

	if gate.SessionExempt() != tc.sessionExempt {
		t.Errorf("SessionExempt = %t, want %t", gate.SessionExempt(), tc.sessionExempt)
	}

	if gate.FirstPartyExempt() != tc.firstPartyExempt {
		t.Errorf("FirstPartyExempt = %t, want %t", gate.FirstPartyExempt(), tc.firstPartyExempt)
	}
}

// checkGate checks that a route is gated exactly when its catalog entry says, at the level it says, and that a
// platform copy is approved at the platform level.
func checkGate(t *testing.T, got auth.Route, tc catalogRoute) {
	t.Helper()

	if (got.Approved != nil) != (tc.level != "") || (got.Handle != nil) == (got.Approved != nil) {
		t.Errorf("gated = %t with a handler = %t, want gated = %t and exactly one of the two",
			got.Approved != nil, got.Handle != nil, tc.level != "")
	}

	if got.Approved != nil {
		checkExemptions(t, got.Approved, tc)
	}

	if got.Approved != nil && got.Approved.Level() != tc.level {
		t.Errorf("level = %q, want %q", got.Approved.Level(), tc.level)
	}

	if tc.admin && tc.level != "" && tc.level != input.ApprovalLevelPlatformAdmin {
		t.Errorf("a platform copy is approved at %q, want the platform level", tc.level)
	}
}

// TestRoutesRefuseMissingDependencies: there is no degraded mode, so a
// deployment that is missing a dependency fails at construction.
func TestRoutesRefuseMissingDependencies(t *testing.T) {
	t.Parallel()

	id := func() string { return newID }

	cases := []struct {
		name string
		deps orgs.Deps
	}{
		{name: "no store", deps: orgs.Deps{
			Store: nil, Now: time.Now, NewID: id, Notify: ignoreNotice, NotifyAndDrain: ignoreNotice}},
		{name: "no clock", deps: orgs.Deps{
			Store: &fakeStore{}, Now: nil, NewID: id, Notify: ignoreNotice, NotifyAndDrain: ignoreNotice}},
		{name: "no id source", deps: orgs.Deps{
			Store: &fakeStore{}, Now: time.Now, NewID: nil, Notify: ignoreNotice, NotifyAndDrain: ignoreNotice}},
		{name: "no notifier", deps: orgs.Deps{
			Store: &fakeStore{}, Now: time.Now, NewID: id, Notify: nil, NotifyAndDrain: ignoreNotice}},
		{name: "no drain", deps: orgs.Deps{Store: &fakeStore{}, Now: time.Now, NewID: id, Notify: ignoreNotice}},
		{name: "nothing", deps: orgs.Deps{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			orgs.Routes(tc.deps)
		})
	}
}

// outcome is what the boundary must answer a credential, by route kind.
type outcome struct {
	// status is the refusal's status, and code the code it is logged under;
	// status 0 means the route runs and the store is asked once.
	status int
	code   string
}

// callerKind is a kind of credential the matrix signs in with.
type callerKind struct {
	name string
	send func(r *rig, route catalogRoute) request
	// outcome says what the boundary must answer.
	outcome outcome
}

// TestCredentialMatrix is the boundary seen through every route: a credential
// that is not enough for the route never reaches the store, and one that is does.
// For each route it signs in as each kind of caller, and asserts the status, the
// error code and whether the store was called.
func TestCredentialMatrix(t *testing.T) {
	t.Parallel()

	for _, route := range catalog() {
		for _, caller := range callerKinds() {
			t.Run(route.name+"/"+caller.name, func(t *testing.T) {
				t.Parallel()

				want := caller.outcome

				rg := newRig(t)
				rec := rg.serve(caller.send(rg, route))

				if want.status == 0 {
					// The route ran: the store was asked exactly once.
					if len(rg.store.calls) != 1 {
						t.Errorf("store calls = %q (status %d), want exactly one", rg.store.calls, rec.Code)
					}

					return
				}

				if rec.Code != want.status || len(rg.logged) != 1 || rg.logged[0].Code != want.code {
					t.Errorf("= %d, logged %v; want %d %q", rec.Code, rg.logged, want.status, want.code)
				}

				wantCalls(t, rg.store.calls, nil)
			})
		}
	}
}

// scopes is a scope list of the given scopes.
func scopes(names ...scope.Scope) scope.List {
	list := make(scope.List, 0, len(names))

	for _, name := range names {
		list = append(list, string(name))
	}

	return list
}

// keyed is a request signed with the key spec makes of the route.
func keyed(r *rig, route catalogRoute, spec keySpec) request {
	if route.admin {
		spec.role = roleAdmin
	}

	return request{method: route.method, target: route.target, body: route.body, authorization: r.signInKey(spec)}
}

// callerKinds are the credentials the matrix tries on every route.
func callerKinds() []callerKind {
	lacks := outcome{status: http.StatusForbidden, code: auth.CodeInsufficientScope}
	confined := outcome{status: http.StatusForbidden, code: auth.CodeSandboxConfined}
	unauth := outcome{status: http.StatusUnauthorized, code: auth.CodeUnauthenticated}
	runs := outcome{status: 0, code: ""}

	agentOf := func(route catalogRoute, sandbox string) keySpec {
		return keySpec{
			scope: scopes(route.scope), agent: "agent-1", agentScopes: scopes(route.scope), sandbox: sandbox,
		}
	}

	return []callerKind{
		{name: "no credential", outcome: unauth,
			send: func(_ *rig, route catalogRoute) request {
				return request{method: route.method, target: route.target, body: route.body}
			}},
		{name: "a user key with only another scope", outcome: lacks,
			send: func(r *rig, route catalogRoute) request {
				return keyed(r, route, keySpec{scope: scopes(scope.AgentRead)})
			}},
		{name: "a user key with the scope", outcome: runs,
			send: func(r *rig, route catalogRoute) request {
				return keyed(r, route, keySpec{scope: scopes(route.scope)})
			}},
		// An agent is judged by its scopes like anyone else.
		{name: "an agent key with the scope", outcome: runs,
			send: func(r *rig, route catalogRoute) request { return keyed(r, route, agentOf(route, "")) }},
		{name: "an agent key whose agent lacks the scope", outcome: lacks,
			send: func(r *rig, route catalogRoute) request {
				spec := agentOf(route, "")
				spec.agentScopes = scopes(scope.AgentRead)

				return keyed(r, route, spec)
			}},
		{name: "an agent of a sandbox with the scope", outcome: confined,
			send: func(r *rig, route catalogRoute) request { return keyed(r, route, agentOf(route, sandboxID)) }},
	}
}

// TestTheRoleDecidesTheCopyOfTheRoute is the positive half of the matrix: a member's session reaches every plain
// route, whatever it does, and no plain route needs the platform administrator role; a route under /api/admin is
// reached by an administrator and refused to a member before the store is asked, however it is signed in.
func TestTheRoleDecidesTheCopyOfTheRoute(t *testing.T) {
	t.Parallel()

	for _, route := range catalog() {
		for _, role := range []string{roleMember, roleAdmin} {
			t.Run(route.name+"/"+role, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rec := rg.as(rg.signIn(userID, role), route.method, route.target, route.body)

				if route.admin && role == roleMember {
					if rec.Code != http.StatusForbidden || len(rg.logged) != 1 || rg.logged[0].Code != auth.CodeForbidden {
						t.Errorf("a member on %s = %d, logged %v, want 403 %q", route.target, rec.Code, rg.logged,
							auth.CodeForbidden)
					}

					wantCalls(t, rg.store.calls, nil)

					return
				}

				if len(rg.store.calls) != 1 {
					t.Errorf("store calls = %q, want exactly one", rg.store.calls)
				}
			})
		}
	}
}

// TestBoundaryRefusalsBeforeTheStore: a request the boundary refuses for its
// shape, whatever the route, never reaches the store: a body one byte over the
// route's cap, a query string over it, a body of the wrong media type, and a
// method the path does not take.
func TestBoundaryRefusalsBeforeTheStore(t *testing.T) {
	t.Parallel()

	for _, route := range catalog() {
		unsafe := route.method != http.MethodGet

		cases := []struct {
			name   string
			req    request
			status int
			code   string
		}{
			{name: "a body over the cap",
				req:    request{method: route.method, target: route.target, body: strings.Repeat(" ", int(route.limit)+1)},
				status: http.StatusRequestEntityTooLarge, code: "body_too_large"},
			{name: "a query string over the cap",
				req: request{method: route.method, target: route.target + "?x=" + strings.Repeat("a", int(route.limit)),
					body: route.body},
				status: http.StatusRequestEntityTooLarge, code: "body_too_large"},
			{name: "a method the path does not take",
				req:    request{method: http.MethodPut, target: route.target, body: route.body},
				status: http.StatusMethodNotAllowed, code: ""},
		}

		if unsafe {
			cases = append(cases, struct {
				name   string
				req    request
				status int
				code   string
			}{name: "a body that is not JSON",
				req:    request{method: route.method, target: route.target, body: route.body, contentType: "text/plain"},
				status: http.StatusUnsupportedMediaType, code: "unsupported_media_type"})
		}

		for _, tc := range cases {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				tc.req.cookies = []*http.Cookie{rg.signIn(userID, roleAdmin)}
				rec := rg.serve(tc.req)

				if rec.Code != tc.status {
					t.Errorf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
				}

				wantCalls(t, rg.store.calls, nil)
			})
		}
	}
}

// bundleCaller is a credential of the bundle matrix: the lists it carries, and the
// scopes of the catalog it effectively holds, written out by hand.
type bundleCaller struct {
	name string
	// agent is whether an agent acts, with agentList as its list.
	agent     bool
	agentList scope.List
	keyList   scope.List
	holds     []scope.Scope
}

// TestBundlesAtTheCatalog is the bundle half of the credential matrix: a user's
// default key has every route's scope but member:revoke, which it has only when
// it names it; a key with the session bundle has all; and an agent, whatever it
// holds, is judged by its scopes alone.
func TestBundlesAtTheCatalog(t *testing.T) {
	t.Parallel()

	every := make([]scope.Scope, 0, len(catalog()))

	for _, route := range catalog() {
		every = append(every, route.scope)
	}

	withoutRevoke := slices.DeleteFunc(slices.Clone(every), func(s scope.Scope) bool { return s == scope.MemberRevoke })

	callers := []bundleCaller{
		{name: "a default:user key", keyList: scopes(scope.DefaultUser), holds: withoutRevoke},
		{name: "a default:user key that names member:revoke", keyList: scopes(scope.DefaultUser, scope.MemberRevoke),
			holds: every},
		{name: "a key naming only member:revoke", keyList: scopes(scope.MemberRevoke),
			holds: []scope.Scope{scope.MemberRevoke}},
		{name: "a default:session key", keyList: scopes(scope.DefaultSession), holds: every},
		{name: "a default:admin key", keyList: scopes(scope.DefaultAdmin), holds: every},
		{name: "an agent holding everything", agent: true, keyList: scopes(scope.DefaultSession),
			agentList: scopes(scope.DefaultSession), holds: every},
		{name: "an agent of the default:user bundle", agent: true, keyList: scopes(scope.DefaultSession),
			agentList: scopes(scope.DefaultUser), holds: withoutRevoke},
		{name: "an agent holding the revoking scopes", agent: true, keyList: scopes(scope.DefaultSession),
			agentList: scopes(scope.UserRevoke, scope.MemberRevoke, scope.InvitationCreate),
			holds:     []scope.Scope{scope.MemberRevoke}},
		{name: "an agent of the default:agent bundle", agent: true, keyList: scopes(scope.DefaultAgent),
			agentList: scopes(scope.DefaultAgent), holds: nil},
	}

	for _, route := range catalog() {
		for _, caller := range callers {
			t.Run(route.name+"/"+caller.name, func(t *testing.T) {
				t.Parallel()

				spec := keySpec{scope: caller.keyList, agent: "", agentScopes: nil, sandbox: ""}
				if caller.agent {
					spec.agent, spec.agentScopes = "agent-1", caller.agentList
				}

				rg := newRig(t)
				rec := rg.serve(keyed(rg, route, spec))

				switch {
				case !slices.Contains(caller.holds, route.scope):
					wantRefused(t, rg, rec, auth.CodeInsufficientScope)
				case len(rg.store.calls) != 1:
					t.Errorf("= %d, store calls = %q, want the route to run once", rec.Code, rg.store.calls)
				}
			})
		}
	}
}

// wantRefused checks a 403 of the boundary with code, logged once, and that the
// store was never called.
func wantRefused(t *testing.T, rg *rig, rec *httptest.ResponseRecorder, code string) {
	t.Helper()

	if rec.Code != http.StatusForbidden || len(rg.logged) != 1 || rg.logged[0].Code != code {
		t.Errorf("= %d, logged %v; want 403 %q", rec.Code, rg.logged, code)
	}

	wantCalls(t, rg.store.calls, nil)
}
