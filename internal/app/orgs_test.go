//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package app_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// TestOrgsActForTheCaller: the caller in each statement is the token's account
// and never anything in the request, the platform administrator role is bound as
// an argument, and a mutation is one batch of the statements the store declares.
//
//nolint:funlen,cyclop // the case table is the test; splitting it would only scatter the cases
func TestOrgsActForTheCaller(t *testing.T) {
	t.Parallel()

	const (
		orgRow = "00000000-0000-7000-8000-0000000000c1"
		admin  = "admin"
	)

	tests := []struct {
		name         string
		role         string
		method, path string
		body         string
		// results is the answer to the route's one batch.
		results []store.Result
		status  int
		// statements is how many statements the batch has, and args the arguments of the first.
		statements int
		args       []any
		// stepUp is whether the route first finds an approval and uses it up, in two batches of their own.
		stepUp bool
	}{
		{name: "a member lists organizations", role: roleMember, method: http.MethodGet, path: "/api/org?limit=5",
			results: []store.Result{{}}, status: http.StatusOK, statements: 1,
			args: []any{memberID, "g", int64(6), int64(0), admin}},
		{name: "a platform administrator lists with the same arguments", role: roleAdmin, method: http.MethodGet,
			path: "/api/org?limit=5&caller=" + adminID, results: []store.Result{{}}, status: http.StatusOK,
			statements: 1, args: []any{memberID, "g", int64(6), int64(0), admin}},
		{name: "reading one organization", role: roleMember, method: http.MethodGet, path: "/api/org/" + someID,
			results: []store.Result{{}}, status: http.StatusNotFound, statements: 1,
			args: []any{someID, memberID, int64(0), admin}},
		{name: "revoking a member is one batch of six statements", role: roleMember, method: http.MethodDelete,
			path:    "/api/member/" + someID,
			results: []store.Result{{}, {}, {}, {}, {}, {}}, status: http.StatusNotFound, statements: 6, stepUp: true,
			args: []any{someID, memberID, int64(0), admin}},
		{name: "deleting a sandbox is one batch of four", role: roleMember, method: http.MethodDelete,
			path:    "/api/org/" + someID,
			results: []store.Result{{}, {}, {}, {}}, status: http.StatusNotFound, statements: 4, stepUp: false,
			args: []any{someID, memberID, int64(0), admin}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			signedIn := newSession(t, memberID)

			script := []step{signedIn.activeSessionStep(tt.role)}
			if tt.stepUp {
				script = append(script, approvedSteps()...)
			}

			if tt.statements > 0 {
				script = append(script, step{match: "", results: tt.results, err: nil})
			}

			h := newHarness(t, fullEnv(), script...)

			rec := h.do(request{method: tt.method, path: tt.path, body: tt.body, cookies: []*http.Cookie{signedIn.cookie}})
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.status, rec.Body)
			}

			if tt.statements == 0 {
				return
			}

			batch := h.lastCall()
			if len(batch) != tt.statements {
				t.Fatalf("batch has %d statements, want %d", len(batch), tt.statements)
			}

			got := batch[0].Args
			if len(got) < len(tt.args) || !sameArgs(got[:len(tt.args)], tt.args) {
				t.Errorf("first statement args = %v, want it to start with %v", got, tt.args)
			}

			if strings.Contains(describe(batch), memberID) || strings.Contains(describe(batch), adminID) {
				t.Errorf("a caller's id is written into the SQL text: %s", describe(batch))
			}
		})
	}
}

// sameArgs reports whether two argument lists are equal.
func sameArgs(got, want []any) bool {
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}

	return true
}

// revokedCallerRoute is a route that writes on behalf of the caller. Its batch
// ends in the caller's own standing, which tells a revoked caller (401) from one
// who may not see the thing (404).
type revokedCallerRoute struct {
	name         string
	role         string
	method, path string
	body         string
	// statements is the size of the route's batch, and notFound the code of its 404.
	statements int
	notFound   string
	// stepUp is whether the route first finds its owner's approval and uses it up, in two batches of their own.
	stepUp bool
}

// writeRoutes are the routes whose write is refused to a revoked caller.
func writeRoutes() []revokedCallerRoute {
	return []revokedCallerRoute{
		{name: "rename an org", role: roleMember, method: http.MethodPatch, path: "/api/org/" + someID,
			body: `{"name":"New"}`, statements: 3, notFound: "org_not_found", stepUp: true},
		{name: "delete a sandbox", role: roleMember, method: http.MethodDelete, path: "/api/org/" + someID,
			statements: 4, notFound: "org_not_found", stepUp: false},
		{name: "promote a member", role: roleMember, method: http.MethodPatch, path: "/api/member/" + someID,
			body: `{"admin":true}`, statements: 4, notFound: "member_not_found", stepUp: true},
		{name: "demote a member", role: roleMember, method: http.MethodPatch, path: "/api/member/" + someID,
			body: `{"admin":false}`, statements: 4, notFound: "member_not_found", stepUp: true},
		{name: "revoke a member", role: roleMember, method: http.MethodDelete, path: "/api/member/" + someID,
			statements: 6, notFound: "member_not_found", stepUp: true},
		{name: "platform: delete a sandbox", role: roleAdmin, method: http.MethodDelete,
			path: "/api/admin/org/" + someID, statements: 4, notFound: "org_not_found", stepUp: true},
		{name: "platform: promote a member", role: roleAdmin, method: http.MethodPatch,
			path: "/api/admin/member/" + someID, body: `{"admin":true}`, statements: 4, notFound: "member_not_found",
			stepUp: true},
		{name: "platform: revoke a member", role: roleAdmin, method: http.MethodDelete,
			path: "/api/admin/member/" + someID, statements: 6, notFound: "member_not_found", stepUp: true},
		{name: "revoke a user", role: roleAdmin, method: http.MethodDelete, path: "/api/user/" + someID,
			statements: 6, notFound: "user_not_found", stepUp: true},
	}
}

// TestRevokedCallerIsUnauthenticatedOnWrites: a write that matched nothing for a
// caller revoked after authentication is a 401, not the 404 a caller who may not
// see the thing gets. Nothing but the one batch is run.
func TestRevokedCallerIsUnauthenticatedOnWrites(t *testing.T) {
	t.Parallel()

	standings := []struct {
		name    string
		rows    [][]any
		status  int
		wantErr string
	}{
		{name: "revoked", rows: [][]any{{int64(1)}}, status: http.StatusUnauthorized, wantErr: "unauthenticated"},
		{name: "active", rows: [][]any{{int64(0)}}, status: http.StatusNotFound},
		{name: "not an account", rows: nil, status: http.StatusNotFound},
	}

	for _, route := range writeRoutes() {
		for _, standing := range standings {
			t.Run(route.name+"/"+standing.name, func(t *testing.T) {
				t.Parallel()

				signedIn := newSession(t, memberID)
				results := batchOf(route.statements)
				script := []step{signedIn.activeSessionStep(route.role)}

				if route.stepUp {
					script = append(script, approvedSteps()...)
				}

				results[len(results)-1] = store.Result{Changes: 0, Rows: standing.rows}
				script = append(script, step{match: "", results: results, err: nil})

				h := newHarness(t, fullEnv(), script...)

				rec := h.do(request{method: route.method, path: route.path, body: route.body,
					cookies: []*http.Cookie{signedIn.cookie}})

				wantCode := standing.wantErr
				if wantCode == "" {
					wantCode = route.notFound
				}

				if rec.Code != standing.status || !strings.Contains(rec.Body.String(), `"code":"`+wantCode+`"`) {
					t.Errorf("= %d %s, want %d %q", rec.Code, rec.Body, standing.status, wantCode)
				}

				wantCalls := len(script)
				if got := h.exec.callCount(); got != wantCalls {
					t.Errorf("Exec calls = %d, want %d: the session read, any approval lookup, and one batch", got, wantCalls)
				}

				// The last statement is the caller's standing, for the token's account.
				batch := h.lastCall()
				if last := batch[len(batch)-1]; len(last.Args) != 1 || last.Args[0] != memberID {
					t.Errorf("the standing statement's args = %v, want only the caller %s", last.Args, memberID)
				}
			})
		}
	}
}

// TestReadsOfARevokedCallerStayNotFound: a read has no standing statement, so a
// revoked caller gets the same 404 as any caller who may not see it; only a write tells why.
func TestReadsOfARevokedCallerStayNotFound(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		path    string
		batch   int
		status  int
		contain string
	}{
		{name: "get an org", path: "/api/org/" + someID, batch: 1, status: http.StatusNotFound, contain: "org_not_found"},
		{name: "list the members of an org", path: "/api/org/" + someID + "/member", batch: 2,
			status: http.StatusNotFound, contain: "org_not_found"},
		{name: "list orgs", path: "/api/org", batch: 1, status: http.StatusOK, contain: `"orgs":[]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			signedIn := newSession(t, memberID)
			h := newHarness(t, fullEnv(), signedIn.activeSessionStep(roleMember),
				step{match: "", results: batchOf(tt.batch), err: nil})

			rec := h.do(request{method: http.MethodGet, path: tt.path, cookies: []*http.Cookie{signedIn.cookie}})
			if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.contain) {
				t.Errorf("= %d %s, want %d containing %q", rec.Code, rec.Body, tt.status, tt.contain)
			}
		})
	}
}

// errInvitationCreatorGone is what D1 says when the invitation's creator is not found.
var errInvitationCreatorGone = errors.New(
	"D1_ERROR: NOT NULL constraint failed: invitations.type: SQLITE_CONSTRAINT_NOTNULL")

// errInvitationOrgGone is what D1 says when the organization an invitation names is not a standard one.
var errInvitationOrgGone = errors.New(
	"D1_ERROR: NOT NULL constraint failed: invitation_orgs.org_id: SQLITE_CONSTRAINT_NOTNULL")

// TestInvitationCreateOfARevokedAdmin: a batch that fails because the creator is
// revoked is a 401, one that fails because the organization cannot be named is a
// 404, and any other constraint failure is neither.
func TestInvitationCreateOfARevokedAdmin(t *testing.T) {
	t.Parallel()

	const orgBody = `{"type":"member","numInvites":1,"orgId":"` + someID + `","orgRole":"member"}`

	tests := []struct {
		name   string
		body   string
		err    error
		status int
		code   string
	}{
		{name: "the creator is revoked", body: `{"type":"member","numInvites":1}`, err: errInvitationCreatorGone,
			status: http.StatusUnauthorized, code: "unauthenticated"},
		{name: "the creator is revoked, naming an organization", body: orgBody, err: errInvitationCreatorGone,
			status: http.StatusUnauthorized, code: "unauthenticated"},
		{name: "the organization cannot be named", body: orgBody, err: errInvitationOrgGone,
			status: http.StatusNotFound, code: "org_not_found"},
		{name: "another not-null failure is a defect", body: orgBody, err: errD1NotNull,
			status: http.StatusInternalServerError, code: "internal"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			signedIn := newSession(t, adminID)
			h := newHarness(t, fullEnv(), append([]step{signedIn.activeSessionStep(roleAdmin)}, append(approvedSteps(),
				step{match: "", results: nil, err: store.Classify(tt.err)})...)...)

			rec := h.do(request{method: http.MethodPost, path: "/api/invitation", body: tt.body,
				cookies: []*http.Cookie{signedIn.cookie}})
			if rec.Code != tt.status || !strings.Contains(rec.Body.String(), `"code":"`+tt.code+`"`) {
				t.Errorf("= %d %s, want %d %q", rec.Code, rec.Body, tt.status, tt.code)
			}

			if strings.Contains(rec.Body.String(), "susu_inv_") {
				t.Errorf("a refused create returned a token: %s", rec.Body)
			}
		})
	}
}

// credentialCase is a credential the access matrix tries on every route that
// changes who administers an organization or who is revoked.
type credentialCase struct {
	name string
	// agent is whether the key belongs to an agent, whose scopes are agentScopes.
	agent       bool
	agentScopes string
	// keyScope is the stored scope list of the key; "" is a session.
	keyScope string
	// holds is the scopes the credential effectively has, written out by hand and not derived from the code.
	holds []scope.Scope
}

// accessRoute is a route of the access matrix.
type accessRoute struct {
	name         string
	method, path string
	body         string
	needs        scope.Scope
	statements   int
	// stepUp is whether the route first finds an approval and uses it up, in two batches of their own.
	stepUp bool
	// sessionExempt is whether the person at a session is not asked, whoever else is.
	sessionExempt bool
}

// TestDefaultUserKeysAndAgentsAtTheRevokingRoutes is the permission-confusion
// table through the real stack: every credential kind and role at every route
// that changes organizations, member administration or accounts.
//
//nolint:funlen // the case tables are the test; splitting them would only scatter the cases
func TestDefaultUserKeysAndAgentsAtTheRevokingRoutes(t *testing.T) {
	t.Parallel()

	routes := []accessRoute{
		{"rename an org", http.MethodPatch, "/api/org/" + someID, `{"name":"New"}`, scope.OrgUpdate, 3, true, false},
		{"delete a sandbox", http.MethodDelete, "/api/org/" + someID, "", scope.SandboxRevoke, 4, true, true},
		{"set member admin", http.MethodPatch, "/api/member/" + someID, `{"admin":true}`, scope.MemberUpdate, 4, true, false},
		{"revoke a member", http.MethodDelete, "/api/member/" + someID, "", scope.MemberRevoke, 6, true, false},
		{"revoke a user", http.MethodDelete, "/api/user/" + someID, "", scope.UserRevoke, 6, true, false},
	}

	everything := []scope.Scope{
		scope.OrgUpdate, scope.SandboxRevoke, scope.MemberUpdate, scope.MemberRevoke, scope.UserRevoke,
	}
	defaultUser := []scope.Scope{scope.OrgUpdate, scope.SandboxRevoke, scope.MemberUpdate}

	const (
		session     = ""
		userDefault = `["default:user"]`
		agentBundle = `["default:agent"]`
		allNamed    = `["org:update","sandbox:revoke","member:update","member:revoke","user:revoke"]`
		revokers    = `["user:revoke","member:revoke","invitation:create"]`
		sessionAll  = `["default:session"]`
	)

	creds := []credentialCase{
		{name: "a session", agent: false, agentScopes: "", keyScope: session, holds: everything},
		{name: "a user key with no explicit scopes", agent: false, agentScopes: "", keyScope: userDefault,
			holds: defaultUser},
		{name: "a user key naming default:user and member:revoke", agent: false, agentScopes: "",
			keyScope: `["default:user","member:revoke"]`,
			holds:    []scope.Scope{scope.OrgUpdate, scope.SandboxRevoke, scope.MemberUpdate, scope.MemberRevoke}},
		{name: "a user key naming default:user and user:revoke", agent: false, agentScopes: "",
			keyScope: `["default:user","user:revoke"]`,
			holds:    []scope.Scope{scope.OrgUpdate, scope.SandboxRevoke, scope.MemberUpdate, scope.UserRevoke}},
		{name: "a user key naming only member:revoke", agent: false, agentScopes: "", keyScope: `["member:revoke"]`,
			holds: []scope.Scope{scope.MemberRevoke}},
		{name: "a user key naming every scope", agent: false, agentScopes: "", keyScope: allNamed, holds: everything},
		{name: "a user key with the session bundle", agent: false, agentScopes: "", keyScope: sessionAll, holds: everything},
		{name: "an agent holding every scope", agent: true, agentScopes: sessionAll, keyScope: sessionAll, holds: everything},
		{name: "an agent whose scopes are all named", agent: true, agentScopes: allNamed, keyScope: allNamed,
			holds: everything},
		{name: "an agent holding only the revoking scopes", agent: true, agentScopes: revokers, keyScope: revokers,
			holds: []scope.Scope{scope.MemberRevoke, scope.UserRevoke}},
		{name: "an agent whose key is the default user bundle", agent: true, agentScopes: sessionAll,
			keyScope: userDefault, holds: defaultUser},
		{name: "an agent whose agent is the default user bundle", agent: true, agentScopes: userDefault,
			keyScope: sessionAll, holds: defaultUser},
		{name: "an agent with the default agent bundle", agent: true, agentScopes: agentBundle, keyScope: agentBundle,
			holds: nil},
	}

	for _, route := range routes {
		for _, cred := range creds {
			for _, role := range []string{roleAdmin, roleMember} {
				t.Run(route.name+"/"+cred.name+"/"+role, func(t *testing.T) {
					t.Parallel()

					checkAccess(t, route, cred, role)
				})
			}
		}
	}
}

// refusal is what the boundary answers a credential: a status and code, or
// nothing for a request that reached the route.
type refusal struct {
	status int
	code   string
	// calls is how many times the database is called: 1 for the credential alone, 2 when the route's batch ran.
	calls int
}

// expectedAccess is the order of the boundary's checks: the role for an admin scope, then the scope.
func expectedAccess(route accessRoute, cred credentialCase, role string) refusal {
	switch {
	case scope.IsAdmin(route.needs) && role != roleAdmin:
		return refusal{status: http.StatusForbidden, code: auth.CodeForbidden, calls: 1}
	case !slices.Contains(cred.holds, route.needs):
		return refusal{status: http.StatusForbidden, code: auth.CodeInsufficientScope, calls: 1}
	default:
		return refusal{status: http.StatusNotFound, code: "_not_found", calls: 2}
	}
}

// presented is the first read of the credential and the way the request carries it.
func presented(t *testing.T, cred credentialCase, role string) (step, request) {
	t.Helper()

	if cred.keyScope == "" {
		signedIn := newSession(t, adminID)

		return signedIn.activeSessionStep(role), request{cookies: []*http.Cookie{signedIn.cookie}}
	}

	key := newAPIKey(t)
	agentID := ""

	if cred.agent {
		agentID = agentRowID
	}

	return key.keyStep(adminID, role, agentID, cred.agentScopes, cred.keyScope), request{headers: key.headers}
}

// checkAccess sends the route's request with the credential as role, and checks
// the boundary's answer and how far the request got.
func checkAccess(t *testing.T, route accessRoute, cred credentialCase, role string) {
	t.Helper()

	first, req := presented(t, cred, role)
	req.method, req.path, req.body = route.method, route.path, route.body

	want := expectedAccess(route, cred, role)

	script := []step{first}
	calls := want.calls

	if want.calls == 2 {
		results := batchOf(route.statements)

		// The person at a session is not asked to approve deleting their own sandbox.
		if route.stepUp && (cred.keyScope != "" || !route.sessionExempt) {
			script = append(script, approvedSteps()...)
			calls += len(approvedSteps())
		}

		script = append(script, step{match: "", results: results, err: nil})
	}

	h := newHarness(t, fullEnv(), script...)

	rec := h.do(req)
	// An empty answer is the route's own 404, whose code ends in _not_found.
	if rec.Code != want.status || !strings.Contains(rec.Body.String(), want.code) {
		t.Errorf("= %d %s, want %d containing %q", rec.Code, rec.Body, want.status, want.code)
	}

	if got := h.exec.callCount(); got != calls {
		t.Errorf("Exec calls = %d, want %d", got, calls)
	}
}

// steppedScript is the credential read and the answer to the route's batch. A route that needs an approval finds it
// and uses it up first, in two batches of their own; calls is how many times the database is asked.
func steppedScript(read step, results []store.Result, stepUp bool) ([]step, int) {
	script := []step{read}

	if stepUp {
		script = append(script, approvedSteps()...)
	}

	script = append(script, step{match: "", results: results, err: nil})

	return script, len(script)
}

// TestOnlyAPlatformRouteReachesEveryOrganization: reaching every organization and account is a flag the
// store binds from the Caller, and only a route declared platform-wide gives it one. A route that is not
// binds none, whatever the credential names and whatever the user is, so an outside client's token reaches no
// further than a member of the account's own organization would; the platform route is where the role and the
// approval are the bound. The role the writes protect is the store's own and is bound whoever calls.
//
//nolint:funlen,cyclop // the case table is the test; splitting it would only scatter the cases
func TestOnlyAPlatformRouteReachesEveryOrganization(t *testing.T) {
	t.Parallel()

	type routeRow struct {
		name         string
		scope        string
		method, path string
		body         string
		// results is the answer to the route's one batch.
		results []store.Result
		// override is where in the first statement's arguments the reach flag is bound; the
		// protected role follows it.
		override int
		// platform is whether the route is declared platform-wide, so the flag is 1.
		platform bool
		// stepUp is whether the route first finds an approval and uses it up.
		stepUp bool
		// firstPartyExempt is whether the route does not ask the trusted app, which is a token the user holds, as
		// every token in this test is.
		firstPartyExempt bool
	}

	// plain are the organization and member routes, each of which has a platform copy under /api/admin; the copy is
	// derived from the row, so the two cannot drift apart.
	plain := []routeRow{
		{name: "list organizations", scope: "org:read", method: http.MethodGet, path: "/api/org",
			results: []store.Result{{}}, override: 3},
		{name: "get an organization", scope: "org:read", method: http.MethodGet, path: "/api/org/" + someID,
			results: []store.Result{{}}, override: 2},
		{name: "rename an organization", scope: "org:update", method: http.MethodPatch, path: "/api/org/" + someID,
			body: `{"name":"New"}`, results: []store.Result{{}, {}, {}}, override: 2, stepUp: true},
		{name: "delete a sandbox", scope: "sandbox:revoke", method: http.MethodDelete, path: "/api/org/" + someID,
			results: []store.Result{{}, {}, {}, {}}, override: 2, stepUp: true, firstPartyExempt: true},
		{name: "list members", scope: "member:read", method: http.MethodGet, path: "/api/org/" + someID + "/member",
			results: []store.Result{{}, {}}, override: 2},
		{name: "set a member's admin", scope: "member:update", method: http.MethodPatch, path: "/api/member/" + someID,
			body: `{"admin":true}`, results: []store.Result{{}, {}, {}, {}}, override: 2, stepUp: true},
		{name: "revoke a member", scope: "member:revoke", method: http.MethodDelete, path: "/api/member/" + someID,
			results: []store.Result{{}, {}, {}, {}, {}}, override: 2, stepUp: true},
	}

	routes := slices.Clone(plain)

	for _, row := range plain {
		copied := row
		copied.name = "platform: " + row.name
		copied.path = "/api/admin" + strings.TrimPrefix(row.path, "/api")
		copied.platform = true
		// The platform copy acts on another's things at the platform level, which the app is asked for.
		copied.firstPartyExempt = false

		routes = append(routes, copied)
	}

	// An account's revocation is platform-wide on its own route, which has no plain copy.
	routes = append(routes, routeRow{
		name: "revoke a user", scope: "user:revoke", method: http.MethodDelete, path: "/api/user/" + someID,
		results: []store.Result{{}, {}, {}, {}, {}}, override: 2, platform: true, stepUp: true,
	})

	for _, tt := range routes {
		for _, role := range []string{roleAdmin, roleMember} {
			t.Run(tt.name+" as a "+role+"'s token", func(t *testing.T) {
				t.Parallel()

				token := newAccessToken(t)
				// An administrator's token reaches the admin route, where a member's is refused for the
				// role; the organization routes are the write's to decide for either.
				if role == roleMember && (tt.scope == "user:revoke" || tt.platform) {
					t.Skip("a member's token is refused for the role before the write")
				}

				script, wantCalls := steppedScript(
					token.tokenStep(memberID, role, "", "", tt.scope), tt.results, tt.stepUp && !tt.firstPartyExempt)

				h := newHarness(t, fullEnv(), script...)

				h.do(request{method: tt.method, path: tt.path, body: tt.body, headers: token.headers})

				if len(h.exec.calls) != wantCalls {
					t.Fatalf("Exec calls = %d, want %d: the credential read, any approval lookup and the write",
						len(h.exec.calls), wantCalls)
				}

				args := h.exec.calls[wantCalls-1][0].Args
				want := int64(0)
				if tt.platform {
					want = 1
				}

				if tt.override+1 >= len(args) || args[tt.override] != want || args[tt.override+1] != store.ProtectedRole {
					t.Errorf("first statement args = %v, want the reach flag %d at %d and the protected role after it",
						args, want, tt.override)
				}
			})
		}
	}
}
