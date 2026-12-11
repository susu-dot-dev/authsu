package invitations_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/invitations"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

const itemPattern = "/api/invitation/{id}"

const validCreate = `{"type":"member","numInvites":3,"label":"November workshop"}`

const validUpdate = `{"numInvites":3}`

type routeCase struct {
	name, method, target, body string
	success                    int
	// item is the id in target that a bad id replaces, and empty for the collection.
	item string
}

// allRoutes is every route, as a client calls it. The create names a key to seal its secret to, as any create that
// succeeds does.
func allRoutes(t *testing.T) []routeCase {
	t.Helper()

	return []routeCase{
		{name: opList, method: http.MethodGet, target: collectionPath, body: "", success: http.StatusOK, item: ""},
		{
			name: opCreate, method: http.MethodPost, target: collectionPath, success: http.StatusCreated,
			body: sealBody(newClientPair(t).public), item: "",
		},
		{name: opGet, method: http.MethodGet, target: itemPath, body: "", success: http.StatusOK, item: invID},
		{
			name: opUpdate, method: http.MethodPatch, target: itemPath, body: validUpdate, success: http.StatusOK,
			item: invID,
		},
		{name: opRevoke, method: http.MethodDelete, target: itemPath, body: "", success: http.StatusOK, item: invID},
		{
			name: opRecovery, method: http.MethodPost, target: recoveryPath, success: http.StatusCreated,
			body: recoveryBody("", newClientPair(t).public), item: memberID,
		},
	}
}

func programmed(harn *harness) {
	harn.store.got = storedRow(nil)
	harn.store.updated = storedRow(nil)
	harn.store.applied = true
	harn.store.revoked = storedRow(nil)
}

// TestRoutesAreDeclaredAsAdminOnlySessions: a route that lost its requirement would be callable by
// any member. Every route opts in to an OAuth token, which the role gate and the scope still bound.
// Every route that changes an invitation needs an administrator's approval of the exact request; reading does not.
func TestRoutesAreDeclaredAsAdminOnlySessions(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	routes := invitations.Routes(harn.deps)

	want := []struct {
		method, path string
		scope        scope.Scope
		oauth        bool
		stepUp       bool
	}{
		{http.MethodGet, "/api/invitation", scope.InvitationRead, true, false},
		{http.MethodPost, "/api/invitation", scope.InvitationCreate, true, true},
		{http.MethodGet, itemPattern, scope.InvitationRead, true, false},
		{http.MethodPatch, itemPattern, scope.InvitationUpdate, true, true},
		{http.MethodDelete, itemPattern, scope.InvitationRevoke, true, true},
		{http.MethodPost, invitations.RecoveryPath, scope.InvitationCreate, true, true},
	}

	if len(routes) != len(want) {
		t.Fatalf("%d routes declared, want %d", len(routes), len(want))
	}

	if len(allRoutes(t)) != len(want) {
		t.Fatalf("the behaviour tables cover %d routes, the package declares %d", len(allRoutes(t)), len(want))
	}

	for i, route := range routes {
		t.Run(want[i].method+" "+want[i].path, func(t *testing.T) {
			t.Parallel()

			wantDeclared(t, route, want[i].method, want[i].path, want[i].scope, want[i].oauth, want[i].stepUp)
		})
	}
}

func wantDeclared(
	t *testing.T, route auth.Route, method, path string, needs scope.Scope, oauth, stepUp bool,
) {
	t.Helper()

	if route.Method != method || route.Path != path {
		t.Errorf("route = %s %s, want %s %s", route.Method, route.Path, method, path)
	}

	if route.Credential != auth.Authenticated {
		t.Errorf("Credential = %v, want auth.Authenticated", route.Credential)
	}

	wantAccess := auth.Needs(needs)
	if oauth {
		wantAccess = wantAccess.FromOAuth()
	}

	if route.Access != wantAccess {
		t.Errorf("Access = %+v, want %+v", route.Access, wantAccess)
	}

	if !scope.IsAdmin(needs) {
		t.Errorf("%s is not an admin scope: a member could use the route", needs)
	}

	// A gated route has its approved handler and no plain one, so it cannot be reached without the approval.
	if (route.Approved != nil) != stepUp || (route.Handle != nil) == stepUp {
		t.Errorf("Approved set = %t, Handle set = %t, want a gated handler = %t",
			route.Approved != nil, route.Handle != nil, stepUp)
	}

	if route.MaxBody != invitations.MaxBody {
		t.Errorf("MaxBody = %d, want %d", route.MaxBody, invitations.MaxBody)
	}
}

// TestEveryRouteRequiresAnAdmin: everyone else is refused before the handler, without learning
// about validation.
func TestEveryRouteRequiresAnAdmin(t *testing.T) {
	t.Parallel()

	actors := []struct {
		name   string
		cookie func(*harness) *http.Cookie
		// code is "" for the caller who is let in.
		status int
		code   string
	}{
		{"no session", func(*harness) *http.Cookie { return nil }, http.StatusUnauthorized, auth.CodeUnauthenticated},
		{roleMember, (*harness).member, http.StatusForbidden, auth.CodeForbidden},
		{
			"no role", func(h *harness) *http.Cookie { return h.session(adminID, "") },
			http.StatusForbidden, auth.CodeForbidden,
		},
		{
			"role in another case", func(h *harness) *http.Cookie { return h.session(adminID, "Admin") },
			http.StatusForbidden, auth.CodeForbidden,
		},
		{"admin", (*harness).admin, 0, ""},
	}

	for _, route := range allRoutes(t) {
		for _, actor := range actors {
			t.Run(route.name+"/"+actor.name, func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				programmed(harn)

				rec := harn.do(request{
					method: route.method, target: route.target, body: route.body, cookie: actor.cookie(harn), contentType: "",
				})

				if actor.code == "" {
					if rec.Code != route.success {
						t.Fatalf("admin got %d %s, want %d", rec.Code, rec.Body.String(), route.success)
					}

					if len(harn.store.calls) != 1 {
						t.Errorf("admin made %d store calls, want 1", len(harn.store.calls))
					}

					return
				}

				wantError(t, harn, rec, actor.status, actor.code, actor.code)

				if len(harn.store.calls) != 0 {
					t.Errorf("a refused request reached the store: %v", harn.opsCalled())
				}

				if harn.entropy.taken != 0 || harn.idCalls != 0 || harn.clock.calls != 0 {
					t.Errorf("a refused request ran the handler: entropy %d, ids %d, clock %d",
						harn.entropy.taken, harn.idCalls, harn.clock.calls)
				}

				harn.wantNoApprovals()
			})
		}
	}
}

// TestAMemberIsRefusedBeforeValidation: validation rules are not an oracle for someone who may not
// use the route.
func TestAMemberIsRefusedBeforeValidation(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, method, target, body string }{
		{"create with every field invalid", http.MethodPost, collectionPath,
			`{"type":"first_run","numInvites":0,"label":"` + strings.Repeat("x", 300) + `","expiresAt":1}`},
		{"create that is not JSON", http.MethodPost, collectionPath, garbage},
		{"update with nothing", http.MethodPatch, itemPath, `{}`},
		{"update that is not JSON", http.MethodPatch, itemPath, garbage},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.do(request{method: tt.method, target: tt.target, body: tt.body, cookie: harn.member(), contentType: ""})

			wantError(t, harn, rec, http.StatusForbidden, auth.CodeForbidden, auth.CodeForbidden)
			harn.wantNoApprovals()

			if len(harn.store.calls) != 0 {
				t.Errorf("reached the store: %v", harn.opsCalled())
			}
		})
	}
}

func TestAnItemRouteNeedsAnID(t *testing.T) {
	t.Parallel()

	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.asAdmin(method, collectionPath+"/", validUpdate)

			wantError(t, harn, rec, http.StatusNotFound, "not_found", "not_found")

			if len(harn.store.calls) != 0 {
				t.Errorf("reached the store: %v", harn.opsCalled())
			}
		})
	}
}

func TestUnknownMethodsAreRefusedWithTheMethodsAPathHas(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, method, target, allow string }{
		{"put on the collection", http.MethodPut, collectionPath, "GET, POST"},
		{"delete on the collection", http.MethodDelete, collectionPath, "GET, POST"},
		{"put on an item", http.MethodPut, itemPath, "DELETE, GET, PATCH"},
		{"post on an item", http.MethodPost, itemPath, "DELETE, GET, PATCH"},
		{"get on a recovery", http.MethodGet, recoveryPath, "POST"},
		{"delete on a recovery", http.MethodDelete, recoveryPath, "POST"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			rec := harn.do(request{method: tt.method, target: tt.target, body: "", cookie: harn.admin(), contentType: ""})

			wantError(t, harn, rec, http.StatusMethodNotAllowed, "method_not_allowed", "method_not_allowed")

			if got := rec.Header().Get("Allow"); got != tt.allow {
				t.Errorf("Allow = %q, want %q", got, tt.allow)
			}

			if len(harn.store.calls) != 0 {
				t.Errorf("reached the store: %v", harn.opsCalled())
			}
		})
	}
}

// badIDs are the ids the boundary refuses: only the canonical lower-case UUID is accepted.
func badIDs() map[string]string {
	return map[string]string{
		"upper case":      strings.ToUpper(invID),
		"too short":       "abc",
		"too long":        invID + "0",
		"not hex":         strings.Repeat("g", 36),
		"sql quote":       "%27%20OR%201=1%20--" + strings.Repeat("0", 17),
		"braces":          "{" + invID + "}",
		"trailing space":  invID + "%20",
		"leading space":   "%20" + invID,
		"urn":             "urn:uuid:" + invID,
		"no dashes":       strings.ReplaceAll(invID, "-", ""),
		"dashes misplace": "0000000-00000-7000-8000-0000000000aa",
		"null byte":       "%00" + invID[3:],
	}
}

func TestRequestsAreRefusedByTheBoundaryBeforeTheStore(t *testing.T) {
	t.Parallel()

	for _, route := range allRoutes(t) {
		if route.item == "" {
			continue
		}

		for name, id := range badIDs() {
			t.Run(route.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				programmed(harn)

				rec := harn.asAdmin(route.method, strings.Replace(route.target, route.item, id, 1), route.body)

				wantError(t, harn, rec, http.StatusBadRequest, "invalid_id", "invalid_id")

				if len(harn.store.calls) != 0 {
					t.Errorf("reached the store: %v", harn.opsCalled())
				}

				harn.wantNoApprovals()
			})
		}
	}

	for _, route := range allRoutes(t) {
		t.Run(route.name+"/not json content type", func(t *testing.T) {
			t.Parallel()

			if route.method == http.MethodGet {
				t.Skip("a GET has no body and needs no Content-Type")
			}

			harn := newHarness(t)
			programmed(harn)

			rec := harn.do(request{
				method: route.method, target: route.target, body: route.body, cookie: harn.admin(), contentType: "text/plain",
			})

			wantError(t, harn, rec, http.StatusUnsupportedMediaType, "unsupported_media_type", "unsupported_media_type")

			if len(harn.store.calls) != 0 {
				t.Errorf("reached the store: %v", harn.opsCalled())
			}

			harn.wantNoApprovals()
		})
	}
}

// TestBodiesAreLimited: the body at the limit is a too-long label, so reaching the handler shows as
// 400, not 413.
func TestBodiesAreLimited(t *testing.T) {
	t.Parallel()

	pad := func(size int) string {
		head := `{"type":"member","numInvites":1,"publicKey":"` + testPublicKey() + `","label":"`
		const tail = `"}`

		return head + strings.Repeat("a", size-len(head)-len(tail)) + tail
	}

	tests := []struct {
		name, method, target string
		body                 func(size int) string
		atLimit              int
	}{
		{opCreate, http.MethodPost, collectionPath, pad, http.StatusBadRequest},
		{opUpdate, http.MethodPatch, itemPath, func(size int) string {
			return `{"numInvites":1,"x":"` + strings.Repeat("a", size-len(`{"numInvites":1,"x":""}`)) + `"}`
		}, http.StatusBadRequest},
		{opList, http.MethodGet, collectionPath, func(size int) string { return strings.Repeat(" ", size) }, http.StatusOK},
		{opGet, http.MethodGet, itemPath, func(size int) string { return strings.Repeat(" ", size) }, http.StatusOK},
		{opRevoke, http.MethodDelete, itemPath, func(size int) string { return strings.Repeat(" ", size) }, http.StatusOK},
		{opRecovery, http.MethodPost, recoveryPath, func(size int) string {
			head := `{"publicKey":"` + testPublicKey() + `","x":"`

			return head + strings.Repeat("a", size-len(head)-len(`"}`)) + `"}`
		}, http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name+"/at the limit", func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			programmed(harn)

			rec := harn.asAdminRaw(tt.method, tt.target, tt.body(invitations.MaxBody))
			if rec.Code != tt.atLimit {
				t.Errorf("status = %d, want %d: %s", rec.Code, tt.atLimit, rec.Body.String())
			}
		})

		t.Run(tt.name+"/over the limit", func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			programmed(harn)

			rec := harn.asAdminRaw(tt.method, tt.target, tt.body(invitations.MaxBody+1))

			wantError(t, harn, rec, http.StatusRequestEntityTooLarge, "body_too_large", "body_too_large")

			if len(harn.store.calls) != 0 || harn.entropy.taken != 0 {
				t.Errorf("an oversized request was handled: %v", harn.opsCalled())
			}

			harn.wantNoApprovals()
		})
	}
}

func TestRoutesRefuseAMissingDependency(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*invitations.Deps)
	}{
		{"Store", func(d *invitations.Deps) { d.Store = nil }},
		{"Now", func(d *invitations.Deps) { d.Now = nil }},
		{"Entropy", func(d *invitations.Deps) { d.Entropy = nil }},
		{"NewID", func(d *invitations.Deps) { d.NewID = nil }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			deps := newHarness(t).deps
			tt.change(&deps)

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			invitations.Routes(deps)
		})
	}
}
