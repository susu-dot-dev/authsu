//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package orgs_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// gatedCatalog is every route of the package that runs only with an approval, with the level and the target it
// asks for.
func gatedCatalog() []catalogRoute {
	var out []catalogRoute

	for _, route := range catalog() {
		if route.level != "" {
			out = append(out, route)
		}
	}

	return out
}

// targetOf is the kind and id of the target a gated route names, from its request.
func targetOf(route catalogRoute) (string, string) {
	switch route.name {
	case "delete sandbox", "admin delete sandbox", "rename org", "admin rename org":
		return "org", orgID
	default:
		return "account", otherID
	}
}

// TestAGatedRouteAsksForAnApprovalAtItsLevelAndOverItsTarget: without an approval the route stores one and the
// store is not asked to change anything; the approval is at the level the route declares and names the one thing it
// is about, so the person deciding sees what they are asked to allow.
func TestAGatedRouteAsksForAnApprovalAtItsLevelAndOverItsTarget(t *testing.T) {
	t.Parallel()

	for _, route := range gatedCatalog() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.approvals.none()

			rec := rg.asOwner(route.method, route.target, route.body)

			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
				t.Fatalf("response = %d %s, want 403 approval_needed", rec.Code, rec.Body)
			}

			wantCalls(t, rg.store.calls, nil)

			if len(rg.approvals.created) != 1 {
				t.Fatalf("approvals created = %d, want one", len(rg.approvals.created))
			}

			made := rg.approvals.created[0]
			kind, id := targetOf(route)

			if made.Level.String() != route.level || made.Target.Kind() != kind || made.Target.ID() != id ||
				made.UserID != userID {
				t.Errorf("approval = level %q target {%q %q} for %q, want %q {%q %q} for %q", made.Level.String(),
					made.Target.Kind(), made.Target.ID(), made.UserID, route.level, kind, id, userID)
			}
		})
	}
}

// TestAGatedRouteWithoutStandingIsTheRoutesOwnRefusal: an owner who may not ask for the approval is answered as the
// route answers them, and nothing is stored, so asking reveals nothing the route would not: a subject they may not see
// is its 404, and one they see and do not administer is the refusal the write gives.
func TestAGatedRouteWithoutStandingIsTheRoutesOwnRefusal(t *testing.T) {
	t.Parallel()

	for _, route := range gatedCatalog() {
		for _, tc := range []struct {
			name   string
			cause  error
			status int
			code   string
		}{
			{"a subject they may not see", store.ErrApprovalTargetHidden, http.StatusNotFound, notFoundCode(route)},
			{"a subject they see and do not administer", store.ErrApprovalStanding, http.StatusForbidden,
				"org_admin_required"},
		} {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.approvals.none()
				rg.approvals.createErr = tc.cause

				rec := rg.asOwner(route.method, route.target, route.body)

				if rec.Code != tc.status || len(rg.logged) != 1 || rg.logged[0].Code != tc.code {
					t.Errorf("= %d, logged %v; want %d %q", rec.Code, rg.logged, tc.status, tc.code)
				}

				wantCalls(t, rg.store.calls, nil)
			})
		}
	}
}

// notFoundCode is the code of the route's 404.
func notFoundCode(route catalogRoute) string {
	if strings.HasSuffix(route.path, "/org/{id}") {
		return "org_not_found"
	}

	return "member_not_found"
}

// TestAGatedRouteRunsOnceWithAnApprovalAndNamesItInTheEvent: with the approval the store is asked once, and the event
// it records names the approval that allowed it.
func TestAGatedRouteRunsOnceWithAnApprovalAndNamesItInTheEvent(t *testing.T) {
	t.Parallel()

	for _, route := range gatedCatalog() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.asOwner(route.method, route.target, route.body)

			if len(rg.store.calls) != 1 || route.audited && !strings.Contains(rg.store.calls[0], "approval="+approvalID) {
				t.Errorf("store calls = %q, want one naming approval %s", rg.store.calls, approvalID)
			}

			if len(rg.approvals.redeemed) != 1 || rg.approvals.redeemed[0].ID != approvalID {
				t.Errorf("redeemed = %+v, want approval %s used once", rg.approvals.redeemed, approvalID)
			}
		})
	}
}

// hashRow is one request compared with the table's base: its hash is the base's when same, and another when not.
type hashRow struct {
	name string
	req  askedRequest
	same bool
}

// askedRequest is a request whose approval hash is read.
type askedRequest struct{ method, target, body string }

// hashOf is the hash an administrator's request is asked for, read from what the gate looks up.
func hashOf(t *testing.T, req askedRequest) string {
	t.Helper()

	rg := newRig(t)
	rg.approvals.none()
	rg.asOwner(req.method, req.target, req.body)

	if len(rg.approvals.matched) != 1 {
		t.Fatalf("matched = %d approvals for %+v, want one", len(rg.approvals.matched), req)
	}

	return string(rg.approvals.matched[0])
}

// checkHashes runs each row against the base request, in order.
func checkHashes(t *testing.T, base askedRequest, rows []hashRow) {
	t.Helper()

	want := hashOf(t, base)

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()

			if got := hashOf(t, row.req) == want; got != row.same {
				t.Errorf("hash equals the base request's = %t, want %t", got, row.same)
			}
		})
	}
}

// TestAnApprovalCoversOneMemberAndOneChange: what the member is asked to become is part of the request, so an
// approval to make a member an administrator is not an approval to make another one, or to demote that one.
func TestAnApprovalCoversOneMemberAndOneChange(t *testing.T) {
	t.Parallel()

	member := func(id, body string) askedRequest {
		return askedRequest{http.MethodPatch, "/api/member/" + id, body}
	}

	checkHashes(t, member(otherID, `{"admin":true}`), []hashRow{
		{"the same request again", member(otherID, `{"admin":true}`), true},
		{"the change", member(otherID, `{"admin":false}`), false},
		{"the member", member(userID, `{"admin":true}`), false},
		{"the platform copy", askedRequest{http.MethodPatch, "/api/admin/member/" + otherID, `{"admin":true}`}, false},
		{"the method", askedRequest{http.MethodDelete, "/api/member/" + otherID, ""}, false},
	})
}

// TestAnApprovalCoversOneOrganizationAndOneName: the new name is part of the request, so an approval to rename an
// organization is not one to give it another name, or to rename another organization.
func TestAnApprovalCoversOneOrganizationAndOneName(t *testing.T) {
	t.Parallel()

	rename := func(path, body string) askedRequest { return askedRequest{http.MethodPatch, path + orgID, body} }

	checkHashes(t, rename("/api/org/", `{"name":"New"}`), []hashRow{
		{"the same request again", rename("/api/org/", `{"name":"New"}`), true},
		{"the name", rename("/api/org/", `{"name":"Other"}`), false},
		{"the name's case", rename("/api/org/", `{"name":"new"}`), false},
		{"the organization", askedRequest{http.MethodPatch, "/api/org/" + sandboxID, `{"name":"New"}`}, false},
		{"the platform copy", rename("/api/admin/org/", `{"name":"New"}`), false},
		{"the method", askedRequest{http.MethodDelete, "/api/org/" + orgID, ""}, false},
	})
}

// approvalOf is the request hash a gated request is asked for: what a request must carry to find the approval.
func approvalOf(t *testing.T, route catalogRoute, target, body string) []byte {
	t.Helper()

	rg := newRig(t)
	rg.approvals.none()

	rg.asOwner(route.method, target, body)

	if len(rg.approvals.matched) != 1 {
		t.Fatalf("%s: matched = %d approvals, want one", route.name, len(rg.approvals.matched))
	}

	return rg.approvals.matched[0]
}

// spentCase is an approval asked for one request and presented by another.
type spentCase struct {
	name string
	// asked is the request the approval was asked for, by catalog route name, target and body.
	route, target, body string
	// other is the route, target and body it is presented with.
	other, otherAt, otherBody string
}

func spentCases() []spentCase {
	const (
		otherOrg    = "01890000-0000-7000-8000-0000000000c1"
		otherMember = "01890000-0000-7000-8000-0000000000c2"
	)

	org, member := "/api/org/", "/api/member/"
	rename, promote := `{"name":"New"}`, `{"admin":true}`

	return []spentCase{
		{"rename another organization", "rename org", org + orgID, rename, "rename org", org + otherOrg, rename},
		{"rename to another name", "rename org", org + orgID, rename, "rename org", org + orgID, `{"name":"Other"}`},
		{"rename on the platform copy", "rename org", org + orgID, rename, "admin rename org", "/api/admin/org/" + orgID,
			rename},
		{"the platform copy on the plain route", "admin rename org", "/api/admin/org/" + orgID, rename, "rename org",
			org + orgID, rename},
		{"delete another sandbox", "delete sandbox", org + orgID, "", "delete sandbox", org + otherOrg, ""},
		{"delete on the platform copy", "delete sandbox", org + orgID, "", "admin delete sandbox",
			"/api/admin/org/" + orgID, ""},
		{"revoke another member", "revoke member", member + otherID, "", "revoke member", member + otherMember, ""},
		{"revoke on the platform copy", "revoke member", member + otherID, "", "admin revoke member",
			"/api/admin/member/" + otherID, ""},
		{"the platform copy of revoke on the plain route", "admin revoke member", "/api/admin/member/" + otherID, "",
			"revoke member", member + otherID, ""},
		{"promote another member", "set member admin", member + otherID, promote, "set member admin",
			member + otherMember, promote},
		{"demote the same member", "set member admin", member + otherID, promote, "set member admin", member + otherID,
			`{"admin":false}`},
		{"revoke the member that was to be promoted", "set member admin", member + otherID, promote, "revoke member",
			member + otherID, ""},
	}
}

// routeNamed is the catalog route called name.
func routeNamed(name string) catalogRoute {
	at := slices.IndexFunc(catalog(), func(route catalogRoute) bool { return route.name == name })

	return catalog()[at]
}

// TestAnApprovalIsSpentOnlyOnWhatItWasAskedFor: an approval found by the hash of one request is not found by a
// request that names another organization, another member, another change or the other copy of the route, so it
// cannot be spent there; the second request is asked for its own approval and the store is not touched.
func TestAnApprovalIsSpentOnlyOnWhatItWasAskedFor(t *testing.T) {
	t.Parallel()

	for _, tc := range spentCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.approvals.decided(approvalOf(t, routeNamed(tc.route), tc.target, tc.body))

			rec := rg.asOwner(routeNamed(tc.other).method, tc.otherAt, tc.otherBody)

			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
				t.Fatalf("response = %d %s, want 403 approval_needed", rec.Code, rec.Body)
			}

			if len(rg.approvals.redeemed) != 0 || len(rg.approvals.created) != 1 {
				t.Errorf("redeemed %d and created %d approvals, want the approval left unspent and its own asked for",
					len(rg.approvals.redeemed), len(rg.approvals.created))
			}

			wantCalls(t, rg.store.calls, nil)
		})
	}
}

// TestAnApprovalIsFoundByTheRequestItWasAskedFor is the positive half: the request the approval was asked for finds
// it, spends it once and reaches the store.
func TestAnApprovalIsFoundByTheRequestItWasAskedFor(t *testing.T) {
	t.Parallel()

	for _, route := range gatedCatalog() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.approvals.decided(approvalOf(t, route, route.target, route.body))

			rg.asOwner(route.method, route.target, route.body)

			if len(rg.approvals.redeemed) != 1 || len(rg.store.calls) != 1 {
				t.Errorf("redeemed %d approvals and made %d store calls, want one of each",
					len(rg.approvals.redeemed), len(rg.store.calls))
			}
		})
	}
}

// credential is one kind of credential, how it asks of a route, and what the route's declaration makes of it.
type credential struct {
	name string
	// session is whether it is the person at a passkey session, whom a route may exempt from the approval.
	session bool
	// send is the request this credential makes of the route.
	send func(r *rig, route catalogRoute) request
	// refused is the refusal code when the credential is not enough for the route, "" when it is admitted.
	refused func(route catalogRoute) string
}

// asRoute is a request of the route with no credential yet.
func asRoute(route catalogRoute) request {
	return request{method: route.method, target: route.target, body: route.body}
}

// admitted and refusedWith are what a credential's declared outcome is.
func admitted(catalogRoute) string { return "" }

func refusedWith(code string) func(catalogRoute) string {
	return func(catalogRoute) string { return code }
}

// sessionOf is a credential that is a passkey session of an account with the role.
func sessionOf(name, role string, refused func(catalogRoute) string) credential {
	return credential{name: name, session: true, refused: refused, send: func(r *rig, route catalogRoute) request {
		req := asRoute(route)
		req.cookies = []*http.Cookie{r.signIn(userID, role)}

		return req
	}}
}

// keyCredential is a credential that is an API key as spec makes of the route.
func keyCredential(name string, refused func(catalogRoute) string, spec func(catalogRoute) keySpec) credential {
	return credential{name: name, refused: refused, send: func(r *rig, route catalogRoute) request {
		return keyed(r, route, spec(route))
	}}
}

// tokenCredential is a credential that is an OAuth token of the scope text the route names, or of "profile" alone.
func tokenCredential(name string, refused func(catalogRoute) string, holds bool) credential {
	return credential{name: name, refused: refused, send: func(r *rig, route catalogRoute) request {
		text := "profile"
		if holds {
			text += " " + string(route.scope)
		}

		req := asRoute(route)
		req.authorization = r.signInGrant(grantSpec{scope: text, agentScopes: scopes(route.scope), role: roleAdmin})

		return req
	}}
}

// credentialKinds are the credentials a gated route is asked by and what its declaration makes of each.
func credentialKinds() []credential {
	memberOnPlatform := func(route catalogRoute) string {
		if route.admin {
			return auth.CodeForbidden
		}

		return ""
	}
	user := func(route catalogRoute) keySpec { return keySpec{scope: scopes(route.scope)} }
	agent := func(route catalogRoute) keySpec {
		return keySpec{scope: scopes(route.scope), agent: "agent-1", agentScopes: scopes(route.scope)}
	}
	sandboxed := func(route catalogRoute) keySpec {
		spec := agent(route)
		spec.sandbox = sandboxID

		return spec
	}

	return []credential{
		sessionOf("a session of an administrator", roleAdmin, admitted),
		sessionOf("a session of a member", roleMember, memberOnPlatform),
		keyCredential("a user key with the scope", admitted, user),
		keyCredential("a user key without the scope", refusedWith(auth.CodeInsufficientScope),
			func(catalogRoute) keySpec { return keySpec{scope: scopes(scope.AgentRead)} }),
		keyCredential("an agent key with the scope", admitted, agent),
		keyCredential("an agent key of a sandbox", refusedWith(auth.CodeSandboxConfined), sandboxed),
		tokenCredential("an OAuth token with the scope", admitted, true),
		tokenCredential("an OAuth token without the scope", refusedWith(auth.CodeInsufficientScope), false),
	}
}

// wantAdmitted checks a request the route's declaration admits: it asks for the approval at the route's level, and
// the store is not touched.
func wantAdmitted(t *testing.T, rg *rig, rec *httptest.ResponseRecorder, route catalogRoute) {
	t.Helper()

	if rec.Code != http.StatusForbidden || len(rg.approvals.created) != 1 ||
		rg.approvals.created[0].Level.String() != route.level {
		t.Errorf("= %d, approvals created %d; want approval_needed at level %q", rec.Code,
			len(rg.approvals.created), route.level)
	}
}

// wantNotAsked checks a request of a credential the route exempts: no approval is asked for or looked up, and the
// request goes on to the store, which answers it successfully.
func wantNotAsked(t *testing.T, rg *rig, rec *httptest.ResponseRecorder) {
	t.Helper()

	if rec.Code >= http.StatusBadRequest || len(rg.store.calls) != 1 || len(rg.approvals.created) != 0 ||
		len(rg.approvals.matched) != 0 || len(rg.approvals.redeemed) != 0 {
		t.Errorf("= %d, store calls %q, approvals created %d, matched %d, used %d; want success, one store call, "+
			"and none asked",
			rec.Code, rg.store.calls, len(rg.approvals.created), len(rg.approvals.matched), len(rg.approvals.redeemed))
	}
}

// wantTurnedAway checks a request the route's declaration refuses with code before any approval is asked for.
func wantTurnedAway(t *testing.T, rg *rig, rec *httptest.ResponseRecorder, code string) {
	t.Helper()

	if rec.Code != http.StatusForbidden || len(rg.logged) != 1 || rg.logged[0].Code != code ||
		len(rg.approvals.created) != 0 {
		t.Errorf("= %d, logged %v, approvals created %d; want 403 %q and no approval asked for", rec.Code,
			rg.logged, len(rg.approvals.created), code)
	}
}

// TestEveryCredentialIsAdmittedToAGatedRouteAsDeclared: each kind of credential is judged by the route's declared
// access before any approval is asked for, so a credential the route refuses never opens an approval, and one it
// admits is asked for the approval at the route's level. A platform copy refuses a member whatever the credential.
func TestEveryCredentialIsAdmittedToAGatedRouteAsDeclared(t *testing.T) {
	t.Parallel()

	for _, route := range gatedCatalog() {
		for _, who := range credentialKinds() {
			t.Run(route.name+"/"+who.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.approvals.none()

				rec := rg.serve(who.send(rg, route))

				if who.session && route.sessionExempt && who.refused(route) == "" {
					wantNotAsked(t, rg, rec)

					return
				}

				wantCalls(t, rg.store.calls, nil)

				if code := who.refused(route); code != "" {
					wantTurnedAway(t, rg, rec, code)

					return
				}

				wantAdmitted(t, rg, rec, route)
			})
		}
	}
}

// TestTheLargestLegitimateRequestStoresDetailsTheApprovalAccepts: for every gated route, the request with the longest
// name of the characters that grow most under JSON escaping is stored as an approval whose details the approval's
// own parser accepts, so a legitimate request is never refused as a defect of the service.
func TestTheLargestLegitimateRequestStoresDetailsTheApprovalAccepts(t *testing.T) {
	t.Parallel()

	worst := strings.Repeat(`"`, input.MaxOrgNameRunes)

	for _, route := range gatedCatalog() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			body := route.body
			if strings.Contains(route.name, "rename") {
				body = `{"name":` + strconv.Quote(worst) + `}`
			}

			rg := newRig(t)
			rg.approvals.none()

			rec := rg.asOwner(route.method, route.target, body)

			if rec.Code != http.StatusForbidden || len(rg.approvals.created) != 1 {
				t.Fatalf("response = %d %.200s with %d approvals created, want 403 and one", rec.Code, rec.Body,
					len(rg.approvals.created))
			}

			details := rg.approvals.created[0].Details.String()

			_, err := input.ParseApprovalDetails(details)
			if err != nil {
				t.Errorf("stored details of %d bytes (bound %d) are refused: %v", len(details),
					input.MaxApprovalDetailsBytes, err)
			}
		})
	}
}
