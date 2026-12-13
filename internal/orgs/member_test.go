//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package orgs_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/orgs"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// memberJSON is the exact JSON of storedMember(id, admin), active.
func memberJSON(id string, admin bool) string {
	return fmt.Sprintf(`{"id":"%s","orgId":"%s","admin":%t,"status":"active","createdAt":1700000001}`, id, orgID, admin)
}

// TestListMembers: one page of the members of the organization in the path,
// with their administrator flag and whether their account is revoked.
func TestListMembers(t *testing.T) {
	t.Parallel()

	target := "/api/org/" + orgID + "/member"
	call := func(cursor string, limit int) string {
		return fmt.Sprintf("ListMembers id=%s caller=%s override=false cursor=%s limit=%d names=true",
			orgID, userID, cursor, limit)
	}

	named := storedMember(userID, true)
	named.Name = "River"

	revoked := storedMember(otherID, false)
	revoked.RevokedAt = new(past)

	// A revoked member who administered the organization is listed as revoked and
	// no longer an administrator: a revoked account counts for nothing.
	revokedAdmin := storedMember(userID, true)
	revokedAdmin.RevokedAt = new(past)

	cases := []routeCase{
		{name: "a page with a next", method: http.MethodGet, target: target,
			program: func(s *fakeStore) {
				s.members.value = store.MemberPage{
					Members: []store.Member{named, revoked}, Next: otherID,
				}
			},
			status: http.StatusOK,
			want: line(`{"members":[{"name":"River",` + strings.TrimPrefix(memberJSON(userID, true), "{") +
				`,{"id":"` + otherID + `","orgId":"` + orgID +
				`","admin":false,"status":"revoked","createdAt":1700000001,"revokedAt":` + itoa(past) + `}],"next":"` +
				otherID + `"}`),
			calls: []string{call("-", input.DefaultPageLimit)}},
		{name: "a revoked administrator is not shown as one", method: http.MethodGet, target: target,
			program: func(s *fakeStore) {
				s.members.value = store.MemberPage{Members: []store.Member{revokedAdmin}}
			},
			status: http.StatusOK, want: line(`{"members":[` + revokedMemberJSON(userID, past) + `]}`),
			calls: []string{call("-", input.DefaultPageLimit)}},
		{name: "the last page", method: http.MethodGet, target: target + "?limit=1&cursor=" + cursorID,
			program: func(s *fakeStore) {
				s.members.value = store.MemberPage{Members: []store.Member{storedMember(userID, false)}}
			},
			status: http.StatusOK, want: line(`{"members":[` + memberJSON(userID, false) + `]}`),
			calls: []string{call(cursorID, 1)}},
		{name: "nobody is an empty list, not null", method: http.MethodGet, target: target,
			status: http.StatusOK, want: line(`{"members":[]}`), calls: []string{call("-", input.DefaultPageLimit)}},
		{name: "an organization the caller may not see", method: http.MethodGet, target: target,
			program: func(s *fakeStore) { s.members.err = store.ErrNotFound }, status: http.StatusNotFound,
			want: bodyOrgNotFound, logged: "org_not_found", calls: []string{call("-", input.DefaultPageLimit)}},
		{name: "a sandbox has no members", method: http.MethodGet, target: target,
			program: func(s *fakeStore) { s.members.err = store.ErrNotStandard }, status: http.StatusConflict,
			want: bodyNotStd, logged: "org_not_standard", calls: []string{call("-", input.DefaultPageLimit)}},
	}

	cases = addFailures(cases, http.MethodGet, target, "", store.CodeMemberListFailed,
		[]string{call("-", input.DefaultPageLimit)}, func(s *fakeStore, err error) { s.members.err = err })

	cases = append(cases, queryFailures(target)...)

	runCases(t, cases)
}

// TestSetMemberAdmin: {id} is the user's id, the body says whether they are to
// administer, and every outcome of the store is its own answer.
func TestSetMemberAdmin(t *testing.T) {
	t.Parallel()

	target := "/api/member/" + otherID
	call := func(admin bool) string {
		// The event is in the member's history, with the caller as its actor, under the approval that allowed it.
		return fmt.Sprintf("SetMemberAdmin id=%s admin=%t caller=%s override=false at=%d audit=%s user=%s actor=%s "+
			"target=%s approval=%s", otherID, admin, userID, now, store.EventMemberUpdate, otherID, userID, otherID,
			approvalID)
	}

	cases := []routeCase{
		{name: "promoted", method: http.MethodPatch, target: target, body: `{"admin":true}`,
			program: func(s *fakeStore) { s.setAdmin.value = storedMember(otherID, true) },
			status:  http.StatusOK, want: line(memberJSON(otherID, true)), calls: []string{call(true)}},
		{name: "demoted", method: http.MethodPatch, target: target, body: `{"admin":false}`,
			program: func(s *fakeStore) { s.setAdmin.value = storedMember(otherID, false) },
			status:  http.StatusOK, want: line(memberJSON(otherID, false)), calls: []string{call(false)}},
		{name: "a platform administrator", method: http.MethodPatch, target: target, body: `{"admin":true}`,
			role:    roleAdmin,
			program: func(s *fakeStore) { s.setAdmin.value = storedMember(otherID, true) },
			status:  http.StatusOK, want: line(memberJSON(otherID, true)), calls: []string{call(true)}},
		{name: "not found", method: http.MethodPatch, target: target, body: `{"admin":true}`,
			program: func(s *fakeStore) { s.setAdmin.err = store.ErrNotFound }, status: http.StatusNotFound,
			want: bodyMemberNotFound, logged: "member_not_found", calls: []string{call(true)}},
		{name: "the caller is not an administrator", method: http.MethodPatch, target: target, body: `{"admin":true}`,
			program: func(s *fakeStore) { s.setAdmin.err = store.ErrNotAdmin }, status: http.StatusForbidden,
			want: bodyNotAdmin, logged: "org_admin_required", calls: []string{call(true)}},
		{name: "the last administrator", method: http.MethodPatch, target: target, body: `{"admin":false}`,
			program: func(s *fakeStore) { s.setAdmin.err = store.ErrLastOrgAdmin }, status: http.StatusConflict,
			want: bodyLastOrg, logged: "org_last_admin", calls: []string{call(false)}},
	}

	cases = append(cases, directionRefusals(target, call)...)

	cases = addFailures(cases, http.MethodPatch, target, `{"admin":true}`, store.CodeMemberUpdateFailed,
		[]string{call(true)}, func(s *fakeStore, err error) { s.setAdmin.err = err })

	cases = append(cases, bodyFailures(http.MethodPatch, target, []badBody{
		{name: "no admin", body: `{}`, code: "missing_admin"},
		{name: "a null admin", body: `{"admin":null}`, code: "missing_admin"},
		{name: "an admin that is not a flag", body: `{"admin":"yes"}`, code: "invalid_field_type"},
		{name: "an admin that is a number", body: `{"admin":1}`, code: "invalid_field_type"},
		{name: "another field", body: `{"admin":true,"orgId":"` + orgID + `"}`, code: "unknown_field"},
		{name: "an empty body", body: ``, code: "empty_body"},
	})...)
	cases = append(cases, bodyFailures(http.MethodPatch, "/api/member/x", []badBody{
		{name: "an id that is not an id", body: `{"admin":true}`, code: input.CodeInvalidID},
	})...)

	runCases(t, cases)
}

// directionRefusals are the refusals that do not depend on the direction of the
// change: a revoked caller is unauthenticated whether they promote or demote,
// and a revoked member is a 409 whichever way the store reports it.
func directionRefusals(target string, call func(bool) string) []routeCase {
	cases := make([]routeCase, 0, 8)

	for _, direction := range []bool{true, false} {
		for name, refusal := range map[string]struct {
			err    error
			status int
			body   string
			logged string
		}{
			"the caller was revoked meanwhile": {store.ErrAccountRevoked, http.StatusUnauthorized,
				bodyUnauthenticated, "unauthenticated"},
			"the caller was revoked meanwhile, however the store wraps it": {fmt.Errorf("set: %w", store.ErrAccountRevoked),
				http.StatusUnauthorized, bodyUnauthenticated, "unauthenticated"},
			"the member is revoked": {store.ErrMemberRevoked, http.StatusConflict, bodyMemberRevoked, orgs.CodeMemberRevoked},
			"the member is revoked, however the store wraps it": {fmt.Errorf("set: %w", store.ErrMemberRevoked),
				http.StatusConflict, bodyMemberRevoked, orgs.CodeMemberRevoked},
		} {
			cases = append(cases, routeCase{
				name: fmt.Sprintf("%s (admin=%t)", name, direction), method: http.MethodPatch, target: target,
				body:    fmt.Sprintf(`{"admin":%t}`, direction),
				program: func(s *fakeStore) { s.setAdmin.err = refusal.err },
				status:  refusal.status, want: refusal.body, logged: refusal.logged, calls: []string{call(direction)},
			})
		}
	}

	return cases
}

// revokedMemberJSON is the exact JSON of a member revoked at the given time:
// never an administrator, whatever the stored row says.
func revokedMemberJSON(id string, at int64) string {
	return fmt.Sprintf(`{"id":"%s","orgId":"%s","admin":false,"status":"revoked","createdAt":1700000001,"revokedAt":%d}`,
		id, orgID, at)
}

// TestRevokeMember: every outcome of the store is its own answer, with the same
// 404 for a user who does not exist and one the caller may not see.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestRevokeMember(t *testing.T) {
	t.Parallel()

	call := func(id string) string {
		// The event is in the account revoked's history, with the caller as its actor and that account as its target.
		return fmt.Sprintf("RevokeMember id=%s caller=%s override=false at=%d audit=%s user=%s actor=%s target=%s "+
			"approval=%s", id, userID, now, store.EventUserRevoke, id, userID, id, approvalID)
	}

	target := "/api/member/" + otherID

	revoked := func(id string, admin bool) store.Member {
		member := storedMember(id, admin)
		member.RevokedAt = new(exactlyNow)

		return member
	}

	refusal := func(err error, status int, body, logged string) routeCase {
		return routeCase{method: http.MethodDelete, target: target,
			program: func(s *fakeStore) { s.revokeMember.err = err }, status: status,
			want: body, logged: logged, calls: []string{call(otherID)}}
	}

	cases := []routeCase{
		{name: "revoked", method: http.MethodDelete, target: target,
			program: func(s *fakeStore) { s.revokeMember.value = revoked(otherID, false) },
			status:  http.StatusOK, want: line(revokedMemberJSON(otherID, exactlyNow)), calls: []string{call(otherID)}},
		{name: "an administrator is shown as revoked, and no longer one", method: http.MethodDelete, target: target,
			program: func(s *fakeStore) { s.revokeMember.value = revoked(otherID, true) },
			status:  http.StatusOK, want: line(revokedMemberJSON(otherID, exactlyNow)), calls: []string{call(otherID)}},
		{name: "revoked again, with the earlier time", method: http.MethodDelete, target: target,
			program: func(s *fakeStore) {
				member := storedMember(otherID, false)
				member.RevokedAt = new(past)
				s.revokeMember.value = member
			},
			status: http.StatusOK, want: line(revokedMemberJSON(otherID, past)), calls: []string{call(otherID)}},
		{name: "a platform administrator", method: http.MethodDelete, target: target, role: roleAdmin,
			program: func(s *fakeStore) { s.revokeMember.value = revoked(otherID, false) },
			status:  http.StatusOK, want: line(revokedMemberJSON(otherID, exactlyNow)), calls: []string{call(otherID)}},
	}

	for name, c := range map[string]routeCase{
		"not found": refusal(store.ErrNotFound, http.StatusNotFound, bodyMemberNotFound, "member_not_found"),
		"the caller does not administer the organization": refusal(store.ErrNotAdmin, http.StatusForbidden,
			bodyNotAdmin, "org_admin_required"),
		"the member is a platform administrator": refusal(store.ErrPlatformAdminTarget, http.StatusForbidden,
			errorBody("platform_admin_protected", "only a platform administrator may revoke a platform administrator"),
			"platform_admin_protected"),
		"the caller is the member": refusal(store.ErrSelfRevoke, http.StatusForbidden,
			errorBody("self_revoke_refused", "an organization administrator may not revoke themself"),
			"self_revoke_refused"),
		"the last active platform administrator": refusal(store.ErrLastAdmin, http.StatusConflict,
			errorBody("user_last_admin", "the last active administrator cannot be revoked"), "user_last_admin"),
		"the caller's account was revoked while the request ran": refusal(store.ErrAccountRevoked,
			http.StatusUnauthorized, bodyUnauthenticated, "unauthenticated"),
	} {
		c.name = name
		cases = append(cases, c)
	}

	cases = addFailures(cases, http.MethodDelete, target, "", store.CodeMemberRevokeFailed,
		[]string{call(otherID)}, func(s *fakeStore, err error) { s.revokeMember.err = err })

	cases = append(cases, bodyFailures(http.MethodDelete, "/api/member/"+orgID+"0", []badBody{
		{name: "an id that is too long", body: "", code: input.CodeInvalidID},
	})...)

	runCases(t, cases)
}

func TestDirectory(t *testing.T) {
	t.Parallel()
	target := "/api/org/" + orgID + "/directory"
	for _, tc := range []struct {
		body, query, id string
		status          int
	}{
		{`{"query":"Pe"}`, "Pe", "", 200},
		{`{"memberId":"` + otherID + `"}`, "", otherID, 200},
		{`{}`, "", "", 400}, {`{"query":"A"}`, "", "", 400}, {`{"query":"Pe","memberId":"` + otherID + `"}`, "", "", 400},
		{`{"memberId":"no"}`, "", "", 400}, {`{"query":"pe\u0000"}`, "", "", 400},
	} {
		t.Run(tc.body, func(t *testing.T) {
			t.Parallel()
			rg := newRig(t)
			token := rg.signInGrant(grantSpec{scope: "directory:read", agentScopes: scopes(scope.DirectoryRead)})
			rec := rg.serve(request{method: http.MethodPost, target: target, body: tc.body, authorization: token})
			if rec.Code != tc.status {
				t.Fatalf("response = %d %s", rec.Code, rec.Body)
			}
			if tc.status == 200 {
				want := "Directory org=" + orgID + " caller=" + userID + " override=false query=" + tc.query + " member=" + tc.id
				body := line(`{"members":[{"id":"` + otherID + `","name":"Person"}]}`)
				if !slices.Equal(rg.store.calls, []string{want}) || rec.Body.String() != body {
					t.Errorf("calls = %q, response = %s", rg.store.calls, rec.Body)
				}
			} else if len(rg.store.calls) > 0 {
				t.Error("invalid selector reached store")
			}
		})
	}
}

// TestSandboxDeletionLeavesTheLibraryAlone: the agents of a sandbox only name pictures of their owner's library, so
// deleting the sandbox removes no stored object, and the directory still shows a colleague's uploaded picture as a url.
func TestSandboxDeletionLeavesTheLibraryAloneAndBadConfig(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(userID, roleMember)
	token := "0123456789abcdef0123456789abcdef"

	rg.store.remove = reply[store.Org]{value: store.Org{ID: orgID, Kind: store.OrgKindSandbox, Name: "sb"}}
	del := rg.serve(request{method: http.MethodDelete, target: "/api/org/" + orgID, cookies: []*http.Cookie{cookie}})
	if del.Code != http.StatusOK {
		t.Fatalf("delete sandbox: code=%d body=%s", del.Code, del.Body.String())
	}

	rg.store.directoryRes = []store.DirectoryMember{{ID: otherID, Name: "Person", Picture: "upload:" + token}}
	dir := rg.serve(request{
		method: http.MethodPost, target: "/api/org/" + orgID + "/directory",
		body: `{"query":"Pe"}`, cookies: []*http.Cookie{cookie},
	})
	wantURL := "https://auth.example.com/picture/" + token + "/256"
	if dir.Code != http.StatusOK || !strings.Contains(dir.Body.String(), wantURL) {
		t.Fatalf("directory picture: code=%d body=%s", dir.Code, dir.Body.String())
	}

	rg.env[config.VarAPIOrigin] = "not-a-url"
	cookies := []*http.Cookie{cookie}
	for _, req := range []request{
		{method: http.MethodPost, target: "/api/org/" + orgID + "/directory", body: `{"query":"Pe"}`, cookies: cookies},
		{method: http.MethodGet, target: "/api/org/" + orgID + "/member", cookies: cookies},
	} {
		if r := rg.serve(req); r.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s bad config = %d, want 503", req.method, req.target, r.Code)
		}
	}

	rg.store.setAdmin = reply[store.Member]{value: storedMember(otherID, true)}
	if r := rg.serve(request{
		method: http.MethodPatch, target: "/api/member/" + otherID, body: `{"admin":true}`, cookies: cookies,
	}); r.Code != http.StatusOK {
		t.Errorf("PATCH member with bad config = %d, want 200", r.Code)
	}

	rg.store.revokeMember = reply[store.Member]{value: storedMember(otherID, false)}
	if r := rg.serve(request{
		method: http.MethodDelete, target: "/api/member/" + otherID, cookies: cookies,
	}); r.Code != http.StatusOK {
		t.Errorf("DELETE member with bad config = %d, want 200", r.Code)
	}
}
