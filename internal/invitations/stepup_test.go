package invitations_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/invitations"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	capFive = `{"numInvites":5}`
	capSix  = `{"numInvites":6}`
)

// stepUpRequest is one of the routes that need an approval, as a request of an administrator's session.
type stepUpRequest struct {
	name           string
	method, target string
	body           string
	// op is the store operation an approved request ends in.
	op string
	// route is what the approval must say it covers.
	route string
}

func stepUpRequests() []stepUpRequest {
	return []stepUpRequest{
		{
			name: opCreate, method: http.MethodPost, target: collectionPath, op: opCreate,
			body: createBody(text(typeCustom), "1", "", ""), route: "POST /api/invitation",
		},
		{
			name: opUpdate, method: http.MethodPatch, target: itemPath, op: opUpdate,
			body: capFive, route: "PATCH /api/invitation/{id}",
		},
		{
			name: "revoke", method: http.MethodDelete, target: itemPath, op: opRevoke,
			body: "", route: "DELETE /api/invitation/{id}",
		},
		{
			name: "recovery", method: http.MethodPost, target: recoveryPath, op: opRecovery,
			body: `{}`, route: "POST /api/user/{id}/recovery",
		},
	}
}

func (h *harness) stepUp(req stepUpRequest) *httptest.ResponseRecorder {
	h.t.Helper()

	return h.do(request{
		method: req.method, target: req.target, body: req.body,
		cookie: h.session(adminID, auth.RoleAdmin), contentType: "",
	})
}

// needed is the exact body of a refusal that names the approval to decide.
func needed(id string) string {
	return `{"error":{"code":"approval_needed","message":"an approval is needed",` +
		`"data":{"approvalId":"` + id + `"}}}` + "\n"
}

// unavailableApprovals is the exact body of a refusal because approvals could not be read, stored or used.
const unavailableApprovals = `{"error":{"code":"approval_unavailable",` +
	`"message":"approvals are temporarily unavailable"}}` + "\n"

// noApprovalCase is what the gate does for one state of the approvals.
type noApprovalCase struct {
	name      string
	approvals func(*fakeApprovals)
	status    int
	body      string
	created   int
}

func noApprovalCases() []noApprovalCase {
	return []noApprovalCase{
		{
			name: "a pending approval of this request is reused",
			approvals: func(a *fakeApprovals) {
				a.match, a.found = store.ApprovalMatch{ID: approvalID, Approved: false}, true
			},
			status: http.StatusForbidden, body: needed(approvalID),
		},
		{
			name:      "no approval makes one",
			approvals: func(a *fakeApprovals) { a.match, a.found = store.ApprovalMatch{}, false },
			status:    http.StatusForbidden, body: needed(newApprovalID), created: 1,
		},
		{
			name:      "approvals that cannot be read",
			approvals: func(a *fakeApprovals) { a.matchErr = errDB },
			status:    http.StatusServiceUnavailable, body: unavailableApprovals,
		},
		{
			name: "an administrator at the limit of open approvals",
			approvals: func(a *fakeApprovals) {
				a.match, a.found, a.createErr = store.ApprovalMatch{}, false, store.ErrConflict
			},
			status: http.StatusServiceUnavailable, body: unavailableApprovals, created: 1,
		},
		{
			name: "an approval that cannot be used up",
			approvals: func(a *fakeApprovals) {
				a.match, a.found, a.redeemErr = store.ApprovalMatch{ID: approvalID, Approved: true}, true, errDB
			},
			status: http.StatusServiceUnavailable, body: unavailableApprovals,
		},
	}
}

// TestNoApprovalMeansNoChange: without the administrator's approval of exactly this request, the store is never
// asked to change anything, and the answer says which approval to decide.
func TestNoApprovalMeansNoChange(t *testing.T) {
	t.Parallel()

	for _, req := range stepUpRequests() {
		for _, tc := range noApprovalCases() {
			t.Run(req.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				tc.approvals(harn.approvals)

				rec := harn.stepUp(req)

				if rec.Code != tc.status || rec.Body.String() != tc.body {
					t.Errorf("response = %d %s, want %d %s", rec.Code, rec.Body.String(), tc.status, tc.body)
				}

				if len(harn.store.calls) != 0 {
					t.Errorf("the store was asked to %v without an approval", harn.opsCalled())
				}

				wantCreated(t, harn, req.route, tc.created)
			})
		}
	}
}

// wantCreated checks how many pending approvals the request made, and that each is of the caller for the route.
func wantCreated(t *testing.T, harn *harness, route string, count int) {
	t.Helper()

	if len(harn.approvals.created) != count {
		t.Errorf("created %d approvals, want %d", len(harn.approvals.created), count)
	}

	for _, made := range harn.approvals.created {
		if made.Route.String() != route || made.UserID != adminID || made.Audit.Type != store.EventApprovalCreate {
			t.Errorf("approval = %+v, want %s of the caller with an approval.create event", made, route)
		}
	}
}

// TestAnApprovedRequestIsUsedUpBeforeTheChange: the approval is used up, once, before the store is asked, and the
// change's event names it.
func TestAnApprovedRequestIsUsedUpBeforeTheChange(t *testing.T) {
	t.Parallel()

	for _, req := range stepUpRequests() {
		t.Run(req.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.store.updated, harn.store.applied = storedRow(nil), true

			rec := harn.stepUp(req)
			if rec.Code >= http.StatusBadRequest {
				t.Fatalf("response = %d %s, want success", rec.Code, rec.Body.String())
			}

			if got := harn.opsCalled(); len(got) != 1 || got[0] != req.op {
				t.Errorf("store calls = %v, want one %s", got, req.op)
			}

			if len(harn.approvals.created) != 0 || len(harn.approvals.redeemed) != 1 {
				t.Errorf("created %d and used %d approvals, want 0 and 1",
					len(harn.approvals.created), len(harn.approvals.redeemed))
			}

			wantUsed(t, harn)
		})
	}
}

// wantUsed checks the redemption names the approval found and its owner, and the change's event names the approval.
func wantUsed(t *testing.T, harn *harness) {
	t.Helper()

	if got := harn.approvals.redeemed[0]; got.ID != approvalID || got.UserID != adminID ||
		got.Audit.Type != store.EventApprovalUse {
		t.Errorf("redeemed %+v, want the approval found, its owner and an approval.use event", got)
	}

	call := harn.store.calls[0]
	if got := call.audit.ApprovalID + call.created.Audit.ApprovalID; got != approvalID {
		t.Errorf("the change's event names approval %q, want %q", got, approvalID)
	}
}

// TestAnApprovalGoneWhenUsedIsAskedForAgain: an approval used by another request, expired or demoted between the
// match and its use is the same as having none, and the store is never asked.
func TestAnApprovalGoneWhenUsedIsAskedForAgain(t *testing.T) {
	t.Parallel()

	for _, req := range stepUpRequests() {
		t.Run(req.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.approvals.gone = true

			rec := harn.stepUp(req)

			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
				t.Errorf("response = %d %s, want 403 approval_needed", rec.Code, rec.Body.String())
			}

			if len(harn.approvals.created) != 1 || len(harn.store.calls) != 0 {
				t.Errorf("created %d approvals and asked the store %d times, want 1 and 0",
					len(harn.approvals.created), len(harn.store.calls))
			}
		})
	}
}

// TestARefusalAfterTheApprovalWasUsedKeepsItsOwnAnswer: the approval is used before the attempt, so the store's
// refusal is the route's usual answer, and the identical request sent again is not a free retry: its approval is
// gone, so it needs a new one.
func TestARefusalAfterTheApprovalWasUsedKeepsItsOwnAnswer(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		req      stepUpRequest
		failure  func(*fakeStore)
		status   int
		wantCode string
	}{
		{"create: the store is unavailable", stepUpRequests()[0],
			func(s *fakeStore) { s.err = storeFailures("invitation_create_failed", "")[0].err },
			http.StatusServiceUnavailable, "invitation_create_failed"},
		{"create: the organization cannot be named", stepUpRequests()[0],
			func(s *fakeStore) { s.err = store.ErrInvitationOrgUnavailable }, http.StatusNotFound,
			invitations.CodeOrgNotFound},
		{"create: the creator was revoked after the approval", stepUpRequests()[0],
			func(s *fakeStore) { s.err = store.ErrAccountRevoked }, http.StatusUnauthorized, auth.CodeUnauthenticated},
		{"update: the invitation is unknown", stepUpRequests()[1],
			func(s *fakeStore) { s.err = store.ErrNotFound }, http.StatusNotFound, "invitation_not_found"},
		{"update: the invitation is below its uses", stepUpRequests()[1],
			func(s *fakeStore) { s.updated, s.applied = storedRow(nil), false }, http.StatusConflict,
			invitations.CodeBelowUses},
		{"revoke: the invitation is unknown", stepUpRequests()[2],
			func(s *fakeStore) { s.err = store.ErrNotFound }, http.StatusNotFound, "invitation_not_found"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			books := harn.realApprovals()
			tc.failure(harn.store)

			approved := askAndApprove(t, harn, books, tc.req)

			rec := harn.stepUp(tc.req)
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), `"code":"`+tc.wantCode+`"`) {
				t.Fatalf("response = %d %s, want %d %s", rec.Code, rec.Body.String(), tc.status, tc.wantCode)
			}

			wantNoFreeRetry(t, harn, books, tc.req, approved)
		})
	}
}

// wantNoFreeRetry checks that the identical request again is refused naming an approval other than the one that was
// used, and that the store was asked only the once the used approval covered.
func wantNoFreeRetry(t *testing.T, harn *harness, books *ledger, req stepUpRequest, used string) {
	t.Helper()

	if len(harn.store.calls) != 1 {
		t.Fatalf("the store was asked %v, want the one attempt the approval covered", harn.opsCalled())
	}

	again := harn.stepUp(req)
	if again.Code != http.StatusForbidden || approvalIDOf(t, again.Body.Bytes()) == used {
		t.Fatalf("second response = %d %s, want 403 naming a new approval, not %s",
			again.Code, again.Body.String(), used)
	}

	if len(harn.store.calls) != 1 || books.holds() != 1 {
		t.Errorf("store calls = %v with %d approvals held, want no second attempt and one new pending approval",
			harn.opsCalled(), books.holds())
	}
}

// askAndApprove sends the request until it is told which approval it needs, has the administrator approve that, and
// returns its id. It is the life of a gated request up to the retry that spends the approval.
func askAndApprove(t *testing.T, harn *harness, books *ledger, req stepUpRequest) string {
	t.Helper()

	first := harn.stepUp(req)
	if first.Code != http.StatusForbidden {
		t.Fatalf("first response = %d %s, want 403 approval_needed", first.Code, first.Body.String())
	}

	id := approvalIDOf(t, first.Body.Bytes())
	books.approve(id)

	return id
}

// approvalIDOf is the approval a refusal names.
func approvalIDOf(t *testing.T, body []byte) string {
	t.Helper()

	var got wireError

	err := json.Unmarshal(body, &got)

	id, _ := got.Error.Data["approvalId"].(string)
	if err != nil || got.Error.Code != "approval_needed" || id == "" {
		t.Fatalf("body = %s (%v), want approval_needed naming an approval", body, err)
	}

	return id
}

// TestAParseRefusalAsksForNoApproval: only syntax is refused before an approval is asked for, and nothing is made.
func TestAParseRefusalAsksForNoApproval(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		req  stepUpRequest
	}{
		{"create", stepUpRequest{method: http.MethodPost, target: collectionPath, body: `{"type":"nope","numInvites":1}`}},
		{"update", stepUpRequest{method: http.MethodPatch, target: itemPath, body: `{}`}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.approvals.none()

			rec := harn.stepUp(tc.req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("response = %d %s, want 400", rec.Code, rec.Body.String())
			}

			if len(harn.approvals.matched)+len(harn.approvals.created)+len(harn.approvals.redeemed) != 0 {
				t.Error("a request refused by its parse looked up, made or used an approval")
			}
		})
	}
}

// TestAnApprovalCoversExactlyTheRequest: every parsed value that changes what a request does changes its hash, so
// an approval of one request is never found for another; and a value that leaves the request as it was leaves
// its hash as it was.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestAnApprovalCoversExactlyTheRequest(t *testing.T) {
	t.Parallel()

	const (
		base     = `{"type":"member","numInvites":1,"label":"a","expiresAt":2000000000,"publicKey":"%KEY%"}`
		otherOrg = "00000000-0000-7000-8000-0000000000dd"
	)

	keyA, keyB := newClientPair(t).public, newClientPair(t).public

	// with is the base request after the replacements, and then with keyA as its key.
	with := func(replacements ...string) string {
		body := strings.NewReplacer(replacements...).Replace(base)

		return strings.ReplaceAll(body, "%KEY%", keyA)
	}

	hashOf := func(target, method, body string) string {
		harn := newHarness(t)
		harn.store.updated, harn.store.applied = storedRow(nil), true

		rec := harn.do(request{
			method: method, target: target, body: body, cookie: harn.session(adminID, auth.RoleAdmin), contentType: "",
		})
		if rec.Code >= http.StatusBadRequest {
			t.Fatalf("%s %s = %d %s", method, body, rec.Code, rec.Body.String())
		}

		if len(harn.approvals.matched) != 1 {
			t.Fatalf("approvals asked about %d requests, want 1", len(harn.approvals.matched))
		}

		return string(harn.approvals.matched[0])
	}

	create := func(body string) string { return hashOf(collectionPath, http.MethodPost, body) }
	reference := create(with())

	cases := []struct {
		name string
		body string
		// same is whether the request is the one that was approved.
		same bool
	}{
		{"the same request", with(), true},
		{"the same request spelled with another key order and spacing",
			`{ "publicKey":"` + keyA + `", "expiresAt":2000000000, "label":"a", "numInvites":1, "type":"member" }`, true},
		{"another role", with(`"member"`, `"`+auth.InvitationAdmin+`"`), false},
		{"another number of accounts", with(`"numInvites":1`, `"numInvites":2`), false},
		{"another label", with(`"label":"a"`, `"label":"b"`), false},
		{"no label", with(`"label":"a",`, ``), false},
		{"another expiry", with(`2000000000`, `2000000001`), false},
		{"the default expiry", with(`"expiresAt":2000000000,`, ``), false},
		{"another key to seal to", with("%KEY%", keyB), false},
		{"a naming of an organization",
			with(`"label":"a"`, `"label":"a","orgId":"`+otherOrg+`","orgRole":"member"`), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := create(tc.body) == reference; got != tc.same {
				t.Errorf("hash equals the approved request's = %t, want %t", got, tc.same)
			}
		})
	}

	// The same cap on another invitation, and another cap on the same one, are other requests; so is a revoke.
	other := "/api/invitation/00000000-0000-7000-8000-0000000000bc"
	update := hashOf(itemPath, http.MethodPatch, capFive)

	updates := []struct {
		name string
		hash string
		same bool
	}{
		{"the same update again", hashOf(itemPath, http.MethodPatch, capFive), true},
		{"the invitation", hashOf(other, http.MethodPatch, capFive), false},
		{"the cap", hashOf(itemPath, http.MethodPatch, `{"numInvites":6}`), false},
		{"the revocation", hashOf(itemPath, http.MethodDelete, ""), false},
		{"the create", reference, false},
	}

	for _, tc := range updates {
		t.Run("update: "+tc.name, func(t *testing.T) {
			if got := tc.hash == update; got != tc.same {
				t.Errorf("hash equals the update's = %t, want %t", got, tc.same)
			}
		})
	}
}

// TestADefaultExpiryDoesNotMakeARetryMiss: the default expiry is the horizon from whenever the request is made, so
// an approval covers the choice of the default and not the instant, and a retry later finds its approval.
func TestADefaultExpiryDoesNotMakeARetryMiss(t *testing.T) {
	t.Parallel()

	hashAt := func(advance int) string {
		harn := newHarness(t)
		harn.clock.now = harn.clock.now.Add(time.Duration(advance) * time.Second)

		rec := harn.do(request{
			method: http.MethodPost, target: collectionPath, body: createBody(text(typeCustom), "1", "", ""),
			cookie: harn.session(adminID, auth.RoleAdmin), contentType: "",
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("response = %d %s", rec.Code, rec.Body.String())
		}

		return string(harn.approvals.matched[0])
	}

	if hashAt(0) != hashAt(90) {
		t.Error("a retry 90 seconds later does not find the approval the first request was given")
	}
}

// TestTheConsentPageDescribesTheCreate: the stored description is valid JSON whatever the label holds, and names the
// key the token is sealed to.
func TestTheConsentPageDescribesTheCreate(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	harn.approvals.none()

	label := `has "quotes", a \ and {"nested":true}`
	pair := newClientPair(t)
	body := `{"type":"` + auth.InvitationAdmin + `","numInvites":3,"label":` + mustJSON(t, label) + `,"publicKey":"` +
		pair.public + `"}`

	harn.do(request{
		method: http.MethodPost, target: collectionPath, body: body,
		cookie: harn.session(adminID, auth.RoleAdmin), contentType: "",
	})

	if len(harn.approvals.created) != 1 {
		t.Fatalf("created %d approvals, want 1", len(harn.approvals.created))
	}

	var details map[string]any

	err := json.Unmarshal([]byte(harn.approvals.created[0].Details.String()), &details)
	if err != nil {
		t.Fatalf("details are not JSON: %v", err)
	}

	if details["label"] != label || details["type"] != auth.InvitationAdmin || details["numInvites"] != float64(3) ||
		details["publicKey"] != pair.public {
		t.Errorf("details = %v, want the parsed values, the label as written and the public key", details)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()

	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}

	return string(encoded)
}

// TestAnApprovalIsDecidedUsedOnceAndThenGone: a request is refused with the approval to decide; asking again before
// the decision names the same approval and makes no second one; once approved the identical request runs exactly
// once; and the same request after that needs a new approval.
func TestAnApprovalIsDecidedUsedOnceAndThenGone(t *testing.T) {
	t.Parallel()

	for _, req := range stepUpRequests() {
		t.Run(req.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			books := harn.realApprovals()
			harn.store.updated, harn.store.applied = storedRow(nil), true

			first := harn.stepUp(req)
			id := approvalIDOf(t, first.Body.Bytes())

			if again := harn.stepUp(req); approvalIDOf(t, again.Body.Bytes()) != id || books.holds() != 1 {
				t.Errorf("a retry before the decision = %s with %d approvals held, want the same approval %s and one held",
					again.Body.String(), books.holds(), id)
			}

			if len(harn.store.calls) != 0 {
				t.Fatalf("the store was asked %v before any approval was decided", harn.opsCalled())
			}

			books.approve(id)

			wantRunsOnceThenNeedsANewApproval(t, harn, books, req, id)
		})
	}
}

// wantRunsOnceThenNeedsANewApproval sends the approved request, which must run once and use the approval up, and then
// sends it again, which must name another approval and not run.
func wantRunsOnceThenNeedsANewApproval(t *testing.T, harn *harness, books *ledger, req stepUpRequest, id string) {
	t.Helper()

	ran := harn.stepUp(req)
	if ran.Code >= http.StatusBadRequest {
		t.Fatalf("the approved request = %d %s, want success", ran.Code, ran.Body.String())
	}

	if got := harn.opsCalled(); len(got) != 1 || got[0] != req.op || books.holds() != 0 {
		t.Errorf("store calls = %v with %d approvals held, want one %s and the approval used up",
			got, books.holds(), req.op)
	}

	after := harn.stepUp(req)
	if approvalIDOf(t, after.Body.Bytes()) == id || len(harn.store.calls) != 1 {
		t.Errorf("after use = %d %s with store calls %v, want a new approval and no second attempt",
			after.Code, after.Body.String(), harn.opsCalled())
	}
}

// TestAnApprovalIsForOneRequestOnly: an approved approval is never found for another request. For each way a
// create, update or revoke can differ from the approved one, the changed request is refused with a new approval
// to decide and the store is not asked; and the request that was approved still runs, once.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestAnApprovalIsForOneRequestOnly(t *testing.T) {
	t.Parallel()

	const (
		base     = `{"type":"member","numInvites":1,"label":"a","expiresAt":2000000000,"publicKey":"%KEY%"}`
		otherOrg = "00000000-0000-7000-8000-0000000000dd"
		otherInv = "/api/invitation/00000000-0000-7000-8000-0000000000bc"
	)

	keyA, keyB := newClientPair(t).public, newClientPair(t).public

	with := func(replacements ...string) string {
		return strings.ReplaceAll(strings.NewReplacer(replacements...).Replace(base), "%KEY%", keyA)
	}

	type call struct{ method, target, body string }

	cases := []struct {
		name     string
		approved call
		changed  call
	}{
		{"create: another type", call{http.MethodPost, collectionPath, with()},
			call{http.MethodPost, collectionPath, with(`"member"`, `"`+auth.InvitationAdmin+`"`)}},
		{"create: another number of accounts", call{http.MethodPost, collectionPath, with()},
			call{http.MethodPost, collectionPath, with(`"numInvites":1`, `"numInvites":2`)}},
		{"create: another label", call{http.MethodPost, collectionPath, with()},
			call{http.MethodPost, collectionPath, with(`"label":"a"`, `"label":"b"`)}},
		{"create: no label", call{http.MethodPost, collectionPath, with()},
			call{http.MethodPost, collectionPath, with(`"label":"a",`, ``)}},
		{"create: another expiry", call{http.MethodPost, collectionPath, with()},
			call{http.MethodPost, collectionPath, with(`2000000000`, `2000000001`)}},
		{"create: the default expiry", call{http.MethodPost, collectionPath, with()},
			call{http.MethodPost, collectionPath, with(`"expiresAt":2000000000,`, ``)}},
		{"create: another key to seal to", call{http.MethodPost, collectionPath, with()},
			call{http.MethodPost, collectionPath, with("%KEY%", keyB)}},
		{"create: an organization named", call{http.MethodPost, collectionPath, with()},
			call{http.MethodPost, collectionPath, with(`"label":"a"`, `"label":"a","orgId":"`+otherOrg+`","orgRole":"member"`)}},
		{"update: another cap", call{http.MethodPatch, itemPath, capFive}, call{http.MethodPatch, itemPath, capSix}},
		{"update: another invitation", call{http.MethodPatch, itemPath, capFive},
			call{http.MethodPatch, otherInv, capFive}},
		{"revoke: another invitation", call{http.MethodDelete, itemPath, ""}, call{http.MethodDelete, otherInv, ""}},
		{"a revoke for an update of the same invitation", call{http.MethodDelete, itemPath, ""},
			call{http.MethodPatch, itemPath, capFive}},
		{"an update for a revoke of the same invitation", call{http.MethodPatch, itemPath, capFive},
			call{http.MethodDelete, itemPath, ""}},
		{"a create for an update", call{http.MethodPatch, itemPath, `{"numInvites":1}`},
			call{http.MethodPost, collectionPath, with()}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			books := harn.realApprovals()
			harn.store.updated, harn.store.applied = storedRow(nil), true

			send := func(c call) *httptest.ResponseRecorder {
				return harn.do(request{method: c.method, target: c.target, body: c.body, cookie: harn.admin(), contentType: ""})
			}

			approved := approvalIDOf(t, send(tc.approved).Body.Bytes())
			books.approve(approved)

			refused := send(tc.changed)
			if refused.Code != http.StatusForbidden || approvalIDOf(t, refused.Body.Bytes()) == approved {
				t.Fatalf("the changed request = %d %s, want 403 naming a new approval, not %s",
					refused.Code, refused.Body.String(), approved)
			}

			if len(harn.store.calls) != 0 {
				t.Fatalf("the store was asked %v for a request that was not approved", harn.opsCalled())
			}

			if ran := send(tc.approved); ran.Code >= http.StatusBadRequest || len(harn.store.calls) != 1 {
				t.Errorf("the approved request = %d %s with %v calls, want it to run once",
					ran.Code, ran.Body.String(), harn.opsCalled())
			}
		})
	}
}

// TestAnApprovalOfAnotherAdministratorIsNotUsed: an approval is its administrator's, so the same request by another
// administrator needs one of its own.
func TestAnApprovalOfAnotherAdministratorIsNotUsed(t *testing.T) {
	t.Parallel()

	const otherAdmin = "00000000-0000-7000-8000-0000000000a9"

	for _, req := range stepUpRequests() {
		t.Run(req.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			books := harn.realApprovals()
			harn.store.updated, harn.store.applied = storedRow(nil), true

			books.approve(approvalIDOf(t, harn.stepUp(req).Body.Bytes()))

			rec := harn.do(request{
				method: req.method, target: req.target, body: req.body,
				cookie: harn.session(otherAdmin, auth.RoleAdmin), contentType: "",
			})
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
				t.Errorf("response = %d %s, want 403 approval_needed", rec.Code, rec.Body.String())
			}

			if len(harn.store.calls) != 0 || books.holds() != 2 {
				t.Errorf("store calls = %v with %d approvals held, want none and one each", harn.opsCalled(), books.holds())
			}
		})
	}
}

// TestAnApprovalDoesNotOutliveItsWindowOrItsAdministrator: an approval that expired, or whose administrator lost
// the role before the request used it, is the same as none.
func TestAnApprovalDoesNotOutliveItsWindowOrItsAdministrator(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		spoil func(*harness, *ledger)
	}{
		{"expired", func(h *harness, _ *ledger) { h.clockAfter(store.ApprovalValidFor + time.Second) }},
		{"the administrator was demoted", func(_ *harness, books *ledger) { books.demoted[adminID] = true }},
	}

	for _, req := range stepUpRequests() {
		for _, tc := range cases {
			t.Run(req.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				books := harn.realApprovals()
				harn.store.updated, harn.store.applied = storedRow(nil), true

				books.approve(approvalIDOf(t, harn.stepUp(req).Body.Bytes()))
				tc.spoil(harn, books)

				rec := harn.stepUp(req)
				if len(harn.store.calls) != 0 || rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
					t.Errorf("response = %d %s with store calls %v, want the request refused", rec.Code, rec.Body.String(),
						harn.opsCalled())
				}
			})
		}
	}
}

// TestTwoRequestsWithOneApprovalRunOnce: the approval is used by exactly one of the requests that race for it, and
// the others are told they need one.
func TestTwoRequestsWithOneApprovalRunOnce(t *testing.T) {
	t.Parallel()

	for _, req := range stepUpRequests() {
		t.Run(req.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			books := harn.realApprovals()
			harn.store.updated, harn.store.applied = storedRow(nil), true

			books.approve(approvalIDOf(t, harn.stepUp(req).Body.Bytes()))

			const racers = 8

			// Each racer has its own session, made before the race: the harness is not safe to build one during it.
			cookies := make([]*http.Cookie, racers)
			for i := range cookies {
				cookies[i] = harn.session(adminID, auth.RoleAdmin)
			}

			codes := make(chan int, racers)

			var wg sync.WaitGroup

			for _, cookie := range cookies {
				wg.Go(func() {
					codes <- harn.do(request{
						method: req.method, target: req.target, body: req.body, cookie: cookie, contentType: "",
					}).Code
				})
			}

			wg.Wait()
			close(codes)

			won, needed := 0, 0

			for code := range codes {
				switch {
				case code == http.StatusForbidden:
					needed++
				case code < http.StatusBadRequest:
					won++
				}
			}

			if won != 1 || needed != racers-1 || len(harn.store.calls) != 1 {
				t.Errorf("%d ran and %d were refused of %d with store calls %v, want exactly one to run",
					won, needed, racers, harn.opsCalled())
			}
		})
	}
}

// TestTheLargestLegitimateRequestStoresDetailsTheApprovalAccepts: for every gated route, the request with the longest
// label of the characters that grow most under JSON escaping, an organization and its role, a sealed-to key and an
// explicit expiry is stored as an approval whose details the approval's own parser accepts, so a legitimate
// request is never refused as a defect of the service.
func TestTheLargestLegitimateRequestStoresDetailsTheApprovalAccepts(t *testing.T) {
	t.Parallel()

	label, err := json.Marshal(strings.Repeat(`"`, input.MaxInvitationLabelRunes))
	if err != nil {
		t.Fatal(err)
	}

	key := newClientPair(t).public

	cases := []struct {
		name, method, target, body string
	}{
		{opCreate, http.MethodPost, collectionPath,
			`{"type":"admin","numInvites":` + strconv.Itoa(input.MaxNumInvites) + `,"label":` + string(label) +
				`,"expiresAt":2000000000,"orgId":"` + namedOrg + `","orgRole":"admin","publicKey":"` + key + `"}`},
		{opUpdate, http.MethodPatch, itemPath, `{"numInvites":` + strconv.Itoa(input.MaxNumInvites) + `}`},
		{opRevoke, http.MethodDelete, itemPath, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.approvals.none()

			rec := harn.do(request{
				method: tc.method, target: tc.target, body: tc.body, cookie: harn.session(adminID, auth.RoleAdmin),
				contentType: "",
			})

			if rec.Code != http.StatusForbidden || len(harn.approvals.created) != 1 {
				t.Fatalf("response = %d %.200s with %d approvals created, want 403 and one", rec.Code, rec.Body,
					len(harn.approvals.created))
			}

			details := harn.approvals.created[0].Details.String()

			_, err := input.ParseApprovalDetails(details)
			if err != nil {
				t.Errorf("stored details of %d bytes (bound %d) are refused: %v", len(details),
					input.MaxApprovalDetailsBytes, err)
			}
		})
	}
}
