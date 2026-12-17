package scimreceivers_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// gatedRoutes are the routes that change what receivers are told, each with a body that reaches its handler.
func gatedRoutes() []accessRoute {
	var gated []accessRoute

	for _, rt := range accessRoutes() {
		if rt.callsTheGate {
			gated = append(gated, rt)
		}
	}

	return gated
}

const pendingID = "01890000-0000-7000-8000-0000000000f0"

func needed(id string) string {
	return `{"error":{"code":"approval_needed","message":"an approval is needed",` +
		`"data":{"approvalId":"` + id + `"}}}` + "\n"
}

// approvalCase is one state of the approvals a gated write finds, and what must follow.
type approvalCase struct {
	name      string
	approvals func(*fakeApprovals)
	status    int
	// body is the exact body, or "" when it carries an id the request chose.
	body string
	// created is how many pending approvals the request made, redeemed how many it used up.
	created, redeemed int
}

func bodyApprovalsUnavailable() string {
	return errorBody(codeApprovalUnavail, "approvals are temporarily unavailable")
}

func approvalCases() []approvalCase {
	pending := func(a *fakeApprovals) { a.match, a.found = store.ApprovalMatch{ID: pendingID, Approved: false}, true }
	unstorable := func(a *fakeApprovals) {
		a.match, a.found, a.createErr = store.ApprovalMatch{}, false, store.ErrConflict
	}

	return []approvalCase{
		{"an approved approval of this request is used", func(*fakeApprovals) {}, statusOK, "", 0, 1},
		{"a pending approval is reused and nothing is created", pending, http.StatusForbidden, needed(pendingID), 0, 0},
		{"no approval creates one and asks for it", (*fakeApprovals).none, http.StatusForbidden, "", 1, 0},
		{"an approval used by another request in between is as having none",
			func(a *fakeApprovals) { a.gone = true }, http.StatusForbidden, "", 1, 1},
		{"the approvals cannot be read", func(a *fakeApprovals) { a.matchErr = errDB },
			http.StatusServiceUnavailable, bodyApprovalsUnavailable(), 0, 0},
		{"the approval cannot be used", func(a *fakeApprovals) { a.redeemErr = errDB },
			http.StatusServiceUnavailable, bodyApprovalsUnavailable(), 0, 1},
		{"the approval cannot be stored", unstorable, http.StatusServiceUnavailable, bodyApprovalsUnavailable(), 1, 0},
	}
}

// TestEveryWriteNeedsAnApproval: a change without the administrator's approval of exactly this request is refused
// before the store is asked to change anything, and the refusal carries the approval to decide.
func TestEveryWriteNeedsAnApproval(t *testing.T) {
	t.Parallel()

	for _, rt := range gatedRoutes() {
		for _, tc := range approvalCases() {
			t.Run(rt.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				programmed(rg)
				tc.approvals(rg.approvals)

				rec := rg.as(rg.signIn(adminID, roleAdmin), rt.method, rt.target, rt.body)

				want := tc.status
				if want == statusOK {
					want = rt.successCode
				}

				if rec.Code != want || (tc.body != "" && rec.Body.String() != tc.body) {
					t.Fatalf("response = %d %s, want %d %s", rec.Code, rec.Body.String(), want, tc.body)
				}

				wantApprovalsUsed(t, rg, tc, want, rec.Body.String())

				// The store is asked only when an approval was used up and the request went on.
				if reached := len(rg.store.callsOf()); (reached == 1) != (want == rt.successCode) {
					t.Errorf("store calls = %d for a response of %d", reached, rec.Code)
				}
			})
		}
	}
}

// wantApprovalsUsed holds how many approvals the request made and used, and that a new one is named in the refusal
// by the id it was stored with.
func wantApprovalsUsed(t *testing.T, rg *rig, tc approvalCase, status int, body string) {
	t.Helper()

	if len(rg.approvals.created) != tc.created || len(rg.approvals.redeemed) != tc.redeemed {
		t.Errorf("created %d and used %d approvals, want %d and %d",
			len(rg.approvals.created), len(rg.approvals.redeemed), tc.created, tc.redeemed)
	}

	if tc.created == 1 && status == http.StatusForbidden && body != needed(rg.approvals.created[0].ID) {
		t.Errorf("body = %s, want the new approval %s", body, rg.approvals.created[0].ID)
	}
}

// statusOK stands for the route's own success status in a table that covers several routes.
const statusOK = -1

// asked is a request an administrator's session makes and the hash of the approval it asks about.
type asked struct {
	admin, method, target, body string
}

func (a asked) hash(t *testing.T) string {
	t.Helper()

	rg := newRig(t)
	programmed(rg)

	rec := rg.as(rg.signIn(a.admin, roleAdmin), a.method, a.target, a.body)
	if rec.Code >= http.StatusBadRequest || len(rg.approvals.matched) != 1 {
		t.Fatalf("%s %s: status = %d %s, approvals asked about %d requests, want a success asking about 1",
			a.method, a.target, rec.Code, rec.Body.String(), len(rg.approvals.matched))
	}

	return string(rg.approvals.matched[0])
}

// TestWriteApprovalCoversExactlyTheRequest: what an approval is bound to is the administrator, the route, the
// credential and every value the request carries, so an approval of one registration cannot be used to register
// another, and one to register is not one to remove.
func TestWriteApprovalCoversExactlyTheRequest(t *testing.T) {
	t.Parallel()

	const (
		other    = "01890000-0000-7000-8000-0000000000ab"
		otherOrg = "01890000-0000-7000-8000-0000000000cd"
		base     = `"description":"Pages","baseUrl":"https://pages.example/scim/v2"`
	)

	register := func(body string) asked { return asked{adminID, http.MethodPost, collection, body} }
	registered := register(`{` + base + `}`).hash(t)

	tests := []struct {
		name    string
		request asked
		// same: its approval is also the base registration's.
		same bool
	}{
		{"the identical registration", register(`{` + base + `}`), true},
		{"the members in another order",
			register(`{"baseUrl":"https://pages.example/scim/v2","description":"Pages"}`), true},
		{"another administrator", asked{other, http.MethodPost, collection, `{` + base + `}`}, false},
		{"another description",
			register(`{"description":"Other","baseUrl":"https://pages.example/scim/v2"}`), false},
		{"another address", register(`{"description":"Pages","baseUrl":"https://other.example/scim/v2"}`), false},
		{"another path on the same host", register(`{"description":"Pages","baseUrl":"https://pages.example/v3"}`), false},
		{"limited to an organization", register(`{` + base + `,"orgId":"` + orgID + `"}`), false},
		{"limited to another organization", register(`{` + base + `,"orgId":"` + otherOrg + `"}`), false},
		{"everything, said explicitly, is everything", register(`{` + base + `,"orgId":null}`), true},
		{"removing a receiver", asked{adminID, http.MethodDelete, itemPath, ""}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := tc.request.hash(t) == registered; got != tc.same {
				t.Errorf("hash equals the base registration's = %t, want %t", got, tc.same)
			}
		})
	}
}

// TestRemovalsAreEachTheirOwnApproval: no two removals share an approval, so one could never be spent on another,
// and the same removal asked twice is one request.
func TestRemovalsAreEachTheirOwnApproval(t *testing.T) {
	t.Parallel()

	const other = "01890000-0000-7000-8000-0000000000ab"

	requests := map[string]asked{
		"a removal":         {adminID, http.MethodDelete, itemPath, ""},
		"another's removal": {adminID, http.MethodDelete, collection + "/" + other, ""},
	}

	seen := map[string]string{}

	for name, request := range requests {
		hash := request.hash(t)

		if prior, clash := seen[hash]; clash {
			t.Errorf("%q and %q share an approval: one could be spent on the other", name, prior)
		}

		seen[hash] = name
	}

	removal := requests["a removal"]
	if first, second := removal.hash(t), removal.hash(t); first != second {
		t.Error("the same removal twice is two different requests")
	}
}

// consentCase is a write and what its stored approval must hold.
type consentCase struct {
	name  string
	route accessRoute
	// stored is the route as the approval names it.
	stored string
	// mentions are what the stored details must hold, omits what they must not.
	mentions, omits []string
}

func consentCases() []consentCase {
	routes := map[string]accessRoute{}
	for _, rt := range gatedRoutes() {
		routes[rt.name] = rt
	}

	return []consentCase{
		{opCreate, routes[opCreate], "POST /api/scim/receiver",
			[]string{"register a SCIM receiver", description, baseURL}, []string{"organization"}},
		{opRemove, routes[opRemove], "DELETE /api/scim/receiver/{id}",
			[]string{"remove a SCIM receiver", receiverID}, []string{"description", "baseUrl"}},
	}
}

// TestWriteStoresWhatTheConsentPageShows: the stored description names what is changed, in the server's own words,
// and an approval is of this route, at the platform level, for the administrator that asked.
func TestWriteStoresWhatTheConsentPageShows(t *testing.T) {
	t.Parallel()

	for _, tt := range consentCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			programmed(rg)
			rg.approvals.none()

			rg.as(rg.signIn(adminID, roleAdmin), tt.route.method, tt.route.target, tt.route.body)

			if len(rg.approvals.created) != 1 {
				t.Fatalf("created %d approvals, want 1", len(rg.approvals.created))
			}

			wantStored(t, rg.approvals.created[0], tt)
		})
	}
}

func wantStored(t *testing.T, got store.NewApproval, tt consentCase) {
	t.Helper()

	if got.Route.String() != tt.stored || got.UserID != adminID || got.Level.String() != "platform_admin" ||
		got.Target.Kind() != "platform" {
		t.Errorf("approval = %+v, want %s at the platform level for the caller", got, tt.stored)
	}

	if got.Audit.Type != store.EventApprovalCreate || got.Audit.UserID != adminID || got.Audit.CredentialKind == "" {
		t.Errorf("audit = %+v, want an approval.create of the caller naming the credential presented", got.Audit)
	}

	wantMentions(t, got.Details.String(), tt.mentions, tt.omits)
}

// wantMentions holds that the details say everything in mentions and nothing in omits.
func wantMentions(t *testing.T, details string, mentions, omits []string) {
	t.Helper()

	for _, want := range mentions {
		if !strings.Contains(details, want) {
			t.Errorf("details %s do not mention %q", details, want)
		}
	}

	for _, not := range omits {
		if strings.Contains(details, not) {
			t.Errorf("details %s mention %q, which this request does not change", details, not)
		}
	}
}

// TestRegistrationDetailsNameTheOrganization: an organization the receiver is limited to is part of what the
// approver reads, so the scope of what a receiver will be told is never a surprise.
func TestRegistrationDetailsNameTheOrganization(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	programmed(rg)
	rg.approvals.none()

	rg.as(rg.signIn(adminID, roleAdmin), http.MethodPost, collection,
		jsonBody(memberDescription, memberBaseURL, `"orgId":"`+orgID+`"`))

	if len(rg.approvals.created) != 1 || !strings.Contains(rg.approvals.created[0].Details.String(), orgID) {
		t.Errorf("created = %+v, want details that name the organization %s", rg.approvals.created, orgID)
	}
}

// TestDetailsAreEncodedNotJoined: text a client chose is JSON-encoded into the details, so a description cannot
// forge another member of what the approver reads.
func TestDetailsAreEncodedNotJoined(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	programmed(rg)
	rg.approvals.none()

	forged := `x\",\"baseUrl\":\"https://evil.example/`
	rg.as(rg.signIn(adminID, roleAdmin), http.MethodPost, collection,
		jsonBody(`"description":"`+forged+`"`, memberBaseURL))

	if len(rg.approvals.created) != 1 {
		t.Fatalf("created %d approvals, want 1", len(rg.approvals.created))
	}

	var details map[string]string

	err := json.Unmarshal([]byte(rg.approvals.created[0].Details.String()), &details)
	if err != nil {
		t.Fatalf("details are not one JSON object: %v", err)
	}

	if details["baseUrl"] != baseURL {
		t.Errorf("baseUrl in the details = %q, want %q: a description forged another member", details["baseUrl"], baseURL)
	}
}

// TestWriteSpendsTheApprovalBeforeTheAttempt: the approval is used up before the store is asked, so a change the
// store then refuses has still used it, and sending the same request again needs a new approval.
func TestWriteSpendsTheApprovalBeforeTheAttempt(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	programmed(rg)
	rg.store.removeErr = store.ErrNotFound

	rec := rg.as(rg.signIn(adminID, roleAdmin), http.MethodDelete, itemPath, "")
	if rec.Code != http.StatusNotFound || rec.Body.String() != bodyNotFound {
		t.Fatalf("response = %d %s, want the route's own 404", rec.Code, rec.Body.String())
	}

	if len(rg.approvals.redeemed) != 1 {
		t.Errorf("redeemed %d approvals, want the one the refused attempt used", len(rg.approvals.redeemed))
	}
}
