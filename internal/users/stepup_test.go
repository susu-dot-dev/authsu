package users_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// TestRevokeNeedsAnApproval: a revocation without the administrator's approval of exactly this account is refused
// before the store is asked to change anything, and the refusal carries the approval to decide.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestRevokeNeedsAnApproval(t *testing.T) {
	t.Parallel()

	const pending = "01890000-0000-7000-8000-0000000000f0"

	needed := func(id string) string {
		return `{"error":{"code":"approval_needed","message":"an approval is needed",` +
			`"data":{"approvalId":"` + id + `"}}}` + "\n"
	}

	cases := []struct {
		name      string
		approvals func(*fakeApprovals)
		status    int
		body      string
		// created is how many pending approvals the request made.
		created int
		// redeemed is how many approvals were used up, which happens before the store is asked.
		redeemed int
	}{
		{
			name:      "an approved approval of this request is used",
			approvals: func(*fakeApprovals) {},
			status:    http.StatusOK, redeemed: 1,
		},
		{
			name: "a pending approval of this request is reused and nothing is created",
			approvals: func(a *fakeApprovals) {
				a.match, a.found = store.ApprovalMatch{ID: pending, Approved: false}, true
			},
			status: http.StatusForbidden, body: needed(pending),
		},
		{
			name:      "no approval creates one and asks for it",
			approvals: func(a *fakeApprovals) { a.none() },
			status:    http.StatusForbidden, created: 1,
		},
		{
			name:      "the approvals cannot be read",
			approvals: func(a *fakeApprovals) { a.matchErr = errDB },
			status:    http.StatusServiceUnavailable, body: bodyUnavailableApprovals,
		},
		{
			name: "the approval cannot be stored",
			approvals: func(a *fakeApprovals) {
				a.match, a.found, a.createErr = store.ApprovalMatch{}, false, store.ErrConflict
			},
			status: http.StatusServiceUnavailable, body: bodyUnavailableApprovals, created: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			cookie := rg.signIn(adminID, roleAdmin)
			rg.store.revoked = userRow(targetID)

			tc.approvals(rg.approvals)

			rec := rg.as(cookie, http.MethodDelete, itemPrefix+targetID)

			if rec.Code != tc.status || (tc.body != "" && rec.Body.String() != tc.body) {
				t.Fatalf("response = %d %s, want %d %s", rec.Code, rec.Body.String(), tc.status, tc.body)
			}

			wantNamed(t, rg, rec.Body.String(), tc.status == http.StatusForbidden && tc.created == 1, needed)

			if len(rg.approvals.created) != tc.created {
				t.Errorf("created %d approvals, want %d", len(rg.approvals.created), tc.created)
			}

			if len(rg.approvals.redeemed) != tc.redeemed {
				t.Errorf("used %d approvals, want %d", len(rg.approvals.redeemed), tc.redeemed)
			}

			if tc.redeemed == 0 && len(rg.store.calls) != 0 {
				t.Errorf("the store was asked to revoke without an approval: %+v", rg.store.calls)
			}
		})
	}
}

// wantNamed checks, for a request that made an approval, that the refusal names the id it was stored with.
func wantNamed(t *testing.T, rg *rig, body string, made bool, needed func(string) string) {
	t.Helper()

	if made && len(rg.approvals.created) == 1 && body != needed(rg.approvals.created[0].ID) {
		t.Errorf("body = %s, want the new approval %s", body, rg.approvals.created[0].ID)
	}
}

// TestRevokeApprovalCoversExactlyTheAccount: what is approved is the administrator, the route and this account, so
// an approval of one account is not found for another, and another administrator's is not found for this one.
func TestRevokeApprovalCoversExactlyTheAccount(t *testing.T) {
	t.Parallel()

	const other = "01890000-0000-7000-8000-0000000000ab"

	// ask is the hash of the request an administrator makes to revoke an account.
	ask := func(admin, target string) string {
		rg := newRig(t)
		cookie := rg.signIn(admin, roleAdmin)
		rg.store.revoked = userRow(target)

		rec := rg.as(cookie, http.MethodDelete, itemPrefix+target)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}

		if len(rg.approvals.matched) != 1 {
			t.Fatalf("approvals asked about %d requests, want 1", len(rg.approvals.matched))
		}

		return string(rg.approvals.matched[0])
	}

	base := ask(adminID, targetID)

	cases := []struct {
		name         string
		admin, other string
		same         bool
	}{
		{"the same request again", adminID, targetID, true},
		{"the account", adminID, other, false},
		{"the administrator", otherID, targetID, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := ask(tc.admin, tc.other) == base; got != tc.same {
				t.Errorf("hash equals the base request's = %t, want %t", got, tc.same)
			}
		})
	}
}

// TestRevokeStoresWhatTheConsentPageShows: the stored description names the account and is the server's own.
func TestRevokeStoresWhatTheConsentPageShows(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(adminID, roleAdmin)
	rg.approvals.none()

	rg.as(cookie, http.MethodDelete, itemPrefix+targetID)

	if len(rg.approvals.created) != 1 {
		t.Fatalf("created %d approvals, want 1", len(rg.approvals.created))
	}

	got := rg.approvals.created[0]

	if got.Route.String() != "DELETE /api/user/{id}" || got.UserID != adminID ||
		!strings.Contains(got.Details.String(), targetID) {
		t.Errorf("approval = %+v, want this route, the caller and the account named in its details", got)
	}

	if got.Audit.Type != store.EventApprovalCreate || got.Audit.UserID != adminID || got.Audit.CredentialKind == "" {
		t.Errorf("audit = %+v, want an approval.create of the caller naming the credential presented", got.Audit)
	}
}

// TestRevokeSpendsTheApprovalBeforeTheAttempt: the approval is used up before the store is asked, so a revocation
// the store then refuses has still used it, and sending the same request again needs a new approval.
func TestRevokeSpendsTheApprovalBeforeTheAttempt(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		refusal error
		status  int
		body    string
	}{
		{"the account is unknown", store.ErrNotFound, http.StatusNotFound, bodyNotFound},
		{"the last administrator", store.ErrLastAdmin, http.StatusConflict, bodyLastAdmin},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			books := rg.realApprovals()
			cookie := rg.signIn(adminID, roleAdmin)
			rg.store.revokeErr = tc.refusal

			used := askAndApprove(t, rg, books, cookie)

			rec := rg.as(cookie, http.MethodDelete, itemPrefix+targetID)
			if rec.Code != tc.status || rec.Body.String() != tc.body {
				t.Fatalf("response = %d %s, want the route's own %d %s", rec.Code, rec.Body.String(), tc.status, tc.body)
			}

			wantNeedsANewApproval(t, rg, books, cookie, used)
		})
	}
}

// wantNeedsANewApproval checks that the same request again is refused naming an approval other than the one used,
// and that nothing was attempted beyond the one revocation the used approval covered.
func wantNeedsANewApproval(t *testing.T, rg *rig, books *ledger, cookie *http.Cookie, used string) {
	t.Helper()

	again := rg.as(cookie, http.MethodDelete, itemPrefix+targetID)
	if again.Code != http.StatusForbidden || approvalIDOf(t, again.Body.Bytes()) == used {
		t.Errorf("the same request again = %d %s, want 403 naming a new approval, not %s",
			again.Code, again.Body.String(), used)
	}

	if len(rg.store.calls) != 1 || books.holds() != 1 {
		t.Errorf("store calls = %+v with %d approvals held, want one attempt and one new pending approval",
			rg.store.calls, books.holds())
	}
}

// TestRevokeTreatsAnApprovalGoneWhenUsedAsNone: an approval used by another request between the match and its use
// is the same as having none: the caller is asked for a new one and the store is not asked.
func TestRevokeTreatsAnApprovalGoneWhenUsedAsNone(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(adminID, roleAdmin)
	rg.approvals.gone = true

	rec := rg.as(cookie, http.MethodDelete, itemPrefix+targetID)

	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
		t.Errorf("response = %d %s, want 403 approval_needed", rec.Code, rec.Body.String())
	}

	if len(rg.approvals.created) != 1 || len(rg.store.calls) != 0 {
		t.Errorf("created %d approvals and asked the store %d times, want 1 and 0",
			len(rg.approvals.created), len(rg.store.calls))
	}
}

// askAndApprove sends the revocation until it is told which approval it needs, has the administrator approve that
// one, and returns its id.
func askAndApprove(t *testing.T, rg *rig, books *ledger, cookie *http.Cookie) string {
	t.Helper()

	first := rg.as(cookie, http.MethodDelete, itemPrefix+targetID)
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

	var got struct {
		Error struct {
			Code string            `json:"code"`
			Data map[string]string `json:"data"`
		} `json:"error"`
	}

	err := json.Unmarshal(body, &got)
	if err != nil || got.Error.Code != "approval_needed" || got.Error.Data["approvalId"] == "" {
		t.Fatalf("body = %s (%v), want approval_needed naming an approval", body, err)
	}

	return got.Error.Data["approvalId"]
}

// TestRevokeRecordsTheApprovalInItsEvent: the revocation's event names the approval that authorised it.
func TestRevokeRecordsTheApprovalInItsEvent(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn(adminID, roleAdmin)

	rg.as(cookie, http.MethodDelete, itemPrefix+targetID)

	if len(rg.store.audits) != 1 || rg.store.audits[0].ApprovalID != approvalID ||
		rg.store.audits[0].Type != store.EventUserRevoke {
		t.Errorf("audits = %+v, want a user.revoke naming approval %s", rg.store.audits, approvalID)
	}

	if len(rg.approvals.redeemed) != 1 || rg.approvals.redeemed[0].Audit.Type != store.EventApprovalUse {
		t.Errorf("redeemed = %+v, want one approval.use", rg.approvals.redeemed)
	}
}

// TestRevokeApprovalIsDecidedUsedOnceAndThenGone: the revocation is refused with the approval to decide; asking again
// names the same one; once approved the identical request runs exactly once; and after that it needs a new approval.
func TestRevokeApprovalIsDecidedUsedOnceAndThenGone(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	books := rg.realApprovals()
	cookie := rg.signIn(adminID, roleAdmin)
	rg.store.revoked = userRow(targetID)

	id := approvalIDOf(t, rg.as(cookie, http.MethodDelete, itemPrefix+targetID).Body.Bytes())

	if again := approvalIDOf(t, rg.as(cookie, http.MethodDelete, itemPrefix+targetID).Body.Bytes()); again != id ||
		books.holds() != 1 {
		t.Errorf("a retry before the decision named %s with %d approvals held, want %s and one", again, books.holds(), id)
	}

	if len(rg.store.calls) != 0 {
		t.Fatalf("the store was asked %+v before any approval was decided", rg.store.calls)
	}

	books.approve(id)

	if rec := rg.as(cookie, http.MethodDelete, itemPrefix+targetID); rec.Code != http.StatusOK {
		t.Fatalf("the approved request = %d %s, want 200", rec.Code, rec.Body.String())
	}

	if len(rg.store.calls) != 1 || books.holds() != 0 {
		t.Errorf("store calls = %+v with %d approvals held, want one revocation and the approval used up",
			rg.store.calls, books.holds())
	}

	if after := rg.as(cookie, http.MethodDelete, itemPrefix+targetID); approvalIDOf(t, after.Body.Bytes()) == id ||
		len(rg.store.calls) != 1 {
		t.Errorf("after use = %d %s with %d store calls, want a new approval and no second revocation",
			after.Code, after.Body.String(), len(rg.store.calls))
	}
}

// TestRevokeApprovalIsForOneAccountAndOneAdministrator: an approved approval is never found for another account or
// for another administrator, and the account that was approved is still revoked, once.
func TestRevokeApprovalIsForOneAccountAndOneAdministrator(t *testing.T) {
	t.Parallel()

	const (
		other       = "01890000-0000-7000-8000-0000000000ab"
		otherAdmin  = "01890000-0000-7000-8000-0000000000ad"
		approvedFor = targetID
	)

	cases := []struct {
		name   string
		admin  string
		target string
	}{
		{"another account", adminID, other},
		{"another administrator", otherAdmin, approvedFor},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			books := rg.realApprovals()
			cookie := rg.signIn(adminID, roleAdmin)
			rg.store.revoked = userRow(targetID)

			approved := askAndApprove(t, rg, books, cookie)

			refused := rg.as(rg.signIn(tc.admin, roleAdmin), http.MethodDelete, itemPrefix+tc.target)
			if refused.Code != http.StatusForbidden || approvalIDOf(t, refused.Body.Bytes()) == approved {
				t.Fatalf("the other request = %d %s, want 403 naming a new approval, not %s",
					refused.Code, refused.Body.String(), approved)
			}

			if len(rg.store.calls) != 0 {
				t.Fatalf("the store was asked %+v for a request that was not approved", rg.store.calls)
			}

			if ran := rg.as(cookie, http.MethodDelete, itemPrefix+approvedFor); ran.Code != http.StatusOK ||
				len(rg.store.calls) != 1 {
				t.Errorf("the approved request = %d %s with %d store calls, want it to run once",
					ran.Code, ran.Body.String(), len(rg.store.calls))
			}
		})
	}
}

// TestRevokeApprovalDoesNotOutliveItsWindowOrItsAdministrator: an expired approval, or one whose administrator lost
// the role before it was used, is the same as none.
func TestRevokeApprovalDoesNotOutliveItsWindowOrItsAdministrator(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		spoil func(*rig, *ledger)
	}{
		{"expired", func(rg *rig, _ *ledger) { rg.now = rg.now.Add(store.ApprovalValidFor + time.Second) }},
		{"the administrator was demoted", func(_ *rig, books *ledger) { books.demoted[adminID] = true }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			books := rg.realApprovals()
			cookie := rg.signIn(adminID, roleAdmin)
			rg.store.revoked = userRow(targetID)

			askAndApprove(t, rg, books, cookie)

			tc.spoil(rg, books)

			rec := rg.as(cookie, http.MethodDelete, itemPrefix+targetID)
			if rec.Code == http.StatusOK || len(rg.store.calls) != 0 {
				t.Errorf("response = %d %s with store calls %+v, want the request refused", rec.Code, rec.Body.String(),
					rg.store.calls)
			}
		})
	}
}

// TestRevokeApprovalIsUsedByOneOfManyRacingRequests: of the requests that race to use one approval, exactly one
// revokes, and the rest are told they need an approval.
func TestRevokeApprovalIsUsedByOneOfManyRacingRequests(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	books := rg.realApprovals()
	cookie := rg.signIn(adminID, roleAdmin)
	rg.store.revoked = userRow(targetID)

	askAndApprove(t, rg, books, cookie)

	const racers = 8

	codes := make(chan int, racers)

	var wg sync.WaitGroup

	for range racers {
		wg.Go(func() { codes <- rg.as(cookie, http.MethodDelete, itemPrefix+targetID).Code })
	}

	wg.Wait()
	close(codes)

	won, needed := 0, 0

	for code := range codes {
		switch code {
		case http.StatusOK:
			won++
		case http.StatusForbidden:
			needed++
		}
	}

	if won != 1 || needed != racers-1 || len(rg.store.calls) != 1 {
		t.Errorf("%d revoked and %d were refused of %d with %d store calls, want exactly one", won, needed, racers,
			len(rg.store.calls))
	}
}

const (
	nameSession    = "a session"
	nameKeyOfScope = "an API key holding the scope"
	nameOAuthKey   = "an OAuth token holding the scope"
	nameAgentToken = "an agent's grant holding the scope on both lists"
)

// gateCredential is a way to present the revocation: the request, and the credential kind its events record.
type gateCredential struct {
	name string
	// request signs the request in, for the administrator with the role.
	request func(rg *rig, owner string) request
	// kind is the credential kind the events record.
	kind string
}

// reachingCredentials are the credentials the route lets as far as the approval gate.
func reachingCredentials() []gateCredential {
	revoke := string(scope.UserRevoke)

	return []gateCredential{
		{nameSession, func(rg *rig, owner string) request {
			return request{cookies: []*http.Cookie{rg.signIn(owner, roleAdmin)}}
		}, auth.KindSession},
		{nameKeyOfScope, func(rg *rig, owner string) request {
			return request{authorization: rg.signInKey(owner, roleAdmin, scope.List{revoke})}
		}, auth.KindAPIKey},
		{nameOAuthKey, func(rg *rig, owner string) request {
			return request{authorization: rg.signInToken(owner, roleAdmin, revoke)}
		}, auth.KindOAuthAccess},
		// An agent is not refused: it is asked for an administrator's approval like anyone else.
		{nameAgentToken, func(rg *rig, owner string) request {
			return request{authorization: rg.signInAgentToken(owner, roleAdmin, revoke, agentRowID, scope.List{revoke})}
		}, auth.KindOAuthAccess},
	}
}

// refusedCredential is a credential the route refuses before the approval gate, and the refusal.
type refusedCredential struct {
	name    string
	request func(rg *rig) request
	status  int
	code    string
}

func refusedCredentials() []refusedCredential {
	revoke := string(scope.UserRevoke)

	return []refusedCredential{
		{"an API key without the scope", func(rg *rig) request {
			return request{authorization: rg.signInKey(adminID, roleAdmin, scope.List{string(scope.UserRead)})}
		}, http.StatusForbidden, auth.CodeInsufficientScope},
		{"an OAuth token without the scope", func(rg *rig) request {
			return request{authorization: rg.signInToken(adminID, roleAdmin, "profile")}
		}, http.StatusForbidden, auth.CodeInsufficientScope},
		{"an agent's token whose list lacks the scope", func(rg *rig) request {
			return request{authorization: rg.signInAgentToken(adminID, roleAdmin, revoke, agentRowID, scope.List{})}
		}, http.StatusForbidden, auth.CodeInsufficientScope},
		{"an API key of a member", func(rg *rig) request {
			return request{authorization: rg.signInKey(adminID, roleMember, scope.List{revoke})}
		}, http.StatusForbidden, auth.CodeForbidden},
	}
}

// TestRevokeRefusesCredentialsBeforeAnyApproval: the access rules are judged first, so a credential the route
// refuses makes, finds and uses no approval and the store is never asked.
func TestRevokeRefusesCredentialsBeforeAnyApproval(t *testing.T) {
	t.Parallel()

	for _, cred := range refusedCredentials() {
		t.Run(cred.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			books := rg.realApprovals()

			req := cred.request(rg)
			req.method, req.target = http.MethodDelete, itemPrefix+targetID

			rec := rg.do(req)
			if rec.Code != cred.status || !strings.Contains(rec.Body.String(), `"code":"`+cred.code+`"`) {
				t.Errorf("response = %d %s, want %d %s", rec.Code, rec.Body.String(), cred.status, cred.code)
			}

			if books.matches+books.creates+books.redemptions != 0 || len(rg.store.calls) != 0 {
				t.Errorf("a refused credential touched approvals (%d matches, %d created, %d used) or the store %+v",
					books.matches, books.creates, books.redemptions, rg.store.calls)
			}
		})
	}
}

// TestRevokeGateByCredential: whichever credential is let through, it is asked for an approval, which is recorded as
// made by that credential; the approved request is used once, by the credential that asked, and its revocation's event
// names the approval and that credential. The same request by another administrator, or by another credential of the
// same administrator, finds no approval, even once the first credential's has been approved.
func TestRevokeGateByCredential(t *testing.T) {
	t.Parallel()

	for _, cred := range reachingCredentials() {
		t.Run(cred.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			books := rg.realApprovals()
			rg.store.revoked = userRow(targetID)

			// A request signed as the credential, which is held fixed: sending it again is the same credential.
			signed := func(owner string) request {
				req := cred.request(rg, owner)
				req.method, req.target = http.MethodDelete, itemPrefix+targetID

				return req
			}

			asker := signed(adminID)

			asked := rg.do(asker)
			if asked.Code != http.StatusForbidden {
				t.Fatalf("response = %d %s, want 403 approval_needed", asked.Code, asked.Body.String())
			}

			approved := approvalIDOf(t, asked.Body.Bytes())
			books.approve(approved)

			for name, other := range map[string]request{
				"another administrator's credential":           signed(otherID),
				"another credential of the same administrator": signed(adminID),
			} {
				got := rg.do(other)
				if approvalIDOf(t, got.Body.Bytes()) == approved || len(rg.store.calls) != 0 {
					t.Fatalf("%s = %d %s, want a new approval and no revocation", name, got.Code, got.Body.String())
				}
			}

			if ran := rg.do(asker); ran.Code != http.StatusOK || len(rg.store.calls) != 1 {
				t.Fatalf("the approved request = %d %s with %d store calls, want it to run once",
					ran.Code, ran.Body.String(), len(rg.store.calls))
			}

			wantRevokeEvent(t, rg, cred.kind)
		})
	}
}

// wantRevokeEvent checks the revocation recorded one event, by the credential kind, naming the approval used.
func wantRevokeEvent(t *testing.T, rg *rig, kind string) {
	t.Helper()

	if len(rg.store.audits) != 1 || rg.store.audits[0].CredentialKind != kind ||
		rg.store.audits[0].ApprovalID == "" || rg.store.audits[0].Type != store.EventUserRevoke {
		t.Errorf("audits = %+v, want one user.revoke by a %s naming the approval used", rg.store.audits, kind)
	}
}

// TestTheLargestLegitimateRequestStoresDetailsTheApprovalAccepts: the revocation names the account by its id alone,
// so the details it stores are small, and the approval's own parser accepts them.
func TestTheLargestLegitimateRequestStoresDetailsTheApprovalAccepts(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.approvals.none()

	rec := rg.as(rg.signIn(adminID, roleAdmin), http.MethodDelete, itemPrefix+targetID)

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
}
