//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package stepup_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/stepup"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// codeStoredCredential is the code of a damaged stored passkey.
const codeStoredCredential = stepup.CodeStoredCredentialInvalid

func approvedJSON(created time.Time, id string, at time.Time) string {
	return fmt.Sprintf(`{"id":%q,"route":"DELETE /api/user/{id}","status":"approved",`+levelAndTarget+`"details":%s,`+
		`"requester":{"credentialKind":"api_key","credentialId":%q,"ip":"203.0.113.7","userAgent":"cli/1","country":"NL"},`+
		`"approver":{"ip":"192.0.2.1:1234","userAgent":"browser/9"},`+
		`"createdAt":%d,"expiresAt":%d,"approvedAt":%d}`+"\n",
		id, storedDetails, requesterKey, created.Unix(), at.Add(store.ApprovalValidFor).Unix(), at.Unix())
}

// storeMethods is the names of the store calls the fake recorded, in order.
func (f *fakeStore) storeMethods() []string {
	methods := make([]string, 0, len(f.calls))

	for _, call := range f.calls {
		methods = append(methods, call.method)
	}

	return methods
}

// wantApproveCall fails unless the write was given the caller's approval, the digest of the signed challenge and the
// passkey, at the clock, with the caller's session as the audit event.
func wantApproveCall(t *testing.T, rg *rig, who session, signed []byte) {
	t.Helper()

	approve := rg.store.calls[len(rg.store.calls)-1].approve
	digest := sha256.Sum256(signed)

	got := fmt.Sprintf("%s %s %s %x %x %d", approve.UserID, approve.ID, approve.CredentialRowID,
		approve.RequestHash.Bytes(), approve.ChallengeHash, approve.At.Unix())
	want := fmt.Sprintf("%s %s %s %x %x %d", adminA, approval1, rg.passkeyA.rowID,
		bytes.Repeat([]byte{1}, 32), digest[:], rg.now.Unix())

	if got != want {
		t.Errorf("approve = %s, want %s: the caller's approval, the digest of the signed challenge and the passkey",
			got, want)
	}

	wantAudit(t, approve.Audit, store.EventApprovalApprove, who)
}

func TestApproveWithAPasskey(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)

	signed := unb64(t, rg.begin(who, approval1).PublicKey.Challenge)
	body := rg.authenticator(rg.passkeyA).respond(t, signed)

	rg.store.calls = nil

	created := rg.now
	rg.now = rg.now.Add(40 * time.Second)

	rec := rg.patch(who, approval1, body)

	if want := approvedJSON(created, approval1, rg.now); rec.Code != http.StatusOK || rec.Body.String() != want {
		t.Fatalf("response = %d %q, want 200 %q", rec.Code, rec.Body, want)
	}

	if got, want := rg.store.storeMethods(), []string{methodGet, methodLookup, methodApprove}; !slices.Equal(got, want) {
		t.Fatalf("store calls = %v, want %v", got, want)
	}

	wantApproveCall(t, rg, who, signed)

	// The approval is readable as approved, until five minutes after the approval.
	shown := rg.as(who, http.MethodGet, itemPrefix+approval1, "")
	if want := approvedJSON(created, approval1, rg.now); shown.Code != http.StatusOK || shown.Body.String() != want {
		t.Errorf("GET after = %d %q", shown.Code, shown.Body)
	}

	rg.now = rg.now.Add(store.ApprovalValidFor)

	if gone := rg.as(who, http.MethodGet, itemPrefix+approval1, ""); gone.Code != http.StatusNotFound {
		t.Errorf("GET after five minutes = %d, want 404", gone.Code)
	}
}

// TestApproveAtTheEdgeOfTheChallenge: a challenge that has one second left still approves, and one that has none
// does not, however long the approval itself would have lived.
func TestApproveAtTheEdgeOfTheChallenge(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		after  time.Duration
		status int
	}{
		{"one second left", stepup.ChallengeTTL - time.Second, http.StatusOK},
		{"none left", stepup.ChallengeTTL, http.StatusForbidden},
		{"long gone", 3 * stepup.ChallengeTTL, http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			who := rg.signIn(adminA, roleAdmin)
			body := rg.ceremony(who, rg.passkeyA)

			rg.edit(func(a *store.Approval) { a.ExpiresAt = rg.now.Add(48 * time.Hour).Unix() })

			rg.now = rg.now.Add(tt.after)

			if rec := rg.patch(who, approval1, body); rec.Code != tt.status {
				t.Errorf("status = %d %s, want %d", rec.Code, rec.Body, tt.status)
			}
		})
	}
}

// TestAProofForAnApprovalThatIsNotTheirsIsNotFound: another administrator's approval, even with a proof that would
// be valid for that administrator, is not found, and the proof is never judged.
func TestAProofForAnApprovalThatIsNotTheirsIsNotFound(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	admin1, admin2 := rg.signIn(adminA, roleAdmin), rg.signIn(adminB, roleAdmin)

	body := rg.authenticator(rg.passkeyB).respond(t, unb64(t, rg.begin(admin2, approvalB).PublicKey.Challenge))

	rg.store.calls = nil

	rec := rg.patch(admin1, approvalB, body)

	wantFailure(t, rg, rec, http.StatusNotFound, bodyNotFound, "approval_not_found")

	if got := rg.store.storeMethods(); !slices.Equal(got, []string{methodGet}) {
		t.Errorf("store calls = %v, want only the read that found nothing", got)
	}

	// The same proof, from its owner, approves it.
	if good := rg.patch(admin2, approvalB, body); good.Code != http.StatusOK {
		t.Errorf("the owner's approval = %d %s", good.Code, good.Body)
	}
}

// TestADecidedApprovalCannotBeBegunAgain: begin on an approved approval is refused, so no new challenge is issued
// for something already approved.
func TestADecidedApprovalCannotBeBegunAgain(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)

	at := rg.now.Unix()

	rg.edit(func(a *store.Approval) { a.ApprovedAt = &at })

	rec := rg.as(who, http.MethodPost, itemPrefix+approval1+"/begin", "{}")

	wantFailure(t, rg, rec, http.StatusConflict, bodyDecided, stepup.CodeDecided)
}

type outsideProof struct {
	name   string
	setup  func(*rig)
	status int
	body   string
	code   string
	// writes is how many times the write ran.
	writes int
}

func failing(method string, err error) func(*rig) {
	return func(rg *rig) { rg.store.failures[method] = err }
}

// lostRace is each outcome the real write reports when the world changed after the handler's read. That the real
// write reports them in those situations is proved against SQLite in internal/store and in e2e; what is pinned here
// is how the handler answers each.
func lostRace() []outsideProof {
	return []outsideProof{
		{
			name: "the write found the approval already approved", setup: failing(methodApprove, store.ErrApprovalDecided),
			status: http.StatusConflict, body: bodyDecided, code: stepup.CodeDecided, writes: 1,
		},
		{
			name: "the write found the approval gone", setup: failing(methodApprove, store.ErrNotFound),
			status: http.StatusNotFound, body: bodyNotFound, code: "approval_not_found", writes: 1,
		},
		{
			name: "the write could not stand", setup: failing(methodApprove, store.ErrConflict),
			status: http.StatusForbidden, body: bodyInvalidProof, code: stepup.CodeInvalidProof, writes: 1,
		},
	}
}

func databaseFailures() []outsideProof {
	down := unavailableBody

	return []outsideProof{
		{
			name:   "the database failed at the read",
			setup:  failing(methodGet, unavailableErr(store.CodeApprovalLookupFailed)),
			status: http.StatusServiceUnavailable, body: down(store.CodeApprovalLookupFailed),
			code: store.CodeApprovalLookupFailed,
		},
		{
			name:   "the database failed at the lookup",
			setup:  failing(methodLookup, unavailableErr(store.CodeCredentialLookupFailed)),
			status: http.StatusServiceUnavailable, body: down(store.CodeCredentialLookupFailed),
			code: store.CodeCredentialLookupFailed,
		},
		{
			name:   "the database failed at the write",
			setup:  failing(methodApprove, unavailableErr(store.CodeApprovalApproveFailed)),
			status: http.StatusServiceUnavailable, body: down(store.CodeApprovalApproveFailed),
			code: store.CodeApprovalApproveFailed, writes: 1,
		},
		{
			name:   "the schema refused the write",
			setup:  failing(methodApprove, internalErr(store.CodeApprovalApproveReject)),
			status: http.StatusInternalServerError, body: bodyInternal, code: store.CodeApprovalApproveReject, writes: 1,
		},
		{
			name: "the stored passkey's key is damaged",
			setup: func(rg *rig) {
				credential := rg.store.credentials[string(rg.passkeyA.credID)]
				credential.PublicKey = []byte{1, 2, 3}
				rg.store.credentials[string(rg.passkeyA.credID)] = credential
			},
			status: http.StatusInternalServerError, body: bodyInternal, code: codeStoredCredential,
		},
	}
}

func TestApproveRefusalsOutsideTheProof(t *testing.T) {
	t.Parallel()

	for _, tt := range slices.Concat(lostRace(), databaseFailures()) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			who := rg.signIn(adminA, roleAdmin)
			body := rg.ceremony(who, rg.passkeyA)

			tt.setup(rg)

			rec := rg.patch(who, approval1, body)

			wantFailure(t, rg, rec, tt.status, tt.body, tt.code)

			if got := rg.store.called(methodApprove); got != tt.writes {
				t.Errorf("the write ran %d times, want %d", got, tt.writes)
			}
		})
	}
}

// TestAStoredHashThatIsNotOneIsTheServicesFailure: the challenge is bound to the stored hash, so the ceremony is made
// on the damaged row, and the decision is refused as the service's failure, never as a bad proof.
func TestAStoredHashThatIsNotOneIsTheServicesFailure(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)

	rg.edit(func(a *store.Approval) { a.RequestHash = []byte{1} })

	damaged := rg.forge(rg.config().ApprovalKey, who, adminA, approval1, 1, rg.now.Add(time.Minute))
	body := rg.authenticator(rg.passkeyA).respond(t, damaged)

	wantFailure(t, rg, rg.patch(who, approval1, body), http.StatusInternalServerError, bodyInternal,
		stepup.CodeStoredApprovalInvalid)

	if got := rg.store.called(methodApprove); got != 0 {
		t.Errorf("the write ran %d times, want none", got)
	}
}

func TestApproveNeedsTheDeploymentToBeConfigured(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)
	body := rg.ceremony(who, rg.passkeyA)

	delete(rg.env, config.SecretHMAC)

	rec := rg.patch(who, approval1, body)

	wantFailure(t, rg, rec, http.StatusServiceUnavailable, bodyNotConfigured, "not_configured")

	if got := rg.store.called(methodApprove) + rg.store.called(methodReject); got != 0 {
		t.Errorf("a failed request wrote %d times", got)
	}
}
