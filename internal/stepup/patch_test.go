//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package stepup_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// bodyCases are decisions that are refused before the store is read, by what is wrong with the body.
func bodyCases() []struct {
	name   string
	body   string
	status int
	code   string
} {
	const (
		decision    = `{"approved":false}`
		approve     = `{"approved":true}`
		badJSON     = "invalid_json"
		badDecision = "invalid_decision"
		unknown     = "unknown_field"
		repeated    = "duplicate_field"
		fieldType   = "invalid_field_type"
	)

	return []struct {
		name   string
		body   string
		status int
		code   string
	}{
		{"an empty body", ``, http.StatusBadRequest, "empty_body"},
		{"only whitespace", ` `, http.StatusBadRequest, "empty_body"},
		{"not JSON", `{`, http.StatusBadRequest, badJSON},
		{"JSON that is not an object", `[]`, http.StatusBadRequest, fieldType},
		{"null", `null`, http.StatusBadRequest, CodeMissingApprovedForTest},
		{"an empty object", `{}`, http.StatusBadRequest, CodeMissingApprovedForTest},
		{"approved of null", `{"approved":null}`, http.StatusBadRequest, CodeMissingApprovedForTest},
		{"approved of a string", `{"approved":"true"}`, http.StatusBadRequest, fieldType},
		{"approved of a number", `{"approved":1}`, http.StatusBadRequest, fieldType},
		{"approved of an array", `{"approved":[true]}`, http.StatusBadRequest, fieldType},
		{"approving with no credential", approve, http.StatusBadRequest, "invalid_decision"},
		{"approving with a null credential", `{"approved":true,"credential":null}`, http.StatusBadRequest, badDecision},
		{"rejecting with a credential", `{"approved":false,"credential":{}}`, http.StatusBadRequest, badDecision},
		{"a credential of the wrong type", `{"approved":true,"credential":"x"}`, http.StatusBadRequest, fieldType},
		{"an unknown member", `{"approved":false,"extra":1}`, http.StatusBadRequest, unknown},
		{"an unknown member of the credential", `{"approved":true,"credential":{"extra":1}}`,
			http.StatusBadRequest, unknown},
		{"an unknown member of the response", `{"approved":true,"credential":{"response":{"extra":1}}}`,
			http.StatusBadRequest, unknown},
		{"another case for a member", `{"Approved":false}`, http.StatusBadRequest, unknown},
		{"a repeated member", `{"approved":false,"approved":true}`, http.StatusBadRequest, repeated},
		{"a repeated member, the same value", `{"approved":false,"approved":false}`, http.StatusBadRequest, repeated},
		{"trailing data", decision + ` {}`, http.StatusBadRequest, "trailing_data"},
		{"a second document", decision + decision, http.StatusBadRequest, "trailing_data"},
		{"invalid UTF-8", "{\"approved\":true,\"credential\":{\"id\":\"\xff\"}}", http.StatusBadRequest, "invalid_text"},
		{"the id in the body", `{"approved":false,"id":"` + approval2 + `"}`, http.StatusBadRequest, "unknown_field"},
	}
}

// CodeMissingApprovedForTest names the code the package exports, spelled out so a rename shows here.
const CodeMissingApprovedForTest = "missing_approved"

// TestPatchBodyIsParsedStrictly: every malformed decision is a 400 under its own code, refused before the store is
// read, so nothing about another approval is learned from a body that cannot be one.
func TestPatchBodyIsParsedStrictly(t *testing.T) {
	t.Parallel()

	for _, tt := range bodyCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)

			rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodPatch, itemPrefix+approval1, tt.body)

			wantCode(t, rg, rec, tt.status, tt.code)
			rg.untouched()
		})
	}
}

func TestRejectDeletesAPendingApproval(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)

	rec := rg.as(who, http.MethodPatch, itemPrefix+approval1, `{"approved":false}`)

	want := `{"id":"` + approval1 + `","status":"rejected"}` + "\n"
	if rec.Code != http.StatusOK || rec.Body.String() != want {
		t.Errorf("response = %d %q, want 200 %q", rec.Code, rec.Body, want)
	}

	call := wantOneCall(t, rg, methodReject, adminA, approval1)
	wantAudit(t, call.audit, store.EventApprovalReject, who)

	// It is gone, for the one who rejected it and for a second rejection.
	gone := rg.as(who, http.MethodGet, itemPrefix+approval1, "")
	if gone.Code != http.StatusNotFound {
		t.Errorf("GET after a rejection = %d, want 404", gone.Code)
	}
}

func TestRejectRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		setup  func(*rig)
		id     string
		status int
		body   string
		code   string
	}{
		{"another administrator's approval", nil, approvalB, http.StatusNotFound, bodyNotFound, "approval_not_found"},
		{"an unknown approval", nil, nobody, http.StatusNotFound, bodyNotFound, "approval_not_found"},
		{"an approval that is approved", func(rg *rig) {
			at := rg.now.Unix()

			rg.edit(func(a *store.Approval) { a.ApprovedAt = &at })
		}, approval1, http.StatusConflict, bodyDecided, "approval_decided"},
		{"an approval that has expired", func(rg *rig) { rg.now = rg.now.Add(store.ApprovalPendingTTL) },
			approval1, http.StatusNotFound, bodyNotFound, "approval_not_found"},
		{"the database is down", failing(methodReject, unavailableErr(store.CodeApprovalRejectFailed)),
			approval1, http.StatusServiceUnavailable, unavailableBody(store.CodeApprovalRejectFailed),
			store.CodeApprovalRejectFailed},
		{"the schema refused the write", failing(methodReject, internalErr(store.CodeApprovalRejectRejected)),
			approval1, http.StatusInternalServerError, bodyInternal, store.CodeApprovalRejectRejected},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			who := rg.signIn(adminA, roleAdmin)

			if tt.setup != nil {
				tt.setup(rg)
			}

			rec := rg.as(who, http.MethodPatch, itemPrefix+tt.id, `{"approved":false}`)

			wantFailure(t, rg, rec, tt.status, tt.body, tt.code)

			if _, still := rg.store.rows[approvalB]; !still {
				t.Error("another administrator's approval was rejected")
			}
		})
	}
}

// TestRejectionOfAnApprovedApprovalChangesNothing: a rejection of an approval that is already approved is refused
// and leaves it approved.
func TestRejectionOfAnApprovedApprovalChangesNothing(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	who := rg.signIn(adminA, roleAdmin)

	approved := rg.as(who, http.MethodPatch, itemPrefix+approval1, mustJSON(rg.ceremony(who, rg.passkeyA)))
	if approved.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", approved.Code, approved.Body)
	}

	rg.now = rg.now.Add(time.Second)

	rec := rg.as(who, http.MethodPatch, itemPrefix+approval1, `{"approved":false}`)
	if rec.Code != http.StatusConflict || rec.Body.String() != bodyDecided {
		t.Errorf("reject = %d %s, want 409 decided", rec.Code, rec.Body)
	}

	if row := rg.store.rows[approval1]; row == nil || row.row.ApprovedAt == nil {
		t.Error("the rejection undid the approval")
	}
}

// TestDecisionAtItsLargestFitsTheCap: a decision with every member at its limit fits the route's cap, so the
// cap refuses only what no assertion can be.
func TestDecisionAtItsLargestFitsTheCap(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	body := `{"approved":true,"credential":{"id":"` + strings.Repeat("a", 1400) + `","rawId":"` +
		strings.Repeat("a", 1400) +
		`","type":"public-key","response":{"clientDataJSON":"` + strings.Repeat("a", 4096) + `","authenticatorData":"` +
		strings.Repeat("a", 4096) + `","signature":"` + strings.Repeat("a", 120) + `","userHandle":"` +
		strings.Repeat("a", 90) + `"},"clientExtensionResults":{}}}`

	if len(body) >= 16<<10 {
		t.Fatalf("a decision at its largest is %d bytes, over the cap", len(body))
	}

	rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodPatch, itemPrefix+approval1, body)
	if rec.Code == http.StatusRequestEntityTooLarge {
		t.Errorf("a decision at its largest was refused for its size")
	}
}
