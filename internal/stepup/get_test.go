//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package stepup_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// pendingJSON is the exact body of approval1 as the fixture stores it.
func pendingJSON(rg *rig, id string) string {
	return fmt.Sprintf(`{"id":%q,"route":"DELETE /api/user/{id}","status":"pending","details":%s,`+
		`"requester":{"credentialKind":"api_key","credentialId":%q,"ip":"203.0.113.7","userAgent":"cli/1","country":"NL"},`+
		`"createdAt":%d,"expiresAt":%d}`+"\n",
		id, storedDetails, requesterKey, rg.now.Unix(), rg.now.Add(store.ApprovalPendingTTL).Unix())
}

// serverOnly are the names of what an approval holds for the server and never shows.
func serverOnly() []string { return []string{"requestHash", "request_hash", "proof", "challenge"} }

func TestGetShowsOnlyWhatWasStored(t *testing.T) {
	t.Parallel()

	rg := newRig(t)

	rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodGet, itemPrefix+approval1, "")

	if rec.Code != http.StatusOK || rec.Body.String() != pendingJSON(rg, approval1) {
		t.Errorf("response = %d %q, want 200 %q", rec.Code, rec.Body, pendingJSON(rg, approval1))
	}

	wantHeaders(t, rec)
	wantOneCall(t, rg, methodGet, adminA, approval1)

	if logged := rg.logs(); len(logged) != 0 {
		t.Errorf("a success logged %v", logged)
	}

	// The request hash and the proof are the server's, and are not part of what is shown; the sealing key is shown
	// only as publicKey, and only when there is one.
	for _, leaked := range append(serverOnly(), "sealing") {
		if strings.Contains(strings.ToLower(rec.Body.String()), strings.ToLower(leaked)) {
			t.Errorf("the body names %q: %s", leaked, rec.Body)
		}
	}
}

func TestGetShowsAnApprovedApprovalAndItsApprover(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	approvedAt := rg.now.Add(time.Minute).Unix()

	rg.edit(func(a *store.Approval) {
		a.ApprovedAt, a.ExpiresAt = &approvedAt, approvedAt+300
		a.RequesterAgentID = "00000000-0000-7000-8000-0000000000ab"
		a.ApproverIP, a.ApproverUserAgent, a.ApproverCountry = "198.51.100.9", "browser/2", "DE"
	})

	rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodGet, itemPrefix+approval1, "")

	want := fmt.Sprintf(`{"id":%q,"route":"DELETE /api/user/{id}","status":"approved","details":%s,`+
		`"requester":{"credentialKind":"api_key","credentialId":%q,"agentId":"00000000-0000-7000-8000-0000000000ab",`+
		`"ip":"203.0.113.7","userAgent":"cli/1","country":"NL"},`+
		`"approver":{"ip":"198.51.100.9","userAgent":"browser/2","country":"DE"},`+
		`"createdAt":%d,"expiresAt":%d,"approvedAt":%d}`+"\n",
		approval1, storedDetails, requesterKey, rg.now.Unix(), approvedAt+300, approvedAt)

	if rec.Code != http.StatusOK || rec.Body.String() != want {
		t.Errorf("response = %d %q, want 200 %q", rec.Code, rec.Body, want)
	}
}

// TestGetOmitsWhatIsUnknown: a requester the connection did not describe has no empty strings in the body.
func TestGetOmitsWhatIsUnknown(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.edit(func(a *store.Approval) { a.RequesterIP, a.RequesterUserAgent, a.RequesterCountry = "", "", "" })

	rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodGet, itemPrefix+approval1, "")

	want := `"requester":{"credentialKind":"api_key","credentialId":"` + requesterKey + `"},`
	if !strings.Contains(rec.Body.String(), want) {
		t.Errorf("body = %q, want it to hold %s", rec.Body, want)
	}
}

// TestGetEscapesTheStoredDetails: the details are shown as stored, and markup in them cannot end the JSON a page
// parses or the script that reads it.
func TestGetEscapesTheStoredDetails(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.edit(func(a *store.Approval) { a.Details = `{"name":"</script><b>&"}` })

	rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodGet, itemPrefix+approval1, "")

	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<") || strings.Contains(rec.Body.String(), "&") {
		t.Errorf("response = %d %q, want the markup escaped", rec.Code, rec.Body)
	}
}

// TestGetIsOneAnswerForAnApprovalThatIsNotTheirs: another administrator's approval, one that is unknown and one that
// has expired are byte for byte the same answer, so the id is no oracle.
func TestGetIsOneAnswerForAnApprovalThatIsNotTheirs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		id     string
		expire func(*rig)
	}{
		{"another administrator's", approvalB, nil},
		{"an unknown id", nobody, nil},
		{"an expired one", approval1, func(rg *rig) { rg.now = rg.now.Add(store.ApprovalPendingTTL) }},
		{"an expired one, long ago", approval1, func(rg *rig) { rg.now = rg.now.Add(365 * 24 * time.Hour) }},
	}

	for _, tt := range tests {
		for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodPost} {
			t.Run(tt.name+"/"+method, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				who := rg.signIn(adminA, roleAdmin)

				if tt.expire != nil {
					tt.expire(rg)
				}

				target, body := itemPrefix+tt.id, ""
				switch method {
				case http.MethodPatch:
					body = `{"approved":false}`
				case http.MethodPost:
					target += "/begin"
					body = "{}"
				}

				rec := rg.as(who, method, target, body)

				wantFailure(t, rg, rec, http.StatusNotFound, bodyNotFound, "approval_not_found")
			})
		}
	}
}

// TestApprovalExpiryBoundaries: the pending window and the approved window each end at the exact second, and an
// approval of another administrator is not found even when both are live.
func TestApprovalExpiryBoundaries(t *testing.T) {
	t.Parallel()

	approvedAfter := 90 * time.Second
	valid := store.ApprovalValidFor

	tests := []struct {
		name     string
		approved bool
		after    time.Duration
		status   int
	}{
		{"pending, the moment it was created", false, 0, http.StatusOK},
		{"pending, one second before it expires", false, store.ApprovalPendingTTL - time.Second, http.StatusOK},
		{"pending, the second it expires", false, store.ApprovalPendingTTL, http.StatusNotFound},
		{"pending, after it expires", false, store.ApprovalPendingTTL + time.Second, http.StatusNotFound},
		{"approved, the moment of approval", true, approvedAfter, http.StatusOK},
		{"approved, one second before five minutes", true, approvedAfter + valid - time.Second, http.StatusOK},
		{"approved, exactly five minutes", true, approvedAfter + valid, http.StatusNotFound},
		{"approved, a second after five minutes", true, approvedAfter + valid + time.Second, http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			who := rg.signIn(adminA, roleAdmin)

			if tt.approved {
				at := rg.now.Add(approvedAfter).Unix()

				rg.edit(func(a *store.Approval) { a.ApprovedAt, a.ExpiresAt = &at, at+int64(store.ApprovalValidFor.Seconds()) })
			}

			rg.now = rg.now.Add(tt.after)

			rec := rg.as(who, http.MethodGet, itemPrefix+approval1, "")
			if rec.Code != tt.status {
				t.Errorf("status = %d %s, want %d", rec.Code, rec.Body, tt.status)
			}
		})
	}
}

func TestGetStoreFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		err    error
		status int
		body   string
		code   string
	}{
		{"the database is down", unavailableErr(store.CodeApprovalLookupFailed), http.StatusServiceUnavailable,
			unavailableBody(store.CodeApprovalLookupFailed), store.CodeApprovalLookupFailed},
		{"the schema refused the read", internalErr(store.CodeApprovalLookupRejected), http.StatusInternalServerError,
			bodyInternal, store.CodeApprovalLookupRejected},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.store.failures[methodGet] = tt.err

			rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodGet, itemPrefix+approval1, "")

			wantFailure(t, rg, rec, tt.status, tt.body, tt.code)
		})
	}
}

// TestStoredValuesAreParsedAgain: a row that is not what the parsers accept is the service's failure, never sent.
func TestStoredValuesAreParsedAgain(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		edit func(*store.Approval)
	}{
		{"details that are an array", func(a *store.Approval) { a.Details = `[]` }},
		{"details with whitespace around them", func(a *store.Approval) { a.Details = ` {} ` }},
		{"details that are not JSON", func(a *store.Approval) { a.Details = `{` }},
		{"empty details", func(a *store.Approval) { a.Details = `` }},
		{"details of invalid UTF-8", func(a *store.Approval) { a.Details = "{\"a\":\"\xff\"}" }},
		{"details over the bound", func(a *store.Approval) { a.Details = `{"a":"` + strings.Repeat("a", 5000) + `"}` }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.edit(tt.edit)

			rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodGet, itemPrefix+approval1, "")

			wantFailure(t, rg, rec, http.StatusInternalServerError, bodyInternal, "stored_approval_invalid")
		})
	}
}

// sealingKey is a stored sealing key: the suite byte 1 and a 32-byte public key, as store.Approval holds it.
func sealingKey() []byte {
	return append([]byte{1}, bytes.Repeat([]byte{0xAB}, 32)...)
}

// publicKeyOf decodes a response body to a raw map, so absence is told from null and from "".
func publicKeyOf(t *testing.T, body []byte) (string, bool) {
	t.Helper()

	var raw map[string]json.RawMessage

	err := json.Unmarshal(body, &raw)
	if err != nil {
		t.Fatalf("body %q is not a JSON object: %v", body, err)
	}

	value, present := raw["publicKey"]
	if !present {
		return "", false
	}

	var key string

	err = json.Unmarshal(value, &key)
	if err != nil {
		t.Fatalf("publicKey = %s, want a string: %v", value, err)
	}

	return key, true
}

// TestApprovalShowsTheSealingKeyOnlyWhenItHasOne: the key is returned as the client sent it, and an approval without
// one has no member at all, on a read and on the approval that decides it.
func TestApprovalShowsTheSealingKeyOnlyWhenItHasOne(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		stored  []byte
		want    string
		present bool
	}{
		{"a key", sealingKey(), base64.RawURLEncoding.EncodeToString(sealingKey()), true},
		{"a key of zero bytes after the suite", append([]byte{1}, make([]byte, 32)...), "AQ" + strings.Repeat("A", 42), true},
		{"no key", nil, "", false},
		{"an empty key", []byte{}, "", false},
	}

	for _, tt := range tests {
		for _, via := range []string{http.MethodGet, http.MethodPatch} {
			t.Run(tt.name+"/"+via, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				who := rg.signIn(adminA, roleAdmin)
				rg.edit(func(a *store.Approval) { a.SealingKey = tt.stored })

				var rec *httptest.ResponseRecorder

				if via == http.MethodGet {
					rec = rg.as(who, http.MethodGet, itemPrefix+approval1, "")
				} else {
					rec = rg.patch(who, approval1, rg.ceremony(who, rg.passkeyA))
				}

				if rec.Code != http.StatusOK {
					t.Fatalf("response = %d %s, want 200", rec.Code, rec.Body)
				}

				got, present := publicKeyOf(t, rec.Body.Bytes())
				if present != tt.present || got != tt.want {
					t.Errorf("publicKey = %q (present %t), want %q (present %t): %s", got, present, tt.want, tt.present, rec.Body)
				}

				for _, leaked := range serverOnly() {
					if strings.Contains(rec.Body.String(), leaked) {
						t.Errorf("the body names %q: %s", leaked, rec.Body)
					}
				}
			})
		}
	}
}

// TestASealingKeyIsNotShownToAnotherAdministrator: an approval that is not the caller's is one answer whether or
// not it holds a key, so the key leaks nowhere.
func TestASealingKeyIsNotShownToAnotherAdministrator(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   string
		edit func(*rig)
	}{
		{"another administrator's", approval1, func(rg *rig) { rg.store.rows[approval1].owner = adminB }},
		{"an expired one", approval1, func(rg *rig) { rg.now = rg.now.Add(store.ApprovalPendingTTL) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			who := rg.signIn(adminA, roleAdmin)
			rg.edit(func(a *store.Approval) { a.SealingKey = sealingKey() })
			tt.edit(rg)

			rec := rg.as(who, http.MethodGet, itemPrefix+tt.id, "")

			wantFailure(t, rg, rec, http.StatusNotFound, bodyNotFound, "approval_not_found")

			if strings.Contains(rec.Body.String(), "publicKey") {
				t.Errorf("the body names the key: %s", rec.Body)
			}
		})
	}
}

// TestAStoredSealingKeyIsParsedAgain: a key that is not what the parser accepts is the service's failure, never sent.
func TestAStoredSealingKeyIsParsedAgain(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		stored []byte
	}{
		{"too short", sealingKey()[:32]},
		{"too long", append(sealingKey(), 0)},
		{"an unknown suite", append([]byte{2}, sealingKey()[1:]...)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.edit(func(a *store.Approval) { a.SealingKey = tt.stored })

			rec := rg.as(rg.signIn(adminA, roleAdmin), http.MethodGet, itemPrefix+approval1, "")

			wantFailure(t, rg, rec, http.StatusInternalServerError, bodyInternal, "stored_approval_invalid")
		})
	}
}
