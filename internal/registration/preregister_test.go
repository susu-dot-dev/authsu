package registration_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/registration"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// preRegisterJSON is the body of a pre-register request for code.
func preRegisterJSON(code string) string {
	return mustJSON(jsonBody{memberCode: code})
}

// TestPreRegisterTellsWhatTheInvitationOffers: a redeemable invitation is
// answered with the organization it names, by name and role and never by id, or
// with null when it names none, so the client knows whether the person is joining
// an organization or creating one. It reads once, at the clock, writes nothing,
// and logs nothing.
func TestPreRegisterTellsWhatTheInvitationOffers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		org  *invitedOrg
		want string
	}{
		{"an invitation that names no organization", nil, `{"org":null}`},
		{"an organization joined as a member", &invitedOrg{acmeName, roleMember},
			`{"org":{"name":"Acme","role":"member"}}`},
		{"an organization joined as an administrator", &invitedOrg{acmeName, roleAdmin},
			`{"org":{"name":"Acme","role":"admin"}}`},
		{"a name that is escaped", &invitedOrg{`<A&"B">`, "member"},
			`{"org":{"name":"\u003cA\u0026\"B\"\u003e","role":"member"}}`},
		{"the longest name", &invitedOrg{strings.Repeat("o", 256), "member"},
			`{"org":{"name":"` + strings.Repeat("o", 256) + `","role":"member"}}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)

			if tc.org != nil {
				r.store.organizations = map[string]invitedOrg{testCode: *tc.org}
			}

			rec := r.post(registration.PathPreRegister, preRegisterJSON(testCode))

			if rec.Code != http.StatusOK || rec.Body.String() != tc.want+"\n" {
				t.Errorf("response = %d %q, want 200 %q", rec.Code, rec.Body.String(), tc.want+"\n")
			}

			wantQuietSuccess(t, r, rec)

			if len(r.store.offered) != 1 || r.store.offered[0] != wantRedeem(testCode, r.now) {
				t.Errorf("offer lookups = %v, want one for the token at now", r.store.offered)
			}

			if len(r.store.redeemed) != 0 || len(r.store.created) != 0 || r.ids != 0 {
				t.Errorf("pre-register made %d redeem lookups, wrote %d accounts and took %d ids: it only reads offers",
					len(r.store.redeemed), len(r.store.created), r.ids)
			}
		})
	}
}

// TestPreRegisterOffersTheFirstRunSecretToTheStore: the configured first-run
// secret is handed to the store as begin hands it, so the first administrator,
// whose invitation is not stored yet, is answered too.
func TestPreRegisterOffersTheFirstRunSecretToTheStore(t *testing.T) {
	t.Parallel()

	r := newRig(t).with(map[string]string{config.SecretFirstRun: otherCode})

	rec := r.post(registration.PathPreRegister, preRegisterJSON(testCode))
	if rec.Code != http.StatusOK {
		t.Fatalf("pre-register = %d %s, want 200", rec.Code, rec.Body)
	}

	if want := wantRedeemWith(testCode, otherCode, r.now); len(r.store.offered) != 1 || r.store.offered[0] != want {
		t.Errorf("offer lookups = %v, want %v", r.store.offered, want)
	}
}

// preRegisterFailure is one way a pre-register is refused.
type preRegisterFailure struct {
	name     string
	body     string
	setup    func(*rig)
	status   int
	response string
	logged   string
	// reads is how many offer lookups the request made.
	reads int
}

func preRegisterFailures() []preRegisterFailure {
	const prefix = `{"invitationCode":"` + testCode + `"`

	refused := func(name, body, code, message string) preRegisterFailure {
		return preRegisterFailure{
			name: name, body: body, setup: nil, status: http.StatusBadRequest,
			response: errorBody(code, message), logged: code, reads: 0,
		}
	}

	badCode := func(name, body string) preRegisterFailure {
		return refused(name, body, codeInvalidInvitation, msgInvalidInvitation)
	}

	cases := []preRegisterFailure{
		refused("not JSON", "{", "invalid_json", "request body is not valid JSON"),
		refused("empty body", "", "empty_body", "request body is empty"),
		refused("unknown member", prefix+`,"name":"b"}`, "unknown_field", "request body has an unknown field"),
		refused("an orgName member", prefix+`,"orgName":"A"}`, "unknown_field", "request body has an unknown field"),
		refused("member in another case", `{"InvitationCode":"`+testCode+`"}`,
			"unknown_field", "request body has an unknown field"),
		refused("repeated member", prefix+`,"invitationCode":"`+testCode+`"}`,
			"duplicate_field", "request body repeats a field"),
		refused("token as a number", `{"invitationCode":7}`, "invalid_field_type", "a field has the wrong type"),
		refused("token is not UTF-8", `{"invitationCode":"a`+"\xff"+`"}`,
			"invalid_text", "request body has text that is not valid UTF-8"),
		badCode("missing token", `{}`),
		badCode("token as null", `{"invitationCode":null}`),
		badCode("empty token", preRegisterJSON("")),
	}

	for _, bad := range invalidInvitationTokens() {
		failure := badCode("invalid token: "+bad.name, preRegisterJSON(bad.value))

		// A token longer than the body cap is refused for its size, before it is
		// parsed.
		if len(failure.body) > registration.MaxPreRegisterBody {
			failure = refused("invalid token: "+bad.name, failure.body, "body_too_large", msgBodyTooLarge)
			failure.status = http.StatusRequestEntityTooLarge
		}

		cases = append(cases, failure)
	}

	return append(cases,
		preRegisterFailure{
			name: "invitation is not redeemable", body: preRegisterJSON(unknownCode), setup: nil,
			status: http.StatusForbidden, response: errorBody(codeInvalidInvitation, msgNotRedeemable),
			logged: codeInvalidInvitation, reads: 1,
		},
		databaseFailure("invitation lookup is unavailable", apierr.Unavailable, store.CodeInvitationCheckFailed,
			http.StatusServiceUnavailable, errorBody(store.CodeInvitationCheckFailed, msgUnavailable)),
		databaseFailure("invitation lookup is a defect", apierr.Internal, store.CodeInvitationCheckRejected,
			http.StatusInternalServerError, bodyInternal),
		preRegisterFailure{
			name: "invitation lookup fails without being classified", body: preRegisterJSON(testCode),
			setup:  func(r *rig) { r.store.redeemErr = errDB },
			status: http.StatusInternalServerError, response: bodyInternal, logged: codeInternal, reads: 1,
		},
	)
}

// databaseFailure is a pre-register whose offer lookup fails with a classified
// error.
func databaseFailure(name string, kind apierr.Kind, code string, status int, response string) preRegisterFailure {
	return preRegisterFailure{
		name: name, body: preRegisterJSON(testCode),
		setup:  func(r *rig) { r.store.redeemErr = classified(kind, code) },
		status: status, response: response, logged: code, reads: 1,
	}
}

// TestPreRegisterFailures: every way a pre-register is refused, with the exact
// answer and proof of what it did and did not read. An invitation that cannot be
// redeemed is the same answer as begin's, whatever the reason.
func TestPreRegisterFailures(t *testing.T) {
	t.Parallel()

	for _, tc := range preRegisterFailures() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)

			if tc.setup != nil {
				tc.setup(r)
			}

			rec := r.post(registration.PathPreRegister, tc.body)

			wantFailure(t, r, rec, tc.status, tc.response, tc.logged)

			if len(r.store.offered) != tc.reads {
				t.Errorf("offer lookups = %d, want %d", len(r.store.offered), tc.reads)
			}

			if len(r.store.created) != 0 {
				t.Errorf("pre-register created %d accounts: it must write nothing", len(r.store.created))
			}
		})
	}
}

// TestPreRegisterAnswersLikeBeginForAnUnusableToken: a token that cannot be
// redeemed is told apart from a malformed one only by status and is the same
// bytes at begin and at pre-register, so pre-register is no better an oracle for
// invitations than begin is.
func TestPreRegisterAnswersLikeBeginForAnUnusableToken(t *testing.T) {
	t.Parallel()

	r := newRig(t)

	begin := r.post(registration.PathBegin, beginJSON(unknownCode, testName))
	pre := r.post(registration.PathPreRegister, preRegisterJSON(unknownCode))

	if begin.Code != pre.Code || begin.Body.String() != pre.Body.String() {
		t.Errorf("pre-register = %d %q, begin = %d %q, want the same answer",
			pre.Code, pre.Body.String(), begin.Code, begin.Body.String())
	}
}

// TestPreRegisterNeedsNoConfiguration: unlike begin, pre-register creates no
// challenge, so a deployment without usable configuration still answers it, from
// the database alone.
func TestPreRegisterNeedsNoConfiguration(t *testing.T) {
	t.Parallel()

	r := newRig(t).with(map[string]string{config.SecretHMAC: ""})

	rec := r.post(registration.PathPreRegister, preRegisterJSON(testCode))
	if rec.Code != http.StatusOK {
		t.Errorf("pre-register = %d %s, want 200", rec.Code, rec.Body)
	}
}

// TestPreRegisterBodyLimitIsExact: a body of exactly MaxPreRegisterBody bytes is
// read and answered, one byte more is refused before it is parsed.
func TestPreRegisterBodyLimitIsExact(t *testing.T) {
	t.Parallel()

	body := preRegisterJSON(testCode)
	padded := func(size int) string { return body + strings.Repeat(" ", size-len(body)) }

	cases := []struct {
		name   string
		body   string
		status int
	}{
		{caseAtLimit, padded(registration.MaxPreRegisterBody), http.StatusOK},
		{caseOverLimit, padded(registration.MaxPreRegisterBody + 1), http.StatusRequestEntityTooLarge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			rec := r.post(registration.PathPreRegister, tc.body)

			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d", rec.Code, tc.status)
			}

			if tc.status == http.StatusRequestEntityTooLarge {
				wantFailure(t, r, rec, tc.status, errorBody("body_too_large", msgBodyTooLarge), "body_too_large")
			}
		})
	}
}

// TestPreRegisterBodyCapFitsEveryLegitimateRequest: MaxPreRegisterBody holds the
// longest token with every byte escaped.
func TestPreRegisterBodyCapFitsEveryLegitimateRequest(t *testing.T) {
	t.Parallel()

	if registration.MaxPreRegisterBody <= maxInvitationTokenBytes*6 {
		t.Errorf("MaxPreRegisterBody = %d cannot hold a maximal request", registration.MaxPreRegisterBody)
	}
}
