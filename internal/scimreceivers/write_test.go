package scimreceivers_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// bodyCase is one request body to a write route and what must come back. A request refused before the gate costs no
// approval, makes none and writes nothing.
type bodyCase struct {
	name string
	body string
	// program sets the store's outcomes; nil leaves the success the rig programs.
	program func(*fakeStore)
	status  int
	// wantBody is the exact response body, or "" to check only the status.
	wantBody string
	logged   string
	// store is how many times the store was asked.
	store int
	// check inspects the one store call.
	check func(*testing.T, storeCall)
}

func runBodies(t *testing.T, method, target string, cases []bodyCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			programmed(rg)

			if tc.program != nil {
				tc.program(rg.store)
			}

			rec := rg.as(rg.signIn(adminID, roleAdmin), method, target, tc.body)
			if rec.Code != tc.status || (tc.wantBody != "" && rec.Body.String() != tc.wantBody) {
				t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), tc.status, tc.wantBody)
			}

			wantLogged(t, rg, tc.logged)
			wantStoreCalls(t, rg, tc)
		})
	}
}

// wantStoreCalls holds how many times the store was asked, runs the case's own check on the one call, and holds that
// a request refused before the gate, which never reached the store, made and used no approval.
func wantStoreCalls(t *testing.T, rg *rig, tc bodyCase) {
	t.Helper()

	calls := rg.store.callsOf()
	if len(calls) != tc.store {
		t.Fatalf("store calls = %+v, want %d", calls, tc.store)
	}

	if tc.check != nil && len(calls) == 1 {
		tc.check(t, calls[0])
	}

	if tc.store == 0 && tc.status != http.StatusForbidden {
		wantNoApprovals(t, rg)
	}
}

func invalid(code, message string) string { return errorBody(code, message) }

const (
	descBaseURL = "base URL must be an https URL, or an http URL for 127.0.0.1 or localhost, of at most 512 " +
		"characters, as lower-case ASCII, with no userinfo, query, fragment, port 443 or port 80"
	descDescription = "description must be 1 to 128 bytes of normalised text without control characters " +
		"or hidden formatting"
)

// jsonBody is a create body with the members the case names; each value is JSON.
func jsonBody(members ...string) string { return "{" + strings.Join(members, ",") + "}" }

const (
	memberDescription = `"description":"` + description + `"`
	memberBaseURL     = `"baseUrl":"` + baseURL + `"`
)

// TestCreate: a registration is parsed whole before anything else happens, so a request with any bad value, an
// unknown member or a missing required one costs no approval and writes nothing.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestCreate(t *testing.T) {
	t.Parallel()

	org := orgID

	runBodies(t, http.MethodPost, collection, []bodyCase{
		{
			name: "everything", body: jsonBody(memberDescription, memberBaseURL),
			status: http.StatusCreated, store: 1,
			check: func(t *testing.T, call storeCall) {
				t.Helper()

				_, limited := call.created.Scope.Org()
				if call.id != newReceiverID || call.created.Description.String() != description ||
					call.created.BaseURL.String() != baseURL || limited {
					t.Errorf("created = %+v, want an unlimited %s at %s", call.created, description, baseURL)
				}

				if !call.now.Equal(clockAt) {
					t.Errorf("created at %v, want the instant the request was handled, %v", call.now, clockAt)
				}
			},
		},
		{
			name: "limited to an organization", body: jsonBody(memberDescription, memberBaseURL, `"orgId":"`+org+`"`),
			status: http.StatusCreated, store: 1,
			check: func(t *testing.T, call storeCall) {
				t.Helper()

				if got, limited := call.created.Scope.Org(); !limited || got.String() != org {
					t.Errorf("scope = %q, %v, want the organization %s", got.String(), limited, org)
				}
			},
		},
		{
			name: "a loopback address over http", status: http.StatusCreated, store: 1,
			body: jsonBody(memberDescription, `"baseUrl":"http://localhost:3000/scim/v2"`),
		},
		{
			name: "an organization the store says is not standard", body: jsonBody(memberDescription, memberBaseURL,
				`"orgId":"`+org+`"`),
			program: func(f *fakeStore) { f.createErr = store.ErrSCIMScopeUnavailable },
			status:  http.StatusNotFound, wantBody: bodyOrgNotFound, logged: "org_not_found", store: 1,
		},
		{
			name: caseDatabaseDown, body: jsonBody(memberDescription, memberBaseURL),
			program:  func(f *fakeStore) { f.createErr = unavailable("scim_receiver_create_failed") },
			status:   http.StatusServiceUnavailable,
			wantBody: errorBody("scim_receiver_create_failed", "outbound receivers are temporarily unavailable"),
			logged:   "scim_receiver_create_failed", store: 1,
		},

		// Refused before the gate.
		{
			name: "no description", body: jsonBody(memberBaseURL), status: http.StatusBadRequest,
			wantBody: invalid("missing_description", "description is required"), logged: "missing_description",
		},
		{
			name: "no address", body: jsonBody(memberDescription), status: http.StatusBadRequest,
			wantBody: invalid("missing_base_url", "baseUrl is required"), logged: "missing_base_url",
		},
		{
			name: "an empty body object", body: `{}`, status: http.StatusBadRequest,
			wantBody: invalid("missing_description", "description is required"), logged: "missing_description",
		},
		{
			name: "an empty description", body: jsonBody(`"description":""`, memberBaseURL),
			status:   http.StatusBadRequest,
			wantBody: invalid(codeInvalidDesc, descDescription), logged: codeInvalidDesc,
		},
		{
			name: "a description of control characters", body: jsonBody(`"description":"a\u0000b"`, memberBaseURL),
			status:   http.StatusBadRequest,
			wantBody: invalid(codeInvalidDesc, descDescription), logged: codeInvalidDesc,
		},
		{
			name:   "a description over the bound",
			body:   jsonBody(`"description":"`+strings.Repeat("a", 129)+`"`, memberBaseURL),
			status: http.StatusBadRequest, wantBody: invalid(codeInvalidDesc, descDescription),
			logged: codeInvalidDesc,
		},
		{
			name: "plain http to a public host", body: jsonBody(memberDescription, `"baseUrl":"http://pages.example/scim"`),
			status:   http.StatusBadRequest,
			wantBody: invalid(codeInvalidBaseURL, descBaseURL), logged: codeInvalidBaseURL,
		},
		{
			name: "an address with userinfo", body: jsonBody(memberDescription, `"baseUrl":"https://a@pages.example/"`),
			status:   http.StatusBadRequest,
			wantBody: invalid(codeInvalidBaseURL, descBaseURL), logged: codeInvalidBaseURL,
		},
		{
			name: "an address with a query", body: jsonBody(memberDescription, `"baseUrl":"https://pages.example/?x=1"`),
			status:   http.StatusBadRequest,
			wantBody: invalid(codeInvalidBaseURL, descBaseURL), logged: codeInvalidBaseURL,
		},
		{
			name: "an address that is not a URL", body: jsonBody(memberDescription, `"baseUrl":"pages.example"`),
			status:   http.StatusBadRequest,
			wantBody: invalid(codeInvalidBaseURL, descBaseURL), logged: codeInvalidBaseURL,
		},
		{
			name: "an organization id that is not an id", body: jsonBody(memberDescription, memberBaseURL, `"orgId":"acme"`),
			status: http.StatusBadRequest, wantBody: bodyInvalidID, logged: codeInvalidID,
		},
		{
			name: "an empty organization id is not everything", body: jsonBody(memberDescription, memberBaseURL, `"orgId":""`),
			status: http.StatusBadRequest, wantBody: bodyInvalidID, logged: codeInvalidID,
		},
		{
			name: "a null organization id is everything", body: jsonBody(memberDescription, memberBaseURL, `"orgId":null`),
			status: http.StatusCreated, store: 1,
			check: func(t *testing.T, call storeCall) {
				t.Helper()

				if _, limited := call.created.Scope.Org(); limited {
					t.Error("a null organization limited the receiver")
				}
			},
		},
		{
			name: "an unknown member", body: jsonBody(memberDescription, memberBaseURL, `"enabled":false`),
			status: http.StatusBadRequest, logged: codeUnknownField,
		},
		{
			name: "a member given twice", body: jsonBody(memberDescription, memberDescription, memberBaseURL),
			status: http.StatusBadRequest, logged: "duplicate_field",
		},
		{
			name: "a description that is a number", body: jsonBody(`"description":7`, memberBaseURL),
			status: http.StatusBadRequest, logged: codeInvalidType,
		},
		{name: caseEmptyBody, body: "", status: http.StatusBadRequest, logged: "empty_body"},
		{name: "not JSON", body: "nope", status: http.StatusBadRequest, logged: "invalid_json"},
		{
			name: "data after the object", body: jsonBody(memberDescription, memberBaseURL) + "{}",
			status: http.StatusBadRequest, logged: "trailing_data",
		},
		{
			name: caseTooLarge, body: jsonBody(memberDescription, memberBaseURL, `"x":"`+strings.Repeat("a", 5<<10)+`"`),
			status: http.StatusRequestEntityTooLarge, logged: "body_too_large",
		},
	})
}

// TestRemove: a removal names the receiver by the id the boundary parsed and takes no body, and a receiver that is
// not there is the same 404 as one that never was.
func TestRemove(t *testing.T) {
	t.Parallel()

	runBodies(t, http.MethodDelete, itemPath, []bodyCase{
		{
			name: "a receiver", status: http.StatusOK, store: 1,
			wantBody: rowJSON(receiverID, nil) + "\n",
			check: func(t *testing.T, call storeCall) {
				t.Helper()

				if call.id != receiverID || !call.now.Equal(clockAt) {
					t.Errorf("call = %+v, want the receiver removed at %v", call, clockAt)
				}
			},
		},
		{
			name: "a receiver already removed", program: func(f *fakeStore) { f.removeErr = store.ErrNotFound },
			status: http.StatusNotFound, wantBody: bodyNotFound, logged: codeNotFound, store: 1,
		},
		{
			name:     caseDatabaseDown,
			program:  func(f *fakeStore) { f.removeErr = unavailable("scim_receiver_remove_failed") },
			status:   http.StatusServiceUnavailable,
			wantBody: errorBody("scim_receiver_remove_failed", "outbound receivers are temporarily unavailable"),
			logged:   "scim_receiver_remove_failed", store: 1,
		},
	})
}
