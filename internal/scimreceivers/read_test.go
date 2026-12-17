package scimreceivers_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// outcomeCase is one request to a route and what must come back and be asked of the store.
type outcomeCase struct {
	name string
	// target overrides the route's target, for a bad id or a query string.
	target string
	// program sets the store's outcomes.
	program func(*fakeStore)
	status  int
	// body is the exact response body.
	body string
	// logged is the logged error code, "" for a success.
	logged string
	// calls is how many times the store was asked.
	calls int
}

func runOutcomes(t *testing.T, method, target string, cases []outcomeCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			cookie := rg.signIn(adminID, roleAdmin)

			tc.program(rg.store)

			at := target
			if tc.target != "" {
				at = tc.target
			}

			rec := rg.as(cookie, method, at, "")

			if rec.Code != tc.status || rec.Body.String() != tc.body {
				t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), tc.status, tc.body)
			}

			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}

			wantLogged(t, rg, tc.logged)

			if got := len(rg.store.callsOf()); got != tc.calls {
				t.Errorf("store calls = %d, want %d", got, tc.calls)
			}
		})
	}
}

func wantLogged(t *testing.T, rg *rig, code string) {
	t.Helper()

	codes := rg.loggedCodes()

	switch {
	case code == "" && len(codes) != 0:
		t.Errorf("a success logged %v", codes)
	case code != "" && (len(codes) != 1 || codes[0] != code):
		t.Errorf("logged %v, want [%s]", codes, code)
	}
}

func unavailable(code string) *apierr.Error {
	return apierr.New(apierr.Unavailable, code, "outbound receivers are temporarily unavailable").WithCause(errDB)
}

func rejected(code string) *apierr.Error {
	return apierr.New(apierr.Internal, code, "internal error").WithCause(errDB)
}

// TestList: every receiver, newest first as the store gives them, with the organization
// only when there is one; the list is never null.
func TestList(t *testing.T) {
	t.Parallel()

	org := orgID

	runOutcomes(t, http.MethodGet, collection, []outcomeCase{
		{
			name:    "none",
			program: func(f *fakeStore) { f.list = nil },
			status:  http.StatusOK, body: `{"receivers":[]}` + "\n", calls: 1,
		},
		{
			name: "one for everything and one for an organization",
			program: func(f *fakeStore) {
				f.list = []store.SCIMReceiverRow{row(receiverID, nil), row(newReceiverID, &org)}
			},
			status: http.StatusOK, calls: 1,
			body: `{"receivers":[` + rowJSON(receiverID, nil) + `,` + rowJSON(newReceiverID, &org) + `]}` + "\n",
		},
		{
			name:    caseDatabaseDown,
			program: func(f *fakeStore) { f.err = unavailable("scim_receiver_list_failed") },
			status:  http.StatusServiceUnavailable, body: bodyUnavailable, logged: "scim_receiver_list_failed", calls: 1,
		},
		{
			name:    "a schema rule refused the read",
			program: func(f *fakeStore) { f.err = rejected("scim_receiver_list_rejected") },
			status:  http.StatusInternalServerError, body: bodyInternal, logged: "scim_receiver_list_rejected", calls: 1,
		},
	})
}

// TestGet: one receiver, or the same 404 for an id nothing has, and a bad id never reaches the store.
func TestGet(t *testing.T) {
	t.Parallel()

	org := orgID
	badID := collection + "/" + strings.ToUpper(receiverID)

	runOutcomes(t, http.MethodGet, itemPath, []outcomeCase{
		{
			name:    "a receiver for everything",
			program: func(f *fakeStore) { f.got = row(receiverID, nil) },
			status:  http.StatusOK, body: rowJSON(receiverID, nil) + "\n", calls: 1,
		},
		{
			name:    "a receiver of an organization",
			program: func(f *fakeStore) { f.got = row(receiverID, &org) },
			status:  http.StatusOK, body: rowJSON(receiverID, &org) + "\n", calls: 1,
		},
		{
			name:    "no such receiver",
			program: func(f *fakeStore) { f.err = store.ErrNotFound },
			status:  http.StatusNotFound, body: bodyNotFound, logged: codeNotFound, calls: 1,
		},
		{
			name:    caseDatabaseDown,
			program: func(f *fakeStore) { f.err = unavailable("scim_receiver_read_failed") },
			status:  http.StatusServiceUnavailable,
			body:    errorBody("scim_receiver_read_failed", "outbound receivers are temporarily unavailable"),
			logged:  "scim_receiver_read_failed", calls: 1,
		},
		{
			name: "an upper-case id", target: badID, program: func(*fakeStore) {},
			status: http.StatusBadRequest, body: bodyInvalidID, logged: codeInvalidID,
		},
		{
			name: "an id that is not one", target: collection + "/nope", program: func(*fakeStore) {},
			status: http.StatusBadRequest, body: bodyInvalidID, logged: codeInvalidID,
		},
		{
			name: "an id with a path in it", target: itemPath + "/x", program: func(*fakeStore) {},
			status: http.StatusNotFound, body: bodyNoRoute, logged: "not_found",
		},
	})
}

const bodyInvalidID = `{"error":{"code":"invalid_id","message":` +
	`"id must be a lower-case UUID such as 01234567-89ab-cdef-0123-456789abcdef"}}` + "\n"

// errUnclassified is an error nobody classified, with a secret in it, so a leak into a response is visible.
var errUnclassified = errors.New("connection string postgres://user:hunter2@host/db")

// TestUnclassifiedStoreErrorIsNotLeaked: whatever the store returns that nobody classified is a 500 that says
// nothing of its cause.
func TestUnclassifiedStoreErrorIsNotLeaked(t *testing.T) {
	t.Parallel()

	runOutcomes(t, http.MethodGet, itemPath, []outcomeCase{
		{
			name:    "an error nothing classified",
			program: func(f *fakeStore) { f.err = errUnclassified },
			status:  http.StatusInternalServerError, body: bodyInternal, logged: "internal", calls: 1,
		},
	})
}

// TestReceiversCannotBeChanged: a receiver has no update route, so a change of any kind is refused at the route
// boundary before anyone is asked to approve it or the store is asked to write.
func TestReceiversCannotBeChanged(t *testing.T) {
	t.Parallel()

	tests := []struct{ method, target, body string }{
		{http.MethodPatch, itemPath, `{"description":"Renamed"}`},
		{http.MethodPatch, itemPath, `{"enabled":false}`},
		{http.MethodPut, itemPath, `{"description":"Renamed","baseUrl":"` + baseURL + `"}`},
		{http.MethodPatch, collection, `{"description":"Renamed"}`},
		{http.MethodPut, collection, `{"description":"Renamed","baseUrl":"` + baseURL + `"}`},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target+" "+tt.body, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			programmed(rg)

			rec := rg.as(rg.signIn(adminID, roleAdmin), tt.method, tt.target, tt.body)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("status = %d %s, want 405", rec.Code, rec.Body.String())
			}

			if calls := rg.store.callsOf(); len(calls) != 0 {
				t.Errorf("store calls = %+v, want none", calls)
			}

			if len(rg.approvals.matched) != 0 {
				t.Errorf("approvals asked about %d requests, want none", len(rg.approvals.matched))
			}
		})
	}
}
