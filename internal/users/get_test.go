//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package users_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/store"
)

func TestGet(t *testing.T) {
	t.Parallel()

	calls := []storeCall{getCall(targetID)}

	revoked := userRow(targetID)
	revoked.RevokedAt = new(int64(1_700_000_050))

	admin := userRow(targetID)
	admin.Role = roleAdmin

	cases := []outcomeCase{
		{
			name:    "an active account",
			program: func(f *fakeStore) { f.got = userRow(targetID) },
			status:  http.StatusOK, body: userJSON(targetID, roleMember, nameAda, "active", nil, "1700000000") + "\n",
			logged: "", calls: calls,
		},
		{
			name:    "an administrator",
			program: func(f *fakeStore) { f.got = admin },
			status:  http.StatusOK, body: userJSON(targetID, roleAdmin, nameAda, "active", nil, "1700000000") + "\n",
			logged: "", calls: calls,
		},
		{
			name:    "a revoked account is shown, with its time",
			program: func(f *fakeStore) { f.got = revoked },
			status:  http.StatusOK,
			body:    userJSON(targetID, roleMember, nameAda, "revoked", revoked.RevokedAt, "1700000000") + "\n",
			logged:  "", calls: calls,
		},
		{
			name:    "no such account",
			program: func(f *fakeStore) { f.getErr = store.ErrNotFound },
			status:  http.StatusNotFound, body: bodyNotFound, logged: "user_not_found", calls: calls,
		},
		{
			name:    "no such account, however the store wraps the outcome",
			program: func(f *fakeStore) { f.getErr = fmt.Errorf("lookup: %w", store.ErrNotFound) },
			status:  http.StatusNotFound, body: bodyNotFound, logged: "user_not_found", calls: calls,
		},
		{
			name:    "the database is unavailable",
			program: func(f *fakeStore) { f.getErr = unavailable(store.CodeUserLookupFailed) },
			status:  http.StatusServiceUnavailable, body: bodyUnavailable(store.CodeUserLookupFailed),
			logged: store.CodeUserLookupFailed, calls: calls,
		},
		{
			name:    "the store reports a defect",
			program: func(f *fakeStore) { f.getErr = rejected(store.CodeUserLookupRejected) },
			status:  http.StatusInternalServerError, body: internalBody,
			logged: store.CodeUserLookupRejected, calls: calls,
		},
		{
			name:    "an unclassified failure is a bare 500",
			program: func(f *fakeStore) { f.getErr = errIO },
			status:  http.StatusInternalServerError, body: internalBody, logged: "internal", calls: calls,
		},
	}

	runOutcomes(t, routeNamed(opGet), cases)
}

// TestSelf: the store is asked for the signed-in administrator and nobody else.
func TestSelf(t *testing.T) {
	t.Parallel()

	calls := []storeCall{getCall(adminID)}

	admin := userRow(adminID)
	admin.Role = roleAdmin

	cases := []outcomeCase{
		{
			name:    "the caller's own account",
			program: func(f *fakeStore) { f.got = admin },
			status:  http.StatusOK, body: userJSON(adminID, roleAdmin, nameAda, "active", nil, "1700000000") + "\n",
			logged: "", calls: calls,
		},
		{
			name:    "an account that is gone by the time it is read",
			program: func(f *fakeStore) { f.getErr = store.ErrNotFound },
			status:  http.StatusNotFound, body: bodyNotFound, logged: "user_not_found", calls: calls,
		},
		{
			name:    "the database is unavailable",
			program: func(f *fakeStore) { f.getErr = unavailable(store.CodeUserLookupFailed) },
			status:  http.StatusServiceUnavailable, body: bodyUnavailable(store.CodeUserLookupFailed),
			logged: store.CodeUserLookupFailed, calls: calls,
		},
		{
			name:    "an unclassified failure is a bare 500",
			program: func(f *fakeStore) { f.getErr = errIO },
			status:  http.StatusInternalServerError, body: internalBody, logged: "internal", calls: calls,
		},
	}

	runOutcomes(t, routeNamed(opSelf), cases)
}

// TestSelfIsNotAnotherAccount: "me" is never read as an id.
func TestSelfIsNotAnotherAccount(t *testing.T) {
	t.Parallel()

	for _, caller := range []string{adminID, targetID} {
		t.Run(caller, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			cookie := rg.signIn(caller, roleAdmin)
			rg.store.got = userRow(caller)

			rec := rg.do(request{
				method: http.MethodGet, target: selfTarget + "?id=" + otherID, body: "", contentType: "",
				cookies: []*http.Cookie{cookie},
			})

			wantCalls(t, rg.store.calls, []storeCall{getCall(caller)})

			if rec.Code != http.StatusOK {
				t.Errorf("response = %d %q", rec.Code, rec.Body.String())
			}
		})
	}
}

// TestSelfWithAnIDThatIsNotOne: a stored defect is a failure, not a 404 that would read as a real
// account.
func TestSelfWithAnIDThatIsNotOne(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	cookie := rg.signIn("not-an-id", roleAdmin)

	rec := rg.as(cookie, http.MethodGet, selfTarget)

	wantResponse(t, rg, rec, http.StatusBadRequest, bodyInvalidID, "invalid_id")
	wantCalls(t, rg.store.calls, nil)
}

func TestPictureURLAndBadConfig(t *testing.T) {
	t.Parallel()

	for _, rt := range routes() {
		t.Run(rt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			cookie := rg.signIn(adminID, roleAdmin)

			stored := userRow(targetID)
			stored.Email = "ada@example.com"
			stored.Picture = "upload:0123456789abcdef0123456789abcdef"
			rg.store.users, rg.store.got, rg.store.revoked = store.UserPage{Users: []store.User{stored}}, stored, stored

			rec := rg.as(cookie, rt.method, rt.target)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}

			wantURL := "https://auth.example.com/picture/0123456789abcdef0123456789abcdef/256"
			if !strings.Contains(rec.Body.String(), wantURL) {
				t.Errorf("body = %s, want picture URL %s", rec.Body.String(), wantURL)
			}

			rg.env[config.VarAPIOrigin] = "not-a-url"

			bad := rg.as(cookie, rt.method, rt.target)
			if bad.Code != http.StatusServiceUnavailable {
				t.Errorf("bad config status = %d, want 503", bad.Code)
			}
		})
	}
}
