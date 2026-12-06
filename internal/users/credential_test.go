//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package users_test

import (
	"net/http"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/scope"
)

// TestRevokeAsksTheStoreWhatTheCredentialMayOverride: the platform administrator's override comes
// from the credential, never from the route. A session and an API key carry it; an OAuth access
// token carries none. The store is asked once, as the credential's own user.
func TestRevokeAsksTheStoreWhatTheCredentialMayOverride(t *testing.T) {
	t.Parallel()

	revoke := scope.UserRevoke

	tests := []struct {
		name string
		// credential is a request with a credential of an account with the role, given the rig.
		credential func(rg *rig, role string) request
		// override is whether the store is told the actor may override.
		override bool
	}{
		{"a session", func(rg *rig, role string) request {
			return request{cookies: []*http.Cookie{rg.signIn(adminID, role)}}
		}, true},
		{"an API key", func(rg *rig, role string) request {
			return request{authorization: rg.signInKey(adminID, role, scope.List{string(revoke)})}
		}, true},
		{"an OAuth access token", func(rg *rig, role string) request {
			return request{authorization: rg.signInToken(adminID, role, string(revoke))}
		}, false},
	}

	// Only an administrator reaches the route at all, which is the boundary's to judge: the role
	// is the primary gate and the scope narrows it.
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)

			req := test.credential(rg, roleAdmin)
			req.method, req.target = http.MethodDelete, itemPrefix+targetID

			rg.store.revokeErr = nil
			rg.store.revoked = userRow(targetID)

			rec := rg.do(req)

			if rec.Code != http.StatusOK {
				t.Fatalf("response = %d %s, want 200", rec.Code, rec.Body)
			}

			want := storeCall{
				op: opRevoke, id: targetID, caller: adminID, override: test.override,
				now: rg.now, cursor: "", limit: 0,
			}

			wantCalls(t, rg.store.calls, []storeCall{want})
		})
	}
}

// TestRevokeRefusesAMemberWhateverTheCredential: an admin scope needs the administrator role, so a
// token of a member is refused at the boundary and the store is never asked.
func TestRevokeRefusesAMemberWhateverTheCredential(t *testing.T) {
	t.Parallel()

	revoke := scope.UserRevoke

	tests := []struct {
		name       string
		credential func(rg *rig) request
	}{
		{"a session", func(rg *rig) request { return request{cookies: []*http.Cookie{rg.signIn(adminID, roleMember)}} }},
		{"an API key", func(rg *rig) request {
			return request{authorization: rg.signInKey(adminID, roleMember, scope.List{string(revoke)})}
		}},
		{"an OAuth access token", func(rg *rig) request {
			return request{authorization: rg.signInToken(adminID, roleMember, string(revoke))}
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)

			req := test.credential(rg)
			req.method, req.target = http.MethodDelete, itemPrefix+targetID

			rec := rg.do(req)

			wantResponse(t, rg, rec, http.StatusForbidden, bodyForbidden, "forbidden")

			if len(rg.store.calls) != 0 {
				t.Errorf("store calls = %+v, want none", rg.store.calls)
			}

			wantNoApprovals(t, rg)
		})
	}
}
