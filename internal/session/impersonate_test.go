//nolint:lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a line break per row would hide it
package session_test

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/session"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the impersonation half of the session routes
// (docs/permissions_design.md, "Acting as one of your agents"). whoami and logout
// are open to every credential, an agent's included, so a credential acting as an
// agent reaches them. What they must not do is let the header turn the request
// into something it is not: whoami reports the person's passkey capability only
// to a person, and logout ends the credential that was presented and nothing the
// header named.

// actable is the agent the tests name.
const actable = "00000000-0000-7000-8000-0000000000a9"

// actingRequest presents p for the user and names agent in the header.
func (r *rig) actingRequest(p present, agent string) (request, string) {
	r.t.Helper()

	r.creds.agents[actable] = actableAgent{owner: userID, row: store.ImpersonatedAgent{ID: actable, Scopes: `["agent:read"]`}}

	req, _, id := r.secretFor(p, userID, roleMember, r.authNow.Add(time.Hour))
	req.impersonate = []string{agent}

	return req, id
}

// TestWhoAmIWhileActingAsAnAgentIsNotAPersonsSession: a session that acts as an
// agent is not a person present, so it is not offered the passkey ceremony, which
// is for a person's own session; a key never was. The user is still the user's.
func TestWhoAmIWhileActingAsAnAgentIsNotAPersonsSession(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t)
			req, _ := rig.actingRequest(p, actable)
			req.method, req.target, req.contentType = http.MethodGet, session.PathSession, "-"

			rec := rig.serve(req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
			}

			if !strings.Contains(rec.Body.String(), `"addPasskey":false`) {
				t.Errorf("body = %s, want no passkey capability while acting as an agent", rec.Body)
			}

			if !strings.Contains(rec.Body.String(), `"userId":"`+userID+`"`) {
				t.Errorf("body = %s, want the credential's user", rec.Body)
			}
		})
	}
}

// TestWhoAmIWithoutTheHeaderIsUnchanged: the session still has the capability
// when it does not act as an agent, so the change above is the header's alone.
func TestWhoAmIWithoutTheHeaderIsUnchanged(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t)
			req, _ := rig.actingRequest(p, actable)
			req.impersonate = nil
			req.method, req.target, req.contentType = http.MethodGet, session.PathSession, "-"

			rec := rig.serve(req)

			want := `"addPasskey":` + strconv.FormatBool(!p.key)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
				t.Errorf("response = %d %s, want %s", rec.Code, rec.Body, want)
			}
		})
	}
}

// TestLogoutWhileActingAsAnAgentEndsOnlyThePresentedCredential: the revocation is
// of the secret that was presented and of the user's, exactly as without the
// header; the agent the header named is neither revoked nor named to the store, so
// an impersonating request can end only its own credential and never an agent's.
func TestLogoutWhileActingAsAnAgentEndsOnlyThePresentedCredential(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t)
			req, id := rig.actingRequest(p, actable)
			req.method, req.target = http.MethodPost, session.PathLogout

			rec := rig.serve(req)

			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d (%s), want 204", rec.Code, rec.Body)
			}

			want := []revokeCall{{userID: userID, id: id, now: rig.logoutNow}}
			if !slices.Equal(rig.store.calls, want) {
				t.Errorf("revocations = %v, want only the presented credential %v", rig.store.calls, want)
			}
		})
	}
}

// TestRefusedImpersonationNeverReachesTheRoutes: an agent that is not the user's,
// does not exist or is not an id is the one 401, and nothing is revoked, whether
// the request would have been a logout or a read.
func TestRefusedImpersonationNeverReachesTheRoutes(t *testing.T) {
	t.Parallel()

	const (
		othersAgent = "00000000-0000-7000-8000-0000000000b9"
		unknown     = "00000000-0000-7000-8000-0000000000ee"
	)

	for _, p := range presenters() {
		for _, named := range []string{othersAgent, unknown, "nope", ""} {
			for _, route := range []struct{ method, target string }{
				{http.MethodGet, session.PathSession}, {http.MethodPost, session.PathLogout},
			} {
				t.Run(p.name+" "+route.target+" "+named, func(t *testing.T) {
					t.Parallel()

					rig := newRig(t)
					rig.creds.agents[othersAgent] = actableAgent{
						owner: "00000000-0000-7000-8000-0000000000bb", row: store.ImpersonatedAgent{ID: othersAgent, Scopes: `[]`},
					}

					req, _ := rig.actingRequest(p, named)
					req.method, req.target = route.method, route.target

					rec := rig.serve(req)

					if rec.Code != http.StatusUnauthorized {
						t.Errorf("status = %d (%s), want 401", rec.Code, rec.Body)
					}

					if len(rig.store.calls) != 0 {
						t.Errorf("a refused impersonation revoked %v", rig.store.calls)
					}
				})
			}
		}
	}
}
