//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package auth_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// nameAgentKey names the credential that is a key of an agent.
const nameAgentKey = "an agent's key"

// errBadThing is the parser's refusal of a malformed request.
func errBadThing() error {
	refusal := apierr.New(apierr.BadRequest, "invalid_thing", "bad thing")

	return refusal //nolint:wrapcheck // the classified refusal itself
}

// asker is a credential a request is made with, for the tests of who a gate asks.
type asker struct {
	name string
	// present issues the credential and returns the request that carries it.
	present func(*rig) request
	// session is whether it is the person at a passkey session.
	session bool
	// firstParty is whether it is the trusted app, an OAuth token of a grant the user holds.
	firstParty bool
}

// askers are every kind of credential a gated route meets, with the agent-carrying kinds that must stay asked.
func askers() []asker {
	both := scope.List{scope.DefaultSession}

	return []asker{
		{name: nameSession, session: true, present: func(r *rig) request {
			return request{target: stepUpPath, cookies: []*http.Cookie{sessionCookie(r.session())}}
		}},
		{name: "a user's own key", present: func(r *rig) request {
			return request{target: stepUpPath, authorization: "Bearer " + r.apiKey(bearerSpec{scope: both}).Token}
		}},
		{name: nameAgentKey, present: func(r *rig) request {
			key := r.apiKey(bearerSpec{scope: both, agent: agentOne, agentScopes: both.JSON()})

			return request{target: stepUpPath, authorization: "Bearer " + key.Token}
		}},
		{name: "an OAuth token held by an agent", present: func(r *rig) request {
			token := r.grant(grantSpec{scope: scopeRead, agentScopes: both.JSON()})

			return request{target: stepUpPath, authorization: "Bearer " + token.Token}
		}},
		{name: "an OAuth token held by the user", firstParty: true, present: func(r *rig) request {
			token := r.grant(grantSpec{scope: scopeRead, noAgent: true})

			return request{target: stepUpPath, authorization: "Bearer " + token.Token}
		}},
	}
}

// TestAGateAsksEveryCredentialUnlessTheRouteExemptsIt: a route declares who it does not ask. With no exemption every
// credential is asked; with the session exemption only the person at a session is spared, and an agent, a key and an
// OAuth token, whoever holds it, are still asked.
func TestAGateAsksEveryCredentialUnlessTheRouteExemptsIt(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		exempt []auth.Exemption
		// sparedSession and sparedFirstParty are whether the session and the trusted app are not asked under this
		// declaration. Nobody else is spared by any of them.
		sparedSession, sparedFirstParty bool
	}{
		{"no exemption", nil, false, false},
		{"the session exemption", []auth.Exemption{auth.Sessions}, true, false},
		{"the first party exemption", []auth.Exemption{auth.FirstParty}, false, true},
		{"both exemptions", []auth.Exemption{auth.Sessions, auth.FirstParty}, true, true},
		{"an exemption that admits nobody", []auth.Exemption{func(auth.Principal) bool { return false }}, false, false},
		{"the session exemption among others", []auth.Exemption{
			func(auth.Principal) bool { return false }, auth.Sessions,
		}, true, false},
	}

	for _, tc := range cases {
		for _, who := range askers() {
			t.Run(tc.name+"/"+who.name, func(t *testing.T) {
				t.Parallel()

				rg, p := newRig(t), newProbe()
				p.exempt = tc.exempt
				rg.approvals.found = false

				rec := rg.serve([]auth.Route{p.route(auth.Open().FromOAuth())}, who.present(rg))

				if (who.session && tc.sparedSession) || (who.firstParty && tc.sparedFirstParty) {
					wantSpared(t, rg, p, rec)

					return
				}

				wantAsked(t, rg, p, rec)
			})
		}
	}
}

// wantAsked checks a request the gate asked: refused with the approval to decide, the handler not run.
func wantAsked(t *testing.T, rg *rig, p *probe, rec *httptest.ResponseRecorder) {
	t.Helper()

	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) ||
		len(p.handled) != 0 || len(rg.approvals.created) != 1 {
		t.Errorf("response = %d %s, handled %d, created %d, want 403 approval_needed and one approval asked",
			rec.Code, rec.Body, len(p.handled), len(rg.approvals.created))
	}
}

// wantSpared checks a request the gate did not ask: the handler ran once, no approval was looked up, asked for or
// used, and the change it recorded names none.
func wantSpared(t *testing.T, rg *rig, p *probe, rec *httptest.ResponseRecorder) {
	t.Helper()

	if rec.Code != http.StatusOK || len(p.handled) != 1 {
		t.Errorf("status = %d, handled %d, want 200 and the handler run once", rec.Code, len(p.handled))
	}

	a := rg.approvals
	if len(a.hashes) != 0 || len(a.created) != 0 || len(a.redeemed) != 0 {
		t.Errorf("looked up %d, created %d, used %d approvals, want none", len(a.hashes), len(a.created), len(a.redeemed))
	}

	if len(p.events) != 1 || p.events[0].ApprovalID != "" {
		t.Errorf("events = %+v, want one that names no approval", p.events)
	}
}

// TestAnExemptCallerIsStillParsedAndStillRefusedByTheAccess: an exemption skips the approval and nothing else. The
// request is parsed as for anyone, so a malformed one is the client's 400, and the route's access is judged first, so
// a session that may not use the route is refused as ever and never reaches the exemption.
func TestAnExemptCallerIsStillParsedAndStillRefusedByTheAccess(t *testing.T) {
	t.Parallel()

	t.Run("a malformed request is refused", func(t *testing.T) {
		t.Parallel()

		rg, p := newRig(t), newProbe()
		p.exempt, p.parseErr = []auth.Exemption{auth.Sessions}, errBadThing()

		rec := rg.serve([]auth.Route{p.route(auth.Open())}, askers()[0].present(rg))

		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_thing") ||
			len(p.handled) != 0 || len(rg.approvals.hashes) != 0 {
			t.Errorf("response = %d %s, handled %d, looked up %d, want the parser's 400 and nothing more",
				rec.Code, rec.Body, len(p.handled), len(rg.approvals.hashes))
		}
	})

	t.Run("a session without the access is refused", func(t *testing.T) {
		t.Parallel()

		rg, p := newRig(t), newProbe()
		p.exempt = []auth.Exemption{auth.Sessions}

		member := rg.sessionFor(roleMember)
		rec := rg.serve([]auth.Route{p.route(auth.Open().Admin())},
			request{target: stepUpPath, cookies: []*http.Cookie{sessionCookie(member)}})

		if rec.Code != http.StatusForbidden || len(p.handled) != 0 || len(rg.approvals.created) != 0 {
			t.Errorf("response = %d %s, handled %d, created %d, want the access's 403 and no approval",
				rec.Code, rec.Body, len(p.handled), len(rg.approvals.created))
		}
	})
}

// TestExceptNeverChangesTheGateItWasCalledOn: a gate is shared by value across routes, so declaring an exemption on
// one route's copy must leave the original, and every other copy of it, asking everyone.
func TestExceptNeverChangesTheGateItWasCalledOn(t *testing.T) {
	t.Parallel()

	rg, p := newRig(t), newProbe()
	rg.approvals.found = false

	original := p.route(auth.Open())
	spared := original.Approved.Except(auth.Sessions)

	if spared == original.Approved {
		t.Fatal("Except returned the gate it was called on")
	}

	again := original.Approved.Except(auth.Sessions).Except(func(auth.Principal) bool { return false })
	if again == spared {
		t.Fatal("Except returned a shared gate")
	}

	rec := rg.serve([]auth.Route{original}, askers()[0].present(rg))
	if rec.Code != http.StatusForbidden || len(p.handled) != 0 {
		t.Errorf("response = %d, handled %d: the original gate was changed to exempt sessions", rec.Code, len(p.handled))
	}
}

// TestSessionsAdmitsOnlyThePersonAtASession: the exemption is a predicate on who is calling, so it is tested directly
// for every principal, including a session that an agent is somehow acting through.
func TestSessionsAdmitsOnlyThePersonAtASession(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		who  auth.Principal
		want bool
	}{
		{nameSession, auth.Principal{Kind: auth.KindSession}, true},
		{"a session with an agent acting", auth.Principal{Kind: auth.KindSession, AgentID: agentOne}, false},
		{"an API key", auth.Principal{Kind: auth.KindAPIKey}, false},
		{"an agent's API key", auth.Principal{Kind: auth.KindAPIKey, AgentID: agentOne}, false},
		{"an OAuth token", auth.Principal{Kind: auth.KindOAuthAccess}, false},
		{"an OAuth token of an agent", auth.Principal{Kind: auth.KindOAuthAccess, AgentID: agentOne}, false},
		{"no credential", auth.Principal{}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := auth.Sessions(tc.who); got != tc.want {
				t.Errorf("Sessions = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestFirstPartyAdmitsOnlyTheTrustedApp: the exemption is a predicate on the principal's own flag, tested directly so
// that nothing but the resolver's reading of the grant can make a principal exempt: not the kind of credential, the
// role, an agent, or a session.
func TestFirstPartyAdmitsOnlyTheTrustedApp(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		who  auth.Principal
		want bool
	}{
		{"the trusted app", auth.Principal{Kind: auth.KindOAuthAccess, FirstParty: true}, true},
		{"an OAuth token that is not first party", auth.Principal{Kind: auth.KindOAuthAccess}, false},
		{"an OAuth token of an agent", auth.Principal{Kind: auth.KindOAuthAccess, AgentID: agentOne}, false},
		{nameSession, auth.Principal{Kind: auth.KindSession}, false},
		{"an API key", auth.Principal{Kind: auth.KindAPIKey}, false},
		{"an administrator's OAuth token", auth.Principal{Kind: auth.KindOAuthAccess, Role: auth.RoleAdmin}, false},
		{"no credential", auth.Principal{}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := auth.FirstParty(tc.who); got != tc.want {
				t.Errorf("FirstParty = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestFirstPartyExemptReportsWhetherTheAppIsSpared: a route's declaration is read back through the gate, so a table
// of routes can check it, and a session exemption does not spare the app or the reverse.
func TestFirstPartyExemptReportsWhetherTheAppIsSpared(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		exempt        []auth.Exemption
		first, person bool
	}{
		{"no exemption", nil, false, false},
		{"an exemption that admits nobody", []auth.Exemption{func(auth.Principal) bool { return false }}, false, false},
		{"the session exemption", []auth.Exemption{auth.Sessions}, false, true},
		{"the first party exemption", []auth.Exemption{auth.FirstParty}, true, false},
		{"both", []auth.Exemption{auth.Sessions, auth.FirstParty}, true, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := newProbe()
			p.exempt = tc.exempt
			gate := p.route(auth.Open()).Approved

			if gate.FirstPartyExempt() != tc.first || gate.SessionExempt() != tc.person {
				t.Errorf("FirstPartyExempt = %t, SessionExempt = %t, want %t and %t",
					gate.FirstPartyExempt(), gate.SessionExempt(), tc.first, tc.person)
			}
		})
	}
}

// TestSessionExemptReportsWhetherTheSessionIsSpared: a route's declaration is read back through the gate, so a table
// of routes can check it.
func TestSessionExemptReportsWhetherTheSessionIsSpared(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		exempt []auth.Exemption
		want   bool
	}{
		{"no exemption", nil, false},
		{"an exemption that admits nobody", []auth.Exemption{func(auth.Principal) bool { return false }}, false},
		{"the session exemption", []auth.Exemption{auth.Sessions}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := newProbe()
			p.exempt = tc.exempt

			if got := p.route(auth.Open()).Approved.SessionExempt(); got != tc.want {
				t.Errorf("SessionExempt = %t, want %t", got, tc.want)
			}
		})
	}
}
