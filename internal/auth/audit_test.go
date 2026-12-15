//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package auth_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	auditPath   = "/audit"
	auditTarget = "00000000-0000-7000-8000-00000000e002"
)

// auditRoute is an authenticated route whose handler records the events the constructors make.
func auditRoute(into *[]store.Audit) auth.Route { return auditRouteFor(into, auth.Open()) }

// auditRouteFor is auditRoute with the access the test needs: an OAuth token is admitted only where it is declared.
func auditRouteFor(into *[]store.Audit, access auth.Access) auth.Route {
	return auth.Route{
		Method: http.MethodPost, Path: auditPath, MaxBody: 1 << 10, Credential: auth.Authenticated, Access: access,
		Handle: func(call *auth.Call) result.Result[httpapi.Response] {
			*into = append(*into,
				call.Audit(store.EventKeyCreate).Target(auditTarget),
				call.Audit(store.EventUserRevoke).For(otherUserID).Target(otherUserID),
				call.Audit(store.EventUserRevoke).For(call.Principal.UserID).Target(auditTarget),
				auth.AuditNoCaller(store.EventAccountRegister, call.Request.Client).ForUser(otherUserID).Target(otherUserID),
			)

			return result.Ok(httpapi.JSON(http.StatusOK, nil))
		},
	}
}

// TestAuditEventsAreMadeFromWhatTheBoundaryKnows: the event of a caller's own change belongs to the caller's
// history and names the credential used; an event about another account has the caller as its actor and the
// account as its history, unless the caller names themself; a route with no caller records only what was
// observed of the connection.
func TestAuditEventsAreMadeFromWhatTheBoundaryKnows(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	issued := r.session()

	var events []store.Audit

	rec := r.serve([]auth.Route{auditRoute(&events)}, request{
		method: http.MethodPost, target: auditPath, cookies: []*http.Cookie{sessionCookie(issued)},
		remote: "203.0.113.9:4711", headers: map[string]string{"User-Agent": "Tester/1", "Cf-Ray": "8a1b-AMS"},
		edge: map[string]string{httpapi.EdgeCountry: "NL", httpapi.EdgeColo: "AMS"},
	})
	if rec.Code != http.StatusOK || len(events) != 4 {
		t.Fatalf("status = %d with %d events, want 200 with 4", rec.Code, len(events))
	}

	seen := input.ParseClient(input.ClientFacts{
		IP: "203.0.113.9:4711", UserAgent: "Tester/1", Ray: "8a1b-AMS", Country: "NL",
		Detail: map[string]string{httpapi.EdgeColo: "AMS"},
	})

	want := []store.Audit{
		// Its own change: the caller's history, no separate actor, and the session that made it.
		{
			Type: store.EventKeyCreate, UserID: userID, CredentialKind: auth.KindSession,
			SecretID: issued.ID, TargetID: auditTarget, Client: seen,
		},
		// Another account's: that account's history, with the caller as the actor.
		{
			Type: store.EventUserRevoke, UserID: otherUserID, ActorUserID: userID,
			CredentialKind: auth.KindSession, SecretID: issued.ID, TargetID: otherUserID, Client: seen,
		},
		// Naming themself is not acting on someone else, so there is no separate actor.
		{
			Type: store.EventUserRevoke, UserID: userID, CredentialKind: auth.KindSession,
			SecretID: issued.ID, TargetID: auditTarget, Client: seen,
		},
		// No caller: no actor and no credential, only what the connection showed.
		{Type: store.EventAccountRegister, UserID: otherUserID, TargetID: otherUserID, Client: seen},
	}

	for i := range want {
		if events[i] != want[i] {
			t.Errorf("event %d = %+v\nwant     %+v", i, events[i], want[i])
		}
	}
}

// TestAuditEventsCarryNothingFromTheRequest: the body, the query, the cookie value and the Authorization header
// never reach an event, whatever they hold.
func TestAuditEventsCarryNothingFromTheRequest(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	issued := r.session()

	var events []store.Audit

	r.serve([]auth.Route{auditRoute(&events)}, request{
		method: http.MethodPost, target: auditPath + "?secret=query-secret", body: `{"secret":"body-secret"}`,
		cookies: []*http.Cookie{sessionCookie(issued)},
		headers: map[string]string{"X-Other": "header-other", "Referer": "https://example.com/header-secret"},
	})

	if len(events) != 4 {
		t.Fatalf("events = %d, want 4", len(events))
	}

	for _, event := range events {
		text := strings.Join([]string{
			event.Type, event.UserID, event.ActorUserID, event.ActorAgentID, event.CredentialKind,
			event.SecretID, event.TargetID, event.Client.IP(), event.Client.UserAgent(), event.Client.Ray(),
			event.Client.Country(), event.Client.Detail(),
		}, "|")

		for _, forbidden := range []string{"query-secret", "body-secret", "header-secret", "header-other", issued.Token} {
			if strings.Contains(text, forbidden) {
				t.Errorf("event %s carries %q from the request: %s", event.Type, forbidden, text)
			}
		}
	}
}

// TestAuditClientOfAnUnobservedRequest: a request with no edge facts and no address (a local run) records an
// event with no client facts rather than failing.
func TestAuditClientOfAnUnobservedRequest(t *testing.T) {
	t.Parallel()

	got := auth.ClientOf(httpapi.Client{IP: "", UserAgent: "", Ray: "", Edge: nil})
	if got != (input.Client{}) {
		t.Errorf("client = %+v, want the zero client", got)
	}

	// The country is its own fact and is not repeated in the detail.
	both := auth.ClientOf(httpapi.Client{
		IP: "", UserAgent: "", Ray: "", Edge: map[string]string{httpapi.EdgeCountry: "NL", httpapi.EdgeASN: "1136"},
	})
	if both.Country() != "NL" || both.Detail() != `{"asn":"1136"}` {
		t.Errorf("country = %q, detail = %q, want NL and the rest in the detail", both.Country(), both.Detail())
	}
}

// TestAuditEventOfAnAgentNamesTheAgentAndTheKey: a change made with an agent's API key is in the owner's
// history, with the agent as the actor and the key as the credential.
func TestAuditEventOfAnAgentNamesTheAgentAndTheKey(t *testing.T) {
	t.Parallel()

	const agent = "00000000-0000-7000-8000-00000000a9e1"

	r := newRig(t)
	key := r.apiKey(bearerSpec{scope: list(), role: roleMember, agent: agent, agentScopes: list().JSON()})

	var events []store.Audit

	rec := r.serve([]auth.Route{auditRoute(&events)}, request{
		method: http.MethodPost, target: auditPath, authorization: "Bearer " + key.Token,
	})
	if rec.Code != http.StatusOK || len(events) != 4 {
		t.Fatalf("status = %d with %d events, want 200 with 4", rec.Code, len(events))
	}

	got := events[0]
	if got.UserID != userID || got.ActorUserID != "" || got.ActorAgentID != agent ||
		got.CredentialKind != auth.KindAPIKey || got.SecretID != key.ID {
		t.Errorf("event = %+v, want the owner's history, agent %s as actor, and API key %s", got, agent, key.ID)
	}
}

// TestAuditKindNamesTheTrustedApp: an event records the credential kind, and the trusted app's reads differently
// from every other OAuth token's, so a change it made without an approval is told apart from an outside client's. The
// suffix is composed from the same flag the exemption reads, for every kind of credential, so the two cannot disagree.
func TestAuditKindNamesTheTrustedApp(t *testing.T) {
	t.Parallel()

	const noKey = ""

	cases := []struct {
		name  string
		build func(*rig) string
		want  string
	}{
		{"the trusted app", func(r *rig) string {
			return bearer(r.grant(grantSpec{scope: scopeRead, noAgent: true}))
		}, auth.KindOAuthAccess + auth.FirstPartySuffix},
		{"an OAuth token held by an agent", func(r *rig) string {
			return bearer(r.grant(grantSpec{scope: scopeRead, agentScopes: list(scopeRead).JSON()}))
		}, auth.KindOAuthAccess},
		{"a user's key", func(r *rig) string {
			return "Bearer " + r.apiKey(bearerSpec{scope: list(bundleSession)}).Token
		}, auth.KindAPIKey},
		{"an agent's key", func(r *rig) string {
			return "Bearer " + r.apiKey(bearerSpec{
				scope: list(bundleSession), agent: agentOne, agentScopes: list(bundleSession).JSON(),
			}).Token
		}, auth.KindAPIKey},
		{"a session", func(*rig) string { return noKey }, auth.KindSession},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)

			var events []store.Audit

			req := request{method: http.MethodPost, target: auditPath}

			if header := tc.build(r); header == noKey {
				req.cookies = []*http.Cookie{sessionCookie(r.session())}
			} else {
				req.authorization = header
			}

			rec := r.serve([]auth.Route{auditRouteFor(&events, auth.Open().FromOAuth())}, req)
			if rec.Code != http.StatusOK || len(events) != 4 {
				t.Fatalf("status = %d with %d events, want 200 with 4", rec.Code, len(events))
			}

			// The three events of an authenticated caller carry the kind; the one with no caller carries none.
			for _, event := range events[:3] {
				if event.CredentialKind != tc.want {
					t.Errorf("%s event has credential kind %q, want %q", event.Type, event.CredentialKind, tc.want)
				}
			}

			if events[3].CredentialKind != "" {
				t.Errorf("an event with no caller has credential kind %q, want none", events[3].CredentialKind)
			}
		})
	}
}

// TestAnApprovalTheTrustedAppIsAskedForNamesItAsRequester: a gated route that does not exempt the app asks it for an
// approval like any OAuth token, and the approval records who asked with the same kind as the audit log does, so the
// person who decides it sees that the trusted app, and not an outside client, is asking.
func TestAnApprovalTheTrustedAppIsAskedForNamesItAsRequester(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		spec grantSpec
		want string
	}{
		{"the trusted app", grantSpec{scope: scopeRead, noAgent: true}, auth.KindOAuthAccess + auth.FirstPartySuffix},
		{
			"an OAuth token held by an agent",
			grantSpec{scope: scopeRead, agentScopes: list(scopeRead).JSON()}, auth.KindOAuthAccess,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r, p := newRig(t), newProbe()
			r.approvals.found = false

			rec := r.serve([]auth.Route{p.route(auth.Open().FromOAuth())},
				request{target: stepUpPath, authorization: bearer(r.grant(tc.spec))})
			if rec.Code != http.StatusForbidden || len(r.approvals.created) != 1 || len(p.handled) != 0 {
				t.Fatalf("response = %d, created %d, handled %d, want 403 and one approval asked",
					rec.Code, len(r.approvals.created), len(p.handled))
			}

			if got := r.approvals.created[0].Audit.CredentialKind; got != tc.want {
				t.Errorf("the approval's requester kind = %q, want %q", got, tc.want)
			}
		})
	}
}
