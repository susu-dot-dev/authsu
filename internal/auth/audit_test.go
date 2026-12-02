package auth_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	auditPath    = "/audit"
	auditEventID = "00000000-0000-7000-8000-00000000e001"
	auditTarget  = "00000000-0000-7000-8000-00000000e002"
	auditAt      = 1_700_000_000
)

// auditRoute is an authenticated route whose handler records the events the three constructors make.
func auditRoute(into *[]store.Audit) auth.Route {
	at := time.Unix(auditAt, 0)

	return auth.Route{
		Method: http.MethodPost, Path: auditPath, MaxBody: 1 << 10, Credential: auth.Authenticated, Access: auth.Open(),
		Handle: func(call *auth.Call) result.Result[httpapi.Response] {
			*into = append(*into,
				call.AuditOf(store.EventKeyCreate, auditEventID, at, auditTarget),
				call.AuditOn(store.EventUserRevoke, auditEventID, at, otherUserID, otherUserID),
				auth.AuditFor(store.EventAccountRegister, auditEventID, at, otherUserID, otherUserID, call.Request.Client),
			)

			return result.Ok(httpapi.JSON(http.StatusOK, nil))
		},
	}
}

// TestAuditEventsAreMadeFromWhatTheBoundaryKnows: the event of a caller's own change belongs to the caller's
// history and names the credential used; an event about another account has the caller as its actor and the
// account as its history; a route with no caller records only what was observed of the connection.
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
	if rec.Code != http.StatusOK || len(events) != 3 {
		t.Fatalf("status = %d with %d events, want 200 with 3", rec.Code, len(events))
	}

	seen := input.ParseClient(input.ClientFacts{
		IP: "203.0.113.9:4711", UserAgent: "Tester/1", Ray: "8a1b-AMS", Country: "NL",
		Detail: map[string]string{httpapi.EdgeColo: "AMS"},
	})
	at := time.Unix(auditAt, 0)

	want := []store.Audit{
		// Its own change: the caller's history, no separate actor, and the session that made it.
		{
			ID: auditEventID, Type: store.EventKeyCreate, At: at, UserID: userID, CredentialKind: auth.KindSession,
			SecretID: issued.ID, TargetID: auditTarget, Client: seen,
		},
		// Another account's: that account's history, with the caller as the actor.
		{
			ID: auditEventID, Type: store.EventUserRevoke, At: at, UserID: otherUserID, ActorUserID: userID,
			CredentialKind: auth.KindSession, SecretID: issued.ID, TargetID: otherUserID, Client: seen,
		},
		// No caller: no actor and no credential, only what the connection showed.
		{
			ID: auditEventID, Type: store.EventAccountRegister, At: at, UserID: otherUserID, TargetID: otherUserID,
			Client: seen,
		},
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

	if len(events) != 3 {
		t.Fatalf("events = %d, want 3", len(events))
	}

	for _, event := range events {
		text := strings.Join([]string{
			event.ID, event.Type, event.UserID, event.ActorUserID, event.ActorAgentID, event.CredentialKind,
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
	if rec.Code != http.StatusOK || len(events) != 3 {
		t.Fatalf("status = %d with %d events, want 200 with 3", rec.Code, len(events))
	}

	got := events[0]
	if got.UserID != userID || got.ActorUserID != "" || got.ActorAgentID != agent ||
		got.CredentialKind != auth.KindAPIKey || got.SecretID != key.ID {
		t.Errorf("event = %+v, want the owner's history, agent %s as actor, and API key %s", got, agent, key.ID)
	}
}
