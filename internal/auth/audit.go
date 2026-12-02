package auth

import (
	"time"

	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// AuditOf is the event of a change the caller makes to their own account, from
// the authenticated principal and what the boundary observed. Nothing in the
// request's body, query, cookies or Authorization header reaches it.
func (c *Call) AuditOf(kind, id string, at time.Time, target string) store.Audit {
	return c.audit(kind, id, at, c.Principal.UserID, target)
}

// AuditOn is AuditOf for a change to another account: the event is in that
// account's history, with the caller as the actor.
func (c *Call) AuditOn(kind, id string, at time.Time, user, target string) store.Audit {
	return c.audit(kind, id, at, user, target)
}

func (c *Call) audit(kind, id string, at time.Time, user, target string) store.Audit {
	actor := ""
	if user != c.Principal.UserID {
		actor = c.Principal.UserID
	}

	return store.Audit{
		ID: id, Type: kind, At: at, UserID: user, ActorUserID: actor, ActorAgentID: c.Principal.AgentID,
		CredentialKind: c.Principal.Kind, SecretID: c.Principal.SecretID, TargetID: target,
		Client: ClientOf(c.Request.Client),
	}
}

// ClientOf is input.ParseClient of what the boundary observed of a caller. It is
// for the routes that have no authenticated caller (a login, a registration) and
// build their own event.
func ClientOf(observed httpapi.Client) input.Client {
	detail := make(map[string]string, len(observed.Edge))

	for name, value := range observed.Edge {
		if name != httpapi.EdgeCountry {
			detail[name] = value
		}
	}

	return input.ParseClient(input.ClientFacts{
		IP: observed.IP, UserAgent: observed.UserAgent, Ray: observed.Ray,
		Country: observed.Edge[httpapi.EdgeCountry], Detail: detail,
	})
}

// AuditFor is the event of a route with no authenticated caller: the account is
// named by what the route verified (the passkey's owner, the new account), and
// there is no actor or credential.
func AuditFor(kind, id string, at time.Time, user, target string, observed httpapi.Client) store.Audit {
	return store.Audit{
		ID: id, Type: kind, At: at, UserID: user, TargetID: target, Client: ClientOf(observed),
	}
}
