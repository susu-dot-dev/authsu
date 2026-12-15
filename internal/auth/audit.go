package auth

import (
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Audit starts the audit event of a change the caller makes, of the type (a store.Event constant). It is in the
// caller's own history, made with the credential the request presented and recording what the boundary observed.
// Nothing in the request's body, query, cookies or Authorization header reaches it.
//
//	call.Audit(store.EventKeyRevoke).Target(id)
//
// Only what is unique to the change is stated: what it acted on (Target) and, when it changed someone else's
// account, whose history it is (For). A gated route's events name the approval that authorised it. The store
// stamps the event's id, and the write supplies its instant.
func (c *Call) Audit(kind string) store.Audit {
	principal := c.Principal

	return store.Audit{
		Type: kind, UserID: principal.UserID, ActorUserID: "", ActorAgentID: principal.AgentID,
		CredentialKind: principal.auditKind(), SecretID: principal.SecretID, TargetID: "", ApprovalID: c.approvalID,
		Client: ClientOf(c.Request.Client),
	}
}

// FirstPartySuffix follows the credential kind of an event the trusted app caused, so it reads differently from an
// outside OAuth token's, and so does the requester of an approval it asked for. A gated change the app was not asked
// to approve has no approval, and the suffix is what explains it.
const FirstPartySuffix = ":1st_party"

// auditKind is the credential kind an event records for the principal.
func (p Principal) auditKind() string {
	if p.FirstParty {
		return p.Kind + FirstPartySuffix
	}

	return p.Kind
}

// AuditNoCaller starts the audit event of a change made with no authenticated caller: a login, a registration,
// a token presented at the token endpoint. It has no actor or credential, only what the connection showed. Name
// the account with ForUser when the route verified one; where it knows only a token, leave it and let the write
// read the account from the grant (store.Statement.AuditedFrom).
func AuditNoCaller(kind string, observed httpapi.Client) store.Audit {
	return store.Audit{
		Type: kind, UserID: "", ActorUserID: "", ActorAgentID: "", CredentialKind: "", SecretID: "", TargetID: "",
		ApprovalID: "", Client: ClientOf(observed),
	}
}

// ClientOf is input.ParseClient of what the boundary observed of a caller.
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
