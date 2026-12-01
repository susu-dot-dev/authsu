package auth

import (
	"slices"

	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Verdict is the answer of Permits. The two refusals carry different codes, so
// callers must tell them apart.
type Verdict uint8

const (
	// Permitted means the required scope is allowed.
	Permitted Verdict = iota
	// NeedsAdmin means the required scope is an admin scope and the role is not administrator.
	NeedsAdmin
	// LacksScope means the role admits the scope but the scope lists do not hold it.
	LacksScope
)

// Authority is everything that decides what a request may do, each part read
// from stored rows and never from a token. Each layer only narrows the one
// above it (docs/permissions_design.md); nothing here adds authority.
type Authority struct {
	// Credential is the credential's own scope list as stored; a damaged list reads as empty.
	Credential scope.List
	// Agent is the acting agent's scope list, consulted only when AgentActing.
	Agent scope.List
	// AgentActing is whether an agent is acting; an agent with an empty list is not no agent.
	AgentActing bool
	// Role is the account's role now.
	Role string
}

// Authority is the inputs of the principal's permissions, as read for the request.
func (p Principal) Authority() Authority {
	return Authority{
		Credential: p.Scope, Agent: p.AgentScope, AgentActing: p.AgentID != "", Role: p.Role,
	}
}

// Effective is the scopes the lists allow: the credential's, intersected with
// the agent's when one is acting. The role is not in it; see Permits.
func (a Authority) Effective() scope.Set {
	granted := a.Credential.Expand()
	if !a.AgentActing {
		return granted
	}

	return granted.Intersect(a.Agent.Expand())
}

// Permits answers whether the route scope needed is allowed. It is the one
// place the role and the scope lists are combined. An admin scope needs the
// administrator role whatever the lists name, and is judged before the lists.
func (a Authority) Permits(needed scope.Scope) Verdict {
	switch {
	case needed == "":
		return Permitted
	case scope.IsAdmin(needed) && a.Role != RoleAdmin:
		return NeedsAdmin
	case !a.Effective().Has(needed):
		return LacksScope
	default:
		return Permitted
	}
}

// MayIssue reports whether a credential the principal issues may hold the list
// wanted: every entry must be an entry of the principal's own list, compared as
// written, so what is issued can never do more than its issuer
// (docs/permissions_design.md). It ignores the acting agent's list; use
// MayIssueWithAgent when the request chooses the list.
func (p Principal) MayIssue(wanted scope.List) bool {
	return wanted.SubsetOf(p.Scope)
}

// MayIssueWithAgent is MayIssue bounded by the acting agent's list too: every
// entry of wanted must be in both literal lists.
func (p Principal) MayIssueWithAgent(wanted scope.List) bool {
	return p.MayIssue(wanted) && (p.AgentID == "" || wanted.SubsetOf(p.AgentScope))
}

// Common returns the entries of the principal's own list that the acting agent's
// list also holds: the widest list MayIssueWithAgent allows.
func (p Principal) Common() scope.List {
	if p.AgentID == "" {
		return slices.Clone(p.Scope)
	}

	common := scope.List{}

	for _, name := range p.Scope {
		if slices.Contains(p.AgentScope, name) {
			common = append(common, name)
		}
	}

	return common
}
