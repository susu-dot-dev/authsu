package auth

import (
	"github.com/susu-dot-dev/authsu/internal/result"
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

// Rule is how a route bounds the credentials it creates. The zero value is the
// strict one: a route that says nothing gets the narrowest, and each wider rule
// is a named choice at its call site that a reader can search for.
type Rule uint8

const (
	// Strict bounds a list by the principal's own list and, when an agent acts, the
	// agent's too: what is issued can do no more than the issuer. A session is
	// the person at a passkey and is limited by role and not by a list, so a
	// session alone chooses freely.
	Strict Rule = iota

	// UserChooses also lets a user's own key, with no agent acting, choose freely,
	// as the person does; an acting agent and an OAuth access token stay bounded.
	// It is the agent create's rule, whose design says a user chooses freely.
	UserChooses
)

// Issue bounds the scope list of a credential this principal creates, under the
// route's rule. A nil requested asks for the default: def for one who chooses
// freely, else the widest list the bound allows. A request beyond the bound is
// scope.ErrExceedsIssuer. It is the only way to make a scope.Issued from a
// request, and the stores accept nothing else.
func (p Principal) Issue(rule Rule, requested *scope.List, def scope.List) result.Result[scope.Issued] {
	if p.choosesFreely(rule) {
		if requested == nil {
			return result.Ok(scope.Unbounded(def))
		}

		return result.Ok(scope.Unbounded(*requested))
	}

	return scope.Bound(p.Scope, p.agentList(), requested)
}

// IssueKeyOnly is Issue bounded by the credential's own list alone, never the
// agent's: for the key of an agent a create pins to the acting agent's list in
// the write itself, so the agent's list already narrows the new key.
func (p Principal) IssueKeyOnly(requested *scope.List) result.Result[scope.Issued] {
	return scope.Bound(p.Scope, nil, requested)
}

func (p Principal) choosesFreely(rule Rule) bool {
	switch {
	case p.Kind == KindSession:
		return true
	case rule == UserChooses:
		return p.Kind != KindOAuthAccess && p.AgentID == ""
	default:
		return false
	}
}

// agentList is the acting agent's list, or nil when none acts.
func (p Principal) agentList() *scope.List {
	if p.AgentID == "" {
		return nil
	}

	held := p.AgentScope

	return &held
}
