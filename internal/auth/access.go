package auth

import (
	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Codes of the access refusals. They are stable: clients may match on them.
const (
	// CodeForbidden is the caller's credential being valid but not enough: the
	// role is not administrator, the credential is not a session, or an agent is
	// acting where agents are never allowed. The description says which.
	CodeForbidden = "forbidden"
	// CodeInsufficientScope is a credential that lacks the scope the route
	// needs.
	CodeInsufficientScope = "insufficient_scope"
	// CodeSandboxConfined is an agent of a sandbox calling a route that does not
	// declare that it confines its queries to the sandbox (Access.InSandbox).
	CodeSandboxConfined = "sandbox_confined"
	// CodeOAuthNotAccepted is an OAuth access token presented to a route that
	// does not declare that it accepts one (Access.FromOAuth).
	CodeOAuthNotAccepted = "oauth_not_accepted"
)

// Access is what a route requires of an authenticated caller. It is data, so
// reviewing permissions is reading a table, and it is checked by the boundary
// after the credential and before the handler.
//
// A route that needs nothing beyond a valid credential says so with Open; the
// zero Access is not Open, so leaving it out is a programming error that
// panics when the routes are built, never a route anyone may call.
//
// # Sandboxes are default-deny
//
// An agent of a sandbox is confined to it: it may reach a resource only if the
// resource belongs to the sandbox (docs/orgs_design.md, principle 4). Nothing
// can prove a route's queries do that, so the boundary refuses by default: a
// principal whose SandboxID is not "" is refused on EVERY authenticated route,
// Open ones included, unless the route's Access opts in with InSandbox. A route
// that opts in takes responsibility for confining every query it makes to
// Principal.SandboxID, and a new route is therefore unreachable from a sandbox
// until someone decides otherwise. The answer does not depend on what the
// agent's scopes or its user's role are.
//
// # OAuth access tokens are default-deny
//
// An OAuth access token is a credential at authsu's own API, limited like an API
// key's (docs/permissions_design.md), but it is handed to an outside service,
// and the routes were written for sessions and keys. So the boundary refuses it
// by default: a principal of KindOAuthAccess is refused on EVERY authenticated
// route, Open ones, routes that refuse agents and session-only ones included,
// unless the route's Access opts in with FromOAuth. The refusal is its own check
// and its own code, not a side effect of another one (NoAgents would refuse a
// token held by an agent, but a route that allows agents must not thereby allow
// OAuth). A new route is therefore unreachable with an OAuth token until someone
// decides otherwise.
//
// Which client the token was issued to, and whether it was trusted, matters only
// when its grant is created (internal/oauth); nothing here asks. The kind of
// credential is what a route may judge, and the scopes are the main barrier.
//
// The checks, in this order, all 403 and all after the credential is known to
// be valid (a bad credential is always 401, whatever the route requires):
//
//  1. OAuth: a principal of KindOAuthAccess needs the route to be FromOAuth
//     (CodeOAuthNotAccepted).
//  2. Sandbox: a principal with a SandboxID needs the route to be InSandbox
//     (CodeSandboxConfined).
//  3. Admin scope: when Scope is an admin scope (scope.IsAdmin) the caller's
//     role must be administrator. The role is the primary gate, read from the
//     database on every request; a scope never grants it.
//  4. Scope: the credential's list, narrowed by the agent's when one is
//     acting, must include Scope. Steps 3 and 4 are one call, Authority.Permits,
//     the only place the role and the lists are combined.
//  5. SessionOnly: the credential must be a passkey session, so a person was
//     present at authsu.
//  6. NoAgents: no agent may be acting, whatever its scopes and whatever kind of
//     credential it holds. A principal with an AgentID is an agent: an OAuth
//     token held by an agent is refused exactly as the agent's API key is. An
//     OAuth token the user holds (a trusted client's grant) has no agent, so it
//     is the user acting through the app the user signed in to, and passes.
type Access struct {
	// Scope is the scope the route needs. The empty Scope is none: the route
	// needs no scope, only a valid credential.
	Scope scope.Scope

	// SessionOnly requires the credential to be a session (KindSession).
	SessionOnly bool

	// NoAgents refuses a request an agent is acting in. It is for routes where
	// agents are peers under their user and so must not act on each other
	// (renaming or revoking a sibling), or where an agent could gain authority.
	NoAgents bool

	// SandboxOK lets an agent of a sandbox use the route (see InSandbox). The
	// zero value refuses it.
	SandboxOK bool

	// OAuthOK lets an OAuth access token use the route (see FromOAuth). The
	// zero value refuses it.
	OAuthOK bool

	// declared is set by Open and Needs, and only by them, so the zero Access
	// is not mistaken for a declaration.
	declared bool
}

// Open declares a route that needs a valid credential and nothing more: no
// scope, any kind of credential but an OAuth token (which needs FromOAuth),
// agents included. It is what logout is, where the caller only ever acts on
// their own credential.
func Open() Access { return Access{declared: true} }

// Needs declares a route that needs the scope s.
func Needs(s scope.Scope) Access { return Access{Scope: s, declared: true} }

// Sessions returns a copy of a that is only for passkey sessions.
func (a Access) Sessions() Access {
	a.SessionOnly = true

	return a
}

// WithoutAgents returns a copy of a that refuses agents.
func (a Access) WithoutAgents() Access {
	a.NoAgents = true

	return a
}

// InSandbox returns a copy of a that an agent of a sandbox may use. It is the
// route's promise that every query it makes is confined to
// Principal.SandboxID, so that the agent can reach nothing outside the
// sandbox. Without it a sandboxed principal is refused, on an Open route too.
func (a Access) InSandbox() Access {
	a.SandboxOK = true

	return a
}

// FromOAuth returns a copy of a that an OAuth access token may use. It is the
// route's promise that it is right for a credential an outside service holds:
// that what the route does is within what Needs says and the scopes the Auth
// resource's scopes (audience.Own) can ask of it, and that it does not rely on
// the caller being a person at authsu or a session. Without it an OAuth access
// token is refused, on an Open route too, and on a route that allows agents.
//
// It says nothing about agents: a token the user holds has no agent and is the
// user for WithoutAgents, and one an agent holds is an agent for it, as an API
// key is.
func (a Access) FromOAuth() Access {
	a.OAuthOK = true

	return a
}

// check applies the access to who, and returns the 403 that refuses, or nil.
// The credential's kind is judged first, then the sandbox, whatever else the
// access declares.
func (a Access) check(who Principal) error {
	switch {
	case who.Kind == KindOAuthAccess && !a.OAuthOK:
		return oauthRefused()
	case who.SandboxID != "" && !a.SandboxOK:
		return confined()
	}

	return a.checkCaller(who)
}

// checkCaller applies the access that is the same for a sandboxed agent and
// anyone else: the role, the scope, the kind of credential, and agents. The
// role and the scope are not judged here: Authority.Permits combines them with
// the credential's and the agent's lists, and says which refused.
func (a Access) checkCaller(who Principal) error {
	switch who.Authority().Permits(a.Scope) {
	case NeedsAdmin:
		return forbidden("administrator access is required")
	case LacksScope:
		return lacksScope(a.Scope)
	case Permitted:
	}

	switch {
	case a.SessionOnly && who.Kind != KindSession:
		return forbidden("a signed-in session is required")
	case a.NoAgents && who.AgentID != "":
		return forbidden("an agent may not do this")
	}

	return nil
}

// oauthRefused is the classified 403 for an OAuth access token on a route that
// has not opted in to it (Access.FromOAuth).
func oauthRefused() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeOAuthNotAccepted, "an OAuth access token may not be used here")
}

// confined is the classified 403 for an agent of a sandbox on a route that has
// not opted in to it (Access.InSandbox).
func confined() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeSandboxConfined, "an agent of a sandbox may not do this")
}

// forbidden is the classified 403, with a fixed, client-safe description.
func forbidden(description string) *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeForbidden, description)
}

// lacksScope is the classified 403 for a credential without the scope a route
// needs. The scope is named, because it is the route's own and not the
// caller's input, so it reflects nothing a client sent.
func lacksScope(needed scope.Scope) *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeInsufficientScope, "this credential lacks the scope "+string(needed))
}
