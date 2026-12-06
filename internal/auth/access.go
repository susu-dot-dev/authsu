package auth

import (
	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Codes of the access refusals. They are stable: clients may match on them.
const (
	// CodeForbidden is a valid credential that is not enough for the route.
	CodeForbidden = "forbidden"
	// CodeInsufficientScope is a credential that lacks the scope the route needs.
	CodeInsufficientScope = "insufficient_scope"
	// CodeSandboxConfined is a sandboxed agent on a route that is not InSandbox.
	CodeSandboxConfined = "sandbox_confined"
	// CodeOAuthNotAccepted is an OAuth access token on a route that is not FromOAuth.
	CodeOAuthNotAccepted = "oauth_not_accepted"
)

// Access is what a route requires of an authenticated caller, checked by the
// boundary after the credential and before the handler. Declare it with Open or
// Needs; the zero Access is not a declaration and panics when routes are built.
//
// Sandboxed agents and OAuth access tokens are refused on every authenticated
// route unless it opts in with InSandbox or FromOAuth. The checks run in order,
// all 403 and all after the credential is known valid: OAuth, sandbox, role and
// scope (Authority.Permits), AdminOnly, SessionOnly, NoAgents. See docs/orgs_design.md and
// docs/permissions_design.md.
type Access struct {
	// Scope is the scope the route needs; empty means a valid credential only.
	Scope scope.Scope

	// AdminOnly requires the administrator role, for a route that needs no scope of its own.
	AdminOnly bool

	// SessionOnly requires the credential to be a passkey session.
	SessionOnly bool

	// NoAgents refuses a request an agent is acting in.
	NoAgents bool

	// SandboxOK lets an agent of a sandbox use the route (see InSandbox).
	SandboxOK bool

	// OAuthOK lets an OAuth access token use the route (see FromOAuth).
	OAuthOK bool

	// declared is set only by Open and Needs.
	declared bool
}

// Open declares a route that needs a valid credential and nothing more: no
// scope, any credential kind but an OAuth token, agents included.
func Open() Access { return Access{declared: true} }

// Needs declares a route that needs the scope s.
func Needs(s scope.Scope) Access { return Access{Scope: s, declared: true} }

// Admin returns a copy of a that is only for administrators, whatever scopes the credential names.
func (a Access) Admin() Access {
	a.AdminOnly = true

	return a
}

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
// route's promise that every query is confined to Principal.SandboxID.
func (a Access) InSandbox() Access {
	a.SandboxOK = true

	return a
}

// FromOAuth returns a copy of a that an OAuth access token may use. It is the
// route's promise that it is right for a credential an outside service holds
// and does not rely on the caller being a session.
func (a Access) FromOAuth() Access {
	a.OAuthOK = true

	return a
}

// check applies the access to who, and returns the 403 that refuses, or nil.
func (a Access) check(who Principal) error {
	switch {
	case who.Kind == KindOAuthAccess && !a.OAuthOK:
		return oauthRefused()
	case who.SandboxID != "" && !a.SandboxOK:
		return confined()
	}

	return a.checkCaller(who)
}

// checkCaller applies the checks that are the same for a sandboxed agent and
// anyone else.
func (a Access) checkCaller(who Principal) error {
	switch who.Authority().Permits(a.Scope) {
	case NeedsAdmin:
		return forbidden("administrator access is required")
	case LacksScope:
		return lacksScope(a.Scope)
	case Permitted:
	}

	switch {
	case a.AdminOnly && who.Role != RoleAdmin:
		return forbidden("administrator access is required")
	case a.SessionOnly && who.Kind != KindSession:
		return forbidden("a signed-in session is required")
	case a.NoAgents && who.AgentID != "":
		return forbidden("an agent may not do this")
	}

	return nil
}

// oauthRefused is the 403 for an OAuth access token on a route that is not FromOAuth.
func oauthRefused() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeOAuthNotAccepted, "an OAuth access token may not be used here")
}

// confined is the 403 for a sandboxed agent on a route that is not InSandbox.
func confined() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeSandboxConfined, "an agent of a sandbox may not do this")
}

// forbidden is the 403 with a fixed, client-safe description.
func forbidden(description string) *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeForbidden, description)
}

// lacksScope is the 403 for a credential without the scope a route needs.
func lacksScope(needed scope.Scope) *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeInsufficientScope, "this credential lacks the scope "+string(needed))
}
