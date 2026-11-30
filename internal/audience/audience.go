// Package audience is the one place that names the OAuth resources (audiences)
// authsu is an authorization server for, and the scopes each of them defines.
// The scope vocabulary itself (the Scope type and every scope constant) is
// internal/scope's; this package depends on it and says which resource defines
// which scope. Every audience identifier in production code is a constant of
// this package, or is derived from one.
//
// # Two resources
//
// There is one authorization server, auth.susu.dev, and it knows exactly two
// resources:
//
//   - Auth, auth.susu.dev: authsu's own API. It defines the standard OpenID
//     Connect scopes it honours (profile, email) and authsu's internal
//     "resource:action" scopes (agent:read, org:read, ...).
//   - App, app.susu.dev: the Pages application. It defines the Pages and MCP
//     scopes (pages:read, pages:write, pages:share, mcp:read, mcp:write).
//
// The identifiers are the bare host names, the "audience" a token is bound to.
// They are not the URLs of the resource tables in internal/resource, which say
// where an endpoint is served and differ between production and development.
//
// # Disjoint scopes
//
// Each resource has its own set of allowed scopes (Allowed), and the sets never
// overlap: a scope belongs to exactly one resource (Owner). That is what lets a
// grant be checked against the resource it names, so a client cannot ask for a
// Pages scope on authsu's API or an authsu scope on the Pages app. A test holds
// the sets disjoint and holds every scope constant to exactly one of them, so a
// new scope cannot be left out of the table or put in two.
//
// Two names are protocol words and not scopes of either resource, and are
// deliberately absent from the sets: openid, which asks for an ID token, and
// offline_access, which asks for a refresh token (scope.OpenID,
// scope.OfflineAccess). They are handled by the OAuth request parser
// (internal/input) beside the resource's own scopes. The bundles ("default:...")
// are not scopes either: they are names for lists of authsu scopes
// (internal/scope).
//
// # Parse, do not validate
//
// A Resource is an unforgeable value: its only constructors are the two
// package variables and ParseResource, which accepts exactly the spelling of
// an identifier. It never trims, case-folds or strips a trailing dot, so one
// resource has one spelling. A scope.Scope read from a client is only ever
// checked with Check, which refuses and does not repair:
//
//   - a scope that is not one of the resource's is refused, whichever other
//     resource owns it (a cross-resource scope) or none does;
//   - a repeated scope is refused, not collapsed;
//   - nothing is trimmed, reordered or dropped, so what is accepted is exactly
//     what was asked for.
//
// A set that passes Check is returned as written. The empty set passes: whether
// a request must name at least one scope is the caller's rule, as it is for
// authsu's own lists.
package audience

import (
	"errors"
	"slices"
	"strconv"

	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Resource identifies one of the two resources: an audience.
type Resource struct{ host string }

// The identifiers of the two resources, as constants for the places that build
// a URL from one (internal/resource). Everything else uses the Resource values.
const (
	// AuthHost is the identifier of the Auth resource.
	AuthHost = "auth.susu.dev"
	// AppHost is the identifier of the App resource.
	AppHost = "app.susu.dev"
)

// Auth returns the resource of authsu's own API, auth.susu.dev.
func Auth() Resource { return Resource{host: AuthHost} }

// App returns the Pages application's resource, app.susu.dev.
func App() Resource { return Resource{host: AppHost} }

// Resources returns both resources, Auth first. The slice is a copy.
func Resources() []Resource { return []Resource{Auth(), App()} }

// ErrUnknownResource is why ParseResource refused a value.
var ErrUnknownResource = errors.New("not the identifier of a known resource")

// ParseResource accepts exactly "auth.susu.dev" and "app.susu.dev", compared
// whole: no trimming, case folding, scheme, port, path or trailing dot. Every
// other value is refused with ErrUnknownResource.
func ParseResource(raw string) (Resource, error) {
	switch raw {
	case AuthHost:
		return Auth(), nil
	case AppHost:
		return App(), nil
	default:
		return Resource{}, ErrUnknownResource
	}
}

// String returns the identifier, which is the audience a token is bound to. The
// zero Resource is no resource and returns "".
func (r Resource) String() string { return r.host }

// authScopes is every scope of the Auth resource, in documented order: the
// OpenID Connect scopes, then authsu's own. It is a function so that no caller
// can hold and change the table.
func authScopes() []scope.Scope {
	return []scope.Scope{
		scope.Profile, scope.Email,
		scope.AgentRead, scope.AgentCreate, scope.AgentUpdate, scope.AgentRevoke,
		scope.KeyRead, scope.KeyCreate, scope.KeyUpdate, scope.KeyRevoke,
		scope.GrantRead, scope.GrantRevoke,
		scope.OrgRead, scope.SandboxCreate, scope.OrgUpdate, scope.SandboxRevoke,
		scope.DirectoryRead, scope.MemberRead, scope.MemberUpdate, scope.MemberRevoke,
		scope.InvitationRead, scope.InvitationCreate, scope.InvitationUpdate, scope.InvitationRevoke,
		scope.UserRead, scope.UserRevoke,
	}
}

// appScopes is every scope of the App resource, in documented order.
func appScopes() []scope.Scope {
	return []scope.Scope{scope.PagesRead, scope.PagesWrite, scope.PagesShare, scope.MCPRead, scope.MCPWrite}
}

// Allowed returns the scopes the resource defines, in a fixed order. It is a
// copy, and is empty for the zero Resource.
func Allowed(r Resource) []scope.Scope {
	switch r {
	case Auth():
		return authScopes()
	case App():
		return appScopes()
	default:
		return []scope.Scope{}
	}
}

// Has reports whether the resource defines the scope, by exact comparison.
func Has(r Resource, s scope.Scope) bool { return slices.Contains(Allowed(r), s) }

// Owner returns the resource that defines the scope, and reports false for a
// name no resource defines. Because the sets are disjoint there is at most one.
func Owner(s scope.Scope) (Resource, bool) {
	for _, r := range Resources() {
		if Has(r, s) {
			return r, true
		}
	}

	return Resource{}, false
}

// ScopeError is why Check refused a set: the scope at Index is not allowed, or is a
// repeat. It never repeats the scope, which is whatever a client sent.
type ScopeError struct {
	// Index is the position of the first refused scope.
	Index int
	// Repeated is true when the scope is allowed but appeared earlier, and false
	// when the resource does not define it.
	Repeated bool
}

// Error describes the refusal by position.
func (e ScopeError) Error() string {
	if e.Repeated {
		return "scope " + strconv.Itoa(e.Index) + " repeats an earlier scope"
	}

	return "scope " + strconv.Itoa(e.Index) + " is not defined by the resource"
}

// Check reports whether requested may be granted for the resource: every scope
// is one the resource defines, and none appears twice. It returns nil, or an Err
// for the first scope that is not. It refuses and never repairs: the set is not
// trimmed, deduplicated, reordered or filtered, so a client cannot widen or
// reshape what it asked for by a mistake the server fixed. The empty set is
// allowed. The zero Resource defines nothing, so any scope is refused for it.
func Check(r Resource, requested []scope.Scope) error {
	for i, s := range requested {
		if !Has(r, s) {
			return ScopeError{Index: i, Repeated: false}
		}

		if slices.Contains(requested[:i], s) {
			return ScopeError{Index: i, Repeated: true}
		}
	}

	return nil
}

// CheckNames is Check for names as a client wrote them, which are not yet
// scope.Scopes. A name is converted only to be compared, so none can reach the
// caller as a scope.Scope without having passed.
func CheckNames(r Resource, names []string) error {
	requested := make([]scope.Scope, len(names))
	for i, name := range names {
		requested[i] = scope.Scope(name)
	}

	return Check(r, requested)
}
