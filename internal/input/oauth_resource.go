package input

import (
	"slices"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

const (
	// MaxResourceBytes bounds a resource URI; the guard on oauth_grants_v4.resource is wider.
	// The parser does not test it; TestResourceTablesFitTheirBounds does.
	MaxResourceBytes = 128

	// MaxOAuthScopeBytes bounds the stored, space-joined OAuthScopes. It is what the sealed pending
	// request can carry (TestPendingRequestFitsItsPayload), and must fit within the guard on
	// oauth_grants_v4.scope.
	MaxOAuthScopeBytes = 512

	// MaxOAuthScopeEntries bounds the names of one OAuthScopes; no schema CHECK applies.
	MaxOAuthScopeEntries = 40
)

// The two protocol words a client sends that no resource defines.
const (
	// OpenIDScope asks for an ID token. It is kept in a grant's scope.
	OpenIDScope = scope.OpenID
	// OfflineAccessScope asks for a refresh token, which is always issued: it is
	// accepted for every resource and dropped, never stored.
	OfflineAccessScope = scope.OfflineAccess
)

// Error codes, stable for clients.
const (
	CodeInvalidResource   = "invalid_resource"
	CodeInvalidOAuthScope = "invalid_scope"
)

const (
	descInvalidResource = "resource must be the exact URI of a resource this server issues tokens for"

	// The numbers are MaxOAuthScopeBytes and MaxOAuthScopeEntries (TestBoundsAreWhatTheRequestsAreToCarry).
	descInvalidOAuthScope = "scope must be 1 to 512 characters of known scope names, each given once and " +
		"separated by a single space, at most 40 of them"
)

// ResourceID is the identifier (RFC 8707) of a resource server in the deployment's table.
type ResourceID struct{ r audience.Resource }

// ParseResourceID accepts exactly the identifier of one of the table's resources.
func ParseResourceID(raw string, table audience.Table) (ResourceID, error) {
	parsed, err := table.Parse(raw)
	if err != nil {
		return ResourceID{}, refuse(CodeInvalidResource, descInvalidResource)
	}

	return ResourceID{r: parsed}, nil
}

func (r ResourceID) String() string { return r.r.String() }

// Resource returns the resource the identifier names.
func (r ResourceID) Resource() audience.Resource { return r.r }

// OAuthScopes is the scope of an authorization request: names the resource
// defines, in the order written, and openid if asked for.
type OAuthScopes struct {
	v      string
	openid bool
}

// ParseOAuthScopes reads the "scope" parameter of a request for the resource r.
// Absent is the resource's defaults, written out in full. A present value is
// single-space separated names, none repeated, each openid, offline_access
// (dropped) or one of audience.Allowed(r). "openid" alone parses: callers that
// need a resource name refuse it. See docs/oauth_design.md.
func ParseOAuthScopes(raw string, present bool, r audience.Resource) (OAuthScopes, error) {
	if !present {
		return scopesOf(scopeStrings(audience.Defaults(r))), nil
	}

	names, ok := scopeNames(raw, r)
	if !ok {
		return OAuthScopes{}, refuse(CodeInvalidOAuthScope, descInvalidOAuthScope)
	}

	return scopesOf(slices.DeleteFunc(names, func(name string) bool { return name == OfflineAccessScope })), nil
}

func scopeStrings(scopes []scope.Scope) []string {
	names := make([]string, len(scopes))
	for i, s := range scopes {
		names[i] = string(s)
	}

	return names
}

func scopeNames(raw string, r audience.Resource) ([]string, bool) {
	if raw == "" || len(raw) > MaxOAuthScopeBytes {
		return nil, false
	}

	names := strings.Split(raw, " ")
	if len(names) > MaxOAuthScopeEntries || hasDuplicate(names) {
		return nil, false
	}

	for _, name := range names {
		if name != OpenIDScope && name != OfflineAccessScope && !audience.Has(r, scope.Scope(name)) {
			return nil, false
		}
	}

	return names, true
}

func scopesOf(names []string) OAuthScopes {
	return OAuthScopes{v: strings.Join(names, " "), openid: slices.Contains(names, OpenIDScope)}
}

// String returns the space-joined names in order, the form stored in
// oauth_grants_v4.scope.
func (s OAuthScopes) String() string { return s.v }

// OpenID reports whether openid was asked for.
func (s OAuthScopes) OpenID() bool { return s.openid }

// Names returns a copy of every name, openid included, in order.
func (s OAuthScopes) Names() []string {
	if s.v == "" {
		return []string{}
	}

	return strings.Split(s.v, " ")
}

// Resource returns a copy of the resource's names, without openid; it may be empty.
func (s OAuthScopes) Resource() []string {
	return slices.DeleteFunc(s.Names(), func(name string) bool { return name == OpenIDScope })
}
