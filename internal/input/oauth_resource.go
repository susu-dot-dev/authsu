package input

import (
	"slices"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Bounds of ResourceID and OAuthScopes.
const (
	// MaxResourceBytes bounds the URI of a resource, which must be one of the
	// table's. It is the schema CHECK
	// `length(cast(resource AS BLOB)) BETWEEN 1 AND 128` on oauth_grants_v3.resource
	// that the migration must carry. The parser does not test it, because a
	// ResourceID is only ever a table's identifier; TestResourceTablesFitTheirBounds
	// fails if one ever outgrows it.
	MaxResourceBytes = 128

	// MaxOAuthScopeBytes bounds the stored form of OAuthScopes, the space-joined
	// names, in bytes. It is the schema CHECK
	// `length(cast(scope AS BLOB)) BETWEEN 1 AND 256` on oauth_grants_v3.scope that
	// the migration must carry, and the scopes' share of the sealed pending
	// request. The request's own text is held to it before it is split, so a long
	// value costs one comparison.
	MaxOAuthScopeBytes = 256

	// MaxOAuthScopeEntries bounds the names of one OAuthScopes. Duplicates are
	// refused and every name must be one the resource defines (or openid, or
	// offline_access), so a resource would need that many scopes to reach it.
	MaxOAuthScopeEntries = 16
)

// The two protocol words a client sends that no resource defines. Neither is a
// scope of a resource: openid asks for an ID token, and offline_access for a
// refresh token.
const (
	// OpenIDScope asks for an ID token. It is kept in a grant's scope, so the
	// exchange knows to issue one.
	OpenIDScope = scope.OpenID
	// OfflineAccessScope is OpenID Connect's request for a refresh token. authsu
	// issues one with every code exchange, so it asks for nothing more: it is
	// accepted for every resource and dropped, never stored.
	OfflineAccessScope = scope.OfflineAccess
)

// Error codes of the resource types.
const (
	CodeInvalidResource   = "invalid_resource"
	CodeInvalidOAuthScope = "invalid_scope"
)

const (
	descInvalidResource   = "resource must be the exact URI of a resource this server issues tokens for"
	descInvalidOAuthScope = "scope must be 1 to 256 characters of known scope names, each given once and " +
		"separated by a single space, at most 16 of them"
)

// ResourceID is the identifier of a resource server in the table the deployment
// selected: an absolute URI (RFC 8707).
type ResourceID struct{ r audience.Resource }

// ParseResourceID accepts a URI that is exactly the identifier of one of the
// table's resources (audience.Table.Parse: no case folding, no trailing slash,
// no default port) and refuses everything else.
func ParseResourceID(raw string, table audience.Table) (ResourceID, error) {
	parsed, err := table.Parse(raw)
	if err != nil {
		return ResourceID{}, refuse(CodeInvalidResource, descInvalidResource)
	}

	return ResourceID{r: parsed}, nil
}

// String returns the resource's identifier, exactly as the table spells it.
func (r ResourceID) String() string { return r.r.String() }

// Resource returns the resource the identifier names.
func (r ResourceID) Resource() audience.Resource { return r.r }

// OAuthScopes is the scope of an authorization request: names the resource
// defines, in the order the client wrote them, and openid if it asked for it.
type OAuthScopes struct {
	v      string
	openid bool
}

// ParseOAuthScopes reads the "scope" parameter of a request for the resource r.
// present is whether the parameter was sent.
//
// Absent is the resource's default scope list (audience.Defaults), written out
// in full: the grant never stores "whatever the default is", so a later change
// to the defaults does not change what was approved. The value is not a
// request, so it is not checked.
//
// A present value is the names of RFC 6749 section 3.3: one or more, separated
// by a single space (U+0020). It is refused if it:
//   - is empty. A present, empty "scope" is not the absent one and is not "no
//     scopes", so it is refused rather than guessed. (httpapi.Params already
//     reports an empty parameter as absent, as RFC 6749 section 3.1 says, so a
//     request never reaches this case.);
//   - has a leading, trailing or doubled space, or any other separator (a tab,
//     a comma, a newline, a plus sign): the empty or unknown name it leaves is
//     refused;
//   - names a scope that is not openid, not offline_access and not one of
//     audience.Allowed(r), compared exactly and case-sensitively. That includes
//     a scope of the other resource, and a bundle name, which is never a scope
//     of either;
//   - names the same scope twice (offline_access included);
//   - is longer than MaxOAuthScopeBytes or has more than MaxOAuthScopeEntries names.
//
// offline_access is read and dropped, because it asks for what is always given:
// a standard OAuth client (an MCP client among them) sends it to ask for a
// refresh token, and refusing it would refuse the client for asking for what
// authsu always gives. It is never stored, so a grant holds the resource's names
// and openid alone and the stored form is what ParseOAuthScopes accepts.
//
// The OpenID Connect scopes profile and email are scopes of both resources
// (audience.Claims): they are kept as written. There is no mapping between
// them, so asking for email stores email.
//
// Order is kept, and it is part of the stored text: "pages:write pages:read" and
// "pages:read pages:write" are two spellings of one set that this package does
// not make into one. Whether a requested list is within a grant's is not decided
// here: it is a condition of the store's rotation (store.Refresh), where it can
// be compared with the grant without a read that races it.
//
// "openid" alone parses: this function checks that every name is known, not
// that the list is a request worth making. A caller that takes a request refuses
// a list with no name of the resource in it (Resource), because an ID token
// grants nothing and there would be nothing to approve: the authorization
// endpoint does, and so does a refresh. Every refusal here is
// CodeInvalidOAuthScope, which the token and authorization endpoints report as
// invalid_scope.
//
// The same function reads the stored form of a grant back: String is exactly
// what it accepts.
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

// scopeStrings is the names of scopes as strings.
func scopeStrings(scopes []scope.Scope) []string {
	names := make([]string, len(scopes))
	for i, s := range scopes {
		names[i] = string(s)
	}

	return names
}

// scopeNames splits raw and reports whether it is a valid list of names: each
// openid, offline_access, or one the resource defines.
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

// scopesOf is the OAuthScopes of the names, which are already checked.
func scopesOf(names []string) OAuthScopes {
	return OAuthScopes{v: strings.Join(names, " "), openid: slices.Contains(names, OpenIDScope)}
}

// String returns the space-joined names in order: the form stored in
// oauth_grants_v3.scope and returned in a token response. For a request that
// sent a scope it is exactly what was sent.
func (s OAuthScopes) String() string { return s.v }

// OpenID reports whether openid was asked for.
func (s OAuthScopes) OpenID() bool { return s.openid }

// Names returns every name, openid included, in order. It is a copy.
func (s OAuthScopes) Names() []string {
	if s.v == "" {
		return []string{}
	}

	return strings.Split(s.v, " ")
}

// Resource returns the names that are the resource's, without openid, in
// order. It is a copy and may be empty.
func (s OAuthScopes) Resource() []string {
	return slices.DeleteFunc(s.Names(), func(name string) bool { return name == OpenIDScope })
}
