// Package scope names every scope string and bundle, and the set operations
// the request boundary applies to them. See docs/permissions_design.md.
package scope

import "slices"

// MaxNameBytes is the longest a scope or bundle name may be, in bytes.
const MaxNameBytes = 63

// Scope is one scope name. A value read from a client is never converted to
// one without being checked.
type Scope string

// The internal scopes, "resource:action": what a credential may do at authsu's
// own API. These are what Scopes lists and the bundles group.
const (
	// AgentRead lists and reads the caller's agents.
	AgentRead Scope = "agent:read"
	// AgentCreate creates an agent and its first key.
	AgentCreate Scope = "agent:create"
	// AgentUpdate renames an agent.
	AgentUpdate Scope = "agent:update"
	// AgentRevoke revokes an agent and its keys.
	AgentRevoke Scope = "agent:revoke"

	// KeyRead lists and reads the caller's own keys (those of no agent).
	KeyRead Scope = "key:read"
	// KeyCreate creates an API key for the caller.
	KeyCreate Scope = "key:create"
	// KeyUpdate renames one of the caller's own keys.
	KeyUpdate Scope = "key:update"
	// KeyRevoke revokes one of the caller's own keys other than the one presented.
	KeyRevoke Scope = "key:revoke"

	// ProfileRead reads the caller's own profile.
	ProfileRead Scope = "profile:read"
	// ProfileUpdate updates the caller's own profile and picture.
	ProfileUpdate Scope = "profile:update"

	// GrantRead lists and reads the caller's OAuth grants.
	GrantRead Scope = "grant:read"
	// GrantRevoke revokes one of the caller's OAuth grants.
	GrantRevoke Scope = "grant:revoke"

	// OrgRead lists and reads organizations and sandboxes the caller belongs to
	// or administers.
	OrgRead Scope = "org:read"
	// SandboxCreate creates a sandbox.
	SandboxCreate Scope = "sandbox:create"
	// OrgUpdate renames an organization or a sandbox.
	OrgUpdate Scope = "org:update"
	// SandboxRevoke deletes a sandbox.
	SandboxRevoke Scope = "sandbox:revoke"

	// DirectoryRead finds active people in the caller's own organization.
	DirectoryRead Scope = "directory:read"

	// MemberRead lists the members of an organization.
	MemberRead Scope = "member:read"
	// MemberUpdate promotes or demotes a member as an administrator.
	MemberUpdate Scope = "member:update"
	// MemberRevoke revokes the account of a member of an organization.
	MemberRevoke Scope = "member:revoke"

	// InvitationRead lists invitations. Admin only.
	InvitationRead Scope = "invitation:read"
	// InvitationCreate creates an invitation. Admin only.
	InvitationCreate Scope = "invitation:create"
	// InvitationUpdate changes an invitation. Admin only.
	InvitationUpdate Scope = "invitation:update"
	// InvitationRevoke revokes an invitation. Admin only.
	InvitationRevoke Scope = "invitation:revoke"
	// UserRead lists and reads accounts. Admin only.
	UserRead Scope = "user:read"
	// UserRevoke revokes an account. Admin only.
	UserRevoke Scope = "user:revoke"

	// SCIMRead lists and reads the outbound SCIM receivers. Admin only.
	SCIMRead Scope = "scim:read"
	// SCIMCreate registers an outbound SCIM receiver. Admin only.
	SCIMCreate Scope = "scim:create"
	// SCIMRevoke removes an outbound SCIM receiver. Admin only.
	SCIMRevoke Scope = "scim:revoke"
)

// The OpenID Connect scopes. They are in no bundle and Scopes does not list them.
const (
	// Profile asks for the user's name and picture in the ID token.
	Profile Scope = "profile"
	// Email is OpenID Connect's scope for the email claim.
	Email Scope = "email"
)

// The scopes of the Pages application and its own MCP endpoint. Like the OpenID
// Connect scopes they are in no bundle.
const (
	// PagesRead reads Pages.
	PagesRead Scope = "pages:read"
	// PagesWrite creates and changes Pages.
	PagesWrite Scope = "pages:write"
	// PagesShare changes who a Page is shared with.
	PagesShare Scope = "pages:share"
	// MCPRead reads through the Pages app's MCP endpoint.
	MCPRead Scope = "mcp:read"
	// MCPWrite writes through the Pages app's MCP endpoint.
	MCPWrite Scope = "mcp:write"
)

// The protocol words: names a client sends that are not scopes of any resource.
// They are untyped so they cannot be mistaken for a Scope.
const (
	// OpenID asks for an ID token.
	OpenID = "openid"
	// OfflineAccess asks for a refresh token, which authsu always issues.
	OfflineAccess = "offline_access"
)

// Names of the bundles.
const (
	// DefaultSession is every scope: what a login session holds.
	DefaultSession = "default:session"
	// DefaultAdmin is the scopes of an API key that stands in for an
	// administrator. It is its own name so it can diverge from DefaultSession.
	DefaultAdmin = "default:admin"
	// DefaultUser is the default for a user's own API keys: every scope that is
	// not an admin scope, except member:revoke.
	DefaultUser = "default:user"
	// DefaultAgent is the default for an agent and its keys.
	DefaultAgent = "default:agent"
)

type definition struct {
	scope Scope
	admin bool
}

// definitions is every scope, in documented order.
func definitions() []definition {
	return []definition{
		{AgentRead, false}, {AgentCreate, false}, {AgentUpdate, false}, {AgentRevoke, false},
		{KeyRead, false}, {KeyCreate, false}, {KeyUpdate, false}, {KeyRevoke, false},
		{ProfileRead, false}, {ProfileUpdate, false},
		{GrantRead, false}, {GrantRevoke, false},
		{OrgRead, false}, {SandboxCreate, false}, {OrgUpdate, false}, {SandboxRevoke, false},
		{DirectoryRead, false}, {MemberRead, false}, {MemberUpdate, false}, {MemberRevoke, false},
		{InvitationRead, true}, {InvitationCreate, true}, {InvitationUpdate, true}, {InvitationRevoke, true},
		{UserRead, true}, {UserRevoke, true},
		{SCIMRead, true}, {SCIMCreate, true}, {SCIMRevoke, true},
	}
}

// allScopes returns a fresh slice each call, so bundles never share storage.
func allScopes() []Scope {
	return []Scope{
		AgentRead, AgentCreate, AgentUpdate, AgentRevoke, KeyRead, KeyCreate, KeyUpdate, KeyRevoke,
		ProfileRead, ProfileUpdate,
		GrantRead, GrantRevoke,
		OrgRead, SandboxCreate, OrgUpdate, SandboxRevoke, DirectoryRead, MemberRead, MemberUpdate, MemberRevoke,
		InvitationRead, InvitationCreate, InvitationUpdate, InvitationRevoke, UserRead, UserRevoke,
		SCIMRead, SCIMCreate, SCIMRevoke,
	}
}

// bundles are the named groups of scopes, each listing its scopes explicitly.
func bundles() map[string][]Scope {
	return map[string][]Scope{
		DefaultSession: allScopes(),
		DefaultAdmin:   allScopes(),
		DefaultUser: {
			AgentRead, AgentCreate, AgentUpdate, AgentRevoke, KeyRead, KeyCreate, KeyUpdate, KeyRevoke,
			ProfileRead, ProfileUpdate,
			GrantRead, GrantRevoke,
			OrgRead, SandboxCreate, OrgUpdate, SandboxRevoke, DirectoryRead, MemberRead, MemberUpdate,
		},
		DefaultAgent: {AgentRead},
	}
}

// IsAdmin reports whether s is an admin scope: one refused to anyone who is not
// an administrator, whatever their credential names.
func IsAdmin(s Scope) bool {
	for _, def := range definitions() {
		if def.scope == s {
			return def.admin
		}
	}

	return false
}

// Known reports whether name is a scope or a bundle.
func Known(name string) bool {
	if _, bundle := bundles()[name]; bundle {
		return true
	}

	for _, def := range definitions() {
		if string(def.scope) == name {
			return true
		}
	}

	return false
}

// Scopes returns every scope, in documented order. It is a copy.
func Scopes() []Scope {
	all := make([]Scope, 0, len(definitions()))

	for _, def := range definitions() {
		all = append(all, def.scope)
	}

	return all
}

// Bundle returns the scopes of a bundle, and reports false for a name that is
// not one. It is a copy.
func Bundle(name string) ([]Scope, bool) {
	members, ok := bundles()[name]

	return slices.Clone(members), ok
}

// Set is a set of scopes: what a list expands to.
type Set struct{ m map[Scope]struct{} }

// Has reports whether s is in the set. The zero Set is empty.
func (set Set) Has(s Scope) bool {
	_, ok := set.m[s]

	return ok
}

// Len is the number of scopes in the set.
func (set Set) Len() int { return len(set.m) }

// Sorted returns the set's scopes in lexical order, for display and tests.
func (set Set) Sorted() []Scope {
	out := make([]Scope, 0, len(set.m))
	for s := range set.m {
		out = append(out, s)
	}

	slices.Sort(out)

	return out
}

// Intersect returns the scopes in both sets.
func (set Set) Intersect(other Set) Set {
	out := Set{m: map[Scope]struct{}{}}

	for s := range set.m {
		if other.Has(s) {
			out.m[s] = struct{}{}
		}
	}

	return out
}
