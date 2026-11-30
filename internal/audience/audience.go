// Package audience is the one place that names the OAuth resources (audiences)
// authsu is an authorization server for, the scopes each of them defines, the
// trusted client, and which table of them a deployment uses. The scope
// vocabulary itself (the Scope type and every scope constant) is
// internal/scope's; this package depends on it and says which resource defines
// which scope.
//
// # Two resources
//
// There is one authorization server, authsu, and it knows exactly two
// resources:
//
//   - Auth: authsu's own API. It defines authsu's internal "resource:action"
//     scopes (agent:read, org:read, ...).
//   - App: the Pages application. It defines the Pages and MCP scopes
//     (pages:read, pages:write, pages:share, mcp:read, mcp:write).
//
// A resource is identified by an absolute URI (RFC 8707): the origin it is
// served from, with no path, query or trailing slash. A client names it as the
// "resource" parameter, a token is bound to it, and it is compared as a whole
// string.
//
// # Two tables
//
// The identifiers are code, not configuration: a resource is something the
// service is built to be an authorization server for, and a deployment setting
// would let a mistake name any URL as one. There are two tables, production and
// development, and Select chooses between them from API_ORIGIN:
//
//   - development when API_ORIGIN is an http://localhost origin, with or without
//     a port. That is config's one localhost rule (config.LocalHTTP, which
//     config.ParseOrigin accepts plain http by), so a lookalike such as
//     http://localhost.example.com is not development.
//   - production in every other case, including a value that is not an origin
//     at all, so a mistake can only ever select the stricter table.
//
// Production's resources are https://auth.susu.dev and https://app.susu.dev.
// Development's are http://localhost:8787 (the API's own origin under make dev:
// the Makefile's DEV_PORT) and http://localhost:9894 (the Pages app's dev
// server). There is no build tag or other switch: one build carries both
// tables, and only API_ORIGIN picks one.
//
// # The trusted client
//
// Each table also names the one trusted client: the Pages app, by the exact
// client_id it is identified by (https://app.susu.dev/oauth/client.json, and
// http://localhost:9894/oauth/client.json in development). Trust is a name in
// code and not a flag in a document, and is a comparison of the whole string:
// nothing is normalised. Trust changes nothing about how the client is
// identified or its redirect URI is checked, which is by its own metadata
// document as for every client. It matters at one moment only, when a grant is
// created (internal/oauth): a trusted client's grant is held by the user and
// needs no consent screen, and every other client's is held by an agent the
// user approves. Nothing downstream of the grant asks who the client was.
// ProductionClientID and DevelopmentClientID are also the two ids the
// database's own CHECK on oauth_grants_v2 holds (migration 0004), so a trusted
// client added here needs a migration there.
//
// # Disjoint scopes
//
// Each resource has its own set of scopes (Own), and the sets never overlap: a
// scope belongs to exactly one resource (Owner). That is what lets a grant be checked against
// the resource it names, so a client cannot ask for a Pages scope on authsu's
// API or an authsu scope on the Pages app. A test holds the sets disjoint and
// holds every scope constant to exactly one of them, so a new scope cannot be
// left out of the table or put in two.
//
// The OpenID Connect scopes profile and email are the exception: they do not
// say what a token may do at a resource, they say what the ID token carries
// about the person, so they are defined by BOTH resources (Claims lists them,
// and Allowed includes them for each) and Owner reports no single owner for
// them. Two further names are protocol words and not scopes of any resource, and
// are deliberately absent from the sets: openid, which asks for an ID token, and
// offline_access, which asks for a refresh token (scope.OpenID,
// scope.OfflineAccess). They are handled by the OAuth request parser
// (internal/input) beside the resource's own scopes. The bundles
// ("default:...") are not scopes either: they are names for lists of authsu
// scopes (internal/scope).
//
// # Defaults
//
// A request that names no scope gets the resource's Defaults, written out on
// the grant. The App resource defaults to its Pages scopes and nothing else (the
// standard client of the app wants to open and edit Pages). The Auth resource
// defaults to the OpenID Connect scopes alone: a client that asks for authsu's
// own API without saying what it wants is given an identity and no authority,
// so leaving the scope out never widens.
//
// # Parse, do not validate
//
// A Resource is an unforgeable value: its only constructors are a Table's
// (Table.Auth, Table.App and Table.Parse), and Parse accepts exactly the
// spelling of an identifier. It never trims, case-folds or strips a trailing
// slash, so one resource has one spelling. A scope.Scope read from a client is
// only ever checked with Check, which refuses and does not repair:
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
	"net/url"
	"slices"
	"strconv"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Kind says which of the two resources a Resource is, independent of the table
// it came from.
type Kind int

const (
	// KindNone is the kind of the zero Resource, which is no resource.
	KindNone Kind = iota
	// KindAuth is authsu's own API.
	KindAuth
	// KindApp is the Pages application.
	KindApp
)

// Resource identifies one of the two resources: an audience, by its absolute
// URI. The zero Resource is no resource.
type Resource struct {
	kind Kind
	uri  string
}

// The identifiers of the resources of each table, and the trusted client of each.
const (
	// ProductionAuth and ProductionApp are the production table's resources.
	ProductionAuth = "https://auth.susu.dev"
	ProductionApp  = "https://app.susu.dev"

	// DevelopmentAuth and DevelopmentApp are the development table's resources:
	// the origin the API is served from under `make dev` (DEV_PORT 8787 in the
	// Makefile) and the origin of the Pages app's dev server.
	DevelopmentAuth = "http://localhost:8787"
	DevelopmentApp  = "http://localhost:9894"

	// ProductionClientID and DevelopmentClientID are the trusted client of each
	// table: the Client ID Metadata Document of the Pages app.
	ProductionClientID  = ProductionApp + "/oauth/client.json"
	DevelopmentClientID = DevelopmentApp + "/oauth/client.json"

	// AppClientID is the client_id the Pages app authenticates a token exchange
	// with. It is a name of its own, not a URL and not an audience: the
	// exchange's client is a confidential one identified by a short name and its
	// secret, whereas the app's client in the authorization code flow is a
	// public one identified by the URL of its Client ID Metadata Document
	// (ProductionClientID). The two are separate clients of one app and are not
	// interchangeable.
	AppClientID = "app.susu.dev"
)

// Table is the set of resources of one deployment. The zero Table is empty and
// not development: it knows no resource and trusts nobody. A Table is a value:
// what it returns is a copy, so no caller can change the table another request
// reads.
type Table struct {
	development bool
	auth, app   Resource
	trusted     string
}

// Select returns the table for an API_ORIGIN: development for an http://localhost
// origin, production for everything else (see the package comment).
func Select(apiOrigin string) Table {
	origin, err := config.ParseOrigin(apiOrigin)
	if err == nil && origin.Local() {
		return Table{
			development: true,
			auth:        Resource{kind: KindAuth, uri: DevelopmentAuth},
			app:         Resource{kind: KindApp, uri: DevelopmentApp},
			trusted:     DevelopmentClientID,
		}
	}

	return Table{
		auth:    Resource{kind: KindAuth, uri: ProductionAuth},
		app:     Resource{kind: KindApp, uri: ProductionApp},
		trusted: ProductionClientID,
	}
}

// Development reports whether this is the development table.
func (t Table) Development() bool { return t.development }

// Auth returns the table's resource of authsu's own API. It is the zero
// Resource for the zero Table.
func (t Table) Auth() Resource { return t.auth }

// App returns the table's resource of the Pages application. It is the zero
// Resource for the zero Table.
func (t Table) App() Resource { return t.app }

// Resources returns both resources, Auth first. It is empty for the zero Table.
func (t Table) Resources() []Resource {
	if t.auth == (Resource{}) {
		return []Resource{}
	}

	return []Resource{t.auth, t.app}
}

// ErrUnknownResource is why Parse refused a value.
var ErrUnknownResource = errors.New("not the identifier of a known resource")

// Parse accepts exactly the identifier of one of the table's resources,
// compared whole: no trimming, case folding, trailing slash, default port,
// path or other spelling. Every other value is refused with ErrUnknownResource.
func (t Table) Parse(raw string) (Resource, error) {
	for _, r := range t.Resources() {
		if r.uri == raw {
			return r, nil
		}
	}

	return Resource{}, ErrUnknownResource
}

// Trusted reports whether clientID is the table's trusted client, by exact
// comparison: no normalisation, so another case, a trailing slash or a default
// port written out is not trusted. The zero table trusts nobody.
func (t Table) Trusted(clientID string) bool {
	return t.trusted != "" && t.trusted == clientID
}

// TrustedClients returns the client ids of every table, production's first: the
// list the database's own CHECK holds a copy of. It is the one place the two are
// listed together, for the write that must carry the authorization itself
// (store.UserGrant), and it is not selected by API_ORIGIN.
func TrustedClients() []string { return []string{ProductionClientID, DevelopmentClientID} }

// AllowsLocalHTTP reports whether a URL that a client is identified by may be
// plain http: only in the development table, and only for the scheme http and
// the host localhost (config.LocalHTTP), on any port. In the production table it
// is always false. The caller has parsed u and still judges every other part.
func (t Table) AllowsLocalHTTP(u *url.URL) bool {
	return t.development && config.LocalHTTP(u.Scheme, u.Hostname())
}

// String returns the identifier, which is the audience a token is bound to. The
// zero Resource is no resource and returns "".
func (r Resource) String() string { return r.uri }

// Kind says which of the two resources r is, KindNone for the zero Resource.
func (r Resource) Kind() Kind { return r.kind }

// IsAuth reports whether r is authsu's own API.
func (r Resource) IsAuth() bool { return r.kind == KindAuth }

// IsApp reports whether r is the Pages application.
func (r Resource) IsApp() bool { return r.kind == KindApp }

// Name is the name shown to the person approving a grant, and "" for the zero
// Resource.
func (r Resource) Name() string {
	return names()[r.kind]
}

// names is the name of each kind of resource, "" for none.
func names() map[Kind]string {
	return map[Kind]string{KindNone: "", KindAuth: "Susu", KindApp: "Susu Pages"}
}

// claimScopes are the OpenID Connect scopes: they govern the ID token's claims
// and are defined by both resources.
func claimScopes() []scope.Scope { return []scope.Scope{scope.Profile, scope.Email} }

// Claims returns the OpenID Connect scopes, which both resources define. It is a
// copy.
func Claims() []scope.Scope { return claimScopes() }

// authScopes is every scope of the Auth resource but the OpenID Connect ones, in
// documented order. It is a function so that no caller can hold and change the
// table.
func authScopes() []scope.Scope {
	return []scope.Scope{
		scope.AgentRead, scope.AgentCreate, scope.AgentUpdate, scope.AgentRevoke,
		scope.KeyRead, scope.KeyCreate, scope.KeyUpdate, scope.KeyRevoke,
		scope.GrantRead, scope.GrantRevoke,
		scope.OrgRead, scope.SandboxCreate, scope.OrgUpdate, scope.SandboxRevoke,
		scope.DirectoryRead, scope.MemberRead, scope.MemberUpdate, scope.MemberRevoke,
		scope.InvitationRead, scope.InvitationCreate, scope.InvitationUpdate, scope.InvitationRevoke,
		scope.UserRead, scope.UserRevoke,
	}
}

// appScopes is every scope of the App resource but the OpenID Connect ones, in
// documented order.
func appScopes() []scope.Scope {
	return []scope.Scope{scope.PagesRead, scope.PagesWrite, scope.PagesShare, scope.MCPRead, scope.MCPWrite}
}

// Allowed returns the scopes the resource defines, in a fixed order: the OpenID
// Connect scopes first, then the resource's own. It is a copy, and is empty for
// the zero Resource.
func Allowed(r Resource) []scope.Scope {
	if r.kind == KindNone {
		return []scope.Scope{}
	}

	return slices.Concat(claimScopes(), OwnOf(r.kind))
}

// Own returns the scopes only the resource defines: Allowed without the OpenID
// Connect scopes both share. It is a copy.
func Own(r Resource) []scope.Scope { return OwnOf(r.kind) }

// OwnOf is Own for a kind of resource, which is the same in every table: the
// scope names do not depend on the origin the resource is served from. It is
// empty for KindNone.
func OwnOf(kind Kind) []scope.Scope {
	return map[Kind][]scope.Scope{KindNone: {}, KindAuth: authScopes(), KindApp: appScopes()}[kind]
}

// Defaults returns the scopes a grant gets when its client names none, written
// out in full: the App resource's Pages scopes and the Auth resource's OpenID
// Connect scopes alone (see the package comment). It is a copy, a subset of
// Allowed, and empty for the zero Resource.
func Defaults(r Resource) []scope.Scope {
	return map[Kind][]scope.Scope{
		KindNone: {}, KindAuth: claimScopes(), KindApp: {scope.PagesRead, scope.PagesWrite},
	}[r.kind]
}

// Has reports whether the resource defines the scope, by exact comparison.
func Has(r Resource, s scope.Scope) bool { return slices.Contains(Allowed(r), s) }

// Owner returns the resource kind that defines the scope on its own, and
// reports false for a name no resource defines and for the OpenID Connect
// scopes, which both do. Because the own sets are disjoint there is at most one.
func Owner(s scope.Scope) (Kind, bool) {
	switch {
	case slices.Contains(authScopes(), s):
		return KindAuth, true
	case slices.Contains(appScopes(), s):
		return KindApp, true
	default:
		return KindNone, false
	}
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

// keyAndGrantScopes are the scopes that issue, change or end credentials: every
// key scope and every grant scope.
func keyAndGrantScopes() []scope.Scope {
	return []scope.Scope{
		scope.KeyRead, scope.KeyCreate, scope.KeyUpdate, scope.KeyRevoke, scope.GrantRead, scope.GrantRevoke,
	}
}

// exceedsCeiling is the third-party ceiling for one scope: the scopes a client
// that is not trusted may never be granted at the Auth resource, however the
// person approves. They are authsu's admin scopes, every key scope and every
// grant scope. A third party asking for authsu's own API is limited to what an
// agent of the person could ordinarily be given; it can never be given the means
// to issue or end credentials, or to act as an administrator. Trust lifts the
// ceiling and nothing else: a trusted client is limited only by Allowed. The
// rule is stated here once, and ExceedsThirdPartyCeiling is what a caller asks.
func exceedsCeiling(s scope.Scope) bool {
	if scope.IsAdmin(s) {
		return true
	}

	return slices.Contains(keyAndGrantScopes(), s)
}

// ExceedsThirdPartyCeiling reports whether any of the scopes is one a client
// that is not trusted may never be granted at the Auth resource: an admin scope
// (scope.IsAdmin), a key scope or a grant scope (see exceedsCeiling). It says
// nothing about the Pages resource, where a third party is limited by Allowed
// alone, and nothing about names that are not scopes.
func ExceedsThirdPartyCeiling(r Resource, requested []scope.Scope) bool {
	return r.IsAuth() && slices.ContainsFunc(requested, exceedsCeiling)
}
