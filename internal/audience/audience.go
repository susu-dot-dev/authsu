// Package audience is the one place that names the two OAuth resources authsu is
// an authorization server for (its own API and the Pages app), the identifiers
// each is addressed by, the disjoint scope set each defines, and the trusted
// client. Select picks the production or
// development table from API_ORIGIN; the scope vocabulary itself is
// internal/scope's.
//
// See docs/oauth_design.md.
package audience

import (
	"errors"
	"net/url"
	"slices"
	"strconv"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Kind says which of the two resources a Resource is, whichever table it came from.
type Kind int

const (
	// KindNone is the kind of the zero Resource.
	KindNone Kind = iota
	// KindAuth is authsu's own API.
	KindAuth
	// KindApp is the Pages application.
	KindApp
)

// Resource identifies one of the two resources by one of its identifiers: an
// audience, as an absolute URI. The zero Resource is no resource. Each resource
// has two identifiers, its origin and its MCP endpoint, which are the same
// resource: they share a kind, so scopes, defaults and name never tell them apart.
type Resource struct {
	kind Kind
	uri  string
}

// The resources and trusted client of each table.
const (
	// ProductionAuth and ProductionApp are the production table's resources, each
	// also identified by its MCP endpoint.
	ProductionAuth    = "https://auth.susu.dev"
	ProductionAuthMCP = ProductionAuth + "/mcp"
	ProductionApp     = "https://app.susu.dev"
	ProductionMCP     = ProductionApp + "/mcp"

	// DevelopmentAuth and DevelopmentApp are the development table's resources.
	DevelopmentAuth    = "http://localhost:8787"
	DevelopmentAuthMCP = DevelopmentAuth + "/mcp"
	DevelopmentApp     = "http://localhost:9894"
	DevelopmentMCP     = DevelopmentApp + "/mcp"

	// ProductionClientID and DevelopmentClientID are the trusted client of each
	// table.
	ProductionClientID  = ProductionApp + "/oauth/client.json"
	DevelopmentClientID = DevelopmentApp + "/oauth/client.json"

	// AppClientID is the confidential client_id the Pages app authenticates a
	// token exchange with; it is not the trusted client, which is a URL.
	AppClientID = "app.susu.dev"
)

// Table is the set of resources of one deployment. The zero Table knows no
// resource and trusts nobody. What a Table returns is a copy.
type Table struct {
	development bool
	auth, app   Resource
	authMCP     Resource
	appMCP      Resource
	trusted     string
}

// Select returns the table for an API_ORIGIN: development for an http://localhost
// origin, production for everything else, including a value that is not an origin.
func Select(apiOrigin string) Table {
	origin, err := config.ParseOrigin(apiOrigin)
	if err == nil && origin.Local() {
		return Table{
			development: true,
			auth:        Resource{kind: KindAuth, uri: DevelopmentAuth},
			authMCP:     Resource{kind: KindAuth, uri: DevelopmentAuthMCP},
			app:         Resource{kind: KindApp, uri: DevelopmentApp},
			appMCP:      Resource{kind: KindApp, uri: DevelopmentMCP},
			trusted:     DevelopmentClientID,
		}
	}

	return Table{
		auth:    Resource{kind: KindAuth, uri: ProductionAuth},
		authMCP: Resource{kind: KindAuth, uri: ProductionAuthMCP},
		app:     Resource{kind: KindApp, uri: ProductionApp},
		appMCP:  Resource{kind: KindApp, uri: ProductionMCP},
		trusted: ProductionClientID,
	}
}

// Development reports whether this is the development table.
func (t Table) Development() bool { return t.development }

// Auth returns the table's resource of authsu's own API, by its origin: the
// canonical identifier, which is the audience a token exchange issues.
func (t Table) Auth() Resource { return t.auth }

// AuthMCP returns authsu's own API, by the address of its MCP endpoint.
func (t Table) AuthMCP() Resource { return t.authMCP }

// App returns the Pages application, by its origin.
func (t Table) App() Resource { return t.app }

// AppMCP returns the Pages application, by the address of its MCP endpoint.
func (t Table) AppMCP() Resource { return t.appMCP }

// Resources returns every identifier of every resource: Auth's origin, Auth's MCP
// endpoint, the App's origin, then the App's MCP endpoint. It is empty for the zero
// Table.
func (t Table) Resources() []Resource {
	if t.auth == (Resource{}) {
		return []Resource{}
	}

	return []Resource{t.auth, t.authMCP, t.app, t.appMCP}
}

// Classes returns the identifiers of every resource, grouped by the resource they
// name: Auth's origin and its MCP endpoint, then the App's. It is empty for the
// zero Table.
func (t Table) Classes() [][]Resource {
	if t.auth == (Resource{}) {
		return [][]Resource{}
	}

	return [][]Resource{{t.auth, t.authMCP}, {t.app, t.appMCP}}
}

// Identifiers returns every identifier of the resource r is an identifier of, r's
// own first. A token bound to any of them is a token for that resource. It is empty
// for a Resource that is not one of the table's.
func (t Table) Identifiers(r Resource) []Resource {
	for _, class := range t.Classes() {
		if i := slices.Index(class, r); i >= 0 {
			return slices.Concat([]Resource{r}, class[:i], class[i+1:])
		}
	}

	return []Resource{}
}

// ErrUnknownResource is why Parse refused a value.
var ErrUnknownResource = errors.New("not the identifier of a known resource")

// Parse accepts exactly the identifier of one of the table's resources, compared
// whole, and refuses every other value with ErrUnknownResource.
func (t Table) Parse(raw string) (Resource, error) {
	for _, r := range t.Resources() {
		if r.uri == raw {
			return r, nil
		}
	}

	return Resource{}, ErrUnknownResource
}

// Trusted reports whether clientID is the table's trusted client, by exact
// comparison. The zero table trusts nobody.
func (t Table) Trusted(clientID string) bool {
	return t.trusted != "" && t.trusted == clientID
}

// TrustedClients returns the client ids of every table, production's first,
// for the write that must carry the authorization itself (store.UserGrant).
// A trusted client is a first party client: only its grants are held by the user, which is what
// auth.Principal.FirstParty reads.
func TrustedClients() []string { return []string{ProductionClientID, DevelopmentClientID} }

// AllowsLocalHTTP reports whether a client's identifying URL may be plain http:
// only in the development table, and only for localhost (config.LocalHTTP).
func (t Table) AllowsLocalHTTP(u *url.URL) bool {
	return t.development && config.LocalHTTP(u.Scheme, u.Hostname())
}

// String returns the identifier, which is the audience a token is bound to.
func (r Resource) String() string { return r.uri }

// Kind says which of the two resources r is.
func (r Resource) Kind() Kind { return r.kind }

// IsAuth reports whether r is authsu's own API.
func (r Resource) IsAuth() bool { return r.kind == KindAuth }

// IsApp reports whether r is the Pages application.
func (r Resource) IsApp() bool { return r.kind == KindApp }

// Name is the name shown to the person approving a grant.
func (r Resource) Name() string {
	return names()[r.kind]
}

func names() map[Kind]string {
	return map[Kind]string{KindNone: "", KindAuth: "Susu", KindApp: "Susu Pages"}
}

func claimScopes() []scope.Scope { return []scope.Scope{scope.Profile, scope.Email} }

// Claims returns the OpenID Connect scopes, which both resources define.
func Claims() []scope.Scope { return claimScopes() }

func authScopes() []scope.Scope {
	return []scope.Scope{
		scope.AgentRead, scope.AgentCreate, scope.AgentUpdate, scope.AgentRevoke,
		scope.KeyRead, scope.KeyCreate, scope.KeyUpdate, scope.KeyRevoke,
		scope.ProfileRead, scope.ProfileUpdate,
		scope.GrantRead, scope.GrantRevoke,
		scope.OrgRead, scope.SandboxCreate, scope.OrgUpdate, scope.SandboxRevoke,
		scope.DirectoryRead, scope.MemberRead, scope.MemberUpdate, scope.MemberRevoke,
		scope.InvitationRead, scope.InvitationCreate, scope.InvitationUpdate, scope.InvitationRevoke,
		scope.UserRead, scope.UserRevoke,
		scope.SCIMRead, scope.SCIMCreate, scope.SCIMRevoke,
	}
}

func appScopes() []scope.Scope {
	return []scope.Scope{scope.PagesRead, scope.PagesWrite, scope.PagesShare, scope.MCPRead, scope.MCPWrite}
}

// Allowed returns the scopes the resource defines: the OpenID Connect scopes
// first, then the resource's own. It is empty for the zero Resource.
func Allowed(r Resource) []scope.Scope {
	if r.kind == KindNone {
		return []scope.Scope{}
	}

	return slices.Concat(claimScopes(), OwnOf(r.kind))
}

// Own returns the scopes only the resource defines: Allowed without the OpenID
// Connect scopes.
func Own(r Resource) []scope.Scope { return OwnOf(r.kind) }

// OwnOf is Own for a kind of resource. It is empty for KindNone.
func OwnOf(kind Kind) []scope.Scope {
	return map[Kind][]scope.Scope{KindNone: {}, KindAuth: authScopes(), KindApp: appScopes()}[kind]
}

// Defaults returns the scopes a grant gets when its client names none: a subset
// of Allowed, empty for the zero Resource.
func Defaults(r Resource) []scope.Scope {
	return map[Kind][]scope.Scope{
		KindNone: {}, KindAuth: claimScopes(), KindApp: {scope.PagesRead, scope.PagesWrite},
	}[r.kind]
}

// Has reports whether the resource defines the scope, by exact comparison.
func Has(r Resource, s scope.Scope) bool { return slices.Contains(Allowed(r), s) }

// Owner returns the resource kind that alone defines the scope, and reports
// false for a name no resource defines and for the OpenID Connect scopes.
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

// ScopeError is why Check refused a set. It never repeats the scope, which is
// whatever a client sent.
type ScopeError struct {
	Index int
	// Repeated is false when the resource does not define the scope.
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
// is one it defines and none repeats. It returns nil or a ScopeError for the
// first offender, and never repairs the set. The empty set is allowed.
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

// CheckNames is Check for names as a client wrote them.
func CheckNames(r Resource, names []string) error {
	requested := make([]scope.Scope, len(names))
	for i, name := range names {
		requested[i] = scope.Scope(name)
	}

	return Check(r, requested)
}
