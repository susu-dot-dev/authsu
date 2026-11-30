package audience_test

import (
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// wantAuth is the Auth resource's scopes, spelled out as strings and not derived
// from the package, so adding or removing one is a change to this test too.
func wantAuth() []string {
	return []string{
		"profile", "email",
		"agent:read", "agent:create", "agent:update", "agent:revoke",
		"key:read", "key:create", "key:update", "key:revoke",
		"grant:read", "grant:revoke",
		"org:read", "sandbox:create", "org:update", "sandbox:revoke",
		"directory:read", "member:read", "member:update", "member:revoke",
		"invitation:read", "invitation:create", "invitation:update", "invitation:revoke",
		"user:read", "user:revoke",
	}
}

// wantApp is the App resource's scopes, spelled out.
func wantApp() []string {
	return []string{"pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write"}
}

// everyConstant is every scope constant of internal/scope that a resource
// defines. A scope added there must be added here, and then the table tests
// hold it to one resource.
func everyConstant() []scope.Scope {
	return []scope.Scope{
		scope.Profile, scope.Email,
		scope.PagesRead, scope.PagesWrite, scope.PagesShare, scope.MCPRead, scope.MCPWrite,
		scope.AgentRead, scope.AgentCreate, scope.AgentUpdate, scope.AgentRevoke,
		scope.KeyRead, scope.KeyCreate, scope.KeyUpdate, scope.KeyRevoke,
		scope.GrantRead, scope.GrantRevoke,
		scope.OrgRead, scope.SandboxCreate, scope.OrgUpdate, scope.SandboxRevoke,
		scope.DirectoryRead, scope.MemberRead, scope.MemberUpdate, scope.MemberRevoke,
		scope.InvitationRead, scope.InvitationCreate, scope.InvitationUpdate, scope.InvitationRevoke,
		scope.UserRead, scope.UserRevoke,
	}
}

// scopes converts names to Scopes.
func scopes(names ...string) []scope.Scope {
	out := make([]scope.Scope, len(names))
	for i, name := range names {
		out[i] = scope.Scope(name)
	}

	return out
}

// The two identifiers, spelled out.
const (
	authID = "auth.susu.dev"
	appID  = "app.susu.dev"
)

// parseCase is one row of the ParseResource table.
type parseCase struct {
	in   string
	want string
}

// parseResourceCases are the values ParseResource is tried with. want is the
// identifier it must return, or "" when it must refuse.
func parseResourceCases() map[string]parseCase {
	return map[string]parseCase{
		"the auth host":              {in: authID, want: authID},
		"the app host":               {in: appID, want: appID},
		"empty":                      {in: ""},
		"upper case":                 {in: "AUTH.susu.dev"},
		"mixed case app":             {in: "App.susu.dev"},
		"a leading space":            {in: " auth.susu.dev"},
		"a trailing space":           {in: "app.susu.dev "},
		"a trailing newline":         {in: "app.susu.dev\n"},
		"NUL":                        {in: "auth.susu.dev\x00"},
		"a trailing dot":             {in: "auth.susu.dev."},
		"a scheme":                   {in: "https://auth.susu.dev"},
		"a scheme and a slash":       {in: "https://app.susu.dev/"},
		"a port":                     {in: "app.susu.dev:443"},
		"a path":                     {in: "app.susu.dev/mcp"},
		"the apex":                   {in: "susu.dev"},
		"a subdomain":                {in: "x.auth.susu.dev"},
		"a lookalike":                {in: "auth.susu.dev.evil.com"},
		"userinfo":                   {in: "auth.susu.dev@evil.com"},
		"two resources":              {in: "auth.susu.dev app.susu.dev"},
		"another susu host":          {in: "pages.susu.dev"},
		"a non-ASCII homoglyph":      {in: "auth.susu.d\u0435v"},
		"a resource URL of the MCP":  {in: "https://auth.susu.dev/mcp"},
		"localhost":                  {in: "localhost"},
		"the development login URL":  {in: "http://localhost:9894"},
		"a scope name":               {in: "pages:read"},
		"the zero resource's string": {in: ""},
	}
}

// checkCase is one row of the Check table.
type checkCase struct {
	resource  audience.Resource
	requested []scope.Scope
	// ok is whether the set is accepted; index and repeated describe the refusal.
	ok       bool
	index    int
	repeated bool
}

// checkCases are the sets Check is tried with.
func checkCases() map[string]checkCase {
	auth, app := audience.Auth(), audience.App()

	return map[string]checkCase{
		"the empty set":             {resource: auth, requested: scopes(), ok: true},
		"a nil set":                 {resource: app, requested: nil, ok: true},
		"one auth scope":            {resource: auth, requested: scopes("org:read"), ok: true},
		"the OpenID Connect scopes": {resource: auth, requested: scopes("profile", "email"), ok: true},
		"auth scopes in any order":  {resource: auth, requested: scopes("user:read", "agent:read", "profile"), ok: true},
		"every auth scope":          {resource: auth, requested: scopes(wantAuth()...), ok: true},
		"one app scope":             {resource: app, requested: scopes("pages:read"), ok: true},
		"the mcp scopes":            {resource: app, requested: scopes("mcp:write", "mcp:read"), ok: true},
		"every app scope":           {resource: app, requested: scopes(wantApp()...), ok: true},
		"an app scope at auth":      {resource: auth, requested: scopes("pages:read"), index: 0},
		"an mcp scope at auth":      {resource: auth, requested: scopes("org:read", "mcp:read"), index: 1},
		"an auth scope at app":      {resource: app, requested: scopes("org:read"), index: 0},
		"an oidc scope at app":      {resource: app, requested: scopes("pages:read", "profile"), index: 1},
		"a mix, the first refused":  {resource: app, requested: scopes("pages:read", "agent:read", "email"), index: 1},
		"an unknown scope":          {resource: auth, requested: scopes("org:delete"), index: 0},
		"unknown after known":       {resource: app, requested: scopes("mcp:read", "mcp:admin"), index: 1},
		"the empty name":            {resource: auth, requested: scopes("org:read", ""), index: 1},
		"a bundle":                  {resource: auth, requested: scopes("default:user"), index: 0},
		"openid is not a scope":     {resource: auth, requested: scopes("openid"), index: 0},
		"offline_access is not":     {resource: app, requested: scopes("offline_access"), index: 0},
		"upper case":                {resource: auth, requested: scopes("Org:read"), index: 0},
		"a trailing space":          {resource: app, requested: scopes("pages:read "), index: 0},
		"a space-joined list":       {resource: app, requested: scopes("pages:read pages:write"), index: 0},
		"NUL":                       {resource: auth, requested: scopes("org:read\x00"), index: 0},
		"a repeat":                  {resource: auth, requested: scopes("org:read", "org:read"), index: 1, repeated: true},
		"a repeat, not adjacent": {
			resource: app, requested: scopes("mcp:read", "mcp:write", "mcp:read"), index: 2, repeated: true,
		},
		"a refusal before a repeat": {resource: app, requested: scopes("nope:read", "mcp:read", "mcp:read"), index: 0},
		"a repeat before a refusal": {
			resource: app, requested: scopes("mcp:read", "mcp:read", "nope:read"), index: 1, repeated: true,
		},
		"the zero resource, a scope":  {resource: audience.Resource{}, requested: scopes("org:read"), index: 0},
		"the zero resource, no scope": {resource: audience.Resource{}, requested: scopes(), ok: true},
	}
}
