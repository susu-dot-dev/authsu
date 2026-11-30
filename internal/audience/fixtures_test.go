//nolint:goconst,lll,cyclop // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package audience_test

import (
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// The API_ORIGIN values the tables are selected by.
const (
	originProd  = "https://auth.susu.dev"
	originLocal = "http://localhost:8787"
)

// wantClaims are the OpenID Connect scopes both resources define.
func wantClaims() []string { return []string{"profile", "email"} }

// wantAuthOwn is the Auth resource's own scopes, spelled out as strings and not
// derived from the package, so adding or removing one is a change to this test
// too.
func wantAuthOwn() []string {
	return []string{
		"agent:read", "agent:create", "agent:update", "agent:revoke",
		"key:read", "key:create", "key:update", "key:revoke",
		"grant:read", "grant:revoke",
		"org:read", "sandbox:create", "org:update", "sandbox:revoke",
		"directory:read", "member:read", "member:update", "member:revoke",
		"invitation:read", "invitation:create", "invitation:update", "invitation:revoke",
		"user:read", "user:revoke",
	}
}

// wantAppOwn is the App resource's own scopes, spelled out.
func wantAppOwn() []string {
	return []string{"pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write"}
}

// wantAuth and wantApp are what each resource allows: the claims, then its own.
func wantAuth() []string { return append(wantClaims(), wantAuthOwn()...) }
func wantApp() []string  { return append(wantClaims(), wantAppOwn()...) }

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

// names converts scopes to strings.
func names(in []scope.Scope) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = string(s)
	}

	return out
}

// The identifiers, spelled out.
const (
	prodAuth = "https://auth.susu.dev"
	prodApp  = "https://app.susu.dev"
	devAuth  = "http://localhost:8787"
	devApp   = "http://localhost:9894"
)

// selectCase is one row of the Select table.
type selectCase struct {
	origin      string
	development bool
}

// selectCases are the API_ORIGIN values Select is tried with. The lookalikes are
// the ones config.ParseOrigin is tested with.
func selectCases() map[string]selectCase {
	return map[string]selectCase{
		"localhost":                     {origin: "http://localhost", development: true},
		"localhost with port":           {origin: originLocal, development: true},
		"https":                         {origin: originProd},
		"https with port":               {origin: "https://auth.example.com:8443"},
		"https localhost":               {origin: "https://localhost"},
		"https localhost with port":     {origin: "https://localhost:8787"},
		"localhost subdomain lookalike": {origin: "http://localhost.evil.com"},
		"localhost suffix lookalike":    {origin: "http://localhostx"},
		"localhost lookalike with port": {origin: "http://localhost.evil.com:8787"},
		"localhost userinfo":            {origin: "http://localhost@evil.com"},
		"localhost with path":           {origin: "http://localhost/path"},
		"localhost bad port":            {origin: "http://localhost:abc"},
		"localhost empty port":          {origin: "http://localhost:"},
		"localhost trailing slash":      {origin: "http://localhost/"},
		"localhost query":               {origin: "http://localhost?x=1"},
		"localhost fragment":            {origin: "http://localhost#x"},
		"upper-case host":               {origin: "http://LOCALHOST"},
		"upper-case scheme":             {origin: "HTTP://localhost"},
		"127.0.0.1":                     {origin: "http://127.0.0.1:8787"},
		"http elsewhere":                {origin: "http://auth.example.com"},
		"ws localhost":                  {origin: "ws://localhost"},
		"null":                          {origin: "null"},
		"wildcard":                      {origin: "*"},
		"bare host":                     {origin: "localhost"},
		"leading space":                 {origin: " http://localhost"},
		"trailing newline":              {origin: "http://localhost\n"},
		"empty":                         {origin: ""},
	}
}

// parseCase is one row of the Table.Parse table: the identifier it must return in
// each table, or "" when it must refuse.
type parseCase struct {
	in          string
	production  string
	development string
}

// parseResourceCases are the values Parse is tried with.
func parseResourceCases() map[string]parseCase {
	return map[string]parseCase{
		"the production auth":         {in: prodAuth, production: prodAuth},
		"the production app":          {in: prodApp, production: prodApp},
		"the development auth":        {in: devAuth, development: devAuth},
		"the development app":         {in: devApp, development: devApp},
		"empty":                       {in: ""},
		"upper case":                  {in: "HTTPS://auth.susu.dev"},
		"an upper-case host":          {in: "https://AUTH.susu.dev"},
		"a leading space":             {in: " https://auth.susu.dev"},
		"a trailing space":            {in: "https://app.susu.dev "},
		"a trailing newline":          {in: "https://app.susu.dev\n"},
		"NUL":                         {in: "https://auth.susu.dev\x00"},
		"a trailing dot":              {in: "https://auth.susu.dev."},
		"a trailing slash":            {in: "https://app.susu.dev/"},
		"a bare host":                 {in: "auth.susu.dev"},
		"a bare app host":             {in: "app.susu.dev"},
		"the default port":            {in: "https://app.susu.dev:443"},
		"a path":                      {in: "https://app.susu.dev/mcp"},
		"the old MCP resource":        {in: "https://auth.susu.dev/mcp"},
		"a query":                     {in: "https://auth.susu.dev?a=1"},
		"a fragment":                  {in: "https://auth.susu.dev#f"},
		"http for production":         {in: "http://auth.susu.dev"},
		"the apex":                    {in: "https://susu.dev"},
		"a subdomain":                 {in: "https://x.auth.susu.dev"},
		"a lookalike":                 {in: "https://auth.susu.dev.evil.com"},
		"userinfo":                    {in: "https://auth.susu.dev@evil.com"},
		"two resources":               {in: "https://auth.susu.dev https://app.susu.dev"},
		"a non-ASCII homoglyph":       {in: "https://auth.susu.d\u0435v"},
		"https for development":       {in: "https://localhost:8787"},
		"the development MCP port":    {in: "http://localhost:8788"},
		"a scope name":                {in: "pages:read"},
		"the development trailing":    {in: "http://localhost:8787/"},
		"an unlisted local port":      {in: "http://localhost:9000"},
		"a loopback address":          {in: "http://127.0.0.1:8787"},
		"the production auth, in dev": {in: prodAuth, production: prodAuth},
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
	table := audience.Select(originProd)
	auth, app := table.Auth(), table.App()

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
		"the claims at app":         {resource: app, requested: scopes("pages:read", "profile", "email"), ok: true},
		"an app scope at auth":      {resource: auth, requested: scopes("pages:read"), index: 0},
		"an mcp scope at auth":      {resource: auth, requested: scopes("org:read", "mcp:read"), index: 1},
		"an auth scope at app":      {resource: app, requested: scopes("org:read"), index: 0},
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
		"a repeated claim":          {resource: app, requested: scopes("email", "email"), index: 1, repeated: true},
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

// ceilingCase is one row of the ceiling table.
type ceilingCase struct {
	// auth is whether the resource is the Auth one.
	auth      bool
	requested []scope.Scope
	exceeds   bool
}

// ceilingCases are the sets ExceedsThirdPartyCeiling is tried with, covering every
// scope of both resources and each kind of the ceiling.
func ceilingCases() map[string]ceilingCase {
	cases := map[string]ceilingCase{
		"nothing":               {auth: true},
		"the claims":            {auth: true, requested: scopes("profile", "email")},
		"an ordinary scope":     {auth: true, requested: scopes("org:read", "agent:create")},
		"a key and an ordinary": {auth: true, requested: scopes("org:read", "key:read"), exceeds: true},
		"an unknown name":       {auth: true, requested: scopes("nope:read")},
		"the bundle of admin":   {auth: true, requested: scopes("default:admin")},
	}

	for _, name := range wantAuthOwn() {
		exceeds := name == "key:read" || name == "key:create" || name == "key:update" || name == "key:revoke" ||
			name == "grant:read" || name == "grant:revoke" ||
			name == "invitation:read" || name == "invitation:create" || name == "invitation:update" ||
			name == "invitation:revoke" || name == "user:read" || name == "user:revoke"

		cases["auth "+name] = ceilingCase{auth: true, requested: scopes(name), exceeds: exceeds}
		// Never the ceiling at the Pages resource, where the name is not even one.
		cases["app, "+name] = ceilingCase{requested: scopes(name)}
	}

	for _, name := range wantAppOwn() {
		cases["app "+name] = ceilingCase{requested: scopes(name)}
		cases["auth, the app scope "+name] = ceilingCase{auth: true, requested: scopes(name)}
	}

	return cases
}
