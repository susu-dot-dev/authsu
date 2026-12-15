// Package auth is the boundary between a request and the feature that handles
// it: it decides who is calling and whether they may, and a feature's handler
// runs only after that is settled.
//
// A feature declares its endpoints as Routes and hands them to Handler, which
// checks the request shape, resolves the credential (a session cookie, or an API
// key or OAuth access token as a bearer token), applies the route's Access and
// parses the {id} or {token} wildcard before calling Handle. A 401 means the credential is
// not valid; a 403 means it is valid and the caller may not do this. The
// boundary never writes. See docs/permissions_design.md.
package auth

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Error codes the boundary produces. They are stable: clients may match on them.
const (
	// CodeUnauthenticated is the one answer to a request without a valid credential.
	CodeUnauthenticated = "unauthenticated"
	// CodeNotConfigured means the deployment's configuration is missing or invalid.
	CodeNotConfigured = "not_configured"
)

// Credential is what a route requires of the request's proof of identity. An
// Authenticated route accepts any valid credential; Access decides which kinds
// and callers may use it.
type Credential uint8

const (
	// The zero Credential is not a kind: a route that omits it is refused when the handler is built.
	_ Credential = iota

	// None is a route open to anyone. It never reads the credential or the store.
	None

	// Authenticated is a route that needs a valid session, API key or OAuth access token.
	Authenticated

	// Identified is a route that asks only who a credential speaks for: the
	// session cookie, or an OAuth access token of any resource, never an API
	// key. It is UserInfo (docs/oauth_design.md) and must be a GET or HEAD.
	Identified

	// IdentifiedBearer is Identified for a bearer token alone, never the cookie,
	// so that it may be declared with MediaForm (see Route.Media).
	IdentifiedBearer
)

// Principal is who a verified credential speaks for. Every field comes from the
// stored rows read for the request, never from the token.
type Principal struct {
	// UserID is the account whose authority is being used, even when an agent is acting.
	UserID string
	// Role is the account's role now, not at the credential's issue.
	Role string
	// SecretID is the id of the session, API key or access token presented.
	SecretID string
	// Kind is the kind of credential presented (KindSession, KindAPIKey or KindOAuthAccess).
	Kind string

	// OrgID is the standard organization the account belongs to.
	OrgID string
	// AgentID is the agent acting, or "" when the user is.
	AgentID string
	// SandboxID is the sandbox the acting agent is confined to, or "". A route
	// that opts in with Access.InSandbox must confine its queries to it.
	SandboxID string
	// Scope is the credential's own scope list; a damaged list reads as empty.
	Scope scope.List
	// OAuthScope is the space-delimited OAuth scope of an Identified route's
	// credential. Only UserInfo reads it; it is empty on every other route.
	OAuthScope string
	// AgentScope is the acting agent's scope list, or empty when no agent is
	// acting. Authority is the one place it is combined with Scope and Role.
	AgentScope scope.List
	// FirstParty is whether the trusted app holds the credential for the person using it: an OAuth access token of
	// a grant the user holds, with no agent. Only the OAuth resolver sets it, from the grant read for the request.
	FirstParty bool
}

// Route is one method of one path, with everything the boundary enforces for it.
type Route struct {
	// Method is the HTTP method.
	Method string
	// Path is the ServeMux pattern without a method. It has at most one
	// wildcard, named "id" or "token", parsed before Handle.
	Path string
	// MaxBody caps the request body in bytes; zero means httpapi.DefaultMaxBody, the most allowed.
	MaxBody int64
	// Media is the Content-Type an unsafe request must carry. A form route must
	// be None or IdentifiedBearer, since a form gives no CSRF defence.
	Media httpapi.Media
	// Errors is the format of every failure of the route, the boundary's included.
	Errors httpapi.ErrorFormat
	// Credential says what the caller must present. It must be set.
	Credential Credential
	// Challenge, when set, is called with the request's Getenv and returns the
	// WWW-Authenticate value the route's 401s carry. Only an Authenticated route may set it.
	Challenge func(getenv func(string) string) string
	// Access is required for an Authenticated route and must be the zero value for any other.
	Access Access
	// Handle answers the request, after every check has passed. A route that needs its owner's approval declares
	// Approved instead, and exactly one of the two is set.
	Handle func(*Call) result.Result[httpapi.Response]
	// Approved is the handler of a route that runs only with the owner's approval of the exact request, at the
	// route's level, made with WithApproval. Declaring it is what gates the route.
	Approved *Gate
}

// Call is what a route's Handle sees: the request, the verified caller, and the path wildcard.
type Call struct {
	// Request is the HTTP request; use ID or Token for the parsed path value.
	Request httpapi.Request
	// Principal is the verified caller; the zero value for a None route.
	Principal Principal
	// Getenv reads a deploy-time secret or variable, per request.
	Getenv func(string) string

	id       input.ID
	hasID    bool
	token    input.PictureToken
	hasToken bool

	cfg       config.Config
	cfgErr    error
	cfgLoaded bool

	signing       config.SigningKey
	signingErr    error
	signingLoaded bool

	approvalID string
}

// ID returns the parsed value of the route's {id} wildcard. It panics on a
// route without one.
func (c *Call) ID() input.ID {
	if !c.hasID {
		panic("auth: route has no {id} wildcard")
	}

	return c.id
}

// Token returns the parsed value of the route's {token} wildcard. It panics on
// a route without one.
func (c *Call) Token() input.PictureToken {
	if !c.hasToken {
		panic("auth: route has no {token} wildcard")
	}

	return c.token
}

// Config returns the deployment configuration, loaded once per request. A
// failure is 503 not_configured, with the reason only in the log.
func (c *Call) Config() (config.Config, error) {
	if !c.cfgLoaded {
		cfg, err := config.Load(c.Getenv)

		c.cfg = cfg
		c.cfgErr = apierr.Wrap(err, apierr.Unavailable, CodeNotConfigured, "the service is not configured")
		c.cfgLoaded = true
	}

	return c.cfg, c.cfgErr
}

// SigningKey returns the OAuth signing key, loaded once per request. It is
// separate from Config because parsing an RSA key is expensive under wasm.
func (c *Call) SigningKey() (config.SigningKey, error) {
	if !c.signingLoaded {
		key, err := config.LoadSigningKey(c.Getenv)

		c.signing = key
		c.signingErr = apierr.Wrap(err, apierr.Unavailable, CodeNotConfigured, "the service is not configured")
		c.signingLoaded = true
	}

	return c.signing, c.signingErr
}

// Deps are the collaborators of Handler. All are required.
type Deps struct {
	// Credentials resolves the token a request presents. Failures must come back classified.
	Credentials CredentialReader
	// Resources selects the table of resources for an API_ORIGIN, read per request.
	Resources func(apiOrigin string) audience.Table
	// Now is the clock.
	Now func() time.Time
	// Getenv reads the deploy-time configuration. See Call.Getenv.
	Getenv func(string) string
	// Log records an error the boundary turned into a response.
	Log httpapi.Logger
	// StepUp is what a route that declares Approved uses to find, create and use up approvals.
	StepUp StepUpDeps
}

// credentials are the kinds of Credential a route may declare.
func credentials() []Credential {
	return []Credential{None, Authenticated, Identified, IdentifiedBearer}
}

// safeMethod reports whether method only reads.
func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

// methods are the HTTP methods a route may use. OPTIONS belongs to the CORS preflight.
func methods() []string {
	return []string{
		http.MethodGet, http.MethodHead, http.MethodPost,
		http.MethodPut, http.MethodPatch, http.MethodDelete,
	}
}

// Handler returns the http.Handler for routes, grouped by path and dispatched
// on method. Unclaimed paths get the JSON 404. It panics on an invalid route or
// missing dependency, at construction and never per request.
func Handler(routes []Route, deps Deps) http.Handler {
	checkDeps(deps)

	paths := groupRoutes(routes)
	router := &router{
		creds: deps.Credentials, resources: deps.Resources, now: deps.Now, getenv: deps.Getenv,
		steps: &stepUps{approvals: deps.StepUp.Approvals, newID: deps.StepUp.NewID, now: deps.Now},
	}
	mux := http.NewServeMux()

	for _, path := range slices.Sorted(maps.Keys(paths)) {
		group := paths[path]
		byMethod := make(map[string]httpapi.MethodRoute, len(group.routes))

		for method, route := range group.routes {
			byMethod[method] = httpapi.MethodRoute{
				Handler: router.handler(route, group.wildcards), MaxBody: route.MaxBody, Media: route.Media, Errors: route.Errors,
			}
		}

		mux.Handle(path, httpapi.ServeRoutes(deps.Log, group.wildcards, byMethod))
	}

	if _, claimed := paths["/"]; !claimed {
		mux.Handle("/", httpapi.ServeAny(deps.Log, httpapi.NotFound))
	}

	return mux
}

// checkDeps panics when a dependency is missing.
func checkDeps(deps Deps) {
	for name, missing := range map[string]bool{
		"Credentials": deps.Credentials == nil, "Resources": deps.Resources == nil, "Now": deps.Now == nil,
		"Getenv": deps.Getenv == nil, "Log": deps.Log == nil,
		"StepUp.Approvals": deps.StepUp.Approvals == nil, "StepUp.NewID": deps.StepUp.NewID == nil,
	} {
		if missing {
			panic("auth: Deps." + name + " is required")
		}
	}
}

// pathRoutes are the routes that share a path.
type pathRoutes struct {
	// wildcards are the names of the path's {name} wildcards, in order.
	wildcards []string
	routes    map[string]Route
}

// groupRoutes validates routes and groups them by path.
func groupRoutes(routes []Route) map[string]*pathRoutes {
	paths := map[string]*pathRoutes{}

	for _, route := range routes {
		wildcards, problem := wildcardNames(route.Path)
		if problem == "" {
			problem = routeProblem(route)
		}

		if problem != "" {
			panic(fmt.Sprintf("auth: route %s %q: %s", route.Method, route.Path, problem))
		}

		group, known := paths[route.Path]
		if !known {
			group = &pathRoutes{wildcards: wildcards, routes: map[string]Route{}}
			paths[route.Path] = group
		}

		if _, duplicate := group.routes[route.Method]; duplicate {
			panic(fmt.Sprintf("auth: route %s %q is declared twice", route.Method, route.Path))
		}

		group.routes[route.Method] = route
	}

	return paths
}

// routeProblem describes what is wrong with route apart from its path
// wildcards, or returns "".
func routeProblem(route Route) string {
	switch {
	case !slices.Contains(methods(), route.Method):
		return "the method is not GET, HEAD, POST, PUT, PATCH or DELETE"
	case !strings.HasPrefix(route.Path, "/"):
		return "the path must start with /"
	case handlerProblem(route) != "":
		return handlerProblem(route)
	case !slices.Contains(credentials(), route.Credential):
		return "Credential must be None, Authenticated, Identified or IdentifiedBearer"

	case route.MaxBody < 0 || route.MaxBody > httpapi.DefaultMaxBody:
		return "MaxBody must be from 0 to httpapi.DefaultMaxBody"
	}

	return mediaProblem(route)
}

// handlerProblem describes what is wrong with how a route declares its handler, or returns "".
func handlerProblem(route Route) string {
	switch {
	case route.Handle == nil && route.Approved == nil:
		return "Handle is nil"
	case route.Handle != nil && route.Approved != nil:
		return "a route declares Handle or Approved, not both"
	case route.Approved != nil && route.Credential != Authenticated:
		return "Approved is for an Authenticated route: an approval is a person's"
	}

	return ""
}

func validMedia(m httpapi.Media) bool {
	return m == httpapi.MediaJSON || m == httpapi.MediaForm || m == httpapi.MediaImage
}

// mediaProblem describes what is wrong with a route's Media or Errors, or returns "".
func mediaProblem(route Route) string {
	switch {
	case !validMedia(route.Media):
		return "Media must be httpapi.MediaJSON, httpapi.MediaForm or httpapi.MediaImage"
	case !slices.Contains(errorFormats(), route.Errors):
		return "Errors must be httpapi.ErrorsAPI, httpapi.ErrorsOAuth or httpapi.ErrorsBearer"
	case route.Media == httpapi.MediaImage && safeMethod(route.Method):
		return "a GET or HEAD has no body, so Media does not apply"
	case route.Media != httpapi.MediaForm:
	case route.Credential != None && route.Credential != IdentifiedBearer:
		return "a form Media is no CSRF defence, so the route must be None or IdentifiedBearer"
	case safeMethod(route.Method):
		return "a GET or HEAD has no body, so Media does not apply"
	}

	return accessProblem(route)
}

// errorFormats are the formats of failure a route may declare.
func errorFormats() []httpapi.ErrorFormat {
	return []httpapi.ErrorFormat{httpapi.ErrorsAPI, httpapi.ErrorsOAuth, httpapi.ErrorsBearer}
}

// accessProblem describes what is wrong with a route's Access, or returns "".
func accessProblem(route Route) string {
	switch {
	case route.Credential == Identified && !safeMethod(route.Method):
		return "an Identified route may be read with a cookie, so it must be a GET or HEAD"
	case route.Credential != Authenticated && route.Access != (Access{}):
		return "Access is judged for an Authenticated caller only: any other route declares none"
	case route.Credential != Authenticated && route.Challenge != nil:
		return "a Challenge is for an Authenticated route only"
	case route.Credential == Authenticated:
		return authenticatedAccessProblem(route.Access)
	}

	return ""
}

// authenticatedAccessProblem describes what is wrong with the Access of an
// Authenticated route, or returns "".
func authenticatedAccessProblem(access Access) string {
	switch {
	case !access.declared:
		return "Access must be declared: use auth.Open() or auth.Needs(scope)"
	case access.Scope != "" && !slices.Contains(scope.Scopes(), access.Scope):
		return "Access names a scope that does not exist"
	}

	return ""
}

// wildcardNames returns the names of the wildcards in path, or a description of
// why they are not acceptable. "{$}" is not a wildcard.
func wildcardNames(path string) ([]string, string) {
	var names []string

	for segment := range strings.SplitSeq(path, "/") {
		if !strings.ContainsAny(segment, "{}") {
			continue
		}

		name, whole := strings.CutPrefix(segment, "{")
		name, closed := strings.CutSuffix(name, "}")

		switch {
		case !whole || !closed || strings.ContainsAny(name, "{}"):
			return nil, "a wildcard must be a whole {id} segment"
		case name == "$":
			continue
		case name != "id" && name != "token":
			return nil, "the only wildcard a path may have is {id} or {token}"
		case len(names) > 0:
			return nil, "a path may have only one {id} or {token} wildcard"
		}

		names = append(names, name)
	}

	return names, ""
}

// router carries what every route's pipeline needs.
type router struct {
	creds     CredentialReader
	resources func(apiOrigin string) audience.Table
	now       func() time.Time
	getenv    func(string) string
	steps     *stepUps
}

// handler returns the httpapi handler for route. The credential is judged
// first, so a caller who may not use the route learns nothing from a malformed id.
func (r *router) handler(route Route, wildcards []string) httpapi.Handler {
	return func(req httpapi.Request) result.Result[httpapi.Response] {
		call := r.newCall(req)

		checked := r.authenticate(route.Credential, call).
			Check(func(call *Call) error { return route.access(call.Principal) }).
			Then(func(call *Call) (*Call, error) { return call, call.parseWildcard(wildcards) }).
			MapErr(func(err error) error { return route.challenged(r.getenv, err) })

		call, err := checked.Get()
		if err != nil {
			return result.Fail[httpapi.Response](err)
		}

		return r.handle(route, call)
	}
}

// handle runs the route's handler: a gated one only once the approval of its request has been used up.
func (r *router) handle(route Route, call *Call) result.Result[httpapi.Response] {
	if route.Approved == nil {
		return route.Handle(call)
	}

	return route.Approved.run(
		call, route.Method+" "+route.Path, route.Approved.level, *r.steps, route.Approved.exempts(call.Principal))
}

// newCall builds the Call for req. Its id is not parsed yet.
func (r *router) newCall(req httpapi.Request) *Call {
	return &Call{
		Request: req, Principal: Principal{}, Getenv: r.getenv, id: input.ID{}, hasID: false,
		cfg: config.Config{}, cfgErr: nil, cfgLoaded: false,
		signing: config.SigningKey{}, signingErr: nil, signingLoaded: false,
	}
}

// parseWildcard parses the route's {id} or {token} wildcard, if it has one.
func (c *Call) parseWildcard(wildcards []string) error {
	if len(wildcards) == 0 {
		return nil
	}

	name := wildcards[0]
	raw := c.Request.PathValues[name]

	if name == "token" {
		tok, err := input.ParsePictureToken(raw)
		if err != nil {
			return err //nolint:wrapcheck // the parser's error is already the classified client error
		}

		c.token, c.hasToken = tok, true

		return nil
	}

	id, err := input.ParseID(raw)
	if err != nil {
		return err //nolint:wrapcheck // the parser's error is already the classified client error
	}

	c.id, c.hasID = id, true

	return nil
}

// authenticate fills call.Principal for credential. A None route has no step:
// it does not read the cookie, the header or the store.
func (r *router) authenticate(credential Credential, call *Call) result.Result[*Call] {
	var principal result.Result[Principal]

	switch credential { //nolint:exhaustive // a None route has no step, which is the default
	case Authenticated:
		principal = r.credential(call)
	case Identified:
		principal = r.identified(call, false)
	case IdentifiedBearer:
		principal = r.identified(call, true)
	default:
		return result.Ok(call)
	}

	return principal.Map(func(who Principal) *Call {
		call.Principal = who

		return call
	})
}

// challenged adds the route's challenge to a 401. Anything else is returned as it is.
func (route Route) challenged(getenv func(string) string, err error) error {
	failure := apierr.As(err)
	if route.Challenge == nil || failure.Kind != apierr.Unauthorized {
		return err
	}

	challenge := route.Challenge(getenv)

	return failure.WithChallenge(challenge) //nolint:wrapcheck // the classified error itself, now carrying its challenge
}

// access applies a route's Access. A None route has none.
func (route Route) access(principal Principal) error {
	if route.Credential != Authenticated {
		return nil
	}

	return route.Access.check(principal)
}
