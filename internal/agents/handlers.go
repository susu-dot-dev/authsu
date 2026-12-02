package agents

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Error codes of the agent routes. They are stable: clients may match on them.
const (
	CodeNotFound = "agent_not_found"

	CodeLimit = "agent_limit_reached"

	CodeKeyFailed = "agent_key_failed"

	CodeProfileInvalid = "agent_profile_invalid"

	CodeNothingToChange = "missing_agent_change"

	CodeRevoked = "agent_revoked"

	CodeScopesInherited = "agent_scopes_inherited"

	CodeKeyScopesExceeded = "key_scopes_exceeded"

	CodeSandboxNotFound = "sandbox_not_found"

	CodeSandboxInherited = "agent_sandbox_inherited"

	CodeOAuthNeedsSandbox = "oauth_requires_sandbox"

	CodeOAuthScopesExceeded = "oauth_scopes_exceeded"

	CodeAppScopesExceeded = "app_scopes_exceeded"

	CodeLabelLimit = "agent_label_limit_reached"
)

const (
	collectionPath = "/api/agent"
	itemPath       = "/api/agent/{id}"
)

// MaxBody is the largest request body any agent route reads, in bytes.
const MaxBody = 8 << 10

// Routes returns the agent routes; see docs/agents_design.md. Renaming and
// revoking refuse agents whatever their scopes. It panics when a dependency is
// nil.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "NewID": deps.NewID == nil, "Entropy": deps.Entropy == nil,
		"IssueAPIKey": deps.IssueAPIKey == nil,
		"Seal":        deps.Seal == nil, "Log": deps.Log == nil,
	} {
		if missing {
			panic("agents: Deps." + name + " is required")
		}
	}

	return []auth.Route{
		declare(http.MethodGet, collectionPath, auth.Needs(scope.AgentRead).InSandbox().FromOAuth(), deps.list),
		declare(http.MethodPost, collectionPath, auth.Needs(scope.AgentCreate).InSandbox().FromOAuth(), deps.create),
		declare(http.MethodGet, itemPath, auth.Needs(scope.AgentRead).InSandbox().FromOAuth(), deps.get),
		declare(http.MethodPatch, itemPath, auth.Needs(scope.AgentUpdate).WithoutAgents(), deps.patch),
		declare(http.MethodDelete, itemPath, auth.Needs(scope.AgentRevoke).WithoutAgents(), deps.revoke),
	}
}

func declare(
	method, path string, access auth.Access, handle func(*auth.Call) result.Result[httpapi.Response],
) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: MaxBody, Credential: auth.Authenticated, Access: access, Handle: handle,
	}
}

// ListResponse is the body of GET /api/agent: one page, newest first.
type ListResponse struct {
	Agents []Agent `json:"agents"`

	// Next is the cursor of the following page; absent on the last.
	Next string `json:"next,omitempty"`
}

type page struct {
	cursor input.Cursor
	limit  input.PageLimit
	filter store.AgentFilter
}

func parsePage(query map[string][]string) result.Result[page] {
	return result.Of(input.ParsePageLimit(query["limit"])).
		Map(func(limit input.PageLimit) page { return page{limit: limit} }).
		Then(func(p page) (page, error) {
			return result.Of(input.ParseCursor(query["cursor"])).
				Map(func(cursor input.Cursor) page { p.cursor = cursor; return p }).
				Get()
		}).
		Then(func(p page) (page, error) {
			return result.Of(input.ParseLabelFilter(query["label"])).
				Map(func(filter input.LabelFilter) page { p.filter.Label = filter; return p }).
				Get()
		}).
		Then(func(p page) (page, error) {
			return result.Of(input.ParseSandboxFilter(query["sandbox"])).
				Map(func(filter input.SandboxFilter) page { p.filter.Sandbox = filter; return p }).
				Get()
		})
}

// reach is which agents the caller may reach, decided from the credential and
// never from the request (docs/agents_design.md).
func reach(who auth.Principal) store.AgentReach {
	switch {
	case who.Kind == auth.KindOAuthAccess:
		return store.AdministeredSandboxAgents(who.UserID)
	case who.AgentID == "":
		return store.OwnAgents(who.UserID)
	default:
		return store.SandboxAgents(who.UserID, who.SandboxID)
	}
}

func (d Deps) list(call *auth.Call) result.Result[httpapi.Response] {
	return parsePage(call.Request.Query).
		Then(func(p page) (store.AgentPage, error) {
			return d.Store.ListAgents(call.Request.Context, reach(call.Principal), p.cursor, p.limit, p.filter)
		}).
		Map(func(stored store.AgentPage) ListResponse {
			out := ListResponse{Agents: make([]Agent, 0, len(stored.Agents)), Next: stored.Next}

			for _, agent := range stored.Agents {
				out.Agents = append(out.Agents, d.present(call.Request, agent))
			}

			return out
		}).
		Map(func(out ListResponse) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func (d Deps) get(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(d.Store.GetAgent(call.Request.Context, reach(call.Principal), call.ID())).
		MapErr(notFound).
		Map(func(stored store.Agent) Agent { return d.present(call.Request, stored) }).
		Map(func(out Agent) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func notFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return noSuchAgent(err)
	}

	return err
}

func noSuchAgent(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodeNotFound, "no such agent").WithCause(cause)
}

// createBody is the body of POST /api/agent.
type createBody struct {
	Name string `json:"name"`

	// Labels, like AppScopes, carries a maxitems tag so the decoder refuses an
	// oversized array before allocating it; the parser checks the bound again.
	Labels *[]string `json:"labels" maxitems:"20"`

	// Scopes and KeyScopes are absent for the default; an empty list is a
	// credential that can use only routes needing no scope.
	Scopes    *[]string `json:"scopes"`
	KeyScopes *[]string `json:"keyScopes"`

	// AppScopes are the app's own scopes, never merged with Scopes.
	AppScopes *[]string `json:"appScopes" maxitems:"16"`

	Profile *profileBody `json:"profile"`

	SandboxID *string `json:"sandboxId"`

	// PublicKey is what the first key's token is sealed to (input.PublicKey).
	PublicKey *string `json:"publicKey"`
}

type profileBody struct {
	Sprite *string `json:"sprite"`
}

func parseProfile(body *profileBody) (input.AgentProfile, error) {
	if body == nil {
		return input.AgentProfile{}, nil
	}

	//nolint:wrapcheck // the parser's error is already the classified client error
	return input.ParseAgentProfile(body.Sprite)
}

// CreateResponse is the body of a created agent. Key is the only time the
// agent's API key is returned.
type CreateResponse struct {
	Agent Agent `json:"agent"`
	Key   Key   `json:"key"`
}

// Key is an API key as the response to a create shows it.
type Key struct {
	ID string `json:"id"`

	// Token is the bearer token, shown once; absent when Sealed is present.
	Token string `json:"token,omitempty"`

	// Sealed is the token sealed to the request's public key.
	Sealed string `json:"sealed,omitempty"`

	Scopes []string `json:"scopes"`

	ExpiresAt int64 `json:"expiresAt"`
}

// request is a parsed create. Absent scope lists are nil, and sandbox and
// recipient are zero values when not named.
type request struct {
	name      input.AgentName
	labels    input.LabelSet
	profile   input.AgentProfile
	scopes    scope.List
	keyScopes scope.List

	appScopes input.AppScopeList
	sandbox   input.SandboxID
	// recipient is the zero value when the token is to be sent as it is.
	recipient input.PublicKey
}

func parseCreate(body createBody) result.Result[request] {
	return result.Of(input.ParseAgentName(body.Name)).
		Map(func(name input.AgentName) request { return request{name: name} }).
		Then(func(req request) (request, error) {
			return result.Of(input.ParseLabelSet(deref(body.Labels))).
				Map(func(labels input.LabelSet) request { req.labels = labels; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return result.Of(parseProfile(body.Profile)).
				Map(func(profile input.AgentProfile) request { req.profile = profile; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return parseOptionalScopes(body.Scopes).
				Map(func(scopes scope.List) request { req.scopes = scopes; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return parseOptionalScopes(body.KeyScopes).
				Map(func(scopes scope.List) request { req.keyScopes = scopes; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return result.Of(input.ParseAppScopeList(deref(body.AppScopes))).
				Map(func(list input.AppScopeList) request { req.appScopes = list; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return parseOptionalSandbox(body.SandboxID).
				Map(func(sandbox input.SandboxID) request { req.sandbox = sandbox; return req }).
				Get()
		})
}

func parseOptionalSandbox(raw *string) result.Result[input.SandboxID] {
	if raw == nil {
		return result.Ok(input.SandboxID{})
	}

	return result.Of(input.ParseSandboxID(*raw))
}

// parseOptionalScopes returns nil for an absent list and a non-nil list for a
// present one, even if empty.
func parseOptionalScopes(raw *[]string) result.Result[scope.List] {
	if raw == nil {
		return result.Ok(scope.List(nil))
	}

	return result.Of(input.ParseScopeList(*raw)).
		Map(func(parsed input.ScopeList) scope.List { return parsed.List() })
}

// creation is a planned create. scopes, sandbox and appScopes are set from the
// write's result, because an agent's create copies them from its creator's row
// in the write.
type creation struct {
	agent  store.NewAgent
	token  string
	sealed string
	// keyScopes is what the response reports for the key.
	keyScopes scope.List
	// scopes, sandbox and appScopes are set from the write's own result.
	scopes scope.List
	// sandbox is "" for none.
	sandbox string
	// appScopes is the app scope list the write stored.
	appScopes audience.AppScopes
}

func (d Deps) create(call *auth.Call) result.Result[httpapi.Response] {
	return httpapi.Decode[createBody](call.Request).
		Then(func(body createBody) (request, error) { return d.parseRequest(call, body).Get() }).
		Then(func(req request) (request, error) { return resolveScopes(call.Principal, req).Get() }).
		Then(func(req request) (request, error) { return resolveSandbox(call.Principal, req).Get() }).
		Then(func(req request) (creation, error) { return d.plan(call, req).Get() }).
		Then(func(plan creation) (creation, error) { return d.write(call, plan).Get() }).
		MapErr(createRefused).
		Map(respondCreated).
		Map(func(out CreateResponse) httpapi.Response { return httpapi.JSON(http.StatusCreated, out) })
}

func (d Deps) parseRequest(call *auth.Call, body createBody) result.Result[request] {
	return parseCreate(body).
		Then(func(req request) (request, error) {
			return auth.Recipient(call.Principal, body.PublicKey).
				Map(func(to input.PublicKey) request { req.recipient = to; return req }).
				Get()
		})
}

func (d Deps) write(call *auth.Call, plan creation) result.Result[creation] {
	return result.Of(d.Store.CreateAgent(call.Request.Context, plan.agent)).
		Map(func(stored store.CreatedAgent) creation {
			plan.scopes = scope.Read(stored.Scopes)
			plan.sandbox = stored.SandboxID
			plan.appScopes = stored.AppScopes

			return plan
		})
}

// resolveScopes decides the scope lists of the new agent and its key from who
// is asking (docs/permissions_design.md).
func resolveScopes(who auth.Principal, req request) result.Result[request] {
	if who.Kind == auth.KindOAuthAccess {
		return resolveOAuthScopes(who, req)
	}

	if who.AgentID == "" {
		return result.Ok(userScopes(req))
	}

	if req.scopes != nil {
		return result.Fail[request](scopesInherited())
	}

	req.scopes = who.AgentScope

	if req.keyScopes == nil {
		req.keyScopes = who.Scope

		return result.Ok(req)
	}

	if !who.MayIssue(req.keyScopes) {
		return result.Fail[request](keyScopesExceeded())
	}

	return result.Ok(req)
}

// resolveOAuthScopes bounds a create through an OAuth token by the intersection
// of the token's list and its agent's (docs/permissions_design.md).
func resolveOAuthScopes(who auth.Principal, req request) result.Result[request] {
	if req.scopes == nil {
		req.scopes = who.Common()
	}

	if req.keyScopes == nil {
		req.keyScopes = who.Common()
	}

	if !who.MayIssueWithAgent(req.scopes) || !who.MayIssueWithAgent(req.keyScopes) {
		return result.Fail[request](oauthScopesExceeded())
	}

	return result.Ok(req)
}

func oauthScopesExceeded() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeOAuthScopesExceeded,
		"the new agent and its key may only hold scopes both the access token and its agent hold")
}

func scopesInherited() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeScopesInherited,
		"an agent creates agents with its own scopes and may not choose them")
}

func keyScopesExceeded() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeKeyScopesExceeded,
		"the new key may only hold scopes the creating key holds")
}

// resolveSandbox decides the sandbox of the new agent from who is asking
// (docs/agents_design.md).
func resolveSandbox(who auth.Principal, req request) result.Result[request] {
	if who.Kind == auth.KindOAuthAccess {
		if req.sandbox.String() == "" {
			return result.Fail[request](oauthNeedsSandbox())
		}

		return result.Ok(req)
	}

	if who.AgentID == "" {
		return result.Ok(req)
	}

	if named := req.sandbox.String(); named != "" && named != who.SandboxID {
		return result.Fail[request](sandboxInherited())
	}

	return result.Ok(req)
}

func oauthNeedsSandbox() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeOAuthNeedsSandbox,
		"an OAuth access token creates agents only inside a sandbox, which the request must name")
}

func sandboxInherited() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeSandboxInherited,
		"an agent creates agents in its own sandbox and may not choose another")
}

func userScopes(req request) request {
	if req.scopes == nil {
		req.scopes = DefaultScopes()
	}

	if req.keyScopes == nil {
		req.keyScopes = DefaultScopes()
	}

	return req
}

// createRefused maps the store's refusals of a create to the client's answer.
// The app-scope and sandbox cases are judged before the conflict because the
// store's errors for them also wrap it.
func createRefused(err error) error {
	switch {
	case errors.Is(err, store.ErrAppScopesExceeded):
		return appScopesExceeded(err)
	case errors.Is(err, store.ErrSandboxUnavailable):
		return noSuchSandbox(err)
	case errors.Is(err, store.ErrConflict):
		return atLimit(err)
	default:
		return err
	}
}

func appScopesExceeded(cause error) *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeAppScopesExceeded,
		"the new agent may only hold app scopes the creating agent holds").WithCause(cause)
}

func noSuchSandbox(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodeSandboxNotFound, "no such sandbox").WithCause(cause)
}

func atLimit(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeLimit,
		fmt.Sprintf("an account may have at most %d active agents", MaxAgentsPerUser)).WithCause(cause)
}

func (d Deps) plan(call *auth.Call, req request) result.Result[creation] {
	now := d.Now()
	id := d.NewID()
	owner := call.Principal.UserID

	issued, err := d.IssueAPIKey(d.Entropy, d.NewID, now, auth.AgentKeyLifetime)
	if err != nil {
		return result.Fail[creation](apierr.Wrap(err, apierr.Internal, CodeKeyFailed, "internal error"))
	}

	// Sealing is the last thing that can fail, so it stays before the write.
	sealed, err := auth.SealTo(d.Seal, req.recipient, issued.Token).Get()
	if err != nil {
		return result.Fail[creation](err)
	}

	token := issued.Token
	if sealed != "" {
		token = ""
	}

	return result.Ok(creation{
		agent: store.NewAgent{
			ID: id, Owner: owner, Name: req.name, Scopes: req.scopes.JSON(), KeyScope: req.keyScopes.JSON(),
			Labels: req.labels, Profile: req.profile, CreatedBy: creator(call.Principal), Sandbox: req.sandbox,
			AppScopes: req.appScopes.AppScopes(), AppScopesBoundBy: call.Principal.AgentID,
			MaxActive: MaxAgentsPerUser,
			KeyID:     issued.ID, KeyHash: issued.Hash, KeyExpiresAt: issued.ExpiresAt, CreatedAt: now,
			Audit: call.AuditOf(store.EventAgentCreate, d.NewID(), now, id),
		},
		token:     token,
		sealed:    sealed,
		keyScopes: req.keyScopes,
	})
}

// creator is the agent whose row the write copies the new agent's scopes and
// sandbox from, or "" when the request's own are used (always, for an OAuth
// token).
func creator(who auth.Principal) string {
	if who.Kind == auth.KindOAuthAccess {
		return ""
	}

	return who.AgentID
}

func respondCreated(plan creation) CreateResponse {
	agent := plan.agent

	var sandbox *string
	if plan.sandbox != "" {
		sandbox = &plan.sandbox
	}

	return CreateResponse{
		Agent: Agent{
			ID: agent.ID, Name: agent.Name.String(), Scopes: plan.scopes.Claim(), AppScopes: plan.appScopes.Claim(),
			Status: StatusActive, RevokedAt: nil, CreatedAt: agent.CreatedAt.Unix(), Labels: sortedLabels(agent.Labels),
			SandboxID: sandbox, Profile: json.RawMessage(agent.Profile.JSON()),
		},
		Key: Key{
			ID: agent.KeyID, Token: plan.token, Sealed: plan.sealed, Scopes: plan.keyScopes.Claim(),
			ExpiresAt: agent.KeyExpiresAt.Unix(),
		},
	}
}

func sortedLabels(set input.LabelSet) []string {
	labels := set.Labels()
	text := make([]string, len(labels))

	for i, label := range labels {
		text[i] = label.String()
	}

	slices.Sort(text)

	return text
}

// patchBody is the body of PATCH /api/agent/{id}. At least one member is
// required. Profile is a JSON merge patch (a nil value removes the member);
// labels are added and removed, never replaced, so concurrent edits cannot undo
// each other. The arrays carry maxitems tags like createBody's.
type patchBody struct {
	Name         *string            `json:"name"`
	Profile      map[string]*string `json:"profile"`
	AppScopes    *[]string          `json:"appScopes"    maxitems:"16"`
	AddLabels    *[]string          `json:"addLabels"    maxitems:"20"`
	RemoveLabels *[]string          `json:"removeLabels" maxitems:"20"`
}

// change is a parsed PATCH: what to write.
type change struct {
	name      *input.AgentName
	profile   *input.AgentProfilePatch
	appScopes *audience.AppScopes
	labels    input.LabelPatch
}

func (d Deps) patch(call *auth.Call) result.Result[httpapi.Response] {
	return httpapi.Decode[patchBody](call.Request).
		Then(parsePatch).
		Then(func(c change) (store.Agent, error) {
			return d.Store.PatchAgent(call.Request.Context, call.Principal.UserID, call.ID(), store.AgentPatch{
				Name: c.name, Profile: c.profile, AppScopes: c.appScopes, Labels: c.labels, MaxLabels: input.MaxLabelsPerAgent,
			})
		}).
		MapErr(patchFailed).
		Check(func(agent store.Agent) error {
			if agent.RevokedAt != nil {
				return apierr.New(apierr.Conflict, CodeRevoked, "the agent is revoked and cannot be changed")
			}

			return nil
		}).
		Map(func(stored store.Agent) Agent { return d.present(call.Request, stored) }).
		Map(func(out Agent) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func parsePatch(body patchBody) (change, error) {
	//nolint:wrapcheck // every error in the chain is already the classified client error
	return parsePatchName(body, change{}).
		Then(func(c change) (change, error) { return parsePatchProfile(body, c).Get() }).
		Then(func(c change) (change, error) { return parsePatchAppScopes(body, c).Get() }).
		Then(func(c change) (change, error) {
			return result.Of(input.ParseLabelPatch(deref(body.AddLabels), deref(body.RemoveLabels))).
				Map(func(labels input.LabelPatch) change { c.labels = labels; return c }).
				Get()
		}).
		Check(func(c change) error {
			if c.name == nil && c.profile == nil && c.appScopes == nil && c.labels.Empty() {
				return nothingToChange()
			}

			return nil
		}).
		Get()
}

func parsePatchName(body patchBody, c change) result.Result[change] {
	if body.Name == nil {
		return result.Ok(c)
	}

	return result.Of(input.ParseAgentName(*body.Name)).
		Map(func(parsed input.AgentName) change { c.name = &parsed; return c })
}

func parsePatchProfile(body patchBody, c change) result.Result[change] {
	if body.Profile == nil {
		return result.Ok(c)
	}

	return result.Of(input.ParseAgentProfilePatch(body.Profile)).
		Map(func(parsed input.AgentProfilePatch) change { c.profile = &parsed; return c })
}

func parsePatchAppScopes(body patchBody, c change) result.Result[change] {
	if body.AppScopes == nil {
		return result.Ok(c)
	}

	return result.Of(input.ParseAppScopeList(*body.AppScopes)).
		Map(func(parsed input.AppScopeList) change {
			list := parsed.AppScopes()
			c.appScopes = &list

			return c
		})
}

func nothingToChange() *apierr.Error {
	return apierr.New(apierr.BadRequest, CodeNothingToChange,
		"a name, a profile, appScopes, labels to add or labels to remove is required")
}

func deref(list *[]string) []string {
	if list == nil {
		return nil
	}

	return *list
}

func patchFailed(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return noSuchAgent(err)
	case errors.Is(err, store.ErrConflict):
		return labelLimit(err)
	default:
		return err
	}
}

func labelLimit(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeLabelLimit,
		fmt.Sprintf("an agent may have at most %d labels", input.MaxLabelsPerAgent)).WithCause(cause)
}

func (d Deps) revoke(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()
	event := call.AuditOf(store.EventAgentRevoke, d.NewID(), now, call.ID().String())

	return result.Of(d.Store.RevokeAgent(call.Request.Context, call.Principal.UserID, call.ID(), now, event)).
		MapErr(notFound).
		Map(func(stored store.Agent) Agent { return d.present(call.Request, stored) }).
		Map(func(out Agent) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}
