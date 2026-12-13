package agents

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Error codes of the agent routes. They are stable: clients may match on them.
const (
	CodeNotFound = "agent_not_found"

	CodeLimit = "agent_limit_reached"

	CodeKeyFailed = "agent_key_failed"

	CodeNothingToChange = "missing_agent_change"

	CodeRevoked = "agent_revoked"

	CodeScopesInherited = "agent_scopes_inherited"

	CodeKeyScopesExceeded = "key_scopes_exceeded"

	CodeSandboxNotFound = "sandbox_not_found"

	CodeSandboxInherited = "agent_sandbox_inherited"

	CodeOAuthNeedsSandbox = "oauth_requires_sandbox"

	CodeOAuthScopesExceeded = "oauth_scopes_exceeded"

	CodeAppScopesExceeded = "app_scopes_exceeded"

	CodeAppScopesWidened = "app_scopes_widened"

	CodeLabelLimit = "agent_label_limit_reached"
)

const (
	collectionPath = "/api/agent"
	itemPath       = "/api/agent/{id}"
	picturePath    = "/api/agent/{id}/picture"
)

// MaxBody is the largest JSON request body any agent route reads, in bytes.
const MaxBody = 8 << 10

// Routes returns the agent routes; see docs/agents_design.md. Creating, changing and revoking an agent each need
// the owner's approval of the exact request, so an agent exists, is widened or ends only with the person present,
// whoever asks, an agent included (docs/approval_design.md). It panics when a dependency is nil.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "NewID": deps.NewID == nil, "Entropy": deps.Entropy == nil,
		"IssueAPIKey": deps.IssueAPIKey == nil,
		"Seal":        deps.Seal == nil, "Log": deps.Log == nil,
		"Blobs": deps.Blobs == nil, "Images": deps.Images == nil,
	} {
		if missing {
			panic("agents: Deps." + name + " is required")
		}
	}

	return []auth.Route{
		declare(http.MethodGet, collectionPath, auth.Needs(scope.AgentRead).InSandbox().FromOAuth(), deps.list),
		gated(http.MethodPost, collectionPath, auth.Needs(scope.AgentCreate).InSandbox().FromOAuth(),
			auth.WithApproval(auth.LevelUser(), deps.parseCreateRequest, refuseAgent, deps.create)),
		declare(http.MethodGet, itemPath, auth.Needs(scope.AgentRead).InSandbox().FromOAuth(), deps.get),
		gated(http.MethodPatch, itemPath, auth.Needs(scope.AgentUpdate).FromOAuth(),
			auth.WithApproval(auth.LevelUser(), parsePatchRequest, refuseAgent, deps.patch)),
		{
			Method: http.MethodPut, Path: picturePath, MaxBody: media.MaxUploadBytes, Media: httpapi.MediaImage,
			Credential: auth.Authenticated, Access: auth.Needs(scope.AgentUpdate).FromOAuth(),
			Approved: auth.WithApproval(auth.LevelUser(), parseUploadRequest, refuseAgent, deps.putPicture),
		},
		gated(http.MethodDelete, picturePath, auth.Needs(scope.AgentUpdate).FromOAuth(),
			auth.WithApproval(auth.LevelUser(), parseClearPictureRequest, refuseAgent, deps.deletePicture)),
		gated(http.MethodDelete, itemPath, auth.Needs(scope.AgentRevoke).FromOAuth(),
			auth.WithApproval(auth.LevelUser(), parseRevokeRequest, refuseAgent, deps.revoke)),
	}
}

// refuseAgent is the answer to an owner who may not ask for an approval over an agent: the route's own 404, which is
// the same whether the agent is another's or unknown.
func refuseAgent(err error) error { return noSuchAgent(err) }

func gated(method, path string, access auth.Access, approved *auth.Gate) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: MaxBody, Credential: auth.Authenticated, Access: access, Approved: approved,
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
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return parsePage(call.Request.Query).
			Then(func(p page) (store.AgentPage, error) {
				return d.Store.ListAgents(call.Request.Context, reach(call.Principal), p.cursor, p.limit, p.filter)
			}).
			Map(func(stored store.AgentPage) ListResponse {
				out := ListResponse{Agents: make([]Agent, 0, len(stored.Agents)), Next: stored.Next}

				for _, agent := range stored.Agents {
					out.Agents = append(out.Agents, d.present(cfg.API.String, agent))
				}

				return out
			}).
			Map(func(out ListResponse) httpapi.Response { return httpapi.JSON(http.StatusOK, out) }).
			Get()
	})
}

func (d Deps) get(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return result.Of(d.Store.GetAgent(call.Request.Context, reach(call.Principal), call.ID())).
			MapErr(notFound).
			Map(func(stored store.Agent) Agent { return d.present(cfg.API.String, stored) }).
			Map(func(out Agent) httpapi.Response { return httpapi.JSON(http.StatusOK, out) }).
			Get()
	})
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

	Picture *string `json:"picture"`

	SandboxID *string `json:"sandboxId"`

	// PublicKey is what the first key's token is sealed to (input.PublicKey).
	PublicKey *string `json:"publicKey"`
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
	name    input.AgentName
	labels  input.LabelSet
	picture input.Picture
	// askedScopes and askedKeyScopes are what the body named, nil when absent; scopes and keyScopes are the bounded
	// lists resolveScopes decides, the only ones written.
	askedScopes    *scope.List
	askedKeyScopes *scope.List
	scopes         scope.Issued
	keyScopes      scope.Issued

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
			return result.Of(input.ParseOptionalPicture(body.Picture)).
				Map(func(picture input.Picture) request { req.picture = picture; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return parseOptionalScopes(body.Scopes).
				Map(func(scopes *scope.List) request { req.askedScopes = scopes; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return parseOptionalScopes(body.KeyScopes).
				Map(func(scopes *scope.List) request { req.askedKeyScopes = scopes; return req }).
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

// parseOptionalScopes returns nil for an absent list and a pointer to a non-nil list for a
// present one, even if empty.
func parseOptionalScopes(raw *[]string) result.Result[*scope.List] {
	if raw == nil {
		return result.Ok[*scope.List](nil)
	}

	return result.Of(input.ParseScopeList(*raw)).
		Map(func(parsed input.ScopeList) *scope.List { list := parsed.List(); return &list })
}

// creation is a planned create. scopes, sandbox and appScopes are set from the
// write's result, because an agent's create copies them from its creator's row
// in the write.
type creation struct {
	agent  store.NewAgent
	token  string
	sealed string
	// keyScopes is what the response reports for the key.
	keyScopes scope.Issued
	// scopes, sandbox and appScopes are set from the write's own result.
	scopes scope.List
	// sandbox is "" for none.
	sandbox string
	// appScopes is the app scope list the write stored.
	appScopes audience.AppScopes
}

// createSubject is what an approval of creating an agent covers: everything that sets what the new agent and its key
// may do and where they live, as they are after the request is resolved against who asked, so an approval cannot be
// spent on an agent that can do more. The token is sealed to the key named, or returned in the clear.
type createSubject struct {
	Action    string   `json:"action"`
	Name      string   `json:"name"`
	Labels    []string `json:"labels"`
	Scopes    []string `json:"scopes"`
	KeyScopes []string `json:"keyScopes"`
	AppScopes []string `json:"appScopes"`
	Sandbox   string   `json:"sandbox,omitempty"`
	Picture   string   `json:"picture"`
	// SealedTo is the key the agent's token is sealed to, so an approval cannot send it to another.
	SealedTo string `json:"sealedTo,omitempty"`
}

// parseCreateRequest is the create route's parse: the body into a request resolved against who asked, which is what
// the approval covers.
func (d Deps) parseCreateRequest(call *auth.Call) (request, auth.Asked, error) {
	req, err := httpapi.Decode[createBody](call.Request).
		Then(func(body createBody) (request, error) { return d.parseRequest(call, body).Get() }).
		Then(func(req request) (request, error) { return resolveScopes(call.Principal, req).Get() }).
		Then(func(req request) (request, error) { return resolveSandbox(call.Principal, req).Get() }).
		Get()
	if err != nil {
		return request{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	subject := createSubject{
		Action: "create an agent and its API key", Name: req.name.String(), Labels: sortedLabels(req.labels),
		Scopes: req.scopes.Claim(), KeyScopes: req.keyScopes.Claim(), AppScopes: req.appScopes.AppScopes().Claim(),
		Sandbox: req.sandbox.String(), Picture: req.picture.String(), SealedTo: req.recipient.String(),
	}

	return req, auth.Asked{Subject: subject, Target: auth.NoTarget()}, nil
}

func (d Deps) create(call *auth.Call, req request) result.Result[httpapi.Response] {
	return d.plan(call, req).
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
// is asking (docs/permissions_design.md). Every list leaves here as a scope.Issued, the
// only form the store accepts, so none is written without a bound.
func resolveScopes(who auth.Principal, req request) result.Result[request] {
	if who.Kind != auth.KindOAuthAccess && who.AgentID != "" {
		return resolveDelegated(who, req)
	}

	return who.Issue(auth.UserChooses, req.askedScopes, DefaultScopes()).
		MapErr(exceededAsOAuth).
		Then(func(issued scope.Issued) (request, error) {
			req.scopes = issued

			return who.Issue(auth.UserChooses, req.askedKeyScopes, DefaultScopes()).
				MapErr(exceededAsOAuth).
				Map(func(key scope.Issued) request { req.keyScopes = key; return req }).
				Get()
		})
}

// resolveDelegated is a create by an agent's own key: the new agent is a copy of the creating agent, set in the write,
// so the request may not choose its list, and the new key is bounded by the creating key's list.
func resolveDelegated(who auth.Principal, req request) result.Result[request] {
	if req.askedScopes != nil {
		return result.Fail[request](scopesInherited())
	}

	req.scopes = scope.Unbounded(who.AgentScope)

	return who.IssueKeyOnly(req.askedKeyScopes).
		MapErr(func(error) error { return keyScopesExceeded() }).
		Map(func(key scope.Issued) request { req.keyScopes = key; return req })
}

// exceededAsOAuth is the answer to Issue on this path, whose only refusal is a list beyond the bound, and which only
// an OAuth access token can meet: a user chooses freely and an agent's key is handled by resolveDelegated.
func exceededAsOAuth(error) error { return oauthScopesExceeded() }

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
			ID: id, Owner: owner, Name: req.name, Scopes: req.scopes, KeyScope: req.keyScopes,
			Labels: req.labels, Picture: req.picture, CreatedBy: creator(call.Principal), Sandbox: req.sandbox,
			AppScopes: req.appScopes.AppScopes(), AppScopesBoundBy: call.Principal.AgentID,
			MaxActive: MaxAgentsPerUser,
			KeyID:     issued.ID, KeyHash: issued.Hash, KeyExpiresAt: issued.ExpiresAt, CreatedAt: now,
			Audit: call.Audit(store.EventAgentCreate).Target(id),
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
			SandboxID: sandbox, Picture: agent.Picture.String(),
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
// required. A null picture clears it; labels are added and removed, never
// replaced, so concurrent edits cannot undo each other. The arrays carry maxitems tags like createBody's.
type patchBody struct {
	Name         *string                  `json:"name"`
	Picture      httpapi.Nullable[string] `json:"picture"`
	AppScopes    *[]string                `json:"appScopes"    maxitems:"16"`
	AddLabels    *[]string                `json:"addLabels"    maxitems:"20"`
	RemoveLabels *[]string                `json:"removeLabels" maxitems:"20"`
}

// change is a parsed PATCH: what to write.
type change struct {
	name      *input.AgentName
	picture   input.PicturePatch
	appScopes *audience.AppScopes
	labels    input.LabelPatch
}

// patchSubject is what an approval of changing an agent covers: each thing the request changes and to what, so an
// approval to rename an agent is not one to give it other app scopes. A part the request leaves alone is absent.
type patchSubject struct {
	Action       string    `json:"action"`
	Agent        string    `json:"agent"`
	Name         *string   `json:"name,omitempty"`
	Picture      *string   `json:"picture,omitempty"`
	AppScopes    *[]string `json:"appScopes,omitempty"`
	AddLabels    []string  `json:"addLabels,omitempty"`
	RemoveLabels []string  `json:"removeLabels,omitempty"`
}

func labelTexts(labels []input.Label) []string {
	text := make([]string, len(labels))
	for i, label := range labels {
		text[i] = label.String()
	}

	slices.Sort(text)

	return text
}

// parsePatchRequest is the change route's parse: the agent is named by the id the boundary parsed, and what to
// change by the body, which is what the approval covers.
func parsePatchRequest(call *auth.Call) (change, auth.Asked, error) {
	id := call.ID()

	c, err := httpapi.Decode[patchBody](call.Request).Then(parsePatch).Get()
	if err != nil {
		return change{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	subject := patchSubject{
		Action: "change an agent", Agent: id.String(), AddLabels: labelTexts(c.labels.Add()),
		RemoveLabels: labelTexts(c.labels.Remove()),
	}

	if c.name != nil {
		name := c.name.String()
		subject.Name = &name
	}

	if c.picture.State() != input.PatchAbsent {
		picture := c.picture.Value()
		subject.Picture = &picture
	}

	if c.appScopes != nil {
		appScopes := c.appScopes.Claim()
		subject.AppScopes = &appScopes
	}

	return c, auth.Asked{Subject: subject, Target: auth.AgentTarget(id)}, nil
}

func (d Deps) patch(call *auth.Call, c change) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		event := call.Audit(store.EventAgentUpdate).Target(call.ID().String())

		return result.Of(d.Store.PatchAgent(call.Request.Context, call.Principal.UserID, call.ID(), store.AgentPatch{
			Name: c.name, Picture: c.picture, AppScopes: c.appScopes, Labels: c.labels,
			MaxLabels: input.MaxLabelsPerAgent,
			// Only the person at a passkey session widens what an agent may do at the app. Everything else, an
			// agent's key and an OAuth token included, may take scopes away and never add: an approval confirms a
			// request, it is not a bound (docs/permissions_design.md).
			NarrowOnly: call.Principal.Kind != auth.KindSession,
		}, d.Now(), event)).
			MapErr(patchFailed).
			Check(notRevoked).
			Map(d.replaced(call, cfg)).
			Get()
	})
}

func parsePatch(body patchBody) (change, error) {
	//nolint:wrapcheck // every error in the chain is already the classified client error
	return parsePatchName(body, change{}).
		Then(func(c change) (change, error) {
			return result.Of(input.ParsePicturePatch(body.Picture.Present(), body.Picture.Value())).
				Map(func(parsed input.PicturePatch) change { c.picture = parsed; return c }).
				Get()
		}).
		Then(func(c change) (change, error) { return parsePatchAppScopes(body, c).Get() }).
		Then(func(c change) (change, error) {
			return result.Of(input.ParseLabelPatch(deref(body.AddLabels), deref(body.RemoveLabels))).
				Map(func(labels input.LabelPatch) change { c.labels = labels; return c }).
				Get()
		}).
		Check(func(c change) error {
			if c.name == nil && c.picture.State() == input.PatchAbsent && c.appScopes == nil && c.labels.Empty() {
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
		"a name, a picture, appScopes, labels to add or labels to remove is required")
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
	case errors.Is(err, store.ErrAppScopesExceeded):
		return appScopesWidened(err)
	case errors.Is(err, store.ErrConflict):
		return labelLimit(err)
	default:
		return err
	}
}

func appScopesWidened(cause error) *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeAppScopesWidened,
		"only a signed-in session may add app scopes to an agent: this credential may only take them away").
		WithCause(cause)
}

func labelLimit(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeLabelLimit,
		fmt.Sprintf("an agent may have at most %d labels", input.MaxLabelsPerAgent)).WithCause(cause)
}

// revokeSubject is what an approval of revoking an agent covers.
type revokeSubject struct {
	Action string `json:"action"`
	Agent  string `json:"agent"`
}

// parseRevokeRequest is the revoke route's parse: the agent is named by the id the boundary parsed.
func parseRevokeRequest(call *auth.Call) (input.ID, auth.Asked, error) {
	id := call.ID()

	return id, auth.Asked{
		Subject: revokeSubject{Action: "revoke an agent and its keys", Agent: id.String()}, Target: auth.AgentTarget(id),
	}, nil
}

// uploadSubject is what an approval of uploading an agent's picture covers: the digest of the image as sent, so an
// approval cannot be spent on another image.
type uploadSubject struct {
	Action      string `json:"action"`
	Agent       string `json:"agent"`
	ContentType string `json:"contentType"`
	SHA256      string `json:"sha256"`
}

// parseUploadRequest is the upload route's parse: the agent is named by the id the boundary parsed, and the image
// by the digest of its bytes, which the approval then covers.
func parseUploadRequest(call *auth.Call) ([]byte, auth.Asked, error) {
	id := call.ID()
	digest := sha256.Sum256(call.Request.Body)

	return call.Request.Body, auth.Asked{
		Subject: uploadSubject{
			Action: "set an agent's picture to an uploaded image", Agent: id.String(),
			ContentType: call.Request.ContentType, SHA256: hex.EncodeToString(digest[:]),
		},
		Target: auth.AgentTarget(id),
	}, nil
}

// clearPictureSubject is what an approval of clearing an agent's picture covers.
type clearPictureSubject struct {
	Action string `json:"action"`
	Agent  string `json:"agent"`
}

// parseClearPictureRequest is the clear route's parse: the agent is named by the id the boundary parsed.
func parseClearPictureRequest(call *auth.Call) (struct{}, auth.Asked, error) {
	id := call.ID()

	return struct{}{}, auth.Asked{
		Subject: clearPictureSubject{Action: "clear an agent's picture", Agent: id.String()},
		Target:  auth.AgentTarget(id),
	}, nil
}

func (d Deps) putPicture(call *auth.Call, image []byte) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		// The approval covers these bytes, so these are the ones processed.
		req := call.Request
		req.Body = image

		return media.Upload(d.pictures(), req, func(descriptor string) (store.PatchedAgent, error) {
			return d.setPicture(call, descriptor).
				MapErr(patchFailed).
				Check(notRevoked).
				Get()
		}).
			Map(d.replaced(call, cfg)).
			Get()
	})
}

func (d Deps) pictures() media.Pictures {
	return media.Pictures{Blobs: d.Blobs, Images: d.Images, Entropy: d.Entropy, Log: d.Log}
}

func (d Deps) deletePicture(call *auth.Call, _ struct{}) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return d.setPicture(call, "").
			MapErr(patchFailed).
			Check(notRevoked).
			Map(d.replaced(call, cfg)).
			Get()
	})
}

func (d Deps) setPicture(call *auth.Call, picture string) result.Result[store.PatchedAgent] {
	audit := call.Audit(store.EventAgentPictureUpdate).Target(call.ID().String())

	return result.Of(d.Store.SetAgentPicture(
		call.Request.Context, call.Principal.UserID, call.ID(), picture, d.Now(), audit,
	))
}

// notRevoked refuses a patch that came back for a revoked agent, which the
// store leaves unchanged.
func notRevoked(patched store.PatchedAgent) error {
	if patched.Agent.RevokedAt != nil {
		return revokedAgent()
	}

	return nil
}

func revokedAgent() *apierr.Error {
	return apierr.New(apierr.Conflict, CodeRevoked, "the agent is revoked and cannot be changed")
}

// replaced answers with the patched agent, after deleting the uploaded picture
// the patch replaced, if there was one.
func (d Deps) replaced(call *auth.Call, cfg config.Config) func(store.PatchedAgent) httpapi.Response {
	return func(patched store.PatchedAgent) httpapi.Response {
		d.pictures().Replaced(call.Request, patched.PreviousPicture, patched.Agent.Picture)

		return httpapi.JSON(http.StatusOK, d.present(cfg.API.String, patched.Agent))
	}
}

func (d Deps) revoke(call *auth.Call, id input.ID) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		now := d.Now()
		event := call.Audit(store.EventAgentRevoke).Target(id.String())

		return result.Of(d.Store.RevokeAgent(call.Request.Context, call.Principal.UserID, id, now, event)).
			MapErr(notFound).
			Map(func(stored store.Agent) Agent { return d.present(cfg.API.String, stored) }).
			Map(func(out Agent) httpapi.Response { return httpapi.JSON(http.StatusOK, out) }).
			Get()
	})
}
