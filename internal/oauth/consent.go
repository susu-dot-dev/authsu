package oauth

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// consentBody is the body of POST /api/oauth/consent.
type consentBody struct {
	// Request is the sealed pending request the UI was sent, unchanged.
	Request string `json:"request"`

	// Approve is the user's answer. It must be present: a body that does not say
	// is not an approval and not a refusal.
	Approve *bool `json:"approve"`

	// Agent is the agent that will hold the grant, which an approval must choose
	// and a refusal must not.
	Agent *agentChoice `json:"agent"`
}

// agentChoice is the agent an approval gives the grant to: exactly one of a
// new agent, which is created with the grant, and an existing one.
type agentChoice struct {
	New *newAgentBody `json:"new"`
	ID  *string       `json:"id"`
}

// newAgentBody is the agent to create with the grant, as the user chose it. Only
// the name is required: an absent profile is the empty one, and absent scopes
// are none, so what the agent may do is never more than the user named.
type newAgentBody struct {
	Name *string `json:"name"`

	// Profile is the agent's profile, with the members of input.AgentProfile.
	Profile *profileBody `json:"profile"`

	// Scopes is the agent's scope list. The array carries a maxitems tag, so the
	// decoder refuses an oversized one before it has allocated it;
	// input.ParseScopeList checks the bound again.
	Scopes *[]string `json:"scopes" maxitems:"32"`
}

// profileBody is the profile member of a new agent. A member that is present but
// null is absent.
type profileBody struct {
	Sprite *string `json:"sprite"`
}

// ConsentResponse is the body of POST /api/oauth/consent. The UI navigates the
// browser to Redirect, which is the client's redirect URI with the code (an
// approval) or with access_denied (a refusal), the client's state and the
// issuer. It is a body and not a 302 because the UI called this with a script,
// and a script cannot follow a redirect to another origin.
type ConsentResponse struct {
	Redirect string `json:"redirect"`
}

// answer is a consent body that has been parsed: a refusal, or an approval with
// the agent chosen.
type answer struct {
	approve bool

	// newAgent is the agent to create, or nil; agentID is the id of
	// the agent to attach to, or nil. An approval of a client that is not
	// trusted has exactly one of the two, a refusal neither, and neither does the
	// approval of the trusted client's request, whose grant the user holds.
	newAgent *chosenAgent
	agentID  *input.ID
}

// chosenAgent is a new agent as the user chose it, parsed.
type chosenAgent struct {
	name    input.AgentName
	profile input.AgentProfile
	scopes  scope.List
}

// errBadAnswer is why a consent body was refused, for the log.
var (
	errNoApprove       = errors.New("approve is missing")
	errNoAgentName     = errors.New("a new agent has no name")
	errRefusalAgent    = errors.New("a refusal names an agent")
	errNoAgentChoice   = errors.New("an approval names neither a new agent nor an existing one")
	errBothAgentChoice = errors.New("an approval names both a new agent and an existing one")
	errLoginAgent      = errors.New("the trusted client's approval names an agent")
)

// invalidConsent is the 400 for a body that is not an answer.
func invalidConsent(cause error) *apierr.Error {
	return apierr.New(apierr.BadRequest, CodeInvalidConsent,
		"the body must say approve, and an approval must choose one agent (a new one or an existing one), "+
			"except the trusted client's, which must choose none").
		WithCause(cause)
}

// parseAnswer parses what the user chose, before the pending request is read.
// The rules are strict, because this is what authorizes:
//
//   - approve must be present and a boolean (the decoder refuses another type
//     and an unknown member);
//   - a refusal must not name an agent, because there is nothing for an agent to
//     hold, and a client that sends one has misunderstood the call;
//   - an approval that names an agent must name exactly one of agent.new (a
//     object with a required name, and an optional profile and scopes) and agent.id
//     (an id), each parsed as its input type: a new agent's scopes are never
//     defaulted, so a new agent given none holds none. An
//     approval that names none is parsed as such, and is only acceptable for the
//     trusted client: which kind it is belongs to the pending request, so it
//     is decided by chooseAgent once the request is open.
func parseAnswer(body consentBody) result.Result[answer] {
	switch {
	case body.Approve == nil:
		return result.Fail[answer](invalidConsent(errNoApprove))
	case !*body.Approve && body.Agent != nil:
		return result.Fail[answer](invalidConsent(errRefusalAgent))
	case !*body.Approve:
		return result.Ok(answer{approve: false})
	case body.Agent == nil:
		return result.Ok(answer{approve: true})
	case body.Agent.New == nil && body.Agent.ID == nil:
		return result.Fail[answer](invalidConsent(errNoAgentChoice))
	case body.Agent.New != nil && body.Agent.ID != nil:
		return result.Fail[answer](invalidConsent(errBothAgentChoice))
	}

	return parseAgent(*body.Agent)
}

// chooseAgent holds an answer to what the opened request needs, which only the
// request can say. An approval of the trusted client's request has no agent to
// choose, so it must name none: the user holds the grant, and it cannot be
// attached to an agent. An approval of any other request must have chosen one. A
// refusal needs nothing. The request, never the body, says which kind it is.
func chooseAgent(chosen answer, userHeld bool) error {
	hasAgent := chosen.newAgent != nil || chosen.agentID != nil

	switch {
	case !chosen.approve:
		return nil
	case userHeld && hasAgent:
		return invalidConsent(errLoginAgent)
	case !userHeld && !hasAgent:
		return invalidConsent(errNoAgentChoice)
	default:
		return nil
	}
}

// parseAgent parses the one agent an approval chose.
func parseAgent(choice agentChoice) result.Result[answer] {
	if choice.New != nil {
		return parseNewAgent(*choice.New).
			Map(func(agent chosenAgent) answer { return answer{approve: true, newAgent: &agent} })
	}

	return result.Of(input.ParseID(*choice.ID)).
		Map(func(id input.ID) answer { return answer{approve: true, agentID: &id} })
}

// parseNewAgent parses the agent an approval creates. The name is required; an
// absent profile is the empty one and absent scopes are the empty list.
func parseNewAgent(body newAgentBody) result.Result[chosenAgent] {
	if body.Name == nil {
		return result.Fail[chosenAgent](invalidConsent(errNoAgentName))
	}

	return result.Of(input.ParseAgentName(*body.Name)).
		Map(func(name input.AgentName) chosenAgent { return chosenAgent{name: name} }).
		Then(func(agent chosenAgent) (chosenAgent, error) {
			profile, err := parseProfile(body.Profile)
			agent.profile = profile

			return agent, err
		}).
		Then(func(agent chosenAgent) (chosenAgent, error) {
			scopes, err := parseAgentScopes(body.Scopes)
			agent.scopes = scopes

			return agent, err
		})
}

// parseProfile parses a profile that may be absent, or have no sprite.
func parseProfile(body *profileBody) (input.AgentProfile, error) {
	var sprite *string
	if body != nil {
		sprite = body.Sprite
	}

	//nolint:wrapcheck // the parser's error is already the classified client error
	return input.ParseAgentProfile(sprite)
}

// parseAgentScopes parses scopes that may be absent, which are none: a new agent is
// never given a default list.
func parseAgentScopes(raw *[]string) (scope.List, error) {
	var names []string
	if raw != nil {
		names = *raw
	}

	parsed, err := input.ParseScopeList(names)

	return parsed.List(), err
}

// consent answers POST /api/oauth/consent: the user's answer to a pending
// request. The route needs a session, and refuses agents (and so API keys), so
// a person was present: an approval is a person delegating, and it is the
// authorization itself.
//
// The body is parsed first, and then the pending request is opened, so a
// malformed answer is refused before anything is read and a pending request
// that is forged, expired or of another purpose is refused before anything is
// written. Then:
//
//   - A refusal writes nothing and answers with the client's redirect URI and
//     access_denied.
//   - An approval issues the authorization code and writes the grant, and its
//     agent if the user chose to create one, as one batch
//     (store.CreateAgentGrant, or store.CreateUserGrant for the trusted client,
//     whose grant the user holds and which has no agent), in which the account,
//     the agent and the approving session are checked again. The grant records
//     the SHA-256 of the sealed value in a unique column, so the same approval
//     submitted twice (a double click, a replay) creates one grant and one
//     agent, and the second is CodeConsentReplayed.
//
// The answer is the URL for the UI to send the browser to (ConsentResponse).
func (d Deps) consent(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return httpapi.Decode[consentBody](call.Request).
		Then(func(body consentBody) (httpapi.Response, error) {
			return parseAnswer(body).
				Then(func(chosen answer) (httpapi.Response, error) {
					return d.respond(call, body.Request, chosen, now).Get()
				}).
				Get()
		})
}

// respond opens the pending request and answers it as chosen, after holding the
// choice to what the request needs (chooseAgent).
func (d Deps) respond(call *auth.Call, raw string, chosen answer, now time.Time) result.Result[httpapi.Response] {
	return result.Of(call.Config()).
		Then(func(cfg config.Config) (httpapi.Response, error) {
			return d.open(cfg, raw, now).
				Check(func(pending opened) error {
					return chooseAgent(chosen, pending.request.trustedClient(d.table(cfg)))
				}).
				Then(func(pending opened) (ConsentResponse, error) {
					return d.settle(call, cfg, pending, chosen, now).Get()
				}).
				Map(func(out ConsentResponse) httpapi.Response { return httpapi.JSON(http.StatusOK, out) }).
				Get()
		})
}

// settle is the answer to an opened request: the refusal, or the grant.
func (d Deps) settle(
	call *auth.Call, cfg config.Config, pending opened, chosen answer, now time.Time,
) result.Result[ConsentResponse] {
	if !chosen.approve {
		return result.Ok(ConsentResponse{Redirect: responseURL(cfg, pending.request, url.Values{
			paramError: {oauthAccessDenied}, "error_description": {describe(oauthAccessDenied)},
		})})
	}

	return d.grant(call, cfg, pending, chosen, now).
		Map(func(code string) ConsentResponse {
			return ConsentResponse{Redirect: responseURL(cfg, pending.request, url.Values{paramCode: {code}})}
		})
}

// responseURL is the redirect URI of an opened request with params and, as in
// every authorization response, the client's state and the issuer.
func responseURL(cfg config.Config, request pendingRequest, params url.Values) string {
	params.Set("iss", cfg.API.String)

	if request.state != nil {
		params.Set(paramState, request.state.String())
	}

	return withQuery(request.redirectURI.String(), params)
}

// grant issues the authorization code for an approved request and writes the
// grant that holds it, and returns the code, which is shown once and never
// stored: only its hash is. The ids come from NewID: the grant's is the code's
// secret id and stays the grant's for its life, and a new agent's is a second.
func (d Deps) grant(
	call *auth.Call, cfg config.Config, pending opened, chosen answer, now time.Time,
) result.Result[string] {
	return result.Of(auth.IssueGrantCode(d.Entropy, d.NewID, now)).
		MapErr(func(cause error) error {
			return apierr.New(apierr.Internal, CodeIssueFailed, "could not issue the authorization code").WithCause(cause)
		}).
		Then(func(code auth.Issued) (string, error) {
			return code.Token, d.create(call, cfg, pending, chosen, code, now)
		})
}

// create writes the grant of an approved request, as the kind it is: the user's
// (store.UserGrant) for the trusted client, or an agent's (store.AgentGrant) for
// every other. This is the one place the client decides anything: after the
// grant exists nothing branches on who the client was. The trusted client is
// decided by the table of the deployment (audience.Table.Trusted), and the
// write is given the list of trusted clients from code (audience.TrustedClients)
// to check again in the write itself.
func (d Deps) create(
	call *auth.Call, cfg config.Config, pending opened, chosen answer, code auth.Issued, now time.Time,
) error {
	ctx := call.Request.Context
	approved := d.approved(call, pending, code, now)

	switch {
	case pending.request.trustedClient(d.table(cfg)):
		return refused(d.Store.CreateUserGrant(ctx, store.UserGrant{
			GrantRequest: approved, Trusted: audience.TrustedClients(),
		}))
	case chosen.newAgent != nil:
		return refused(d.Store.CreateAgentGrant(ctx, store.AgentGrant{
			GrantRequest: approved, AgentID: d.NewID(),
			NewAgent: &store.GrantAgent{
				Name: chosen.newAgent.name, Scopes: agentList(chosen.newAgent.scopes, pending.request.scope),
				Profile: chosen.newAgent.profile, MaxActive: d.MaxAgents,
			},
		}))
	default:
		return refused(d.Store.CreateAgentGrant(ctx, store.AgentGrant{
			GrantRequest: approved, AgentID: chosen.agentID.String(),
			Approved: resourceNames(pending.request.scope),
		}))
	}
}

// resourceNames are the scopes of the resource's own that an approval gives the
// agent that holds its grant: the approved names that only the App resource
// defines (audience.Owner: pages:read, mcp:write, ...), in the order the request
// asked for them, each once (a request's scope has no repeat).
//
// This is the whole rule for what consent adds to an agent's list:
//
//   - A scope that is not authsu's own may be added by consent. The agent's list
//     is the primary permission set at every resource, and a grant only narrows
//     it (Deps.effectiveScope), so an agent that holds a grant approved at
//     mcp:read must hold mcp:read or introspection would erase the approval the
//     first time it ran. Such a name grants nothing at authsu's own API: the list
//     is expanded there (scope.List.Expand), which knows only authsu's names and
//     bundles and ignores these (TestAppNamesInAnAgentListGrantNothingAtAuthsu).
//   - A scope that is authsu's own is NEVER added by consent. An authsu-resource
//     grant to an agent is bounded by the list the user chose for the agent
//     (agent.new.scopes, or the list of the agent they attached), so approving
//     agent:read at the Auth resource gives an agent that was not given it
//     nothing. The grant says what the client may ask for; the agent says what
//     the user lets this software do.
//   - profile and email are never added either. They are OpenID Connect's: they
//     choose which claims the ID token and UserInfo carry about the person and
//     authorize nothing at either resource, so no agent list needs to hold them,
//     and a list that did would only be a second place to say what the grant
//     already says. Introspection therefore does not ask the agent for them
//     (effectiveScope), only the resource.
//
// The names come from the opened request, parsed and sealed by this server, and
// never from the body, so a client cannot choose them. A request for the Auth
// resource approves no name that is only the App's (the parser refuses it), so
// its result is empty.
func resourceNames(approved input.OAuthScopes) scope.List {
	names := scope.List{}

	for _, name := range approved.Resource() {
		if owner, owned := audience.Owner(scope.Scope(name)); owned && owner == audience.KindApp {
			names = append(names, name)
		}
	}

	return names
}

// agentList is the scope list of the agent a consent creates: the authsu scopes
// and bundles the user chose for it, then the names of the App resource's own
// scopes the user approved in this request (resourceNames), each once. A name
// the user chose is always authsu's (input.ParseScopeList refuses any other), so
// the two parts are disjoint and the union is a concatenation; the dedupe is
// what makes that a property of this function and not of its caller.
//
// The result is at most the 28 authsu names and bundles there are (the parser
// admits at most 32, and no repeat) and the 5 names of the App resource, which is
// 491 bytes of JSON at most, far inside the 1024 the column holds
// (TestAgentListFitsItsColumn).
func agentList(chosen scope.List, approved input.OAuthScopes) scope.List {
	list := slices.Clone(chosen)

	for _, name := range resourceNames(approved) {
		if !slices.Contains(list, name) {
			list = append(list, name)
		}
	}

	return list
}

// approved is what an approved request records however the grant is held: what
// the user approved, taken from the opened request and never from the body; who
// approved, from the authenticated session; and the code's hash.
//
// The code-stage secret is kept for PendingLifetime from now and not for the
// code's own minute (auth.CodeLifetime, which the exchange write enforces from
// the secret's creation time). The grant's granted_from is the single-use guard
// of the sealed request, which stays valid for up to PendingLifetime after it was
// sealed, which is before now: a row removed sooner would let a replay of the
// request create a second grant and agent.
func (d Deps) approved(call *auth.Call, pending opened, code auth.Issued, now time.Time) store.GrantRequest {
	request := pending.request

	return store.GrantRequest{
		ID: code.ID, Owner: call.Principal.UserID,
		ClientID: request.clientID, ClientName: request.clientName.String(), RedirectURI: request.redirectURI,
		Resource: request.resource, Scope: request.scope, CodeChallenge: request.challenge, Nonce: request.nonce,
		SessionID: call.Principal.SecretID, GrantedFrom: hashOf(pending.sealed),
		CodeHash: code.Hash, RetainUntil: now.Add(PendingLifetime), CreatedAt: now,
	}
}

// refused maps the refusals of store.CreateAgentGrant and store.CreateUserGrant to the client's answers; any
// other failure is returned as it is. The agent is not found alike whether it
// does not exist, is another user's, is revoked or is an agent of a sandbox (a
// grant is held by an outside service, and such an agent is confined to its
// sandbox), because the write cannot tell them apart and a request must not
// probe another user's agents. An account or a
// session that ended after the request was authenticated is what any request
// without a session is told, a 401.
func refused(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrGrantReplayed):
		return replayed(err)
	case errors.Is(err, store.ErrAgentLimit):
		return atAgentLimit(err)
	case errors.Is(err, store.ErrAgentUnavailable):
		return noSuchAgent(err)
	case errors.Is(err, store.ErrAgentListTooLong):
		return agentListTooLong(err)
	case errors.Is(err, store.ErrUserInactive), errors.Is(err, store.ErrSessionInactive):
		//nolint:wrapcheck // auth classifies it: it is the 401 every request without a session gets
		return auth.Unauthenticated(err)
	case errors.Is(err, store.ErrClientNotTrusted), errors.Is(err, store.ErrConflict):
		return unrecorded(err)
	default:
		return err
	}
}

// replayed is the client's 409 for an approval that was already used.
func replayed(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeConsentReplayed, "this request was already approved").WithCause(cause)
}

// atAgentLimit is the client's 409 for a user who has the most agents they may.
func atAgentLimit(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeAgentLimit, "the account has the most active agents it may have").
		WithCause(cause)
}

// agentListTooLong is the client's 409 for an approval that would add more names to
// an existing agent's scope list than the list may hold. The user can choose
// another agent, or a new one.
func agentListTooLong(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeAgentListTooLong, "the agent's scope list cannot hold the approved scopes").
		WithCause(cause)
}

// noSuchAgent is the client's 404 for an agent the user does not have.
func noSuchAgent(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodeAgentNotFound, "no such agent").WithCause(cause)
}

// unrecorded is the 500 for a refusal the write cannot name.
func unrecorded(cause error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeConsentFailed, "could not record the approval").WithCause(cause)
}
