package oauth

import (
	"errors"
	"net/http"
	"net/url"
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

type consentBody struct {
	// Request is the sealed pending request, unchanged.
	Request string `json:"request"`

	// Approve must be present: a body that does not say is neither answer.
	Approve *bool `json:"approve"`

	// Agent must be chosen by an approval and not by a refusal.
	Agent *agentChoice `json:"agent"`
}

// agentChoice is exactly one of a new agent and an existing one. AppScopes is
// declared only so that it is refused with its own code (errAppScopesOutsideNew)
// rather than as an unknown member.
type agentChoice struct {
	New       *newAgentBody `json:"new"`
	ID        *string       `json:"id"`
	AppScopes *[]string     `json:"appScopes"`
}

// newAgentBody is the agent to create with the grant. Only the name is required;
// absent scopes are the default agent list, absent app scopes are empty.
type newAgentBody struct {
	Name *string `json:"name"`

	Profile *profileBody `json:"profile"`

	// The maxitems tags make the decoder refuse an oversized array before
	// allocating it; the parsers check the bound again.
	Scopes *[]string `json:"scopes" maxitems:"32"`

	// AppScopes is apart from Scopes and not bounded by what the grant asks for.
	AppScopes *[]string `json:"appScopes" maxitems:"16"`
}

type profileBody struct {
	Sprite *string `json:"sprite"`
}

// ConsentResponse carries where the UI sends the browser: the client's redirect
// URI with the code or access_denied. It is a body and not a 302 because a script
// cannot follow a redirect to another origin.
type ConsentResponse struct {
	Redirect string `json:"redirect"`
}

// answer is a parsed consent body. An approval of an untrusted client has exactly
// one of newAgent and agentID; a refusal, and the trusted client's approval, none.
type answer struct {
	approve bool

	newAgent *chosenAgent
	agentID  *input.ID
}

type chosenAgent struct {
	name      input.AgentName
	profile   input.AgentProfile
	scopes    scope.List
	appScopes input.AppScopeList
}

// Why a consent body was refused, for the log.
var (
	errNoApprove       = errors.New("approve is missing")
	errNoAgentName     = errors.New("a new agent has no name")
	errRefusalAgent    = errors.New("a refusal names an agent")
	errNoAgentChoice   = errors.New("an approval names neither a new agent nor an existing one")
	errBothAgentChoice = errors.New("an approval names both a new agent and an existing one")
	errLoginAgent      = errors.New("the trusted client's approval names an agent")

	errAppScopesOutsideNew = errors.New("appScopes is only a member of agent.new")
)

func invalidConsent(cause error) *apierr.Error {
	return apierr.New(apierr.BadRequest, CodeInvalidConsent,
		"the body must say approve, and an approval must choose one agent (a new one or an existing one), "+
			"except the trusted client's, which must choose none").
		WithCause(cause)
}

// parseAnswer parses what the user chose, before the pending request is read. An
// approval that names no agent is acceptable only for the trusted client, which
// chooseAgent decides once the request is open.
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
	}

	return result.Ok(*body.Agent).
		Check(agentChoiceIsOne).
		Then(func(choice agentChoice) (answer, error) { return parseAgent(choice).Get() })
}

func agentChoiceIsOne(choice agentChoice) error {
	switch {
	case choice.AppScopes != nil:
		return invalidConsent(errAppScopesOutsideNew)
	case choice.New == nil && choice.ID == nil:
		return invalidConsent(errNoAgentChoice)
	case choice.New != nil && choice.ID != nil:
		return invalidConsent(errBothAgentChoice)
	default:
		return nil
	}
}

// chooseAgent holds an answer to what the opened request needs: the trusted
// client's approval must name no agent, any other must name one. The request,
// never the body, says which kind it is.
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

func parseAgent(choice agentChoice) result.Result[answer] {
	if choice.New != nil {
		return parseNewAgent(*choice.New).
			Map(func(agent chosenAgent) answer { return answer{approve: true, newAgent: &agent} })
	}

	return result.Of(input.ParseID(*choice.ID)).
		Map(func(id input.ID) answer { return answer{approve: true, agentID: &id} })
}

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
		}).
		Then(func(agent chosenAgent) (chosenAgent, error) {
			return result.Of(input.ParseAppScopeList(deref(body.AppScopes))).
				Map(func(list input.AppScopeList) chosenAgent { agent.appScopes = list; return agent }).
				Get()
		})
}

func deref(list *[]string) []string {
	if list == nil {
		return nil
	}

	return *list
}

func parseProfile(body *profileBody) (input.AgentProfile, error) {
	var sprite *string
	if body != nil {
		sprite = body.Sprite
	}

	//nolint:wrapcheck // the parser's error is already the classified client error
	return input.ParseAgentProfile(sprite)
}

// parseAgentScopes defaults absent scopes; an explicit [] is an agent with none.
func parseAgentScopes(raw *[]string) (scope.List, error) {
	if raw == nil {
		return scope.DefaultAgentList(), nil
	}

	parsed, err := input.ParseScopeList(*raw)

	return parsed.List(), err
}

// consent answers POST /api/oauth/consent. The body is parsed and the pending
// request opened before anything is written. A refusal writes nothing; an
// approval writes the grant (and a new agent) as one batch.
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

func responseURL(cfg config.Config, request pendingRequest, params url.Values) string {
	params.Set("iss", cfg.API.String)

	if request.state != nil {
		params.Set(paramState, request.state.String())
	}

	return withQuery(request.redirectURI.String(), params)
}

// grant issues the authorization code for an approved request, writes the grant,
// and returns the code, which is never stored, only its hash.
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

// create writes the grant as the user's (trusted client) or an agent's. The write
// is also given audience.TrustedClients to check again itself. An existing agent
// is attached as it is; consent never edits an agent's lists.
func (d Deps) create(
	call *auth.Call, cfg config.Config, pending opened, chosen answer, code auth.Issued, now time.Time,
) error {
	ctx := call.Request.Context
	approved := d.approved(call, pending, code, now)

	switch {
	case pending.request.trustedClient(d.table(cfg)):
		approved.Audit = d.grantEvent(call, code, now)

		return refused(d.Store.CreateUserGrant(ctx, store.UserGrant{
			GrantRequest: approved, Trusted: audience.TrustedClients(),
		}))
	case chosen.newAgent != nil:
		// The agent's id is drawn before the event's, so a new agent keeps the id it always had.
		agentID := d.NewID()
		approved.Audit = d.grantEvent(call, code, now)

		return refused(d.Store.CreateAgentGrant(ctx, store.AgentGrant{
			GrantRequest: approved, AgentID: agentID,
			NewAgent: &store.GrantAgent{
				Name: chosen.newAgent.name, Scopes: chosen.newAgent.scopes,
				AppScopes: chosen.newAgent.appScopes.AppScopes(),
				Profile:   chosen.newAgent.profile, MaxActive: d.MaxAgents,
			},
		}))
	default:
		approved.Audit = d.grantEvent(call, code, now)

		return refused(d.Store.CreateAgentGrant(ctx, store.AgentGrant{
			GrantRequest: approved, AgentID: chosen.agentID.String(),
		}))
	}
}

// grantEvent is the event of a consent: in the approving user's history, naming the grant.
func (d Deps) grantEvent(call *auth.Call, code auth.Issued, now time.Time) store.Audit {
	return call.AuditOf(store.EventGrantCreate, d.NewID(), now, code.ID)
}

// approved is what the grant records however it is held, taken from the opened
// request and the session, never the body. RetainUntil is PendingLifetime, not the
// code's life: granted_from guards the sealed request, and a row removed sooner
// would let a replay create a second grant.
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

// refused maps the store's grant refusals to the client's answers; any other
// failure is returned as it is.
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
	case errors.Is(err, store.ErrUserInactive), errors.Is(err, store.ErrSessionInactive):
		//nolint:wrapcheck // auth classifies it: it is the 401 every request without a session gets
		return auth.Unauthenticated(err)
	case errors.Is(err, store.ErrClientNotTrusted), errors.Is(err, store.ErrConflict):
		return unrecorded(err)
	default:
		return err
	}
}

func replayed(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeConsentReplayed, "this request was already approved").WithCause(cause)
}

func atAgentLimit(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeAgentLimit, "the account has the most active agents it may have").
		WithCause(cause)
}

func noSuchAgent(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodeAgentNotFound, "no such agent").WithCause(cause)
}

func unrecorded(cause error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeConsentFailed, "could not record the approval").WithCause(cause)
}
