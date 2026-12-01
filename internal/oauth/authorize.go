package oauth

import (
	"errors"
	"fmt"
	"net/url"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/fetch"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Why a request was refused, for the log only; the client is told the OAuth code.
var (
	errMissingParameter = errors.New("a required parameter is missing")
	errNotRegistered    = errors.New("the client's document does not register the redirect URI")
	errNoResourceScope  = errors.New("the scope names no scope of the resource")
	errAboveCeiling     = errors.New("the scope is one a client that is not trusted may not be given at the resource")
)

// trusted is a client and a redirect URI that the client's own document vouches
// for. Only a value of this type may be redirected to.
type trusted struct {
	meta     input.ClientMetadata
	redirect input.RedirectURI
}

type candidate struct {
	clientID input.ClientID
	redirect input.RedirectURI
}

// authorize answers GET /oauth/authorize. A failure before the redirect URI is
// trusted goes to the UI's error page; one after it goes to the redirect URI.
// See docs/oauth_design.md.
func (d Deps) authorize(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).
		Map(func(cfg config.Config) httpapi.Response { return d.authorizeWith(call, cfg) })
}

func (d Deps) authorizeWith(call *auth.Call, cfg config.Config) httpapi.Response {
	table := d.table(cfg)

	vouched, err := d.trust(call, table).Get()
	if err != nil {
		d.Log(call.Request, apierr.As(err))

		return redirect(uiPage(cfg, uiErrorPath, url.Values{paramError: {oauthCode(err)}}))
	}

	state := echoable(call.Request)

	location, err := d.parseRequest(call.Request, table, vouched).
		Then(func(request pendingRequest) (string, error) {
			return d.seal(cfg, request, d.Now()).
				Map(func(text string) string {
					return uiPage(cfg, uiPathFor(table, request), url.Values{"request": {text}})
				}).Get()
		}).
		Get()
	if err != nil {
		d.Log(call.Request, apierr.As(err))

		return redirect(errorURL(cfg, vouched.redirect, state, oauthCode(err)))
	}

	return redirect(location)
}

func uiPathFor(table audience.Table, request pendingRequest) string {
	if request.trustedClient(table) {
		return uiLoginPath
	}

	return uiConsentPath
}

// errorURL is the trusted redirect URI carrying the error, the state if there is
// one, and the issuer (RFC 9207).
func errorURL(cfg config.Config, to input.RedirectURI, state *input.State, code string) string {
	params := url.Values{paramError: {code}, "error_description": {describe(code)}, "iss": {cfg.API.String}}

	if state != nil {
		params.Set("state", state.String())
	}

	return withQuery(to.String(), params)
}

// trust fetches the client's document as soon as client_id and redirect_uri
// parse, before any other parameter is read. See docs/oauth_design.md.
func (d Deps) trust(call *auth.Call, table audience.Table) result.Result[trusted] {
	return call.Request.QueryParams("client_id", "redirect_uri").
		MapErr(refusing(oauthInvalidRequest)).
		Then(func(params httpapi.Params) (candidate, error) { return candidateOf(params, table).Get() }).
		Then(func(c candidate) (trusted, error) { return d.vouch(call, c).Get() })
}

func required(params httpapi.Params, name string) result.Result[string] {
	value, present := params.Get(name)
	if !present {
		return result.Fail[string](fmt.Errorf("%w: %s", errMissingParameter, name))
	}

	return result.Ok(value)
}

func candidateOf(params httpapi.Params, table audience.Table) result.Result[candidate] {
	return required(params, "client_id").
		MapErr(refusing(oauthInvalidRequest)).
		Then(func(raw string) (input.ClientID, error) {
			return result.Of(input.ParseClientID(raw, table)).MapErr(refusing(oauthInvalidClient)).Get()
		}).
		Then(func(id input.ClientID) (candidate, error) {
			return required(params, "redirect_uri").
				MapErr(refusing(oauthInvalidRequest)).
				Then(func(raw string) (input.RedirectURI, error) {
					return result.Of(input.ParseRedirectURI(raw)).MapErr(refusing(oauthInvalidRedirectURI)).Get()
				}).
				Map(func(uri input.RedirectURI) candidate { return candidate{clientID: id, redirect: uri} }).
				Get()
		})
}

func (d Deps) vouch(call *auth.Call, c candidate) result.Result[trusted] {
	return fetch.GetJSON(call.Request.Context, d.Fetch, fetch.DefaultLimits(), c.clientID.String()).
		MapErr(unfetchable).
		Then(func(body []byte) (input.ClientMetadata, error) {
			return result.Of(input.ParseClientMetadata(c.clientID, body)).MapErr(refusing(oauthInvalidClient)).Get()
		}).
		Check(func(meta input.ClientMetadata) error {
			if !meta.Registers(c.redirect) {
				return failure(oauthInvalidRedirectURI, errNotRegistered)
			}

			return nil
		}).
		Map(func(meta input.ClientMetadata) trusted { return trusted{meta: meta, redirect: c.redirect} })
}

// unfetchable classifies a failed fetch: only one that got no answer in time is
// worth retrying.
func unfetchable(err error) error {
	if errors.Is(err, fetch.ErrTransport) || errors.Is(err, fetch.ErrAborted) {
		return failure(oauthTemporarilyDown, err)
	}

	return failure(oauthInvalidClient, err)
}

// echoable is the state to hand back in an error, if it parsed and was sent once.
// What a parser refused must never go into a URL.
func echoable(req httpapi.Request) *input.State {
	state, err := req.QueryParams(paramState).
		Then(func(params httpapi.Params) (*input.State, error) {
			raw, _ := params.Get(paramState)

			return optional(raw, input.ParseState)
		}).Get()
	if err != nil {
		return nil
	}

	return state
}

func parameters() []string {
	return []string{
		"response_type", "code_challenge", "code_challenge_method", paramState, "nonce", "resource", "scope",
	}
}

// parseRequest parses the parameters that follow the trusted redirect URI; the
// first failure ends it.
func (d Deps) parseRequest(req httpapi.Request, table audience.Table, vouched trusted) result.Result[pendingRequest] {
	return req.QueryParams(parameters()...).
		MapErr(refusing(oauthInvalidRequest)).
		Then(func(params httpapi.Params) (pendingRequest, error) {
			start := pendingRequest{
				clientID: vouched.meta.ClientID(), clientName: vouched.meta.ClientName(), redirectURI: vouched.redirect,
			}

			return result.Ok(start).
				Then(step(params, withResponseType)).
				Then(step(params, withChallenge)).
				Then(step(params, withMethod)).
				Then(step(params, withState)).
				Then(step(params, withNonce)).
				Then(step(params, withResource(table))).
				Then(step(params, withScope(table))).
				Get()
		})
}

func step[T any](
	params httpapi.Params, parse func(httpapi.Params, T) result.Result[T],
) func(T) (T, error) {
	return func(req T) (T, error) { return parse(params, req).Get() }
}

func withResponseType(params httpapi.Params, req pendingRequest) result.Result[pendingRequest] {
	return required(params, "response_type").
		MapErr(refusing(oauthInvalidRequest)).
		Then(func(raw string) (input.ResponseType, error) {
			return result.Of(input.ParseResponseType(raw)).MapErr(refusing(oauthUnsupportedResponse)).Get()
		}).
		Map(func(input.ResponseType) pendingRequest { return req })
}

func withChallenge(params httpapi.Params, req pendingRequest) result.Result[pendingRequest] {
	return required(params, "code_challenge").
		Then(input.ParseCodeChallenge).
		MapErr(refusing(oauthInvalidRequest)).
		Map(func(challenge input.CodeChallenge) pendingRequest {
			req.challenge = challenge

			return req
		})
}

// withMethod requires S256. An absent method is not read as "plain" (RFC 7636),
// which would protect nothing.
func withMethod(params httpapi.Params, req pendingRequest) result.Result[pendingRequest] {
	return required(params, "code_challenge_method").
		Then(input.ParseCodeChallengeMethod).
		MapErr(refusing(oauthInvalidRequest)).
		Map(func(input.CodeChallengeMethod) pendingRequest { return req })
}

func withState(params httpapi.Params, req pendingRequest) result.Result[pendingRequest] {
	raw, _ := params.Get(paramState)

	return result.Of(optional(raw, input.ParseState)).
		MapErr(refusing(oauthInvalidRequest)).
		Map(func(state *input.State) pendingRequest {
			req.state = state

			return req
		})
}

func withNonce(params httpapi.Params, req pendingRequest) result.Result[pendingRequest] {
	raw, _ := params.Get("nonce")

	return result.Of(optional(raw, input.ParseNonce)).
		MapErr(refusing(oauthInvalidRequest)).
		Map(func(nonce *input.Nonce) pendingRequest {
			req.nonce = nonce

			return req
		})
}

// withResource requires the RFC 8707 resource indicator; it is never guessed.
// Any client may name either resource: scope decides what it may be given.
func withResource(table audience.Table) func(httpapi.Params, pendingRequest) result.Result[pendingRequest] {
	return func(params httpapi.Params, req pendingRequest) result.Result[pendingRequest] {
		return required(params, "resource").
			Then(func(raw string) (input.ResourceID, error) { return input.ParseResourceID(raw, table) }).
			MapErr(refusing(oauthInvalidTarget)).
			Map(func(target input.ResourceID) pendingRequest {
				req.resource = target

				return req
			})
	}
}

// withScope reads the scope against the resource's, defaulting an absent one, and
// refuses one that names nothing to delegate or that exceeds the ceiling.
func withScope(table audience.Table) func(httpapi.Params, pendingRequest) result.Result[pendingRequest] {
	return func(params httpapi.Params, req pendingRequest) result.Result[pendingRequest] {
		raw, present := params.Get("scope")

		return result.Of(parseScopes(raw, present, req.resource)).
			Check(requireResourceScope).
			Check(func(scopes input.OAuthScopes) error { return ceiling(table, req.clientID, req.resource, scopes) }).
			MapErr(refusing(oauthInvalidScope)).
			Map(func(scopes input.OAuthScopes) pendingRequest {
				req.scope = scopes

				return req
			})
	}
}

// ceiling applies audience.ExceedsThirdPartyCeiling to a client that is not
// trusted. It runs on a new request and again on a sealed one read back.
func ceiling(
	table audience.Table, client input.ClientID, target input.ResourceID, scopes input.OAuthScopes,
) error {
	if table.Trusted(client.String()) {
		return nil
	}

	names := make([]scope.Scope, 0, len(scopes.Names()))
	for _, name := range scopes.Resource() {
		names = append(names, scope.Scope(name))
	}

	if audience.ExceedsThirdPartyCeiling(target.Resource(), names) {
		return errAboveCeiling
	}

	return nil
}
