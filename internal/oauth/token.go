package oauth

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/jws"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// IDTokenLifetime is how long an ID token is valid.
const IDTokenLifetime = 5 * time.Minute

const bearer = "Bearer"

// TokenResponse is the RFC 6749 token response. IDToken is present only for a
// code exchange of a grant that asked for openid.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`  //nolint:tagliatelle // RFC 6749 section 5.1 names this member
	TokenType    string `json:"token_type"`    //nolint:tagliatelle // RFC 6749 section 5.1 names this member
	ExpiresIn    int64  `json:"expires_in"`    //nolint:tagliatelle // RFC 6749 section 5.1 names this member
	RefreshToken string `json:"refresh_token"` //nolint:tagliatelle // RFC 6749 section 5.1 names this member
	Scope        string `json:"scope"`
	//nolint:tagliatelle // OpenID Connect Core section 3.1.3.3 names this member
	IDToken string `json:"id_token,omitempty"`
}

// idClaims are the claims of the ID token: the standard ones plus identityClaims,
// which UserInfo shares. oid is never empty: signIDToken refuses to sign without
// it.
type idClaims struct {
	identityClaims

	Issuer   string  `json:"iss"`
	Audience string  `json:"aud"`
	IssuedAt int64   `json:"iat"`
	Expires  int64   `json:"exp"`
	AuthTime int64   `json:"auth_time"` //nolint:tagliatelle // OpenID Connect Core section 2 names this claim
	Nonce    *string `json:"nonce,omitempty"`
}

// Why a token request was refused, for the log only.
var errUnknownScope = errors.New("the scope is not valid for any resource")

// tokenParams are every parameter the grants read, so a repeat is refused
// whichever grant type it comes with. The exchange's own (exchangeParams) are
// excluded: to another grant they are unknown parameters, which are ignored.
func tokenParams() []string {
	return []string{
		"grant_type", paramClientID, paramCode, "redirect_uri", "code_verifier", "refresh_token", "scope", "resource",
	}
}

// tokenCall carries a token request through its steps, with one reading of the
// clock so all times in the request are one instant.
type tokenCall struct {
	call *auth.Call
	cfg  config.Config
	now  time.Time
}

// token answers POST /oauth/token, selecting the grant by grant_type. Scope and
// resource are held to the grant by the store's write, so a refused request
// spends nothing. See docs/oauth_design.md.
func (d Deps) token(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return result.Of(call.Config()).
		Then(func(cfg config.Config) (httpapi.Response, error) {
			return call.Request.FormParams(tokenParams()...).
				MapErr(refusing(oauthInvalidRequest)).
				Then(func(params httpapi.Params) (httpapi.Response, error) {
					return d.grantType(tokenCall{call: call, cfg: cfg, now: now}, params).Get()
				}).
				Get()
		})
}

func (d Deps) grantType(tc tokenCall, params httpapi.Params) result.Result[httpapi.Response] {
	table := d.table(tc.cfg)

	return requiredAs(params, "grant_type", oauthUnsupportedGrant, input.ParseGrantType).
		Then(func(kind input.GrantType) (httpapi.Response, error) {
			switch {
			case kind.AuthorizationCode():
				return respond(d.fromCode(tc, params, table))
			case kind.TokenExchange():
				return respond(d.exchange(tc))
			default:
				return respond(d.fromRefresh(tc, params, table))
			}
		})
}

func respond[T any](answer result.Result[T]) (httpapi.Response, error) {
	//nolint:wrapcheck // the error is already the classified one of the grant that failed
	return answer.Map(func(body T) httpapi.Response { return httpapi.JSON(http.StatusOK, body) }).Get()
}

// clientOf reads the client_id; every grant is bound to it in the write.
func clientOf(params httpapi.Params, table audience.Table) result.Result[input.ClientID] {
	return requiredAs(params, "client_id", oauthInvalidClient,
		func(raw string) (input.ClientID, error) { return input.ParseClientID(raw, table) })
}

// target reads the optional resource, which must be an entry of the table. That it
// is the grant's is the store's to check.
func target(params httpapi.Params, table audience.Table) result.Result[*input.ResourceID] {
	raw, _ := params.Get("resource")

	return result.Of(optional(raw, func(text string) (input.ResourceID, error) {
		return input.ParseResourceID(text, table)
	})).MapErr(refusingResource(raw))
}

// maxLoggedResource bounds how much of a client's resource the log keeps.
const maxLoggedResource = 256

// refusingResource is refusing(oauthInvalidTarget) with the resource the client
// sent in the cause, quoted and cut to a bound, because the response says only that
// it was not one of ours and the log is the only place to see what it was.
func refusingResource(raw string) func(error) error {
	logged := raw
	if len(logged) > maxLoggedResource {
		logged = logged[:maxLoggedResource]
	}

	return func(cause error) error {
		return failure(oauthInvalidTarget, fmt.Errorf("resource %q: %w", logged, cause))
	}
}

// identifiersOf is every identifier of the resource id names, id's first.
func identifiersOf(table audience.Table, id input.ResourceID) []input.ResourceID {
	return parseAll(table, table.Identifiers(id.Resource()))
}

// classesOf is every identifier of the table, grouped by the resource it names.
func classesOf(table audience.Table) [][]input.ResourceID {
	classes := table.Classes()
	out := make([][]input.ResourceID, len(classes))

	for i, class := range classes {
		out[i] = parseAll(table, class)
	}

	return out
}

// parseAll reads each resource as the identifier of the table that it is, so none
// can fail to parse.
func parseAll(table audience.Table, resources []audience.Resource) []input.ResourceID {
	out := make([]input.ResourceID, 0, len(resources))

	for _, r := range resources {
		parsed, err := input.ParseResourceID(r.String(), table)
		// coverage:ignore: every identifier of a resource is an entry of its table
		if err != nil {
			continue
		}

		out = append(out, parsed)
	}

	return out
}

func resourceTargets(table audience.Table, named *input.ResourceID) []audience.Resource {
	if named != nil {
		return []audience.Resource{named.Resource()}
	}

	return table.Resources()
}

// scopesOfAny parses raw as the scope of the first target it is valid for; the
// grant's own resource is not known until the write.
func scopesOfAny(raw string, targets []audience.Resource) result.Result[input.OAuthScopes] {
	for _, target := range targets {
		parsed := result.Of(input.ParseOAuthScopes(raw, true, target))
		if parsed.Err() == nil {
			return parsed
		}
	}

	return result.Fail[input.OAuthScopes](errUnknownScope)
}

type codeRequest struct {
	client   input.ClientID
	code     input.AuthorizationCode
	redirect input.RedirectURI
	verifier input.CodeVerifier

	// resource is nil if the request named none.
	resource *input.ResourceID
}

// parseCode parses an authorization_code request; its scope is not read, because
// the grant has it.
func parseCode(params httpapi.Params, table audience.Table) result.Result[codeRequest] {
	return clientOf(params, table).
		Map(func(client input.ClientID) codeRequest { return codeRequest{client: client} }).
		Then(step(params, withCode)).
		Then(step(params, withRedirectURI)).
		Then(step(params, withVerifier)).
		Then(step(params, withCodeTarget(table)))
}

func withCode(params httpapi.Params, req codeRequest) result.Result[codeRequest] {
	return requiredAs(params, paramCode, oauthInvalidGrant, input.ParseAuthorizationCode).
		Map(func(code input.AuthorizationCode) codeRequest {
			req.code = code

			return req
		})
}

func withRedirectURI(params httpapi.Params, req codeRequest) result.Result[codeRequest] {
	return requiredAs(params, "redirect_uri", oauthInvalidGrant, input.ParseRedirectURI).
		Map(func(uri input.RedirectURI) codeRequest {
			req.redirect = uri

			return req
		})
}

func withVerifier(params httpapi.Params, req codeRequest) result.Result[codeRequest] {
	return requiredAs(params, "code_verifier", oauthInvalidGrant, input.ParseCodeVerifier).
		Map(func(verifier input.CodeVerifier) codeRequest {
			req.verifier = verifier

			return req
		})
}

func withCodeTarget(table audience.Table) func(httpapi.Params, codeRequest) result.Result[codeRequest] {
	return func(params httpapi.Params, req codeRequest) result.Result[codeRequest] {
		return target(params, table).Map(func(named *input.ResourceID) codeRequest {
			req.resource = named

			return req
		})
	}
}

type issuedTokens struct {
	refresh auth.Issued
	access  auth.Issued
}

// issueTokens issues a refresh and an access token; nothing is written.
func (d Deps) issueTokens(now time.Time) result.Result[issuedTokens] {
	return result.Of(auth.IssueRefreshToken(d.Entropy, now)).
		Then(func(refresh auth.Issued) (issuedTokens, error) {
			return result.Of(auth.IssueAccessToken(d.Entropy, d.NewID, now)).
				Map(func(access auth.Issued) issuedTokens { return issuedTokens{refresh: refresh, access: access} }).
				Get()
		}).
		MapErr(refusing(oauthServerError))
}

func (i issuedTokens) newTokens() store.NewTokens {
	return store.NewTokens{
		RefreshHash: i.refresh.Hash, RefreshExpiresAt: i.refresh.ExpiresAt,
		AccessID: i.access.ID, AccessHash: i.access.Hash, AccessExpiresAt: i.access.ExpiresAt,
	}
}

func (i issuedTokens) response(grant store.Exchanged) TokenResponse {
	return TokenResponse{
		AccessToken: i.access.Token, TokenType: bearer, ExpiresIn: int64(auth.AccessTokenLifetime / time.Second),
		RefreshToken: i.refresh.Token, Scope: grant.Scope,
	}
}

// rejected maps the store's refusal of a rotation to the client's answer; any
// other failure is returned as it is.
func rejected(err error) error {
	switch {
	case errors.Is(err, store.ErrInvalidGrant):
		return failure(oauthInvalidGrant, err)
	case errors.Is(err, store.ErrInvalidScope):
		return failure(oauthInvalidScope, err)
	case errors.Is(err, store.ErrInvalidTarget):
		return failure(oauthInvalidTarget, err)
	default:
		return err
	}
}

func (d Deps) fromCode(tc tokenCall, params httpapi.Params, table audience.Table) result.Result[TokenResponse] {
	return parseCode(params, table).
		Then(func(req codeRequest) (TokenResponse, error) {
			// Loaded before the write, so a missing key never burns a code.
			return result.Of(tc.call.SigningKey()).
				Then(func(key config.SigningKey) (TokenResponse, error) { return d.redeem(tc, req, key).Get() }).
				Get()
		})
}

func (d Deps) redeem(tc tokenCall, req codeRequest, key config.SigningKey) result.Result[TokenResponse] {
	// The account and the grant are read from the grant in the write, not taken from here.
	event := auth.AuditNoCaller(store.EventCodeExchange, tc.call.Request.Client)

	return d.issueTokens(tc.now).
		Then(func(issued issuedTokens) (TokenResponse, error) {
			exchanged, err := d.Store.ExchangeCode(tc.call.Request.Context, store.CodeExchange{
				Code: req.code, ClientID: req.client, RedirectURI: req.redirect, Verifier: req.verifier,
				Resource: req.resource, CodeLifetime: auth.CodeLifetime, Tokens: issued.newTokens(), Audit: event,
				Resources: classesOf(d.table(tc.cfg)),
			}, tc.now)
			if err != nil {
				return TokenResponse{}, rejected(err)
			}

			return d.identify(tc, key, exchanged).
				Map(func(idToken string) TokenResponse {
					out := issued.response(exchanged)
					out.IDToken = idToken

					return out
				}).
				Get()
		})
}

// identify is the ID token of an exchanged grant, or "" when it did not ask for
// openid. The stored resource and scope are parsed again, because they may be
// older than the table; one that no longer parses is server_error.
func (d Deps) identify(tc tokenCall, key config.SigningKey, grant store.Exchanged) result.Result[string] {
	return result.Of(input.ParseResourceID(grant.Resource, d.table(tc.cfg))).
		Then(func(target input.ResourceID) (input.OAuthScopes, error) {
			return parseScopes(grant.Scope, true, target)
		}).
		MapErr(refusing(oauthServerError)).
		Then(func(scopes input.OAuthScopes) (string, error) {
			if !scopes.OpenID() {
				return "", nil
			}

			return signIDToken(tc, key, grant, scopes).Get()
		})
}

var errNoOrganization = errors.New("the grant's user has no organization")

// signIDToken signs the ID token of a grant. A grant with no organization is a
// defect and is refused as server_error.
func signIDToken(
	tc tokenCall, key config.SigningKey, grant store.Exchanged, scopes input.OAuthScopes,
) result.Result[string] {
	if grant.OrgID == "" {
		return result.Fail[string](failure(oauthServerError, errNoOrganization))
	}

	claims := idClaims{
		identityClaims: newIdentityClaims(
			grant.UserID, grant.AgentID, grant.OrgID,
			roleSet{role: grant.Role, orgAdmin: grant.OrgAdmin},
			tc.cfg.API.String, scopes.Resource(),
			store.Identity{Name: grant.Name, Email: grant.Email, Picture: grant.Picture},
		),
		Issuer:   tc.cfg.API.String,
		Audience: grant.ClientID,
		IssuedAt: tc.now.Unix(), Expires: tc.now.Add(IDTokenLifetime).Unix(), AuthTime: grant.AuthTime.Unix(),
		Nonce: grant.Nonce,
	}

	return result.Of(jws.Sign(key.Private(), key.KeyID(), claims)).MapErr(refusing(oauthServerError))
}

type refreshRequest struct {
	client input.ClientID
	token  input.RefreshToken

	// resource and scope are nil if the request named none.
	resource *input.ResourceID
	scope    *input.OAuthScopes
}

func parseRefresh(params httpapi.Params, table audience.Table) result.Result[refreshRequest] {
	return clientOf(params, table).
		Then(func(client input.ClientID) (refreshRequest, error) {
			return requiredAs(params, "refresh_token", oauthInvalidGrant, input.ParseRefreshToken).
				Map(func(token input.RefreshToken) refreshRequest { return refreshRequest{client: client, token: token} }).
				Get()
		}).
		Then(step(params, withRefreshTarget(table))).
		Then(step(params, withRefreshScope(table)))
}

func withRefreshTarget(table audience.Table) func(httpapi.Params, refreshRequest) result.Result[refreshRequest] {
	return func(params httpapi.Params, req refreshRequest) result.Result[refreshRequest] {
		return target(params, table).Map(func(named *input.ResourceID) refreshRequest {
			req.resource = named

			return req
		})
	}
}

// withRefreshScope reads the optional scope, which must name something of a
// resource. Whether the grant holds it is the write's to decide.
func withRefreshScope(table audience.Table) func(httpapi.Params, refreshRequest) result.Result[refreshRequest] {
	return func(params httpapi.Params, req refreshRequest) result.Result[refreshRequest] {
		raw, present := params.Get("scope")
		if !present {
			return result.Ok(req)
		}

		return scopesOfAny(raw, resourceTargets(table, req.resource)).
			Check(requireResourceScope).
			MapErr(refusing(oauthInvalidScope)).
			Map(func(scopes input.OAuthScopes) refreshRequest {
				req.scope = &scopes

				return req
			})
	}
}

// fromRefresh answers a refresh_token request. No ID token is issued.
func (d Deps) fromRefresh(tc tokenCall, params httpapi.Params, table audience.Table) result.Result[TokenResponse] {
	return parseRefresh(params, table).
		Then(func(req refreshRequest) (TokenResponse, error) {
			return d.issueTokens(tc.now).
				Then(func(issued issuedTokens) (TokenResponse, error) {
					exchanged, err := d.Store.Refresh(tc.call.Request.Context, store.RefreshExchange{
						Token: req.token, ClientID: req.client, Scope: req.scope, Resource: req.resource,
						Tokens: issued.newTokens(),
					}, tc.now)
					if err != nil {
						return TokenResponse{}, rejected(err)
					}

					return issued.response(exchanged), nil
				}).
				Get()
		})
}
