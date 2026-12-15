package oauth

import (
	"errors"
	"slices"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the RFC 8693 token exchange of POST /oauth/token. See
// docs/oauth_design.md.

// ExchangeLifetime is how long the token an exchange issues lasts; it is never
// refreshed.
const ExchangeLifetime = auth.ExchangedTokenLifetime

// ExchangeScopes is the allow-list of scopes an exchange may issue, and the
// default. It never includes a scope that creates a credential or an admin scope.
func ExchangeScopes() []scope.Scope {
	return []scope.Scope{
		scope.OrgRead, scope.DirectoryRead,
		scope.AgentRead, scope.AgentUpdate,
		scope.ProfileRead, scope.ProfileUpdate,
		scope.SandboxRevoke,
	}
}

// AppClientID is the client_id the app client authenticates the exchange with. It
// is not interchangeable with the trusted client's URL (audience.AppClientID).
const AppClientID = audience.AppClientID

// Names of the parameters only the token exchange reads.
const (
	paramAudience            = "audience"
	paramSubjectToken        = "subject_token"
	paramSubjectTokenType    = "subject_token_type"
	paramRequestedTokenType  = "requested_token_type"
	paramClientAssertion     = "client_assertion"
	paramClientAssertionType = "client_assertion_type"
)

// Why an exchange was refused, for the log only.
var (
	errNotAppToken      = errors.New("the subject token type is not an access token")
	errNoSubject        = errors.New("the request names no subject token")
	errAssertion        = errors.New("client_assertion is not supported: the user's token is the subject_token")
	errRequestedType    = errors.New("requested_token_type is not an access token")
	errAudienceMismatch = errors.New("audience and resource name different resources")
)

// exchangeParams are read only once grant_type is known to be the exchange, so a
// repeat of one is refused only there.
func exchangeParams() []string {
	return []string{
		paramAudience, paramSubjectToken, paramSubjectTokenType, paramRequestedTokenType, paramClientAssertion,
		paramClientAssertionType,
	}
}

type exchangeRequest struct {
	subject  input.AccessToken
	scopes   input.ExchangeScopes
	audience input.ExchangeAudience
}

// ExchangeResponse is the RFC 8693 response. It has no refresh_token and no
// id_token.
type ExchangeResponse struct {
	AccessToken     string `json:"access_token"`      //nolint:tagliatelle // RFC 8693 section 2.2.1 names this member
	IssuedTokenType string `json:"issued_token_type"` //nolint:tagliatelle // RFC 8693 section 2.2.1 names this member
	TokenType       string `json:"token_type"`        //nolint:tagliatelle // RFC 8693 section 2.2.1 names this member
	ExpiresIn       int64  `json:"expires_in"`        //nolint:tagliatelle // RFC 8693 section 2.2.1 names this member
	Scope           string `json:"scope"`
}

// exchange answers a token-exchange grant. The app client is authenticated before
// anything else is read. See docs/oauth_design.md.
func (d Deps) exchange(tc tokenCall) result.Result[ExchangeResponse] {
	return tc.call.Request.FormParams(slices.Concat(tokenParams(), exchangeParams())...).
		MapErr(refusing(oauthInvalidRequest)).
		Then(func(params httpapi.Params) (ExchangeResponse, error) {
			return d.authenticateApp(tc.call, params).
				Then(func(struct{}) (exchangeRequest, error) { return parseExchange(params, d.table(tc.cfg)).Get() }).
				Then(func(req exchangeRequest) (ExchangeResponse, error) { return d.issueExchanged(tc, req).Get() }).
				Get()
		})
}

func parseExchange(params httpapi.Params, table audience.Table) result.Result[exchangeRequest] {
	return requiredAs(params, paramSubjectTokenType, oauthInvalidRequest, parseSubjectTokenType).
		Then(func(struct{}) (input.AccessToken, error) { return exchangeSubject(params).Get() }).
		Map(func(subject input.AccessToken) exchangeRequest { return exchangeRequest{subject: subject} }).
		Then(step(params, withExchangeAudience(table))).
		Then(step(params, withExchangeScopes)).
		Then(step(params, withRequestedType))
}

func parseSubjectTokenType(raw string) (struct{}, error) {
	if raw != input.TokenTypeAccessToken {
		return struct{}{}, errNotAppToken
	}

	return struct{}{}, nil
}

// exchangeSubject reads the user's access token from subject_token, which is
// required. A request that sends a non-empty client_assertion or
// client_assertion_type is an invalid_request, so a client does not believe it
// authenticated that way; an empty one is an omitted one (RFC 6749 section 3.2). A value
// that is not an access token is an invalid_grant: it is not a token the server
// could have issued, which is what "the token is not valid" is.
func exchangeSubject(params httpapi.Params) result.Result[input.AccessToken] {
	subject, hasSubject := params.Get(paramSubjectToken)
	_, hasAssertion := params.Get(paramClientAssertion)
	_, hasAssertionType := params.Get(paramClientAssertionType)

	switch {
	case hasAssertion || hasAssertionType:
		return result.Fail[input.AccessToken](failure(oauthInvalidRequest, errAssertion))
	case !hasSubject:
		return result.Fail[input.AccessToken](failure(oauthInvalidRequest, errNoSubject))
	default:
		return parseSubject(subject)
	}
}

// parseSubject parses the user's token, which is an invalid_grant when it is not
// an access token.
func parseSubject(raw string) result.Result[input.AccessToken] {
	return result.Of(input.ParseAccessToken(raw)).MapErr(refusing(oauthInvalidGrant))
}

// withExchangeAudience requires the Auth resource, named by audience, resource,
// or both when they agree. Any other value is an invalid_target.
func withExchangeAudience(table audience.Table) func(httpapi.Params, exchangeRequest) result.Result[exchangeRequest] {
	return func(params httpapi.Params, req exchangeRequest) result.Result[exchangeRequest] {
		named, hasAudience := params.Get(paramAudience)
		target, hasResource := params.Get("resource")

		switch {
		case !hasAudience && !hasResource:
			return result.Fail[exchangeRequest](failure(oauthInvalidTarget, errNoAudience))
		case hasAudience && hasResource && named != target:
			return result.Fail[exchangeRequest](failure(oauthInvalidTarget, errAudienceMismatch))
		case !hasAudience:
			named = target
		}

		return result.Of(input.ParseExchangeAudience(named, table)).
			MapErr(refusing(oauthInvalidTarget)).
			Map(func(parsed input.ExchangeAudience) exchangeRequest {
				req.audience = parsed

				return req
			})
	}
}

var errNoAudience = errors.New("the request names no audience or resource")

func withExchangeScopes(params httpapi.Params, req exchangeRequest) result.Result[exchangeRequest] {
	raw, present := params.Get("scope")

	return result.Of(input.ParseExchangeScopes(raw, present, req.audience, ExchangeScopes())).
		MapErr(refusing(oauthInvalidScope)).
		Map(func(parsed input.ExchangeScopes) exchangeRequest {
			req.scopes = parsed

			return req
		})
}

// withRequestedType refuses a requested_token_type other than an access token.
func withRequestedType(params httpapi.Params, req exchangeRequest) result.Result[exchangeRequest] {
	if raw, present := params.Get(paramRequestedTokenType); present && raw != input.TokenTypeAccessToken {
		return result.Fail[exchangeRequest](failure(oauthInvalidRequest, errRequestedType))
	}

	return result.Ok(req)
}

func (d Deps) issueExchanged(tc tokenCall, req exchangeRequest) result.Result[ExchangeResponse] {
	return d.exchangeResources(tc).
		Then(func(resources exchangeResources) (ExchangeResponse, error) {
			return d.writeExchanged(tc, req, resources).Get()
		})
}

// exchangeResources are the resource the subject token must be for and the one the
// issued token is for.
type exchangeResources struct {
	subject []input.ResourceID
	issued  input.ResourceID
}

func (d Deps) exchangeResources(tc tokenCall) result.Result[exchangeResources] {
	table := d.table(tc.cfg)

	subject, err := input.ParseResourceID(table.App().String(), table)
	// coverage:ignore: the exchange's audience was parsed against this same table, which has both resources or none
	if err != nil {
		return result.Fail[exchangeResources](failure(oauthServerError, err))
	}

	issued, err := input.ParseResourceID(table.Auth().String(), table)
	// coverage:ignore: the exchange's audience was parsed against this same table, which has both resources or none
	if err != nil {
		return result.Fail[exchangeResources](failure(oauthServerError, err))
	}

	return result.Ok(exchangeResources{subject: identifiersOf(table, subject), issued: issued})
}

func (d Deps) writeExchanged(
	tc tokenCall, req exchangeRequest, resources exchangeResources,
) result.Result[ExchangeResponse] {
	return result.Of(auth.IssueExchangedToken(d.Entropy, d.NewID, tc.now)).
		MapErr(refusing(oauthServerError)).
		Then(func(issued auth.Issued) (ExchangeResponse, error) {
			token := store.ExchangedToken{
				Subject: req.subject, SubjectResource: resources.subject, Resource: resources.issued,
				ID: issued.ID, Scope: req.scopes, Hash: issued.Hash, ExpiresAt: issued.ExpiresAt, CreatedAt: tc.now,
			}

			return d.record(tc, token, issued.Token, req.scopes).Get()
		})
}

func (d Deps) record(
	tc tokenCall, token store.ExchangedToken, issued string, scopes input.ExchangeScopes,
) result.Result[ExchangeResponse] {
	err := d.Store.CreateExchangedToken(tc.call.Request.Context, token)
	if errors.Is(err, store.ErrSubjectInactive) {
		return result.Fail[ExchangeResponse](failure(oauthInvalidGrant, err))
	}

	return result.Of(ExchangeResponse{
		AccessToken: issued, IssuedTokenType: input.TokenTypeAccessToken, TokenType: bearer,
		ExpiresIn: int64(ExchangeLifetime / time.Second), Scope: scopes.String(),
	}, err)
}
