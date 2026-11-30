package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the RFC 8693 token exchange (grant_type
// urn:ietf:params:oauth:grant-type:token-exchange) of POST /oauth/token. See
// docs/oauth_design.md, "Token exchange", for why it exists. In short: the Pages
// app holds a user's access token, which is good at the App resource, and needs
// to call authsu's own API (the Auth resource) for that user. It exchanges the
// one for the other, here.

// ExchangeLifetime is how long the token an exchange issues lasts
// (auth.ExchangedTokenLifetime). It is short because it is never refreshed (an
// exchange issues no refresh token) and the app can exchange again whenever it has
// the user's token: five minutes is longer than any one page of work and short
// enough that a leaked token is nearly spent. It is not the lifetime of the
// subject token's, and cannot outlive it by more than this.
const ExchangeLifetime = auth.ExchangedTokenLifetime

// ExchangeScopes is the scope names an exchange may issue, and the default when
// the request names none. It is an explicit allow-list, not "whatever the user's
// token holds": the app is privileged, and so is the one party whose breach would
// be worst, so it gets only what it demonstrably needs, and a new need is a
// reviewed change here.
//
// Each is a scope of the Auth resource (audience.Check enforces that), and each
// only reads:
//
//   - org:read: the organizations the person belongs to or administers, which is
//     what the app shows beside their name and what it needs to place a Page in
//     their organization.
//   - directory:read: finding people in the person's own organization, which is
//     how the app offers someone to share a Page with.
//
// What is left out is on purpose: profile and email (who the person is comes from
// UserInfo, which the app asks with the user's own token, never with an exchanged
// one), every create, update and revoke scope (the app
// never changes authsu's state for a person), grant:*, key:* and agent:* (an
// exchanged token must not be able to issue or end credentials), member:* and the
// admin scopes (invitation:*, user:*). Whatever is listed, the token is still
// limited to what the user and the agent behind the subject token may do at
// every request (docs/permissions_design.md): this list only narrows.
func ExchangeScopes() []scope.Scope {
	return []scope.Scope{scope.OrgRead, scope.DirectoryRead}
}

// AppClientID is the client_id the app client authenticates the exchange with
// (audience.AppClientID). It is a name of its own and not an audience: the
// exchange's client is a confidential one, identified by a short name and its
// secret, whereas the app's client in the authorization code flow is a public
// one identified by the URL of its Client ID Metadata Document
// (audience.ProductionClientID). The two are separate clients of one app and
// are not interchangeable: that URL is refused as the exchange's client_id, and
// this name is refused at the authorization endpoint.
const AppClientID = audience.AppClientID

// Names of the parameters only the token exchange reads. The two parameters of
// RFC 7521 and RFC 8693 that name the user's token are both kept, and both
// accepted: see exchangeSubject.
const (
	paramAudience            = "audience"
	paramSubjectToken        = "subject_token"
	paramSubjectTokenType    = "subject_token_type"
	paramRequestedTokenType  = "requested_token_type"
	paramClientAssertion     = "client_assertion"
	paramClientAssertionType = "client_assertion_type"
	paramClientSecret        = "client_secret"
)

// Why an exchange was refused, for the log. None reaches the client.
var (
	errNoAppSecret      = errors.New("the app client's secret is not configured")
	errBadAppSecret     = errors.New("the app client's secret is not a valid secret")
	errNoClientSecret   = errors.New("the request carries no client secret")
	errTwoClientSecrets = errors.New("the request authenticates the client in more than one way")
	errBasicMalformed   = errors.New("the Authorization header is not a well-formed Basic credential")
	errSecretMismatch   = errors.New("the client secret does not match")
	errWrongClient      = errors.New("the client is not the app client")
	errNotAppToken      = errors.New("the subject token type is not an access token")
	errNoSubject        = errors.New("the request names no subject token")
	errTwoSubjects      = errors.New("subject_token and client_assertion name different tokens")
	errAssertionType    = errors.New("client_assertion_type is not the access token assertion type")
	errRequestedType    = errors.New("requested_token_type is not an access token")
	errAudienceMismatch = errors.New("audience and resource name different resources")
)

// exchangeParams are the parameters of a token exchange request that the other
// grants of the token endpoint do not read. The request is parsed again with
// them, and tokenParams, once its grant_type is known to be the exchange, so
// that a repeated one is refused only there.
func exchangeParams() []string {
	return []string{
		paramAudience, paramSubjectToken, paramSubjectTokenType, paramRequestedTokenType, paramClientAssertion,
		paramClientAssertionType, paramClientSecret,
	}
}

// exchangeRequest is a parsed token exchange request.
type exchangeRequest struct {
	subject  input.AccessToken
	scopes   input.ExchangeScopes
	audience input.ExchangeAudience
}

// ExchangeResponse is the body of a successful token exchange (RFC 8693 section
// 2.2.1). It has no refresh_token: an exchange issues none (the app exchanges
// again), and no id_token. Scope is always given, as the request's or the
// allow-list's, which is the token's.
type ExchangeResponse struct {
	AccessToken     string `json:"access_token"`      //nolint:tagliatelle // RFC 8693 section 2.2.1 names this member
	IssuedTokenType string `json:"issued_token_type"` //nolint:tagliatelle // RFC 8693 section 2.2.1 names this member
	TokenType       string `json:"token_type"`        //nolint:tagliatelle // RFC 8693 section 2.2.1 names this member
	ExpiresIn       int64  `json:"expires_in"`        //nolint:tagliatelle // RFC 8693 section 2.2.1 names this member
	Scope           string `json:"scope"`
}

// exchange answers a grant_type of token exchange. The order is the order of
// refusals, and each step is the only one that can say its code:
//
//  1. The client is authenticated, before anything else of the request is read
//     (RFC 6749 section 3.2.1: a confidential client authenticates at every
//     request). A request that fails it is told invalid_client, 401, and
//     learns nothing else, so the secret cannot be tried against the rest of
//     the checks.
//  2. The request is parsed whole: subject_token_type, the subject token, the
//     audience and the scope. A missing or repeated parameter is
//     invalid_request, a subject that is not an access token is invalid_request
//     for its type and invalid_grant for its value, an audience that is not
//     the Auth resource's identifier is invalid_target, and a scope outside the allow-list is
//     invalid_scope.
//  3. The subject token is checked, and the issued token is written in the same
//     batch under the same conditions (store.CreateExchangedToken), so a token
//     revoked between the two issues nothing. A subject that is not live, is itself
//     an exchanged token, or is not for the App resource is invalid_grant (RFC 8693
//     section 2.2.2), whatever the reason.
//
// # Client authentication
//
// Only the app client (AppClientID) may exchange, and it authenticates with a
// secret it shares with this Worker (APP_CLIENT_SECRET), by client_secret_basic
// (the Authorization: Basic header, RFC 6749 section 2.3.1, which the RFC says a
// server MUST support) or client_secret_post (the client_id and client_secret
// body parameters, which it MAY). Both are accepted because both are
// standard and a client library may only do one; a request that sends the secret
// both ways is refused rather than guessed at. No other client has a secret, and
// there is no other: a request that names any other client_id is refused as
// invalid_client alike.
//
// The comparison is in constant time (crypto/subtle), over the SHA-256 of each
// side so that neither a different length nor a different content shows in the
// time it takes. The configured secret is parsed like the presented one
// (input.ParseClientSecret): a deployment whose secret is missing or malformed
// answers 503 temporarily_unavailable on this grant type alone, and never accepts an
// empty or short secret.
//
// # The user's token
//
// The user's own access token for the App resource (the one the Pages app holds
// from the trusted client's login, or one a third-party client's grant for the app
// holds) is the subject of the exchange, and it must be live: the exchange is
// "this app may act as this person", and the person's token is the proof the
// person is signed in to the app. RFC 8693 names it subject_token. The request
// may also send it as client_assertion, with client_assertion_type
// urn:authsu:params:oauth:client-assertion-type:access-token
// (input.ClientAssertionTypeAccessToken), which is the form an OAuth client
// library that already knows client_assertion produces: RFC 7521 section 4.2
// lets a profile define the type, and this is one, private to authsu because
// authsu does not read JWTs. Exactly one is required; when both are sent they
// must be the same token and the assertion type must be present and right, so
// the two cannot disagree. The token is never read from the Authorization header,
// which carries the app's secret.
//
// The subject must be the grant's own (primary) access token, and for the App
// resource. A token an earlier exchange issued is for authsu's own API and is
// never a subject, so the exchange cannot be chained to extend a token's life or
// reach; and a token for authsu's own API in any other way is no subject either.
// Both are the same invalid_grant as a token that does not exist.
//
// Who it acts for comes from the subject token's grant, which is the user and
// the agent that holds it, if one does (the trusted client's grant is the
// user's own, with no agent; any other client's grant has one). What it may do is
// not the subject's scope: it is the request's, within the allow-list
// (ExchangeScopes). That is by design (RFC 8693 leaves the scope of the issued
// token to the server's policy, section 2.1): the app is the one client that may
// exchange, the subject token is its proof that the person is signed in, and the
// ceiling of what the issued token can do is the same as for every credential of
// authsu's API, the agent's own scopes (when an agent holds the grant) and the
// user's role at every request, which it is narrowed by there. The subject's
// scope, which a refresh may narrow, does not enter into it.
//
// # What it issues
//
// An OAuth access token ("susu_at_", the same kind as every other) of the subject's
// own grant, for the Auth resource, 5 minutes long (ExchangeLifetime), carrying the
// requested scopes: it is recorded in the access token table as an exchanged token
// (never the grant's primary one, which is not touched), and no refresh token is
// issued. It resolves at authsu's own API through its grant, so every check there
// applies to it unchanged, and it is live exactly as long as the grant is:
// revoking the grant, its agent or its user ends it, and so does its expiry. It
// cannot be refreshed or exchanged again.
func (d Deps) exchange(tc tokenCall) result.Result[ExchangeResponse] {
	return tc.call.Request.FormParams(slices.Concat(tokenParams(), exchangeParams())...).
		MapErr(refusing(oauthInvalidRequest)).
		Then(func(params httpapi.Params) (ExchangeResponse, error) {
			return d.authenticateApp(tc, params).
				Then(func(struct{}) (exchangeRequest, error) { return parseExchange(params, d.table(tc.cfg)).Get() }).
				Then(func(req exchangeRequest) (ExchangeResponse, error) { return d.issueExchanged(tc, req).Get() }).
				Get()
		})
}

// authenticateApp authenticates the app client: its secret, by Basic or in the
// body, compared in constant time with the configured one.
func (d Deps) authenticateApp(tc tokenCall, params httpapi.Params) result.Result[struct{}] {
	return configuredSecret(d.AppClientSecret()).
		Then(func(want input.ClientSecret) (struct{}, error) {
			got, err := presentedSecret(tc.call.Request.Authorization, params).Get()
			if err != nil {
				return struct{}{}, unauthorizedClient(err)
			}

			if !sameSecret(want, got) {
				return struct{}{}, unauthorizedClient(errSecretMismatch)
			}

			return struct{}{}, nil
		})
}

// configuredSecret parses the secret the deployment is configured with. A
// deployment without a usable one cannot authenticate anyone: it is the service
// that is broken, not the client, so it is a 503 and never a secret that matches.
func configuredSecret(configured string) result.Result[input.ClientSecret] {
	parsed, err := input.ParseClientSecret(configured)
	if err == nil {
		return result.Ok(parsed)
	}

	cause := errBadAppSecret
	if configured == "" {
		cause = errNoAppSecret
	}

	return result.Fail[input.ClientSecret](notConfigured(cause))
}

// unauthorizedClient is the 401 invalid_client of a client that failed to
// authenticate (RFC 6749 section 5.2). Its description is fixed and says nothing
// of why, and the cause is only in the log.
func unauthorizedClient(cause error) *apierr.Error {
	return apierr.New(apierr.Unauthorized, oauthInvalidClient, describe(oauthInvalidClient)).WithCause(cause)
}

// notConfigured is the 503 of a deployment whose configuration this grant type
// needs and does not have.
func notConfigured(cause error) *apierr.Error {
	return apierr.New(apierr.Unavailable, oauthTemporarilyDown, "the service is not configured").WithCause(cause)
}

// sameSecret compares two secrets in constant time. Each is hashed first, so
// the comparison is over two values of one length whatever was sent, and a
// presented secret of another length takes as long to refuse as one of the same.
func sameSecret(want, got input.ClientSecret) bool {
	a := sha256.Sum256([]byte(want.String()))
	b := sha256.Sum256([]byte(got.String()))

	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// presentedSecret reads the secret the client authenticated with, from the
// Authorization header (client_secret_basic) or the body (client_secret_post),
// and refuses a request that has neither or both. The client_id, when named
// either way, must be the app's (AppClientID), the one name the app client has.
func presentedSecret(header []string, params httpapi.Params) result.Result[input.ClientSecret] {
	body, hasBody := params.Get(paramClientSecret)
	id, hasID := params.Get(paramClientID)

	switch {
	case len(header) > 1:
		return result.Fail[input.ClientSecret](errBasicMalformed)
	case len(header) == 1 && hasBody:
		return result.Fail[input.ClientSecret](errTwoClientSecrets)
	case len(header) == 1:
		return basicSecret(header[0], id, hasID)
	case !hasBody:
		return result.Fail[input.ClientSecret](errNoClientSecret)
	case !hasID || id != AppClientID:
		return result.Fail[input.ClientSecret](errWrongClient)
	}

	return result.Of(input.ParseClientSecret(body))
}

// basicSecret reads "Basic base64(client_id:client_secret)" (RFC 6749 section
// 2.3.1). The id and the secret are form-urlencoded before they are joined, as
// the RFC says, and the id must be the app's, also when the body names one: the
// two cannot disagree.
func basicSecret(header, bodyID string, hasBodyID bool) result.Result[input.ClientSecret] {
	encoded, ok := strings.CutPrefix(header, "Basic ")
	if !ok {
		return result.Fail[input.ClientSecret](errBasicMalformed)
	}

	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return result.Fail[input.ClientSecret](errBasicMalformed)
	}

	rawID, rawSecret, found := strings.Cut(string(decoded), ":")
	if !found {
		return result.Fail[input.ClientSecret](errBasicMalformed)
	}

	id := formDecode(rawID)
	if id != AppClientID || (hasBodyID && bodyID != id) {
		return result.Fail[input.ClientSecret](errWrongClient)
	}

	return result.Of(input.ParseClientSecret(formDecode(rawSecret)))
}

// formDecode undoes the application/x-www-form-urlencoded encoding of a Basic
// credential's parts. A part that is not validly encoded is returned as it is,
// which then fails to be the app's id or a valid secret.
func formDecode(raw string) string {
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return raw
	}

	return decoded
}

// parseExchange parses the request, after the client is authenticated.
func parseExchange(params httpapi.Params, table audience.Table) result.Result[exchangeRequest] {
	return requiredAs(params, paramSubjectTokenType, oauthInvalidRequest, parseSubjectTokenType).
		Then(func(struct{}) (input.AccessToken, error) { return exchangeSubject(params).Get() }).
		Map(func(subject input.AccessToken) exchangeRequest { return exchangeRequest{subject: subject} }).
		Then(step(params, withExchangeAudience(table))).
		Then(step(params, withExchangeScopes)).
		Then(step(params, withRequestedType))
}

// parseSubjectTokenType accepts exactly the access token type.
func parseSubjectTokenType(raw string) (struct{}, error) {
	if raw != input.TokenTypeAccessToken {
		return struct{}{}, errNotAppToken
	}

	return struct{}{}, nil
}

// exchangeSubject reads the user's access token from subject_token, from
// client_assertion, or from both when they are the same token. A request that
// has neither is an invalid_request. A client_assertion needs its type, and the
// type is only valid with it. A value that is not an access token is an
// invalid_grant: it is not a token the server could have issued, which is what
// "the token is not valid" is.
func exchangeSubject(params httpapi.Params) result.Result[input.AccessToken] {
	subject, hasSubject := params.Get(paramSubjectToken)
	assertion, hasAssertion := params.Get(paramClientAssertion)

	switch {
	case !hasSubject && !hasAssertion:
		return result.Fail[input.AccessToken](failure(oauthInvalidRequest, errNoSubject))
	case hasAssertion != hasAssertionType(params) || !assertionTypeIsRight(params):
		return result.Fail[input.AccessToken](failure(oauthInvalidRequest, errAssertionType))
	case hasSubject && hasAssertion && subject != assertion:
		return result.Fail[input.AccessToken](failure(oauthInvalidRequest, errTwoSubjects))
	case hasSubject:
		return parseSubject(subject)
	default:
		return parseSubject(assertion)
	}
}

// hasAssertionType reports whether client_assertion_type was sent.
func hasAssertionType(params httpapi.Params) bool {
	_, has := params.Get(paramClientAssertionType)

	return has
}

// assertionTypeIsRight reports whether client_assertion_type, if it was sent, is
// the access token assertion type.
func assertionTypeIsRight(params httpapi.Params) bool {
	kind, has := params.Get(paramClientAssertionType)

	return !has || kind == input.ClientAssertionTypeAccessToken
}

// parseSubject parses the user's token, which is an invalid_grant when it is not
// an access token.
func parseSubject(raw string) result.Result[input.AccessToken] {
	return result.Of(input.ParseAccessToken(raw)).MapErr(refusing(oauthInvalidGrant))
}

// withExchangeAudience requires the audience the token is for: the Auth
// resource's identifier (an absolute URI),
// named with RFC 8693's audience parameter, RFC 8707's resource parameter, or
// both when they agree. Absent both is an invalid_target, and so is any other
// value, the app's own audience included: an exchange never issues a token for
// the resource that issued the subject's.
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

// errNoAudience is why a request without an audience was refused.
var errNoAudience = errors.New("the request names no audience or resource")

// withExchangeScopes reads the requested scope, within the allow-list, or takes
// the allow-list when none was sent.
func withExchangeScopes(params httpapi.Params, req exchangeRequest) result.Result[exchangeRequest] {
	raw, present := params.Get("scope")

	return result.Of(input.ParseExchangeScopes(raw, present, req.audience, ExchangeScopes())).
		MapErr(refusing(oauthInvalidScope)).
		Map(func(parsed input.ExchangeScopes) exchangeRequest {
			req.scopes = parsed

			return req
		})
}

// withExchangeAccessType refuses a requested_token_type other than an access
// token. It is optional (RFC 8693 section 2.1), and an access token is all that
// is ever issued.
func withRequestedType(params httpapi.Params, req exchangeRequest) result.Result[exchangeRequest] {
	if raw, present := params.Get(paramRequestedTokenType); present && raw != input.TokenTypeAccessToken {
		return result.Fail[exchangeRequest](failure(oauthInvalidRequest, errRequestedType))
	}

	return result.Ok(req)
}

// issueExchanged issues the access token and writes it, conditional on the subject
// token being acceptable, and answers.
func (d Deps) issueExchanged(tc tokenCall, req exchangeRequest) result.Result[ExchangeResponse] {
	return d.exchangeResources(tc).
		Then(func(resources exchangeResources) (ExchangeResponse, error) {
			return d.writeExchanged(tc, req, resources).Get()
		})
}

// exchangeResources are the two resources of an exchange: the one the subject
// token must be for, and the one the issued token is for.
type exchangeResources struct {
	subject, issued input.ResourceID
}

// exchangeResources reads the resources from the deployment's table: the subject
// token must be for the Pages app's resource (audience.Table.App), the audience of
// the grant its trusted client holds, and the issued token is for authsu's own API
// (audience.Table.Auth), which is what the request's audience was parsed as.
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

	return result.Ok(exchangeResources{subject: subject, issued: issued})
}

// writeExchanged issues the token and records it, and answers with it.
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

// record writes the token. A subject that is not acceptable is an invalid_grant.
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
