package oauth

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// This file is the pending authorization request: what the authorization
// endpoint seals and the UI's routes open.

// randomBytes is the length of the random value that keeps two identical requests
// in the same second from sealing to the same value (challenge.Seal is
// deterministic), and so from sharing one consent.
const (
	randomBytes = 16
	randomChars = 22
)

// maxExactInt is the largest integer a JavaScript number holds exactly (2^53-1).
const maxExactInt = 1<<53 - 1

// pendingRequest is an authorization request whose every field is a parsed input
// type, whether read from the client's query or back from a sealed value.
type pendingRequest struct {
	clientID    input.ClientID
	clientName  input.ClientName
	redirectURI input.RedirectURI
	challenge   input.CodeChallenge
	state       *input.State
	nonce       *input.Nonce
	resource    input.ResourceID
	scope       input.OAuthScopes
	// expiresAt is in Unix seconds, and zero for a request not read from a sealed
	// value.
	expiresAt int64
}

// pendingWire is the sealed payload. It is signed and not encrypted, so it holds
// nothing secret.
type pendingWire struct {
	ClientID      string `json:"clientId"`
	ClientName    string `json:"clientName"`
	RedirectURI   string `json:"redirectUri"`
	CodeChallenge string `json:"codeChallenge"`
	// State and Nonce are absent when the client sent none.
	State  string `json:"state,omitempty"`
	Nonce  string `json:"nonce,omitempty"`
	Scope  string `json:"scope"`
	Random string `json:"random"`
	// Resource is the resource server's URL.
	Resource string `json:"resource"`
	// ExpiresAt repeats the sealed value's own expiry, which opening does not
	// return.
	ExpiresAt int64 `json:"expiresAt"`
}

func (p pendingRequest) wire(random string, expires time.Time) pendingWire {
	wire := pendingWire{
		ClientID: p.clientID.String(), ClientName: p.clientName.String(), RedirectURI: p.redirectURI.String(),
		CodeChallenge: p.challenge.String(), Resource: p.resource.String(), Scope: p.scope.String(),
		Random: random, ExpiresAt: expires.Unix(),
	}

	if p.state != nil {
		wire.State = p.state.String()
	}

	if p.nonce != nil {
		wire.Nonce = p.nonce.String()
	}

	return wire
}

// optional parses raw with parse when it is present; absent is "".
func optional[T any](raw string, parse func(string) (T, error)) (*T, error) {
	if raw == "" {
		return nil, nil //nolint:nilnil // absent is a value, and a nil pointer is how the request says so
	}

	parsed, err := parse(raw)
	if err != nil {
		return nil, err
	}

	return &parsed, nil
}

// Why a payload's bookkeeping members were refused, for the log only.
var (
	errRandom = errors.New("the random value is not 16 bytes of unpadded base64url")
	errExpiry = errors.New("the expiry is not a positive integer a browser holds exactly")
)

func (w pendingWire) checkBookkeeping() error {
	random, err := base64.RawURLEncoding.Strict().DecodeString(w.Random)

	switch {
	case err != nil || len(random) != randomBytes:
		return errRandom
	case w.ExpiresAt <= 0 || w.ExpiresAt > maxExactInt:
		return errExpiry
	default:
		return nil
	}
}

func parseScopes(raw string, present bool, target input.ResourceID) (input.OAuthScopes, error) {
	scopes, err := input.ParseOAuthScopes(raw, present, target.Resource())
	if err != nil {
		return input.OAuthScopes{}, fmt.Errorf("scope: %w", err)
	}

	return scopes, nil
}

// trustedClient reports whether the request is from the trusted client
// (audience.Table.Trusted).
func (p pendingRequest) trustedClient(table audience.Table) bool {
	return table.Trusted(p.clientID.String())
}

func requireResourceScope(scope input.OAuthScopes) error {
	if len(scope.Resource()) == 0 {
		return errNoResourceScope
	}

	return nil
}

// parse reads every member of the payload through its parser again, because a
// sealed value may predate a change of bound or table. Any failure is
// CodeInvalidPending, with every cause in the log.
func (w pendingWire) parse(table audience.Table) result.Result[pendingRequest] {
	clientID, idErr := input.ParseClientID(w.ClientID, table)
	name, nameErr := input.ParseClientName(w.ClientName)
	redirectURI, redirectErr := input.ParseRedirectURI(w.RedirectURI)
	code, codeErr := input.ParseCodeChallenge(w.CodeChallenge)
	state, stateErr := optional(w.State, input.ParseState)
	nonce, nonceErr := optional(w.Nonce, input.ParseNonce)
	target, targetErr := input.ParseResourceID(w.Resource, table)
	scopes, scopeErr := parseScopes(w.Scope, true, target)

	// The ceiling is applied again, against the table of now.
	err := errors.Join(
		idErr, nameErr, redirectErr, codeErr, stateErr, nonceErr, targetErr, scopeErr,
		requireResourceScope(scopes), w.checkBookkeeping(), ceilingOfSealed(table, clientID, target, scopes, errors.Join(
			idErr, targetErr, scopeErr)))
	if err != nil {
		return result.Fail[pendingRequest](invalidPending(err))
	}

	return result.Ok(pendingRequest{
		clientID: clientID, clientName: name, redirectURI: redirectURI, challenge: code,
		state: state, nonce: nonce, resource: target, scope: scopes, expiresAt: w.ExpiresAt,
	})
}

// ceilingOfSealed applies ceiling when everything parsed; a parse failure is
// already an error of its own.
func ceilingOfSealed(
	table audience.Table, client input.ClientID, target input.ResourceID, scopes input.OAuthScopes, parseErr error,
) error {
	if parseErr != nil {
		return parseErr
	}

	return ceiling(table, client, target, scopes)
}

func invalidPending(cause error) *apierr.Error {
	return apierr.New(apierr.BadRequest, CodeInvalidPending,
		"the authorization request is not valid or has expired; start again from the application").WithCause(cause)
}

// seal returns p as the text the UI is sent: the payload sealed with the request
// key until PendingLifetime from now, as unpadded base64url.
func (d Deps) seal(cfg config.Config, p pendingRequest, now time.Time) result.Result[string] {
	random := make([]byte, randomBytes)

	_, err := io.ReadFull(d.Entropy, random)
	if err != nil {
		return result.Fail[string](failure(oauthServerError, err))
	}

	expires := now.Add(PendingLifetime)
	payload := encode(p.wire(base64.RawURLEncoding.EncodeToString(random), expires))

	return result.Of(challenge.Seal(cfg.OAuthRequestKey, expires, payload)).
		MapErr(refusing(oauthServerError)).
		Map(base64.RawURLEncoding.EncodeToString)
}

// opened is a pending request read back from the text the UI sent.
type opened struct {
	request pendingRequest
	// sealed is the value as sent, whose SHA-256 a grant records as its
	// single-use guard.
	sealed []byte
}

// Why the text of a pending request was refused before opening, for the log only.
var (
	errPendingTooLong  = errors.New("the pending request is longer than any sealed value")
	errPendingEncoding = errors.New("the pending request is not unpadded base64url")
)

// open reads the pending request back from raw. Anything that is not exactly what
// seal returned, or has expired, is CodeInvalidPending.
func (d Deps) open(cfg config.Config, raw string, now time.Time) result.Result[opened] {
	table := d.table(cfg)

	return decodePending(raw).
		Then(func(sealed []byte) (opened, error) {
			return result.Of(challenge.OpenSealed(cfg.OAuthRequestKey, sealed, now, PendingLifetime)).
				MapErr(func(cause error) error { return invalidPending(cause) }).
				Then(func(payload []byte) (pendingWire, error) {
					return httpapi.Decode[pendingWire](httpapi.Request{Body: payload}).
						MapErr(func(cause error) error { return invalidPending(cause) }).Get()
				}).
				Then(func(wire pendingWire) (pendingRequest, error) { return wire.parse(table).Get() }).
				Map(func(request pendingRequest) opened { return opened{request: request, sealed: sealed} }).
				Get()
		})
}

// decodePending decodes in the one canonical spelling, so the hash a grant
// records is of what was signed.
func decodePending(raw string) result.Result[[]byte] {
	if len(raw) > base64.RawURLEncoding.EncodedLen(challenge.MaxSealedLen) {
		return result.Fail[[]byte](invalidPending(errPendingTooLong))
	}

	// The decoder skips CR and LF, so they must be refused separately.
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || strings.ContainsAny(raw, "\r\n") {
		return result.Fail[[]byte](invalidPending(errors.Join(errPendingEncoding, err)))
	}

	return result.Ok(sealed)
}
