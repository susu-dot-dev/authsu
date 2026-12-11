package keys

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Error codes of the key routes. They are stable: clients may match on them.
const (
	CodeNotFound = "key_not_found"

	CodeLimit = "key_limit_reached"

	CodeKeyFailed = "key_issue_failed"

	CodeInactive = "key_inactive"

	CodeScopesExceeded = "key_scopes_exceeded"
)

const (
	collectionPath = "/api/key"
	itemPath       = "/api/key/{id}"
)

// MaxBody is the largest request body any key route reads, in bytes.
const MaxBody = 8 << 10

// Routes returns the key routes. Issuing, renaming and revoking each need the owner's approval of the exact request,
// so a key is only ever made or ended with the person present, whoever asks and by whatever credential; an agent or
// an OAuth access token may ask for one (docs/approval_design.md). It panics when a dependency is nil.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "NewID": deps.NewID == nil, "Entropy": deps.Entropy == nil,
		"IssueUserAPIKey": deps.IssueUserAPIKey == nil, "Seal": deps.Seal == nil,
	} {
		if missing {
			panic("keys: Deps." + name + " is required")
		}
	}

	return []auth.Route{
		declare(http.MethodGet, collectionPath, auth.Needs(scope.KeyRead).FromOAuth(), deps.list),
		gated(http.MethodPost, collectionPath, auth.Needs(scope.KeyCreate).FromOAuth(),
			auth.WithApproval(auth.LevelUser(), deps.parseCreateRequest, refuseKey, deps.create)),
		declare(http.MethodGet, itemPath, auth.Needs(scope.KeyRead).FromOAuth(), deps.get),
		gated(http.MethodPatch, itemPath, auth.Needs(scope.KeyUpdate).FromOAuth(),
			auth.WithApproval(auth.LevelUser(), parsePatchRequest, refuseKey, deps.patch)),
		gated(http.MethodDelete, itemPath, auth.Needs(scope.KeyRevoke).FromOAuth(),
			auth.WithApproval(auth.LevelUser(), parseRevokeRequest, refuseKey, deps.revoke)),
	}
}

// refuseKey is the answer to an owner who may not ask for an approval over a key: the route's own 404, which is the
// same whether the key is another's, unknown, or an agent's.
func refuseKey(err error) error { return noSuchKey(err) }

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

// ListResponse is the body of GET /api/key: one page, newest first.
type ListResponse struct {
	Keys []Key `json:"keys"`

	// Next is the cursor of the following page; absent on the last.
	Next string `json:"next,omitempty"`
}

type page struct {
	cursor input.Cursor
	limit  input.PageLimit
}

func parsePage(query map[string][]string) result.Result[page] {
	return result.Of(input.ParsePageLimit(query["limit"])).
		Map(func(limit input.PageLimit) page { return page{limit: limit} }).
		Then(func(p page) (page, error) {
			return result.Of(input.ParseCursor(query["cursor"])).
				Map(func(cursor input.Cursor) page { p.cursor = cursor; return p }).
				Get()
		})
}

func (d Deps) list(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return parsePage(call.Request.Query).
		Then(func(p page) (store.KeyPage, error) {
			return d.Store.ListKeys(call.Request.Context, call.Principal.UserID, p.cursor, p.limit)
		}).
		Map(func(stored store.KeyPage) ListResponse {
			out := ListResponse{Keys: make([]Key, 0, len(stored.Keys)), Next: stored.Next}

			for _, key := range stored.Keys {
				out.Keys = append(out.Keys, present(key, now))
			}

			return out
		}).
		Map(func(out ListResponse) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func (d Deps) get(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return result.Of(d.Store.GetKey(call.Request.Context, call.Principal.UserID, call.ID())).
		MapErr(notFound).
		Map(func(stored store.Key) Key { return present(stored, now) }).
		Map(func(out Key) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func notFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return noSuchKey(err)
	}

	return err
}

func noSuchKey(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodeNotFound, "no such key").WithCause(cause)
}

type createBody struct {
	Name string `json:"name"`

	// Scopes is absent for the default; an empty list is a credential that can
	// use only routes needing no scope (docs/permissions_design.md).
	Scopes *[]string `json:"scopes" maxitems:"32"`

	// LifetimeDays is absent for input.DefaultKeyLifetimeDays.
	LifetimeDays *int64 `json:"lifetimeDays"`

	// PublicKey is what the key's token is sealed to (input.PublicKey). Only a session may omit it.
	PublicKey *string `json:"publicKey"`
}

// CreateResponse is the body of a created key. Token is the only time the key's
// token is returned, and is absent when Sealed is present.
type CreateResponse struct {
	Key

	Token string `json:"token,omitempty"`

	// Sealed is the token sealed to the request's public key.
	Sealed string `json:"sealed,omitempty"`
}

type request struct {
	name     input.KeyName
	scopes   scope.Issued
	lifetime input.KeyLifetime
	// recipient is the zero value when the token is returned as it is.
	recipient input.PublicKey
}

func parseCreate(who auth.Principal, body createBody) result.Result[request] {
	return result.Of(input.ParseKeyName(body.Name)).
		Map(func(name input.KeyName) request { return request{name: name} }).
		Then(func(req request) (request, error) {
			return parseScopes(who, body.Scopes).
				Map(func(scopes scope.Issued) request { req.scopes = scopes; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return parseLifetime(body.LifetimeDays).
				Map(func(lifetime input.KeyLifetime) request { req.lifetime = lifetime; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return auth.Recipient(who, body.PublicKey).
				Map(func(to input.PublicKey) request { req.recipient = to; return req }).
				Get()
		})
}

// parseScopes bounds the requested list by who asks, so a key never holds more than the credential that created it.
func parseScopes(who auth.Principal, raw *[]string) result.Result[scope.Issued] {
	var requested *scope.List

	if raw != nil {
		parsed, err := input.ParseScopeList(*raw)
		if err != nil {
			return result.Fail[scope.Issued](err)
		}

		list := parsed.List()
		requested = &list
	}

	return who.Issue(auth.Strict, requested, DefaultScopes()).
		MapErr(func(cause error) error { return scopesExceeded(cause) })
}

// scopesExceeded is the answer to Issue, whose only refusal is a list beyond the bound.
func scopesExceeded(cause error) *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeScopesExceeded,
		"the new key may only hold scopes the creating credential and its agent hold").WithCause(cause)
}

func parseLifetime(raw *int64) result.Result[input.KeyLifetime] {
	if raw == nil {
		return result.Ok(input.DefaultKeyLifetime())
	}

	return result.Of(input.ParseKeyLifetime(*raw))
}

type creation struct {
	key    store.NewKey
	token  string
	sealed string
	scopes scope.Issued
}

// createSubject is what an approval of issuing a key covers: the name and what the key may do, so an approval cannot
// be spent on a key that can do more, and the lifetime.
type createSubject struct {
	Action       string   `json:"action"`
	Name         string   `json:"name"`
	Scopes       []string `json:"scopes"`
	LifetimeDays int64    `json:"lifetimeDays"`
	// SealedTo is the key the token is sealed to, so an approval cannot send it to another.
	SealedTo string `json:"sealedTo,omitempty"`
}

// parseCreateRequest is the create route's parse: the body into a request, and the subject the approval covers.
func (d Deps) parseCreateRequest(call *auth.Call) (request, auth.Asked, error) {
	req, err := httpapi.Decode[createBody](call.Request).
		Then(func(body createBody) (request, error) { return parseCreate(call.Principal, body).Get() }).
		Get()
	if err != nil {
		return request{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	subject := createSubject{
		Action: "issue an API key", Name: req.name.String(), Scopes: req.scopes.Claim(),
		LifetimeDays: int64(req.lifetime.Duration() / day), SealedTo: req.recipient.String(),
	}

	return req, auth.Asked{Subject: subject, Target: auth.NoTarget()}, nil
}

// day is the unit of a lifetime: input.ParseKeyLifetime accepts only whole multiples of it.
const day = 24 * time.Hour

func (d Deps) create(call *auth.Call, req request) result.Result[httpapi.Response] {
	return d.plan(call, req).
		Then(func(plan creation) (creation, error) {
			return plan, d.Store.CreateKey(call.Request.Context, plan.key)
		}).
		MapErr(limitReached).
		Map(respondCreated).
		Map(func(out CreateResponse) httpapi.Response { return httpapi.JSON(http.StatusCreated, out) })
}

func (d Deps) plan(call *auth.Call, req request) result.Result[creation] {
	now := d.Now()

	issued, err := d.IssueUserAPIKey(d.Entropy, d.NewID, now, req.lifetime.Duration())
	if err != nil {
		return result.Fail[creation](apierr.Wrap(err, apierr.Internal, CodeKeyFailed, "internal error"))
	}

	// Sealing is the last thing that can fail, so it stays before the write: a key that cannot be sealed to
	// creates nothing.
	sealed, err := auth.SealTo(d.Seal, req.recipient, issued.Token).Get()
	if err != nil {
		return result.Fail[creation](err)
	}

	token := issued.Token
	if sealed != "" {
		token = ""
	}

	return result.Ok(creation{
		key: store.NewKey{
			ID: issued.ID, Owner: call.Principal.UserID, Name: req.name, Scope: req.scopes,
			Hash: issued.Hash, ExpiresAt: issued.ExpiresAt, MaxActive: MaxKeysPerUser, CreatedAt: now,
			Audit: call.Audit(store.EventKeyCreate).Target(issued.ID),
		},
		token:  token,
		sealed: sealed,
		scopes: req.scopes,
	})
}

// limitReached maps the store's conflict to the limit error. The write cannot
// tell a full user from one revoked after authentication.
func limitReached(err error) error {
	if errors.Is(err, store.ErrConflict) {
		return atLimit(err)
	}

	return err
}

func atLimit(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeLimit,
		fmt.Sprintf("an account may have at most %d active keys", MaxKeysPerUser)).WithCause(cause)
}

func respondCreated(plan creation) CreateResponse {
	key := plan.key

	return CreateResponse{
		ID: key.ID, Name: key.Name.String(), Scopes: plan.scopes.Claim(), Status: StatusActive,
		ExpiresAt: key.ExpiresAt.Unix(), RevokedAt: nil, CreatedAt: key.CreatedAt.Unix(),
		Token: plan.token, Sealed: plan.sealed,
	}
}

// patchBody is the body of PATCH /api/key/{id}: the name is all that can change.
type patchBody struct {
	Name string `json:"name"`
}

// renameSubject is what an approval of renaming a key covers.
type renameSubject struct {
	Action string `json:"action"`
	Key    string `json:"key"`
	Name   string `json:"name"`
}

// parsePatchRequest is the rename route's parse: the key is named by the id the boundary parsed, and the new name by
// the body.
func parsePatchRequest(call *auth.Call) (input.KeyName, auth.Asked, error) {
	id := call.ID()

	name, err := httpapi.Decode[patchBody](call.Request).
		Then(func(body patchBody) (input.KeyName, error) { return input.ParseKeyName(body.Name) }).
		Get()
	if err != nil {
		return input.KeyName{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	return name, auth.Asked{
		Subject: renameSubject{Action: "rename an API key", Key: id.String(), Name: name.String()},
		Target:  auth.KeyTarget(id),
	}, nil
}

func (d Deps) patch(call *auth.Call, name input.KeyName) result.Result[httpapi.Response] {
	now := d.Now()

	event := call.Audit(store.EventKeyUpdate).Target(call.ID().String())

	return result.Of(d.Store.RenameKey(call.Request.Context, call.Principal.UserID, call.ID(), name, now, event)).
		MapErr(notFound).
		Check(func(key store.Key) error {
			if present(key, now).Status != StatusActive {
				return apierr.New(apierr.Conflict, CodeInactive, "the key is revoked or expired and cannot be changed")
			}

			return nil
		}).
		Map(func(stored store.Key) Key { return present(stored, now) }).
		Map(func(out Key) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

// revokeSubject is what an approval of revoking a key covers.
type revokeSubject struct {
	Action string `json:"action"`
	Key    string `json:"key"`
}

// parseRevokeRequest is the revoke route's parse: the key is named by the id the boundary parsed.
func parseRevokeRequest(call *auth.Call) (input.ID, auth.Asked, error) {
	id := call.ID()

	return id, auth.Asked{
		Subject: revokeSubject{Action: "revoke an API key", Key: id.String()}, Target: auth.KeyTarget(id),
	}, nil
}

func (d Deps) revoke(call *auth.Call, id input.ID) result.Result[httpapi.Response] {
	now := d.Now()

	event := call.Audit(store.EventKeyRevoke).Target(id.String())

	return result.Of(d.Store.RevokeKey(
		call.Request.Context, call.Principal.UserID, id, call.Principal.SecretID, now, event)).
		MapErr(notFound).
		Map(func(stored store.Key) Key { return present(stored, now) }).
		Map(func(out Key) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}
