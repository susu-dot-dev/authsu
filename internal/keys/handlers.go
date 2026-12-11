package keys

import (
	"errors"
	"fmt"
	"net/http"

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
)

const (
	collectionPath = "/api/key"
	itemPath       = "/api/key/{id}"
)

// MaxBody is the largest request body any key route reads, in bytes.
const MaxBody = 8 << 10

// Routes returns the key routes. Issuing, renaming and revoking refuse agents: a key is a credential.
// It panics when a dependency is nil.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "NewID": deps.NewID == nil, "Entropy": deps.Entropy == nil,
		"IssueUserAPIKey": deps.IssueUserAPIKey == nil,
	} {
		if missing {
			panic("keys: Deps." + name + " is required")
		}
	}

	return []auth.Route{
		declare(http.MethodGet, collectionPath, auth.Needs(scope.KeyRead), deps.list),
		declare(http.MethodPost, collectionPath, auth.Needs(scope.KeyCreate).Sessions().WithoutAgents(), deps.create),
		declare(http.MethodGet, itemPath, auth.Needs(scope.KeyRead), deps.get),
		declare(http.MethodPatch, itemPath, auth.Needs(scope.KeyUpdate).WithoutAgents(), deps.patch),
		declare(http.MethodDelete, itemPath, auth.Needs(scope.KeyRevoke).WithoutAgents(), deps.revoke),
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
}

// CreateResponse is the body of a created key. Token is the only time the key's
// token is returned.
type CreateResponse struct {
	Key

	Token string `json:"token"`
}

type request struct {
	name     input.KeyName
	scopes   scope.List
	lifetime input.KeyLifetime
}

func parseCreate(body createBody) result.Result[request] {
	return result.Of(input.ParseKeyName(body.Name)).
		Map(func(name input.KeyName) request { return request{name: name} }).
		Then(func(req request) (request, error) {
			return parseScopes(body.Scopes).
				Map(func(scopes scope.List) request { req.scopes = scopes; return req }).
				Get()
		}).
		Then(func(req request) (request, error) {
			return parseLifetime(body.LifetimeDays).
				Map(func(lifetime input.KeyLifetime) request { req.lifetime = lifetime; return req }).
				Get()
		})
}

func parseScopes(raw *[]string) result.Result[scope.List] {
	if raw == nil {
		return result.Ok(DefaultScopes())
	}

	return result.Of(input.ParseScopeList(*raw)).
		Map(func(parsed input.ScopeList) scope.List { return parsed.List() })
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
	scopes scope.List
}

func (d Deps) create(call *auth.Call) result.Result[httpapi.Response] {
	return httpapi.Decode[createBody](call.Request).
		Then(func(body createBody) (request, error) { return parseCreate(body).Get() }).
		Then(func(req request) (creation, error) { return d.plan(call, req).Get() }).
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

	return result.Ok(creation{
		key: store.NewKey{
			ID: issued.ID, Owner: call.Principal.UserID, Name: req.name, Scope: req.scopes.JSON(),
			Hash: issued.Hash, ExpiresAt: issued.ExpiresAt, MaxActive: MaxKeysPerUser, CreatedAt: now,
			Audit: call.Audit(store.EventKeyCreate).Target(issued.ID),
		},
		token:  issued.Token,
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
		Token: plan.token,
	}
}

// patchBody is the body of PATCH /api/key/{id}: the name is all that can change.
type patchBody struct {
	Name string `json:"name"`
}

func (d Deps) patch(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return httpapi.Decode[patchBody](call.Request).
		Then(func(body patchBody) (input.KeyName, error) { return input.ParseKeyName(body.Name) }).
		Then(func(name input.KeyName) (store.Key, error) {
			return d.Store.RenameKey(call.Request.Context, call.Principal.UserID, call.ID(), name, now)
		}).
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

func (d Deps) revoke(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	event := call.Audit(store.EventKeyRevoke).Target(call.ID().String())

	return result.Of(d.Store.RevokeKey(
		call.Request.Context, call.Principal.UserID, call.ID(), call.Principal.SecretID, now, event)).
		MapErr(notFound).
		Map(func(stored store.Key) Key { return present(stored, now) }).
		Map(func(out Key) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}
