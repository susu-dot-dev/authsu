package users

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// Error codes of this package. They are stable: clients may match on them.
const (
	// CodeNotFound means there is no account with the id.
	CodeNotFound = "user_not_found"
	// CodeLastAdmin means the account is the last active administrator.
	CodeLastAdmin = "user_last_admin"
	// CodeNotAdmin means the caller does not administer the account's organization.
	CodeNotAdmin = "org_admin_required"
	// CodePlatformAdminProtected means only a platform administrator may revoke a platform administrator.
	CodePlatformAdminProtected = "platform_admin_protected"
	// CodeSelfRevoke means an organization administrator may not revoke themself.
	CodeSelfRevoke = "self_revoke_refused"
)

// Status is where an account stands, derived from the row.
type Status string

// Statuses.
const (
	// StatusActive means the account can log in.
	StatusActive Status = "active"
	// StatusRevoked means it was revoked, which is final.
	StatusRevoked Status = "revoked"
)

// User is one account as an admin sees it. It never carries the WebAuthn user
// handle.
type User struct {
	ID   string `json:"id"`
	Role string `json:"role"`
	// InvitationID is the invitation the account was created from.
	InvitationID string `json:"invitationId"`
	Name         string `json:"name,omitempty"`
	Email        string `json:"email,omitempty"`
	Picture      string `json:"picture,omitempty"`
	Status       Status `json:"status"`
	// RevokedAt is absent when the account is not revoked.
	RevokedAt *int64 `json:"revokedAt,omitempty"`
	// CreatedAt is in Unix seconds.
	CreatedAt int64 `json:"createdAt"`
}

// ListResponse is the body of GET /api/user: one page, newest first.
type ListResponse struct {
	Users []User `json:"users"`

	// Next is the cursor of the following page; absent on the last page.
	Next string `json:"next,omitempty"`
}

type page struct {
	cursor input.Cursor
	limit  input.PageLimit
}

// parsePage reads the limit and cursor from the query. A repeated parameter is
// refused rather than guessed.
func parsePage(query map[string][]string) result.Result[page] {
	return result.Of(input.ParsePageLimit(query["limit"])).
		Map(func(limit input.PageLimit) page { return page{limit: limit} }).
		Then(func(p page) (page, error) {
			return result.Of(input.ParseCursor(query["cursor"])).
				Map(func(cursor input.Cursor) page { p.cursor = cursor; return p }).
				Get()
		})
}

type handlers struct {
	store  Store
	now    func() time.Time
	notify syncout.Notifier
	drain  func(context.Context)
}

// list answers GET /api/user.
func (h handlers) list(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return parsePage(call.Request.Query).
			Then(func(p page) (store.UserPage, error) {
				return h.store.ListUsers(call.Request.Context, p.cursor, p.limit)
			}).
			Map(func(stored store.UserPage) ListResponse { return presentAll(cfg.API.String, stored) }).
			Map(ok).
			Get()
	})
}

// self answers GET /api/user/me: the caller's own account, read again so it is
// shown as an administrator sees any account.
func (h handlers) self(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return result.Of(input.ParseID(call.Principal.UserID)).
			Then(func(id input.ID) (store.User, error) { return h.store.GetUser(call.Request.Context, id) }).
			MapErr(outcome).
			Map(func(stored store.User) User { return present(cfg.API.String, stored) }).
			Map(ok).
			Get()
	})
}

// get answers GET /api/user/{id}.
func (h handlers) get(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return result.Of(h.store.GetUser(call.Request.Context, call.ID())).
			MapErr(outcome).
			Map(func(stored store.User) User { return present(cfg.API.String, stored) }).
			Map(ok).
			Get()
	})
}

// revokeSubject is what an approval of a revocation covers.
type revokeSubject struct {
	Action string `json:"action"`
	User   string `json:"user"`
}

// parseRevoke is the route's parse: the account is named by the id the boundary parsed.
func parseRevoke(call *auth.Call) (input.ID, auth.Asked, error) {
	id := call.ID()

	return id, auth.Asked{
		Subject: revokeSubject{Action: "revoke an account", User: id.String()}, Target: auth.PlatformTarget(),
	}, nil
}

// revoke answers DELETE /api/user/{id}. Revoking a revoked account succeeds and
// reports the earlier time.
func (h handlers) revoke(call *auth.Call, id input.ID) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		now := h.now()
		// The event is in the history of the account revoked, with the administrator as its actor.
		event := call.Audit(store.EventUserRevoke).For(id.String()).Target(id.String())

		return result.Of(h.store.RevokeUser(call.Request.Context, id, call.Principal.PlatformCaller(), now, event)).
			MapErr(outcome).
			Map(func(stored store.User) User {
				h.notify(call.Request.Context, syncout.User(stored.ID))
				h.drain(call.Request.Context)

				return present(cfg.API.String, stored)
			}).
			Map(ok).
			Get()
	})
}

func ok[T any](body T) httpapi.Response { return httpapi.JSON(http.StatusOK, body) }

// outcome maps the store's business outcomes to client errors.
func outcome(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return refuse(apierr.NotFound, CodeNotFound, "no such user", err)
	case errors.Is(err, store.ErrAccountRevoked):
		// The caller was revoked after the request was authenticated.
		return auth.Unauthenticated(err) //nolint:wrapcheck // the boundary's own classified 401, with err as its cause
	case errors.Is(err, store.ErrLastAdmin):
		return refuse(apierr.Conflict, CodeLastAdmin, "the last active administrator cannot be revoked", err)
	default:
		return forbidden(err)
	}
}

// forbidden maps the refusals of a caller who may see the account but may not revoke it.
func forbidden(err error) error {
	switch {
	case errors.Is(err, store.ErrNotAdmin):
		return refuse(apierr.Forbidden, CodeNotAdmin, "administering the organization is required", err)
	case errors.Is(err, store.ErrPlatformAdminTarget):
		return refuse(apierr.Forbidden, CodePlatformAdminProtected,
			"only a platform administrator may revoke a platform administrator", err)
	case errors.Is(err, store.ErrSelfRevoke):
		return refuse(apierr.Forbidden, CodeSelfRevoke, "an organization administrator may not revoke themself", err)
	default:
		return err
	}
}

func refuse(kind apierr.Kind, code, description string, cause error) *apierr.Error {
	return apierr.New(kind, code, description).WithCause(cause)
}

func presentAll(apiOrigin string, stored store.UserPage) ListResponse {
	out := ListResponse{Users: make([]User, 0, len(stored.Users)), Next: stored.Next}

	for _, user := range stored.Users {
		out.Users = append(out.Users, present(apiOrigin, user))
	}

	return out
}

func present(apiOrigin string, stored store.User) User {
	status := StatusActive
	if stored.RevokedAt != nil {
		status = StatusRevoked
	}

	return User{
		ID:           stored.ID,
		Role:         stored.Role,
		InvitationID: stored.InvitationID,
		Name:         stored.Name,
		Email:        stored.Email,
		Picture:      media.FormatURL(apiOrigin, stored.Picture),
		Status:       status,
		RevokedAt:    stored.RevokedAt,
		CreatedAt:    stored.CreatedAt,
	}
}
