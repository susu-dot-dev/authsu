package oauth

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// CodeGrantNotFound is a grant the user does not have, whether it does not exist
// or is someone else's.
const CodeGrantNotFound = "grant_not_found"

func grantRoute(
	method, path string, access auth.Access, handle func(*auth.Call) result.Result[httpapi.Response],
) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: MaxGrantQuery, Credential: auth.Authenticated, Access: access,
		Handle: handle,
	}
}

// AgentRef is the agent that holds a grant, as the user sees it.
type AgentRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// GrantView is one of a user's grants as the user sees it. It never carries a
// token or a hash.
type GrantView struct {
	ID string `json:"id"`

	// Agent is absent for a grant the user holds.
	Agent *AgentRef `json:"agent,omitempty"`

	ClientID   string `json:"clientId"`
	ClientName string `json:"clientName"`

	Resource string   `json:"resource"`
	Scopes   []string `json:"scopes"`
	OpenID   bool     `json:"openid"`

	// The times are Unix seconds; RevokedAt is absent if not revoked.
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt"`
	RevokedAt *int64 `json:"revokedAt,omitempty"`
}

func presentGrant(stored store.Grant) GrantView {
	names := strings.Split(stored.Scope, " ")

	var agent *AgentRef
	if stored.AgentID != "" {
		agent = &AgentRef{ID: stored.AgentID, Name: stored.AgentName}
	}

	return GrantView{
		ID: stored.ID, Agent: agent,
		ClientID: stored.ClientID, ClientName: stored.ClientName, Resource: stored.Resource,
		Scopes: slices.DeleteFunc(slices.Clone(names), func(name string) bool { return name == input.OpenIDScope }),
		OpenID: slices.Contains(names, input.OpenIDScope), CreatedAt: stored.CreatedAt, ExpiresAt: stored.ExpiresAt,
		RevokedAt: stored.RevokedAt,
	}
}

// GrantList is one page of grants, newest first.
type GrantList struct {
	Grants []GrantView `json:"grants"`

	// Next is the cursor of the following page, absent on the last.
	Next string `json:"next,omitempty"`
}

type page struct {
	cursor input.Cursor
	limit  input.PageLimit
}

// parsePage reads the limit and cursor; a repeated parameter is refused, because
// which value wins differs between layers.
func parsePage(query map[string][]string) result.Result[page] {
	return result.Of(input.ParsePageLimit(query["limit"])).
		Map(func(limit input.PageLimit) page { return page{limit: limit} }).
		Then(func(p page) (page, error) {
			return result.Of(input.ParseCursor(query["cursor"])).
				Map(func(cursor input.Cursor) page {
					p.cursor = cursor

					return p
				}).
				Get()
		})
}

// listGrants answers GET /api/grant: the caller's grants, revoked and expired
// ones included, and those whose code was not yet exchanged.
func (d Deps) listGrants(call *auth.Call) result.Result[httpapi.Response] {
	return parsePage(call.Request.Query).
		Then(func(p page) (store.GrantPage, error) {
			return d.Store.ListGrants(call.Request.Context, call.Principal.UserID, p.cursor, p.limit)
		}).
		Map(func(stored store.GrantPage) GrantList {
			out := GrantList{Grants: make([]GrantView, 0, len(stored.Grants)), Next: stored.Next}

			for _, grant := range stored.Grants {
				out.Grants = append(out.Grants, presentGrant(grant))
			}

			return out
		}).
		Map(func(out GrantList) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func (d Deps) getGrant(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(d.Store.GetGrant(call.Request.Context, call.Principal.UserID, call.ID())).
		MapErr(grantNotFound).
		Map(presentGrant).
		Map(func(out GrantView) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

// revokeGrant answers DELETE /api/grant/{id}. It is idempotent, and does not
// touch the agent that holds the grant.
func (d Deps) revokeGrant(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()
	event := call.AuditOf(store.EventGrantRevoke, d.NewID(), now, call.ID().String())

	return result.Of(d.Store.RevokeGrant(call.Request.Context, call.Principal.UserID, call.ID(), now, event)).
		MapErr(grantNotFound).
		Map(presentGrant).
		Map(func(out GrantView) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

// grantNotFound turns the store's ErrNotFound into the 404; another user's grant
// is indistinguishable from one that does not exist.
func grantNotFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return noSuchGrant(err)
	}

	return err
}

func noSuchGrant(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodeGrantNotFound, "no such grant").WithCause(cause)
}
