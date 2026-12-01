package orgs

import (
	"errors"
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

// Error codes of the routes. They are stable: clients may match on them.
const (
	CodeOrgNotFound = "org_not_found"

	CodeMemberNotFound = "member_not_found"

	CodeNotAdmin = "org_admin_required"

	CodeSandboxExpired = "sandbox_expired"

	CodeNotStandard = "org_not_standard"

	CodeNotSandbox = "org_not_sandbox"

	CodeSandboxLimit = "sandbox_limit_reached"

	CodeLastAdmin = "org_last_admin"

	CodeMemberRevoked = "member_revoked"

	// CodeLastPlatformAdmin is the code the account routes use for the same refusal.
	CodeLastPlatformAdmin = "user_last_admin"

	CodePlatformAdminProtected = "platform_admin_protected"

	CodeSelfRevoke = "self_revoke_refused"
)

const (
	orgCollectionPath = "/api/org"
	orgItemPath       = "/api/org/{id}"
	orgMemberPath     = "/api/org/{id}/member"
	memberItemPath    = "/api/member/{id}"
)

const maxBody = 8 << 10

const maxSmallBody = 1 << 10

// Routes returns the organization routes (docs/orgs_design.md). Every route that
// changes something refuses agents; none opts in to a sandbox. Five routes take
// an OAuth access token (docs/oauth_design.md). It panics when a dependency is
// nil.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "NewID": deps.NewID == nil,
	} {
		if missing {
			panic("orgs: Deps." + name + " is required")
		}
	}

	return []auth.Route{
		declare(http.MethodPost, orgCollectionPath, maxBody,
			auth.Needs(scope.SandboxCreate).WithoutAgents().FromOAuth(), deps.createSandbox),
		declare(http.MethodGet, orgCollectionPath, maxSmallBody, auth.Needs(scope.OrgRead).FromOAuth(), deps.listOrgs),
		declare(http.MethodGet, orgItemPath, maxSmallBody, auth.Needs(scope.OrgRead).FromOAuth(), deps.getOrg),
		declare(http.MethodPatch, orgItemPath, maxBody,
			auth.Needs(scope.OrgUpdate).WithoutAgents().FromOAuth(), deps.renameOrg),
		declare(http.MethodDelete, orgItemPath, maxSmallBody,
			auth.Needs(scope.SandboxRevoke).WithoutAgents().FromOAuth(), deps.deleteSandbox),
		declare(http.MethodPost, "/api/org/{id}/directory", maxSmallBody,
			auth.Needs(scope.DirectoryRead).FromOAuth(), deps.directory),
		declare(http.MethodGet, orgMemberPath, maxSmallBody, auth.Needs(scope.MemberRead).FromOAuth(), deps.listMembers),
		declare(http.MethodPatch, memberItemPath, maxSmallBody,
			auth.Needs(scope.MemberUpdate).WithoutAgents().FromOAuth(), deps.setMemberAdmin),
		declare(http.MethodDelete, memberItemPath, maxSmallBody,
			auth.Needs(scope.MemberRevoke).WithoutAgents().FromOAuth(), deps.revokeMember),
	}
}

func declare(
	method, path string, limit int64, access auth.Access, handle func(*auth.Call) result.Result[httpapi.Response],
) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: limit, Credential: auth.Authenticated, Access: access, Handle: handle,
	}
}

// Status is derived from the row and the clock, never stored.
type Status string

// Statuses.
const (
	StatusActive Status = "active"

	StatusExpired Status = "expired"

	// StatusDeleted appears only in the response to deleting a sandbox.
	StatusDeleted Status = "deleted"
)

// Org is one organization or sandbox as a caller who may see it is shown it.
type Org struct {
	ID string `json:"id"`

	// Kind is "standard" or "sandbox".
	Kind string `json:"kind"`
	Name string `json:"name"`

	CreatedBy string `json:"createdBy"`

	// CreatedAt is in Unix seconds.
	CreatedAt int64 `json:"createdAt"`

	// ExpiresAt is absent for a standard organization.
	ExpiresAt *int64 `json:"expiresAt,omitempty"`

	Status Status `json:"status"`
}

func presentOrg(stored store.Org, now time.Time) Org {
	status := StatusActive
	if !stored.Active(now) {
		status = StatusExpired
	}

	return Org{
		ID: stored.ID, Kind: stored.Kind, Name: stored.Name, CreatedBy: stored.CreatedBy, CreatedAt: stored.CreatedAt,
		ExpiresAt: stored.ExpiresAt, Status: status,
	}
}

// Member is one member of a standard organization.
type Member struct {
	// Name is present for active, same-organization directory profiles with a display name.
	Name string `json:"name,omitempty"`

	ID string `json:"id"`

	OrgID string `json:"orgId"`

	// Admin is never true for a revoked member.
	Admin bool `json:"admin"`

	// Status is "active" or "revoked".
	Status string `json:"status"`

	// CreatedAt is in Unix seconds.
	CreatedAt int64 `json:"createdAt"`

	RevokedAt *int64 `json:"revokedAt,omitempty"`
}

const (
	memberActive  = "active"
	memberRevoked = "revoked"
)

func presentMember(stored store.Member) Member {
	status := memberActive
	if stored.RevokedAt != nil {
		status = memberRevoked
	}

	return Member{
		Name: stored.Name,
		ID:   stored.ID, OrgID: stored.OrgID, Admin: stored.Admin && stored.RevokedAt == nil, Status: status,
		CreatedAt: stored.CreatedAt,
		RevokedAt: stored.RevokedAt,
	}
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

func ok[T any](body T) httpapi.Response { return httpapi.JSON(http.StatusOK, body) }

func created[T any](body T) httpapi.Response { return httpapi.JSON(http.StatusCreated, body) }

// outcome maps what the store says about a request to the client's answer;
// notFound is the 404 of the resource the route is about.
func outcome(err error, notFound func(error) *apierr.Error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return notFound(err)
	case errors.Is(err, store.ErrAccountRevoked):
		return auth.Unauthenticated(err) //nolint:wrapcheck // the boundary's own classified 401, with err as its cause
	default:
		return forbidden(err)
	}
}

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
		return conflict(err)
	}
}

func conflict(err error) error {
	switch {
	case errors.Is(err, store.ErrExpired):
		return refuse(apierr.Conflict, CodeSandboxExpired, "the sandbox has expired", err)
	case errors.Is(err, store.ErrNotStandard):
		return refuse(apierr.Conflict, CodeNotStandard, "a sandbox has no members", err)
	case errors.Is(err, store.ErrNotSandbox):
		return refuse(apierr.Conflict, CodeNotSandbox, "only a sandbox can be deleted", err)
	case errors.Is(err, store.ErrMemberRevoked):
		return refuse(apierr.Conflict, CodeMemberRevoked, "a revoked member cannot be made an administrator", err)
	case errors.Is(err, store.ErrLastOrgAdmin):
		return refuse(apierr.Conflict, CodeLastAdmin, "an organization must keep an administrator", err)
	case errors.Is(err, store.ErrLastAdmin):
		return refuse(apierr.Conflict, CodeLastPlatformAdmin, "the last active administrator cannot be revoked", err)
	default:
		return err
	}
}

func asOrg(err error) error { return outcome(err, noSuchOrg) }

func asMember(err error) error { return outcome(err, noSuchMember) }

func refuse(kind apierr.Kind, code, description string, cause error) *apierr.Error {
	return apierr.New(kind, code, description).WithCause(cause)
}

func noSuchOrg(cause error) *apierr.Error {
	return refuse(apierr.NotFound, CodeOrgNotFound, "no such organization", cause)
}

func noSuchMember(cause error) *apierr.Error {
	return refuse(apierr.NotFound, CodeMemberNotFound, "no such member", cause)
}
