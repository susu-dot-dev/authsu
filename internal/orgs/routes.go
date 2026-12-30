package orgs

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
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

// scoped is the handlers of the routes, for one reach: the plain routes act with the caller's own standing in
// their organizations, and the /api/admin routes act with a platform administrator's reach over every one. The
// handlers are the same; only which Caller they ask the store as differs, and it is the route's declaration that
// says which, never the credential.
type scoped struct {
	Deps

	caller func(*auth.Call) store.Caller
}

// Routes returns the organization routes (docs/orgs_design.md): the plain routes, and the same routes again under
// /api/admin for a platform administrator. None opts in to a sandbox. Every route takes an OAuth access token
// (docs/oauth_design.md). It panics when a dependency is nil.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "NewID": deps.NewID == nil,
		"Notify": deps.Notify == nil, "NotifyAndDrain": deps.NotifyAndDrain == nil,
	} {
		if missing {
			panic("orgs: Deps." + name + " is required")
		}
	}

	own := scoped{Deps: deps, caller: func(call *auth.Call) store.Caller { return call.Principal.Caller() }}
	platform := scoped{Deps: deps, caller: func(call *auth.Call) store.Caller { return call.Principal.PlatformCaller() }}

	return append(
		// The creator is a sandbox's only administrator, so deleting one is the user's own to do.
		own.routes(auth.LevelUser(), auth.LevelOrgAdmin(), orgPaths{
			collection: orgCollectionPath, item: orgItemPath, members: orgMemberPath, member: memberItemPath,
			directory: "/api/org/{id}/directory",
		}, false),
		platform.routes(auth.LevelPlatformAdmin(), auth.LevelPlatformAdmin(), orgPaths{
			collection: adminPath(orgCollectionPath), item: adminPath(orgItemPath),
			members: adminPath(orgMemberPath), member: adminPath(memberItemPath),
			directory: adminPath("/api/org/{id}/directory"),
		}, true)...,
	)
}

// adminPrefix is what the platform administrator's copy of each route is under: /api/admin/org, and so on. It
// replaces the /api of the plain route's path.
const adminPrefix = "/api/admin"

// adminPath is the platform administrator's copy of a plain route's path.
func adminPath(plain string) string { return adminPrefix + strings.TrimPrefix(plain, "/api") }

// orgPaths are the paths of one copy of the routes.
type orgPaths struct {
	collection, item, members, member, directory string
}

// routes declares one copy of the routes. sandboxLevel is the standing to delete a sandbox and memberLevel the
// standing to rename an organization and to change or revoke a member; admin makes every route of the copy for
// administrators only. The create route has no platform copy, since a platform administrator creates a sandbox as
// themself.
func (d scoped) routes(sandboxLevel, memberLevel auth.Level, paths orgPaths, admin bool) []auth.Route {
	needs := func(s scope.Scope) auth.Access {
		access := auth.Needs(s).FromOAuth()
		if admin {
			access = access.Admin()
		}

		return access
	}

	routes := []auth.Route{
		declare(http.MethodGet, paths.collection, maxSmallBody, needs(scope.OrgRead), d.listOrgs),
		declare(http.MethodGet, paths.item, maxSmallBody, needs(scope.OrgRead), d.getOrg),
		gated(http.MethodPatch, paths.item, maxBody, needs(scope.OrgUpdate),
			auth.WithApproval(memberLevel, parseRenameOrg, d.refuseOrg, d.renameOrg)),
		gated(http.MethodDelete, paths.item, maxSmallBody, needs(scope.SandboxRevoke),
			d.deleteGate(sandboxLevel)),
		declare(http.MethodPost, paths.directory, maxSmallBody, needs(scope.DirectoryRead), d.directory),
		declare(http.MethodGet, paths.members, maxSmallBody, needs(scope.MemberRead), d.listMembers),
		gated(http.MethodPatch, paths.member, maxSmallBody, needs(scope.MemberUpdate),
			auth.WithApproval(memberLevel, parseSetMemberAdmin, d.refuseMember, d.setMemberAdmin)),
		gated(http.MethodDelete, paths.member, maxSmallBody, needs(scope.MemberRevoke),
			auth.WithApproval(memberLevel, parseRevokeMember, d.refuseMember, d.revokeMember)),
	}

	if !admin {
		routes = append(routes, declare(http.MethodPost, paths.collection, maxBody,
			auth.Needs(scope.SandboxCreate).FromOAuth(), d.createSandbox))
	}

	return routes
}

// deleteGate is the approval of deleting a sandbox. At the user level the sandbox is the caller's own, since its
// creator is its only administrator, so the person at a session is not asked; the platform copy deletes another's.
func (d scoped) deleteGate(level auth.Level) *auth.Gate {
	gate := auth.WithApproval(level, parseDeleteSandbox, d.refuseOrg, d.deleteSandbox)
	if gate.Level() != input.ApprovalLevelUser {
		return gate
	}

	return gate.Except(auth.Sessions, auth.FirstParty)
}

// refuseOrg and refuseMember answer a caller without the standing to ask for an approval as the route's own write
// would, so asking reveals nothing the route would not.
func (scoped) refuseOrg(err error) error { return refused(err, noSuchOrg) }

func (scoped) refuseMember(err error) error { return refused(err, noSuchMember) }

// refused is the 404 of a target the caller may not see, and else the refusal of one they do not administer.
func refused(err error, notFound func(error) *apierr.Error) error {
	if errors.Is(err, store.ErrApprovalTargetHidden) {
		return notFound(err)
	}

	return forbidden(store.ErrNotAdmin)
}

func declare(
	method, path string, limit int64, access auth.Access, handle func(*auth.Call) result.Result[httpapi.Response],
) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: limit, Credential: auth.Authenticated, Access: access, Handle: handle,
	}
}

// gated declares a route that runs only with its owner's approval of the exact request.
func gated(method, path string, limit int64, access auth.Access, approved *auth.Gate) auth.Route {
	return auth.Route{
		Method: method, Path: path, MaxBody: limit, Credential: auth.Authenticated, Access: access, Approved: approved,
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

	// Picture is present for active, same-organization directory profiles with a picture.
	Picture string `json:"picture,omitempty"`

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

func presentMember(apiOrigin string, stored store.Member) Member {
	status := memberActive
	if stored.RevokedAt != nil {
		status = memberRevoked
	}

	return Member{
		Name:    stored.Name,
		Picture: media.FormatURL(apiOrigin, stored.Picture),
		ID:      stored.ID, OrgID: stored.OrgID, Admin: stored.Admin && stored.RevokedAt == nil, Status: status,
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
