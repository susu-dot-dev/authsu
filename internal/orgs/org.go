package orgs

import (
	"errors"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

type createBody struct {
	Name string `json:"name"`
}

func (d scoped) createSandbox(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return httpapi.Decode[createBody](call.Request).
		Then(func(body createBody) (input.OrgName, error) { return input.ParseOrgName(body.Name) }).
		Then(func(name input.OrgName) (store.Org, error) {
			return d.Store.CreateSandbox(call.Request.Context, store.NewSandbox{
				ID: d.NewID(), Name: name, Creator: call.Principal.UserID,
				ExpiresAt: now.Add(SandboxLifetime), Limit: MaxSandboxesPerUser, CreatedAt: now,
			})
		}).
		MapErr(func(err error) error {
			if errors.Is(err, store.ErrSandboxLimit) {
				return refuse(apierr.Conflict, CodeSandboxLimit, "a user may hold a limited number of sandboxes", err)
			}

			return asOrg(err)
		}).
		Map(func(stored store.Org) httpapi.Response {
			d.Notify(call.Request.Context, syncout.Org(stored.ID))

			return created(presentOrg(stored, now))
		})
}

// ListResponse is the body of GET /api/org: one page, newest first.
type ListResponse struct {
	Orgs []Org `json:"orgs"`

	// Next is the cursor of the following page; absent on the last.
	Next string `json:"next,omitempty"`
}

func (d scoped) listOrgs(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return parsePage(call.Request.Query).
		Then(func(p page) (store.OrgPage, error) {
			return d.Store.ListOrgs(call.Request.Context, d.caller(call), p.cursor, p.limit)
		}).
		Map(func(stored store.OrgPage) ListResponse {
			out := ListResponse{Orgs: make([]Org, 0, len(stored.Orgs)), Next: stored.Next}

			for _, org := range stored.Orgs {
				out.Orgs = append(out.Orgs, presentOrg(org, now))
			}

			return out
		}).
		Map(ok)
}

func (d scoped) getOrg(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return result.Of(d.Store.GetOrg(call.Request.Context, call.ID(), d.caller(call))).
		MapErr(asOrg).
		Map(func(stored store.Org) httpapi.Response { return ok(presentOrg(stored, now)) })
}

type renameBody struct {
	Name string `json:"name"`
}

// renameSubject is what an approval of renaming an organization covers.
type renameSubject struct {
	Action string `json:"action"`
	Org    string `json:"org"`
	Name   string `json:"name"`
}

// parseRenameOrg is the route's parse: the organization is named by the id the boundary parsed, and its new name by
// the body, which is what the approval then covers.
func parseRenameOrg(call *auth.Call) (input.OrgName, auth.Asked, error) {
	id := call.ID()

	name, err := httpapi.Decode[renameBody](call.Request).
		Then(func(body renameBody) (input.OrgName, error) { return input.ParseOrgName(body.Name) }).
		Get()
	if err != nil {
		return input.OrgName{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	return name, auth.Asked{
		Subject: renameSubject{Action: "rename an organization", Org: id.String(), Name: name.String()},
		Target:  auth.OrgTarget(id),
	}, nil
}

func (d scoped) renameOrg(call *auth.Call, name input.OrgName) result.Result[httpapi.Response] {
	now := d.Now()

	return result.Of(d.Store.RenameOrg(call.Request.Context, call.ID(), name, d.caller(call), now)).
		MapErr(asOrg).
		Map(func(stored store.Org) httpapi.Response {
			d.Notify(call.Request.Context, syncout.Org(stored.ID))

			return ok(presentOrg(stored, now))
		})
}

// deleteSubject is what an approval of deleting a sandbox covers.
type deleteSubject struct {
	Action  string `json:"action"`
	Sandbox string `json:"sandbox"`
}

// parseDeleteSandbox is the route's parse: the sandbox is named by the id the boundary parsed.
func parseDeleteSandbox(call *auth.Call) (input.ID, auth.Asked, error) {
	id := call.ID()

	return id, auth.Asked{
		Subject: deleteSubject{Action: "delete a sandbox and everything in it", Sandbox: id.String()},
		Target:  auth.OrgTarget(id),
	}, nil
}

func (d scoped) deleteSandbox(call *auth.Call, id input.ID) result.Result[httpapi.Response] {
	now := d.Now()
	event := call.Audit(store.EventOrgDelete).Target(id.String())

	return result.Of(d.Store.DeleteSandbox(call.Request.Context, id, d.caller(call), now, event)).
		MapErr(asOrg).
		Map(func(gone store.Org) httpapi.Response {
			d.NotifyAndDrain(call.Request.Context, syncout.Org(gone.ID))

			deleted := presentOrg(gone, now)
			deleted.Status = StatusDeleted

			return ok(deleted)
		})
}
