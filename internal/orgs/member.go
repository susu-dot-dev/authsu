package orgs

import (
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// MemberListResponse is the body of GET /api/org/{id}/member: one page, newest
// first.
type MemberListResponse struct {
	Members []Member `json:"members"`

	// Next is the cursor of the following page; absent on the last.
	Next string `json:"next,omitempty"`
}

func (d scoped) listMembers(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return parsePage(call.Request.Query).
			Then(func(p page) (store.MemberPage, error) {
				return d.Store.ListMembers(
					call.Request.Context, call.ID(), d.caller(call), p.cursor, p.limit,
					call.Principal.Authority().Permits(scope.DirectoryRead) == auth.Permitted)
			}).
			MapErr(asOrg).
			Map(func(stored store.MemberPage) MemberListResponse {
				out := MemberListResponse{Members: make([]Member, 0, len(stored.Members)), Next: stored.Next}

				for _, member := range stored.Members {
					out.Members = append(out.Members, presentMember(cfg.API.String, member))
				}

				return out
			}).
			Map(ok).
			Get()
	})
}

type setAdminBody struct {
	// Admin is a pointer so that leaving it out is not read as false.
	Admin *bool `json:"admin"`
}

// setAdminSubject is what an approval of changing who administers an organization covers.
type setAdminSubject struct {
	Action string `json:"action"`
	Member string `json:"member"`
	Admin  bool   `json:"admin"`
}

// parseSetMemberAdmin is the route's parse: the member is named by the id the boundary parsed, and what is asked of
// them by the body, which is what the approval then covers.
func parseSetMemberAdmin(call *auth.Call) (input.OrgAdmin, auth.Asked, error) {
	id := call.ID()

	admin, err := httpapi.Decode[setAdminBody](call.Request).
		Then(func(body setAdminBody) (input.OrgAdmin, error) { return input.ParseOrgAdmin(body.Admin) }).
		Get()
	if err != nil {
		return input.OrgAdmin{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	action := "stop a member administering their organization"
	if admin.Admin() {
		action = "make a member an administrator of their organization"
	}

	return admin, auth.Asked{
		Subject: setAdminSubject{Action: action, Member: id.String(), Admin: admin.Admin()},
		Target:  auth.MemberTarget(id),
	}, nil
}

func (d scoped) setMemberAdmin(call *auth.Call, admin input.OrgAdmin) result.Result[httpapi.Response] {
	// The event is in the history of the member changed, with the caller as its actor.
	event := call.Audit(store.EventMemberUpdate).For(call.ID().String()).Target(call.ID().String())

	return result.Of(d.Store.SetMemberAdmin(
		call.Request.Context, call.ID(), admin.Admin(), d.caller(call), d.Now(), event)).
		MapErr(asMember).
		Map(func(stored store.Member) httpapi.Response { return ok(presentMember("", stored)) })
}

// revokeMemberSubject is what an approval of revoking a member covers.
type revokeMemberSubject struct {
	Action string `json:"action"`
	Member string `json:"member"`
}

// parseRevokeMember is the route's parse: the member is named by the id the boundary parsed.
func parseRevokeMember(call *auth.Call) (input.ID, auth.Asked, error) {
	id := call.ID()

	return id, auth.Asked{
		Subject: revokeMemberSubject{Action: "revoke a member's account", Member: id.String()},
		Target:  auth.MemberTarget(id),
	}, nil
}

func (d scoped) revokeMember(call *auth.Call, id input.ID) result.Result[httpapi.Response] {
	now := d.Now()
	// The event is in the history of the account revoked, with the caller as its actor.
	event := call.Audit(store.EventUserRevoke).For(id.String()).Target(id.String())

	return result.Of(d.Store.RevokeMember(call.Request.Context, id, d.caller(call), now, event)).
		MapErr(asMember).
		Map(func(stored store.Member) httpapi.Response {
			d.Notify(call.Request.Context, syncout.User(stored.ID))
			d.Drain(call.Request.Context)

			return ok(presentMember("", stored))
		})
}
