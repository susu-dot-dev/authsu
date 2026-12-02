package orgs

import (
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// MemberListResponse is the body of GET /api/org/{id}/member: one page, newest
// first.
type MemberListResponse struct {
	Members []Member `json:"members"`

	// Next is the cursor of the following page; absent on the last.
	Next string `json:"next,omitempty"`
}

func (d Deps) listMembers(call *auth.Call) result.Result[httpapi.Response] {
	return parsePage(call.Request.Query).
		Then(func(p page) (store.MemberPage, error) {
			return d.Store.ListMembers(
				call.Request.Context, call.ID(), call.Principal.Actor(), p.cursor, p.limit,
				call.Principal.Authority().Permits(scope.DirectoryRead) == auth.Permitted)
		}).
		MapErr(asOrg).
		Map(func(stored store.MemberPage) MemberListResponse {
			out := MemberListResponse{Members: make([]Member, 0, len(stored.Members)), Next: stored.Next}

			for _, member := range stored.Members {
				out.Members = append(out.Members, presentMember(member))
			}

			return out
		}).
		Map(ok)
}

type setAdminBody struct {
	// Admin is a pointer so that leaving it out is not read as false.
	Admin *bool `json:"admin"`
}

func (d Deps) setMemberAdmin(call *auth.Call) result.Result[httpapi.Response] {
	return httpapi.Decode[setAdminBody](call.Request).
		Then(func(body setAdminBody) (input.OrgAdmin, error) { return input.ParseOrgAdmin(body.Admin) }).
		Then(func(admin input.OrgAdmin) (store.Member, error) {
			return d.Store.SetMemberAdmin(
				call.Request.Context, call.ID(), admin.Admin(), call.Principal.Actor(), d.Now())
		}).
		MapErr(asMember).
		Map(func(stored store.Member) httpapi.Response { return ok(presentMember(stored)) })
}

func (d Deps) revokeMember(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()
	// The event is in the history of the account revoked, with the caller as its actor.
	event := call.AuditOn(store.EventUserRevoke, d.NewID(), now, call.ID().String(), call.ID().String())

	return result.Of(d.Store.RevokeMember(call.Request.Context, call.ID(), call.Principal.Actor(), now, event)).
		MapErr(asMember).
		Map(func(stored store.Member) httpapi.Response { return ok(presentMember(stored)) })
}
