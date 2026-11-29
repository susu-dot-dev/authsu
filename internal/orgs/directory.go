package orgs

import (
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

type directoryBody struct {
	Query    string `json:"query"`
	MemberID string `json:"memberId"`
}

type directoryResponse struct {
	Members []store.DirectoryMember `json:"members"`
}

// directory handles both picker search and grant-time lookups against the same active population.
func (d Deps) directory(call *auth.Call) result.Result[httpapi.Response] {
	return httpapi.Decode[directoryBody](call.Request).
		Then(func(body directoryBody) (input.DirectoryLookup, error) {
			return input.ParseDirectoryLookup(body.Query, body.MemberID)
		}).
		Then(func(pick input.DirectoryLookup) ([]store.DirectoryMember, error) {
			return d.Store.Directory(call.Request.Context, call.ID(), call.Principal.UserID, pick)
		}).
		Map(func(members []store.DirectoryMember) httpapi.Response { return ok(directoryResponse{Members: members}) })
}
