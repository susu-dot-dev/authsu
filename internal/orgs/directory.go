package orgs

import (
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

type directoryBody struct {
	Query    string `json:"query"`
	MemberID string `json:"memberId"`
}

// DirectoryMember is one active organization member returned by directory search.
type DirectoryMember struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Picture string `json:"picture,omitempty"`
}

type directoryResponse struct {
	Members []DirectoryMember `json:"members"`
}

func (d scoped) directory(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.Config()).Then(func(cfg config.Config) (httpapi.Response, error) {
		return httpapi.Decode[directoryBody](call.Request).
			Then(func(body directoryBody) (input.DirectoryLookup, error) {
				return input.ParseDirectoryLookup(body.Query, body.MemberID)
			}).
			Then(func(pick input.DirectoryLookup) ([]store.DirectoryMember, error) {
				return d.Store.Directory(call.Request.Context, call.ID(), d.caller(call), pick)
			}).
			Map(func(stored []store.DirectoryMember) httpapi.Response {
				out := make([]DirectoryMember, 0, len(stored))
				for _, m := range stored {
					out = append(out, DirectoryMember{
						ID: m.ID, Name: m.Name, Picture: media.FormatURL(cfg.API.String, m.Picture),
					})
				}

				return ok(directoryResponse{Members: out})
			}).
			Get()
	})
}
