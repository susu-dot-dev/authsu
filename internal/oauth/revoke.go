package oauth

import (
	"context"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// revocation is a parsed request; the token stays raw text until it is known to
// be of a kind we revoke.
type revocation struct {
	token  string
	client input.ClientID
}

// revoke answers POST /oauth/revoke (RFC 7009) with 200 for every well-formed
// request, whether or not anything was revoked, so it is no oracle for which
// tokens exist. token_type_hint is read, so a repeat is refused, then ignored.
func (d Deps) revoke(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return result.Of(call.Config()).
		Then(func(cfg config.Config) (httpapi.Response, error) {
			return call.Request.FormParams("token", "token_type_hint", "client_id").
				MapErr(refusing(oauthInvalidRequest)).
				Then(func(params httpapi.Params) (revocation, error) { return parseRevocation(params, d.table(cfg)).Get() }).
				Then(func(rev revocation) (httpapi.Response, error) {
					// The user is not known here, and the write reads it from the grant.
					event := auth.AuditFor(store.EventTokenRevoke, d.NewID(), now, "", "", call.Request.Client)

					return d.revokeToken(call.Request.Context, rev, now, event).
						Map(func(revocation) httpapi.Response { return httpapi.JSON(http.StatusOK, nil) }).
						Get()
				}).
				Get()
		})
}

func parseRevocation(params httpapi.Params, table audience.Table) result.Result[revocation] {
	return clientOf(params, table).
		Then(func(client input.ClientID) (revocation, error) {
			return required(params, "token").
				MapErr(refusing(oauthInvalidRequest)).
				Map(func(token string) revocation { return revocation{token: token, client: client} }).
				Get()
		})
}

// revokeToken revokes the token if it is a refresh or access token, and does
// nothing for anything else.
func (d Deps) revokeToken(
	ctx context.Context, rev revocation, now time.Time, audit store.Audit,
) result.Result[revocation] {
	refresh, refreshErr := input.ParseRefreshToken(rev.token)
	if refreshErr == nil {
		return result.Of(rev, d.Store.RevokeRefreshToken(ctx, refresh, rev.client, now, audit))
	}

	access, accessErr := input.ParseAccessToken(rev.token)
	if accessErr == nil {
		return result.Of(rev, d.Store.RevokeAccessToken(ctx, access, rev.client, now, audit))
	}

	return result.Ok(rev)
}
