package oauth

import (
	"net/http"
	"net/url"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// RequestView is what the consent screen shows about a pending request. The
// client's name is its own claim, so it is shown beside the hosts this server
// checked. It carries nothing that authorizes.
type RequestView struct {
	ClientName string `json:"clientName"`
	ClientID   string `json:"clientId"`

	ClientHost   string `json:"clientHost"`
	RedirectHost string `json:"redirectHost"`

	Resource     string `json:"resource"`
	ResourceName string `json:"resourceName"`

	Scopes []string `json:"scopes"`
	// AdminScopes are the entries of Scopes that only an administrator may use, so the screen
	// can warn that approving them lets the client act as one.
	AdminScopes []string `json:"adminScopes"`
	OpenID      bool     `json:"openid"`

	// ExpiresAt is in Unix seconds.
	ExpiresAt int64 `json:"expiresAt"`
	// CancelRedirect returns to the checked client with access_denied, without granting access.
	CancelRedirect string `json:"cancelRedirect"`
}

// request answers GET /api/oauth/request. It needs no credential: it reveals only
// what the client's request said, to whoever holds the sealed value.
func (d Deps) request(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return result.Of(call.Config()).
		Then(func(cfg config.Config) (RequestView, error) {
			return d.openQuery(call.Request, cfg, now).
				Map(func(pending opened) RequestView { return viewOf(cfg, pending) }).Get()
		}).
		Map(func(view RequestView) httpapi.Response { return httpapi.JSON(http.StatusOK, view) })
}

func (d Deps) openQuery(req httpapi.Request, cfg config.Config, now time.Time) result.Result[opened] {
	return req.QueryParams("request").
		Then(func(params httpapi.Params) (string, error) { return required(params, "request").Get() }).
		MapErr(func(cause error) error { return invalidPending(cause) }).
		Then(func(raw string) (opened, error) { return d.open(cfg, raw, now).Get() })
}

func viewOf(cfg config.Config, pending opened) RequestView {
	request := pending.request

	admin := []string{}

	for _, name := range request.scope.Resource() {
		if scope.IsAdmin(scope.Scope(name)) {
			admin = append(admin, name)
		}
	}

	return RequestView{
		ClientName: request.clientName.String(), ClientID: request.clientID.String(), ClientHost: request.clientID.Host(),
		RedirectHost: request.redirectURI.Host(), Resource: request.resource.String(),
		ResourceName: request.resource.Resource().Name(), Scopes: request.scope.Resource(), AdminScopes: admin,
		OpenID:    request.scope.OpenID(),
		ExpiresAt: request.expiresAt,
		CancelRedirect: responseURL(cfg, request, url.Values{
			paramError: {oauthAccessDenied}, "error_description": {describe(oauthAccessDenied)},
		}),
	}
}
