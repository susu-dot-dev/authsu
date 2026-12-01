package oauth

import (
	"net/http"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// keySet is a JWK Set (RFC 7517): the public keys an ID token is verified with.
type keySet struct {
	Keys []config.JWK `json:"keys"`
}

// jwks answers GET /.well-known/jwks.json with the public half of the signing
// key. Without a valid key it is a 503, never an empty set.
func (d Deps) jwks(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(call.SigningKey()).
		Map(func(key config.SigningKey) keySet { return keySet{Keys: []config.JWK{key.JWK()}} }).
		Map(func(set keySet) httpapi.Response { return httpapi.JSON(http.StatusOK, set) })
}
