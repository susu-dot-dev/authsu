package login

import (
	"encoding/base64"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes the handlers produce. They are stable: clients may match on them.
const (
	// CodeChallengeFailed is a begin that could not read entropy.
	CodeChallengeFailed = "login_challenge_failed"

	// CodeInvalidLogin is the one answer to every assertion that fails to verify.
	CodeInvalidLogin = "invalid_login"

	// CodeStoredCredentialInvalid is a stored passkey whose public key does not
	// parse: the service's failure, to be alerted on.
	CodeStoredCredentialInvalid = "stored_credential_invalid" //nolint:gosec // an error code, not a credential

	// CodeSessionCreateFailed is a session token that could not be issued.
	CodeSessionCreateFailed = "session_create_failed"
)

// requestOptions is PublicKeyCredentialRequestOptionsJSON. allowCredentials is
// empty, which makes login usernameless.
type requestOptions struct {
	PublicKey publicKeyOptions `json:"publicKey"`
}

type publicKeyOptions struct {
	Challenge        string   `json:"challenge"`
	RPID             string   `json:"rpId"`
	Timeout          int64    `json:"timeout"`
	UserVerification string   `json:"userVerification"`
	AllowCredentials []string `json:"allowCredentials"`
}

// begin answers POST /api/login/begin. It writes nothing.
func (h *handlers) begin(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()

	return result.Of(call.Config()).
		Then(func(cfg config.Config) (requestOptions, error) { return h.options(cfg, now) }).
		Map(func(options requestOptions) httpapi.Response { return httpapi.JSON(http.StatusOK, options) })
}

func (h *handlers) options(cfg config.Config, now time.Time) (requestOptions, error) {
	issued, _, err := challenge.Create(cfg.LoginKey, h.entropy, now.Add(ChallengeTTL))
	if err != nil {
		return requestOptions{}, apierr.Wrap(err, apierr.Internal, CodeChallengeFailed, "could not start login")
	}

	return requestOptions{PublicKey: publicKeyOptions{
		Challenge:        base64.RawURLEncoding.EncodeToString(issued),
		RPID:             cfg.RP.ID,
		Timeout:          ChallengeTTL.Milliseconds(),
		UserVerification: "required",
		AllowCredentials: []string{},
	}}, nil
}
