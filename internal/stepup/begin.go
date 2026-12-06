package stepup

import (
	"encoding/base64"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// requestOptions is PublicKeyCredentialRequestOptionsJSON. allowCredentials is empty: the account's passkey is
// offered by the authenticator, and the assertion is checked against the account on the way back.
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

// purpose keeps a challenge made here from verifying anywhere that binds other data.
const purpose = "authsu/approve"

// challengeData is what a challenge is bound to: this account's session, this approval and the request it covers,
// so it cannot approve another approval, another request or be used from another session.
func challengeData(who auth.Principal, id input.ID, hash input.RequestHash) [][]byte {
	return [][]byte{[]byte(purpose), []byte(who.UserID), []byte(who.SecretID), []byte(id.String()), hash.Bytes()}
}

// begin answers POST /api/approval/{id}/begin. It writes nothing: the challenge is signed, not stored, and the
// approval it is for is the one thing that can be approved once.
func (h *handlers) begin(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()

	return h.pending(call, now).
		Then(func(approval store.Approval) (requestOptions, error) {
			return result.Of(requestHash(approval)).
				Then(func(hash input.RequestHash) (requestOptions, error) {
					return result.Of(call.Config()).
						Then(func(cfg config.Config) (requestOptions, error) { return h.options(call, cfg, hash, now) }).
						Get()
				}).
				Get()
		}).
		Map(func(options requestOptions) httpapi.Response { return httpapi.JSON(http.StatusOK, options) })
}

func (h *handlers) options(
	call *auth.Call, cfg config.Config, hash input.RequestHash, now time.Time,
) (requestOptions, error) {
	issued, _, err := challenge.Create(
		cfg.ApprovalKey, h.entropy, now.Add(ChallengeTTL), challengeData(call.Principal, call.ID(), hash)...,
	)
	if err != nil {
		return requestOptions{}, apierr.Wrap(err, apierr.Internal, CodeChallengeFailed, "could not start the approval")
	}

	return requestOptions{PublicKey: publicKeyOptions{
		Challenge:        base64.RawURLEncoding.EncodeToString(issued),
		RPID:             cfg.RP.ID,
		Timeout:          ChallengeTTL.Milliseconds(),
		UserVerification: "required",
		AllowCredentials: []string{},
	}}, nil
}

// pending is the caller's own approval, while it waits to be decided.
func (h *handlers) pending(call *auth.Call, now time.Time) result.Result[store.Approval] {
	return h.stored(call, now).
		Check(func(approval store.Approval) error {
			if approval.ApprovedAt != nil {
				return decided(nil)
			}

			return nil
		})
}

func decided(cause error) *apierr.Error {
	return apierr.New(apierr.Conflict, CodeDecided, "the approval is already approved").WithCause(cause)
}
