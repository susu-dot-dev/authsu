package registration

import (
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// PathPreRegister is the route that tells a client what an invitation offers.
const PathPreRegister = "/api/pre-register"

// MaxPreRegisterBody caps the pre-register request body.
const MaxPreRegisterBody = 1 << 10

type preRegisterBody struct {
	InvitationToken string `json:"invitationCode"`
}

// PreRegisterResponse is the body of a successful POST /api/pre-register.
type PreRegisterResponse struct {
	// Org is the organization the invitation names, or null when it names none.
	Org *InvitedOrg `json:"org"`
}

// InvitedOrg is the organization an invitation names.
type InvitedOrg struct {
	// Name is the organization's name.
	Name string `json:"name"`
	// Role is what the registrant becomes in it, "member" or "admin".
	Role string `json:"role"`
}

// preRegister answers POST /api/pre-register. It is advisory: only finish decides.
func (h *handlers) preRegister(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()

	return httpapi.Decode[preRegisterBody](call.Request).
		Then(func(body preRegisterBody) (input.InvitationToken, error) {
			return input.ParseInvitationToken(body.InvitationToken)
		}).
		Then(func(token input.InvitationToken) (store.InvitationOffer, error) {
			return h.lookupOffer(call, token, now)
		}).
		Map(presentOffer).
		Map(func(out PreRegisterResponse) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func (h *handlers) lookupOffer(
	call *auth.Call, token input.InvitationToken, now time.Time,
) (store.InvitationOffer, error) {
	offer, err := redeemable(h.store.InvitationOffer(call.Request.Context, token, now))
	if err != nil {
		return store.InvitationOffer{}, err
	}

	_, err = roleForInvitation(offer.Type)
	if err != nil {
		return store.InvitationOffer{}, err
	}

	return offer, nil
}

func presentOffer(offer store.InvitationOffer) PreRegisterResponse {
	if offer.OrgName == nil || offer.OrgRole == nil {
		return PreRegisterResponse{Org: nil}
	}

	return PreRegisterResponse{Org: &InvitedOrg{Name: *offer.OrgName, Role: *offer.OrgRole}}
}
