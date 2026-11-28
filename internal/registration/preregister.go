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

// PathPreRegister is the route that tells a client what an invitation offers
// before the person fills in the registration form.
const PathPreRegister = "/api/pre-register"

// MaxPreRegisterBody caps the pre-register request, which is one invitation
// token: a real one is under 100 bytes, and escaped in JSON at worst six bytes
// per byte.
const MaxPreRegisterBody = 1 << 10

// preRegisterBody is the body of POST /api/pre-register. The member keeps its
// name, invitationCode, as in begin and finish.
type preRegisterBody struct {
	InvitationToken string `json:"invitationCode"`
}

// PreRegisterResponse is the body of a successful POST /api/pre-register.
type PreRegisterResponse struct {
	// Org is the organization the invitation names, which whoever registers with
	// it joins, or null when it names none: the account is then given an
	// organization of its own, which it may name (orgName of begin and finish).
	Org *InvitedOrg `json:"org"`
}

// InvitedOrg is the organization an invitation names.
type InvitedOrg struct {
	// Name is the organization's name.
	Name string `json:"name"`
	// Role is what the registrant becomes in it, "member" or "admin".
	Role string `json:"role"`
}

// preRegister answers POST /api/pre-register. It is a read, and it is advisory
// like begin's: only finish decides what happens. It refuses a token that cannot
// be redeemed exactly as begin does (one answer, however it fails), so it tells a
// holder of a redeemable token what it offers and tells nobody else anything.
// What it shows is the name and the role, never the organization's id.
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

// lookupOffer reads what the invitation offers. An invitation that is not
// redeemable is the one answer of errNotRedeemable.
func (h *handlers) lookupOffer(
	call *auth.Call, token input.InvitationToken, now time.Time,
) (store.InvitationOffer, error) {
	return redeemable(h.store.InvitationOffer(
		call.Request.Context, token, input.FirstRunSecret(call.Getenv), now))
}

// presentOffer is the client's view of an offer. The role and the name are both
// written or neither: they come from one joined row.
func presentOffer(offer store.InvitationOffer) PreRegisterResponse {
	if offer.OrgName == nil || offer.OrgRole == nil {
		return PreRegisterResponse{Org: nil}
	}

	return PreRegisterResponse{Org: &InvitedOrg{Name: *offer.OrgName, Role: *offer.OrgRole}}
}
