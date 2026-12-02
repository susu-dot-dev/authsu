package invitations

import (
	"errors"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Error codes of the update and revoke routes. They are stable.
const (
	// CodeNotFound is an id no invitation has.
	CodeNotFound = "invitation_not_found"
	// CodeRevoked is an update of a revoked invitation, which is final.
	CodeRevoked = "invitation_revoked"
	// CodeBelowUses is a cap under the accounts the invitation already created.
	// Its data carries {"uses": n}.
	CodeBelowUses = "num_invites_below_uses"
	// CodeMissingNumInvites is an update without numInvites.
	CodeMissingNumInvites = "missing_num_invites"
)

// updateBody uses a pointer to tell a missing field from a zero.
type updateBody struct {
	NumInvites *int64 `json:"numInvites"`
}

// update answers PATCH /api/invitation/{id}. The write reports its own outcome,
// so there is no second read to race with.
func (h *handlers) update(call *auth.Call) result.Result[httpapi.Response] {
	id := call.ID()

	return httpapi.Decode[updateBody](call.Request).
		Then(parseUpdate).
		Then(func(n input.NumInvites) (Invitation, error) {
			now := h.now()

			event := call.AuditOf(store.EventInvitationEdit, h.newID(), now, id.String())

			row, applied, err := h.store.UpdateNumInvites(call.Request.Context, id, n, now, event)
			if err != nil {
				return Invitation{}, missing(err)
			}

			if !applied {
				return Invitation{}, refusal(row, now)
			}

			return present(row, now), nil
		}).
		Map(func(out Invitation) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func parseUpdate(body updateBody) (input.NumInvites, error) {
	if body.NumInvites == nil {
		return input.NumInvites{}, missingNumInvites()
	}

	return input.ParseNumInvites(*body.NumInvites) //nolint:wrapcheck // the parser's error is the classified client error
}

func missingNumInvites() *apierr.Error {
	return apierr.New(apierr.BadRequest, CodeMissingNumInvites, "numInvites is required")
}

// refusal says why a conditional update did not apply: the invitation was
// revoked at now, or it had created more accounts than the new cap allows.
func refusal(row store.Invitation, now time.Time) *apierr.Error {
	if row.RevokedAt != nil && *row.RevokedAt <= now.Unix() {
		return apierr.New(apierr.Conflict, CodeRevoked, "the invitation is revoked and cannot be changed")
	}

	return apierr.New(apierr.Conflict, CodeBelowUses,
		"numInvites is below the number of accounts this invitation has already created").
		WithData(map[string]int64{"uses": row.Uses})
}

func missing(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return apierr.Wrap(err, apierr.NotFound, CodeNotFound, "no such invitation")
	}

	return err
}

// revoke answers DELETE /api/invitation/{id}. It is idempotent: a retry reports
// the earlier revocation.
func (h *handlers) revoke(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()

	event := call.AuditOf(store.EventInvitationEnd, h.newID(), now, call.ID().String())

	return result.Of(h.store.RevokeInvitation(call.Request.Context, call.ID(), now, event)).
		MapErr(missing).
		Map(func(row store.Invitation) httpapi.Response { return httpapi.JSON(http.StatusOK, present(row, now)) })
}
