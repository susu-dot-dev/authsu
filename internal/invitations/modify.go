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
	// CodeNotEditable is an update of a recovery invitation, which is always single use.
	CodeNotEditable = "invitation_not_editable"
	// CodeMissingNumInvites is an update without numInvites.
	CodeMissingNumInvites = "missing_num_invites"
)

// updateBody uses a pointer to tell a missing field from a zero.
type updateBody struct {
	NumInvites *int64 `json:"numInvites"`
}

// updateCommand is a parsed update: the invitation and its new cap.
type updateCommand struct {
	id input.ID
	n  input.NumInvites
}

// updateSubject is what an approval of an update covers.
type updateSubject struct {
	Action     string `json:"action"`
	Invitation string `json:"invitation"`
	NumInvites int64  `json:"numInvites"`
}

// parseUpdateRequest is the update route's parse: the body into the new cap, and the subject the approval covers.
func parseUpdateRequest(call *auth.Call) (updateCommand, auth.Asked, error) {
	n, err := httpapi.Decode[updateBody](call.Request).Then(parseUpdate).Get()
	if err != nil {
		return updateCommand{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	id := call.ID()

	subject := updateSubject{
		Action: "change how many accounts an invitation may create", Invitation: id.String(), NumInvites: n.Int64(),
	}

	return updateCommand{id: id, n: n}, auth.Asked{Subject: subject, Target: auth.PlatformTarget()}, nil
}

// update answers PATCH /api/invitation/{id}. The write reports its own outcome,
// so there is no second read to race with.
func (h *handlers) update(call *auth.Call, cmd updateCommand) result.Result[httpapi.Response] {
	now := h.now()
	event := call.Audit(store.EventInvitationEdit).Target(cmd.id.String())

	return result.Of(h.updated(call, cmd, now, event)).
		Map(func(out Invitation) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func (h *handlers) updated(call *auth.Call, cmd updateCommand, now time.Time, event store.Audit) (Invitation, error) {
	row, applied, err := h.store.UpdateNumInvites(call.Request.Context, cmd.id, cmd.n, now, event)
	if err != nil {
		return Invitation{}, missing(err)
	}

	if !applied {
		return Invitation{}, refusal(row, now)
	}

	return present(row, now), nil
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
// revoked at now, a recovery, or it had created more accounts than the new cap allows.
func refusal(row store.Invitation, now time.Time) *apierr.Error {
	if row.TargetUserID != nil {
		return apierr.New(apierr.Conflict, CodeNotEditable, "a recovery invitation cannot be changed")
	}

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

// revokeSubject is what an approval of a revocation covers.
type revokeSubject struct {
	Action     string `json:"action"`
	Invitation string `json:"invitation"`
}

func parseRevokeRequest(call *auth.Call) (input.ID, auth.Asked, error) {
	id := call.ID()

	subject := revokeSubject{Action: "revoke an invitation", Invitation: id.String()}

	return id, auth.Asked{Subject: subject, Target: auth.PlatformTarget()}, nil
}

// revoke answers DELETE /api/invitation/{id}. It is idempotent: a retry reports
// the earlier revocation.
func (h *handlers) revoke(call *auth.Call, id input.ID) result.Result[httpapi.Response] {
	now := h.now()

	event := call.Audit(store.EventInvitationEnd).Target(id.String())

	return result.Of(h.store.RevokeInvitation(call.Request.Context, id, now, event)).
		MapErr(missing).
		Map(func(row store.Invitation) httpapi.Response { return httpapi.JSON(http.StatusOK, present(row, now)) })
}
