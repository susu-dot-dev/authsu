package invitations

import (
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Status is where an invitation stands, derived from the row and the clock.
type Status string

// Statuses, in the order they are decided.
const (
	// StatusRevoked means a revocation has taken effect.
	StatusRevoked Status = "revoked"
	// StatusExpired means its expiry has passed.
	StatusExpired Status = "expired"
	// StatusExhausted means it has created as many accounts as it may, or a recovery has been redeemed.
	StatusExhausted Status = "exhausted"
	// StatusActive means it can still be redeemed.
	StatusActive Status = "active"
)

// Invitation is one invitation as an admin sees it. It never carries the token
// or its hash.
type Invitation struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
	// NumInvites is how many accounts it may create.
	NumInvites int64 `json:"numInvites"`
	// Uses is how many accounts it has created.
	Uses   int64  `json:"uses"`
	Status Status `json:"status"`
	// ExpiresAt is in Unix seconds.
	ExpiresAt int64 `json:"expiresAt"`
	// RevokedAt and CreatedBy are absent when not set.
	RevokedAt *int64  `json:"revokedAt,omitempty"`
	CreatedBy *string `json:"createdBy,omitempty"`
	// CreatedAt is in Unix seconds.
	CreatedAt int64 `json:"createdAt"`
	// OrgID and OrgRole are present together, or absent when it names none.
	OrgID   *string `json:"orgId,omitempty"`
	OrgRole *string `json:"orgRole,omitempty"`
	// UserID is the account a recovery invitation restores, and absent for any other.
	UserID *string `json:"userId,omitempty"`
}

// statusAt returns the status of row at now, by the same boundaries as the
// store's redemption query: revoked once revoked_at <= now, expired at
// expires_at.
func statusAt(row store.Invitation, now time.Time) Status {
	at := now.Unix()

	switch {
	case row.RevokedAt != nil && *row.RevokedAt <= at:
		return StatusRevoked
	case row.ExpiresAt <= at:
		return StatusExpired
	case row.Uses >= row.NumInvites:
		return StatusExhausted
	default:
		return StatusActive
	}
}

func present(row store.Invitation, now time.Time) Invitation {
	return Invitation{
		ID: row.ID, Type: row.Type, Label: row.Label,
		NumInvites: row.NumInvites, Uses: row.Uses, Status: statusAt(row, now),
		ExpiresAt: row.ExpiresAt, RevokedAt: row.RevokedAt, CreatedBy: row.CreatedBy,
		CreatedAt: row.CreatedAt, OrgID: row.OrgID, OrgRole: row.OrgRole, UserID: row.TargetUserID,
	}
}

// ListResponse is the body of GET /api/invitation.
type ListResponse struct {
	Invitations []Invitation `json:"invitations"`
}

// list answers GET /api/invitation, newest first.
func (h *handlers) list(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(h.store.ListInvitations(call.Request.Context)).
		Map(func(rows []store.Invitation) httpapi.Response {
			now := h.now()
			out := ListResponse{Invitations: make([]Invitation, 0, len(rows))}

			for _, row := range rows {
				out.Invitations = append(out.Invitations, present(row, now))
			}

			return httpapi.JSON(http.StatusOK, out)
		})
}

// get answers GET /api/invitation/{id} with the list's entry for it.
func (h *handlers) get(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(h.store.GetInvitation(call.Request.Context, call.ID())).
		MapErr(missing).
		Map(func(row store.Invitation) httpapi.Response {
			return httpapi.JSON(http.StatusOK, present(row, h.now()))
		})
}
