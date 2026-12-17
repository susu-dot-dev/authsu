package scimreceivers

import (
	"errors"
	"net/http"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// CodeNotFound is an id no receiver has.
const CodeNotFound = "scim_receiver_not_found"

// Receiver is one receiver as an administrator sees it.
type Receiver struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	// BaseURL is where the receiver's SCIM service is, which authsu sends its signed token to.
	BaseURL string `json:"baseUrl"`
	// OrgID is the organization the receiver is limited to, and absent when it hears of everything.
	OrgID *string `json:"orgId,omitempty"`
	// CreatedAt is in Unix seconds.
	CreatedAt int64 `json:"createdAt"`
}

// ListResponse is the body of GET /api/scim/receiver.
type ListResponse struct {
	Receivers []Receiver `json:"receivers"`
}

func present(row store.SCIMReceiverRow) Receiver {
	return Receiver{
		ID: row.ID, Description: row.Description, BaseURL: row.BaseURL, OrgID: row.ScopeOrgID, CreatedAt: row.CreatedAt,
	}
}

func ok[T any](body T) httpapi.Response { return httpapi.JSON(http.StatusOK, body) }

// missing maps the store's absence of a receiver to the client's 404.
func missing(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return apierr.Wrap(err, apierr.NotFound, CodeNotFound, "no such receiver")
	}

	return err
}

// list answers GET /api/scim/receiver, newest first.
func (h *handlers) list(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(h.store.ListSCIMReceivers(call.Request.Context)).
		Map(func(rows []store.SCIMReceiverRow) httpapi.Response {
			out := ListResponse{Receivers: make([]Receiver, 0, len(rows))}

			for _, row := range rows {
				out.Receivers = append(out.Receivers, present(row))
			}

			return ok(out)
		})
}

// get answers GET /api/scim/receiver/{id}.
func (h *handlers) get(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(h.store.GetSCIMReceiver(call.Request.Context, call.ID())).
		MapErr(missing).
		Map(func(row store.SCIMReceiverRow) httpapi.Response { return ok(present(row)) })
}
