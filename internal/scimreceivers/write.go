package scimreceivers

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Error codes of the write routes. They are stable: clients may match on them.
const (
	// CodeOrgNotFound is a create limited to an organization that does not exist or is a sandbox.
	CodeOrgNotFound = "org_not_found"
	// CodeMissingDescription is a create with no description.
	CodeMissingDescription = "missing_description"
	// CodeMissingBaseURL is a create with no base URL.
	CodeMissingBaseURL = "missing_base_url"
)

type createBody struct {
	// Description labels the receiver for administrators. It is required.
	Description *string `json:"description"`
	// BaseURL is the receiver's SCIM root. It is required.
	BaseURL *string `json:"baseUrl"`
	// OrgID limits the receiver to one standard organization's people. Absent is everything.
	OrgID *string `json:"orgId"`
}

// createCommand is a parsed registration.
type createCommand struct {
	description input.SCIMDescription
	baseURL     input.SCIMBaseURL
	scope       input.SCIMScope
}

// createSubject is what an approval of a registration covers: where the people of the organization are to be
// sent, in full, so the approver reads the address the token and the data will go to. Text a client chose is
// encoded, never joined into text.
type createSubject struct {
	Action      string `json:"action"`
	Description string `json:"description"`
	BaseURL     string `json:"baseUrl"`
	// Organization is the one organization the receiver hears of, and absent for everything.
	Organization string `json:"organization,omitempty"`
}

func parseCreateRequest(call *auth.Call) (createCommand, auth.Asked, error) {
	cmd, err := httpapi.Decode[createBody](call.Request).
		Then(func(body createBody) (createCommand, error) { return parseCreate(body).Get() }).
		Get()
	if err != nil {
		return createCommand{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	subject := createSubject{
		Action: "register a SCIM receiver", Description: cmd.description.String(), BaseURL: cmd.baseURL.String(),
		Organization: "",
	}

	if org, limited := cmd.scope.Org(); limited {
		subject.Organization = org.String()
	}

	return cmd, auth.Asked{Subject: subject, Target: auth.PlatformTarget()}, nil
}

// parseCreate refuses the first invalid value; the description and address are required.
func parseCreate(body createBody) result.Result[createCommand] {
	if body.Description == nil {
		return result.Fail[createCommand](apierr.New(apierr.BadRequest, CodeMissingDescription, "description is required"))
	}

	if body.BaseURL == nil {
		return result.Fail[createCommand](apierr.New(apierr.BadRequest, CodeMissingBaseURL, "baseUrl is required"))
	}

	return result.Of(input.ParseSCIMDescription(*body.Description)).
		Map(func(description input.SCIMDescription) createCommand { return createCommand{description: description} }).
		Then(func(cmd createCommand) (createCommand, error) {
			return result.Of(input.ParseSCIMBaseURL(*body.BaseURL)).
				Map(func(base input.SCIMBaseURL) createCommand { cmd.baseURL = base; return cmd }).
				Get()
		}).
		Then(func(cmd createCommand) (createCommand, error) {
			return result.Of(input.ParseSCIMScope(body.OrgID)).
				Map(func(scope input.SCIMScope) createCommand { cmd.scope = scope; return cmd }).
				Get()
		})
}

// create answers POST /api/scim/receiver.
func (h *handlers) create(call *auth.Call, cmd createCommand) result.Result[httpapi.Response] {
	now, id := h.now(), h.newID()

	return result.Of(h.store.CreateSCIMReceiver(call.Request.Context, store.NewSCIMReceiver{
		ID: id, Description: cmd.description, BaseURL: cmd.baseURL, Scope: cmd.scope, CreatedAt: now,
		Audit: call.Audit(store.EventSCIMReceiverAdd).Target(id),
	})).
		MapErr(createRefused).
		Map(func(row store.SCIMReceiverRow) httpapi.Response {
			return httpapi.JSON(http.StatusCreated, present(row))
		})
}

// createRefused maps the store's refusal of a create to the client's error.
func createRefused(err error) error {
	if errors.Is(err, store.ErrSCIMScopeUnavailable) {
		return apierr.Wrap(err, apierr.NotFound, CodeOrgNotFound, "no such organization")
	}

	return fmt.Errorf("create scim receiver: %w", err)
}

// removeSubject is what an approval of a removal covers.
type removeSubject struct {
	Action   string `json:"action"`
	Receiver string `json:"receiver"`
}

func parseRemoveRequest(call *auth.Call) (input.ID, auth.Asked, error) {
	id := call.ID()

	return id, auth.Asked{
		Subject: removeSubject{Action: "remove a SCIM receiver and what is queued for it", Receiver: id.String()},
		Target:  auth.PlatformTarget(),
	}, nil
}

// remove answers DELETE /api/scim/receiver/{id} with what the receiver held. A repeat finds nothing.
func (h *handlers) remove(call *auth.Call, id input.ID) result.Result[httpapi.Response] {
	now := h.now()
	event := call.Audit(store.EventSCIMReceiverRemove).Target(id.String())

	return result.Of(h.store.RemoveSCIMReceiver(call.Request.Context, id, now, event)).
		MapErr(missing).
		Map(func(row store.SCIMReceiverRow) httpapi.Response { return ok(present(row)) })
}
