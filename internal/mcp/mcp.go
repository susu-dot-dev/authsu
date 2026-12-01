// Package mcp is the admin MCP endpoint: one POST route, /mcp, that speaks
// JSON-RPC 2.0 and offers tools, each of which is one of authsu's own REST
// routes under a name and a schema. A tool call is sent through the route table
// in process with the caller's own Authorization header, so the route's own
// declaration is the only access rule. Only an API key is accepted. See
// docs/mcp_design.md.
package mcp

import (
	"context"
	"net/http"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Path is the endpoint.
const Path = "/mcp"

// MaxBody is the largest JSON-RPC message the route reads, in bytes.
const MaxBody = 16 << 10

// ServerName and ServerVersion identify the server to a client. The version is
// that of the tool surface.
const (
	ServerName    = "authsu"
	ServerVersion = "2"
)

// CodeAPIKeyRequired refuses a credential that is not an API key.
const CodeAPIKeyRequired = "api_key_required"

// Do sends a request through the REST routes and returns the answer
// (httpapi.Local in production).
type Do func(
	ctx context.Context, method, path string, body []byte, authorization []string,
) (httpapi.LocalResponse, error)

// Deps are the collaborators of the route. Do is required.
type Deps struct {
	Do Do
}

// Routes returns the one route of the endpoint. It panics when Do is nil.
func Routes(deps Deps) []auth.Route {
	if deps.Do == nil {
		panic("mcp: Deps.Do is required")
	}

	h := &handlers{do: deps.Do}

	return []auth.Route{{
		Method: http.MethodPost, Path: Path, MaxBody: MaxBody, Media: httpapi.MediaJSON, Errors: httpapi.ErrorsAPI,
		Credential: auth.Authenticated, Access: auth.Open(), Handle: h.serve,
	}}
}

type handlers struct {
	do Do
}

func (h *handlers) serve(call *auth.Call) result.Result[httpapi.Response] {
	if call.Principal.Kind != auth.KindAPIKey {
		return result.Fail[httpapi.Response](
			apierr.New(apierr.Forbidden, CodeAPIKeyRequired, "the MCP endpoint is called with an API key"))
	}

	msg, err := httpapi.Decode[message](call.Request).Get()
	if err != nil {
		return result.Ok(undecodable(err))
	}

	if refused := msg.refusal(); refused != nil {
		return result.Ok(*refused)
	}

	// A notification is never answered, whatever it names.
	if msg.ID == nil {
		return result.Ok(httpapi.Response{Status: http.StatusAccepted, Body: nil, Location: "", Cookies: nil})
	}

	switch msg.Method {
	case "initialize":
		return result.Ok(initialize(msg))
	case "ping":
		return result.Ok(answer(msg.ID, struct{}{}))
	case "tools/list":
		return result.Ok(answer(msg.ID, toolList()))
	case "tools/call":
		return h.callTool(call, msg)
	default:
		return result.Ok(protocolFailure(http.StatusOK, msg.ID, codeMethodNotFound, "method not found"))
	}
}

func undecodable(err error) httpapi.Response {
	switch apierr.As(err).Code {
	case "invalid_json", "empty_body", "trailing_data":
		return protocolFailure(http.StatusBadRequest, nil, codeParseError, "parse error")
	default:
		return protocolFailure(http.StatusBadRequest, nil, codeInvalidRequest, "invalid request")
	}
}
