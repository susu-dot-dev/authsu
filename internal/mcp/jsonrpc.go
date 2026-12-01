package mcp

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/httpapi"
)

const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

const jsonRPC = "2.0"

// message is a JSON-RPC request or notification; Params stays raw because each
// method reads its own.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// refusal is the answer to a message that is not a valid request or
// notification, or nil. An id may not be null, which MCP forbids.
func (m message) refusal() *httpapi.Response {
	if m.JSONRPC == jsonRPC && m.Method != "" && (m.ID == nil || validID(m.ID)) {
		return nil
	}

	refused := protocolFailure(http.StatusBadRequest, nil, codeInvalidRequest, "invalid request")

	return &refused
}

func validID(raw json.RawMessage) bool {
	switch first := raw[0]; {
	case first == '"', first == '-', first >= '0' && first <= '9':
		return true
	default:
		return false
	}
}

type success struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result"`
}

type failure struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   rpcError        `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func answer(id json.RawMessage, result any) httpapi.Response {
	return httpapi.JSON(http.StatusOK, success{JSONRPC: jsonRPC, ID: id, Result: result})
}

func protocolFailure(status int, id json.RawMessage, code int, text string) httpapi.Response {
	if id == nil {
		id = json.RawMessage("null")
	}

	return httpapi.JSON(status, failure{JSONRPC: jsonRPC, ID: id, Error: rpcError{Code: code, Message: text}})
}

// versions are the protocol versions served, newest first; all open with
// "initialize".
func versions() []string { return []string{"2025-11-25", "2025-06-18", "2025-03-26"} }

type initializeParams struct {
	ProtocolVersion string          `json:"protocolVersion"`
	Capabilities    json.RawMessage `json:"capabilities"`
	ClientInfo      json.RawMessage `json:"clientInfo"`
	Meta            json.RawMessage `json:"_meta"` //nolint:tagliatelle // the protocol names it _meta
}

// initialize answers with the client's version when served, else the newest,
// leaving the client to decide whether it can speak that.
func initialize(msg message) httpapi.Response {
	params, err := httpapi.DecodeBody[initializeParams](msg.Params).Get()
	if err != nil || params.ProtocolVersion == "" {
		return protocolFailure(http.StatusOK, msg.ID, codeInvalidParams, "invalid params")
	}

	spoken := versions()

	version := spoken[0]
	if slices.Contains(spoken, params.ProtocolVersion) {
		version = params.ProtocolVersion
	}

	return answer(msg.ID, map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]string{"name": ServerName, "version": ServerVersion},
	})
}
