package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// arguments says how a tool's arguments become the request to its route.
type arguments uint8

const (
	noArguments arguments = iota
	// idArgument takes the id of the item the route's path names, parsed before
	// it is written into the path.
	idArgument
	// bodyArguments sends the arguments as the route's JSON body, as they came.
	bodyArguments
	// idBodyArguments takes an id and the route's JSON body without it.
	idBodyArguments
	// pageArguments takes an optional limit and cursor, parsed before they are
	// written into the query.
	pageArguments

	idPageArguments
	// userArgument takes an account id or "me", which reaches the tool's selfPath.
	userArgument
)

const mePlaceholder = "me"

const idPlaceholder = "{id}"

// The schemas of the paging arguments shared by every list tool; the route's
// parsers apply the bounds again.
const (
	limitProperty = `"limit":{"type":"integer","minimum":1,"maximum":100,` +
		`"description":"How many to return, from 1 to 100. Defaults to 25."}`
	cursorProperty = `"cursor":{"type":"string",` +
		`"description":"Where to resume: the next member of the previous page. Leave out for the first page."}`
)

type tool struct {
	name, title, description string

	schema json.RawMessage

	// method and path are the route, as declared in its feature.
	method, path string

	selfPath string

	// bodyMember is the one body member of an idBodyArguments tool beside its id.
	bodyMember string
	args       arguments

	// readOnly, destructive and repeatable are advisory hints for the harness.
	readOnly, destructive bool

	repeatable bool
}

// tools are the tools in listing order. The route each names decides who may
// call it, and the app package's seam tests range over this table.
func tools() []tool {
	return slices.Concat(invitationTools(), userTools(), orgTools(), memberTools())
}

func invitationTools() []tool {
	return []tool{
		{
			name: "list_invitations", title: "List invitations",
			description: "List every invitation, newest first, with how many accounts each has created, its status " +
				"and its expiry. Revoked invitations are included.",
			schema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/invitation", args: noArguments,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "get_invitation", title: "Get an invitation",
			description: "Read one invitation: how many accounts have registered with it (uses), how many it allows " +
				"(numInvites), whether it can still be used (status is active, exhausted, expired or revoked) and " +
				"when it expires.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The invitation's id, as create_invitation and list_invitations return it."}},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/invitation/" + idPlaceholder, args: idArgument,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "create_invitation", title: "Create an invitation",
			description: "Invite users to create an account with an invitation id. The invitation is " +
				"sealed in-transit to avoid leaking to the LLM and inference logs. Perform these steps: " +
				"1. run `susu keygen` to generate a fresh publicKey. 2. Call create_invitation with the key " +
				"and receive the sealed response. 3. Run `susu save <publicKey> <sealed>` to store the result." +
				"4. Tell the user to run susu decrypt <blob id>` to view the invitation. " +
				"NEVER attempt to view the plaintext invitation yourself, as it would compromise the secret",

			schema: json.RawMessage(`{"type":"object","properties":{` +
				`"type":{"type":"string","enum":["member","admin"],` +
				`"description":"member creates a regular account; admin creates a platform administrator."},` +
				`"numInvites":{"type":"integer","minimum":1,"maximum":10000,` +
				`"description":"How many accounts the invitation may create."},` +
				`"label":{"type":"string","description":"A note for administrators, shown in the list."},` +
				`"expiresAt":{"type":"integer",` +
				`"description":"When it stops working, in Unix seconds, at most 10 years ahead. Defaults to 10 years."},` +
				`"orgId":{"type":"string",` +
				`"description":"A standard organization to join instead of getting one; needs orgRole."},` +
				`"orgRole":{"type":"string","enum":["member","admin"],"description":"The role in orgId; needs orgId."},` +
				`"publicKey":{"type":"string",` +
				`"description":"The output of susu keygen: 44 base64url characters. Fresh for each call."}` +
				`},"required":["type","numInvites","publicKey"],"additionalProperties":false}`),
			method: http.MethodPost, path: "/api/invitation", args: bodyArguments,
			readOnly: false, destructive: false, repeatable: false,
		},
		{
			name: "revoke_invitation", title: "Revoke an invitation",
			description: "Revoke an invitation so that nobody can register with it from now on. Accounts it already " +
				"created are not affected. Revoking one that is already revoked succeeds and changes nothing.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The invitation's id."}},"required":["id"],"additionalProperties":false}`),
			method: http.MethodDelete, path: "/api/invitation/" + idPlaceholder, args: idArgument,
			readOnly: false, destructive: true, repeatable: true,
		},
	}
}

func userTools() []tool {
	return []tool{
		{
			name: "list_users", title: "List users",
			description: "List accounts, newest first, one page at a time, revoked ones included. Each has its " +
				"role, the invitation it came from, its profile and whether it is active or revoked. When the " +
				"answer has a next member, pass it as cursor to read the following page.",
			schema: json.RawMessage(`{"type":"object","properties":{` + limitProperty + `,` + cursorProperty +
				`},"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/user", args: pageArguments,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "get_user", title: "Get a user",
			description: "Read one account: its role, the invitation it came from, its profile and whether it is " +
				"active or revoked. Pass the id \"me\" for the account of the credential making the call, which " +
				"is how an administrator reads their own profile.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The account's id, as list_users returns it, or \"me\" for the caller's own."}},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/user/" + idPlaceholder, selfPath: "/api/user/me", args: userArgument,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "revoke_user", title: "Revoke a user",
			description: "Revoke an account. This is final and cannot be undone: the account can no longer sign " +
				"in and its sessions, keys and agents stop working at once, and a person let back in is a new " +
				"account. It stays listed, as revoked. The last active administrator cannot be revoked. Revoking " +
				"one that is already revoked succeeds and keeps the first time.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The account's id."}},"required":["id"],"additionalProperties":false}`),
			method: http.MethodDelete, path: "/api/user/" + idPlaceholder, args: idArgument,
			readOnly: false, destructive: true, repeatable: true,
		},
	}
}

func orgTools() []tool {
	return []tool{
		{
			name: "list_orgs", title: "List organizations",
			description: "List organizations and sandboxes, newest first, one page at a time. An administrator " +
				"sees every one. Each has its kind (standard or sandbox), name, who created it and its status " +
				"(active or expired). When the answer has a next member, pass it as cursor to read the " +
				"following page.",
			schema: json.RawMessage(`{"type":"object","properties":{` + limitProperty + `,` + cursorProperty +
				`},"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/org", args: pageArguments,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "get_org", title: "Get an organization",
			description: "Read one organization or sandbox: its kind, name, who created it, when it expires " +
				"(sandboxes only) and its status.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The organization's id, as list_orgs returns it."}},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/org/" + idPlaceholder, args: idArgument,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "rename_org", title: "Rename an organization",
			description: "Rename an organization or a sandbox. An expired sandbox cannot be renamed.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The organization's id."},"name":{"type":"string",` +
				`"description":"The new name."}},"required":["id","name"],"additionalProperties":false}`),
			method: http.MethodPatch, path: "/api/org/" + idPlaceholder, args: idBodyArguments,
			bodyMember: "name", readOnly: false, destructive: false, repeatable: true,
		},
		{
			name: "delete_sandbox", title: "Delete a sandbox",
			description: "Delete a sandbox and everything in it, its agents included. This cannot be undone. A " +
				"standard organization is never deleted and is refused.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The sandbox's id."}},"required":["id"],"additionalProperties":false}`),
			method: http.MethodDelete, path: "/api/org/" + idPlaceholder, args: idArgument,
			readOnly: false, destructive: true, repeatable: false,
		},
	}
}

func memberTools() []tool {
	return []tool{
		{
			name: "list_org_members", title: "List the members of an organization",
			description: "List the members of a standard organization, newest first, one page at a time, revoked " +
				"ones included. Each says whether it administers the organization. A sandbox has no members. " +
				"When the answer has a next member, pass it as cursor to read the following page.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The organization's id, as list_orgs returns it."},` + limitProperty + `,` +
				cursorProperty + `},"required":["id"],"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/org/" + idPlaceholder + "/member", args: idPageArguments,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "set_member_admin", title: "Make a member an administrator, or not",
			description: "Make a member an administrator of their organization, or stop them being one. " +
				"Promoting an administrator and demoting a member change nothing. A revoked member cannot be " +
				"promoted, and an organization's last unrevoked administrator cannot be demoted.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The member's user id, as list_org_members returns it."},` +
				`"admin":{"type":"boolean","description":"true to make them an administrator, false to stop."}},` +
				`"required":["id","admin"],"additionalProperties":false}`),
			method: http.MethodPatch, path: "/api/member/" + idPlaceholder, args: idBodyArguments,
			bodyMember: "admin", readOnly: false, destructive: false, repeatable: true,
		},
		{
			name: "revoke_member", title: "Revoke a member",
			description: "Revoke the account of a member of an organization. This is final and cannot be " +
				"undone, as for revoke_user: the account can no longer sign in and everything it holds stops " +
				"working at once. The last active platform administrator cannot be revoked.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The member's user id, as list_org_members returns it."}},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodDelete, path: "/api/member/" + idPlaceholder, args: idArgument,
			readOnly: false, destructive: true, repeatable: true,
		},
	}
}

type listedTool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations annotations     `json:"annotations"`
}

// annotations are advice to a harness, not a control.
type annotations struct {
	Title           string `json:"title"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint bool   `json:"destructiveHint"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   bool   `json:"openWorldHint"`
}

func toolList() map[string][]listedTool {
	all := tools()
	listed := make([]listedTool, 0, len(all))

	for _, t := range all {
		listed = append(listed, listedTool{
			Name: t.name, Title: t.title, Description: t.description, InputSchema: t.schema,
			Annotations: annotations{
				Title: t.title, ReadOnlyHint: t.readOnly, DestructiveHint: t.destructive,
				IdempotentHint: t.repeatable, OpenWorldHint: false,
			},
		})
	}

	return map[string][]listedTool{"tools": listed}
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
	Meta      json.RawMessage `json:"_meta"` //nolint:tagliatelle // the protocol names it _meta
}

type idArguments struct {
	ID string `json:"id"`
}

type pageParams struct {
	Limit  *int64  `json:"limit"`
	Cursor *string `json:"cursor"`
}

type idPageParams struct {
	ID     string  `json:"id"`
	Limit  *int64  `json:"limit"`
	Cursor *string `json:"cursor"`
}

func noArgumentsBody() []byte { return []byte("{}") }

// callTool answers "tools/call". An unknown tool is a protocol error; arguments
// the tool refuses are a tool error the model can read.
func (h *handlers) callTool(call *auth.Call, msg message) result.Result[httpapi.Response] {
	params, err := httpapi.DecodeBody[callParams](msg.Params).Get()
	if err != nil {
		return result.Ok(protocolFailure(http.StatusOK, msg.ID, codeInvalidParams, "invalid params"))
	}

	var chosen *tool

	for _, t := range tools() {
		if t.name == params.Name {
			chosen = &t

			break
		}
	}

	if chosen == nil {
		return result.Ok(protocolFailure(http.StatusOK, msg.ID, codeInvalidParams, "unknown tool"))
	}

	path, body, err := chosen.request(params.Arguments)
	if err != nil {
		return result.Ok(answer(msg.ID, refused(err)))
	}

	local, err := h.do(call.Request.Context, chosen.method, path, body, call.Request.Authorization)
	if err != nil {
		return result.Fail[httpapi.Response](err)
	}

	return result.Ok(answer(msg.ID, outcome(local, h.approveCommand(call))))
}

// approveCommand is how the approval of an id is decided from where the model runs. The installed susu is built for
// the production approval page, so a service whose UI is a local one names susu_local, the build for that page.
func (h *handlers) approveCommand(call *auth.Call) func(input.ID) string {
	binary := "susu"

	cfg, err := call.Config()
	if err == nil && cfg.UI.Local() {
		binary = "susu_local"
	}

	return func(id input.ID) string { return binary + " approve " + id.String() }
}

// request is the path and body of the request to the tool's route for the
// given arguments, or the refusal of arguments the tool does not take.
func (t tool) request(raw json.RawMessage) (string, []byte, error) {
	if raw == nil {
		raw = noArgumentsBody()
	}

	switch t.args {
	case bodyArguments:
		return t.path, raw, nil
	case idArgument:
		return t.withID(raw)
	case idBodyArguments:
		return t.withIDAndBody(raw)
	case pageArguments:
		return t.paged(raw)
	case idPageArguments:
		return t.pagedWithID(raw)
	case userArgument:
		return t.forUser(raw)
	case noArguments:
	}

	_, err := httpapi.DecodeBody[struct{}](raw).Get()

	return t.path, nil, err //nolint:wrapcheck // the classified client error is the tool's refusal
}

// withID is the request of a tool that takes only an id.
func (t tool) withID(raw json.RawMessage) (string, []byte, error) {
	id, err := httpapi.DecodeBody[idArguments](raw).Then(func(a idArguments) (input.ID, error) {
		return input.ParseID(a.ID)
	}).Get()
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the classified client error is the tool's refusal
	}

	return strings.Replace(t.path, idPlaceholder, id.String(), 1), nil, nil
}

// forUser is the request of a tool that takes an account's id, or "me".
func (t tool) forUser(raw json.RawMessage) (string, []byte, error) {
	arg, err := httpapi.DecodeBody[idArguments](raw).Get()
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the classified client error is the tool's refusal
	}

	// Only the exact word: "ME" or " me" is not an id and is refused as one.
	if arg.ID == mePlaceholder {
		return t.selfPath, nil, nil
	}

	return t.withID(raw)
}

// withIDAndBody leaves an unsent member out of the body so the route says what
// is missing, in its own code.
func (t tool) withIDAndBody(raw json.RawMessage) (string, []byte, error) {
	members, err := httpapi.DecodeBody[map[string]json.RawMessage](raw).Get()
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the classified client error is the tool's refusal
	}

	for name := range members {
		if name != "id" && name != t.bodyMember {
			return "", nil, unknownArgument()
		}
	}

	idText, hasID := members["id"]
	if !hasID {
		idText = json.RawMessage(`""`)
	}

	path, _, err := t.withID(append(append([]byte(`{"id":`), idText...), '}'))
	if err != nil {
		return "", nil, err
	}

	value, sent := members[t.bodyMember]
	if !sent {
		return path, []byte("{}"), nil
	}

	return path, []byte("{" + strconv.Quote(t.bodyMember) + ":" + string(value) + "}"), nil
}

func unknownArgument() *apierr.Error {
	return apierr.New(apierr.BadRequest, "unknown_field", "request body has an unknown field")
}

// paged is the request of a tool that lists a page.
func (t tool) paged(raw json.RawMessage) (string, []byte, error) {
	query, err := httpapi.DecodeBody[pageParams](raw).Then(func(p pageParams) (string, error) {
		return pageQuery(p.Limit, p.Cursor)
	}).Get()
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the classified client error is the tool's refusal
	}

	return t.path + query, nil, nil
}

// pagedWithID is the request of a tool that lists a page of an item's.
func (t tool) pagedWithID(raw json.RawMessage) (string, []byte, error) {
	path, err := httpapi.DecodeBody[idPageParams](raw).Then(func(p idPageParams) (string, error) {
		id, idErr := input.ParseID(p.ID)
		if idErr != nil {
			return "", idErr //nolint:wrapcheck // the parser's error is the classified client error
		}

		query, queryErr := pageQuery(p.Limit, p.Cursor)

		return strings.Replace(t.path, idPlaceholder, id.String(), 1) + query, queryErr
	}).Get()
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the classified client error is the tool's refusal
	}

	return path, nil, nil
}

// pageQuery writes the limit and cursor back as the route's parsers read them,
// escaped, so what is sent cannot add or change a parameter.
func pageQuery(limit *int64, cursor *string) (string, error) {
	values := url.Values{}

	if limit != nil {
		text := strconv.FormatInt(*limit, 10)

		parsed, err := input.ParsePageLimit([]string{text})
		if err != nil {
			return "", err //nolint:wrapcheck // the parser's error is the classified client error
		}

		values.Set("limit", strconv.Itoa(parsed.Int()))
	}

	if cursor != nil {
		parsed, err := input.ParseCursor([]string{*cursor})
		if err != nil {
			return "", err //nolint:wrapcheck // the parser's error is the classified client error
		}

		if id, set := parsed.ID(); set {
			values.Set("cursor", id.String())
		}
	}

	if len(values) == 0 {
		return "", nil
	}

	return "?" + values.Encode(), nil
}

// contentText is the type of a content item that is text.
const contentText = "text"

type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// toolResult is what the route answered, as text and, for a success, structured
// content. isError is true for any status of 400 or more.
type toolResult struct {
	Content           []content       `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	IsError           bool            `json:"isError"`
}

func outcome(local httpapi.LocalResponse, command func(input.ID) string) toolResult {
	text := bytes.TrimRight(local.Body, "\n")
	out := toolResult{
		Content: []content{{Type: contentText, Text: string(text)}}, StructuredContent: nil,
		IsError: local.Status >= http.StatusBadRequest,
	}

	if !out.IsError && json.Valid(text) {
		out.StructuredContent = text
	}

	if id, needed := approvalNeeded(local); needed {
		out.Content = append(out.Content, content{Type: contentText, Text: approvalInstructions(command(id))})
	}

	return out
}

// approvalNeeded is the approval a route's 403 approval_needed asks the administrator to decide. The id is parsed
// again, so only a canonical id is ever written into the command a model is told to run.
func approvalNeeded(local httpapi.LocalResponse) (input.ID, bool) {
	if local.Status != http.StatusForbidden {
		return input.ID{}, false
	}

	var body struct {
		Error struct {
			Code string            `json:"code"`
			Data map[string]string `json:"data"`
		} `json:"error"`
	}

	err := json.Unmarshal(local.Body, &body)
	if err != nil || body.Error.Code != auth.CodeApprovalNeeded {
		return input.ID{}, false
	}

	id, err := input.ParseID(body.Error.Data["approvalId"])

	return id, err == nil
}

// approvalInstructions tell the model exactly what to do next. They are the second content of the result, so the
// route's own error stays first and unchanged.
func approvalInstructions(command string) string {
	return "This action needs the administrator's approval. Run exactly `" + command + "` in a local shell: " +
		"it opens the approval page in the administrator's browser and waits for their decision. " +
		"If it exits with 0 (stdout starts with `approved:`), repeat this same tool call with exactly the same " +
		"arguments. If it exits with any other code the action was not approved: do not retry it, and tell the " +
		"administrator what happened. An approval covers one attempt of this exact request, so a changed " +
		"argument, or a repeat after the attempt, needs a new approval. This is not an authentication failure: " +
		"do not sign in to this server again."
}

func refused(err error) toolResult {
	text := bytes.TrimRight(httpapi.FailureBody(apierr.As(err)), "\n")

	return toolResult{Content: []content{{Type: contentText, Text: string(text)}}, StructuredContent: nil, IsError: true}
}
