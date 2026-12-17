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
	// idRestArguments takes an id and sends every other member as the route's JSON body.
	idRestArguments
	// userArgument takes an account id or "me", which reaches the tool's selfPath.
	userArgument
)

const mePlaceholder = "me"

// nameMember is the one body member of the tools that rename something.
const nameMember = "name"

const idPlaceholder = "{id}"

// sealedDelivery ends the description of each tool that returns a secret, so the three cannot drift apart.
const sealedDelivery = " The secret is returned sealed so it never reaches the LLM or its logs. " +
	"1. Run `susu keygen` and pass its output as publicKey. " +
	"2. Call this tool; the secret is in the `sealed` field of the successful response. " +
	"3. Run `susu save <publicKey> <sealed>`; it prints an ID. " +
	"4. Tell the user to run `susu decrypt <ID>` in their own terminal. " +
	"NEVER try to read the plaintext yourself."

// publicKeyProperty is the schema of the publicKey argument shared by the tools that return a sealed secret.
const publicKeyProperty = `"publicKey":{"type":"string",` +
	`"description":"The output of susu keygen: 44 base64url characters."}`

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
	return slices.Concat(
		invitationTools(), userTools(), scimReceiverTools(), orgTools(), memberTools(), keyTools(), agentTools(),
		platformTools())
}

//nolint:funlen // the table of tools is the surface; splitting it would only scatter the tools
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
			description: "Invite users to create an account with an invitation id. This needs the account owner's " +
				"approval." + sealedDelivery,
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
				publicKeyProperty +
				`},"required":["type","numInvites","publicKey"],"additionalProperties":false}`),
			method: http.MethodPost, path: "/api/invitation", args: bodyArguments,
			readOnly: false, destructive: false, repeatable: false,
		},
		{
			name: "update_invitation", title: "Change how many accounts an invitation may create",
			description: "Change how many accounts an invitation may create (numInvites). Raising it lets more " +
				"accounts of the invitation's role register, so it needs an administrator's approval.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The invitation's id."},"numInvites":{"type":"integer","minimum":1,"maximum":10000,` +
				`"description":"How many accounts the invitation may create."}},` +
				`"required":["id","numInvites"],"additionalProperties":false}`),
			method: http.MethodPatch, path: "/api/invitation/" + idPlaceholder, args: idBodyArguments,
			bodyMember: "numInvites", readOnly: false, destructive: false, repeatable: true,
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

// scimReceiverTools are the tools of the outbound SCIM receivers, which are the platform administrator's. Each write
// needs the administrator's approval of the exact request, since a receiver is told about every person it is scoped to.
func scimReceiverTools() []tool {
	const idSchema = `"id":{"type":"string","description":"The receiver's id, as list_scim_receivers returns it."}`

	return []tool{
		{
			name: "list_scim_receivers", title: "List SCIM receivers",
			description: "List the outbound SCIM receivers, newest first. A receiver is an application that is told, in SCIM, " +
				"about the users, organizations and agents it is scoped to. Each has its address and the organization " +
				"it is limited to, absent when it hears of everything.",
			schema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/scim/receiver", args: noArguments,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "get_scim_receiver", title: "Get a SCIM receiver",
			description: "Read one outbound SCIM receiver: its description, address and the organization it is limited " +
				"to (absent for everything).",
			schema: json.RawMessage(`{"type":"object","properties":{` + idSchema + `},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/scim/receiver/" + idPlaceholder, args: idArgument,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "create_scim_receiver", title: "Register a SCIM receiver",
			description: "Register an application to be told, in SCIM, about the users, organizations and agents of " +
				"the platform, or of one organization. It is sent what changes from now on and everything else at the " +
				"next hourly reconcile. Its address and organization cannot be changed afterwards: to change either, " +
				"remove the receiver and register another. This needs an administrator's approval.",
			schema: json.RawMessage(`{"type":"object","properties":{` +
				`"description":{"type":"string","description":"What the receiver is, 1 to 128 bytes."},` +
				`"baseUrl":{"type":"string","description":"The root of the receiver's SCIM service: https, or ` +
				`http for localhost or 127.0.0.1, with no userinfo, query or fragment."},` +
				`"orgId":{"type":"string","description":"A standard organization to limit the receiver to its ` +
				`people, their agents and the sandboxes they made. Leave out for everything."}},` +
				`"required":["description","baseUrl"],"additionalProperties":false}`),
			method: http.MethodPost, path: "/api/scim/receiver", args: bodyArguments,
			readOnly: false, destructive: false, repeatable: false,
		},
		{
			name: "delete_scim_receiver", title: "Remove a SCIM receiver",
			description: "Remove an outbound SCIM receiver and everything queued for it. This cannot be undone, and " +
				"the receiver keeps whatever it was already sent: authsu does not delete it there. This needs an " +
				"administrator's approval.",
			schema: json.RawMessage(`{"type":"object","properties":{` + idSchema + `},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodDelete, path: "/api/scim/receiver/" + idPlaceholder, args: idArgument,
			readOnly: false, destructive: true, repeatable: false,
		},
	}
}

func userTools() []tool {
	return []tool{
		{
			name: "list_users", title: "List users",
			description: "List accounts, newest first, one page at a time, revoked ones included. Each has its " +
				"role, the invitation it came from, its name, email and picture and whether it is active or revoked. When the " +
				"answer has a next member, pass it as cursor to read the following page.",
			schema: json.RawMessage(`{"type":"object","properties":{` + limitProperty + `,` + cursorProperty +
				`},"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/user", args: pageArguments,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "get_user", title: "Get a user",
			description: "Read one account: its role, the invitation it came from, its name, email and picture and " +
				"whether it is active or revoked. Pass the id \"me\" for the account of the credential making the call, " +
				"which is how an administrator reads their own account.",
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
			description: "Rename an organization or a sandbox. An expired sandbox cannot be renamed. This needs the " +
				"approval of an administrator of the organization.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The organization's id."},"name":{"type":"string",` +
				`"description":"The new name."}},"required":["id","name"],"additionalProperties":false}`),
			method: http.MethodPatch, path: "/api/org/" + idPlaceholder, args: idBodyArguments,
			bodyMember: nameMember, readOnly: false, destructive: false, repeatable: true,
		},
		{
			name: "delete_sandbox", title: "Delete a sandbox",
			description: "Delete a sandbox and everything in it, its agents included. This cannot be undone. A " +
				"standard organization is never deleted and is refused. This needs the approval of the sandbox's " +
				"administrator.",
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
				"promoted, and an organization's last unrevoked administrator cannot be demoted. This needs the approval " +
				"of an administrator of the organization.",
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
				"working at once. The last active platform administrator cannot be revoked. This needs the approval of " +
				"an administrator of the organization.",
			schema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string",` +
				`"description":"The member's user id, as list_org_members returns it."}},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodDelete, path: "/api/member/" + idPlaceholder, args: idArgument,
			readOnly: false, destructive: true, repeatable: true,
		},
	}
}

// keyTools are the tools of the caller's own API keys. Each write needs the owner's approval, so a key is only made or
// ended with the person present, and a new key's token is returned sealed to a public key the call carries.
func keyTools() []tool {
	const idSchema = `"id":{"type":"string","description":"The key's id, as list_keys returns it."}`

	return []tool{
		{
			name: "list_keys", title: "List API keys",
			description: "List the API keys of the account of the credential making the call, newest first, one " +
				"page at a time, with each one's name, scopes, status and expiry. A key's token is never shown " +
				"again after it is created. When the answer has a next member, pass it as cursor to read the " +
				"following page.",
			schema: json.RawMessage(`{"type":"object","properties":{` + limitProperty + `,` + cursorProperty +
				`},"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/key", args: pageArguments,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "get_key", title: "Get an API key",
			description: "Read one of the account's API keys: its name, scopes, status and expiry.",
			schema: json.RawMessage(`{"type":"object","properties":{` + idSchema + `},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/key/" + idPlaceholder, args: idArgument,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "create_key", title: "Create an API key",
			description: "Create an API key for the account, with the scopes and lifetime asked for. A key is a " +
				"credential, so this needs the account owner's approval." + sealedDelivery,
			schema: json.RawMessage(`{"type":"object","properties":{` +
				`"name":{"type":"string","description":"What the key is for."},` +
				`"scopes":{"type":"array","items":{"type":"string"},"maxItems":48,` +
				`"description":"What the key may do. Leave out for the account's default scopes."},` +
				`"lifetimeDays":{"type":"integer","minimum":1,"description":"How long it lasts. Leave out for the default."},` +
				publicKeyProperty +
				`},"required":["name","publicKey"],"additionalProperties":false}`),
			method: http.MethodPost, path: "/api/key", args: bodyArguments,
			readOnly: false, destructive: false, repeatable: false,
		},
		{
			name: "rename_key", title: "Rename an API key",
			description: "Change the name of one of the account's API keys. This needs the account owner's approval.",
			schema: json.RawMessage(`{"type":"object","properties":{` + idSchema + `,` +
				`"name":{"type":"string","description":"The new name."}},` +
				`"required":["id","name"],"additionalProperties":false}`),
			method: http.MethodPatch, path: "/api/key/" + idPlaceholder, args: idBodyArguments,
			bodyMember: nameMember, readOnly: false, destructive: false, repeatable: true,
		},
		{
			name: "revoke_key", title: "Revoke an API key",
			description: "Revoke one of the account's API keys so it stops working at once. It cannot be undone, and " +
				"the key presented with this call cannot be revoked by it. This needs the account owner's approval.",
			schema: json.RawMessage(`{"type":"object","properties":{` + idSchema + `},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodDelete, path: "/api/key/" + idPlaceholder, args: idArgument,
			readOnly: false, destructive: true, repeatable: true,
		},
	}
}

// agentTools are the tools of the account's agents. Each write needs the owner's approval, an agent's included, so an
// agent is only made, widened or ended with the person present.
//
//nolint:funlen // the table of tools is the surface; splitting it would only scatter the tools
func agentTools() []tool {
	const idSchema = `"id":{"type":"string","description":"The agent's id."}`

	return []tool{
		{
			name: "list_agents", title: "List agents",
			description: "List the agents the credential may see, newest first, one page at a time. When the answer " +
				"has a next member, pass it as cursor to read the following page.",
			schema: json.RawMessage(`{"type":"object","properties":{` + limitProperty + `,` + cursorProperty +
				`},"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/agent", args: pageArguments,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "get_agent", title: "Get an agent",
			description: "Read one agent: its name, scopes, app scopes, labels, picture and status.",
			schema: json.RawMessage(`{"type":"object","properties":{` + idSchema + `},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodGet, path: "/api/agent/" + idPlaceholder, args: idArgument,
			readOnly: true, destructive: false, repeatable: true,
		},
		{
			name: "create_agent", title: "Create an agent",
			description: "Create an agent and its API key, with the scopes asked for, which can be no broader than " +
				"the credential making the call. An agent is a principal that acts for the account, so this needs " +
				"the account owner's approval." + sealedDelivery,
			schema: json.RawMessage(`{"type":"object","properties":{` +
				`"name":{"type":"string","description":"What the agent is called."},` +
				`"labels":{"type":"array","items":{"type":"string"},"maxItems":20,"description":"Labels for the agent."},` +
				`"scopes":{"type":"array","items":{"type":"string"},"description":"What the agent may do."},` +
				`"keyScopes":{"type":"array","items":{"type":"string"},"description":"What its key may do."},` +
				`"appScopes":{"type":"array","items":{"type":"string"},"maxItems":16,` +
				`"description":"The scopes of the app the agent is for."},` +
				`"picture":{"type":"string","description":"sprite:<name>, monogram:<theme>:<text> or picture:<id> of one of ` +
				`the owner's uploaded pictures."},` +
				`"sandboxId":{"type":"string","description":"The sandbox to confine the agent to."},` +
				publicKeyProperty +
				`},"required":["name","publicKey"],"additionalProperties":false}`),
			method: http.MethodPost, path: "/api/agent", args: bodyArguments,
			readOnly: false, destructive: false, repeatable: false,
		},
		{
			name: "update_agent", title: "Change an agent",
			description: "Change an agent's name, picture, app scopes or labels. App scopes can only be taken away " +
				"here, never added: a list naming a scope the agent does not already hold is refused, and only the " +
				"owner signed in can widen one. This needs the account owner's approval.",
			schema: json.RawMessage(`{"type":"object","properties":{` + idSchema + `,` +
				`"name":{"type":"string"},"picture":{"type":["string","null"],` +
				`"description":"sprite:<name>, monogram:<theme>:<text> or picture:<id>; null clears it."},` +
				`"appScopes":{"type":"array","items":{"type":"string"},"maxItems":16},` +
				`"addLabels":{"type":"array","items":{"type":"string"},"maxItems":20},` +
				`"removeLabels":{"type":"array","items":{"type":"string"},"maxItems":20}},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodPatch, path: "/api/agent/" + idPlaceholder, args: idRestArguments,
			readOnly: false, destructive: false, repeatable: true,
		},
		{
			name: "revoke_agent", title: "Revoke an agent",
			description: "Revoke an agent and its keys so they stop working at once. It cannot be undone. This needs " +
				"the account owner's approval.",
			schema: json.RawMessage(`{"type":"object","properties":{` + idSchema + `},` +
				`"required":["id"],"additionalProperties":false}`),
			method: http.MethodDelete, path: "/api/agent/" + idPlaceholder, args: idArgument,
			readOnly: false, destructive: true, repeatable: true,
		},
	}
}

// platformTools are the tools of the platform administrator's copy of the organization routes: the same, reaching
// every organization, for an administrator whose approval covers each change at the platform level. Each is its
// plain tool under another name, route and description.
func platformTools() []tool {
	plain := slices.Concat(orgTools(), memberTools())
	out := make([]tool, 0, len(plain))

	for _, t := range plain {
		t.name = "admin_" + t.name
		t.title = "As a platform administrator: " + strings.ToLower(t.title[:1]) + t.title[1:]
		t.description = "For a platform administrator, over every organization and not only their own. " +
			t.description
		t.path = strings.Replace(t.path, "/api/", "/api/admin/", 1)
		out = append(out, t)
	}

	return out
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
	case idRestArguments:
		return t.withIDAndRest(raw)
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

// withIDAndBody is the request of a tool that takes an id and one body member. An unsent member is left out of the
// body so the route says what is missing, in its own code.
func (t tool) withIDAndBody(raw json.RawMessage) (string, []byte, error) {
	path, members, err := t.withIDAndMembers(raw)
	if err != nil {
		return "", nil, err
	}

	for name := range members {
		if name != t.bodyMember {
			return "", nil, unknownArgument()
		}
	}

	return path, encodeMembers(members), nil
}

// withIDAndRest is the request of a tool that takes an id and sends everything else as the route's body, so the
// route's own strictness and error codes decide what is accepted.
func (t tool) withIDAndRest(raw json.RawMessage) (string, []byte, error) {
	path, members, err := t.withIDAndMembers(raw)
	if err != nil {
		return "", nil, err
	}

	return path, encodeMembers(members), nil
}

// withIDAndMembers reads the arguments as members, takes the path from the id and returns every other member as it
// came. An absent id is parsed as an empty one, so the route's own code says it is missing.
func (t tool) withIDAndMembers(raw json.RawMessage) (string, map[string]json.RawMessage, error) {
	members, err := httpapi.DecodeBody[map[string]json.RawMessage](raw).Get()
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the classified client error is the tool's refusal
	}

	id := members["id"]
	if id == nil {
		id = json.RawMessage(`""`)
	}

	path, _, err := t.withID(append(append([]byte(`{"id":`), id...), '}'))
	if err != nil {
		return "", nil, err
	}

	delete(members, "id")

	return path, members, nil
}

// encodeMembers is the JSON object of the members, in name order so the body is the same whatever order they came in.
// Each value is carried raw, so it is the value that was sent, with only the whitespace between tokens gone.
func encodeMembers(members map[string]json.RawMessage) []byte {
	var out bytes.Buffer

	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)

	err := encoder.Encode(members)
	// coverage:ignore: every member is a value the strict decoder has just read, so it is valid JSON
	if err != nil {
		panic("mcp: encode arguments: " + err.Error())
	}

	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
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

// approvalNeeded is the approval a route's 403 approval_needed asks its owner to decide. The id is parsed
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
	return "This action needs the account owner's approval. Run exactly `" + command + "` in a local shell: " +
		"it opens the approval page in the owner's browser and waits for their decision. " +
		"If it exits with 0 (stdout starts with `approved:`), repeat this same tool call with exactly the same " +
		"arguments. If it exits with any other code the action was not approved: do not retry it, and tell the " +
		"owner what happened. An approval covers one attempt of this exact request, so a changed " +
		"argument, or a repeat after the attempt, needs a new approval. This is not an authentication failure: " +
		"do not sign in to this server again."
}

func refused(err error) toolResult {
	text := bytes.TrimRight(httpapi.FailureBody(apierr.As(err)), "\n")

	return toolResult{Content: []content{{Type: contentText, Text: string(text)}}, StructuredContent: nil, IsError: true}
}
