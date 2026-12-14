# MCP endpoint: design rationale

> This document explains *why* the MCP endpoint is shaped as it is, not what it offers. The code and the package documentation of `internal/mcp` are authoritative for what exists.

Related: [permissions_design.md](permissions_design.md), [secrets_design.md](secrets_design.md), [oauth_design.md](oauth_design.md), [invitations_design.md](invitations_design.md), [orgs_design.md](orgs_design.md)

## The problem

A person wants to do routine administration (make and revoke an invitation, find and revoke an account, look after an organization and its members) by asking their coding harness, without a management UI that must be kept in step with every route authsu gains. An MCP server is the smallest thing that gives them that, since the harness already knows how to call one. It must work for a harness the person has only just pointed at it, so it cannot assume a key was made in advance.

## A tool is a request to a REST route

A tool has no logic of its own. It names one REST route, turns the model's arguments into the request that route takes, and sends it through the same route table in process, carrying the caller's own credential. The route then does what it does for any caller: resolves the credential, requires the role and scope, parses the body into its own types, and answers in its own format.

That is the whole design, and it has three consequences:

- **The access rule is not duplicated.** A tool can never do more than the caller's credential could over REST, and a new rule on a route applies to its tool at once. The tool list is the same for every caller and says nothing about who may use which tool; a refusal is the route's. The endpoint itself declares only a valid credential, the one place a route's declaration is not its whole access rule, so tests send every tool to its route as the callers that should and should not reach it. That is what ties the tools to the real routes.
- **Nothing a route parses is parsed twice.** Arguments go to the route as they came, so the route's strictness and error codes are the tool's. Where a tool takes a page, it uses the route's own parsers, so a tool and a route refuse the same input the same way, and an argument can never add a parameter.
- **A tool cannot reach the endpoint.** The table a tool runs through is built without it, and a tool names a route in code, never from input.

## It is hand-written

A tools-only server is small: one route, message framing and a result shape. Two Go MCP libraries did not build under the pinned TinyGo, and the one that did added a large fraction of the Worker's size. The size budget is a regression guard, not a platform limit, but a library's weight is also surface to review in a service whose job is authentication. What is paid for instead is following the protocol by hand.

The server is stateless: one request in, one response out, no session, no stream. It serves the revisions that open with an initialize handshake, which current harnesses send first; the newest revision replaces that handshake and is not served, and a client that tries it first falls back. A tool's own failure is a result the model can read and correct; a failure of the protocol is a protocol error.

## The credential is a key or an access token

The endpoint is a door onto authsu's own API, so it takes what that API takes: an API key, or an OAuth access token issued for authsu itself. The endpoint is not a resource of its own, but a second address of the API: a client configured with the endpoint is told to name that address as the resource, and a token bound to it is the same credential as one bound to the API's origin, so every tool carries the caller's own header into a route that checks the audience as it always did. A browser session is refused, since the routes a tool reaches see only the `Authorization` header and a cookie would pass the endpoint and fail inside.

What a caller may do is bounded as for any credential, not by what kind it is: the role gates administrator scopes, the credential's scope and the agent's list narrow it. An outside client's token is bounded where it is used and not at consent, because the agent and the role are where the person can see and change what it may do. What a token cannot do alone is widen authority or end a credential: those need the owner's approval ([approval_design.md](approval_design.md)).

The endpoint publishes the protected resource metadata that tells a harness which authorization server to ask, and answers a request with no credential with a challenge that points at it. The resource and the authorization server are the same service, so a harness finds both from the one address it was given. A harness checks that the resource a document names is the address it was configured with, and the standard requires the document's resource to be the identifier its own address was built from, so the endpoint publishes one document per address, each naming itself, rather than one document that is right for only one of them.

A static key remains the choice for a harness that cannot run a browser flow.

## Secrets pass through a model

A tool result is read by a model, and whoever hosts it keeps the result. A secret in a result would sit in those logs, so a tool never returns one in the clear: the route answers only with the secret sealed to a public key the call carries ([secrets_design.md](secrets_design.md)), and the tool forwards that key and returns the route's answer. The model cannot make a key pair itself, but it can drive a command-line client that generates the key and opens the sealed result without the secret ever entering the conversation.

## An approval is asked for by telling the model one command

A model cannot wait for a person, and a remote server cannot reach the machine the person is at. So when a route answers that an approval is needed, the tool adds to the route's unchanged error one sentence of instruction naming the single local command that gets it decided, and the model's harness runs it and repeats the call. The command is built only from an id parsed again, so nothing a route returned can add words to a command a model will run. The instruction also says this is no reason to sign in again, because a harness that read a 403 as a lost credential would discard a working connection. A refused or timed-out approval is for the model to report, not to retry. The tool does not wait, poll or hold a ticket: that is the command-line client's job ([approval_design.md](approval_design.md)).

## The surface stops where an administrator has a reason

A tool exists for a route when an administrator has a reason to ask for it in a conversation. Creating a sandbox is not one, because a sandbox is a user's own, with that user as its administrator.

- **Lists are paged.** A model reads a whole result, so an unbounded list is a cost and lets one noisy table push everything else out of its context.
- **"Me" is a route, not an id.** An administrator first needs to know who the key speaks for. Rewriting `me` into an id inside a tool would make `me` an id that is sometimes not one, and every route that parses ids would have to know. Instead the caller's own account is a route found by the credential, and the tool names it only for the exact word.
- **Who may act on an organization is the route's rule, not the tool's.** Organization routes are not admin routes: the write decides who the caller is to the organization. The tools inherit that, so an admin's key sees every organization, while a member's key, or any access token, is told what a member is told.
- **A tool sends what a route parses, and only that.** Arguments are read as strictly as a body, and a missing member stays missing, so the route refuses it under its own code.
- **A revoke is final, and the tool says so.** It cannot be undone and has the most to lose by a mistaken id, so it is marked destructive for the harness to ask first, and says a person let back in is a new account.
- **A tool that makes a credential or an agent returns its secret sealed**, as the invitation tool does, and its description tells the model the commands that keep the secret out of the conversation. The platform administrator's copy of an organization tool is its own tool, because the model should choose that authority on purpose.

## There is no tool to create an organization

There is no route either. An invitation that names no organization already gives each person who registers an organization of their own to name and administer ([orgs_design.md](orgs_design.md)), so an admin who wants a new organization creates an invitation. An organization with no members would be a record nobody can reach, and organizations are never deleted.

## Accepted costs

- A key lives in the harness's configuration or environment.
- A token is no stronger than the agent that holds it, so a person who approves a client with a broad agent has approved a broad client.
- Following the protocol by hand means following its revisions by hand.
- The tool surface is a curated subset, not a mirror of the API.

## What is deliberately not here

- **A tool that mirrors every route.** A tool needs a conversational reason.
- **A resource of the endpoint's own.** The endpoint is an address of the API, not a third audience with a scope vocabulary of its own.
- **A tool list that depends on the caller.** The route decides, and a list that hid tools would be a second rule to keep in step.
- **Session cookies.** The routes behind a tool cannot see them.
- **Tools that hold their own authorization logic.** The route is the only rule.
