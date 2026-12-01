# MCP endpoint: design rationale

> This document explains *why* the admin MCP endpoint is shaped as it is, not what it offers. The code and the package documentation of `internal/mcp` are authoritative for what exists.

Related: [permissions_design.md](permissions_design.md), [secrets_design.md](secrets_design.md), [oauth_design.md](oauth_design.md), [invitations_design.md](invitations_design.md), [orgs_design.md](orgs_design.md)

## The problem

A platform admin wants to do routine administration (make and revoke an invitation, find and revoke an account, look after an organization and its members) by asking their coding harness, without a management UI that must be kept in step with every route authsu gains. An MCP server is the smallest thing that gives them that, since the harness already knows how to call one.

## A tool is a request to a REST route

A tool has no logic of its own. It names one REST route, turns the model's arguments into the request that route takes, and sends it through the same route table in process, carrying the caller's own credential. The route then does what it does for any caller: resolves the credential, requires the role and scope, parses the body into its own types, and answers in its own format.

That is the whole design, and it has three consequences:

- **The access rule is not duplicated.** A tool can never do more than the caller's key could over REST, and a new rule on a route applies to its tool at once. The endpoint itself declares only a valid credential, the one place a route's declaration is not its whole access rule, so tests send every tool to its route as the roles that should and should not reach it. That is what ties the tools to the real routes.
- **Nothing a route parses is parsed twice.** Arguments go to the route as they came, so the route's strictness and error codes are the tool's. Where a tool takes a page, it uses the route's own parsers, so a tool and a route refuse the same input the same way, and an argument can never add a parameter.
- **A tool cannot reach the endpoint.** The table a tool runs through is built without it, and a tool names a route in code, never from input.

## It is hand-written

A tools-only server is small: one route, message framing and a result shape. Two Go MCP libraries did not build under the pinned TinyGo, and the one that did added a large fraction of the Worker's size. The size budget is a regression guard, not a platform limit, but a library's weight is also surface to review in a service whose job is authentication. What is paid for instead is following the protocol by hand.

The server is stateless: one request in, one response out, no session, no stream. It serves the revisions that open with an initialize handshake, which current harnesses send first; the newest revision replaces that handshake and is not served, and a client that tries it first falls back. A tool's own failure is a result the model can read and correct; a failure of the protocol is a protocol error.

## The credential is an API key only

The routes a tool reaches see only the `Authorization` header, so a browser session, which is a cookie, would pass the endpoint and fail inside; a session is refused at the endpoint instead. An admin makes a key with the scopes the tools need, and an admin scope works only together with the administrator role, so the key is never more than the admin could do.

A static key in a harness's configuration is not ideal, and OAuth would be the better credential: short-lived, revocable, consented to by the admin. The endpoint does not take it because authsu is the authorization server for exactly two resources, its own API and the Pages app ([oauth_design.md](oauth_design.md)), and the endpoint is neither. A token is issued for one audience, so OAuth here would need a registered resource of its own, plus the resource-server half of the protocol so a harness can discover the authorization server. And because every tool is a request carrying the caller's own header, each route it reaches would have to accept that token too, while an admin's OAuth token lacks the platform administrator's override the tools rely on. That is a decision for the whole authorization model, not one endpoint. Meanwhile a harness that can read a key from a file or helper keeps it out of its configuration.

## Secrets pass through a model

A tool result is read by a model, and whoever hosts it keeps the result. A secret in a result would sit in those logs, so a tool never returns one in the clear: the route answers only with the secret sealed to a public key the call carries ([secrets_design.md](secrets_design.md)), and the tool forwards that key and returns the route's answer. The model cannot make a key pair itself, but it can drive a command-line client that generates the key and opens the sealed result without the secret ever entering the conversation.

## The surface stops where an administrator has a reason

A tool exists for a route when an administrator has a reason to ask for it in a conversation. Creating a sandbox is not one, because a sandbox is a user's own, with that user as its administrator.

- **Lists are paged.** A model reads a whole result, so an unbounded list is a cost and lets one noisy table push everything else out of its context.
- **"Me" is a route, not an id.** An administrator first needs to know who the key speaks for. Rewriting `me` into an id inside a tool would make `me` an id that is sometimes not one, and every route that parses ids would have to know. Instead the caller's own account is a route found by the credential, and the tool names it only for the exact word.
- **Who may act on an organization is the route's rule, not the tool's.** Organization routes are not admin routes: the write decides who the caller is to the organization, with the platform administrator's override. The tools inherit that, so an admin's key sees every organization and a member's key is told what a member is told.
- **A tool sends what a route parses, and only that.** Arguments are read as strictly as a body, and a missing member stays missing, so the route refuses it under its own code.
- **A revoke is final, and the tool says so.** It cannot be undone and has the most to lose by a mistaken id, so it is marked destructive for the harness to ask first, and says a person let back in is a new account.

## There is no tool to create an organization

There is no route either. An invitation that names no organization already gives each person who registers an organization of their own to name and administer ([orgs_design.md](orgs_design.md)), so an admin who wants a new organization creates an invitation. An organization with no members would be a record nobody can reach, and organizations are never deleted.

## Accepted costs

- The key lives in the harness's configuration or environment.
- Following the protocol by hand means following its revisions by hand.
- The tool surface is a curated subset, not a mirror of the API.

## What is deliberately not here

- **A tool that mirrors every route.** A tool needs a conversational reason.
- **Session cookies.** The routes behind a tool cannot see them.
- **Tools that hold their own authorization logic.** The route is the only rule.
