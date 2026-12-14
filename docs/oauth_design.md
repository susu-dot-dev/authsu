# OAuth: design rationale

> This document explains *why* OAuth is shaped the way it is, not what it does. The code is authoritative for what exists.

Related: [secrets_design.md](secrets_design.md), [agents_design.md](agents_design.md), [permissions_design.md](permissions_design.md), [login_design.md](login_design.md), [mcp_design.md](mcp_design.md)

## The problem

authsu's own credentials are presented only to authsu. Two needs fall outside that:

- **Other services need to know who a request speaks for.** Handing them a session or an API key would make them the user at authsu.
- **Outside software needs a standard way to be authorized by a person.** A coding harness expects to open a browser, let the person sign in with a passkey and approve, and come back with a token.

The answer is standard OAuth 2.1 and OpenID Connect, with authsu as the authorization server and the user always the subject. The protocol is not bespoke. What is particular to authsu is a handful of policy decisions about who may ask for what, and those are the subject of this document.

## Resource servers are separate, and so are their scopes

authsu is the authorization server for exactly two resource servers: its own API and the Pages application. They are a fixed list in code, not a registry, so adding a resource server is a reviewed change and a deployment cannot name an arbitrary URL as one.

**Each resource server owns its scope vocabulary, and the vocabularies are disjoint.** A scope names something a token may do *at one place*, so it has exactly one owner. A request names the resource it wants and may ask only for scopes that resource defines. A token is bound to one resource and is refused at any other, answered as if it did not exist.

This is the decision that most shaped the rest, and it was learned the hard way. The tempting alternative is one shared namespace in which an agent's scopes cover everything. It fails in three ways:

- The agent's scopes would have to include scopes of services authsu does not control, so authsu's permission model would grow a dependency on every service it issues tokens for.
- A scope that means one thing at one resource and something else at another cannot be reasoned about, and a token leaked from one service would be usable at the other.
- The security model of authsu's own scopes (a role gates admin scopes, scopes only narrow) says nothing about what the Pages application does with `pages:write`. Merging them would imply authsu vouches for behaviour it cannot see.

So authsu's scopes and the app's scopes are different kinds of thing, held in different places, bounded by different rules, and never combined into one list anywhere: not on an agent, not in a request, not in a response. The OpenID Connect words (identity claims, an ID token, a refresh token) are protocol, not scopes of either resource, and either resource accepts them.

A request that names no scope never widens: it gets a resource's defaults, written out in full, and for authsu's own API that is identity only.

**A resource may have more than one identifier and is still one resource.** A client discovering an MCP endpoint is told to name that endpoint's address as the resource, so it must be accepted and a token bound to it, or the client's resource and the token's audience disagree. This holds for both resources: the app's endpoint and authsu's own. A second address is not a second service: it has the same scopes, defaults and name, a token bound to either is a credential at the one resource, and a grant for either ends an older grant for the other. What a token exchange issues is always bound to the origin, the canonical identifier, so the identifier a token carries never depends on how a caller spelled the request. A third resource with its own vocabulary would split one application's authority across two lists on every agent and make a client hold two grants to use one product.

**Accepted cost.** A client that wants both authsu and the app asks twice, once per resource. That is the same cost the protocol imposes on any client of two services.

## Clients are public, and identified by a document they host

Clients are public and use PKCE. There is no registration and authsu keeps no client list: a client's identifier is an HTTPS URL, and authsu reads the client's name and redirect addresses from the document served there. A harness that supports this needs nothing from us beforehand.

This makes authsu fetch a URL a stranger chose, which is the riskiest part of the design, so the document and the fetch are held to the same posture as every other inbound value: parsed once into a type that only its parser can build, refused rather than corrected, and bounded in size and time. What the person approved is recorded on the grant, so a later change to the document cannot widen it. The consent screen shows the client's host as well as its claimed name, because the host is what authsu checked.

Three deliberate stances are worth recording because each departs from the stricter option:

- **Unknown members of the document are ignored**, unlike authsu's own JSON, because real clients publish many members authsu has no use for, and ignoring them costs nothing: only what authsu checks is acted on.
- **Loopback redirects are accepted, including the `localhost` name**, although the standard discourages the name, because clients in the wild register only that. PKCE is what bounds the exposure every loopback form shares. Custom-scheme redirects are refused: no one owns a scheme, so any app on the device could take the code.
- **PKCE is required, with S256 only.** A public client has nothing else to bind the code to, and the default method protects nothing.

**Accepted cost.** The fetch is triggered by unauthenticated requests, so anyone can make authsu fetch a URL. The amplification is bounded by timeout and size and by nothing else; rate limiting is a separate decision that has not been made.

## Trust matters in one moment: who holds the grant

Every client is identified, fetched and checked the same way. The only thing trust changes is **who holds the grant it creates**, and so whether there is a consent screen.

- **The one trusted client is the Pages app.** It signs a person in with no consent screen, and the grant is held by the user. The person is using a product they opened, so there is no software to separate from them.
- **Every other client goes through consent and its grant is held by an agent**: a new one created for the purpose, or one of the person's own. What a third party's token can do is bounded where it is used, not at consent: by the person's role, the agent's list and each route's own declaration. Whatever widens authority or ends a credential needs the owner's approval of the exact request, so the approval, not the kind of credential, is what keeps an outside product from widening anything unseen. Because consent does not limit the scopes a client may ask for, the consent screen is told which of them are administrator scopes, so the person can see that approving them lets the client act as an administrator.

Trust is a name in code compared whole, never a flag in a document, and it is enforced where the grant is written and not only where it is chosen. After the grant exists nothing branches on who the client was; a token's behaviour follows from the grant. The user is the subject and the agent, when there is one, the actor, exactly as for every agent credential ([agents_design.md](agents_design.md)).

**Approval is a person delegating**, so it needs a passkey session, never a key and never an agent. It is also the authorization itself: everything carried through sign-in is the client's own parameters, sealed and integrity-protected, and nothing is stored until the person approves. Approval is single use, guarded by a record that outlives the request it guards. A request that fails before its redirect address is trusted never redirects to the client, which closes the usual open-redirect hole.

## Consent never edits an agent

An agent's limits are set through the agent's own routes and nowhere else. Consent may *create* an agent with the limits the person chose, and may *attach* a grant to an existing agent, but it never rewrites one. Several grants can share an agent, so a grant that reshaped the agent would reshape what every other grant relies on, and a client could widen its own ceiling by being approved.

The consequence is a clean division of what bounds a token, consistent with the disjoint vocabularies above:

- **The grant records what the client may ask for.** It is the ceiling of the request.
- **The agent records what the person lets this software do**, in two lists, one per resource server's vocabulary. The list matching a scope's owner bounds it, read live. Narrowing an agent therefore shows at the very next question about a token issued before, with no write to the token.
- **A grant held by the user has no agent**, so only the token and the resource limit it. What the user may do inside the app is the app's to know.

## Tokens are opaque, bound to one audience, and read live

Access and refresh tokens are ordinary authsu secrets ([secrets_design.md](secrets_design.md)): opaque, hashed at rest, and read live. A resource server cannot verify one alone and asks authsu what it means, so revoking a grant, an agent or a user takes effect at the next request and no signing key is involved in authorization. The cost, a call to authsu per request, is accepted.

An access token is bound to the audience of its own row, not its grant's, because token exchange issues a token for one resource out of a grant for the other. A token is found only for the audience asking.

Lifetimes follow exposure: short where a value is exposed or waited for, long where a client must keep working. A refresh token rotates once and keeps no history and does no reuse detection, for the reason given in the secrets document.

**A user has one live grant per client and resource.** Authorizing again would otherwise leave the old grant alive until its refresh token lapsed, so exchanging a new grant's code ends the older ones. It happens at the exchange and not at consent, so an abandoned sign-in ends nothing that works. It orders by consent time, not exchange time, so a slow old code cannot kill the newer grant. That ordering is exact within one isolate and best effort across isolates; what is never allowed is two live grants after both are exchanged.

## An OAuth token is a credential at authsu's API only by opting in

authsu's own API accepts an OAuth access token only for the authsu resource, and only on routes that declare they accept one. The list is deliberately short: an app may manage a person's sandboxes and find colleagues, and nothing else.

Such a token is treated exactly as an API key is, through the same permission calculation, with no OAuth special case in it. Three decisions keep it from becoming a way to widen authority:

- **It has no reach of its own.** Authority over every organization comes from a route declared for platform administrators, never from the kind of credential, so an outside product's token reaches it only as far as its user is an administrator and the person approves.
- **Whether an agent holds the credential is the same question for every kind.** A route that refuses agents refuses an agent's token as it refuses the agent's key.
- **It may create agents only inside a sandbox**, and what the new agent may hold is bounded by the token and by its agent, both. Creating further ordinary agents through a credential an outside product holds would be the way to widen what that token may do.

## Token exchange exists because the resources are separate

The Pages app holds a user's token for the app and must call authsu's own API as that person. Because the vocabularies are disjoint, that token is no good at authsu. The answer is standard token exchange, available to the app alone, which proves itself with a secret shared between the two services and must also present the person's live token. A leaked secret alone issues nothing.

What is issued is a short-lived token of the subject's own grant for authsu's API, drawn from a small allow-list of reads. It dies with the grant, so revocation reaches it. The subject token's own scope does not limit what is issued: the subject proves the person is signed in and who they and their agent are, and the bound is what every credential of authsu's API has.

## Introspection is authenticated, and the audience is the caller's

A resource server learns what a token means by asking. The only other resource server is the app, and it already holds a secret, so introspection requires it as the standard says it must. The audience comes from who authenticated and never from the request, so a token for another resource is simply inactive (every identifier of the app's own resource is the app's), which is also how a token that leaked from one service is of no use at another. The reported scope is the effective one: the token's, the resource's and the matching agent list, computed at each question and never stored.

## The ID token is the only JWT, and authsu only signs it

OpenID Connect requires a signed ID token. It is the one place a JWT appears, and it says who signed in and grants nothing. authsu only *signs*; it never reads one, so there is no algorithm to confuse and no claim to trust, and the signer is a few lines of standard library with a fixed header. **If authsu ever has to read or verify a JWT, replace the signer with a vetted library; do not extend it to parse.** Parsing and verifying are where JWT vulnerabilities live, and a test makes that change a visible one.

The signing key is its own secret, never derived from the root key, and is loaded only by the routes that need it because parsing it is expensive under wasm. Rotating it invalidates ID tokens already issued, which is accepted because they are short-lived and read once.

## The OAuth boundary differs from the rest of the API, deliberately

Four assumptions of the ordinary API do not hold for OAuth and are changed on purpose rather than worked around: standard endpoints are form-encoded, not JSON, because browsers' ambient credentials do not authenticate them and a form is therefore no CSRF risk there; parameters are read as the standard says, ignoring unknown ones, as a second deliberate exception to strict decoding alongside the client document; errors use the standard's own body; and cross-origin policy is declared per route as an exact list, never a prefix, so a route added later is not published by accident.

## What is deliberately not here

- **A shared scope namespace**, for the reasons above.
- **Registration, and secrets for third-party clients.** The one confidential client is the app.
- **Reuse detection and signing-key overlap**, for the reasons in the secrets document and above: each trades a simpler, fully testable mechanism for a protection against a narrow case.

A browser may cancel before it has an issuer session. The public request view
therefore carries a denial callback built from the checked request. It grants
nothing and does not relax the consent route's credential requirement. The
client uses its own browser-bound transaction to recover the original destination;
the sign-in UI need not learn or choose that destination.
The holder of a sealed request can consequently see its full checked callback
and state, including any registered callback query. That is the intended browser
handoff boundary; deployments must not put credentials in registered callback
URLs. The callback retains its issuer and registered query rather than changing
the client's response contract.
