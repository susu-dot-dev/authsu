# Permissions: design rationale

> This document explains *why* permissions are shaped the way they are, not what they are. The code is authoritative for the scope names, the bundles, the credential kinds and each route's declared access.

Related: [agents_design.md](agents_design.md), [users_design.md](users_design.md), [secrets_design.md](secrets_design.md), [oauth_design.md](oauth_design.md), [orgs_design.md](orgs_design.md)

## The problem

Software acts for a person, and the person can change at any time: promoted, demoted, revoked. Credentials last days or months. Permissions have to be correct for the person as they are *now*, narrowable per agent and per credential, and impossible to turn into a way to gain authority.

Three things limit a request: the **user**, whose authority it always is; the **agent**, if one is acting; and the **credential** presented. One rule holds throughout: **each layer can only narrow the ones above it.** A credential never adds to its agent, and an agent never adds to its user.

## The role is the gate; scopes only narrow

The user's role is the primary security gate, and a scope never grants what the role does not. Scopes restrict a credential further and never extend it. A route that needs an administrator scope also needs the administrator role, enforced by the boundary so a route cannot forget it. A member whose credential names every admin scope gets nothing from them.

This is why nothing needs to stop a user writing any scope onto their own agent: a scope the user could not use anyway is harmless. Administering an organization is likewise a gate, held as a relation to that organization and not as a scope ([orgs_design.md](orgs_design.md)).

## Scopes name one thing at one place

A scope names a single action on a single kind of thing. Self versus others is a different thing, not a qualifier: reading who you are, and ending the credential you present, need no scope, because neither widens what anyone can do. A bundle is a named set of scopes, defined in code and never containing another bundle, so reading its definition tells you everything it grants.

Bundles are expanded when a request is checked and not when a list is written, so adding a scope to a bundle reaches everything that names it, while listing scopes individually is how to opt out. The default bundles are where "elevated, never a default" lives: a user's own keys can create agents, an agent's cannot unless that is named for it.

**Unknown names are refused where a list is written and grant nothing where one is read**, so a typo fails loudly while removing a scope from the code only ever removes access.

### Two vocabularies, never merged

authsu's scopes protect authsu's API. The Pages application has its own scopes, which authsu cannot interpret ([oauth_design.md](oauth_design.md)). The two are different kinds of thing and live in different places:

- **An agent holds two lists**, one per vocabulary. authsu's list bounds what an agent may do at authsu. The app list bounds what an agent may be told it can do at the app.
- **The lists are never merged**, in storage, in a request or in a response, and a name is checked only against the list for the place that owns it.
- **The app list is never defaulted.** An absent list means empty, so nothing on the server ever widens an agent by omission. A frontend that wants to pre-fill a choice for a person does so in what it sends.

This is the permission-side consequence of keeping resource servers separate. Folding the app's scopes into authsu's list would make authsu's permission model depend on services it does not control, and would let an authsu bundle quietly grant something at the app.

## Credentials carry nothing, and are fixed when issued

A credential's scopes are stored with it when it is issued and never change. Everything that can change (the role, the account's standing, the agent's standing and limits) is read on every request, in the same read that resolves the credential ([secrets_design.md](secrets_design.md)). Effective permissions are computed at read time and never stored to make a read work.

The agent's list is its primary permission set, and every credential it holds only narrows it. This holds whatever the kind of credential: an API key and an OAuth token an agent holds are alike. A credential may name scopes its holder does not have; that is harmless because the role gate refuses them, and it is latent, so a later promotion would activate them. That is the price of issuing credentials with plain defaults, and it is why defaults are bundles and not snapshots.

**A session is a user credential for this purpose.** It goes through the same calculation. A stronger step-up, if one is ever added, would be its own mechanism and not a smaller session.

## One credential per request, told apart by kind

A request presents exactly one credential, from one place. A request carrying two is refused whole, because accepting either would let whoever controls the other choose. Each kind is told apart by its own tag, so a session cannot be passed off as a key, a refresh token is no credential at all, and an OAuth token is never resolved as a key or the reverse.

An OAuth access token is an API key in everything the calculation says. It differs in being held by an outside service, so a route accepts it only by declaring so, and it never carries the platform administrator's override ([oauth_design.md](oauth_design.md)).

## Checks outside scopes

Some requirements are about *what kind of credential* is in use rather than what it may do, and they are checked beside the scope, never folded into it: that a person was present at a passkey ceremony, that no agent is acting, that a sandboxed agent is confined, that an OAuth token is accepted. Whether an agent is acting is one question for every kind of credential.

Each route declares all of this as data, so reviewing permissions is reading a table, and leaving it out fails when the routes are built. The checks run after the credential is known to be valid and in a fixed order, so the answer does not depend on which check a request happens to trip first.

## Issuing keys and creating agents

**Issuing a key requires a person present and refuses agents.** A leaked key cannot be used to issue more keys, and an agent cannot issue keys for itself or its siblings. An agent's lifetime of keys is capped shorter than a user's, because an agent's credential is the one most likely to sit in software.

**Creating an agent is bounded by who asks.** A user chooses freely, because the role and the lists bound every request anyway, and creating agents programmatically from a user's key is deliberate. An agent may create only an agent no more capable than itself, and the rule is a literal one: a new agent's lists must be contained, as written, in the creator's. Literal containment is what keeps it simple, because if one list is contained in another its expansion is contained in the other's however the bundles change later. An OAuth token creates agents only inside a sandbox, chosen against the token and its agent together.

Whatever bounds a new agent is a condition of the write that creates it and read from the creating agent's row there, so an agent narrowed or revoked after its request was verified cannot create a wider one. No agent is recorded as the creator of another: agents are flat under their user.

## Revocation

Revoking the credential making the request needs no scope, so a credential with nothing can still sign itself out. Revoking the user's other credentials is a scope agents may never use, because agents are flat under their user and one could otherwise revoke its siblings. Revoking everything a user holds is the simple recovery from a leak, because every credential, an agent's included, belongs to the user. Authorization sits in the write itself, so nothing revoked between being resolved and acting can act.

## 401 and 403 mean different things to a client

A client acts on the status alone, so the two are kept strictly apart. **401 means the credential is not valid and the user is signed out.** **403 means the credential is valid and the caller may not do this**, so the session stays. **A failure of ours is neither**: an outage is a 503, so it cannot look like a sign-out. The credential is judged before anything that depends on who is asking, so a signed-out caller is 401 whatever the id or body holds.

## What is deliberately not here

- **Scopes that grant what the role does not**, for the reasons above.
- **Impersonation.** No credential speaks for a user without being the user's session, a key of the user or the user's agent, or a grant the user approved. A way to act as someone else would be a second authorization system.
- **An allow-list of first-party callers.** The one per-client fact is read when a grant is created and no route consults it, so a route sees a kind of credential and its scopes.
