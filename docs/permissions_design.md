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

**A session is a user credential for this purpose.** It goes through the same calculation. Where a person's confirmation is needed, an approval supplies it ([approval_design.md](approval_design.md)).

## One credential per request, told apart by kind

A request presents exactly one credential, from one place. A request carrying two is refused whole, because accepting either would let whoever controls the other choose. Each kind is told apart by its own tag, so a session cannot be passed off as a key, a refresh token is no credential at all, and an OAuth token is never resolved as a key or the reverse.

An OAuth access token is an API key in everything the calculation says. It differs in being held by an outside service, so a route accepts it only by declaring so ([oauth_design.md](oauth_design.md)), and it has no reach of its own.

**The trusted app is an OAuth token that acts for a person at their browser, so it sits between a session and an outside client.** It is told apart by who holds its grant, read on every request, and never by a mark on the token or by anything the token exchange writes, so nothing a client sends can promote an ordinary token. It is treated as a session only where a route says so, and only for the confirmation: passkey ceremonies, approvals and consent need a person present at a passkey, which the app never is, and what a credential may issue or widen is bounded as for any OAuth token.

## Checks outside scopes

Some requirements are about *what kind of credential* is in use rather than what it may do, and they are checked beside the scope, never folded into it: that a person was present at a passkey ceremony, that no agent is acting, that a sandboxed agent is confined, that an OAuth token is accepted. Whether an agent is acting is one question for every kind of credential.

Each route declares all of this as data, so reviewing permissions is reading a table, and leaving it out fails when the routes are built. The checks run after the credential is known to be valid and in a fixed order, so the answer does not depend on which check a request happens to trip first.

## Issuing keys and creating agents

**Making a credential or an agent needs the owner's approval, unless the owner is the one at a session.** A leaked key cannot make more keys, and an agent cannot make keys or agents for itself or its siblings, without the person confirming the exact request ([approval_design.md](approval_design.md)). Refusing agents outright was the alternative; an approval lets a person choose to let their agent ask. The person at a passkey session is not asked: they already hold the strongest credential there is, and a confirmation they must give for every key and agent they make is what teaches them to approve without reading. A new secret is only ever sent sealed to a key the request names. An agent's keys live shorter than a user's, because an agent's credential is the one most likely to sit in software.

**What a credential issues is bounded by construction, and an approval is not the bound.** The store accepts only a scope list bounded by its issuer: the issuer's own list, narrowed by the acting agent's. The one person who is not bounded is the person at a passkey session, whose limit is the role. Widening is therefore a named choice at the point it is made, and it is judged again in the write, so an agent narrowed or revoked after its request was verified cannot create a wider one.

**An agent creates only an agent no more capable than itself.** The rule is literal: a new agent's lists must be contained, as written, in the creator's, which stays true however the bundles change later. A user chooses freely, because the role and the lists bound every request anyway.

**An agent may change or end its siblings, and itself, only with the owner's approval, and may only narrow.** Agents are flat under their user and record no creator, so there is no parent to bound a change by. Only the person at a passkey session may add to an agent's app scopes; every other credential may only take them away.

## Revocation

Revoking the credential making the request needs no scope, so a credential with nothing can still sign itself out. Revoking any other credential needs the scope and the owner's approval. Revoking everything a user holds is the simple recovery from a leak, because every credential, an agent's included, belongs to the user. Authorization sits in the write itself, so nothing revoked between being resolved and acting can act.

## 401 and 403 mean different things to a client

A client acts on the status alone, so the two are kept strictly apart. **401 means the credential is not valid and the user is signed out.** **403 means the credential is valid and the caller may not do this**, so the session stays. **A failure of ours is neither**: an outage is a 503, so it cannot look like a sign-out. The credential is judged before anything that depends on who is asking, so a signed-out caller is 401 whatever the id or body holds.

## What is deliberately not here

- **Scopes that grant what the role does not**, for the reasons above.
- **Impersonation.** No credential speaks for a user without being the user's session, a key of the user or the user's agent, or a grant the user approved. A way to act as someone else would be a second authorization system.
- **An allow-list of first-party callers.** The one per-client fact is read when a grant is created and no route consults it, so a route sees a kind of credential and its scopes.
