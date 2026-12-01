# Agents: design direction

> This document sets out the intended direction for agents and *why*. It is not a spec. Do not add details of features to this document, only describe overall intent if it changes.

Related: [permissions_design.md](permissions_design.md), [secrets_design.md](secrets_design.md), [invitations_design.md](invitations_design.md), [users_design.md](users_design.md), [login_design.md](login_design.md), [oauth_design.md](oauth_design.md)

## The problem

A user wants software to act for them: an assistant, a scheduled job, an integration in another service. Without agents, the only way to allow that is to hand over the user's own credential, and then the software *is* the user. It can do everything the user can, its requests look like theirs, and the only way to stop it is to stop the user.

An agent is software acting on one user's behalf. It has its own identity and credentials, so it can be told apart, limited and stopped, but it always acts *as* its user, never as someone in its own right.

## The central decision: an agent is not a user

Everything else in this document follows from one decision. **An agent is not an account, and it is never the party that holds access.** The user is. An agent is a way for the user to act, narrowed to what the user has allowed it.

That has consequences in three places:

- **Accounts.** Accounts come only from invitations, and the account is the redemption ([invitations_design.md](invitations_design.md)). An agent has no invitation and no passkey, so it is not a user row with a special role. It is something a user has.
- **Resources.** Resources are shared with users, always. Nothing is ever shared with an agent alone (see "Sharing resources").
- **Tokens.** A token used by an agent says the user is the subject and the agent is the actor (see "Tokens: subject and actor").

The alternative, agents as principals of their own, would mean every authorization question has two kinds of answer, every share needs a rule for which kind it names, and an agent could end up holding access its user does not. That is a second authorization system, and an agent becoming a way to gain authority. Keeping the user as the only principal avoids both.

## Goals

1. **An agent is never a way to gain authority.** Whatever an agent can do, its user could already do.
2. **Authority starts with a person.** Every agent belongs to a user who signed in with a passkey, and acts only within what that user may do.
3. **Agents can be stopped one at a time**, without affecting the user or their other agents. Stopping the user stops all of their agents.
4. **Agents are not a second authorization system.** Invitations, users and sessions have already settled how identity, secrets, revocation and live authorization work. Agents reuse those answers.

## The hierarchy

Authority moves in one direction only:

- **Platform administrators invite users.** Invitations are the only way to create an account.
- **Users create agents, and only for themselves.** Creating an agent is a user delegating their own authority, so the agent's owner is whoever made the request. Nobody, including an admin, creates an agent for someone else.
- **An agent may create agents only if it has been explicitly allowed to**, and that permission is elevated and never a default. An agent made this way is an agent of the same user (in the same sandbox as its creator, if it has one: [orgs_design.md](orgs_design.md), principle 4), not a child of the agent that created it. It can be no more capable than its creator on either list (its authsu scopes are the creator's, and its app scopes must be among the creator's), and it counts against a per-user limit on how many agents there are.

Agents form a flat set under their user, not a tree. Each agent answers to its user and nothing else, so its standing depends only on itself and its user, never on a chain of other agents.

An agent's owner is fixed for its whole life. Transferring an agent would move authority sideways between users, and would make "who was responsible for this?" depend on when you asked.

## Delegation is something a person does

Creating an agent hands out authority, so it must come from the person whose authority it is. A credential that can create agents could use a leak to keep itself alive: create a new agent and new keys before the original key is revoked. So an agent cannot create agents unless its user explicitly allowed it, and only a passkey-backed session can create keys directly. A user's own API keys may create agents, so that agents can be created programmatically; the remedy for a leaked key is for the user to revoke all of their keys, which ends every agent's keys too.

These rules are expressed with scopes rather than special cases. [permissions_design.md](permissions_design.md) sets them out.

Some authority is never delegated at all. Managing principals (inviting users, administering accounts and organizations, revoking anyone) stays with people, so "only admins invite users" means an admin, not something an admin configured.

## Credentials

An agent has a stable identity and any number of credentials that let it act:

- **API keys scoped to the agent**, which are [secrets](secrets_design.md) like every other credential.
- **OAuth grants**, for agents that live in other services and fit a standard authorization flow better than a pasted key. A grant that goes through consent is **held by an agent**: the person's approval creates one or picks one of their own ([oauth_design.md](oauth_design.md#consent-and-sign-in)), and the grant is one more credential the agent holds, beside its API keys.

There is one exception, and it is not an agent: the Pages app, the one trusted client, signs a person in with no consent screen, and its grant is **held by the user** with no agent. The person is using a product they opened, so there is no software to separate from them, and nothing is created for them to manage. authsu does not create agents on anyone's behalf: an agent exists because its user made it, or because the user approved a consent that made it. Such a grant carries no actor claim, as a session carries none ([oauth_design.md](oauth_design.md#who-holds-the-grant-the-trusted-client)).

An agent has **two lists that are never merged**, in a request or a response: its `scopes` (authsu's own scopes and bundles) and its `appScopes` (the app's own scopes, `pages:*` and `mcp:*`, and nothing else). Each is written in full, and an empty list is a deliberate value. **`appScopes` is empty unless a request names some**: an absent list is never a default anywhere on the server, so supplying app scopes is always explicit, and it is the frontend's job to pre-fill the choice the user sees (at consent, for instance). The agents that existed when the list was added were given all of them, so nothing an agent could do changed. The old first-party flag on agents is gone with the design it served.

An agent's lists are changed only through the agent routes, never by an OAuth flow, and several grants may share one agent. Consent creates a new agent with exactly the lists the user chose for it (the authsu scopes and bundles they named, or the default agent list when they named none, as on a user's own create; the app scopes they named, or none) and otherwise never writes an agent: an agent attached at consent keeps its lists as they were, and a consent that names app scopes beside an existing agent is refused ([oauth_design.md](oauth_design.md#consent-and-sign-in)). What a consent approved is recorded on the grant, and the effective scope is computed from it and the agent's lists at read time, never stored. The agent's authsu list bounds the grant's authsu scopes, and its app list bounds the grant's app scopes: a token of the grant is reported (to the app, by introspection) with a name only if the list that matches who owns the name holds it now, so narrowing an agent's `appScopes` takes effect at the next question ([oauth_design.md](oauth_design.md#introspection), [permissions_design.md](permissions_design.md#where-scopes-live)).

An OAuth access token that holds `agent:create` may create agents only inside a sandbox the user administers, with lists no wider than its own ([oauth_design.md](oauth_design.md#which-routes-take-an-oauth-token-and-why)), so an app can set up a sandbox for software without a way to widen the user's own reach. An agent that holds a grant is an agent for every route that refuses agents, exactly as its API key is.

As with invitations, the credential is not the identity. A key can be rotated or revoked without touching the agent. Revoking the agent ends all of its credentials, and the audit trail names a stable agent rather than whichever credential was in use.

## How an agent presents itself

An agent has a small profile its user sets, so a UI can tell their agents apart at a glance (today, a sprite). It is presentation only: it carries no authority, is not part of what an agent may do, and is not bounded by the agent that creates another, so it is neither copied nor checked against anything. A create (and an OAuth consent that creates an agent) gives the whole profile. A PATCH gives a JSON merge patch (RFC 7396): a member sent overwrites, a member sent as `null` is removed, a member left out is kept, so `{"profile":{"sprite":null}}` clears the sprite and `{"profile":{}}` changes nothing. The merge is SQLite's `json_patch(profile, patch)` inside the one `UPDATE`, not a read followed by a write: two edits of different members cannot undo each other, and clearing a member needs no knowledge of the rest. Unknown members are refused, and values are parsed as a create parses them. The length `CHECK` applies to the merged text; a profile holds each member once at its own bound, so the merge can never exceed what a full profile may (a test ties the bound to the migration), and a member added later must keep that true. As for a user's profile ([users_design.md](users_design.md#stored-data-is-checked-on-the-way-out)), the database only checks that it is bounded JSON, what it may hold is Go's to decide and grow, and a stored profile that is not an object is logged and served as empty rather than failing the request.

## Subject and actor

Every credential an agent holds names two parties: the subject, which is the user, and the actor, which is the agent. Where authsu issues a token for another service to verify, it carries the same two parties, following the actor model of OAuth token exchange (RFC 8693): the subject (`sub`) is the user, and an actor claim (`act`, an object whose `sub` is the agent's id: `"act": {"sub": "<agent id>"}`) names the agent. The ID token, UserInfo and the introspection answer of an OAuth grant carry exactly this, with the actor present only when an agent holds the grant: a grant the user holds is the user.

This is the central decision. The subject is the party whose authority is being used and who holds access, and that is always a user. The actor is who is exercising it, and it can only narrow what the subject may do. A service checking access asks the same question it would for the user ("may this user do this?"), then applies the agent's limits. A service that knows nothing about agents still sees a user, and so cannot mistake an agent for an independent party.

It also means a credential belongs to its user, so an agent's credentials end with its user without any extra rule.

## Effective permissions

An agent's permissions are a ceiling that its user (or the system) sets. They are not a grant of new authority. What an agent may do is the intersection of what it is allowed and what its user may do *now*.

The "now" matters. As with roles ([users_design.md](users_design.md)), the user's standing is read live, not copied into the agent or its token. Demoting a user narrows every one of their agents at once, and revoking the user stops them all, with no separate cleanup step that could be forgotten.

## Sharing resources

A future resource authorization system will take a request, find the user and the agent acting for them, work out the effective permissions, and allow or deny.

**Resources are always shared with a user.** There is no such thing as access held by an agent and not its user: anything an agent can reach, its user can reach directly, in their own right. If an agent could hold access its user lacked, the agent would be a way to gain authority.

On top of a share to a user, a resource can narrow what that user's agents may do with it:

- **Allow agents**, as a class or through a general permission such as `agent:read`.
- **Allow only particular agents**, or particular kinds of agent.
- **Deny agents entirely**, so the resource is reachable only by the user acting directly.

These scopes only ever subtract from the user's access. They never stand alone, and they never name an audience other than the user.

## Revocation

- **Revoking an agent revokes that agent and its credentials, and nothing else.** Other agents, including any it created, are unaffected. Each was a separate decision, and each answers only to the user.
- **Revoking a user revokes all of their agents**, because every agent's authority is borrowed from its user. An agent never revokes a user, including its own.
- **Revoke, never delete**, as for invitations and users, so "who did this?" stays answerable.

## Open questions

- Whether a user may issue further keys for an existing agent.
