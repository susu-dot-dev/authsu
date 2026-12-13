# Agents: design rationale

> This document explains *why* agents are shaped the way they are, not what they are. The code is authoritative for what exists.

Related: [permissions_design.md](permissions_design.md), [secrets_design.md](secrets_design.md), [invitations_design.md](invitations_design.md), [users_design.md](users_design.md), [oauth_design.md](oauth_design.md), [orgs_design.md](orgs_design.md)

## The problem

A user wants software to act for them: an assistant, a scheduled job, an integration in another service. Without agents the only way to allow that is to hand over the user's own credential, and then the software *is* the user. It can do everything the user can, its requests look like theirs, and the only way to stop it is to stop the user.

An agent is software acting on one user's behalf. It has its own identity and credentials, so it can be told apart, limited and stopped, but it always acts *as* its user, never as someone in its own right.

## An agent is not a user

Everything else follows from one decision: **an agent is not an account, and it is never the party that holds access.** The user is. An agent is a way for the user to act, narrowed to what the user has allowed it.

- **Accounts** come only from invitations, and an agent has neither an invitation nor a passkey, so it is something a user has, not a kind of user.
- **Resources** are shared with users, always. Nothing is shared with an agent alone, so anything an agent can reach its user can reach directly.
- **Tokens** say the user is the subject and the agent is the actor.

The alternative, agents as principals of their own, would give every authorization question two kinds of answer, every share a rule for which kind it names, and an agent a way to hold access its user does not. That is a second authorization system, and a way to gain authority.

## Goals

1. **An agent is never a way to gain authority.** Whatever it can do, its user could already do.
2. **Authority starts with a person.** Every agent belongs to a user who signed in with a passkey.
3. **Agents are stopped one at a time**, without affecting the user or their other agents. Stopping the user stops all of them.
4. **Agents are not a second authorization system.** Identity, secrets, revocation and live authorization are already settled, and agents reuse those answers.

## Flat, owned for life, and delegated by a person

Agents form a flat set under their user, not a tree. Each answers to its user and nothing else, so its standing depends on itself and its user, never on a chain of other agents. An agent made by another agent is an ordinary agent of the same user, no more capable than its creator, and nothing records who made it.

Only a user creates agents for themselves; nobody, an administrator included, creates one for someone else. An agent's owner is fixed for its life, because transferring one would move authority sideways between users and make "who was responsible?" depend on when you asked.

Creating an agent hands out authority, so it must come from the person whose authority it is. A credential that could create agents unaided could use a leak to keep itself alive. So an agent creates agents only if explicitly allowed, and only a person at a passkey ceremony issues keys directly. Authority over principals (inviting, administering accounts and organizations, revoking anyone) is never delegated at all: "only admins invite" means an administrator, not something an administrator configured. These rules are expressed with scopes, not special cases ([permissions_design.md](permissions_design.md)).

## Credentials are not the identity

An agent has a stable identity and any number of credentials: API keys, and OAuth grants for software that lives in other services. A credential can be rotated or revoked without touching the agent, and revoking the agent ends them all, so the audit trail names a stable agent rather than whichever credential was in use.

A grant that goes through consent is held by an agent: the person's approval creates one or picks one of their own. The one exception is the trusted Pages app, whose grant is held by the user because there is no software to separate from a person using a product they opened. authsu never creates an agent on anyone's behalf; an agent exists because its user made it or approved a consent that did.

## Two lists, never merged

An agent holds **two lists of limits, one per vocabulary**: authsu's own scopes and the Pages application's. They are never merged, in a request or a response, because the two resource servers own disjoint vocabularies and authsu cannot interpret the app's ([oauth_design.md](oauth_design.md), [permissions_design.md](permissions_design.md)). Each list is written in full, an empty list is a deliberate value, and the app list is never defaulted by the server: supplying it is always explicit, and pre-filling a choice for a person is the frontend's job.

An agent's lists change only through the agent's own routes, never by an OAuth flow, and several grants may share one agent. Consent may create an agent with the limits the person chose and otherwise never writes one. What a consent approved is recorded on the grant, and what a token may do is computed from the grant and the agent's lists at read time, never stored. The list matching a scope's owner bounds it, so narrowing an agent takes effect at the next question.

## Subject and actor

Every credential an agent holds names two parties: the **subject**, the user, and the **actor**, the agent. Where authsu issues a token for another service to verify, it carries both, following the actor model of OAuth token exchange. The subject is the party whose authority is used and who holds access; the actor is who exercises it and can only narrow what the subject may do. A service asks the question it would ask of the user, then applies the agent's limits. A service that knows nothing about agents still sees a user and cannot mistake an agent for an independent party. A grant the user holds has no actor.

## Effective permissions are an intersection, read live

What an agent may do is the intersection of what it is allowed and what its user may do *now*. The user's standing is read live and never copied into the agent or its token, so demoting a user narrows every agent at once and revoking the user stops them all, with no cleanup step that could be forgotten.

## An agent has a picture, which carries no authority

A user may give an agent a picture so interfaces can tell agents apart. It is presentation only: it grants nothing and is not bounded by the agent that creates another. It is set or cleared whole, so two concurrent edits leave one of them, never a mixture. Choosing a picture is separate from uploading one ([pictures_design.md](pictures_design.md)). It is still the owner's to change, with their approval like any other change to an agent: what an interface shows of an agent is what a person relies on to tell it from another, so software must not be able to dress one agent as another unseen.

## Revocation

- **Revoking an agent revokes it and its credentials, and nothing else.** Siblings, including any it created, answer to the user and are unaffected.
- **Revoking a user revokes all of their agents**, because every agent's authority is borrowed. An agent never revokes a user, its own included.
- **Revoke, never delete**, as for invitations and users, so "who did this?" stays answerable. The one exception is an agent inside a sandbox, which goes with it ([orgs_design.md](orgs_design.md)).

## What is deliberately not here

- **Agents as principals**, for the reason above.
- **Resource sharing with an agent alone.** When resources are shared, a resource may narrow what a user's agents may do with it, but never grant an agent anything its user lacks.
