# Organizations: design rationale

> This document explains *why* organizations and sandboxes are shaped as they are. It is not a spec: the code is authoritative for what exists.

Related: [scim_design.md](scim_design.md), [invitations_design.md](invitations_design.md), [agents_design.md](agents_design.md), [permissions_design.md](permissions_design.md), [users_design.md](users_design.md), [oauth_design.md](oauth_design.md)

## The problem

People who work together need to be told apart from strangers, a group needs someone other than a platform administrator to look after it, and untrusted software needs somewhere to run where it cannot reach all its user can.

An **organization** is the group an account belongs to. A **sandbox** is a temporary organization that holds agents and confines them. They are one concept with two kinds, because both are a named thing with administrators that other things belong to.

## Principles

### 1. The platform controls how many people there are

Invitations are how the platform controls the rate at which people enter the service ([invitations_design.md](invitations_design.md)). An organization must not be a second way in, so nothing an organization does creates an account, and organization administrators cannot invite. An organization has no size limit of its own: the platform sizes it by how many invitations it issues for it, and a seat is an admission that revoking an account never gives back.

### 2. An account is bound to its organization when it is created

Every account belongs to exactly one standard organization, for the life of the account. It is settled in the same step as the account, in one of two ways: the invitation names an organization and a role in it, or it names none and an organization is created for the account, which administers it. Registration never fails because of the organization.

There is no joining, leaving or moving. Belonging to several would mean every request had to say which organization it acts in, and every permission question would have two answers. Creating accounts is easy, so a person who needs a different organization has a different account. Users do not create standard organizations, so their number is bounded by the number of accounts.

An agent follows its user. It carries no organization of its own, and what it can reach is what its user can reach. The cost is that an agent can reach whatever its user can. That is the same exposure as inviting the user, and is accepted.

### 3. Looking after an organization is separate from belonging to it

Administering an organization is held as who administers what, not as a role on the user. A role is one value, so one user could never administer two organizations, nor be both a platform administrator and an organization administrator. It is also not a scope: scopes only narrow what a user could already do ([permissions_design.md](permissions_design.md)), and who may look after a given organization is a gate on the write.

Administrators promote and demote the members of their organization without any invitation, because those people are already in it. They can also revoke its accounts ([users_design.md](users_design.md)), but never a platform administrator's, and never their own. Their own actions never leave an organization without an active administrator, for the reason the last platform administrator cannot be revoked. Platform administrators reach every organization through their own copy of each route, never a mode of the ordinary one, so the authority used is plain in the request and the audit log, and one whose administrators were all revoked is never stranded.

An organization is not a lifecycle thing; its accounts are. A standard organization is never deleted or revoked, and an account that is revoked stays in it as a record. Who may change who belongs, administers or is revoked is decided by the write and the approval gate, not by whether the caller is an agent.

### 4. A user can create sandboxes

A user wants to hand some agents a small, temporary place to work, guaranteed unable to reach the user's own, wider access. An agent borrows its user's authority, and narrowing it with scopes does not help, because scopes say which actions are allowed, not which resources they apply to.

So a sandbox is a boundary, and the only one. An agent of a sandbox reaches a resource only if the resource belongs to the sandbox, and nothing outside is reachable from it, whoever shared what. It is fully self-contained in both directions: nothing outside can name its agents, and nothing inside outlives it. A standard organization is not a boundary: it groups users, and nothing is confined to it.

A sandbox is an organization and not a tag on an agent because a tag is bookkeeping that nothing enforces, so an agent could never be proven contained. It has exactly one administrator, the user who made it, who keeps their own organization. It has no members, and its agents cannot create one, so there is no nesting. There is no getting out: an agent stays in its sandbox until deleted with it.

An app may manage a user's sandboxes on the user's behalf with an OAuth access token ([oauth_design.md](oauth_design.md)). That is the user acting as the sandbox's administrator, so nothing else about a sandbox changes. Platform reach belongs to a route declared for it, not to the credential, so an app's token manages only the sandboxes its user administers, even when its user is a platform administrator.

A sandbox expires. The boundary does not depend on any scheduled work: whether a sandbox still stands is read when a credential is used, so an expired one is inert on the next request. Scheduled work exists only to tell other systems what has changed ([scim_design.md](scim_design.md)).

An app finds colleagues by stable id through a narrow read-only directory, visible only within the caller's own organization, so that it can share with them.

### 5. Ending a sandbox must not lose who did what

Shared documents will outlive the groups around them, and an edit must still say who made it. That is why users, agents and standard organizations are **never deleted**: attribution points at them, and it must always resolve.

The one exception is a sandbox, with the agents inside it. It is fully self-contained (principle 4), so nothing outside can be attributed to it or pinned to it, and deleting it, by hand or on expiry, leaves no authentication data behind. Its administrator stays.

A restriction must never fall back to "unrestricted" when what it points at disappears. An agent whose sandbox vanished would otherwise read as an ordinary agent of its user, with all of the user's reach. So the agent is deleted with its sandbox, not released from it.

### 6. Self-serve creation of sandboxes needs abuse controls

Anyone can create sandboxes, so one user must not be able to fill the service with them. A sandbox is deleted without trace, so nothing accumulates, and the bound is how many a user holds at once, as for their agents ([agents_design.md](agents_design.md)). An expired one stops counting, since nothing may have removed it yet. The limit is decided in the write that creates the sandbox, so two requests at once cannot both pass.

## What is deliberately not here

- **Several organizations per account, and joining, leaving or moving**, for the reason in principle 2.
- **Binding agents to a standard organization**, for the reason in principle 2.
- **Scheduled deletion of expired sandboxes**, because an expired sandbox is inert when read.
