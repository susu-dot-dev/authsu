# Outbound SCIM provisioning: design rationale

> This document explains *why* the service tells other systems about its users, organizations and agents the way it does. It is not a spec: the code is authoritative for what exists.

Related: [orgs_design.md](orgs_design.md), [agents_design.md](agents_design.md), [oauth_design.md](oauth_design.md).

## The problem

Applications built on this service keep their own records of people, organizations and agents. Without being told, those records drift. The service pushes what changes, in the SCIM shape they already read, to the applications configured to receive it.

## Decisions

### 1. A receiver is global or for one organization

An application that serves every organization subscribes once and hears of everything, including organizations created after it subscribed. Organizations appear with every invitation, so a subscription per organization would mean configuring a receiver each time one is made. An organization's own application can instead be limited to that organization: its people, their agents and the sandboxes they made, because those are what the organization answers for. Which receivers see a change is decided when the change is recorded, so a receiver never holds anything it was not meant to see.

### 2. Agents are their own type, and a sandbox is a kind of organization

SCIM defines users and groups. An agent is neither a person nor a group: it is software acting for a user, and presenting it as a user would put it in people lists and let a receiver mistake it for someone who can be shared with. So agents are a third resource type that names its owner. The accepted cost is that a receiver must understand one type beyond the standard.

A sandbox is sent as a group, like a standard organization, and marked as a sandbox. It is an organization in every other respect here, and a receiver needs it as the place an agent confined to it belongs.

### 3. A receiver is authenticated by a signed token, not a stored credential

A receiver trusts a short-lived token that the service signs with the key it already publishes for others to verify ([oauth_design.md](oauth_design.md)), addressed to that receiver alone. Nothing secret is kept per receiver. A stored credential would have to be readable by the service in plain form, so it is the one secret a database dump cannot be allowed to reveal, and keeping it outside the database needs a setup step and an allow-list for every receiver. With a signed token, registering a receiver is only an address and a scope.

The accepted cost is that a receiver must verify against the published keys, so a system that only accepts a static bearer token cannot be served. That is a deliberate narrowing to receivers we control.

### 4. Managing receivers is the platform administrator's, approved each time, and a receiver never changes

A receiver is told about every person it is scoped to, and is sent a token the service signs, so registering one, or widening what it hears of, is a way to take people's data out of the platform. It is therefore the most privileged thing an administrator can do short of administering accounts: every change is approved by the administrator for the exact request, whoever the caller is, and recorded in the audit log. No session is spared the approval, because a stolen session is what this guards against.

Nothing about a receiver can be changed once it is registered. A receiver holds the identifiers its remote has given each thing, and an organization's scope was decided when each change was recorded, so re-pointing it or widening it in place would leave state at a remote that nothing here could reconcile or recall. There is no pause either: changes made while a receiver is paused are not recorded for it, and the slow job only adds what was never recorded, so it neither refreshes what the receiver already holds nor tells it of deletions it missed, and resuming would leave it permanently stale. Every receiver is therefore recorded for from the moment it exists. Changing anything, or stopping, is removing the receiver and registering another, which is the same approved act as registering one, so it cannot be done more quietly than that. Removing a receiver does not delete what it was already sent.

### 5. A poll for "something changed", not a queue of events

Each change records, in the same write, that the thing it changed may now differ at each receiver concerned. A job that runs every minute reads each such thing as it is then and sends its current state; a slower job fills in anything never recorded. Delivery is not a guaranteed, ordered stream of events.

An event queue must be replayed in order, so a receiver that was down would be sent a backlog of history that later events have made obsolete. A "this may differ" record collapses instead: many changes to one thing are one send of its latest state, and sending the same state twice is harmless. Because the record is written with the change, a change cannot commit without it. A message queue would add a second place where state lives, to save a delay that provisioning does not need.

The accepted costs: a receiver sees the latest state, never the history that led to it; delivery lags a change by up to a run; and a receiver added later is filled in by the slower job, not at once.
