# Audit events

Related: [secrets_design.md](secrets_design.md), [login_design.md](login_design.md), [permissions_design.md](permissions_design.md).

## The problem

An account owner needs to answer "was that me?", and the operator needs to answer "what did this administrator do?". Neither can be answered after the fact unless the system wrote down, at the moment it happened, who signed in or changed who can sign in. A log that can lose entries, or hold one for something that did not happen, is worse than none: it is trusted and wrong.

## Decisions

**The log grows with logins and admin actions, not with usage.** Its size should follow how often people sign in and how often administrators act, never how long someone stays signed in or how often a client calls the API. This is the rule that decides what belongs in it. Renewing a short-lived token, a backend exchanging one credential for another on every call, and every use of a key are all driven by usage, so they are left out. Recording them would put a write on every authenticated request and bury the entries that matter. Per-request visibility is the platform's logs, which are a separate channel with their own retention and are not a record of who did what. If a "last seen" is wanted for a credential, it is a property of the credential, not an entry in the log.

**A change and its record stand or fall together.** The record is written with the change, never after it. A hook that records once the work is done was rejected: it leaves a window where an administrator's action stands with no record, which is the case the log exists for.

**What counts is defined by what the system does, not by route.** An entry is made when the system issues, rotates or ends a credential on behalf of a person, or changes how someone can prove who they are. Defining it by effect means a new route that does one of these is covered without anyone remembering to add it.

**Keep it simple.** An append-only log of plain entries, not a system built for a scale authsu does not have. Reporting, throttling or a user-facing history can be built on it later, and the raw table is enough for an operator until then.

**An entry says whose history it is in, and who did it, separately.** An administrator acting on someone else's account shows up in that account's history, so its owner sees it. When a change needed an administrator's approval, the entry also names the approval, as it names the credential: as the authority the change was made under ([approval_design.md](approval_design.md)).

**Only unauthenticated failures are left out.** A failure with no known account has nothing to belong to, and recording it would let anyone grow the log for free. That is rate limiting, not auditing.

**The log outlives what it describes.** It holds plain identifiers, not references to the accounts and credentials it names, because accounts are revoked and a record of what happened must remain.

**Only the server's own values and observations are stored, never what a client chose.** No request bodies, tokens, cookies or secrets. The log records what the server saw of the connection, such as where it came from, which location and network it appeared to be, and how the client's TLS handshake looked, because that is what lets an owner recognize a session as not theirs and lets an investigation tell clients apart. The handshake's fingerprints are kept when the platform reports them and are absent when it does not; the strongest are part of a paid product, so the log must not depend on them. The user agent is the one client-supplied string, kept as a capped copy for display. Observation never costs an entry: a value that cannot be stored whole is dropped, so an odd header does not lose a sign-in.

## Accepted costs

- Every credential change does a little more work.
- Entries are never deleted by the service. How long they should live, and what to do about the personal data in old ones, is left open on purpose because the answer depends on who is allowed to read them.
- The connection facts are personal data. Only the account owner and administrators should ever read them.
- A request that is refused leaves no entry, and most repeats of an already-applied change leave none either, but a few repeats of an accepted change do leave another. Guarding every case against duplicates is not worth the complexity: the actions are rare, and an extra entry is harmless where a missing one is not.

## Deliberately not here

- A way to read the log. It is shaped for one account's history, newest first, but exposing it is a decision about who may see the connection facts, and is made with that decision.
