# Audit events

Related: [secrets_design.md](secrets_design.md), [login_design.md](login_design.md), [permissions_design.md](permissions_design.md).

## The problem

An account owner needs to answer "was that me?", and the operator needs to answer "what did this administrator do?". Neither question can be answered after the fact unless the system wrote down, at the moment it happened, who signed in or changed who can sign in. A log that can lose entries, or that can hold an entry for something that did not happen, is worse than none: it is trusted and wrong.

## Decisions

**An event is part of the change it records.** It is written in the same transaction as the change, so there is no state where a credential was issued, rotated or ended without its event, and none where an event describes a change that rolled back. A hook that records after the handler returns was rejected: it leaves a window where an administrator's action stands with no record, which is exactly the case the log exists for.

**An authentication event is defined by what the write does, not by route.** It is recorded whenever the system issues, rotates or ends a credential on behalf of a person, or adds or removes a way to prove identity. The test for membership is that the log grows with sign-ins and changes, never with how long someone stays signed in. That excludes routine renewal of a short-lived token, the machine-to-machine exchange the pages app performs on each call, and every use of a key or token. Recording uses was rejected because it puts a write on every authenticated request and would dwarf everything else; per-request visibility is the platform's logs. A last-used time on the credential itself is the likely answer to "when was this key last seen", and it is a separate thing from the log.

**A refused request records nothing; some repeats do.** An event is written only when the write was accepted, so a request that is refused, or that matches nothing, leaves no trace. Revoking an agent, key, grant, session or invitation that is already revoked is such a request. Revoking an account again and setting an invitation's cap to the value it already has are accepted, and each records another event. Revocation is one-way and administrators do not repeat it, so the extra entries are accepted rather than guarded against.

**Failed attempts are not recorded unless an account is known.** An unauthenticated failure has no account to belong to, and recording it would let anyone grow the table for free. That is rate limiting, not auditing.

**An event names whose history it belongs to, and who did it, separately.** An administrator acting on someone else's account appears in that account's history with the administrator as the actor, so the owner sees it.

**Where a route knows only a token, the account is read from the grant in the write.** An event can then never name an account or grant the write did not touch.

**The log has no references to the things it names.** Accounts are revoked, never deleted, but a log must outlive whatever it describes.

**Only the server's own values and its own observations are stored.** Never a body, token, cookie, secret or any text a client chose, with one exception: the user agent, kept as a length-capped copy for display. What the connection showed (the address, the platform's request id, country, network, and TLS facts including the client's fingerprints) is observed by the server and cannot be chosen by the client. Observation never fails an event: a value that cannot be stored whole is dropped, so an odd header never loses a sign-in.

## Accepted costs

- Every credential write carries one more statement, and each write that can match nothing needs its event placed so it reflects whether the write changed anything.
- Events are never deleted by the service. A limit on how long they live, and what to do about the personal data in old ones, is a decision this design leaves open on purpose, because the right answer depends on who is allowed to read them.
- The address and location facts are personal data. Only the account owner and administrators should ever read them.

## Deliberately not here

- A fingerprint is kept when the platform reports one and is simply absent when it does not: the strongest are part of a paid product, and the event does not depend on them.
- A way to read the log. The table is shaped for one account's events, newest first, but exposing it is a decision about who may see the address and location facts, and is made with that decision.
