# Approvals

Related: [login_design.md](login_design.md), [permissions_design.md](permissions_design.md), [audit_design.md](audit_design.md).

## The problem

An administrator's session, key or agent can be stolen, or run by software the administrator no longer fully controls. For the few actions that are hard to undo, "the credential is valid" is not enough: a human has to confirm, right now, exactly what is about to happen, and has to do it with something the thief or the agent does not hold. An approval is that confirmation, kept as a row the later request can find and spend.

## Decisions

**An approval is a passkey signature over one stored request, not a click.** A button in a signed-in page proves only that the session is open, which is what a stolen session already has. The administrator's own authenticator, with user verification, is the one thing an agent or a copied cookie cannot supply, so the approval carries that signature as its proof.

**The challenge is bound to the approval, the request it covers and the session that asked, and is signed rather than stored.** Binding to the approval and its request hash means a signature obtained for one thing cannot approve another, including something swapped into the row after the screen was shown. Binding to the session keeps a challenge from being carried to another browser. Signing it instead of storing it avoids a table of single-use rows to clean up; single use comes from the approval itself, which can be approved once, plus a unique proof that makes a challenge usable once even if the binding were ever loosened. A separate begin step exists because a challenge must exist before the signature does, and the login flow's anonymous begin cannot be reused: it binds to nothing.

**The consent screen shows only what the server stored.** The description of the request is produced by the server from the parsed request when the approval is created and read back verbatim. Nothing the approver sees is taken from the approval call itself, so a client cannot show one thing and approve another.

**Only the administrator who owns an approval can see or decide it, and everything else looks like nothing.** An approval that is unknown, expired or someone else's is one answer, so an id tells a caller nothing. Reads need the same signed-in browser session as deciding: an approval holds what an administrator was asked to allow, and the credential that asked for it, which is usually an agent's, is exactly the one that must not be able to read it or decide it.

**Expiry is the state's own, and expired rows are simply absent.** A pending approval is short-lived so an unanswered request does not linger as something that could be approved later. Once approved it is valid for a short window, measured from the approval, so the approval is a permission for the action in front of the administrator and not a standing grant. Every read treats an expired row as missing, and writes sweep a few expired rows, so there is no cleanup job and no way to delete one by hand. Rejecting deletes a pending approval, since an approval that was refused should not be findable.

**The approval is one conditional write.** Owner, pending state, expiry, the bound request, the administrator's standing and the passkey's owner are all conditions of the write itself, never checks made before it. Two decisions racing, or a decision racing a revocation or a demotion, cannot both win.

**A stored approval is parsed again before it is used.** The schema bounds what can be stored, but the code does not trust the database to be the code, so a damaged row is the service's failure and is never shown as a bad proof or sent to a client.

## Accepted costs

- The pending limit per administrator is a coarse guard against a stolen credential filling the table; it also means a stuck client can lock an administrator out of new approvals until the old ones expire.
- Reading is limited to browser sessions, so a command-line client cannot poll an approval's state with its own credential; it needs another channel, decided with the work that consumes approvals.
- An approval records the connection facts of both the requester and the approver, which is personal data under the same rule as the audit log.
