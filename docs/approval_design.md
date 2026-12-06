# Approvals

Related: [login_design.md](login_design.md), [permissions_design.md](permissions_design.md), [audit_design.md](audit_design.md).

## The problem

An administrator's session, key or agent can be stolen, or run by software the administrator no longer fully controls. For the few actions that are hard to undo, "the credential is valid" is not enough: a human has to confirm, right now, exactly what is about to happen, and has to do it with something the thief or the agent does not hold. An approval is that confirmation, kept as a row the later request can find and use up.

## Decisions

**An approval is a passkey signature over one stored request, not a click.** A button in a signed-in page proves only that the session is open, which is what a stolen session already has. The administrator's own authenticator, with user verification, is the one thing an agent or a copied cookie cannot supply, so the approval carries that signature as its proof.

**The challenge is bound to the approval, the request it covers and the session that asked, and is signed rather than stored.** Binding to the approval and its request hash means a signature obtained for one thing cannot approve another, including something swapped into the row after the screen was shown. Binding to the session keeps a challenge from being carried to another browser. Signing it instead of storing it avoids a table of single-use rows to clean up; single use comes from the approval itself, which can be approved once, plus a unique proof that makes a challenge usable once even if the binding were ever loosened. A separate begin step exists because a challenge must exist before the signature does, and the login flow's anonymous begin cannot be reused: it binds to nothing.

**The consent screen shows only what the server stored, and what it shows is what is bound.** A route describes the request once, as a value built from what it parsed, and that value is encoded to one text. The same text is stored for the consent screen and hashed together with the administrator and the route, so what the approver reads and what the later request must match cannot differ, and nothing the approver sees is taken from the approval call itself. The route's own declaration says that it needs an approval and supplies the handler, so a route cannot be marked as gated without being enforced.

**One approval authorises one attempt, and is used up before the attempt is made.** The boundary deletes the approval in a write of its own, then runs the handler. Spending it in the same atomic write as the change was rejected: it would buy only the convenience that a refused or lost attempt keeps its approval, and would spread approval logic into every store method that makes a gated change. A request that finds its approval gone, whether it expired, was used by a concurrent request or lost its administrator in between, is treated exactly as having none, so there is one way to be refused. The use is recorded in the audit log in the same write that deletes the approval, and the change's own entries name the approval that authorised them. The log is the durable record of what an approval allowed; the approval row is working state that is deleted as it is used.

**Only the administrator who owns an approval can see or decide it, and everything else looks like nothing.** An approval that is unknown, expired or someone else's is one answer, so an id tells a caller nothing. Reads need the same signed-in browser session as deciding: an approval holds what an administrator was asked to allow, and the credential that asked for it, which is usually an agent's, is exactly the one that must not be able to read it or decide it.

**Expiry is the state's own, and expired rows are simply absent.** A pending approval is short-lived so an unanswered request does not linger as something that could be approved later. Once approved it is valid for a short window, measured from the approval, so the approval is a permission for the action in front of the administrator and not a standing grant. Every read treats an expired row as missing, and writes sweep a few expired rows, so there is no cleanup job and no way to delete one by hand. Rejecting deletes a pending approval, since an approval that was refused should not be findable.

**The approval is one conditional write.** Owner, pending state, expiry, the bound request, the administrator's standing and the passkey's owner are all conditions of the write itself, never checks made before it. Two decisions racing, or a decision racing a revocation or a demotion, cannot both win.

**A stored approval is parsed again before it is used.** The schema bounds what can be stored, but the code does not trust the database to be the code, so a damaged row is the service's failure and is never shown as a bad proof or sent to a client.

## Accepted costs

- An attempt that fails or is refused after its approval was used, or whose response is lost, needs a new approval. There is no way to retry under the old one and no idempotency; this is the price of keeping approval logic out of the store.
- The pending limit per administrator is a coarse guard against a stolen credential filling the table; it also means a stuck client can lock an administrator out of new approvals until the old ones expire.
- Reading is limited to browser sessions, so a command-line client cannot poll an approval's state with its own credential; it needs another channel, decided with the work that consumes approvals.
- An approval records the connection facts of both the requester and the approver, which is personal data under the same rule as the audit log.
