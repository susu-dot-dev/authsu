# Approvals

Related: [login_design.md](login_design.md), [permissions_design.md](permissions_design.md), [audit_design.md](audit_design.md).

## The problem

A person's session, key or agent can be stolen, or run by software the person no longer fully controls. For actions that are hard to undo, or that widen who or what can act for someone, "the credential is valid" is not enough: a human has to confirm, right now, exactly what is about to happen, with something the thief or the agent does not hold. An approval is that confirmation, kept as a row the later request can find and use up.

## Decisions

**An approval is a passkey signature over one stored request, not a click.** A button in a signed-in page proves only that the session is open, which a stolen session already has. The owner's authenticator, with user verification, is what an agent or a copied cookie cannot supply. The challenge is bound to the approval, its request and the deciding session, and is signed rather than stored, so a signature cannot approve anything else or be carried to another browser.

**Anyone can own an approval, and the standing it needs is part of the request.** Anything that widens authority needs a person's confirmation, not only what administrators do. The request says whether its owner must be any account, an administrator of the organization it acts in, or a platform administrator, and what it acts on. The owner must hold that standing when the approval is asked for, decided and used, so an approval at one level never covers a request at another. Nobody approves on another's behalf, since that proves nothing about the owner's intent.

**A route declares who it does not ask, and the default is everyone.** An approval exists to stop software acting for a person without them, so the person at a passkey session is spared it where they act on their own things, and an agent, a key or a token never is. Declaring it on the route keeps the table of routes the one place that says who is confirmed, and trusting the person's own app is one more declaration, made only where the change cannot widen what anyone may do or mint a credential. It skips the confirmation and nothing else: the request is still parsed, and every bound on what a credential may issue still applies. Authentication boundaries, such as adding a passkey, and an administrator's reach over others stay asked of everyone, since a stolen session is exactly what they guard against.

**Platform authority is declared by the route, never inferred from the credential.** A platform administrator reaches every organization only through routes made for it, so intent is visible in the request, the audit trail and the approval screen.

**An approval covers exactly one request, by one credential.** A route describes the request once, as a value built from what it parsed, and that one text is both shown to the approver and hashed with the owner, the asking credential, the standing, the target and the route. What the person reads is what is bound, and a sibling agent sending the identical request must ask for its own. The asker and the decider differ on purpose: the asker is usually software that must not be able to approve. Binding the credential does not bind the machine; a stolen credential can still spend its own approval first, which is for revocation and the other layers to bound.

**An approval confirms a request; it is not a bound.** What a credential may issue or widen is limited apart from any approval, and a person confirming a request they cannot fully evaluate must not be the only thing between an agent and more authority.

**One approval authorises one attempt, and is used up before the attempt is made.** Spending it in the same write as the change was rejected: it would only let a failed attempt keep its approval, and would spread approval logic into every store method. A request that finds its approval gone, however that happened, is treated exactly as having none.

**Only the owner can see or decide an approval, and everything else looks like nothing.** Unknown, expired and someone else's are one answer, and reads need the same browser session as deciding, because the credential that asked is exactly the one that must not read or decide it.

**Decisions are conditional writes, and expiry is absence.** Every condition is in the write itself, so racing decisions, or a decision racing a demotion or revocation, cannot both win. Approvals are short-lived, expired rows read as missing, and there is no cleanup job.

## Accepted costs

- A stolen session can make keys and agents and delete its owner's sandboxes without a confirmation.
- A failed or lost attempt after its approval was used needs a new approval; there is no retry and no idempotency.
- An OAuth access token is replaced on refresh, and its approval goes with it.
- The pending limit per owner is a coarse guard against a stolen credential filling the table; it also lets a compromised agent lock its owner out of new approvals until the old ones expire.
- Reading is limited to browser sessions, so a command-line client cannot poll with its own credential.
- An approval records connection facts of both requester and approver, which is personal data under the same rule as the audit log.
