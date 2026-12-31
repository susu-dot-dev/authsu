# Invitations: design rationale

> This document explains *why* invitations are shaped the way they are. It is not a spec: the code is authoritative for what exists.

Related: [secrets_design.md](secrets_design.md), [first_run_design.md](first_run_design.md), [registration_design.md](registration_design.md), [orgs_design.md](orgs_design.md), [users_design.md](users_design.md)

## The problem

There is no open sign-up. Accounts exist only because someone with authority decided they should: an administrator creates a code, hands it to a person, and that person turns it into an account.

That makes the invitation the single thing that authorizes account creation. Signed challenges and passkey attestation protect the *integrity* of the registration ceremony; none of them decide *who may register*. Keeping that responsibility in one place is the main theme here. If authorization leaks into several places, each becomes something to audit.

The design covers an invitation for one person, one for a group ("anyone at the workshop") that creates several accounts until a cap or an expiry, and the bootstrap, where the first administrator must exist before any administrator can invite ([first_run_design.md](first_run_design.md)). The bootstrap reuses the invitation machinery rather than inventing a parallel one.

## The code is not the identity of the invitation

The first instinct is to treat the code as the invitation: look it up, list it and revoke it by code. That fails in operation. A group code posted publicly and abused has to be found, counted and revoked. If the code were the identity, the administrator would need the plaintext for all of it, so codes would be stored recoverably, and anyone who could read the list could redeem everything on it.

So an invitation is a [secret](secrets_design.md), and secrets split identity from value. The invitation has an ordinary, non-secret identifier and administrator-facing context; listing, auditing and revocation work through it. The code is only what a person presents, and the server keeps a hash that recognises it but cannot recover it.

The administrator sees the code once, when it is created. A lost code is revoked and replaced.

## Entropy is the guessing defence, caps are the abuse defence

These are different threats with different defences. **Guessing**, by someone with no code, is defeated by entropy: the server generates every code. That is why administrator-chosen vanity codes are left out: they give up the entropy assumption, and would need rate limiting and mandatory caps to carry the weight entropy carries. **Abuse of a real code**, which has reached the wrong hands, is a different matter, because entropy is irrelevant once the attacker holds it. The defences are the invitation's own limits (how many accounts it may create, when it stops working) and the ability to revoke it.

## A use is an account, nothing less

This is the decision that most shapes the rest of the system. Multi-use invitations need a notion of "uses remaining", and the obvious design is a table of redemptions. The question that breaks it is *when* a redemption is recorded.

- **At the start of registration:** the code is spent before an account exists. A user who closes the tab or fails the biometric prompt burns a use for nothing and anyone holding a code can drain it by starting registration repeatedly.
- **Only when the account is created, atomically with it:** incrementing the invitation's own use count and logging the invitation in the account's registration audit record in the same write keeps the cap exact without entangling accounts with invitations for life.

**Redemption is recorded atomically with the account, and provenance lives in the audit log.** Because accounts hold no foreign key back to invitations, an invitation is never partly consumed, expired invitations can be swept alongside other secrets, and "who came from this code?" remains answerable from the audit log after the code is gone.

This requires exactly one moment where the invitation is checked and the account created, indivisibly, with everything before it free of side effects. [registration_design.md](registration_design.md) is largely about keeping that true across a passkey ceremony.

## The invitation carries what it grants

An invitation describes the code and also what the resulting account should be, most importantly its role, which is copied when the account is created and never supplied by the client. That keeps administrator-creates-administrator and the bootstrap from needing special code in registration: the first-run invitation is simply one whose grant is administrator. The kinds of invitation and what each grants are fixed in code, not configuration, so a deployment cannot be wired with a kind that grants nothing, and the first-run kind can be created only by the bootstrap itself.

An invitation can also name a standard organization and a role in it; otherwise the account gets an organization of its own. Either way it is settled in the same write as the account and is never a reason to refuse it ([orgs_design.md](orgs_design.md)). Because organizations gain accounts only through invitations, the caps are how the platform controls the size of each.

## Managing invitations

Only administrators manage invitations, and the role is read live ([users_design.md](users_design.md)).

- **Revoke while active; remove only once expired.** Administrators revoke an invitation rather than deleting it, and a revoked invitation cannot be edited, since editing would suggest it could be revived. Once expired, scheduled cleanup removes it like any other secret while the audit log retains which code created each account.
- **Every invitation expires.** There is no invitation that works forever by default; the horizon is long but bounded.
- **Status is derived, not stored**: revoked, expired, exhausted or active, decided from the facts and the clock, so there is no status to fall out of step with what it summarises.
- **The cap can never go below the accounts already created.** That is a condition of the write, because a registration can finish between a read and a write. A seat is an admission: revoking an account does not free its seat, and capacity is given back by raising the cap.

## Recovery: an invitation that names an account

Someone who has lost every passkey cannot sign in, so cannot add another. An administrator can issue a recovery token that attaches to an existing account instead of creating one. It is its own secret kind, kept separate from registration invitations so a recovery code can never be redeemed as sign-up or carry organization membership, while still sharing the same secret lifecycle—shown once, expiring, revocable and audited—and appearing alongside invitations for administrators.

What changes is redemption. No account is created; the redemption time is recorded on the recovery token itself, in the same write that replaces the passkeys, and it is always single use. An account has at most one open recovery, a new one replacing the last, so an administrator never has to wonder which code is live. Platform administrators cannot be recovered this way: whoever may create invitations would otherwise be able to take over the accounts that can create them.

## Where invitations are stored

Invitations, accounts and passkeys live in D1 rather than a Durable Object. The data is relational and globally shared: administrators list invitations, cap checks compare uses against the cap, and logins look up passkeys. The one place that needs strong consistency is the moment of acceptance, a "check and create" that must not race, and a single conditional write gives that. A global Durable Object would give it too, but would put every auth operation through one serialized instance for a guarantee needed at one point.

## What is deliberately not here

- **Vanity codes**, for the entropy reason above.
- **Rate limiting.** High-entropy codes make guessing infeasible, so nothing needs it; it would become necessary only if that assumption were given up.
