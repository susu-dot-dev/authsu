# Managing users: design rationale

> This document explains *why* account management is shaped the way it is. It is not a spec: the code is authoritative for what exists.

Related: [permissions_design.md](permissions_design.md), [invitations_design.md](invitations_design.md), [orgs_design.md](orgs_design.md), [secrets_design.md](secrets_design.md), [first_run_design.md](first_run_design.md)

## The problem

Accounts are created only by invitation, so the only lifecycle event left is ending one. It must take effect everywhere at once, it must not erase who the person was, and it must never leave the platform with nobody able to manage it. Managing accounts is for administrators, and anyone else learns nothing about which accounts exist or what a valid id looks like.

## The role is read live

The role is never copied into a credential. It is read from the account on every request, in the same statement that resolves the credential.

The usual argument for carrying the role with the credential is to avoid reading the account. It does not hold here:

- **The credential is read on every request regardless.** A token is random and carries nothing ([secrets_design.md](secrets_design.md)), so resolving it is a read, and that read is also what makes revocation work.
- **Reading the account adds no round trip.** It is a join on its primary key, in a statement that runs anyway, and round trips are what cost time on D1.
- **A copy can only be stale.** A credential lives for days or months. A role or status change would have to be paired with "revoke every credential of this user", and forgetting that step on any future change would be a privilege-escalation bug. Reading live makes the database the only source of truth.

Caching the account has the same flaw in another form: any cache delays a revocation by its lifetime, and an isolate's memory is short-lived and unshared while KV is eventually consistent. If latency ever matters, the lever is D1 read replication, not a cache that weakens revocation.

## Revoke, never delete

Revoking is the one way an account ends. It is final, so a person who is let back in is a new account.

The account stays in its organization as a record, for audit ("who was this?", "who came from this invitation?"), and keeps counting against the invitation that created it. Deleting would take everything the account owns with it ([secrets_design.md](secrets_design.md)), and would break attribution ([orgs_design.md](orgs_design.md)). Revoking twice keeps the first time, so a retry is safe.

Who may revoke is a condition of the write, not an earlier check: a platform administrator any account, an organization's administrator the accounts of their own organization except platform administrators and themselves, and an agent no one.

It takes effect at once, everywhere, because it is checked where identity is established. Sessions, keys and the credentials of the account's agents stop working on the next request, login refuses its passkeys exactly like an unknown passkey, and no credential can be issued to it. Its credentials are also revoked in the same write. Resolving them already refuses them, so that is not what ends them; it keeps every credential's own state honest and protects any future kind that forgets to look at the account.

### The last active platform administrator cannot be revoked

The only recovery from having no platform administrator is wiping the database ([first_run_design.md](first_run_design.md)), so a revocation that would leave none is refused. That includes revoking yourself when you are the only one.

The check is part of the write, not a read before it. D1 has no interactive transactions, so two administrators revoking each other at the same moment would each see the other as active, and both writes would apply. As one statement, the second sees the first's revocation and is refused.

An organization's own administrators cannot revoke each other down to none, but the platform can always step in, so an organization whose administrators were all revoked can still be managed.

## Stored data is checked on the way out

A profile is stored as text the database does not fully constrain, so before it is sent it is checked. One that is not what registration writes is logged, naming the account, and the account is served with an empty profile. The request does not fail: one corrupt row must not hide every other account from the administrator who has to find and revoke it, and a revocation that was applied must not be reported as failed.

## Optional profile pictures

A relying app can show a colleague’s picture without forwarding the colleague’s credentials to an image request. Anyone who receives the picture link can load the thumbnail. A fresh random link for each upload lets the owner retire an old link without changing their account identity. The issuer keeps only the thumbnail pixels so publishing a picture also leaves out metadata from the original file.

## What is deliberately not here

- **Un-revoking.** Revocation is final, as for invitations.
- **Per-session management.** Ending one user's sessions without revoking the account is a question for [login_design.md](login_design.md).
