# Registration: design rationale

> This document explains *why* registration is shaped the way it is, not what it does. The code is authoritative for what exists.

Related: [invitations_design.md](invitations_design.md), [first_run_design.md](first_run_design.md), [login_design.md](login_design.md), [secrets_design.md](secrets_design.md), [orgs_design.md](orgs_design.md)

## The problem

People sign in by proving possession of a passkey. Registration turns an [invitation](invitations_design.md) into an account plus its first passkey.

The invitation design gives registration one non-negotiable requirement: **there is exactly one moment where the invitation is checked and the account is created, and nothing before that moment leaves anything behind.** No pending users, no reserved ids, no invitation uses spent by abandoned attempts. That rules out shadow identities and drained invitations.

The tension is that WebAuthn registration takes two round trips: the server must issue a challenge before the browser creates the passkey, because a client-chosen challenge defeats replay protection. So the first step must have no side effects.

## Begin writes nothing; finish is the single point of acceptance

The first step produces what the browser needs and may read, to fail fast before a biometric prompt for a code that would be refused anyway. That check is advisory. The second step is the only place that decides whether the invitation is usable, has room, and satisfies the first-run rule, and it creates the account.

Those decisions are **conditions of the write, not checks before it.** There are no interactive transactions, so "check, then insert" would race: two people finishing on a single-use code, or two browsers racing to become the first admin, could both pass. Folding the conditions into the insert lets the database admit exactly one.

The account and its first passkey are created in one batch, because an account with no credential can never be signed into. A conditional insert that matches nothing is not an error, so the passkey references the account: when the invitation condition fails, the passkey's write fails and the batch rolls back.

Three things come from the write and never from the client. The role is copied from the invitation, which is how the first-run invitation yields the first admin with no admin-specific logic here ([first_run_design.md](first_run_design.md)). The organization is settled in the write, the one the invitation names or a new one the account administers, and is never a reason to fail ([orgs_design.md](orgs_design.md)). And registration issues no session: registering a passkey is the whole job, and signing in is [login](login_design.md).

## The user handle is decoupled from the user id

The passkey stores a user handle chosen by the server at the first step, but the first step may not create anything. So **the user handle does not have to be the user id.** Login finds the account by credential id and treats the handle only as a consistency check, so a mapping from passkey to account made at finish is enough.

- The handle is random and meaningless, created at the first step, as the specification recommends: it lives on the user's devices and should carry nothing identifying.
- The user id is created inside the write that creates the account, so no id exists before the account does and there is nothing to reserve, leak or clean up.

## State travels in a signed challenge

The second step must trust three things the first decided: that the challenge is ours and fresh, which handle was issued (a registration response does not echo it), and which invitation the ceremony was for, since otherwise any challenge could be paired with any code. A stored challenge would carry all three but is the side effect the first step must avoid, because anyone could fill the table. So the challenge itself carries the state, signed by the server. It is the only field the browser copies back byte for byte, and its nonce is the user handle and the only random part.

**The invitation code is an input to the signature but not part of the challenge.** Its hash is mixed into the MAC and never transmitted, the associated-data idea from authenticated encryption: the verifier must supply it again, and a challenge made for another code does not open. The challenge travels through browser internals, extensions and debugging tools, and the code is a secret, so only its influence travels. The account name, the email and the optional organization name are bound the same way, so what the first step checked before the biometric prompt is exactly what finish stores, and a client cannot begin with one value and finish with another.

Consequences of the shape:

- **Signed, not encrypted.** Nothing in it is secret; the browser already sees the handle.
- **The expiry is inside the signed state**, read only after the signature verifies, and one beyond the ceremony's own timeout is refused, which limits a leaked key.
- **A fixed binary layout with a version**, not a general-purpose token format, to stay small and avoid parsing a rich format in a security-critical place.
- **The challenge is read only from the client data**, the one copy the authenticator's response is bound to, so a client cannot show one challenge to our check and another to the authenticator.

**This departs from the specification**, which says a relying party should store the challenge until the ceremony completes. The signature gives the same guarantee without storage: a client can neither produce a challenge we did not issue nor alter one we did. It is a conscious trade to keep the first step free of side effects.

**Single use comes from the account.** A stateless challenge cannot be marked used, and does not need to be: each carries one user handle, handles are unique across accounts, so a challenge produces at most one account, and resubmitting the same attestation collides on the credential id. A challenge never used stays valid until it expires, and its short life bounds that window.

**The signing key authorizes nothing.** A leaked key cannot create accounts, because a forger still needs a redeemable invitation at finish, and rotating it breaks only ceremonies in flight. It is never used where a signature is authorization: the deployed secret is root key material and each ceremony derives its own key, so a challenge made for one ceremony cannot open as another. Credentials need no signing key because they are [secrets](secrets_design.md). It is separate from the first-run secret because registration works long after bootstrap.

## The relying party comes from configuration, and is permanent

The relying party and accepted origin are derived from the configured UI origin ([login_design.md](login_design.md)), never from the request, because a host header is attacker-influenced and a Worker is reachable on several hostnames. Nothing is configured separately, so nothing can disagree. The relying-party id is the UI's host, and **it is permanent**: every passkey is bound to it, so changing the UI's host invalidates every registered passkey. A deployment cannot choose a parent domain as the id.

## Verification is narrow and fails closed

- **Attestation `none` only.** Chain parsing is where most WebAuthn parser bugs live. With `none`, everything the client reports is its own claim; what makes registration trustworthy is the invitation, the signed challenge and TLS. Login's assertion is signed, so it takes user verification from what it signs, never from what registration stored.
- **One algorithm, ES256**, in our own canonical encoding.
- **One spelling for everything.** CBOR, base64url and client data are each accepted only in canonical form, so a document cannot mean one thing to the browser and another to us.
- **Inbound values are parsed once and refused, not corrected.** The email is never verified or contacted, and two people can register the same address as independent accounts.

The signature counter is not stored, because synced passkeys report zero.

## Adding a passkey to an existing account

A person who registered on a laptop may want a passkey on a phone. They sign in, then add another; both carry the original account's user handle, so a relying application sees the same subject either way. The signed-in session identifies the account, the ceremony is bound to it, and a recent sign-in is required again when the credential is stored. An email or display name establishes no link to an account.

## Recovering an account

Recovery is the registration ceremony aimed at an existing account. The code is the security guarantee. The email is only there so the person and the administrator agree on which account is being restored, so a wrong email is refused exactly as an unknown code is.

The new passkey carries the account's existing user handle, since login checks it against the account. It replaces every other passkey in one write, and the sessions they started end with them: a person recovering an account has to assume the old passkeys are in the wrong hands. No session is issued, as in registration. OAuth grants and API keys do not depend on a passkey and are left alone.

## Telling the client what an invitation offers

The form depends on the invitation: one naming an organization admits its holder to it, and one naming none creates one the registrant may name. A separate route answers that for a holder of only a token. It is advisory like the first step, and finish settles the organization regardless. It is not an administrators' route, which name invitations by id. The token travels in the body to stay out of URLs and logs. It reveals the organization's name and the role, never its id, since holding a redeemable token entitles a caller to know where it leads. It uses the first step's conditions, so the two never disagree and it is no better an oracle.

## Accepted costs

- A challenge never used stays valid until it expires.
- Nothing is verified about the authenticator's make or model.
- Changing the UI's host invalidates every passkey.

## What is deliberately not here

- **Stored challenges and pending users.** They are the side effect the design exists to avoid.
- **Recovering an older account from a newer one.** Someone who reaches only a new account cannot use add-a-passkey to regain an old one; recovery and merging need separate proof and policy.
- **Other attestation formats, and verifying the email.**
