# Secrets: design rationale

> This document explains *why* secrets are shaped the way they are, not what they are. The code and the migrations are authoritative. Details of one kind of secret belong in that kind's design document.

Related: [invitations_design.md](invitations_design.md), [login_design.md](login_design.md), [permissions_design.md](permissions_design.md), [agents_design.md](agents_design.md), [first_run_design.md](first_run_design.md), [oauth_design.md](oauth_design.md)

## The problem

Several parts of authsu hand a client a value whose possession is the authorization: an invitation, a session, an API key, an OAuth grant, an OAuth access token. Each needs an unguessable value that can be recognised but not recovered, an identity that can be listed and revoked without knowing the value, an expiry, and revocation that takes effect at once. Built separately, each would be one more format, hashing rule and revocation path to audit. So there is one mechanism, a *secret*, and each kind is built on it.

## What is a secret, and what is not

A secret is a value **the server generates**, **whose possession is authorization**, and **which the server must be able to revoke**. All three must hold. Deliberately not secrets: ceremony challenges and pending authorization requests (signed and stateless; the passkey signature or the user's approval is what authorizes), ID tokens (verified with a public key, grant nothing), and deployment configuration (never presented by a client). The one configuration value that becomes a secret is the first-run secret, as the first invitation's token ([first_run_design.md](first_run_design.md)).

## The identity is not the secret

Every secret has an ordinary identifier, and that is how it is listed, audited and revoked. The value is only what a client presents; the server keeps a hash. So the value is shown once, a lost value is revoked and replaced, never recovered, and logs and admin views name the identifier, never the value.

## A token names its kind and carries nothing

A token is a fixed prefix naming the kind, then a fixed-length random body.

- **The prefix names the kind**, so each place that reads a credential accepts only the kinds it is written for and refuses the rest before touching the database. A token in a log, chat or repository also says what it is, so secret scanners can find it.
- **The parser accepts exactly one shape** and never trims or corrects.
- **The token carries no claims.**

The stored hash covers the prefix too, so one body under two kinds is two unrelated hashes and one kind can never be looked up as another. There is no slow hash: stretching protects low-entropy human input, and a 256-bit random value gains nothing from it.

## Every fact is read live

A presented token is hashed, found, and the rows it leads to (the secret, the kind's row, the user, the agent if one is acting) are read in one statement. Validity, owner and what it may do all come from that read.

A self-describing signed token was the alternative and buys nothing. Permissions are worked out on every request from live state ([permissions_design.md](permissions_design.md)), so a claim in a token could only be a stale copy, or a ceiling the live read would narrow anyway. The read is needed for revocation regardless, so claims would add a signing key, a larger token and a claims-versus-rows check, and remove nothing.

What is given up is verification without authsu, deliberately. Another service may hold a token issued for it alone, but asks authsu what it means, so revocation reaches it on its next request ([oauth_design.md](oauth_design.md)).

## A secret in a response is always sealed

A response body is read by whatever the caller routes it through. For a model-driven client that is inference, whose logs someone else keeps. So a route that issues a secret to software returns it encrypted to a public key the request carries, and only the client's own key opens it. Every caller sends a key, a browser session included: a route that varied by credential would have to trust the credential to say who is reading the response, and a browser-driven page is as likely to be automated as any other client.

The key is fresh per request and registered nowhere. This keeps a secret out of a log; it is not authentication, and a replayed response opens again, as plaintext would. A missing or unusable key is refused before anything is written, so a refusal never leaves a secret no one was given.

## One base table, one table per kind

Secrets live in one table holding only what every kind shares: identifier, kind, hash, expiry, revocation, creation. Each kind has its own table for what it means, keyed by the secret's identifier. A session, key, invitation or grant is one secret row plus one row of its kind.

One wide table was the alternative. Most columns would be nullable, constraints would be needed to stop a row being half of two kinds, those would grow with every kind, and changing one in SQLite means rebuilding the table. Separate tables let each kind declare its columns honestly, and a new kind touches no other. It also puts each question in one place: "is this valid right now?" is answered by the base table alone, the same for every kind; "what does it grant?" by the kind's table.

**The kind is the source of truth, enforced by the database.** Each kind's table fixes its own kind and references the base table on identifier and kind together, so a row cannot attach to a secret of another kind, two tables cannot claim one secret, and a kind has at most one row per secret. The set of kinds is a closed invariant ([DATABASE.md](DATABASE.md)).

**Deletion cascades both ways.** Deleting a secret cascades to its kind's row; deleting the kind's row removes the secret through a trigger. A foreign key cascades only from referenced to referencing, and the secret is the referenced side (it cannot point at its owner, since an invitation has none). Without the trigger, deleting a user would strand secrets that belong to nothing: inert, but still counted and kept. Refusing to delete a user because they have sessions is not acceptable, so the cascade must complete.

There is one trigger fewer than kinds, because of D1. An access token exists only under its grant, so the grant's trigger removes both. D1 refuses a delete whose triggers nest too deep, which a host SQLite does not, and nesting grows with each trigger. The accepted cost is that deleting an access token's row alone, which nothing does, leaves an inert secret. The end-to-end suite finds the limit again if a kind is added.

## Lifecycle

Every operation is one statement or batch, with its conditions inside the write ([DATABASE.md](DATABASE.md)).

- **Issue** writes the secret and its kind's row together, with any conditions (active account, active agent, a single-use guard) inside that write.
- **Revoke** is a time, not a flag, and revoking again keeps the first time, so retries are safe.
- **Every secret expires**, and expired is refused exactly as revoked is.
- **Rows are removed only once expired, never when revoked.** Some kinds hang a single-use guard on their row, and the guard must outlive whatever it guards. So expiry is set from how long the guard is needed, not the working life: an authorization code is kept as long as the request it came from could be replayed, its short working life enforced separately. Invitations are never removed, because accounts refer to them.

### Rotation is once only and keeps no history

Only OAuth grants rotate: the hash is replaced in place, under the same identifier, on the condition that the presented hash is still current. The server keeps no previous hash, does not detect reuse, and does not revoke a grant when an old token returns.

Reuse detection protects only the case where a thief refreshes first and the real client returns later. Anyone holding a refresh token already has the grant, so theft is a compromise however rotation behaves. In exchange, every rotation is one conditional write, with no history and no grace period to tune. A client that exchanges the same token twice is wrong to share it: the second exchange fails and the user approves the client again.

### A grant has one primary access token, replaced in place

What a resource server holds must never be the grant's refresh token, so access tokens are a kind of their own. A grant has one primary access token, replaced in the same write as the grant's rotation, so a grant is two secrets however often it refreshes. The previous one stops matching at once; a request in flight with it fails, accepted because the client that refreshed holds the new one. Tokens from token exchange sit beside it and end with the grant ([oauth_design.md](oauth_design.md)).

## Single use belongs to the kinds

The base table has no "consumed" state. A kind needing single use gets it from something it already has: an invitation is used up by the accounts it creates; a login by the session recording its challenge, uniquely ([login_design.md](login_design.md)); an authorization code is the first generation of its grant, so exchanging it is the first rotation and a second exchange matches nothing; a consent by the grant recording the request it was approved from. A session and a grant are guards that outlive what they guard, which is why neither is removed before it expires.

## Accepted costs

- No verification without authsu, and no claims in tokens.
- A stolen refresh token is not detected as theft.
- A trigger limit the host database does not share, found only end to end.

## What is deliberately not here

- **A pepper, a slow hash or constant-time comparison.** The values are long random strings looked up by hash, never compared or guessed.
- **A "consumed" flag on the base table.**
- **A registered key for sealing.** A fresh key per request avoids a registration step and a key to rotate.
