# First-run bootstrap: design rationale

> This document explains *why* bootstrap works the way it does, not what it does. The code is authoritative for what exists.

Related: [invitations_design.md](invitations_design.md), [registration_design.md](registration_design.md), [secrets_design.md](secrets_design.md), [runbook.md](runbook.md)

## The problem

[Invitations](invitations_design.md) are the only way to create an account, and only admins can create invitations. A freshly deployed authsu has no admins, so nobody could ever get in. Something has to break this circularity exactly once.

Any bootstrap mechanism is a way to become admin without being invited. That is a hole in the security model, and the goals follow from treating it as one:

1. **The hole requires proof that you own the deployment.** Being the first to visit the site is not proof.
2. **The hole closes itself**, as early as possible, without relying on the operator to remember.
3. **The hole is not a second authorization system.** The invitation model has already been reasoned about, so bootstrap reuses it rather than adding a parallel path that needs its own scrutiny.
4. **Setup is guided and mostly self-driving.** The owner has just deployed something and wants to be signed in as admin. They should never have to invent a secret, read docs to find the next step, or come back and click "check again".

## Proof of ownership is a deploy-time secret

What the legitimate owner has and nobody else has is the ability to configure the Worker. So bootstrap asks the owner to set a secret and treats knowledge of it as proof of ownership. Someone who can set Worker secrets already controls the deployment, so this adds no new trust.

**The browser generates the value, never the server.** For a short window this value is effectively the admin password, so it must be high-entropy, and asking the owner to invent one invites something weak. If the server generated it and showed it on a page, anyone who reached the page first could read it. The server only ever receives it through configuration, because configuration is the channel that proves ownership.

A permanent signing key is also needed by registration, and cannot be derived from this secret, which is meant to be temporary ([registration_design.md](registration_design.md)). Setup is the natural moment to set both.

## The secret is an ordinary invitation's token

Instead of an "if you know the secret, you may become admin" path, the secret *is* the token of an ordinary invitation, in exactly the shape every invitation token has ([secrets_design.md](secrets_design.md)). That invitation grants admin, is used once, and carries one extra rule (below). From registration's side the first admin redeems an invitation like anyone else, so every property argued for in the invitation design comes along: a single point of acceptance, no shadow users, and the role taken from the invitation rather than the client. Bootstrap needs no account-creation flow of its own.

### The invitation is created by the registration that redeems it

The first-run invitation is not stored in advance. It comes into being in the same write as the first account, which is registration's point of acceptance. The invitation is only the hash of a token the server already holds in configuration, so storing it earlier records nothing registration cannot derive on the spot. Creating it earlier would need a request to do so, and the only requests that exist before the owner registers are ones anyone can make. Letting one of those write is a trade worth refusing: the status check only reads, and the only request that writes is one that presents the token.

The conditions are in the write: the presented token is the configured secret, and the database holds no invitation and no account. If any step of the batch matches nothing, the whole batch rolls back, invitation included, so a refused registration leaves nothing behind. Otherwise, which is every registration after the first, it is an ordinary redemption. The advisory check at the start of registration accepts the same token in the same case, so a wrong secret still fails before the passkey prompt.

## The page reflects server state

The setup page is a view of the server's bootstrap state, not a wizard with memory: the secret is missing, registering with it will now work, or an account exists and setup is over. Because the server is authoritative, the owner can close the tab, switch machines or return tomorrow and land on the right step. The one exception is the secret value itself.

- **The status check only reads.** "Pending" is a statement about configuration and an empty system, so nothing in the database has to change for it to become true.
- **The page keeps polling while the owner redeploys** and advances by itself, treating the state as something that can bounce during a rollout.
- **It reads one snapshot**, so its answers describe the same instant. Once an account exists the secret is not even consulted.
- **It tells the owner exactly what to do and why**, with the value filled in, because a step that looks arbitrary is a step people skip or get wrong.

### The secret has to survive until registration

This is the one piece of state the server cannot help with. Worker secrets are write-only and the server never returns the value, so the browser that generated it is the only place it exists, apart from what the owner copied. A lost value can be replaced freely while nothing has been stored, because the invitation is created from whatever the secret is at registration. If the value is unavailable, the page asks the owner to paste what they deployed, and a wrong paste fails at the early check.

### Handing off to registration

The page sends the owner to the ordinary registration page carrying the token **in the fragment**, which is never sent to the server or in referrers, and registration removes it from the address bar and history at once, because it is a short-lived admin credential. Any first-run hint is cosmetic: the server decides by whether the token is the configured secret on an empty system, never by what a client claims. If two browsers race here, registration's single point of acceptance admits one.

## The hole closes itself

Closing is enforced by facts in the database, not operator action, in two stages.

**Once an invitation exists, no first-run invitation can be created**, because it needs an empty database and that can never be true again. Changing the secret afterwards does nothing, since the invitation is tied to the old token's hash. That is deliberate. Supporting "I lost or changed the secret" later would reopen the hole based on current configuration, which is exactly the persistent back door this design avoids.

**Once any account exists, the first-run invitation is dead.** Single use covers the normal case. The first-run invitation adds a stronger condition: it is redeemable only while there are no accounts at all. Single use is a property of the invitation and "no accounts" a property of the whole system, and requiring both keeps the path closed however the database came to have accounts. A first-run secret left in the deployment forever is inert, and owners are told they may delete it, though nothing depends on it.

## Recovery is a wipe

If the owner loses the secret after an invitation exists, or reaches any other odd state, the answer is to wipe the database and redeploy ([runbook.md](runbook.md)). Before the first admin exists there is nothing to preserve, every recovery path would be a way to reopen the hole, and handling none of them keeps the mechanism small enough to reason about completely. The server names the one state it can detect, an invitation of another kind but no account, where no first-run invitation can ever be created, rather than reporting "missing secret" and leaving the owner to set a secret forever.

## Threats

| Threat | Answer |
|---|---|
| Someone finds the site first | Without the token they can neither see nor redeem anything; the status route only reads. |
| Someone guesses the secret | It is a random browser-generated token. |
| Someone learns the secret before the owner registers | They could become admin. To learn it they must already control the deployment's configuration or the owner's browser, outside the trust boundary; the guided flow keeps the window short. |
| The secret leaks after setup | Inert, because accounts exist. |
| Two browsers race to become admin | The single point of acceptance admits one, and creating the invitation is part of that write. |
| A token that is not the secret | It is compared in the write itself and creates nothing. |

## Accepted costs

- A lost secret after an invitation exists means wiping and redeploying.
- The window between setting the secret and registering is a real, if short, hole.

## What is deliberately not here

- **Server-generated or server-displayed secrets.** Anyone reaching the page first could read them.
- **Recovery paths.** Each would reopen the hole.
- **A first-run invitation stored in advance.** It would need a write by an anonymous request.
