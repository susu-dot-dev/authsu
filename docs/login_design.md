# Login: design rationale

> This document explains *why* login is shaped the way it is, not what it does. The code is authoritative for what exists.

Related: [registration_design.md](registration_design.md), [secrets_design.md](secrets_design.md), [users_design.md](users_design.md), [oauth_design.md](oauth_design.md), [permissions_design.md](permissions_design.md)

## The problem

Each passkey belongs to one account ([registration_design.md](registration_design.md)). There is no username and no password, so login cannot begin with "who are you?". It begins with "prove you hold one of our passkeys" and learns who the user is from the answer.

Login inherits two requirements from registration: the first step must leave nothing behind, since anyone can call it as often as they like, and the flow takes two round trips. It adds one: **a login must be single use.** At registration, uniqueness came free from the account being created; a login creates nothing like that, so one captured response could otherwise be replayed for any number of sessions. Login then hands the client a session.

## Usernameless

Registration asks for a discoverable credential, so the authenticator can offer the passkey without being told which account it is for. The first step names no credentials, the user picks an account in the operating system's chooser, and the response identifies the account by credential id, with the user handle as a consistency check. Everything before the response happens in the browser and operating system, and the server is not involved.

Neither the credential id nor the handle is covered by the assertion signature. The login is bound to an account by the lookup: the proof is that the response was signed by the key stored for the credential found. That holds only while each stored public key belongs to one credential. Attestation `none` proves nothing about whether a registrant holds the private half of the key they submit, and public keys are not secret, so another account could otherwise store the same key under a different credential id and a response would verify against both. **A public key may therefore be stored only once across all accounts.**

## Our own verifier, not a library

Registration already needed strict base64url, client data, CBOR and key parsing, stricter than the obvious library in several places, so those parsers are ours and login reuses them. Login's own new code is small: a fixed authenticator-data layout, one signature check against a key we stored, and the challenge. Most of a general library is attestation formats, metadata services and extensions we would refuse to run, and it leaves replay, our hardest problem, to the caller.

## The challenge is stateless and signed

It shares registration's implementation: a fixed binary layout carrying its own expiry, authenticated with a MAC, so the first step stores nothing. It binds no associated data, because the first step takes no input, and its key is login's own, so a challenge made for one ceremony can never verify as the other.

A leaked key is not account takeover: a forged challenge is worthless without a passkey's signature over it, which the browser binds to our origin. One combination with replay does matter, a forged challenge with a far-future expiry, so one expiring later than any this ceremony could have issued is refused whatever its signature.

## Replay is recorded on the session

A stateless challenge cannot be marked used. The threat is anyone who obtains one valid finishing request: an extension, a log line, a debugging proxy. The signature counter does not help, because synced passkeys report zero. The alternatives:

- **Accept the window** of a short expiry. The weakest option.
- **Store the challenge at the first step**, as the specification suggests. The first step would write, and anyone could fill the table.
- **Bind the challenge to a cookie** set at the first step. Whoever captured the body may well have the cookie too.
- **Keep it stateless and record it where the login is accepted.** Chosen.

Everything is verified first, then one write issues the session and records the challenge it came from, uniquely. A replay collides with the first login's session and nothing is issued; concurrent replays cannot both succeed, because the database admits one. As in registration, the check is a condition of the write, not a read before it.

The record needs no table of its own, because every successful login issues exactly one session. So only verified logins write, abandoned logins leave nothing, and no cleanup job exists just for challenges.

### What this asks of sessions

The guard lives on the session, so removing the session removes the guard, which is safe only once the challenge has expired. Two rules follow. **A session outlives its challenge**, sessions lasting days and challenges minutes. And **a session is removed only once expired, never when revoked**: logging out revokes and leaves the row, because deleting it would let a response captured just before logout be replayed within the challenge window.

## The session is an ordinary secret

A session is a [secret](secrets_design.md) of its own kind recording the account and the passkey that started it. Its validity and the account's role and standing are read live, so a role change or revocation takes effect on the next request ([users_design.md](users_design.md)). It needs no signing key: there is nothing whose leak would let someone create sessions. Deleting a passkey ends the sessions it started.

The token reaches the browser only as a cookie, never in a response body: unreadable to page script, so an injection on our origin cannot exfiltrate it; TLS only; host-bound, so a sibling subdomain cannot set or shadow it; and withheld from cross-site subrequests and form posts while surviving a followed link. A request carrying two session cookies is refused rather than choosing one, because whoever controls the other would decide which session is meant.

## A fixed lifetime, never refreshed

A session lasts a fixed time and is never extended; then the user signs in again. That bounds a stolen cookie as simply as possible. Refresh is the obvious addition and is deliberately absent:

- **A refresh is a second way to be issued a session**, needing its own single-use guarantee, since two tabs, or a thief with a stolen cookie, could each turn one session into several.
- **It is revocation with a grace period**, since requests in flight carry the old token.
- **An always-active user is never signed out**, unless a limit measured from the original login is carried through every refresh.

Together these are a second state machine beside login, with its own races and tests. A fixed lifetime needs none of it, and with a passkey signing in again is one biometric prompt.

## Verification fails closed, with one answer

What is accepted is narrow, and most of the strictness is registration's. The authenticator data is exactly the fixed layout with presence and user verification set and nothing we did not ask for. The credential must exist and the handle must be its account's. The signature is checked against the key stored at registration, and user verification is taken from these signed flags, never from what registration stored, because nothing at registration was signed.

An unknown credential, a wrong handle, a bad signature, a forged or expired challenge and a replay are all one answer, so a failure reveals nothing about which check failed. Every unusable session is likewise one answer, and a failure to read the store is never reported as one: an outage must not look like a sign-out.

Finishing is not rate limited: everything that needs no stored credential is checked before the credential is read, so only a response to a challenge we issued, from our origin, costs a lookup.

## Verifying a session belongs to the route boundary

The boundary resolves the credential and settles what the caller may do before any handler runs ([permissions_design.md](permissions_design.md)). Who a session speaks for is answered by the standard identity endpoint, which accepts the session cookie as it accepts an access token ([oauth_design.md](oauth_design.md)), so there is no session-specific route for it.

## The UI is on another origin

The UI and the API are separate origins under one registrable domain, so the UI's script makes cross-origin requests. Neither consequence weakens the defence against cross-site request forgery.

- **Cross-origin access is allowed to exactly one origin**, the UI's, which is already the only origin a passkey ceremony is accepted from, so there is no second setting to drift. It is compared as a whole string, with no wildcard or subdomain flexibility, and validated before it is trusted, so a mistake such as a null or wildcard origin allows nothing rather than everything. Credentials are allowed, safe only because the origin is exact.
- **Every state-changing route requires a JSON content type**, which a browser sends cross-origin only after a preflight, and a preflight succeeds for the UI's origin alone. Another site can neither make a browser deliver a state-changing request nor read a response.

Endpoints that non-browser clients call take no cookie and have their own policy ([oauth_design.md](oauth_design.md)).

The cookie stays same-site-lax. That setting is about sites, not origins, so the UI's credentialed requests carry it and a weaker setting is not needed. The cost is a deployment constraint: **the UI and the API must share a registrable domain.** A UI on an unrelated domain would need a different threat model and is not supported. And because the sites match, what stops a page on another subdomain is cross-origin policy alone, so every host under the registrable domain is inside the trust boundary.

Ceremonies run on the UI's page, so the relying party id is the UI's host and the API's host never appears in one.

## Accepted costs

- A user signs in again when a session ends.
- Sessions are retained until they expire, one row per login, because the replay guard must outlive its challenge.
- Every host under the shared registrable domain is trusted.

## What is deliberately not here

- **A challenge table.** It is the write the first step must not make.
- **Session refresh,** above.
- **Conditional mediation,** with passkeys in autofill. It needs a challenge issued at page load that expires while the page sits idle. Login is the modal flow only.
- **A UI on an unrelated domain.**
