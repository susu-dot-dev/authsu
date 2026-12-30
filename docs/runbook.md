# Runbook

Procedures for operating a deployment. [CONTRIBUTING.md](CONTRIBUTING.md) says how the project is built and checked; this says how to configure, migrate and deploy it. Cloudflare's tooling changes, so check current Wrangler and D1 documentation before relying on a command here.

## Secrets and variables

To the Worker a variable and a secret look the same: both are string properties on `env`. The difference is in storage and visibility.

| | var | secret |
|---|---|---|
| Declared in | `vars` in `wrangler.jsonc`, so it is in git and ships with every deploy | Not in any file. Set on the deployed Worker with `wrangler secret put`, `wrangler secret bulk`, or the dashboard |
| Stored | Plaintext, as part of the Worker's configuration | Encrypted at rest on Cloudflare |
| Readable afterwards | Yes: dashboard, `wrangler.jsonc`, deploy logs | No. Only the name is shown |
| Changing it | Edit the file and deploy | `wrangler secret put` creates a new Worker version and deploys it at once (`wrangler versions secret put` only creates the version, for gradual rollouts) |
| Survives `wrangler deploy` | Replaced by whatever `wrangler.jsonc` says, so a dashboard edit is overwritten | Kept. A deploy never touches secrets |
| Local development | `vars` in `wrangler.jsonc` | `.dev.vars` (git-ignored), or `--env-file` as the e2e harness does |

Anything non-sensitive belongs in `wrangler.jsonc`, where it is reviewable; anything sensitive must be a secret, never a var. This project does not use Cloudflare's account-wide Secrets Store.

Which names exist, what each is for and what happens when one is missing is part of the feature that reads it: see `internal/config`, [registration_design.md](registration_design.md), [login_design.md](login_design.md) and [first_run_design.md](first_run_design.md).

### Helper commands

`scripts/config.sh`, through `make`, manages the deployment's own configuration. `make config-get` shows what is set (secret names only: their values cannot be read back), `AUTH_HMAC_SECRET`, `OAUTH_SIGNING_KEY`, `FIRST_RUN_SECRET` and `APP_CLIENT_SECRET` alike.

| Command | What it does |
|---|---|
| `make config-set-vars API_ORIGIN=https://auth.example.com UI_ORIGIN=https://example.com` | Validates and writes the two origins into `wrangler.jsonc`, keeping its comments. Takes effect on the next `npx wrangler deploy` |
| `make config-set-secret` | Generates 32 random bytes (43 base64url characters) and uploads them as `AUTH_HMAC_SECRET` with `wrangler secret put`, which deploys a new version |
| `make config-set-secret ARGS=--local` | The same, but writes `.dev.vars` (mode 0600) for `make dev` |
| `make config-set-signing-key` | Generates an RSA 2048 key with `openssl` and uploads it as `OAUTH_SIGNING_KEY` with `wrangler secret put`, which deploys a new version (see [The OAuth signing key](#the-oauth-signing-key)) |
| `make config-set-signing-key ARGS=--local` | The same, but writes `.dev.vars` (mode 0600) for `make dev` |
| `make config-set-first-run-secret` | Generates a `FIRST_RUN_SECRET` in the invitation token shape (`susu_inv_` and 43 base64url characters), uploads it with `wrangler secret put`, which deploys a new version, and prints it once, after the upload succeeds. It is the token the first admin registers with and Cloudflare cannot return it, so save it. Refuses to replace an existing one unless `CONFIRM_FIRST_RUN_ROTATE=1` |
| `make config-set-first-run-secret ARGS=--local` | The same, but writes `.dev.vars` (mode 0600) for `make dev`, and prints nothing |
| `make config-set-app-client-secret` | Generates 32 random bytes (43 base64url characters), uploads them as `APP_CLIENT_SECRET` with `wrangler secret put`, which deploys a new version, and prints the value once, after the upload succeeds. It is the secret app.susu.dev authenticates its token exchange and introspection with, so the same value must be given to that app, and Cloudflare cannot return it. Refuses to replace an existing one unless `CONFIRM_APP_CLIENT_ROTATE=1` (see [The app client secret](#the-app-client-secret)) |
| `make config-set-app-client-secret ARGS=--local` | The same, but writes `.dev.vars` (mode 0600) for `make dev`, and prints nothing |
| `make setup-local` | Creates `.dev.vars` (mode 0600) with a generated `AUTH_HMAC_SECRET`, a generated `OAUTH_SIGNING_KEY`, a `FIRST_RUN_SECRET` in the invitation token shape (`susu_inv_` and 43 base64url characters) and a generated `APP_CLIENT_SECRET`, only if the file does not exist. An existing file is never read or changed: delete it to regenerate, or add a missing key with `make config-set-signing-key ARGS=--local` or `make config-set-app-client-secret ARGS=--local` |
| `make config-set-secret ARGS=--stdin` | Uploads a secret you supply on stdin instead of generating one |

A secret is passed to Wrangler on stdin, so it is never on a command line, never printed and never written to disk (except by `--local`, which is the point).

These changes cannot be undone, so the helpers refuse them unless you opt in:

- Replacing an existing `AUTH_HMAC_SECRET` (`CONFIRM_SECRET_ROTATE=1`). Ceremonies begun but not finished, and authorization requests waiting for approval, are invalidated.
- Replacing an existing `OAUTH_SIGNING_KEY` (`CONFIRM_SIGNING_KEY_ROTATE=1`, for `--local` too). Every ID token already issued stops verifying.
- Replacing an existing `FIRST_RUN_SECRET` (`CONFIRM_FIRST_RUN_ROTATE=1`, for `--local` too). Before the first registration it replaces the token you would register with; after the first invitation exists it does nothing at all ([first_run_design.md](first_run_design.md)).
- Replacing an existing `APP_CLIENT_SECRET` (`CONFIRM_APP_CLIENT_ROTATE=1`, for `--local` too). Until app.susu.dev is given the new value its token exchanges and introspections are refused with `invalid_client`; nothing else is affected.
- Changing the host of a non-`localhost` `UI_ORIGIN` (`CONFIRM_RP_ID_CHANGE=1`). The relying party ID is that host and a passkey is bound to it, so this invalidates every registered passkey. Changing `API_ORIGIN` invalidates neither passkeys nor credentials.

`set-vars` also checks that both values are bare origins (an `https://` origin with no path, query or user info, lower case; `http` only for localhost). Set them before the first registration, and never leave a value in `wrangler.jsonc` that you do not control.

Local runs never use the committed values: `make dev` overrides them with `localhost` values (`DEV_ORIGIN_VARS` in the Makefile) and the e2e harness writes its own, so a local run cannot register passkeys against the real domain.

### The OAuth signing key

`OAUTH_SIGNING_KEY` is the RSA private key ID tokens are signed with ([oauth_design.md](oauth_design.md)). It is a secret of its own and is never derived from `AUTH_HMAC_SECRET`; the public half is served at `/.well-known/jwks.json`.

- **Format.** The base64url encoding, without padding, of the key's PKCS#8 DER, on one line, so it fits a `.dev.vars` line and a stdin pipe. It must be RSA, 2048 to 4096 bits, with public exponent 65537; anything else, including a PKCS#1 key, a trailing newline or trailing data, is refused. `make config-set-signing-key` generates one in this form with `openssl`, piped end to end so the key is in no file and on no command line. To supply your own, produce the same encoding and `wrangler secret put OAUTH_SIGNING_KEY` it on stdin.
- **Missing or invalid.** The token and key-set routes answer 503 `not_configured`, and profile changes remain pending until the key is fixed. The rest of the service works. If sign-in works and a client cannot get a token, check `make config-get`.
- **Rotating.** There is no overlap: the key set publishes one key, so rotating invalidates every ID token already issued. They are short-lived (five minutes) and clients read them once, so the effect is a client that is mid-flow, and it succeeds when it starts again. Prefer a quiet moment, as for the other secret. Access and refresh tokens are not signed and are not affected. Profile messages in the sync queue are signed with this key too; see [Profile sync queue](#profile-sync-queue) before rotating.
- **Locally.** `make setup-local` creates one, so `make dev` works at once. A `.dev.vars` that predates it needs `make config-set-signing-key ARGS=--local`.
- **Which resources.** The two OAuth resources a deployment is the authorization server for (authsu's own API and the Pages app) are chosen as a pair by `API_ORIGIN`: an `http://localhost` origin selects the development pair, every other value the production pair ([oauth_design.md](oauth_design.md)). No setting is involved beyond the origin.

### The app client secret

`APP_CLIENT_SECRET` is the symmetric secret shared between app.susu.dev and this Worker. app.susu.dev presents it at two endpoints, both of which only it may call: `POST /oauth/token`, to exchange a user's token for a short-lived one that works at this Worker's API (RFC 8693; [oauth_design.md](oauth_design.md)), and `POST /oauth/introspect`, to ask what a user's token for the app means (RFC 7662; [oauth_design.md](oauth_design.md)). No other client can use either. This Worker compares it in constant time.

- **Format.** 32 to 256 printable ASCII characters with no space; `make config-set-app-client-secret` generates 43 base64url characters, like `AUTH_HMAC_SECRET`. A secret that is missing or does not fit makes the token exchange and introspection, and only them, answer 503 `temporarily_unavailable`; every other route works, the token endpoint's other grants included. If the app's exchanges or introspections fail with 503, check `make config-get`.
- **Both sides.** The same value must be set on app.susu.dev (as its own secret, never in its repository or a `vars` entry). The app sends it as HTTP Basic (`client_id` `app.susu.dev`, form-urlencoded, then base64) at either endpoint. The `client_secret` body parameter is not supported.
- **Rotating.** There is no overlap: the new value replaces the old at once, so set it on the app straight after. Exchanges and introspections between the two are refused with 401 `invalid_client`; the user's own sessions and tokens are unaffected, but the app cannot validate its users' tokens until it has the new value, so set it straight away. A secret that may have leaked should be rotated at once: with it alone nothing can be issued, because an exchange also needs a live user token, but it lets its holder ask whether any app-resource token is live and what it carries.
- **Locally.** `make setup-local` creates one, so `make dev` works at once; a `.dev.vars` that predates it needs `make config-set-app-client-secret ARGS=--local`. The e2e harness writes its own fixed value into its environment file.

### Frontend on another origin

The UI may be served from a different origin than the API (`https://susu.dev` calling `https://auth.susu.dev`). The Worker allows exactly one origin to call it from a browser, and it is `UI_ORIGIN`: there is no separate CORS setting. Why, and what that does and does not allow, is in [login_design.md](login_design.md).

- **`UI_ORIGIN` is the UI's origin**, not the Worker's, and **`API_ORIGIN` is the Worker's**. Passkey ceremonies run on the UI's page, so a `UI_ORIGIN` that is the API's host makes every registration and login fail with a wrong-origin error. The relying party ID and name are the host of `UI_ORIGIN`; there is nothing else to set.
- **The UI and API must share a registrable domain** (`susu.dev` and `auth.susu.dev`), or the session cookie, which is `SameSite=Lax`, will not be sent. Nothing checks this: a login that succeeds followed by an unauthenticated request is the symptom.
- **The UI must send credentials**: `fetch(url, { credentials: "include" })`, and `Content-Type: application/json` on every POST.
- **Locally**, `make dev` serves the API on :8787 and sets `API_ORIGIN` to `http://localhost:8787` and `UI_ORIGIN` to `http://localhost:3000` (`DEV_UI_PORT` in the Makefile), so run the UI dev server on that port, or override it: `make dev DEV_UI_PORT=5173`. A browser will not let a page on another origin read a response the Worker did not mark readable, so a UI on any other port fails with a CORS error.
- **Symptoms:** a CORS error in the browser console with no `Access-Control-Allow-Origin` on the response means the page's origin is not exactly `UI_ORIGIN` (scheme, host and port all count; no trailing slash), or `UI_ORIGIN` is not a valid bare origin and so allows nothing.

## Database migrations

Conventions for writing migrations are in [DATABASE.md](DATABASE.md). Applying them:

- **Local:** `make dev` applies migrations to a persisted local database in `.wrangler/state` (git-ignored) and serves the Worker against it. `make migrate-local` applies them on their own; `make db-reset` deletes the state. E2E uses a separate state directory that it wipes on every run.
- **Always pass `--local`** for anything that is not a deliberate remote migration. Local and e2e use the same `DB` binding name as production but are simulated.
- **Remote migrations are applied by hand.** Neither CI nor Workers Builds applies them, so apply a new migration to the target database before deploying code that needs it.
  - **Production:** `npx wrangler d1 migrations apply DB --remote`.
- **Iterating on an unmerged migration.** Wrangler records applied migrations by filename in `d1_migrations` and never re-runs or re-checks one, so editing a migration that is already applied to a database is silently ignored there. Do that iteration against the local database (`make db-reset`, then `make migrate-local`), never a remote one. A migration that has been committed is append-only, and the fix is a new migration.
- The `database_id` in `wrangler.jsonc` is an identifier, not a secret.

## Pictures storage and resizing

Uploaded pictures require an R2 bucket (`PICTURES`) and a Cloudflare Images binding (`IMAGES`), both declared in `wrangler.jsonc`:

- **Production R2 bucket:** create `authsu-pictures` once before the first deploy that serves picture uploads (`npx wrangler r2 bucket create authsu-pictures`). Keep the bucket private with no public `r2.dev` or custom domain; the Worker serves variants through its own endpoints with immutable cache and security headers.
- **Images binding:** Cloudflare Workers serves the `IMAGES` binding in production automatically once declared in `wrangler.jsonc`. Locally (`make dev` and e2e), Miniflare simulates both `PICTURES` and `IMAGES` in memory/local state.
- **Existing uploads:** pictures uploaded before the picture library are not in it. Their owners keep seeing them but cannot list or delete them, and replacing one leaves its objects in the bucket (delete `pictures/<token>/` by hand if the space matters). Uploading the image again brings it into the library.

## Profile sync queue

This Worker produces signed invalidations to the Cloudflare Queue `authsu-sync` for users, agents (including sandbox agents) and organizations (both standard and sandbox). It does not consume them. Consumer topology, delivery to an app and an authorized read for refreshing all subjects, including detecting deletions, are not implemented; the queue alone does not synchronize the Pages app.

### First deployment

Before deploying the producer:

1. **Create the queue**, once: `npx wrangler queues create authsu-sync`. The binding in `wrangler.jsonc` names a queue that must already exist, so a deploy without it fails.
2. **Apply pending migrations** to the target database, as under [Database migrations](#database-migrations): `npx wrangler d1 migrations apply DB --remote` (applies `0015` and `0016` in order).
3. **Deploy the Worker** (see [Deploying](#deploying)). Request changes can trigger immediate `waitUntil` sends; cascades trigger a bounded drain that may process older markers instead. A bounded scheduled pass runs every ten minutes to delete expired sandboxes and retry pending markers, so a backlog can take multiple passes.

If enabling preview builds, use separate D1, R2 and queue resources for previews; a preview bound to the production queue can add messages to it.

Queue acceptance clears the producer's pending marker, not proof of consumption. Unconsumed messages expire after the queue's configured retention period. A separate consumer must verify signatures and refresh current state safely despite duplicate or out-of-order messages; sandbox expiry emits notifications when the scheduled pass deletes the sandbox and its cascaded agents. Its retry and dead-letter handling must be configured separately. Catch-up of existing entries is the Pages app's responsibility and is not implemented here. Deleted subjects cannot be reconstructed once their pending marker is cleared; a lost deletion message requires reconciliation against the consumer's inventory. The message contract is in `internal/syncout`.

### Checking and recovering

- **Messages are not reaching the queue.** Check the queue's backlog in the Cloudflare dashboard and Worker logs for `profile_sync_failed`. Failed sends leave their markers pending for scheduled retry. Persistent failures among the earliest markers can block newer ones indefinitely; inspect Worker logs before changing markers. Check them with `npx wrangler d1 execute DB --remote --command "SELECT count(*) AS pending FROM profile_pending"`. A zero count does not mean a consumer processed the messages.
- **Expired sandboxes are not being deleted.** Check Worker logs for `sandbox_cleanup_failed`. Expired sandboxes stay in place and unmarked until cleanup succeeds, while existing pending sync markers continue to drain.

### Rotating the signing key with the queue

Rotating `OAUTH_SIGNING_KEY` (see [The OAuth signing key](#the-oauth-signing-key)) changes the key used for new notifications, while the published key set contains only the current key. For routine rotation, preserve the current public key from `/.well-known/jwks.json` for any separate consumer to verify messages signed before rotation, including messages in any dead-letter queue. If the private key is compromised, do not treat signatures under it as authenticated. Without a consumer, queued messages cannot be drained, and still expire at the retention limit.

## Deploying

Two paths, both running the same `npx wrangler deploy`.

**Cloudflare Workers Builds** clones the repository and runs the dashboard commands. Its image has Go (fetched per `go.mod`) and Node but no TinyGo, and it ignores the `build` section of `wrangler.jsonc`. Configure the project (Settings > Build) with:

| Setting | Value |
|---|---|
| Build command | `npm run setup:ci && npm run build` |
| Deploy command | `npx wrangler deploy` |

TinyGo's version and checksum come from `tools.env`, so bumping it there updates CI and Cloudflare together.

### Ceremonies in flight when the challenge format changes

A deploy that changes how challenges are signed invalidates every challenge issued before it. A registration or login that began on the old version and finishes on the new one fails once (400 `invalid_challenge` or 401 `invalid_login`) and succeeds when retried. Challenges last five minutes, so prefer a quiet moment for such a deploy; nothing needs repairing afterwards. The same is true of rotating `AUTH_HMAC_SECRET`, which also invalidates authorization requests waiting for approval (they last ten minutes): the client has to start the request again.

## Upkeep

Dependabot and the scheduled workflow (`.github/workflows/scheduled.yml`) do most of it. What they cannot do is reported by the weekly `upkeep` job (`scripts/check-upkeep.sh`), which fails when a pin is behind (exit 1) or when a lookup itself failed (exit 2), so a broken check is never mistaken for "all current". The token is read-only, so the reminder is the failed run and GitHub's notification for it.

- **TinyGo and golangci-lint** pins in `tools.env`: bump the version and checksum together, and say in the commit where the checksum came from.
- **The `workers-go` fork:** `go.mod` replaces `workers-go` with a fork carrying D1 batch support. Drop the `replace` once upstream releases it.
- **The Workers `compatibility_date`** in `wrangler.jsonc` and `wrangler.e2e.jsonc` (keep the two equal: e2e must test the date that is deployed). It is a deliberate pin, not "the newest": it is the runtime behaviour this code was tested against, and it may be any date the locked workerd supports. A date newer than the workerd bundled with the installed wrangler makes `wrangler dev` refuse to start (`newest date supported by this server binary`), so the date, not the wrangler minimum in `package.json`, is what decides how old a wrangler is acceptable: `package.json` allows the oldest wrangler whose workerd supports the date. The weekly check reports a date that is newer than the locked workerd supports, one that is more than 90 days behind it, and the two configs disagreeing. To bump it, read the [compatibility flag changes](https://developers.cloudflare.com/workers/configuration/compatibility-flags/) since the old date, raise both configs together, and raise the wrangler range in `package.json` to the oldest version whose workerd supports the new date (`npm view wrangler@<version> dependencies.workerd` gives its `1.YYYYMMDD.N`).
- **A wrangler that is not the project's.** `npx wrangler` uses `node_modules` when it exists and otherwise falls back to any globally installed wrangler, which can be older than `package-lock.json` pins. Run `make setup` (`npm ci`) first; `workerd` refusing the compatibility date is the usual symptom.
- **govulncheck** is pinned through a `tool` directive in `go.mod`, so Dependabot keeps it current. An old govulncheck panics inside its bundled `x/tools` when analysing code built by a newer Go: a panic in the scheduled run means the pin is stale, not that the code is vulnerable. Run `make vuln` locally when adding a dependency.
