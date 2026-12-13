# Profile pictures: design rationale

> This document explains *why* profile pictures and identity attributes are shaped the way they are. It is not a spec: the code is authoritative for what exists.

Related: [users_design.md](users_design.md), [agents_design.md](agents_design.md), [orgs_design.md](orgs_design.md), [oauth_design.md](oauth_design.md), [permissions_design.md](permissions_design.md)

## Structured identity columns instead of a JSON blob

Identity attributes—display name, email address, and picture descriptor—live in dedicated columns on the account and agent tables rather than a single unstructured JSON column.

Storing them as typed columns lets the database schema enforce length and character constraints directly, lets organization directory queries filter and project display names and pictures without parsing JSON per row, and removes runtime fallbacks for malformed stored JSON. Relying parties and administration endpoints still receive structured fields, while the database remains the single source of truth.

## Namespaced picture descriptors

Both accounts and agents can hold one picture value drawn from a small set of kinds: built-in sprites, generated monograms, or server-processed uploaded images. A prefix-namespaced descriptor distinguishes the kind in one column without parallel nullable columns that can drift out of sync.

Clients can select built-in presets directly through normal update endpoints, while uploaded-image descriptors are server-issued only. Refusing client-supplied upload descriptors prevents an account from referencing another user's uploaded token or forging pointers to nonexistent storage objects.

## Cloudflare Images and private R2 instead of in-process codecs

Uploaded images are decoded, cropped and re-encoded to WebP by the Cloudflare Images binding and stored in a private R2 bucket. The Worker itself checks only the size of the body, the media type the client claims, and that the service agrees with the claim.

Decoding arbitrary user-supplied PNG, JPEG and WebP files inside the Worker would pull large third-party decoders into the TinyGo WebAssembly binary, threatening the size budget, and would expose the isolate to memory or CPU exhaustion and parser vulnerabilities. Parsing container framing by hand to spot animation or malformed files is the same risk in miniature, and a second, weaker parser that can disagree with the real one. The Images service already refuses what it cannot decode, reports the true format and dimensions, flattens animation to a still, and only ever produces a fresh encoding, so nothing of the original file survives into what is served except what the service keeps by default: copyright and content-credential metadata, never location or other personal EXIF. The Worker does not read what the service produced; it bounds only its size, and serves it under the headers of an inert image.

## Pre-generated variants and capability URLs

Upload stores two square WebP variants—a small thumbnail and a standard avatar size—and returns a canonical public URL carrying an unguessable random token.

Pre-generating two fixed sizes avoids on-demand transform latency and prevents arbitrary resize parameters from turning the public endpoint into an amplification vector. The small one is made from the already cropped large one, so the upload crosses into the image service as few times as possible. Serving the canonical size everywhere while documenting the thumbnail variant keeps OIDC claims, directory responses, and account views consistent without multiplying URL fields. Because the token is unguessable and every replacement issues a fresh token, the public endpoint needs no authentication cookie or bearer token, can be embedded directly by relying parties across origins, and carries immutable cache headers alongside strict content-type and sandbox headers.

## Best-effort object cleanup

When an uploaded picture is replaced or cleared, or when a sandbox is deleted, the old storage objects are deleted after the database write succeeds; if an upload's subsequent database write fails, the newly stored objects are deleted right away.

D1 and R2 have no cross-service transaction. Deleting old objects before the database write would break live URLs if the write rolled back, while failing a committed write because an R2 delete failed would leave the client confused about state that already changed. Logging failed deletes as background operational errors keeps the database authoritative and guarantees a client-visible write never leaves dangling state.
