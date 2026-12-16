# Pictures: design rationale

> This document explains *why* pictures and identity attributes are shaped the way they are. It is not a spec: the code is authoritative for what exists.

Related: [users_design.md](users_design.md), [agents_design.md](agents_design.md), [orgs_design.md](orgs_design.md), [oauth_design.md](oauth_design.md), [permissions_design.md](permissions_design.md)

## Structured identity columns instead of a JSON blob

Identity attributes—display name, email address, and picture descriptor—live in dedicated columns on the account and agent tables rather than a single unstructured JSON column.

Storing them as typed columns lets the database schema enforce length and character constraints directly, lets organization directory queries filter and project display names and pictures without parsing JSON per row, and removes runtime fallbacks for malformed stored JSON. Relying parties and administration endpoints still receive structured fields, while the database remains the single source of truth.

## Built-in pictures are descriptors; library pictures are references

An account or an agent shows one picture: a built-in sprite, a generated monogram, or an uploaded image. A built-in picture is self-describing, so a prefix-namespaced descriptor in one column says which kind it is. API readers receive an image URL rather than that descriptor, so clients can display every picture without interpreting authsu's built-in formats.

An uploaded picture is a row, so it is held as a reference to that row in a column of its own, never alongside a descriptor. Holding it as a string that merely looks like an id was rejected: the database could not refuse a picture that does not exist or one still in use, and every reader would have to rebuild the key from text.

## A library of pictures, separate from what uses them

An upload is a row owned by the account that made it, and a profile or an agent shows it by naming that row. Uploading and choosing are always two steps. An agent is created and changed many times, and tying an upload to one agent's picture made it impossible to choose an existing image, check an upload before submitting a form, or recover from a failure after the upload. A profile works the same way, so there is one path to upload and one to choose.

A client names a picture by its id, never by the token its objects are stored under, so seeing a picture on someone's profile gives no handle to attach it. The write that sets a picture checks ownership itself, and another account's picture is refused the same as one that does not exist. A composite key proving ownership was weighed and rejected: it would have meant rebuilding tables many others refer to, for a check the write already makes.

Setting an agent's picture is the owner's change, with their approval like any other change to an agent. Uploading needs none, since an image nobody shows has no effect.

A picture in use cannot be deleted, so a delete never changes what anything looks like. Each account's library is bounded so unused uploads cannot accumulate without limit.

## Cloudflare Images and private R2 instead of in-process codecs

Uploaded images are decoded, cropped and re-encoded to WebP by the Cloudflare Images binding and stored in a private R2 bucket. The Worker itself checks only the size of the body, the media type the client claims, and that the service agrees with the claim.

Decoding arbitrary user-supplied PNG, JPEG and WebP files inside the Worker would pull large third-party decoders into the TinyGo WebAssembly binary, threatening the size budget, and would expose the isolate to memory or CPU exhaustion and parser vulnerabilities. Parsing container framing by hand to spot animation or malformed files is the same risk in miniature, and a second, weaker parser that can disagree with the real one. The Images service already refuses what it cannot decode, reports the true format and dimensions, flattens animation to a still, and only ever produces a fresh encoding, so nothing of the original file survives into what is served except what the service keeps by default: copyright and content-credential metadata, never location or other personal EXIF. The Worker does not read what the service produced; it bounds only its size, and serves it under the headers of an inert image.

## Pre-generated variants and capability URLs

Upload stores two square WebP variants—a small thumbnail and a standard avatar size—and returns a canonical public URL carrying an unguessable random token.

Pre-generating two fixed sizes avoids on-demand transform latency and prevents arbitrary resize parameters from turning the public endpoint into an amplification vector. The small one is made from the already cropped large one, so the upload crosses into the image service as few times as possible. Serving the canonical size everywhere while documenting the thumbnail variant keeps OIDC claims, directory responses, and account views consistent without multiplying URL fields. Because the token is unguessable and every upload gets a fresh one, the public endpoint needs no authentication cookie or bearer token, can be embedded directly by relying parties across origins, and carries immutable cache headers alongside strict content-type and sandbox headers.

## Best-effort object cleanup

When a picture is deleted from the library the row goes first and its storage objects after; if recording an upload fails, the objects just stored are deleted right away.

D1 and R2 have no cross-service transaction. Deleting objects before the database write would break live URLs if the write rolled back, while failing a committed write because an R2 delete failed would leave the client confused about state that already changed. Logging failed deletes as background operational errors keeps the database authoritative and guarantees a client-visible write never leaves dangling state.
