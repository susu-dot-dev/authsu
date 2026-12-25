#!/usr/bin/env bash
# Reads and writes the deployment secrets and vars. See docs/runbook.md. Run
# through `make config-*`.
#
#   config.sh get                      show every value and where it is stored
#   config.sh set-vars API UI          write API_ORIGIN and UI_ORIGIN into wrangler.jsonc
#   config.sh set-secret               generate AUTH_HMAC_SECRET and upload it
#   config.sh set-secret --stdin       upload the secret read from stdin instead
#   config.sh set-secret --local       write it to .dev.vars instead of Cloudflare
#   config.sh set-signing-key          generate OAUTH_SIGNING_KEY (an RSA 2048 private
#                                      key) and upload it
#   config.sh set-signing-key --local  write it to .dev.vars instead of Cloudflare
#   config.sh set-first-run-secret     generate FIRST_RUN_SECRET (a complete invitation
#                                      token), upload it and print it once
#   config.sh set-first-run-secret --local
#                                      write it to .dev.vars instead of Cloudflare
#   config.sh set-app-client-secret    generate APP_CLIENT_SECRET (the secret app.susu.dev
#                                      authenticates its token exchange and introspection
#                                      with) and upload it
#   config.sh set-app-client-secret --local
#                                      write it to .dev.vars instead of Cloudflare
#   config.sh setup-local              create .dev.vars with AUTH_HMAC_SECRET,
#                                      OAUTH_SIGNING_KEY, FIRST_RUN_SECRET,
#                                      APP_CLIENT_SECRET and default
#                                      SYNC_WEBHOOK_URL, unless it already exists
#
# A secret is never put on a command line (where `ps` shows it) or written to
# disk unless --local says so. OAUTH_SIGNING_KEY is base64url (no padding) PKCS#8
# DER on one line.
#
# Env:
#   WRANGLER_CONFIG  config file holding the vars (default wrangler.jsonc)
#   DEV_VARS         file --local writes to (default .dev.vars)
#   WRANGLER         command that runs wrangler (default "npx wrangler")
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG="${WRANGLER_CONFIG:-wrangler.jsonc}"
DEV_VARS="${DEV_VARS:-.dev.vars}"
WRANGLER="${WRANGLER:-npx wrangler}"

SECRET=AUTH_HMAC_SECRET
SIGNING_KEY=OAUTH_SIGNING_KEY
FIRST_RUN=FIRST_RUN_SECRET
APP_CLIENT=APP_CLIENT_SECRET
SYNC_WEBHOOK=SYNC_WEBHOOK_URL
DEFAULT_SYNC_WEBHOOK_URL=http://localhost:9894/dev/authsu-sync
VARS=(API_ORIGIN UI_ORIGIN)

# Must match registration.MinSecretLen.
MIN_SECRET_LEN=32
SECRET_BYTES=32

SIGNING_KEY_BITS=2048
# A 2048-bit PKCS#8 key is 1624 base64url characters; shorter is not a key.
MIN_SIGNING_KEY_LEN=1000

TMP_FILE=
trap '[ -z "$TMP_FILE" ] || rm -f "$TMP_FILE"' EXIT

die() { echo "config: $*" >&2; exit 1; }

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
  exit "${1:-2}"
}

# Vars are single-line entries in JSONC, so a line match avoids a JSONC parser.
var_get() {
  local name=$1
  sed -n -E "s/^[[:space:]]*\"$name\":[[:space:]]*\"(.*)\",?[[:space:]]*\$/\1/p" "$CONFIG" | head -n1
}

json_escape() {
  local s=$1
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  printf '%s' "$s"
}

sed_escape() {
  local s=$1
  s=${s//\\/\\\\}
  s=${s//&/\\&}
  s=${s//|/\\|}
  printf '%s' "$s"
}

var_set() {
  local name=$1 value=$2 escaped tmp
  [ -n "$(var_get "$name")" ] || [ -n "$(grep -E "^[[:space:]]*\"$name\":" "$CONFIG" || true)" ] ||
    die "no \"$name\" entry in $CONFIG; add it under \"vars\" first"
  escaped="$(sed_escape "$(json_escape "$value")")"
  tmp="$(mktemp "$CONFIG.XXXXXX")"
  sed -E "s|^([[:space:]]*\"$name\":[[:space:]]*\")(.*)(\",?[[:space:]]*)\$|\\1$escaped\\3|" "$CONFIG" >"$tmp"
  cat "$tmp" >"$CONFIG" # keep the file's mode and inode
  rm -f "$tmp"
}

# Must agree with deploy.ParseOrigin.
validate_origin() {
  local name=$1 value=$2
  case $value in
    https://*) ;;
    http://localhost | http://localhost:*) ;;
    *) die "$name must be an https:// origin (http only for localhost): $value" ;;
  esac
  case ${value#*://} in
    */* | *\?* | *#* | *@*) die "$name must be an origin only, with no path, query, fragment or user info: $value" ;;
  esac
  case $value in
    *[[:space:]]*) die "$name must not contain whitespace: $value" ;;
    *[A-Z]*) die "$name must be lower case, as a browser sends it: $value" ;;
  esac
  local authority=${value#*://}
  if [[ $authority == *:* ]]; then
    case ${authority#*:} in
      '' | *[!0-9]*) die "$name has an invalid port: $value" ;;
    esac
  fi
}

# The relying party ID the Worker derives from UI_ORIGIN.
host_of() {
  local h=${1#*://}
  printf '%s' "${h%%:*}"
}

SECRET_LIST=

# Returns 0 when set, 1 when not, 2 when wrangler could not list secrets.
secret_present() {
  local name=$1
  if [ -z "$SECRET_LIST" ]; then
    SECRET_LIST="$($WRANGLER secret list --format json 2>/dev/null)" || { SECRET_LIST=; return 2; }
  fi
  printf '%s' "$SECRET_LIST" | grep -q "\"name\": *\"$name\""
}

report_secret() {
  local name=$1 hint=$2
  if secret_present "$name"; then
    printf '  %-17s set\n' "$name"
  else
    case $? in
      1) printf '  %-17s NOT SET (%s)\n' "$name" "$hint" ;;
      *) printf '  %-17s unknown (wrangler could not list secrets: not logged in, or the Worker is not deployed yet)\n' "$name" ;;
    esac
  fi
}

cmd_get() {
  local name value

  echo "Vars (plaintext, in $CONFIG, deployed with the Worker):"
  for name in "${VARS[@]}"; do
    value="$(var_get "$name")"
    printf '  %-12s %s\n' "$name" "${value:-<unset>}"
  done

  echo
  echo "Secrets (encrypted, set on Cloudflare; their values can never be read back):"
  report_secret "$SECRET" "make config-set-secret"
  report_secret "$SIGNING_KEY" "make config-set-signing-key"
  report_secret "$FIRST_RUN" "make config-set-first-run-secret; only needed until the first admin registers"
  report_secret "$APP_CLIENT" "make config-set-app-client-secret; shared with app.susu.dev, which needs it to exchange and introspect tokens"

  echo
  if [ -f "$DEV_VARS" ]; then
    if grep -q -E "^$SECRET=.{$MIN_SECRET_LEN,}" "$DEV_VARS"; then
      echo "Local dev ($DEV_VARS): $SECRET set"
    else
      echo "Local dev ($DEV_VARS): $SECRET missing or shorter than $MIN_SECRET_LEN characters"
    fi
    if grep -q -E "^$SIGNING_KEY=.{$MIN_SIGNING_KEY_LEN,}" "$DEV_VARS"; then
      echo "Local dev ($DEV_VARS): $SIGNING_KEY set"
    else
      echo "Local dev ($DEV_VARS): $SIGNING_KEY missing (make config-set-signing-key ARGS=--local)"
    fi
    if grep -q -E "^$SYNC_WEBHOOK=.+" "$DEV_VARS"; then
      echo "Local dev ($DEV_VARS): $SYNC_WEBHOOK set (local dev queue relay enabled)"
    else
      echo "Local dev ($DEV_VARS): $SYNC_WEBHOOK not set (relay disabled; default: $DEFAULT_SYNC_WEBHOOK_URL)"
    fi
  else
    echo "Local dev ($DEV_VARS): not present (make config-set-secret ARGS=--local)"
  fi
}

cmd_set_vars() {
  [ $# -eq 2 ] || { echo "usage: config.sh set-vars API_ORIGIN UI_ORIGIN" >&2; exit 2; }
  local api=$1 ui=$2

  validate_origin API_ORIGIN "$api"
  validate_origin UI_ORIGIN "$ui"

  local current current_id id
  current="$(var_get UI_ORIGIN)"
  id="$(host_of "$ui")"
  if [ -n "$current" ]; then
    current_id="$(host_of "$current")"
    if [ "$current_id" != "$id" ] && [ "$current_id" != localhost ] && [ -z "${CONFIRM_RP_ID_CHANGE:-}" ]; then
      die "UI_ORIGIN's host is already '$current_id', which is the relying party ID. Changing it to '$id' invalidates every registered passkey. Re-run with CONFIRM_RP_ID_CHANGE=1 if that is intended."
    fi
  fi

  var_set API_ORIGIN "$api"
  var_set UI_ORIGIN "$ui"

  echo "Wrote API_ORIGIN and UI_ORIGIN to $CONFIG (relying party ID: $id)."
  echo "Vars ship with the code: they take effect on the next deploy (npx wrangler deploy)."
}

generate_secret() {
  command -v openssl >/dev/null || die "openssl is required to generate a secret (or use --stdin)"
  openssl rand -base64 "$SECRET_BYTES" | tr '+/' '-_' | tr -d '=\n'
}

cmd_set_secret() {
  local mode=generate target=remote arg value
  for arg in "$@"; do
    case $arg in
      --stdin) mode=stdin ;;
      --local) target=local ;;
      *) usage ;;
    esac
  done

  if [ "$mode" = stdin ]; then
    IFS= read -r value || [ -n "$value" ] || die "no secret on stdin"
  else
    value="$(generate_secret)"
  fi
  [ "${#value}" -ge "$MIN_SECRET_LEN" ] ||
    die "$SECRET must be at least $MIN_SECRET_LEN characters; registration refuses a shorter one"

  if [ "$target" = local ]; then
    set_local "$SECRET" "$value" CONFIRM_SECRET_ROTATE
    return
  fi

  if secret_present "$SECRET" && [ -z "${CONFIRM_SECRET_ROTATE:-}" ]; then
    die "$SECRET is already set. Replacing it invalidates every registration begun but not finished, and anything else signed with a key derived from it. Re-run with CONFIRM_SECRET_ROTATE=1 if that is intended."
  fi

  # Over stdin, so the value is never in argv.
  printf '%s\n' "$value" | $WRANGLER secret put "$SECRET"
  echo "$SECRET uploaded. Setting a secret deploys a new version of the Worker."
}

generate_signing_key() {
  command -v openssl >/dev/null || die "openssl is required to generate a signing key"
  # genpkey plus pkcs8 -topk8 -nocrypt yields PKCS#8 on both OpenSSL and LibreSSL.
  openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:$SIGNING_KEY_BITS" 2>/dev/null |
    openssl pkcs8 -topk8 -nocrypt -outform DER |
    openssl base64 -A | tr '+/' '-_' | tr -d '=\n'
}

cmd_set_signing_key() {
  local target=remote arg value
  for arg in "$@"; do
    case $arg in
      --local) target=local ;;
      *) usage ;;
    esac
  done

  value="$(generate_signing_key)"
  [ "${#value}" -ge "$MIN_SIGNING_KEY_LEN" ] || die "openssl did not produce a signing key"

  if [ "$target" = local ]; then
    set_local "$SIGNING_KEY" "$value" CONFIRM_SIGNING_KEY_ROTATE
    return
  fi

  if secret_present "$SIGNING_KEY" && [ -z "${CONFIRM_SIGNING_KEY_ROTATE:-}" ]; then
    die "$SIGNING_KEY is already set. Replacing it invalidates every ID token already issued, because the published key that verifies them is gone. Re-run with CONFIRM_SIGNING_KEY_ROTATE=1 if that is intended."
  fi

  # Over stdin, so the value is never in argv.
  printf '%s\n' "$value" | $WRANGLER secret put "$SIGNING_KEY"
  echo "$SIGNING_KEY uploaded. Setting a secret deploys a new version of the Worker."
}

# A complete invitation token (input.ParseInvitationToken).
generate_first_run_secret() {
  printf 'susu_inv_%s' "$(generate_secret)"
}

# Unlike the other secrets this is printed, once, after the upload succeeds.
cmd_set_first_run_secret() {
  local target=remote arg value
  for arg in "$@"; do
    case $arg in
      --local) target=local ;;
      *) usage ;;
    esac
  done

  value="$(generate_first_run_secret)"

  if [ "$target" = local ]; then
    set_local "$FIRST_RUN" "$value" CONFIRM_FIRST_RUN_ROTATE
    return
  fi

  if secret_present "$FIRST_RUN" && [ -z "${CONFIRM_FIRST_RUN_ROTATE:-}" ]; then
    die "$FIRST_RUN is already set. A value set after the first registration does nothing, and one set before it replaces the token you registered with. Re-run with CONFIRM_FIRST_RUN_ROTATE=1 if that is intended."
  fi

  # Over stdin, so the value is never in argv.
  printf '%s\n' "$value" | $WRANGLER secret put "$FIRST_RUN"
  echo "$FIRST_RUN uploaded. Setting a secret deploys a new version of the Worker."
  echo
  echo "Register the first admin with this invitation token. It is shown only now:"
  echo "  $value"
}

# Printed once, after the upload succeeds, so app.susu.dev can be given it.
cmd_set_app_client_secret() {
  local target=remote arg value
  for arg in "$@"; do
    case $arg in
      --local) target=local ;;
      *) usage ;;
    esac
  done

  value="$(generate_secret)"

  if [ "$target" = local ]; then
    set_local "$APP_CLIENT" "$value" CONFIRM_APP_CLIENT_ROTATE
    return
  fi

  if secret_present "$APP_CLIENT" && [ -z "${CONFIRM_APP_CLIENT_ROTATE:-}" ]; then
    die "$APP_CLIENT is already set. Replacing it stops app.susu.dev exchanging and introspecting tokens until it is given the new value. Re-run with CONFIRM_APP_CLIENT_ROTATE=1 if that is intended."
  fi

  # Over stdin, so the value is never in argv.
  printf '%s\n' "$value" | $WRANGLER secret put "$APP_CLIENT"
  echo "$APP_CLIENT uploaded. Setting a secret deploys a new version of the Worker."
  echo
  echo "Give app.susu.dev the same value. It is shown only now:"
  echo "  $value"
}

# An existing NAME is replaced only when the variable CONFIRM_VAR is set.
set_local() {
  local name=$1 value=$2 confirm=$3
  if [ -f "$DEV_VARS" ] && grep -q -E "^$name=" "$DEV_VARS" && [ -z "${!confirm:-}" ]; then
    die "$name is already in $DEV_VARS. Re-run with $confirm=1 to replace it."
  fi
  umask 077
  touch "$DEV_VARS"
  TMP_FILE="$(mktemp "$DEV_VARS.XXXXXX")"
  { grep -v -E "^$name=" "$DEV_VARS" || true; printf '%s=%s\n' "$name" "$value"; } >"$TMP_FILE"
  cat "$TMP_FILE" >"$DEV_VARS"
  rm -f "$TMP_FILE"
  TMP_FILE=
  echo "$name written to $DEV_VARS (git-ignored)."
}

cmd_setup_local() {
  if [ -f "$DEV_VARS" ]; then
    echo "$DEV_VARS already exists; leaving it alone (delete it to regenerate)."
    grep -q -E "^$SIGNING_KEY=" "$DEV_VARS" ||
      echo "It has no $SIGNING_KEY, which the Worker needs: make config-set-signing-key ARGS=--local"
    grep -q -E "^$APP_CLIENT=" "$DEV_VARS" ||
      echo "It has no $APP_CLIENT, which the token exchange and introspection need: make config-set-app-client-secret ARGS=--local"
    if ! grep -q -E "^#?[[:space:]]*$SYNC_WEBHOOK=" "$DEV_VARS"; then
      [ -z "$(tail -c1 "$DEV_VARS")" ] || printf '\n' >>"$DEV_VARS"
      printf '%s=%s\n' "$SYNC_WEBHOOK" "$DEFAULT_SYNC_WEBHOOK_URL" >>"$DEV_VARS"
      echo "Added default $SYNC_WEBHOOK to $DEV_VARS."
    fi
    return
  fi

  local hmac first key app
  hmac="$(generate_secret)"
  first="$(generate_first_run_secret)"
  app="$(generate_secret)"
  key="$(generate_signing_key)"
  [ "${#key}" -ge "$MIN_SIGNING_KEY_LEN" ] || die "openssl did not produce a signing key"

  umask 077
  printf '%s=%s\n%s=%s\n%s=%s\n%s=%s\n%s=%s\n' \
    "$SECRET" "$hmac" "$SIGNING_KEY" "$key" FIRST_RUN_SECRET "$first" \
    "$APP_CLIENT" "$app" "$SYNC_WEBHOOK" "$DEFAULT_SYNC_WEBHOOK_URL" >"$DEV_VARS"
  echo "$DEV_VARS created (git-ignored) with $SECRET, $SIGNING_KEY, FIRST_RUN_SECRET, $APP_CLIENT and default $SYNC_WEBHOOK."
}

main() {
  local cmd=${1:-}
  [ $# -gt 0 ] && shift
  case $cmd in
    get) cmd_get "$@" ;;
    set-vars) cmd_set_vars "$@" ;;
    set-secret) cmd_set_secret "$@" ;;
    set-signing-key) cmd_set_signing_key "$@" ;;
    set-first-run-secret) cmd_set_first_run_secret "$@" ;;
    set-app-client-secret) cmd_set_app_client_secret "$@" ;;
    setup-local) cmd_setup_local ;;
    -h | --help | help) usage 0 ;;
    *) usage ;;
  esac
}

main "$@"
