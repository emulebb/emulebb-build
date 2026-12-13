#!/bin/sh
set -eu
umask 077

profile=$1
bootstrap="$profile/emulebb-rust-settings.toml"
if [ -e "$bootstrap" ] || [ -L "$bootstrap" ]; then
    [ -f "$bootstrap" ] && [ ! -L "$bootstrap" ] && [ "$(stat -c %a "$bootstrap")" = 600 ]
    exit
fi

secret=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
[ "${#secret}" -eq 64 ]
staging=$(mktemp "$profile/.bootstrap.XXXXXX")
trap 'rm -f -- "$staging"' EXIT
chmod 600 -- "$staging"
printf '[rest]\nbind_addr = "127.0.0.1:20017"\napi_key = "%s"\n' "$secret" >"$staging"
# The link publishes complete bytes without replacing an existing bootstrap.
ln -- "$staging" "$bootstrap"
