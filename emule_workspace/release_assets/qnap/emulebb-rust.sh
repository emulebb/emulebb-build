#!/bin/sh
set -eu
umask 077

package_dir=$(dirname "$(readlink -f "$0")")
daemon="$package_dir/emulebb-rust"
state=/etc/config/emulebb-rust
selection="$state/profile"
runtime=/var/run/emulebb-rust
pidfile="$runtime/daemon.pid"

fail() { printf '%s\n' "$1" >&2; exit 1; }

private_root_directory() {
    [ -e "$1" ] || mkdir -m 700 -- "$1"
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%a' "$1")" = '0:700' ]
}

validate_selection() {
    case "$account" in
        ''|*[!A-Za-z0-9_.-]*|-*) fail "Choose an existing non-root service account." ;;
    esac
    uid=$(id -u "$account") || fail "The selected service account does not exist."
    gid=$(id -g "$account") || fail "The selected service group does not exist."
    [ "$uid" -ne 0 ] && [ "$gid" -ne 0 ] || fail "Choose an existing non-root service account and group."
    case "$profile" in
        /*) ;;
        *) fail "Choose an absolute directory on a QTS data volume." ;;
    esac
    lines=$(printf '%s\n' "$profile" | wc -l)
    [ "$lines" -eq 1 ] || fail "The directory must be a single path."
    profile=$(readlink -f "$profile") || fail "The selected directory is unavailable."
    case "$profile/" in
        */.qpkg/*) fail "Keep the profile outside package-managed storage." ;;
        /share/*/*/) ;;
        *) fail "Choose an existing directory on a QTS data volume." ;;
    esac
    [ -d "$profile" ] && [ "$(stat -c '%u:%a' "$profile")" = "$uid:700" ] ||
        fail "The data directory must be owned by the service account with mode 0700."
}

owned_pid() {
    [ -f "$pidfile" ] || return 1
    IFS= read -r pid <"$pidfile" || return 1
    case "$pid" in
        ''|0|1|*[!0-9]*) return 1 ;;
    esac
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$daemon" ]
}

[ "$(id -u)" -eq 0 ] || fail "Use the QTS administrator shell for package setup."
private_root_directory "$runtime" || fail "The package runtime directory is not private."
command -v flock >/dev/null || fail "The QTS flock command is required."
exec 9>"$runtime/control.lock"
flock -x 9

case "${1:-}" in
    configure-data)
        [ "$#" -eq 3 ] || fail "Usage: emulebb-rust.sh configure-data PRIVATE_DIRECTORY SERVICE_ACCOUNT"
        if owned_pid; then fail "Stop eMuleBB Rust in App Center before changing its data folder."; fi
        profile=$2
        account=$3
        validate_selection
        private_root_directory "$state" || fail "The package configuration directory is not private."
        staging=$(mktemp "$state/.profile.XXXXXX")
        trap 'rm -f -- "$staging"' EXIT
        printf '%s\n%s\n' "$account" "$profile" >"$staging"
        mv -f -- "$staging" "$selection"
        ;;
    start)
        if owned_pid; then exit 0; fi
        [ -f "$selection" ] && [ ! -L "$selection" ] &&
            [ "$(stat -c '%u:%a' "$selection")" = '0:600' ] ||
            fail "Select the private data directory and non-root service account before Start."
        {
            IFS= read -r account && IFS= read -r profile
        } <"$selection" || fail "The persistent data selection is incomplete."
        validate_selection
        command -v start-stop-daemon >/dev/null || fail "The QTS start-stop-daemon command is required."
        su -s /bin/sh -c 'exec "$0" "$1"' "$account" "$package_dir/profile-bootstrap.sh" "$profile" 9>&- ||
            fail "Unable to prepare the private REST bootstrap settings."
        rm -f -- "$pidfile"
        start-stop-daemon --start --background --make-pidfile --pidfile "$pidfile" \
            --exec "$daemon" --chuid "$uid:$gid" -- --profile "$profile" \
            </dev/null >>"$runtime/daemon.log" 2>&1 9>&- ||
            fail "Unable to start eMuleBB Rust."
        for attempt in 1 2 3 4 5; do
            sleep 1
            if owned_pid; then exit 0; fi
        done
        fail "eMuleBB Rust did not remain running. Review the private daemon log."
        ;;
    stop)
        if owned_pid; then
            start-stop-daemon --stop --pidfile "$pidfile" --exec "$daemon" --signal TERM ||
                fail "Unable to request a graceful stop."
            attempt=0
            while owned_pid; do
                [ "$attempt" -lt 30 ] || fail "eMuleBB Rust is still stopping."
                sleep 1
                attempt=$((attempt + 1))
            done
        fi
        rm -f -- "$pidfile"
        ;;
    status)
        owned_pid
        ;;
    remove)
        # QDK calls remove after stop and before its separately checked removal body.
        if owned_pid; then fail "Stop eMuleBB Rust before removing its package."; fi
        ;;
    *)
        fail "Select an App Center lifecycle action or configure the private data directory."
        ;;
esac
