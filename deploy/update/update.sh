#!/bin/sh
# Brings an installation of PilotTree to the newest release — checked
# against the release key the installation already holds — and says what
# it found, for the console to show (Admin → Health).
#
# In the installation's directory, as whoever runs `docker compose` there:
#
#   sh update/update.sh check          ask which release is the newest; changes nothing
#   sh update/update.sh now            fetch the newest release, check it, start it
#   sudo sh update/update.sh enable    let the console ask for either (a systemd unit that watches update/ask)
#   sudo sh update/update.sh disable   take that away again
#   sh update/update.sh asked          what that unit runs: whatever the console asked for
#
# What is checked: the newest release's list of files (SHA256SUMS) against
# the signature beside it, with the key in update/release-key.pem — which
# came with the release this installation was made from, and was checked
# with it. Then the files against the list. A release that is not newer
# than this one is never installed, whoever signed it.
#
# What the console can ask for is one of two words. Which release, and
# where from, it cannot say: that is in update/release.env, on this host.
#
# `check` and `now` are the only times PilotTree asks anything of anyone
# outside: they fetch from where releases are published. Nothing does so
# by itself.
set -eu

usage() { sed -n '2,/^set -eu$/p' "$0" | sed '$d; s/^# \{0,1\}//'; }
die() { echo "update: $1" >&2; exit 1; }

# What the console is told: a word and its value on a line, the file
# written whole or not at all.
say() {
    {
        echo "installed $installed"
        [ -z "$newest" ] || echo "newest $newest"
        [ -z "$newer" ] || echo "newer $newer"
        [ -z "$checked" ] || echo "checked $checked"
        [ -z "$before" ] || echo "before $before"
        echo "watched $watched"
        echo "state $1"
        echo "changed $(date +%s)"
        [ -z "${2:-}" ] || echo "error $2"
        [ -z "${3:-}" ] || echo "detail $(printf '%s' "$3" | tr -c 'A-Za-z0-9 .,:;()/_=+@-' ' ' | cut -c1-300)"
    } > "$says/status.new"
    mv "$says/status.new" "$says/status"
}
# It did not work: the console is told why, and so is whoever ran this.
stop() {
    say failed "$1" "${2:-}"
    die "$1${2:+: $2}"
}
# What was said the last time.
known() {
    [ -r "$says/status" ] || return 0
    while read -r word value; do
        case "$word" in
            newest) newest=$value ;;
            newer) newer=$value ;;
            checked) checked=$value ;;
            before) before=$value ;;
            watched) watched=$value ;;
        esac
    done < "$says/status"
}

# A release's version, and nothing else: one line of it.
is_version() {
    case "$1" in ''|*[!0-9A-Za-z.-]*) return 1 ;; esac
    echo "$1" | grep -Eq '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z.]{1,40})?$'
}
# Whether release $1 is newer than release $2. One with a suffix
# (1.0.0-rc.1) comes before the same without; two that differ only in
# their suffixes are not put in an order.
newer_than() {
    one=$1 other=$2
    old=$IFS; IFS=.
    # shellcheck disable=SC2086
    set -- ${one%%-*} ${other%%-*}
    IFS=$old
    for pair in "$1 $4" "$2 $5" "$3 $6"; do
        [ "${pair% *}" -le "${pair#* }" ] || return 0
        [ "${pair% *}" -ge "${pair#* }" ] || return 1
    done
    case "$one" in *-*) return 1 ;; esac
    case "$other" in *-*) return 0 ;; esac
    return 1
}

fetch() {
    case "$1" in
        https://*)
            if command -v curl >/dev/null; then curl -fsSL --proto '=https' --max-time 900 -o "$work/$2" "$1/$2"
            elif command -v wget >/dev/null; then wget -q -T 900 -O "$work/$2" "$1/$2"
            else return 1; fi ;;
        /*) cp "$1/$2" "$work/$2" ;;
        *) return 1 ;;
    esac 2>/dev/null
}
signed() {
    openssl base64 -d -A -in "$work/SHA256SUMS.sig" -out "$work/SHA256SUMS.sig.bin" 2>/dev/null \
        && openssl pkeyutl -verify -pubin -inkey update/release-key.pem -rawin \
            -in "$work/SHA256SUMS" -sigfile "$work/SHA256SUMS.sig.bin" >/dev/null 2>&1
}

# Asks which release is the newest: its signed list of files names it.
look() {
    again=
    while :; do
        fetch "$newest_at" SHA256SUMS && fetch "$newest_at" SHA256SUMS.sig \
            || stop fetch "the newest release's list of files could not be fetched from $newest_at"
        if signed; then break; fi
        # A release published between the two: once more, then it is what it looks like.
        [ -z "$again" ] || stop signature "the newest release's list of files is not signed with this installation's release key"
        again=yes
    done
    found=$(sed -n 's/^[0-9a-f]\{64\}  pilottree-\(.*\)\.tar\.gz$/\1/p' "$work/SHA256SUMS")
    is_version "$found" || stop list "the signed list does not name one release's files"
    newest=$found
    checked=$(date +%s)
    if newer_than "$newest" "$installed"; then newer=yes; else newer=no; fi
}

check() {
    say checking
    look
    say idle
    if [ "$newer" = yes ]; then echo "PilotTree $newest is out; this is $installed. To install it: sh update/update.sh now"
    else echo "PilotTree $installed is the newest release."; fi
}

now() {
    docker compose version >/dev/null 2>&1 || stop docker "docker compose does not answer for $(id -un)"
    say checking
    look
    if [ "$newer" != yes ]; then
        say idle
        echo "PilotTree $installed is the newest release."
        return 0
    fi
    bundle=pilottree-$newest.tar.gz
    say fetching
    fetch "$releases_at/v$newest" "$bundle" || stop fetch "$bundle could not be fetched from $releases_at/v$newest"
    listed=$(sed -n "s/^\([0-9a-f]\{64\}\)  $bundle\$/\1/p" "$work/SHA256SUMS")
    [ -n "$listed" ] && [ "$(sum "$work/$bundle")" = "$listed" ] || stop bundle "$bundle is not the file the signed list names"
    mkdir "$work/new"
    tar -xzf "$work/$bundle" -C "$work/new" --strip-components 1 --no-same-owner 2>/dev/null || stop bundle "$bundle could not be unpacked"
    [ "$(cat "$work/new/VERSION" 2>/dev/null)" = "$newest" ] && [ -s "$work/new/compose.yml" ] \
        || stop bundle "$bundle does not hold the files of PilotTree $newest"

    # The images the release names by their digests, before anything here
    # is touched: what cannot be fetched changes nothing.
    say pulling
    images=$(docker compose --project-directory "$here" -f "$work/new/compose.yml" config --images 2>"$work/log" | grep '@sha256:') \
        || stop pull "the new release's compose.yml is not read: $(tail -n 1 "$work/log")"
    for image in $images; do
        docker pull --quiet "$image" >"$work/log" 2>&1 || stop pull "$image: $(tail -n 1 "$work/log")"
    done

    # What is about to be replaced, kept until the new one is up.
    (cd "$work/new" && find . -type f) | sed 's|^\./||' | while read -r file; do
        [ ! -f "$file" ] || echo "$file"
    done > "$work/had"
    tar -cf "$work/before.tar" -T "$work/had"

    say starting
    tar -xzf "$work/$bundle" --strip-components 1 --no-same-owner
    sh init.sh >/dev/null
    if docker compose up -d --wait --wait-timeout 300 >"$work/log" 2>&1; then
        before=$installed installed=$newest newer=no
        say idle
        echo "PilotTree is now $installed (it was $before). Its agents are updated from Admin → Agents."
        return 0
    fi
    said=$(tail -n 1 "$work/log")
    # It did not come up. The files of the one before are put back and it
    # is started again: where the new one had already changed the
    # database, the one before refuses it, and INSTALL.md says how the
    # backup made before that change is restored.
    tar -xf "$work/before.tar"
    if docker compose up -d --wait --wait-timeout 300 >"$work/log" 2>&1; then
        stop start "PilotTree $newest did not come up ($said); $installed was put back and runs"
    fi
    stop start-and-back "PilotTree $newest did not come up ($said), and $installed did not come back: docker compose logs server"
}

# Does what the console asked for. A request is a file's name; what is in
# the file is not read, and anything else found there is removed.
asked() {
    watched=yes
    what=
    [ ! -e "$asks/update" ] || what=now
    [ -n "$what" ] || [ ! -e "$asks/check" ] || what=check
    find "$asks" -mindepth 1 -delete
    case "$what" in
        now) now ;;
        check)
            # Asked again within the minute: what was found then still stands.
            if [ -n "$checked" ] && [ "$(($(date +%s) - checked))" -lt 60 ]; then say idle; else check >/dev/null; fi ;;
        *) say idle ;;
    esac
}

unit=pilottree-update
enable() {
    [ "$(id -u)" = 0 ] || die "enable writes two systemd units: run it with sudo"
    [ -d /run/systemd/system ] && command -v systemctl >/dev/null \
        || die "there is no systemd here: run 'sh update/update.sh asked' from cron every minute instead"
    [ -s VERSION ] || die "this is not an installation made from a release"
    case "$here" in *[!A-Za-z0-9/._-]*) die "$here: a unit cannot name a directory with such characters in it" ;; esac
    if [ -e "/etc/systemd/system/$unit.service" ] && ! grep -qx "WorkingDirectory=$here" "/etc/systemd/system/$unit.service"; then
        die "$unit already watches another installation: $(sed -n 's/^WorkingDirectory=//p' "/etc/systemd/system/$unit.service")"
    fi
    owner=$(stat -c %U .)
    mkdir -p "$asks" "$says"
    chown "$owner" update "$asks" "$says"
    chmod 700 update && chmod 777 "$asks" && chmod 755 "$says"
    cat > "/etc/systemd/system/$unit.path" <<UNIT
[Unit]
Description=PilotTree: the console asked for a check or an update ($here)

[Path]
PathExistsGlob=$here/$asks/*

[Install]
WantedBy=paths.target
UNIT
    cat > "/etc/systemd/system/$unit.service" <<UNIT
[Unit]
Description=PilotTree: look for a newer release, or install it ($here)

[Service]
Type=oneshot
User=$owner
WorkingDirectory=$here
ExecStart=/bin/sh $here/update/update.sh asked
TimeoutStartSec=3600
UNIT
    systemctl daemon-reload
    systemctl enable --quiet --now "$unit.path"
    # Says that it is watched, as the one who will be asked.
    systemctl start "$unit.service"
    echo "The console can now ask this host to look for a newer release and to install it (Admin → Health)."
    echo "It runs as $owner: sh $here/update/update.sh asked"
}
disable() {
    [ "$(id -u)" = 0 ] || die "disable removes two systemd units: run it with sudo"
    systemctl disable --quiet --now "$unit.path" 2>/dev/null || true
    rm -f "/etc/systemd/system/$unit.path" "/etc/systemd/system/$unit.service"
    systemctl daemon-reload
    if [ -w "$says/status" ]; then
        sed -i 's/^watched .*/watched no/' "$says/status"
    fi
    echo "The console can no longer ask this host for anything. By hand: sh update/update.sh now"
}

main() {
    cd "$(dirname "$0")/.."
    here=$(pwd)
    says=update/says asks=update/ask
    installed='' newest='' newer='' checked='' before='' watched=no
    case "${1:-}" in
        check|now|asked) ;;
        enable|disable) "$1"; return 0 ;;
        *) usage; return 2 ;;
    esac
    [ -d "$says" ] && [ -w "$says" ] || die "$here/$says is not a directory $(id -un) can write to: run sh init.sh"
    known
    installed=$(cat VERSION 2>/dev/null || true)
    is_version "$installed" || { installed=''; stop not-a-release "this is not an installation made from a release"; }
    releases_at=$(sed -n 's/^PILOTTREE_RELEASE_URL=//p' update/release.env 2>/dev/null | head -n 1)
    newest_at=$(sed -n 's/^PILOTTREE_RELEASE_NEWEST=//p' update/release.env 2>/dev/null | head -n 1)
    [ -n "$releases_at" ] && [ -n "$newest_at" ] && [ -s update/release-key.pem ] \
        || stop not-a-release "update/release.env and update/release-key.pem do not say where releases are published and who signs them"
    command -v openssl >/dev/null && command -v tar >/dev/null || stop tools "openssl and tar are needed"
    case "$(openssl version 2>/dev/null)" in
        "OpenSSL 3."*|"OpenSSL 4."*) ;;
        *) stop tools "this openssl cannot check the signature: OpenSSL 3.0 or later is needed" ;;
    esac
    if command -v sha256sum >/dev/null; then sum() { sha256sum "$1" | cut -d' ' -f1; }
    elif command -v shasum >/dev/null; then sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
    else stop tools "sha256sum (or shasum) is needed"; fi
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    "$1"
}

# (One line: this file is replaced by the release it installs.)
main "$@"; exit
