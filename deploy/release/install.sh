#!/bin/sh
# Fetches a release of PilotTree, checks that it is the one that was signed,
# and unpacks the files it is installed from. It starts nothing.
#
#   sh install.sh                 into ./pilottree
#   sh install.sh --dir DIR       somewhere else
#   sh install.sh --from WHERE    from a directory, or another address, that holds the release's files
#
# Run again in the same place for a newer release: what is yours there —
# secrets/ and .env — is left as it is.
#
# What is checked: the list of the release's files (SHA256SUMS) against the
# signature beside it, with the key written below; then what is unpacked
# against that list. The files name PilotTree's images by their digests, so
# Docker checks those.
#
# What is NOT checked is this script: whoever could replace a release's
# files could replace it, key and all. The key is also in the repository
# (deploy/release/release-key.pem): compare it with the one below before
# trusting this copy.
set -eu

version=@VERSION@
from=@RELEASE_URL@/v@VERSION@
dir=pilottree
while [ $# -gt 0 ]; do
    case "$1" in
        --dir) dir=$2; shift 2 ;;
        --from) from=$2; shift 2 ;;
        *) sed -n '2,/^set -eu$/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2 ;;
    esac
done
fail() { echo "install: $1" >&2; exit 1; }
case "$version" in @*) fail "this copy of the script is not from a release: take install.sh from a release's files" ;; esac

command -v openssl >/dev/null || fail "openssl is needed to check the signature"
command -v tar >/dev/null || fail "tar is needed"
if command -v sha256sum >/dev/null; then sum() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null; then sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
else fail "sha256sum (or shasum) is needed"; fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() {
    case "$from" in
        http://*|https://*)
            if command -v curl >/dev/null; then curl -fsSL -o "$work/$1" "$from/$1"
            elif command -v wget >/dev/null; then wget -q -O "$work/$1" "$from/$1"
            else fail "curl (or wget) is needed"; fi ;;
        *) cp "$from/$1" "$work/$1" ;;
    esac || fail "cannot fetch $1 from $from"
}

cat > "$work/release-key.pem" <<'KEY'
@RELEASE_KEY_PEM@
KEY

bundle=pilottree-$version.tar.gz
fetch SHA256SUMS
fetch SHA256SUMS.sig
# The signature is base64 on a line; openssl wants the bytes.
openssl base64 -d -A -in "$work/SHA256SUMS.sig" -out "$work/SHA256SUMS.sig.bin" 2>/dev/null \
    || fail "SHA256SUMS.sig is not a signature"
if ! openssl pkeyutl -verify -pubin -inkey "$work/release-key.pem" -rawin \
        -in "$work/SHA256SUMS" -sigfile "$work/SHA256SUMS.sig.bin" >/dev/null 2>&1; then
    # An openssl from before 3.0 cannot check this kind of signature at all.
    case "$(openssl version 2>/dev/null)" in
        "OpenSSL 3."*|"OpenSSL 4."*) fail "THE SIGNATURE DOES NOT MATCH: these are not the files of PilotTree $version. Nothing was unpacked." ;;
        *) fail "this openssl ($(openssl version 2>/dev/null)) cannot check the signature: OpenSSL 3.0 or later is needed. Nothing was unpacked." ;;
    esac
fi
fetch "$bundle"
listed=$(sed -n "s/^\([0-9a-f]\{64\}\)  $bundle\$/\1/p" "$work/SHA256SUMS")
[ -n "$listed" ] || fail "the signed list does not name $bundle"
[ "$(sum "$work/$bundle")" = "$listed" ] || fail "$bundle is not the file the signed list names. Nothing was unpacked."
echo "PilotTree $version: the signature and the checksum match."

mkdir -p "$dir"
tar -xzf "$work/$bundle" -C "$dir" --strip-components 1 --no-same-owner
cd "$dir"
sh init.sh
if [ ! -e .env ]; then
    cp .env.example .env
    made_env=yes
fi
echo
echo "The files are in $(pwd)."
if [ -n "${made_env:-}" ]; then
    echo "Next: set PILOTTREE_PUBLIC_URL in $(pwd)/.env to the address people will open, then"
else
    echo "Next:"
fi
echo "    cd $(pwd) && docker compose up -d"
echo "README.md there says the rest; to look around first: docker compose -f demo/compose.yml up"
