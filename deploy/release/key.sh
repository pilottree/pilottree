#!/bin/sh
# Makes the release key, once: the key itself in the file named — which
# must not be in the repository — and its public half in
# deploy/release/release-key.pub and release-key.pem, which are.
# docs/RELEASING.md says what the key is and where to keep it.
#
#   sh deploy/release/key.sh /somewhere/else/pilottree-release.key
set -eu
[ $# -eq 1 ] || { sed -n '2,/^set -eu$/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2; }
key=$1
cd "$(dirname "$0")/../.."
fail() { echo "release key: $1" >&2; exit 1; }
[ ! -e "$key" ] || fail "$key is there already: a key is never written over"
[ ! -e deploy/release/release-key.pub ] || fail "deploy/release/release-key.pub is there already: this project has a release key"
dir=$(cd "$(dirname "$key")" && pwd -P) || fail "the directory of $key is not there"
case "$dir/" in "$(pwd -P)/"*) fail "$key is inside the repository: keep the key somewhere else" ;; esac

tool=pilottree-release-tool:key
docker buildx build -f deploy/Dockerfile --target release-tool --load -t "$tool" . >/dev/null
# The tool is given one new directory that holds nothing else, not the
# place the key is to be kept with whatever else is there.
umask 077
made=$(mktemp -d "$dir/.release-key.XXXXXX")
trap 'rm -rf "$made"' EXIT
tool() { docker run --rm --network none --user "$(id -u):$(id -g)" -v "$made:/keys" "$tool" "$@"; }
tool keygen /keys/key | sed "s|/keys/key|$key|"
public=$(tool public /keys/key)
mv "$made/key" "$key"
umask 022
echo "$public" > deploy/release/release-key.pub
tool pem "$public" > deploy/release/release-key.pem
docker image rm "$tool" >/dev/null 2>&1 || true
echo
echo "deploy/release/release-key.pub and release-key.pem are written: commit them."
