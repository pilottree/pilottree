#!/bin/sh
# Makes a release: the images for x86_64 and arm64, pushed; the agent
# programs; the files to install from, with every image named by its
# digest; the list of what it is all made of; and a signature over the
# list of files. docs/RELEASING.md says when and by whom.
#
#   sh deploy/release/build.sh --version 0.1.0 --key /path/to/release.key
#
#   --version V        the release's version; the commit must carry the tag vV
#   --key FILE         the release key (make release-key), never in the repository
#   --public KEY       its public half; read from deploy/release/release-key.pub if not given
#   --registry R       where the images go (deploy/release/project.env)
#   --url U            where the release's files will be fetched from (the same)
#   --newest U         where the newest release's files will be fetched from (the same)
#   --platforms P      linux/amd64,linux/arm64
#   --out DIR          where the release's files are written: dist
#   --untagged         for trying this out: any commit, any state of the files —
#                      with a key made for the trial and a registry named for
#                      it, never the project's own
#
# Needs Docker with buildx, and to be signed in to the registry. Nothing
# else is installed: what signs and lists runs in a container.
set -eu
cd "$(dirname "$0")/../.."
. deploy/release/project.env

version= key= public= platforms=linux/amd64,linux/arm64 out=dist untagged=
registry=$PILOTTREE_REGISTRY url=$PILOTTREE_RELEASE_URL newest=$PILOTTREE_RELEASE_NEWEST named_registry=
while [ $# -gt 0 ]; do
    case "$1" in
        --version) version=$2; shift 2 ;;
        --key) key=$2; shift 2 ;;
        --public) public=$2; shift 2 ;;
        --registry) registry=$2; named_registry=yes; shift 2 ;;
        --url) url=$2; shift 2 ;;
        --newest) newest=$2; shift 2 ;;
        --platforms) platforms=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        --untagged) untagged=yes; shift ;;
        *) sed -n '2,/^set -eu$/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2 ;;
    esac
done
say() { printf '\n── %s\n' "$1"; }
fail() { echo "release: $1" >&2; exit 1; }

echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || fail "--version is like 0.1.0 or 0.1.0-rc.1"
[ -n "$key" ] && [ -r "$key" ] || fail "--key names the release key's file"
if [ -z "$public" ]; then
    [ -r deploy/release/release-key.pub ] || fail "there is no deploy/release/release-key.pub: make the release key first (make release-key), or give --public"
    public=$(cat deploy/release/release-key.pub)
fi
if [ -n "$untagged" ]; then
    # A trial signs what nobody looked at. With the project's key that would
    # be an agent program every machine trusting it takes — and, versions
    # only going forward, keeps.
    [ -n "$named_registry" ] || fail "--untagged is a trial: name a registry for it (--registry), not the project's"
    if [ -r deploy/release/release-key.pub ] && [ "$public" = "$(cat deploy/release/release-key.pub)" ]; then
        fail "--untagged is a trial: it is not signed with the project's release key. Make a key for it (pt-release keygen) and give its public half (--public)"
    fi
else
    [ -z "$(git status --porcelain)" ] || fail "there are changes that are in no commit"
    [ "$(git tag --points-at HEAD | grep -cx "v$version")" = 1 ] || fail "this commit does not carry the tag v$version"
    grep -q "^## $version\b" CHANGELOG.md || fail "CHANGELOG.md has no section for $version"
fi
key=$(cd "$(dirname "$key")" && pwd)/$(basename "$key")
rm -rf "$out" && mkdir -p "$out/.work" && out=$(cd "$out" && pwd)
work=$out/.work

build() { docker buildx build -f deploy/Dockerfile --build-arg "PILOTTREE_VERSION=$version" \
    --build-arg "PILOTTREE_RELEASE_SIGNER=$public" --build-arg "PILOTTREE_AGENT_KINDS=x86_64 aarch64" \
    --secret "id=release_key,src=$key" "$@" .; }
digest() { sed -n 's/.*"containerimage.digest": *"\(sha256:[0-9a-f]\{64\}\)".*/\1/p' "$1" | head -1; }

say "the tool that signs and lists"
tool=pilottree-release-tool:$version
docker buildx build -f deploy/Dockerfile --target release-tool --load -t "$tool" . >/dev/null
tool() { docker run --rm --network none --user "$(id -u):$(id -g)" -v "$out:/out" -v "$key:/release.key:ro" "$tool" "$@"; }
[ "$(tool public /release.key)" = "$public" ] || fail "the key in $key is not the one whose public half is $public"

say "the images, for $platforms"
# The demonstration's machine installs packages as it is built: only for
# the kinds of machine this builder can run.
can_run=$(docker buildx inspect | sed -n 's/^ *Platforms: *//p' | head -1 | tr -d ' ')
demo_platforms=$(echo "$platforms" | tr ',' '\n' | while read -r platform; do
    case ",$can_run," in *",$platform,"*) echo "$platform" ;; esac; done | paste -sd, -)
[ -n "$demo_platforms" ] || fail "this builder can run none of $platforms"
[ "$demo_platforms" = "$platforms" ] || echo "   the demonstration's machine only for $demo_platforms: this builder cannot run the others"
images=
for image in pilottree pilottree-agent pilottree-demo; do
    case "$image" in
        pilottree) target= for=$platforms ;;
        pilottree-agent) target="--target agent" for=$platforms ;;
        pilottree-demo) target="--target demo" for=$demo_platforms ;;
    esac
    # shellcheck disable=SC2086
    build $target --platform "$for" -t "$registry/$image:$version" --push --metadata-file "$work/$image.json" >/dev/null
    found=$(digest "$work/$image.json")
    [ -n "$found" ] || fail "the registry did not say what $image was pushed as"
    eval "ref_$(echo "$image" | tr - _)=\$registry/\$image@\$found"
    images="$images$registry/$image:$version@$found ($for)
"
    echo "   $registry/$image@$found"
done

say "the agent programs, and what it is all made of"
build --target agents --output "type=local,dest=$work/agents" >/dev/null
for kind in x86_64-linux aarch64-linux; do
    [ -s "$work/agents/$kind/signature" ] || fail "the agent program for $kind is not signed"
    [ "$(cat "$work/agents/$kind/version")" = "$version" ] || fail "the agent program for $kind is not version $version"
    cp "$work/agents/$kind/pt-agent" "$out/pt-agent-$version-$kind"
done
build --target parts --output "type=local,dest=$work/parts" >/dev/null
cp "$work/parts/pilottree.cdx.json" "$out/pilottree-$version.cdx.json"
cp "$work/parts/THIRD-PARTY-NOTICES.txt" "$out/THIRD-PARTY-NOTICES.txt"

say "the files to install from"
bundle=$work/pilottree-$version
mkdir -p "$bundle/agent" "$bundle/demo" "$bundle/browser" "$bundle/update"
# The same files as in deploy/, with each image named by the digest it was
# pushed as — so that the signature over this release covers what is run.
pin() { sed -e "s|\${$1:-[^}]*}|$2|" -e '/^    build:$/,/^      dockerfile: /d' -e 's|deploy/||g' "$3" > "$4"
    grep -q "image: $2\$" "$4" && ! grep -q '^    build:' "$4" || fail "$3 was not pinned to $2"; }
pin PILOTTREE_IMAGE "$ref_pilottree" deploy/compose.yml "$bundle/compose.yml"
pin PILOTTREE_AGENT_IMAGE "$ref_pilottree_agent" deploy/agent/compose.yml "$bundle/agent/compose.yml"
sed -e "s|\${PILOTTREE_IMAGE:-[^}]*}|$ref_pilottree|" -e "s|\${PILOTTREE_DEMO_IMAGE:-[^}]*}|$ref_pilottree_demo|" \
    -e 's|deploy/||g' deploy/demo/compose.yml > "$bundle/demo/compose.yml"
grep -q "image: $ref_pilottree\$" "$bundle/demo/compose.yml" && grep -q "image: $ref_pilottree_demo\$" "$bundle/demo/compose.yml" \
    || fail "deploy/demo/compose.yml was not pinned"
sed 's|deploy/||g' deploy/init.sh > "$bundle/init.sh"
sed 's|deploy/||g' deploy/.env.example > "$bundle/.env.example"
cp deploy/browser/Dockerfile deploy/browser/pt-chromium "$bundle/browser/"
cp LICENSE "$out/THIRD-PARTY-NOTICES.txt" "$bundle/"
# What brings the installation to the release after this one: the script,
# where it asks, and the key it checks the answer with — this release's,
# as openssl reads it.
tool pem "$public" > "$work/key.pem"
if [ -z "$untagged" ]; then
    cmp -s "$work/key.pem" deploy/release/release-key.pem || fail "deploy/release/release-key.pem is not the key in release-key.pub as openssl reads it"
fi
cp deploy/update/update.sh "$bundle/update/update.sh"
cp "$work/key.pem" "$bundle/update/release-key.pem"
printf 'PILOTTREE_RELEASE_URL=%s\nPILOTTREE_RELEASE_NEWEST=%s\n' "$url" "$newest" > "$bundle/update/release.env"
echo "$version" > "$bundle/VERSION"
sed "s|@VERSION@|$version|g" deploy/release/BUNDLE.md > "$bundle/README.md"
# The same bytes whenever it is made from the same commit.
when=$(git log -1 --format=%ct 2>/dev/null || echo 0)
tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$when" -c "pilottree-$version" | gzip -n > "$out/pilottree-$version.tar.gz"

# What installs it: this release's version, where it is fetched from, and
# the key it is checked against, written into the script.
awk -v version="$version" -v url="$url" -v keyfile="$work/key.pem" '
    /^@RELEASE_KEY_PEM@$/ { while ((getline line < keyfile) > 0) print line; next }
    { gsub(/@VERSION@/, version); gsub(/@RELEASE_URL@/, url); print }' deploy/release/install.sh > "$out/install.sh"
! grep -q '@[A-Z_]*@' "$out/install.sh" || fail "install.sh was not filled in"
printf '%s' "$images" > "$out/images.txt"

say "the list of files, signed"
(cd "$out" && sha256sum -- * > "$work/SHA256SUMS" && mv "$work/SHA256SUMS" SHA256SUMS)
tool sign --key /release.key --public "$public" /out/SHA256SUMS >/dev/null
tool verify --public "$public" /out/SHA256SUMS
rm -rf "$work"
docker image rm "$tool" >/dev/null 2>&1 || true

say "release $version is in $out"
ls -l "$out"
echo
echo "The images are pushed. The files in $out are what a release page carries:"
echo "docs/RELEASING.md says what is left to do."
