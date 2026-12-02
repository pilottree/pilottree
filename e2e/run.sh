#!/bin/sh
# Makes a release of what is here, installs PilotTree from it — the way
# docs/INSTALL.md says, as a stranger would — and walks through it in a
# real browser: the console; a machine that hosts sessions,
# five people working on it at once, and its restart; operations on it by a
# person and by an AI that waits for one, the emergency stop, a deployment
# and a rollback; the turns of a session recorded and one undone, a delivery
# merged, a preview and a work item; what the machine holds put on a map;
# people's own browsers, one each, stopped when nobody looks and gone with
# the account; a second server, and one client going between the two; two
# machines with agents and an update of one; the server itself brought to
# a newer release from its console, by its host; then a backup to a bucket
# and a restore from it on a clean host.
# Leaves nothing behind.
#
#   make e2e                        (or: sh e2e/run.sh) from scratch
#   E2E_KEEP=1 make e2e             the same, and everything is left running — passed or failed
#   sh e2e/run.sh steps             the names of its steps
#   E2E_FROM=<step> sh e2e/run.sh   in what was left running: from that step to the end
#   E2E_ONLY=<step> sh e2e/run.sh   in what was left running: that step alone
#   sh e2e/run.sh down              takes down what was left running
#
# Going back to a step is for the step being written, or one that failed
# before it changed anything: a step begins with what the ones before it
# left, and one that has half run has left something else. What is
# installed is the release made at the start: a change to the server or
# the agent means starting over; a change to the walk-through itself is
# taken up.
#
#   E2E_PLATFORMS=linux/amd64,linux/arm64   builds the images for both kinds
#   of machine (the agent programs are built for both in any case).
set -eu
cd "$(dirname "$0")/.."

PROJECT=pilottree-e2e
# The demonstration, beside it.
DEMO=pilottree-e2e-demo
# Where the release made here is pushed, what it is called, and where it
# is installed to.
REGISTRY="${PROJECT}-registry"
REGISTRY_AT=localhost:15000
VERSION=0.9.0
# A second installation, to go to and from.
PROJECT_B=pilottree-e2e-b
PLAYWRIGHT=1.65.1
NETWORK="${PROJECT}_default"
WEB="${PROJECT}-machine-web-1"
DB="${PROJECT}-machine-db-1"
# The machine that hosts sessions, and the PostgreSQL its sessions get their
# development databases in.
DEV="${PROJECT}-machine-dev-1"
DEVDB="${PROJECT}-devdb-1"
MACHINE_IMAGE=pilottree-machine:e2e
AGENT_IMAGE=pilottree-agent:e2e
BUCKET=pilottree-backups
S3_KEY=pilottree-e2e
S3_SECRET=only-for-the-walk-through
SECRET_VALUE=sk_test_51Hh-not-a-real-key-9zQ
OUT="$PWD/e2e/out"
RELEASE="$OUT/release"
INSTALL="$OUT/install"
TOOL=pilottree-release-tool:e2e
export PILOTTREE_PUBLIC_URL=http://server:8080 PILOTTREE_BIND=127.0.0.1:18080
# Backups are copied to a bucket in a storage beside the server.
export PILOTTREE_BACKUP_S3_BUCKET="$BUCKET" PILOTTREE_BACKUP_S3_ENDPOINT=http://s3:7070 \
    PILOTTREE_BACKUP_S3_ACCESS_KEY_ID="$S3_KEY" PILOTTREE_BACKUP_S3_PREFIX=walk-through
# What sessions serve is shown at an address of its own.
export PILOTTREE_PREVIEW_URL=http://preview:8081 PILOTTREE_PREVIEW_LISTEN=0.0.0.0:8081 PILOTTREE_PREVIEW_BIND=127.0.0.1:18081
# People's own browsers are shown at another address of its own: the same
# name as the console's, so that the console can show one in a frame.
export PILOTTREE_BROWSER_URL=http://server:8082 PILOTTREE_BROWSER_LISTEN=0.0.0.0:8082 PILOTTREE_BROWSER_BIND=127.0.0.1:18082
compose() { docker compose -p "$PROJECT" -f "$INSTALL/compose.yml" -f "$PWD/e2e/compose.s3.yml" -f "$PWD/e2e/compose.preview.yml" "$@"; }
# The same, with the agent programs the server hands out taken from $E2E_AGENTS.
compose_with_agents() { docker compose -p "$PROJECT" -f "$INSTALL/compose.yml" -f "$PWD/e2e/compose.s3.yml" -f "$PWD/e2e/compose.preview.yml" -f "$PWD/e2e/compose.agents.yml" "$@"; }
# The second server: the same installation files, another project, its own
# database and data, nothing shown at other addresses, no bucket.
second() {
    PILOTTREE_PUBLIC_URL=http://server-b:8080 PILOTTREE_BIND=127.0.0.1:18090 \
        PILOTTREE_PREVIEW_URL= PILOTTREE_PREVIEW_LISTEN= PILOTTREE_PREVIEW_BIND=127.0.0.1: \
        PILOTTREE_BROWSER_URL= PILOTTREE_BROWSER_LISTEN= PILOTTREE_BROWSER_BIND=127.0.0.1: \
        PILOTTREE_BACKUP_S3_BUCKET= PILOTTREE_BACKUP_S3_ENDPOINT= PILOTTREE_BACKUP_S3_ACCESS_KEY_ID= PILOTTREE_BACKUP_S3_PREFIX= \
        docker compose -p "$PROJECT_B" -f "$INSTALL/compose.yml" "$@"
}
# The demonstration, from the same release's files: reached by the browser
# under a name of its own.
demo() {
    PILOTTREE_DEMO_URL=http://demo:8080 PILOTTREE_DEMO_BIND=127.0.0.1:18095 \
        docker compose -p "$DEMO" -f "$INSTALL/demo/compose.yml" "$@"
}
# The tool a release is signed with, with the walk-through's own key.
tool() { docker run --rm --network none --user "$(id -u):$(id -g)" -v "$OUT:/out" "$TOOL" "$@"; }
# The server, with the agent programs it was last given to hand out.
server_compose() { if [ -n "${E2E_AGENTS:-}" ]; then compose_with_agents "$@"; else compose "$@"; fi; }

if [ "${1:-}" = steps ]; then
    sed -n 's/^if begin \([a-z-]*\) "\(.*\)"; then$/\1\t\2/p' "$0" | awk -F '\t' '{ printf "  %-12s %s\n", $1, $2 }'
    exit 0
fi

# What a run that is gone back to needs to know of the one before it.
STATE="$OUT/state"
remember() { for name; do eval "value=\$$name"; printf "%s='%s'\n" "$name" "$value" >> "$STATE"; done; }
resume="${E2E_FROM:-}${E2E_ONLY:-}"
if [ -n "$resume" ] && ! grep -q "^if begin $resume \"" "$0"; then
    echo "no step is called $resume; they are:"; sh "$0" steps; exit 1
fi

# A step: named, so that it can be gone back to.
reached=; [ -n "$resume" ] || reached=yes
begin() {
    if [ "$1" = "${E2E_FROM:-}" ]; then reached=yes; fi
    if [ -n "${E2E_ONLY:-}" ]; then
        [ "$1" = "$E2E_ONLY" ] || return 1
    elif [ -z "$reached" ]; then
        return 1
    fi
    current=$1
    printf '\n── %s\n' "$2"
}

take_down() {
    docker rm -f "$WEB" "$DB" "$DEV" "$DEVDB" >/dev/null 2>&1 || true
    if [ -e "$INSTALL/compose.yml" ]; then
        demo down --volumes --remove-orphans >/dev/null 2>&1 || true
        second down --volumes --remove-orphans >/dev/null 2>&1 || true
        compose down --volumes --remove-orphans >/dev/null 2>&1 || true
    fi
    # (Should the files it was installed from be gone: by name.)
    for project in "$PROJECT" "$PROJECT_B" "$DEMO"; do
        left=$(docker ps -aq --filter "label=com.docker.compose.project=$project")
        [ -z "$left" ] || docker rm -f $left >/dev/null 2>&1 || true
        left=$(docker volume ls -q --filter "label=com.docker.compose.project=$project")
        [ -z "$left" ] || docker volume rm $left >/dev/null 2>&1 || true
        docker network rm "${project}_default" >/dev/null 2>&1 || true
    done
    docker rm -f "$REGISTRY" >/dev/null 2>&1 || true
    docker image rm "$TOOL" >/dev/null 2>&1 || true
    rm -f "$STATE"
}

cleanup() {
    status=$?
    if [ "$status" -ne 0 ] && [ -n "${started:-}" ]; then
        # What each side said, for whoever has to find out why.
        echo; echo "── failed: the last lines of each side"
        echo "db-1's agent:"; docker exec "$DB" tail -n 40 /var/log/pt-agent.log 2>/dev/null || true
        echo "web-1's agent:"; docker logs --tail 15 "$WEB" 2>&1 || true
        echo "dev-1's agent and helper:"
        docker exec "$DEV" journalctl --no-pager -n 60 -u pilottree-agent -u pilottree-agent-helper 2>/dev/null || true
        echo "the server:"; compose logs --no-log-prefix --tail 40 server 2>&1 || true
        if [ "${current:-}" = demo ]; then
            echo "the demonstration's server:"; docker logs --tail 40 "${DEMO}-server-1" 2>&1 | grep -v '^$' || true
            echo "the demonstration's machine:"; docker logs --tail 40 "${DEMO}-machine-1" 2>&1 || true
        fi
    fi
    if [ -n "${started:-}" ] && { [ "${E2E_KEEP:-}" = 1 ] || [ -n "$resume" ]; }; then
        echo
        if [ "$status" -ne 0 ]; then echo "── stopped in the step called ${current:-}; everything is left running"
        else echo "── everything is left running"; fi
        echo "   E2E_FROM=<step> sh e2e/run.sh   goes on from a step (sh e2e/run.sh steps names them)"
        echo "   sh e2e/run.sh down              takes it all down"
        return
    fi
    take_down
}

# What an earlier run left running is told what that run knew.
if [ -e "$STATE" ]; then . "$STATE"; fi
if [ "${1:-}" = down ]; then take_down; exit 0; fi

if [ -n "$resume" ]; then
    [ -e "$STATE" ] || { echo "nothing was left running: run it once with E2E_KEEP=1"; exit 1; }
    [ -z "${E2E_AGENTS:-}" ] || export E2E_AGENTS
    trap cleanup EXIT
    started=yes
    server_compose up -d --wait
else
    trap cleanup EXIT
    take_down
    unset code newer signer E2E_AGENTS
    started=yes
    rm -rf e2e/out && mkdir -p "$OUT"

    printf '\n── a release, made here: built for both kinds of machine, pushed, listed and signed\n'
    # A registry of the walk-through's own, and a key made for it: nothing
    # of this goes anywhere, and nothing here is signed as PilotTree's.
    docker run -d --name "$REGISTRY" -p "127.0.0.1:${REGISTRY_AT#*:}:5000" \
        registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c >/dev/null
    docker buildx build -q -f deploy/Dockerfile --target release-tool --load -t "$TOOL" . >/dev/null
    tool keygen /out/release.key >/dev/null
    signer=$(tool public /out/release.key)
    remember signer
    platforms="${E2E_PLATFORMS:-linux/$(docker version --format '{{.Server.Arch}}')}"
    sh deploy/release/build.sh --untagged --version "$VERSION" --key "$OUT/release.key" --public "$signer" \
        --registry "$REGISTRY_AT/pilottree" --platforms "$platforms" --out "$RELEASE" > "$OUT/release.log" 2>&1 \
        || { tail -40 "$OUT/release.log"; echo "the release could not be made"; exit 1; }
    for file in "pilottree-$VERSION.tar.gz" "pt-agent-$VERSION-x86_64-linux" "pt-agent-$VERSION-aarch64-linux" \
        "pilottree-$VERSION.cdx.json" THIRD-PARTY-NOTICES.txt install.sh images.txt SHA256SUMS SHA256SUMS.sig; do
        [ -s "$RELEASE/$file" ] || { echo "the release has no $file"; exit 1; }
    done
    (cd "$RELEASE" && sha256sum -c --quiet SHA256SUMS)
    echo "  ok  the release is there: the files to install from, the agent programs, what it is made of, and a signature over the list of them"
    grep -q '"bomFormat": "CycloneDX"' "$RELEASE/pilottree-$VERSION.cdx.json"
    [ "$(grep -c '"purl": "pkg:cargo/' "$RELEASE/pilottree-$VERSION.cdx.json")" -gt 100 ]
    grep -q '"purl": "pkg:npm/react@' "$RELEASE/pilottree-$VERSION.cdx.json"
    grep -q 'Permission is hereby granted' "$RELEASE/THIRD-PARTY-NOTICES.txt"
    echo "  ok  it lists what it is made of — the crates and the console's packages — and carries their licences"
    # The key is nowhere in what was made: not in the files, not in an image.
    key=$(cat "$OUT/release.key")
    if grep -rqF "$key" "$RELEASE"; then echo "the release key is in the release's files"; exit 1; fi
    for image in $(sed 's/:[^:@/]*@sha256/@sha256/; s/ .*//' "$RELEASE/images.txt"); do
        # What it holds, as files; and what is said of how it was made.
        holder=$(docker create "$image")
        if docker export "$holder" | grep -qaF "$key"; then echo "the release key is in the files of $image"; exit 1; fi
        docker rm "$holder" >/dev/null
        if { docker history --no-trunc "$image"; docker inspect "$image"; } | grep -qF "$key"; then
            echo "the release key is in what $image says of itself"; exit 1
        fi
    done
    echo "  ok  the key it was signed with is in none of its files and none of its images"
    # The agent for the other kind of machine was compiled here, not run:
    # it is that kind's program, and under an emulator of that processor it
    # says which release it is.
    other="$RELEASE/pt-agent-$VERSION-aarch64-linux"
    [ "$(od -An -tx1 -j18 -N2 "$other" | tr -d ' \n')" = b700 ] || { echo "the arm64 agent is not an arm64 program"; exit 1; }
    said=$(docker run --rm -v "$RELEASE:/release:ro" debian:trixie-slim sh -c "
        apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq --no-install-recommends qemu-user-static >/dev/null 2>&1
        qemu-aarch64-static /release/pt-agent-$VERSION-aarch64-linux version")
    [ "$(echo "$said" | cut -d' ' -f2)" = "$VERSION" ] || { echo "the arm64 agent says: $said"; exit 1; }
    echo "  ok  the agent program for arm64 is an arm64 program, and run under an emulator says it is $VERSION"

    printf '\n── installed as a stranger would: fetched, checked against the signature, unpacked\n'
    # Someone changed a file on the way: the list no longer matches, or
    # the signature no longer covers the list. Nothing is unpacked.
    for what in bundle list; do
        rm -rf "$OUT/tampered" "$OUT/never" && cp -r "$RELEASE" "$OUT/tampered"
        case "$what" in
            bundle) printf 'x' >> "$OUT/tampered/pilottree-$VERSION.tar.gz" ;;
            list) sed -i "s/^[0-9a-f]\{64\}  pilottree-$VERSION.tar.gz\$/$(sha256sum < /dev/null | cut -d' ' -f1)  pilottree-$VERSION.tar.gz/" "$OUT/tampered/SHA256SUMS" ;;
        esac
        if sh "$RELEASE/install.sh" --from "$OUT/tampered" --dir "$OUT/never" > "$OUT/tampered.log" 2>&1; then
            echo "a release whose $what was changed was installed"; exit 1
        fi
        [ ! -e "$OUT/never" ] || { echo "a release whose $what was changed was unpacked"; exit 1; }
        grep -q "Nothing was unpacked" "$OUT/tampered.log"
    done
    rm -rf "$OUT/tampered"
    echo "  ok  a release with a file changed, or with its list changed, is refused before anything is unpacked"
    # (All of what it says is taken before any of it is read: a reader that
    # stops listening would stop the installer half-way.)
    sh "$RELEASE/install.sh" --from "$RELEASE" --dir "$INSTALL" > "$OUT/install.log"
    grep -q "the signature and the checksum match" "$OUT/install.log"
    # Every image of PilotTree's it will run is named by what was pushed, not by a tag.
    grep -q "image: $REGISTRY_AT/pilottree/pilottree@sha256:" "$INSTALL/compose.yml"
    if grep -q "build:" "$INSTALL/compose.yml"; then echo "the release's files would build an image"; exit 1; fi
    [ -s "$INSTALL/secrets/backup_passphrase" ]
    [ -s "$INSTALL/.env" ]
    echo "  ok  the release installs: its files unpacked, its secrets made, its images named by their digests"
    printf '%s' "$S3_SECRET" > "$INSTALL/secrets/backup_s3_secret"
    compose up -d --wait
    [ "$(compose exec -T server pt version </dev/null)" = "pt $VERSION" ] || { echo "the server does not say it is $VERSION"; exit 1; }

    code=$(compose logs server | sed -n 's/.* \([A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}\)$/\1/p' | tail -1)
    [ -n "$code" ] || { echo "no setup code in the server's output"; compose logs server; exit 1; }
    remember code
fi

browser() {
    phase=$1; shift
    docker run --rm --network "$NETWORK" --user "$(id -u):$(id -g)" \
        -e HOME=/tmp -e BASE_URL=http://server:8080 -e SETUP_CODE="$code" -e PHASE="$phase" "$@" \
        -v "$PWD/e2e:/e2e" -w /e2e "mcr.microsoft.com/playwright:v${PLAYWRIGHT}-noble" \
        sh -c 'npm ci --silent && node smoke.mjs'
}
sql() { compose exec -T db psql -q -U pilottree -d pilottree -c "$1" </dev/null; }

# The machine with a real init has started.
booted() {
    for _ in $(seq 60); do
        case "$(docker exec "$DEV" systemctl is-system-running 2>/dev/null || true)" in running|degraded) return 0 ;; esac
        sleep 1
    done
    echo "dev-1 did not start"; return 1
}

if begin console "the console"; then
browser 1
# Ten minutes pass, as far as the server can tell.
sql "UPDATE login_session SET reauth_at = now() - interval '1 hour'"
browser 2

# Quicker than a real installation needs, so that the walk-through is not all waiting.
sql "INSERT INTO setting (key, value) VALUES ('agent_heartbeat_seconds', '2'), ('agent_inventory_seconds', '5'),
     ('agent_update_confirm_seconds', '5') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
fi

if begin sessions "a machine that hosts sessions"; then
docker build -q -f e2e/machine.Dockerfile -t "$MACHINE_IMAGE" e2e >/dev/null
docker run -d --name "$DEVDB" --network "$NETWORK" -e POSTGRES_PASSWORD=only-for-the-walk-through postgres:18 >/dev/null
# A machine with a real init, as a server has.
docker run -d --name "$DEV" --network "$NETWORK" --network-alias shop.test --hostname dev-1 --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "$MACHINE_IMAGE" >/dev/null
booted
# What the people who look after the machine put on it: a repository to
# work on, a secret kept the way a team keeps one (a file encrypted to the
# machine's key), and the address of a PostgreSQL for development databases.
docker exec -i "$DEV" sh -e <<SETUP
git init -q --bare -b main /srv/git/app.git
git clone -q /srv/git/app.git /tmp/seed 2>/dev/null
cd /tmp/seed && echo "# app" > README.md && git add README.md
git -c user.name=walk-through -c user.email=walk-through@example.invalid commit -q -m "first"
git push -q origin HEAD:main && cd / && rm -rf /tmp/seed
chmod -R a+rX /srv/git
# A repository on the machine itself, read by people who do not own it:
# git wants to be told that is intended. (One fetched over https or ssh
# needs none of this.)
git config --system --add safe.directory /srv/git/app.git
mkdir -p /etc/pilottree/secrets
age-keygen -o /etc/pilottree/age.key 2>/dev/null
printf 'STRIPE_KEY: $SECRET_VALUE\n' > /tmp/plain.yaml
sops encrypt --age "\$(age-keygen -y /etc/pilottree/age.key)" /tmp/plain.yaml > /etc/pilottree/secrets/app.enc.yaml
rm /tmp/plain.yaml
printf 'postgres://postgres:only-for-the-walk-through@$DEVDB/postgres' > /etc/pilottree/dev-postgres.url
# A service of the machine's own, for PilotTree to restart and read the log of.
cat > /etc/systemd/system/shop.service <<UNIT
[Unit]
Description=A service for the walk-through
[Service]
ExecStart=/bin/sh -c 'echo "the shop is open"; exec sleep infinity'
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable -q --now shop.service
SETUP
browser sessions-add
# Installed with the very commands the console showed, on a machine with systemd.
sed 's/^sudo //' e2e/out/install-dev-1.sh | docker exec -i -w /root "$DEV" sh -e
# The machine's own configuration decides the rest: which runtimes it
# offers (the stand-in here: no AI account in a walk-through), where the
# development databases and the secrets are, and what a session may use.
docker exec -i "$DEV" sh -e <<'CONFIGURE'
conf=/etc/pilottree/agent.toml
grep -q '^sessions = true' "$conf"
grep -q '^observe = false' "$conf"
sed -i 's|^runtimes = .*|runtimes = ["claude-code", "shell", "fake"]|; s|^memory_max = ""|memory_max = "512M"|; s|^tasks_max = 0|tasks_max = 400|' "$conf"
sed -i 's|^postgres_url_file = ""|postgres_url_file = "/etc/pilottree/dev-postgres.url"|; s|^dir = ""|dir = "/etc/pilottree/secrets"|; s|^age_key_file = ""|age_key_file = "/etc/pilottree/age.key"|' "$conf"
# And that a session's folder is trusted without its person being asked,
# which is off as installed.
grep -q '^trust_folders = false' "$conf"
sed -i 's|^trust_folders = false|trust_folders = true|' "$conf"
# And what sessions reach on the network: as installed, whatever the
# machine reaches; here, only what the machine's file lists — which is
# nothing beyond what a session is given anyway.
grep -q '^mode = "open"' "$conf"
sed -i 's|^mode = "open"|mode = "limited"|' "$conf"
# Operations: switched on by the installer, to read logs and no more. This
# machine also lets a few programs be run and its own deployment commands,
# and lets an AI do there whatever the server allows it.
grep -q '^exec = true' "$conf"
grep -q '^capabilities = \["read"\]' "$conf"
grep -q '^ai = "approval"' "$conf"
sed -i 's|^capabilities = .*|capabilities = ["read", "exec", "service.control", "deploy.script"]|; s|^ai = "approval"|ai = "full"|; s|^programs = \[\]|programs = ["sh", "echo", "sleep"]|' "$conf"
mkdir -p /srv/app && chown pt-agent /srv/app
# One service may be started, stopped and restarted, and its log read: the
# agent's user is given exactly that, the way systemd has it given.
sed -i 's|^managers = \[\]|managers = ["systemd"]|' "$conf"
cat > /etc/polkit-1/rules.d/50-pilottree-shop.rules <<'RULE'
polkit.addRule(function (action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" && subject.user == "pt-agent" &&
        action.lookup("unit") == "shop.service" && ["start", "stop", "restart"].indexOf(action.lookup("verb")) >= 0) {
        return polkit.Result.YES;
    }
});
RULE
systemctl restart polkit
usermod -aG systemd-journal pt-agent
# Readable by the agent's user and nobody else but root.
chown -R root:pt-agent /etc/pilottree/secrets /etc/pilottree/age.key /etc/pilottree/dev-postgres.url
chmod 750 /etc/pilottree/secrets && chmod 640 /etc/pilottree/secrets/* /etc/pilottree/age.key /etc/pilottree/dev-postgres.url
systemctl restart pilottree-agent-helper pilottree-agent
CONFIGURE
docker exec "$DEV" sh -ec '
    systemctl is-active --quiet pilottree-agent pilottree-agent-helper
    systemctl is-enabled --quiet pilottree-agent pilottree-agent-helper
    test "$(systemctl show -p User --value pilottree-agent)" = pt-agent
    # It takes operations, so it sees the system as its user does — and
    # still can never gain privileges.
    test "$(systemctl show -p NoNewPrivileges --value pilottree-agent)" = yes
    test "$(systemctl show -p ProtectSystem --value pilottree-agent)" = no
    test -z "$(systemctl show -p User --value pilottree-agent-helper)"
    # The helper is its own copy of the program, which only root can change.
    test "$(stat -c %U:%a /opt/pilottree-agent-helper/pt-agent-helper)" = root:755
    test "$(stat -c %U /opt/pilottree-agent-helper)" = root
    # Only the agent can reach it.
    test "$(stat -c %U:%G:%a /run/pilottree-agent-helper/helper.sock)" = root:pt-agent:660'
echo "  ok  on dev-1 the agent runs as pt-agent under systemd, and the helper as root from its own copy of the program"
browser sessions-run

# Five people, five Linux users, and nothing of one within reach of another.
docker exec -i "$DEV" sh -e <<CHECK
users="pt-olivia pt-ned pt-oto pt-pam pt-quin"
for user in \$users; do
    id -nG "\$user" | grep -qw pt-sessions
    test "\$(stat -c %a "/home/\$user")" = 700
    # Its place in memory for what its sessions need: its own, and not on a disk.
    test "\$(stat -c %U:%a "/run/pilottree-sessions/\$user")" = "\$user:700"
    test "\$(stat -f -c %T /run/pilottree-sessions)" = tmpfs
    test -f "/home/\$user/pilottree/sessions/"*/README.md
    test "\$(cat /home/\$user/pilottree/sessions/*/.prepared)" = ready
done
# The machine says sessions' folders are trusted: each user marked that for
# itself, where only it can read — its copy of the repository, which is
# what a runtime that asks keeps the answer by, and not a session's folder.
marked=0
for user in \$users; do
    file="/home/\$user/.pilottree-fake.json"
    [ -f "\$file" ] || continue
    test "\$(stat -c %U:%a "\$file")" = "\$user:600"
    grep -q "\"/home/\$user/pilottree/repos/[0-9a-f]*\.git\"" "\$file"
    if grep -q "pilottree/sessions/" "\$file"; then echo "a session's folder was marked for \$user"; exit 1; fi
    marked=\$((marked + 1))
done
test "\$marked" -ge 1
# The machine's file limits what sessions reach on the network. The server
# is there for the machine, and for its agent; for a session it is not,
# and the refusal comes at once. What the machine gives its sessions — the
# PostgreSQL their databases are in — they reach.
reaches() { setpriv --reuid "\$1" --regid "\$1" --init-groups nc -z -w 5 "\$2" "\$3" >/dev/null 2>&1; }
nft list table inet pilottree_sessions | grep -q "jump sessions"
nc -z -w 5 server 8080
reaches pt-agent server 8080
began=\$(date +%s)
for user in \$users; do
    if reaches "\$user" server 8080; then echo "\$user reaches what the machine's file does not list"; exit 1; fi
done
test "\$(( \$(date +%s) - began ))" -lt 5
reaches pt-olivia $DEVDB 5432
# The further ids a session's user may take, in a user namespace of its
# own making, are in the rules with it.
# (What the program that hands those ids out does is done here by hand:
# the process leaves for a namespace of its own, and is given the ids.)
further=\$(awk -F: '\$1 == "pt-olivia" { print \$2 }' /etc/subuid)
test -n "\$further"
cat > /tmp/as-further.py <<'PY'
import os, socket, sys, time
os.unshare(os.CLONE_NEWUSER)
open("/tmp/as-further.pid", "w").write(str(os.getpid()))
while not os.path.exists("/tmp/as-further.mapped"):
    time.sleep(0.1)
os.setgid(0)
os.setuid(0)
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()
except ConnectionRefusedError:
    sys.exit(7)
PY
chmod 644 /tmp/as-further.py && rm -f /tmp/as-further.pid /tmp/as-further.mapped
setpriv --reuid pt-olivia --regid pt-olivia --init-groups python3 /tmp/as-further.py server 8080 &
until test -s /tmp/as-further.pid; do sleep 0.1; done
echo "0 \$further 1000" > "/proc/\$(cat /tmp/as-further.pid)/uid_map"
echo "0 \$further 1000" > "/proc/\$(cat /tmp/as-further.pid)/gid_map"
touch /tmp/as-further.mapped
refused=0; wait \$! || refused=\$?
if [ "\$refused" != 7 ]; then echo "pt-olivia, under a further id it may take, was not refused the server (\$refused)"; exit 1; fi
# Something else on the machine takes the rules away — a firewall of its
# own, loaded again. The helper notices, and they are back.
nft delete table inet pilottree_sessions
waited=0
until nft list table inet pilottree_sessions 2>/dev/null | grep -q "jump sessions"; do
    waited=\$((waited + 1))
    test "\$waited" -le 45
    sleep 1
done
if reaches pt-olivia server 8080; then echo "pt-olivia reaches the server once the rules are back"; exit 1; fi
as_olivia() { setpriv --reuid pt-olivia --regid pt-olivia --init-groups "\$@" >/dev/null 2>&1; }
for other in pt-ned pt-oto; do
    if as_olivia ls "/home/\$other"; then echo "pt-olivia can read /home/\$other"; exit 1; fi
    if as_olivia sh -c "cat /run/pilottree-sessions/\$other/*/launch.json"; then echo "pt-olivia can read \$other's session environment"; exit 1; fi
done
# And she can read her own: the check above is not passing for want of a file.
as_olivia sh -c "cat /run/pilottree-sessions/pt-olivia/*/launch.json"
# No session user can ask the helper for anything.
if as_olivia sh -c 'echo "{\"op\":\"hello\"}" | nc -N -U /run/pilottree-agent-helper/helper.sock | grep -q ok'; then
    echo "a session user reached the helper"; exit 1
fi
# Each session is a service of its own, as its own user, within the machine's limits.
units=\$(systemctl list-units --type=service --state=running --no-legend 'pt-session-*' | wc -l)
test "\$units" = 5
for unit in \$(systemctl list-units --type=service --state=running --no-legend 'pt-session-*' | awk '{print \$1}'); do
    test "\$(systemctl show -p MemoryMax --value "\$unit")" = 536870912
    systemctl show -p User --value "\$unit" | grep -q '^pt-'
done
# The secret is in the session's environment and nowhere a passer-by could read it.
if grep -rqs "$SECRET_VALUE" /run/systemd /etc/systemd /var/lib/pilottree-agent; then echo "the secret is in a unit or in the agent's files"; exit 1; fi
if ps -eo args | grep -v grep | grep -q "$SECRET_VALUE"; then echo "the secret is on a command line"; exit 1; fi
grep -qs "$SECRET_VALUE" /run/pilottree-sessions/pt-ned/*/launch.json
test "\$(stat -c %U:%a /run/pilottree-sessions/pt-ned/*/launch.json)" = pt-ned:600
CHECK
echo "  ok  on dev-1: five Linux users, each home and each session's environment closed to the others; each marked its own copy of the repository as trusted, as the machine says; none reaches on the network what the machine's file does not list, under the further ids it may take either, and rules taken away are put back; five services with the machine's memory limit; the secret only where its session can read it"
# Nor did it reach the server.
leaked=$(sql "COPY (SELECT count(*) FROM event WHERE payload::text LIKE '%$SECRET_VALUE%') TO STDOUT")
[ "$leaked" = 0 ] || { echo "the secret's value is in the server's event log"; exit 1; }
echo "  ok  the server's records hold where the secret is kept, not what it is"
# Someone with a session leaves, in their own home, programs named as the
# ones root uses to become them. If root ever ran one, it would say so.
docker exec -i "$DEV" runuser -u pt-olivia -- sh -e <<'PLANT'
mkdir -p ~/.local/bin
for name in setpriv systemd-run; do
    printf '#!/bin/sh\nid -u >> /tmp/planted-ran\nexec /usr/bin/%s "$@"\n' "$name" > ~/.local/bin/"$name"
    chmod 755 ~/.local/bin/"$name"
done
PLANT
# The agent looks at its sessions every few seconds, as each of their users.
sleep 25
docker exec "$DEV" sh -ec '
    test -x /home/pt-olivia/.local/bin/setpriv
    if grep -qx 0 /tmp/planted-ran 2>/dev/null; then echo "root ran a program a session user left in their home"; exit 1; fi'
echo "  ok  on dev-1 root does not run what a session's user leaves in their home under the name of the program that changes user"
fi

if begin restart "the session machine restarts"; then
docker restart "$DEV" >/dev/null
booted
browser sessions-back
docker exec -i "$DEV" sh -e <<'CHECK'
units=$(systemctl list-units --type=service --state=running --no-legend 'pt-session-*' | wc -l)
test "$units" = 4
# Ned removed his session's files; his branch, and the others' work, stay.
test -z "$(ls /home/pt-ned/pilottree/sessions/ 2>/dev/null)"
setpriv --reuid pt-ned --regid pt-ned --init-groups git -C "$(ls -d /home/pt-ned/pilottree/repos/*.git)" branch --list 'pt/ned/*' | grep -q pt/ned/
test -f /home/pt-oto/pilottree/sessions/*/README.md
# Every session was started again, as its user, by root — which still ran
# nothing of what olivia left in her home.
test -x /home/pt-olivia/.local/bin/systemd-run
if grep -qx 0 /tmp/planted-ran 2>/dev/null; then echo "root ran a program a session user left in their home"; exit 1; fi
CHECK
echo "  ok  after the restart four sessions run again; the removed one's files are gone and its branch is kept; root ran nothing a session's user had left in wait"
fi

if begin operations "operations: a person, an AI that waits for one, the machine's own limits, the emergency stop"; then
browser operations
# All of it is on record: who asked, an AI as itself, who approved, how it ended.
recorded=$(sql "COPY (SELECT count(*) FILTER (WHERE type = 'operation.requested') || ' ' || count(*) FILTER (WHERE type = 'operation.approved')
    || ' ' || count(*) FILTER (WHERE type = 'operation.refused') || ' ' || count(*) FILTER (WHERE actor_type = 'ai')
    || ' ' || count(*) FILTER (WHERE type = 'ai_halt.set') || ' ' || count(*) FILTER (WHERE type = 'ai_halt.lifted') FROM event) TO STDOUT")
echo "  ok  the event log holds what was asked, approved and refused, with the AI as an actor of its own, and the stop: $recorded"
case "$recorded" in *" 0"*|"0 "*) echo "something that happened is not in the event log"; exit 1 ;; esac
# The machine kept its own account of what it was asked to do.
docker exec "$DEV" sh -ec 'journalctl --no-pager -u pilottree-agent | grep -q "an operation was refused" && journalctl --no-pager -u pilottree-agent | grep -q "an operation begins"'
echo "  ok  the machine's own log says what it did and what it refused"
fi

if begin local-stop "the machine's own emergency stop"; then
docker exec "$DEV" pt-agent halt --reason "unplugged by hand" | grep -q "no AI acts on this machine"
browser operations-local-stop
docker exec "$DEV" pt-agent resume | grep -q "is lifted"
fi

if begin deploy "a service restarted and its log read; a deployment that goes live, and one that is rolled back"; then
since=$(docker exec "$DEV" systemctl show -p ExecMainStartTimestampMonotonic --value shop.service)
browser deploy
now=$(docker exec "$DEV" systemctl show -p ExecMainStartTimestampMonotonic --value shop.service)
[ "$since" != "$now" ] && [ "$(docker exec "$DEV" systemctl is-active shop.service)" = active ] || { echo "shop.service was not restarted on dev-1"; exit 1; }
echo "  ok  on dev-1 systemd restarted shop.service when the console asked, and nothing else was within the agent's reach"
if docker exec "$DEV" setpriv --reuid pt-agent --regid pt-agent --init-groups systemctl --no-ask-password restart dbus.service 2>/dev/null; then
    echo "the agent's user may restart a service it was not given"; exit 1
fi
[ "$(docker exec "$DEV" cat /srv/app/live)" = "1.0" ] || { echo "what is live on dev-1 is not 1.0"; exit 1; }
echo "  ok  on dev-1 the version that is live is 1.0, after a failed deployment was put back"
fi

if begin timeline "the timeline: a record and a commit for every turn, one undone; a delivery checked, approved and merged; a preview; a work item"; then
# The team may push to the repository on dev-1 (one fetched from a forge
# is pushed to with each person's own access to it).
docker exec "$DEV" sh -ec 'git -C /srv/git/app.git config core.sharedRepository world && chmod -R a+rwX /srv/git/app.git'
main_before=$(docker exec "$DEV" git -C /srv/git/app.git rev-parse main)
browser timeline
docker exec -i "$DEV" sh -e <<'CHECK'
repo=/srv/git/app.git
# The delivery is on the main branch where the code comes from, as a merge
# that says which delivery it is and who approved it.
git -C "$repo" log -1 --format=%B main | grep -q '^Deliver: Notes for the shop$'
git -C "$repo" log -1 --format=%B main | grep -q '^Approved-by: olivia$'
git -C "$repo" log -1 --format=%B main | grep -q '^PilotTree-Delivery: '
test "$(git -C "$repo" show main:notes.txt)" = "what the walk-through found"
git -C "$repo" show main:db/migrations/0001_notes.sql | grep -q 'create table notes'
# Under it: one commit a turn, each saying which session and turn it is of.
test "$(git -C "$repo" log main --format=%B | grep -c '^PilotTree-Turn: ')" -ge 2
git -C "$repo" log main --format=%s | grep -q '^Turn [0-9]*: Add the notes$'
# The turn that was undone: its file was added, and taken back by a commit of its own.
git -C "$repo" log main --format=%s | grep -q '^Undo turn [0-9]*: Try something else$'
if git -C "$repo" cat-file -e main:oops.txt 2>/dev/null; then echo "the file of the turn that was undone is on the main branch"; exit 1; fi
test ! -e /home/pt-oto/pilottree/sessions/*/oops.txt
# The copy the checks ran in is gone.
test -z "$(ls /home/pt-oto/pilottree/deliveries 2>/dev/null)"
CHECK
[ "$main_before" != "$(docker exec "$DEV" git -C /srv/git/app.git rev-parse main)" ]
echo "  ok  on dev-1 the main branch holds the delivery as a merge approved by olivia, a commit for each turn under it, and the undone turn taken back"
recorded=$(sql "COPY (SELECT count(*) FILTER (WHERE type = 'turn.recorded') || ' ' || count(*) FILTER (WHERE type = 'turn.reverted')
    || ' ' || count(*) FILTER (WHERE type = 'delivery.merged') || ' ' || count(*) FILTER (WHERE type = 'preview.opened')
    || ' ' || count(*) FILTER (WHERE type = 'work_item.created') FROM event) TO STDOUT")
echo "  ok  the event log holds the turns, the undoing, the merge, the preview and the work item: $recorded"
case "$recorded" in *" 0"*|"0 "*) echo "something that happened is not in the event log"; exit 1 ;; esac
# What was said in a turn is in no event.
leaked=$(sql "COPY (SELECT count(*) FROM event WHERE payload::text LIKE '%what the walk-through found%') TO STDOUT")
[ "$leaked" = 0 ] || { echo "what a turn wrote is in the event log"; exit 1; }
echo "  ok  the event log says that turns happened, not what was said in them"
fi

if begin memory "the shared memory: written by one session, told to the next, taken back; a manual page; work handed over; the week"; then
main_now=$(docker exec "$DEV" git -C /srv/git/app.git rev-parse main)
browser memory
# oto's branch is where the code comes from, under its own name; main is as it was.
handed=$(docker exec "$DEV" git -C /srv/git/app.git for-each-ref --format='%(refname:short)' 'refs/heads/pt/oto/*')
[ -n "$handed" ] || { echo "the branch that was handed over is not where the code comes from"; exit 1; }
[ "$main_now" = "$(docker exec "$DEV" git -C /srv/git/app.git rev-parse main)" ]
# pam's session began at it.
docker exec "$DEV" sh -ec 'for dir in /home/pt-pam/pilottree/sessions/*; do test -f "$dir/notes.txt" && found=1; done; test "${found:-0}" = 1'
echo "  ok  on dev-1 the branch $handed was pushed for the handover, main was left alone, and pam's session began at it"
remembered=$(sql "COPY (SELECT count(*) FILTER (WHERE type = 'memory.proposed') || ' ' || count(*) FILTER (WHERE type = 'memory.approved')
    || ' ' || count(*) FILTER (WHERE type = 'memory.revoked') || ' ' || count(*) FILTER (WHERE type = 'manual.published')
    || ' ' || count(*) FILTER (WHERE type = 'handover.ready') || ' ' || count(*) FILTER (WHERE type = 'handover.taken') FROM event) TO STDOUT")
echo "  ok  the event log holds the proposal, the approval, the taking back, the page, and the handover given and taken: $remembered"
case "$remembered" in *" 0"*|"0 "*) echo "something that happened is not in the event log"; exit 1 ;; esac
leaked=$(sql "COPY (SELECT count(*) FROM event WHERE payload::text LIKE '%few thousand rows%' OR payload::text LIKE '%not started%') TO STDOUT")
[ "$leaked" = 0 ] || { echo "what an entry or a note says is in the event log"; exit 1; }
echo "  ok  the event log says that these happened, not what an entry or a note says"
fi

if begin map "the map: what the machine holds is found, put on the map, and the map says when it differs; an alert opens an incident; a content pack"; then
# What whoever looks after dev-1 runs there besides: a container behind a
# reverse proxy (a real container runtime — Podman, with nothing pulled
# from anywhere: its image is made from a program already on the machine).
docker exec -i "$DEV" sh -e <<'SETUP'
mkdir -p /tmp/rootfs/bin && cp /bin/busybox /tmp/rootfs/bin/busybox && ln -sf busybox /tmp/rootfs/bin/sleep
tar -C /tmp/rootfs -c . | podman import -q - localhost/shop-web:1 >/dev/null
echo two > /tmp/rootfs/version && tar -C /tmp/rootfs -c . | podman import -q - localhost/shop-web:2 >/dev/null
podman run -d --name shop-web-1 --network none --label com.docker.compose.project=shop --label com.docker.compose.service=web \
    localhost/shop-web:1 /bin/sleep 100000 >/dev/null
# The runtime's API socket, for the agent's user to ask what runs.
mkdir -p /etc/systemd/system/podman.socket.d
printf '[Socket]\nSocketGroup=pt-agent\nSocketMode=0660\n' > /etc/systemd/system/podman.socket.d/pilottree.conf
systemctl daemon-reload && systemctl enable -q --now podman.socket
chmod 0711 /run/podman
mkdir -p /etc/nginx/conf.d /etc/shop
cat > /etc/nginx/conf.d/shop.conf <<'NGINX'
server {
    listen 443 ssl;
    server_name shop.test;
    location / { proxy_pass http://shop-web-1:8080; }
}
NGINX
echo "port = 8080" > /etc/shop/app.conf
conf=/etc/pilottree/agent.toml
sed -i 's|^container_socket = .*|container_socket = "/run/podman/podman.sock"|; s|^nginx = \[\]|nginx = ["/etc/nginx/conf.d"]|; s|^watch = \[\]|watch = ["/etc/shop"]|' "$conf"
grep -q '^nginx = \["/etc/nginx/conf.d"\]' "$conf"
grep -q '^watch = \["/etc/shop"\]' "$conf"
systemctl restart pilottree-agent
SETUP
cp packs/web-service.toml e2e/out/pack.toml
browser map
# The container is stopped by hand, and a watched file changed by hand.
docker exec "$DEV" sh -ec 'podman stop -t 1 shop-web-1 >/dev/null; echo "port = 9090" > /etc/shop/app.conf'
browser map-drift
# Made again from another image under the same name, by hand.
docker exec "$DEV" sh -ec 'podman rm -f shop-web-1 >/dev/null
    podman run -d --name shop-web-1 --network none --label com.docker.compose.project=shop --label com.docker.compose.service=web \
        localhost/shop-web:2 /bin/sleep 100000 >/dev/null'
# The monitoring this team already has says something is wrong with the container.
docker exec "$DEV" sh -ec "curl -fsS -X POST '$(cat e2e/out/alert-address.txt)' \
    -H 'Authorization: Bearer $(cat e2e/out/alert-token.txt)' -H 'Content-Type: application/json' \
    -d '{\"title\": \"The shop answers slowly\", \"status\": \"firing\", \"severity\": \"page\", \"labels\": {\"container\": \"shop-web-1\"}}'" \
    | grep -q '"matched":1'
echo "  ok  the alert sent to the address the console gave, with its token, was matched to a node"
browser map-incident
found=$(sql "COPY (SELECT count(*) FILTER (WHERE type = 'discovery.confirmed') || ' ' || count(*) FILTER (WHERE type = 'node.drifted')
    || ' ' || count(*) FILTER (WHERE type = 'node.recovered')
    || ' ' || count(*) FILTER (WHERE type = 'change.detected' AND payload ->> 'what' = 'image' AND payload ->> 'explained' = 'false')
    || ' ' || count(*) FILTER (WHERE type = 'change.detected' AND payload ->> 'what' = 'file' AND payload ->> 'explained' = 'false')
    || ' ' || count(*) FILTER (WHERE type = 'incident.opened') || ' ' || count(*) FILTER (WHERE type = 'pack.installed')
    || ' ' || count(*) FILTER (WHERE type = 'template.applied') FROM event) TO STDOUT")
echo "  ok  the event log holds what was put on the map, the container stopping and coming back, its image and the file changing by themselves, the incident, the pack and its template: $found"
case "$found" in *" 0"*|"0 "*) echo "something that happened is not in the event log"; exit 1 ;; esac
edges=$(sql "COPY (SELECT string_agg(type, ' ' ORDER BY type) FROM edge WHERE attrs ->> 'discovered' = 'true') TO STDOUT")
[ "$edges" = "dns http" ] || { echo "the connections found are: $edges"; exit 1; }
echo "  ok  the connections on the map that nobody drew: the name to its machine, the site to its container"
fi

if begin browsers "people's own browsers: one each and shown to nobody else, stopped when nobody looks, gone with the account"; then
# A browser is a container of an image the machine's owner put there. The
# real one is built from deploy/browser; here it is a stand-in — a page
# served by a program already on the machine — run by the same runtime in
# the same way. Nothing is pulled from anywhere.
docker exec -i "$DEV" sh -e <<'SETUP'
rm -rf /tmp/browser && mkdir -p /tmp/browser/bin /tmp/browser/www /tmp/browser/home/neko/.config/chromium
cp /bin/busybox /tmp/browser/bin/busybox
for name in sh httpd nc cat; do ln -sf busybox "/tmp/browser/bin/$name"; done
echo '<!doctype html><title>stand-in</title><h1>A stand-in for a browser</h1>' > /tmp/browser/www/index.html
tar -C /tmp/browser -c . | podman import -q --change 'CMD ["/bin/httpd","-f","-p","8080","-h","/www"]' - localhost/pilottree-browser:standin >/dev/null
conf=/etc/pilottree/agent.toml
# As installed, a machine runs no browsers.
grep -q '^browser = false' "$conf"
grep -q '^image = ""' "$conf"
grep -q '^network = ""' "$conf"
sed -i 's|^browser = false|browser = true|; s|^image = ""|image = "localhost/pilottree-browser:standin"|; s|^network = ""|network = "none"|' "$conf"
# How this image is connected to from inside (the real one has socat).
sed -i 's|^screen = "1280x720@30"$|&\nconnect = ["/bin/nc", "127.0.0.1", "{port}"]|' "$conf"
grep -q '^connect = ' "$conf"
systemctl restart pilottree-agent
SETUP
browser browser
browsers() { docker exec "$DEV" podman ps "$@" --filter label=pilottree.browser --format '{{.Names}}'; }
of() { docker exec "$DEV" podman ps -a -q --filter "label=pilottree.account=$1"; }
[ "$(browsers | wc -l)" = 2 ] || { echo "two people opened a browser; running are: $(browsers | tr '\n' ' ')"; exit 1; }
[ -n "$(of olivia)" ]
[ -n "$(of ned)" ]
[ "$(of olivia)" != "$(of ned)" ]
[ "$(docker exec "$DEV" podman volume ls -q | grep -c '^pt-browser-')" = 2 ]
# Nothing of a browser listens on the machine: its screen is reached from inside it.
docker exec "$DEV" sh -ec 'test -r /proc/net/tcp && ! awk "NR > 1 && \$4 == \"0A\" { print \$2 }" /proc/net/tcp | grep -qiE ":(1F90|2406)\$"'
# What olivia's is signed in to, as far as a stand-in can be.
docker exec "$DEV" podman exec "$(of olivia)" sh -c 'echo signed-in > /home/neko/.config/chromium/kept'
echo "  ok  on dev-1 each of the two has a container and a volume of their own, and nothing of either listens on the machine"
browser browser-idle
# (The console says so as soon as it is decided; the machine takes a moment.)
for _ in $(seq 30); do [ -z "$(browsers)" ] && break; sleep 1; done
[ -z "$(browsers)" ] || { echo "nobody was looking; still running: $(browsers | tr '\n' ' ')"; exit 1; }
[ "$(browsers -a | wc -l)" = 2 ]
[ "$(docker exec "$DEV" podman volume ls -q | grep -c '^pt-browser-')" = 2 ]
echo "  ok  on dev-1 both browsers were stopped for being idle, and are still there with what they hold"
browser browser-gone
[ "$(docker exec "$DEV" podman exec "$(of olivia)" cat /home/neko/.config/chromium/kept)" = signed-in ]
for _ in $(seq 30); do [ -z "$(of ned)" ] && break; sleep 1; done
[ -z "$(of ned)" ] || { echo "ned's account is disabled; his browser is still on dev-1"; exit 1; }
[ "$(docker exec "$DEV" podman volume ls -q | grep -c '^pt-browser-')" = 1 ]
echo "  ok  on dev-1 olivia's browser, opened again, holds what it held; ned's went with his account, volume and all"
kept=$(sql "COPY (SELECT count(*) FILTER (WHERE type = 'browser.started') || ' ' || count(*) FILTER (WHERE type = 'browser.stopped' AND payload ->> 'reason' = 'idle')
    || ' ' || count(*) FILTER (WHERE type = 'browser.removed' AND payload ->> 'reason' = 'account') FROM event) TO STDOUT")
echo "  ok  the event log holds the browsers started, stopped for being idle, and removed with the account: $kept"
case "$kept" in *" 0"*|"0 "*) echo "something that happened is not in the event log"; exit 1 ;; esac
fi

if begin modules "an extension module someone else wrote: packed, signed, installed, switched on for one machine, used"; then
# Whoever writes a module does this on their own computer (`pt ext` needs
# no server): here with the server's image, because that is where `pt` is.
SERVER_IMAGE=$(compose images -q server | head -1)
ext() {
    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/examples/extensions/bench:/bench:ro" -v "$OUT:/out" \
        --entrypoint pt "$SERVER_IMAGE" ext "$@"
}
publisher=$(ext keygen /out/publisher.key | sed -n 's/^ \{4\}\([A-Za-z0-9_-]\{43\}\)$/\1/p')
[ -n "$publisher" ] || { echo "no public key from pt ext keygen"; exit 1; }
ext pack /bench -o /out/bench-0.1.0.tar.gz >/dev/null
ext sign /out/bench-0.1.0.tar.gz --key /out/publisher.key >/dev/null
ext verify /out/bench-0.1.0.tar.gz | grep -q "Signed by $publisher"
echo "  ok  the example module is packed and signed with a key made for it, and reads back as signed by $publisher"
# As installed, a machine runs no modules. Whoever looks after dev-1 says
# whose it runs: the server could not.
docker exec -i "$DEV" sh -e <<SETUP
conf=/etc/pilottree/agent.toml
grep -q '^extensions = false' "\$conf"
grep -q '^signers = \[\]' "\$conf"
grep -q '^placed_by_hand = false' "\$conf"
sed -i 's|^extensions = false|extensions = true|; s|^signers = \[\]|signers = ["$publisher"]|' "\$conf"
systemctl restart pilottree-agent
SETUP
browser modules
# On the machine: the module runs as a user of its own, who is not the
# agent and not anyone with a session; its files and what it keeps are that
# user's and closed to the others.
docker exec "$DEV" sh -ec '
    id pt-x-bench >/dev/null
    test "$(stat -c %U /home/pt-x-bench/0.1.0/main.py)" = pt-x-bench
    test "$(stat -c %a /home/pt-x-bench)" = 700
    grep -q "^1.5.0$" /home/pt-x-bench/devices/sensor-1/firmware
    grep -q "flashed 1.5.0 (was 1.4.0)" /home/pt-x-bench/devices/sensor-1/log
    # The agent keeps the package as it came, to itself.
    test "$(stat -c %U:%a /var/lib/pilottree-agent/extensions/bench-0.1.0.tar.gz)" = pt-agent:600
    # (Said one by one: a check that begins with "!" stops nothing by itself.)
    if runuser -u pt-x-bench -- ls /var/lib/pilottree-agent >/dev/null 2>&1; then echo "the module reaches the files of the agent"; exit 1; fi
    if runuser -u pt-x-bench -- ls /home/pt-olivia >/dev/null 2>&1; then echo "the module reaches the home of someone with a session"; exit 1; fi
    if runuser -u pt-olivia -- ls /home/pt-x-bench >/dev/null 2>&1; then echo "someone with a session reaches the home of the module"; exit 1; fi
'
echo "  ok  on dev-1 the module ran as pt-x-bench: its files and what it keeps are its own, and it reaches neither the agent's files nor anyone's home"
kept=$(sql "COPY (SELECT count(*) FILTER (WHERE type = 'extension.installed') || ' ' || count(*) FILTER (WHERE type = 'extension.enabled')
    || ' ' || count(*) FILTER (WHERE type = 'operation.finished' AND payload ->> 'capability' = 'ext.bench.flash') FROM event) TO STDOUT")
echo "  ok  the event log holds the module installed, switched on, and its operation done: $kept"
case "$kept" in *" 0"*|"0 "*) echo "something that happened is not in the event log"; exit 1 ;; esac
fi

if begin codex "a second kind of AI runtime: refused where the machine is not set up for it, then its turns in the same timeline"; then
# The program itself: a stand-in that does what that runtime's documentation
# says it does where PilotTree touches it (e2e/codex-standin.py).
docker cp e2e/codex-standin.py "$DEV":/usr/local/bin/codex >/dev/null
docker exec -i "$DEV" sh -e <<'SETUP'
chmod 755 /usr/local/bin/codex
conf=/etc/pilottree/agent.toml
sed -i 's|^runtimes = \["claude-code", "shell", "fake"\]|runtimes = ["claude-code", "codex", "shell", "fake"]|' "$conf"
grep -q '"codex"' "$conf"
systemctl restart pilottree-agent
SETUP
browser codex-unready
# Whoever looks after the machine sets it up: the hooks are the machine's
# own, in the one place where that runtime runs them without anyone being
# asked to trust them.
docker exec "$DEV" sh -ec 'mkdir -p /etc/codex && pt-agent runtime-hooks codex > /etc/codex/hooks.json 2>/dev/null && grep -q "hook tool codex" /etc/codex/hooks.json'
# And keeps the runtime itself for everyone's sessions: a copy that is
# root's, in a place of its own, which a session finds after its person's
# own programs. (From a file: the walk-through fetches nothing.)
docker exec "$DEV" sh -ec '
    pt-agent runtime list | grep -q "^codex .*not on this machine"
    pt-agent runtime install codex --from /usr/local/bin/codex | grep -q "is on this machine for every session"
    # Only the machine'"'"'s copy is left: a session that starts it found it there.
    rm /usr/local/bin/codex
    pt-agent runtime list | grep -q "^codex .*0\.0\.0-standin"
    [ "$(stat -c %U:%a /opt/pilottree-runtimes/codex/codex)" = "root:755" ]
    [ "$(stat -c %U:%a /opt/pilottree-runtimes/bin)" = "root:755" ]
    # One that does not run does not take the place of one that does.
    printf "#!/bin/sh\nexit 3\n" > /tmp/broken-runtime && chmod 755 /tmp/broken-runtime
    if pt-agent runtime install codex --from /tmp/broken-runtime 2>/dev/null; then echo "a runtime that does not run was put on the machine"; exit 1; fi
    pt-agent runtime list | grep -q "^codex .*0\.0\.0-standin"
    # Not something a session user can do, or change.
    if runuser -u pt-pam -- pt-agent runtime install codex --from /tmp/broken-runtime 2>/dev/null; then echo "a session user put a runtime on the machine"; exit 1; fi
    if runuser -u pt-pam -- sh -c ": >> /opt/pilottree-runtimes/codex/codex" 2>/dev/null; then echo "a session user can change the machine'"'"'s copy"; exit 1; fi
    systemctl restart pilottree-agent
    # The stand-in for the other kind asks pam to sign in first, too.
    runuser -u pt-pam -- touch /home/pt-pam/.pilottree-fake-sign-in
'
echo "  ok  on dev-1 the machine keeps a copy of the second runtime for every session: root's, tried before it replaces the one before, and not a session user's to change"
browser codex
docker exec "$DEV" sh -ec '
    [ -s /home/pt-pam/.codex/auth.json ] || { echo "the second runtime was not signed in to as pam"; exit 1; }
    [ "$(stat -c %U /home/pt-pam/.codex/auth.json)" = pt-pam ]
    [ -e /home/pt-pam/.pilottree-fake-signed-in ] || { echo "the stand-in was not signed in to as pam"; exit 1; }
    if grep -rqs "auth.openai.com\|sign-in.invalid\|AB12-CD345" /var/lib/pilottree-agent; then echo "something of a sign-in is kept by the agent"; exit 1; fi
'
kept=$(sql "COPY (SELECT (SELECT count(*) FROM event e WHERE row_to_json(e)::text ~ 'auth[.]openai[.]com|sign-in[.]invalid|AB12-CD345') + (SELECT count(*) FROM session s WHERE row_to_json(s)::text ~ 'auth[.]openai[.]com|sign-in[.]invalid|AB12-CD345')) TO STDOUT")
[ "$kept" = 0 ] || { echo "something of a sign-in is kept by the server ($kept)"; exit 1; }
echo "  ok  on dev-1 pam signed in to both runtimes as herself, from her sessions' pages; what she signed in with is in her own home, and neither the page nor the code is kept by the agent or the server"
docker exec "$DEV" sh -ec '
    found=""
    for dir in /home/pt-pam/pilottree/sessions/*/; do
        if [ -f "$dir/codex-notes.txt" ]; then found=$dir; fi
    done
    [ -n "$found" ] || { echo "no session of pam holds the file the second runtime wrote"; exit 1; }
    # (As its owner: git answers nobody else about a directory.)
    mine() { runuser -u pt-pam -- git -C "$found" "$@"; }
    mine log -1 --format=%B | grep -q "^PilotTree-Turn: "
    mine log -1 --format=%an | grep -q "Pam Member"
    mine cat-file -e HEAD:codex-notes.txt
    # Someone using that runtime on this machine outside any session is not in its way.
    echo "{}" | runuser -u pt-pam -- env -u PILOTTREE_HOOK_SOCKET pt-agent hook tool codex
'
echo "  ok  on dev-1 the second runtime's turn is a commit on its session's branch, in its owner's name; outside a session the machine's hooks stay out of the way"
fi

if begin batch "the same on several nodes: the first alone, the rest when whoever asked says so"; then
browser batch
[ "$(docker exec "$DEV" sh -c 'wc -l < /srv/app/batch.log')" = 2 ] || { echo "the batch did not run once on each of its two nodes"; exit 1; }
echo "  ok  on dev-1 the batch's command ran twice: once for each node"
fi

if begin windows "deployments held back for a period and outside the hours; nodes deployed together"; then
browser windows
fi

if begin review "a review, and back to the session it is of by its owner's word"; then
echo "  (sessions now: $(sql "COPY (SELECT string_agg(a.username || ':' || s.desired || '/' || s.state, ' ' ORDER BY s.created_at) FROM session s JOIN account a ON a.id = s.owner_id) TO STDOUT"))"
browser review
fi

if begin task "a task that runs by itself, as an identity nobody is behind"; then
browser task
docker exec "$DEV" sh -ec '
    id pt-nightly >/dev/null
    found=""
    for dir in /home/pt-nightly/pilottree/sessions/*/; do
        if [ -f "$dir/nightly.txt" ]; then found=$dir; fi
    done
    [ -n "$found" ] || { echo "no session of the service identity holds what the task wrote"; exit 1; }
    mine() { runuser -u pt-nightly -- git -C "$found" "$@"; }
    mine log -1 --format=%B | grep -q "^PilotTree-Turn: "
    mine cat-file -e HEAD:nightly.txt
    # Its Linux user is its own, as every account has one of its own.
    test "$(stat -c %a /home/pt-nightly)" = 700
    if runuser -u pt-nightly -- ls /home/pt-olivia >/dev/null 2>&1; then echo "the service identity reaches the home of someone else"; exit 1; fi
'
echo "  ok  on dev-1 the task ran as pt-nightly, a user of its own; what it changed is a commit on its session's branch"
kept=$(sql "COPY (SELECT count(*) FILTER (WHERE type = 'batch.finished') || ' ' || count(*) FILTER (WHERE type = 'deploy.window_set')
    || ' ' || count(*) FILTER (WHERE type = 'delivery.commented') || ' ' || count(*) FILTER (WHERE type = 'session.told')
    || ' ' || count(*) FILTER (WHERE type = 'automation.finished') FROM event) TO STDOUT")
echo "  ok  the event log holds the batch, the period, the remark, what was typed for someone, and the task's run: $kept"
case "$kept" in *" 0"*|"0 "*) echo "something that happened is not in the event log"; exit 1 ;; esac
fi

if begin demo "a demonstration: made-up people, a stand-in machine, no AI account"; then
# From the same release's files, as its README says. Nothing of the
# installation above is used: its own server, database and machine.
demo up -d --wait >/dev/null
docker network connect --alias demo "$NETWORK" "${DEMO}-server-1"
browser demo -e BASE_DEMO=http://demo:8080
# Its machine is a container that runs as an ordinary user, with nothing
# of the host's; and what the story did there is there.
docker exec "${DEMO}-machine-1" sh -ec '
    test "$(id -u)" != 0
    test "$(cat /srv/shop/live)" = 1.4.0
    grep -q "Sunday" /home/pt-agent/pilottree/sessions/*/src/hours.txt'
echo "  ok  the demonstration's machine runs as an ordinary user in a container; the version deployed and what the session changed are on it"
# A server that is not started as a demonstration refuses that database.
if docker run --rm --network "${DEMO}_default" -e PILOTTREE_PUBLIC_URL=http://demo:8080 \
    -e PILOTTREE_DATABASE_URL=postgres://pilottree:only-a-demonstration@db/pilottree -e PILOTTREE_MIGRATE_WITHOUT_BACKUP=true \
    "$(demo images -q server | head -1)" server > "$OUT/not-a-demo.log" 2>&1; then
    echo "a server not started as a demonstration ran on a demonstration's database"; exit 1
fi
grep -q "a demonstration's" "$OUT/not-a-demo.log" || { cat "$OUT/not-a-demo.log"; exit 1; }
echo "  ok  a server that is not started as a demonstration will not run on a demonstration's database"
demo down --volumes >/dev/null 2>&1
fi

if begin servers "a second server: one client goes from one to the other"; then
second up -d --wait >/dev/null
docker network connect --alias server-b "$NETWORK" "${PROJECT_B}-server-1"
code_b=$(second logs server | sed -n 's/.* \([A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}\)$/\1/p' | tail -1)
[ -n "$code_b" ] || { echo "no setup code in the second server's output"; second logs server; exit 1; }
browser servers -e BASE_B=http://server-b:8080 -e SETUP_CODE_B="$code_b"
second down --volumes >/dev/null 2>&1
fi

if begin agents "two machines that only report"; then
browser agents-add
# The agent's image is the release's, named as its files name it.
AGENT_IMAGE=$(sed -n 's/^ *image: *//p' "$INSTALL/agent/compose.yml" | head -1)
case "$AGENT_IMAGE" in
    */pilottree-agent@sha256:*) ;;
    *) echo "the release's files do not name the agent's image by its digest: $AGENT_IMAGE"; exit 1 ;;
esac
# One machine runs the agent as a container ...
docker run -d --name "$WEB" --network "$NETWORK" --hostname web-1 \
    -v "$PWD/e2e/agent.toml:/etc/pilottree/agent.toml:ro" \
    -e PILOTTREE_AGENT_SERVER=http://server:8080 -e PILOTTREE_AGENT_CODE="$(cat e2e/out/code-web-1.txt)" \
    "$AGENT_IMAGE" >/dev/null
# ... the other has it installed, with the very commands the console showed.
docker run -d --name "$DB" --network "$NETWORK" --hostname db-1 debian:trixie-slim sleep infinity >/dev/null
docker exec "$DB" sh -c 'apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends curl ca-certificates >/dev/null'
sed 's/^sudo //' e2e/out/install-db-1.sh | docker exec -i -w /root "$DB" sh -e
docker exec "$DB" sh -c 'id pt-agent >/dev/null && test -f /etc/systemd/system/pilottree-agent.service && test "$(stat -c %U /var/lib/pilottree-agent/identity.json)" = pt-agent'
# No systemd in a container: what the service would do, by hand.
docker exec "$DB" sh -c 'touch /var/log/pt-agent.log && chown pt-agent /var/log/pt-agent.log'
docker exec -d "$DB" runuser -u pt-agent -- sh -c 'exec /opt/pilottree-agent/pt-agent run >>/var/log/pt-agent.log 2>&1' 
browser agents-online
fi

if begin server-back "the server goes away and comes back"; then
compose stop server >/dev/null
sleep 8
server_compose up -d --wait server >/dev/null
browser agents-back
fi

if begin update "a newer agent"; then
older=$(docker exec "$DB" /opt/pilottree-agent/pt-agent version | cut -d' ' -f2)
[ "$older" = "$VERSION" ] || { echo "db-1's agent says it is $older, not the release's $VERSION"; exit 1; }
# An agent from a release says whose signature it takes: the release's.
docker exec "$DB" runuser -u pt-agent -- /opt/pilottree-agent/pt-agent status > "$OUT/db-1-status.txt"
grep -q "from a release signed with $signer" "$OUT/db-1-status.txt" && grep -q "^trusts: *$signer\$" "$OUT/db-1-status.txt" \
    || { cat "$OUT/db-1-status.txt"; echo "db-1's agent does not say it trusts the release's key and no other"; exit 1; }
echo "  ok  the agent on db-1 came from the release, and takes a newer program from the release's key and nobody else's"
newer=0.9.1
# The next release's agent: built and signed as a release's is.
docker buildx build -q -f deploy/Dockerfile --target agents --build-arg PILOTTREE_AGENT_VERSION="$newer" \
    --build-arg "PILOTTREE_RELEASE_SIGNER=$signer" --secret "id=release_key,src=$OUT/release.key" \
    --output "type=local,dest=$OUT/agents" . >/dev/null
kind=$(ls "$OUT/agents")
[ -s "$OUT/agents/$kind/signature" ] || { echo "the newer agent program is not signed"; exit 1; }
# The server reads them as its own unprivileged user.
chmod -R a+rX "$OUT/agents"
export E2E_AGENTS="$OUT/agents"
remember E2E_AGENTS newer
compose_with_agents up -d --wait server >/dev/null
browser agents-update -e OLDER="$older" -e NEWER="$newer"
running=$(docker exec "$DB" /opt/pilottree-agent/pt-agent version | cut -d' ' -f2)
[ "$running" = "$newer" ] || { echo "db-1 runs $running, not $newer"; exit 1; }
docker exec "$DB" test -f /opt/pilottree-agent/pt-agent.previous
echo "  ok  the program on db-1 is $newer, and the old one is kept beside it"
fi

if begin unsigned-update "a newer agent that only the server vouches for"; then
# What someone who took the server over could offer: a program the server
# signs — it signs whatever it hands out — and the release's key did not.
unsigned=0.9.2
kind=$(ls "$OUT/agents")
rm -rf "$OUT/agents-unsigned" && mkdir -p "$OUT/agents-unsigned/$kind"
cp "$OUT/agents/$kind/pt-agent" "$OUT/agents-unsigned/$kind/pt-agent"
echo "$unsigned" > "$OUT/agents-unsigned/$kind/version"
chmod -R a+rX "$OUT/agents-unsigned"
export E2E_AGENTS="$OUT/agents-unsigned"
remember E2E_AGENTS
compose_with_agents up -d --wait server >/dev/null
browser agents-unsigned-update -e NEWER="$newer" -e UNSIGNED="$unsigned"
running=$(docker exec "$DB" /opt/pilottree-agent/pt-agent version | cut -d' ' -f2)
[ "$running" = "$newer" ] || { echo "db-1 runs $running after an update the release did not sign"; exit 1; }
docker exec "$DB" sh -c '! test -e /opt/pilottree-agent/pt-agent.new'
echo "  ok  db-1 did not so much as fetch a program its release's key had not signed"
fi

if begin bad-update "a newer agent that does not work"; then
broken=0.9.3
kind=$(ls "$OUT/agents")
rm -rf "$OUT/agents-broken" && mkdir -p "$OUT/agents-broken/$kind"
printf '#!/bin/sh\necho "this program is broken" >&2\nexit 1\n' > "$OUT/agents-broken/$kind/pt-agent"
chmod 755 "$OUT/agents-broken/$kind/pt-agent"
echo "$broken" > "$OUT/agents-broken/$kind/version"
# Signed, as a release that went wrong would be: what catches it is the
# program's own check, not the signature.
tool sign-agent --key /out/release.key --public "$signer" --version "$broken" --target "$kind" \
    "/out/agents-broken/$kind/pt-agent" > "$OUT/agents-broken/$kind/signature"
chmod -R a+rX "$OUT/agents-broken"
export E2E_AGENTS="$OUT/agents-broken"
remember E2E_AGENTS
compose_with_agents up -d --wait server >/dev/null
browser agents-bad-update -e NEWER="$newer" -e BROKEN="$broken"
running=$(docker exec "$DB" /opt/pilottree-agent/pt-agent version | cut -d' ' -f2)
[ "$running" = "$newer" ] || { echo "db-1 runs $running after a failed update"; exit 1; }
echo "  ok  the program on db-1 is still $newer"
fi

if begin server-update "the server itself: the console asks its host for a newer release, and the host checks what it fetches"; then
next=0.10.0
# Where releases are published, as far as this installation knows: a
# directory. (A real one is told an address, in update/release.env.)
FORGE="$OUT/forge"
rm -rf "$FORGE" "$OUT/next" && mkdir -p "$FORGE/newest" "$FORGE/download/v$next" "$OUT/next"
cp "$RELEASE/SHA256SUMS" "$RELEASE/SHA256SUMS.sig" "$FORGE/newest/"
# What it was installed with: the script, where the project's releases
# are, and the key this release was signed with — the walk-through's.
[ -s "$INSTALL/update/update.sh" ] && grep -q '^PILOTTREE_RELEASE_NEWEST=https://' "$INSTALL/update/release.env"
tool pem "$signer" | cmp -s - "$INSTALL/update/release-key.pem" || { echo "the installation does not hold its release's key"; exit 1; }
[ "$(stat -c %a "$INSTALL/update")/$(stat -c %a "$INSTALL/update/ask")" = 700/777 ] || { echo "update/ is not kept as init.sh leaves it"; exit 1; }
echo "  ok  the installation holds what updates it: the script, where releases are published, and the key its own release was signed with"
forge_env() { printf 'PILOTTREE_RELEASE_URL=%s\nPILOTTREE_RELEASE_NEWEST=%s\n' "$FORGE/download" "$FORGE/newest"; }
forge_env > "$INSTALL/update/release.env"
# The host's side, as whoever runs `docker compose` here: this project,
# with the walk-through's own additions to it.
host() {
    COMPOSE_PROJECT_NAME="$PROJECT" \
    COMPOSE_FILE="$INSTALL/compose.yml:$PWD/e2e/compose.s3.yml:$PWD/e2e/compose.preview.yml${E2E_AGENTS:+:$PWD/e2e/compose.agents.yml}" \
        sh "$INSTALL/update/update.sh" "$@"
}
said() { sed -n "s/^$1 //p" "$INSTALL/update/says/status"; }

# Nobody on the host has said the console may ask: it can only say how.
browser server-update-none -e OLDER="$VERSION"
[ -z "$(ls -A "$INSTALL/update/ask")" ] || { echo "the console asked a host that nobody enabled"; exit 1; }

# What `update.sh enable` sets up is a unit that runs `update.sh asked`
# whenever something is in update/ask. Here, a loop does that. (The unit
# itself is tried on dev-1, below: it needs root and a real init.)
host asked
[ "$(said watched)" = yes ]
touch "$OUT/watching"
( while [ -e "$OUT/watching" ] && kill -0 $$ 2>/dev/null; do
    if [ -n "$(ls -A "$INSTALL/update/ask" 2>/dev/null)" ]; then host asked >> "$OUT/update.log" 2>&1 || true; fi
    sleep 1
  done ) &
watcher=$!
unwatch() { rm -f "$OUT/watching"; wait "$watcher" 2>/dev/null || true; }

browser server-update-check -e OLDER="$VERSION"
[ "$(said newest)/$(said newer)" = "$VERSION/no" ] || { cat "$INSTALL/update/says/status"; unwatch; exit 1; }
echo "  ok  the host looked where releases are published, and only when the console asked"

# The next release. Its server is built and pushed as a release's is ...
docker buildx build -q -f deploy/Dockerfile --build-arg "PILOTTREE_VERSION=$next" \
    --build-arg "PILOTTREE_RELEASE_SIGNER=$signer" --secret "id=release_key,src=$OUT/release.key" \
    -t "$REGISTRY_AT/pilottree/pilottree:$next" --push --metadata-file "$OUT/next.json" . >/dev/null \
    || { unwatch; echo "the next release's server could not be built"; exit 1; }
digest=$(sed -n 's/.*"containerimage.digest": *"\(sha256:[0-9a-f]\{64\}\)".*/\1/p' "$OUT/next.json" | head -1)
[ -n "$digest" ] || { unwatch; echo "the registry did not say what the next server was pushed as"; exit 1; }
# ... and its files are this release's, naming that image.
tar -xzf "$RELEASE/pilottree-$VERSION.tar.gz" -C "$OUT/next"
mv "$OUT/next/pilottree-$VERSION" "$OUT/next/pilottree-$next"
echo "$next" > "$OUT/next/pilottree-$next/VERSION"
sed -i "s|image: $REGISTRY_AT/pilottree/pilottree@sha256:[0-9a-f]*\$|image: $REGISTRY_AT/pilottree/pilottree@$digest|" "$OUT/next/pilottree-$next/compose.yml"
grep -q "image: $REGISTRY_AT/pilottree/pilottree@$digest\$" "$OUT/next/pilottree-$next/compose.yml"
forge_env > "$OUT/next/pilottree-$next/update/release.env"
tar -C "$OUT/next" -czf "$FORGE/download/v$next/pilottree-$next.tar.gz" "pilottree-$next"
(cd "$FORGE/download/v$next" && sha256sum -- * > "$OUT/next/SHA256SUMS" && mv "$OUT/next/SHA256SUMS" SHA256SUMS)

# First as whoever took over the place releases are published would offer
# it: every file, and a signature — with a key of their own.
tool keygen /out/other.key >/dev/null
tool sign --key /out/other.key --public "$(tool public /out/other.key)" "/out/forge/download/v$next/SHA256SUMS" >/dev/null
cp "$FORGE/download/v$next/SHA256SUMS" "$FORGE/download/v$next/SHA256SUMS.sig" "$FORGE/newest/"
browser server-update-forged -e OLDER="$VERSION" -e NEWER="$next"
[ "$(said state)/$(said error)" = failed/signature ] || { cat "$INSTALL/update/says/status"; unwatch; exit 1; }
[ "$(cat "$INSTALL/VERSION")" = "$VERSION" ] && [ "$(compose exec -T server pt version </dev/null)" = "pt $VERSION" ] \
    || { unwatch; echo "a release signed with another key changed the installation"; exit 1; }
echo "  ok  the same files signed with another key: the host says so, names no newer release, and changes nothing"

# Then as the project publishes it.
tool sign --key /out/release.key --public "$signer" "/out/forge/download/v$next/SHA256SUMS" >/dev/null
cp "$FORGE/download/v$next/SHA256SUMS" "$FORGE/download/v$next/SHA256SUMS.sig" "$FORGE/newest/"
printf 'kept through the update' > "$INSTALL/secrets/kept"
env_before=$(sha256sum < "$INSTALL/.env")
browser server-update -e OLDER="$VERSION" -e NEWER="$next"
unwatch
[ "$(cat "$INSTALL/VERSION")" = "$next" ] || { echo "the installation's files are not $next"; exit 1; }
[ "$(server_compose exec -T server pt version </dev/null)" = "pt $next" ] || { echo "the server does not say it is $next"; exit 1; }
docker inspect --format '{{.Image}} {{.Config.Image}}' "${PROJECT}-server-1" | grep -q "@$digest\$" || { echo "the server does not run the image the release names"; exit 1; }
[ "$(said installed)/$(said before)/$(said newer)/$(said state)" = "$next/$VERSION/no/idle" ] || { cat "$INSTALL/update/says/status"; exit 1; }
[ "$(cat "$INSTALL/secrets/kept")" = 'kept through the update' ] && [ "$(sha256sum < "$INSTALL/.env")" = "$env_before" ] \
    || { echo "what is the owner's was not left alone"; exit 1; }
[ "$(compose exec -T db psql -qAt -U pilottree -d pilottree -c "SELECT count(*) FROM event WHERE type = 'server.update_requested'" </dev/null)" = 1 ]
[ -z "$(ls -A "$INSTALL/update/ask")" ]
echo "  ok  the server is $next: its files, the image they name, what it says of itself — and what was the owner's is as it was"
# (0.9 to 0.10: numbers, not letters.)

# The unit itself, where there is a real init: on dev-1, an installation's
# update/ directory and the same releases, owned by someone who is not root.
docker exec "$DEV" sh -c 'useradd --create-home keeper 2>/dev/null; rm -rf /srv/pilottree /srv/forge; mkdir -p /srv/pilottree/update'
docker cp "$INSTALL/update/update.sh" "$DEV:/srv/pilottree/update/update.sh"
docker cp "$INSTALL/update/release-key.pem" "$DEV:/srv/pilottree/update/release-key.pem"
docker cp "$INSTALL/init.sh" "$DEV:/srv/pilottree/init.sh"
docker cp "$FORGE" "$DEV:/srv/forge"
docker exec "$DEV" sh -e -c "
    cd /srv/pilottree
    echo $VERSION > VERSION
    printf 'PILOTTREE_RELEASE_URL=/srv/forge/download\nPILOTTREE_RELEASE_NEWEST=/srv/forge/newest\n' > update/release.env
    chown -R keeper: /srv/pilottree && chmod -R a+rX /srv/forge
    runuser -u keeper -- sh init.sh >/dev/null
    runuser -u keeper -- sh -c '! sh update/update.sh enable' 2>&1 | grep -q 'run it with sudo'
    sh update/update.sh enable >/dev/null
    systemctl is-enabled --quiet pilottree-update.path && systemctl is-active --quiet pilottree-update.path
    test \"\$(systemctl show -p User --value pilottree-update.service)\" = keeper
    grep -qx 'watched yes' update/says/status && test \"\$(stat -c %U update/says/status)\" = keeper
    if grep -q '^checked ' update/says/status; then echo 'it looked before anyone asked'; exit 1; fi
"
echo "  ok  on a machine with a real init, enabling it writes a unit that runs as the installation's owner — and looks nowhere until asked"
# As the server's container would: a file, from someone who is not the owner.
docker exec "$DEV" sh -c 'echo "now; reboot" > /srv/pilottree/update/ask/check'
for _ in $(seq 30); do
    if docker exec "$DEV" grep -q "^newest $next\$" /srv/pilottree/update/says/status 2>/dev/null; then break; fi
    sleep 1
done
docker exec "$DEV" sh -e -c "
    cd /srv/pilottree
    grep -qx 'newest $next' update/says/status && grep -qx 'newer yes' update/says/status && grep -qx 'state idle' update/says/status
    test -z \"\$(ls -A update/ask)\" && test \"\$(cat VERSION)\" = $VERSION
    sh update/update.sh disable >/dev/null
    if systemctl is-enabled --quiet pilottree-update.path 2>/dev/null; then echo 'the unit is still enabled'; exit 1; fi
    test ! -e /etc/systemd/system/pilottree-update.service
    grep -qx 'watched no' update/says/status
    touch update/ask/update && sleep 3 && test -e update/ask/update
"
echo "  ok  a file put in update/ask is taken up within seconds, by name; disabled, nothing takes it up"
fi

if begin backup "a backup, copied to a bucket, and a restore from the bucket on a clean host"; then
s3() { docker exec "$DB" curl -fsS --aws-sigv4 "aws:amz:us-east-1:s3" --user "$S3_KEY:$S3_SECRET" "$@"; }
s3 -X PUT "http://s3:7070/$BUCKET" >/dev/null
browser backup
name=$(cat e2e/out/backup-name.txt)
s3 "http://s3:7070/$BUCKET?list-type=2" | grep -q "<Key>walk-through/$name</Key>" || { echo "the backup is not in the bucket"; exit 1; }
s3 -o /tmp/from-bucket "http://s3:7070/$BUCKET/walk-through/$name"
docker exec "$DB" sh -c 'head -c 21 /tmp/from-bucket | grep -q "^age-encryption.org/v1"' || { echo "what is in the bucket is not encrypted"; exit 1; }
echo "  ok  the backup is in the bucket, encrypted"
# The server and everything it kept are gone — its backups directory too.
# The bucket and the machines stay as they are.
compose rm -sf server db >/dev/null
docker volume rm "${PROJECT}_data" "${PROJECT}_db" "${PROJECT}_backups" >/dev/null
compose up -d --wait db >/dev/null
compose run --rm -T server restore "s3:$name" </dev/null
compose up -d --wait server >/dev/null
browser restored
fi

if [ -n "${E2E_ONLY:-}" ]; then echo; echo "the step called $E2E_ONLY passed"; exit 0; fi
compose exec -T server pt doctor </dev/null
echo
echo "e2e passed"
