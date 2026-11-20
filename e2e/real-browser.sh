#!/bin/sh
# A person's browser with the real image, end to end — by hand, not part of
# `make e2e`: a server; an agent that makes a real container from
# deploy/browser's image through this host's Docker; the console showing
# the browser's picture; a page opened in it; where it went recorded; and
# the scripts an AI's tools run, tried on a real page.
#
# It needs the image built (about 2 GB, fetched once from neko's registry)
# and Docker's own socket: the agent here makes a container on this host.
# The browser's one published port is opened on the walk-through's own
# network only. Everything it made is removed at the end.
#
#   docker build -t pilottree-browser:1 deploy/browser
#   sh e2e/real-browser.sh
set -eu
cd "$(dirname "$0")/.."

PROJECT=pilottree-real
PLAYWRIGHT=1.65.1
IMAGE="${PT_BROWSER_IMAGE:-pilottree-browser:1}"
NETWORK="${PROJECT}_default"
AGENT="${PROJECT}-agent"
AGENT_IMAGE=pilottree-agent:e2e
OUT="$PWD/e2e/out-real"
export PILOTTREE_PUBLIC_URL=http://server:8080 PILOTTREE_BIND=127.0.0.1:18180
export PILOTTREE_BROWSER_URL=http://server:8082 PILOTTREE_BROWSER_LISTEN=0.0.0.0:8082 PILOTTREE_BROWSER_BIND=127.0.0.1:18182
compose() { docker compose -p "$PROJECT" -f deploy/compose.yml "$@"; }
step() { printf '\n── %s\n' "$1"; }
made() { docker ps -aq --filter label=pilottree.browser; }

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "there is no image $IMAGE: docker build -t pilottree-browser:1 deploy/browser"; exit 1; }
# Browsers of a real installation on this host are not this script's to remove.
[ -z "$(made)" ] || { echo "this host already runs people's browsers: not here."; exit 1; }
if [ -e deploy/secrets ]; then
    echo "deploy/secrets is there already: this makes its own, and will not touch someone's real ones."
    exit 1
fi

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo; echo "── failed: the last lines of each side"
        echo "the agent:"; docker logs --tail 30 "$AGENT" 2>&1 || true
        echo "the server:"; compose logs --no-log-prefix --tail 30 server 2>&1 || true
        for browser in $(made); do echo "the browser:"; docker logs --tail 15 "$browser" 2>&1 | cut -c1-300 || true; done
    fi
    docker rm -f "$AGENT" >/dev/null 2>&1 || true
    for browser in $(made); do docker rm -f -v "$browser" >/dev/null 2>&1 || true; done
    docker volume ls -q | grep '^pt-browser-' | while read -r volume; do docker volume rm "$volume" >/dev/null 2>&1 || true; done
    compose down --volumes --remove-orphans >/dev/null 2>&1 || true
    rm -rf deploy/secrets
}
trap cleanup EXIT

sh deploy/init.sh
compose up -d --build --wait
code=$(compose logs server | sed -n 's/.* \([A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}\)$/\1/p' | tail -1)
[ -n "$code" ] || { echo "no setup code in the server's output"; exit 1; }
# Where a container on the walk-through's network reaches this host: the
# browser's port is opened there and nowhere else.
gateway=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$NETWORK")
rm -rf "$OUT" && mkdir -p "$OUT"

browser() {
    phase=$1; shift
    docker run --rm --network "$NETWORK" --user "$(id -u):$(id -g)" \
        -e HOME=/tmp -e BASE_URL=http://server:8080 -e SETUP_CODE="$code" -e PHASE="$phase" "$@" \
        -v "$PWD/e2e:/e2e" -v "$PWD/server/src/browser/act.rs:/act.rs:ro" -w /e2e \
        "mcr.microsoft.com/playwright:v${PLAYWRIGHT}-noble" sh -c 'npm ci --silent && node real-browser.mjs'
}

step "a server, and a machine whose agent runs browsers"
browser setup
docker build -q -f deploy/Dockerfile --target agent -t "$AGENT_IMAGE" . >/dev/null
cat > "$OUT/agent.toml" <<TOML
observe = false

[modules]
inventory = false
browser = true

[inventory]
container_socket = "/var/run/docker.sock"
systemd = false

[browser]
image = "$IMAGE"
max = 1
ports = "52400-52403"
address = "$gateway"
bind = "$gateway"
TOML
# As root in its container: the socket is root's. On a machine the agent's
# own user is put in the socket's group instead.
docker run -d --name "$AGENT" --network "$NETWORK" --hostname desk-1 --user 0:0 \
    -v /var/run/docker.sock:/var/run/docker.sock -v "$OUT/agent.toml:/etc/pilottree/agent.toml:ro" \
    -e PILOTTREE_AGENT_SERVER=http://server:8080 -e PILOTTREE_AGENT_CODE="$(cat "$OUT/code.txt")" \
    "$AGENT_IMAGE" >/dev/null

step "the browser: made, shown, its picture moving; a page opened in it; where it went"
browser show
container=$(made)
[ "$(echo "$container" | wc -w)" = 1 ] || { echo "one browser was opened; there are: $container"; exit 1; }
docker inspect -f '{{.Config.Image}} {{.HostConfig.Memory}} {{.HostConfig.ShmSize}} {{range $port, $to := .HostConfig.PortBindings}}{{$port}}@{{(index $to 0).HostIp}} {{end}}' "$container"
[ "$(docker inspect -f '{{.State.Running}}' "$container")" = true ]
# Of the browser, the machine has one port open, where it was told to.
open=$(docker port "$container" | sort | tr '\n' ' ')
echo "  ok  the browser's container publishes only: $open"
case "$open" in *"8080"*|*"9222"*) echo "its screen or its control channel is published"; exit 1 ;; esac

step "what an AI's tools do, on a real page"
# For this check only, the control channel is let out of the container to
# the walk-through's network: PilotTree itself never does that.
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$container")
docker network connect "$NETWORK" "$container"
inside=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "$container")
docker exec -d "$container" socat TCP-LISTEN:9333,fork,reuseaddr TCP:127.0.0.1:9222
browser scripts -e CONTROL="http://$inside:9333"
: "$address"

step "stopped, and what it held kept; removed, and nothing left"
browser stop
[ "$(docker inspect -f '{{.State.Running}}' "$container")" = false ]
volume=$(docker volume ls -q | grep '^pt-browser-')
[ -n "$volume" ]
echo "  ok  stopped from the console, the container is stopped and its volume $volume is there"
browser remove
for _ in $(seq 30); do [ -z "$(made)" ] && break; sleep 1; done
[ -z "$(made)" ] || { echo "the browser was removed in the console; its container is still there"; exit 1; }
[ -z "$(docker volume ls -q | grep '^pt-browser-')" ] || { echo "its volume is still there"; exit 1; }
echo "  ok  removed from the console, nothing of the browser is left on the host"
echo
echo "the real browser works end to end"
