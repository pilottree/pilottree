#!/bin/sh
# Installs PilotTree from scratch — the way docs/INSTALL.md says — and walks
# through it in a real browser: the console, then two machines with agents,
# an update of one, and a restore of the server on a clean host. Leaves
# nothing behind.
#
#   make e2e            (or: sh e2e/run.sh)
set -eu
cd "$(dirname "$0")/.."

PROJECT=pilottree-e2e
PLAYWRIGHT=1.65.1
NETWORK="${PROJECT}_default"
WEB="${PROJECT}-machine-web-1"
DB="${PROJECT}-machine-db-1"
AGENT_IMAGE=pilottree-agent:e2e
OUT="$PWD/e2e/out"
export PILOTTREE_PUBLIC_URL=http://server:8080 PILOTTREE_BIND=127.0.0.1:18080
compose() { docker compose -p "$PROJECT" -f deploy/compose.yml "$@"; }
# The same, with the agent programs the server hands out taken from $E2E_AGENTS.
compose_with_agents() { docker compose -p "$PROJECT" -f deploy/compose.yml -f e2e/compose.agents.yml "$@"; }
step() { printf '\n── %s\n' "$1"; }

cleanup() {
    status=$?
    if [ "$status" -ne 0 ] && [ -n "${started:-}" ]; then
        # What each side said, for whoever has to find out why.
        echo; echo "── failed: the last lines of each side"
        echo "db-1's agent:"; docker exec "$DB" tail -n 40 /var/log/pt-agent.log 2>/dev/null || true
        echo "web-1's agent:"; docker logs --tail 15 "$WEB" 2>&1 || true
        echo "the server:"; compose logs --no-log-prefix --tail 40 server 2>&1 || true
    fi
    docker rm -f "$WEB" "$DB" >/dev/null 2>&1 || true
    compose down --volumes --remove-orphans >/dev/null 2>&1 || true
    # The secrets of an installation that no longer exists — unless they
    # were here before, and so are someone's real ones.
    if [ -n "${made_secrets:-}" ]; then rm -rf deploy/secrets; fi
}
trap cleanup EXIT
cleanup

started=yes
[ -e deploy/secrets ] || made_secrets=yes
sh deploy/init.sh
compose up -d --build --wait

code=$(compose logs server | sed -n 's/.* \([A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}\)$/\1/p' | tail -1)
[ -n "$code" ] || { echo "no setup code in the server's output"; compose logs server; exit 1; }

browser() {
    phase=$1; shift
    docker run --rm --network "$NETWORK" --user "$(id -u):$(id -g)" \
        -e HOME=/tmp -e BASE_URL=http://server:8080 -e SETUP_CODE="$code" -e PHASE="$phase" "$@" \
        -v "$PWD/e2e:/e2e" -w /e2e "mcr.microsoft.com/playwright:v${PLAYWRIGHT}-noble" \
        sh -c 'npm ci --silent && node smoke.mjs'
}
sql() { compose exec -T db psql -q -U pilottree -d pilottree -c "$1" </dev/null; }

rm -rf e2e/out
step "the console"
browser 1
# Ten minutes pass, as far as the server can tell.
sql "UPDATE login_session SET reauth_at = now() - interval '1 hour'"
browser 2

step "two machines"
# Quicker than a real installation needs, so that the walk-through is not all waiting.
sql "INSERT INTO setting (key, value) VALUES ('agent_heartbeat_seconds', '2'), ('agent_inventory_seconds', '5'),
     ('agent_update_confirm_seconds', '5') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
browser agents-add
docker build -q -f deploy/Dockerfile --target agent -t "$AGENT_IMAGE" . >/dev/null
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

step "the server goes away and comes back"
compose stop server >/dev/null
sleep 8
compose up -d --wait server >/dev/null
browser agents-back

step "a newer agent"
older=$(docker exec "$DB" /opt/pilottree-agent/pt-agent version | cut -d' ' -f2)
newer=0.0.1
docker build -q -f deploy/Dockerfile --target agents --build-arg PILOTTREE_AGENT_VERSION="$newer" \
    --output "type=local,dest=$OUT/agents" . >/dev/null
# The server reads them as its own unprivileged user.
chmod -R a+rX "$OUT/agents"
export E2E_AGENTS="$OUT/agents"
compose_with_agents up -d --wait server >/dev/null
browser agents-update -e OLDER="$older" -e NEWER="$newer"
running=$(docker exec "$DB" /opt/pilottree-agent/pt-agent version | cut -d' ' -f2)
[ "$running" = "$newer" ] || { echo "db-1 runs $running, not $newer"; exit 1; }
docker exec "$DB" test -f /opt/pilottree-agent/pt-agent.previous
echo "  ok  the program on db-1 is $newer, and the old one is kept beside it"

step "a newer agent that does not work"
broken=0.0.2
kind=$(ls "$OUT/agents")
mkdir -p "$OUT/agents-broken/$kind"
printf '#!/bin/sh\necho "this program is broken" >&2\nexit 1\n' > "$OUT/agents-broken/$kind/pt-agent"
chmod 755 "$OUT/agents-broken/$kind/pt-agent"
echo "$broken" > "$OUT/agents-broken/$kind/version"
chmod -R a+rX "$OUT/agents-broken"
export E2E_AGENTS="$OUT/agents-broken"
compose_with_agents up -d --wait server >/dev/null
browser agents-bad-update -e NEWER="$newer" -e BROKEN="$broken"
running=$(docker exec "$DB" /opt/pilottree-agent/pt-agent version | cut -d' ' -f2)
[ "$running" = "$newer" ] || { echo "db-1 runs $running after a failed update"; exit 1; }
echo "  ok  the program on db-1 is still $newer"

step "a backup, and a restore on a clean host"
browser backup
name=$(cat e2e/out/backup-name.txt)
docker cp "$(compose ps -q server):/backups/$name" "$OUT/$name"
# It left the server as the server's own file; the restore runs as that user too.
chmod 644 "$OUT/$name"
head -c 21 "$OUT/$name" | grep -q '^age-encryption.org/v1' || { echo "the backup is not encrypted"; exit 1; }
# The server and everything it kept are gone; the machines stay as they are.
compose rm -sf server db >/dev/null
docker volume rm "${PROJECT}_data" "${PROJECT}_db" "${PROJECT}_backups" >/dev/null
compose up -d --wait db >/dev/null
compose run --rm -T -v "$OUT:/restore:ro" server restore "/restore/$name" </dev/null
compose up -d --wait server >/dev/null
browser restored

compose exec -T server pt doctor </dev/null
echo
echo "e2e passed"
