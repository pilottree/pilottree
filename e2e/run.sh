#!/bin/sh
# Installs PilotTree from scratch — the way docs/INSTALL.md says — and walks
# through it in a real browser. Leaves nothing behind.
#
#   make e2e            (or: sh e2e/run.sh)
set -eu
cd "$(dirname "$0")/.."

PROJECT=pilottree-e2e
PLAYWRIGHT=1.65.1
compose() { docker compose -p "$PROJECT" -f deploy/compose.yml "$@"; }
export PILOTTREE_PUBLIC_URL=http://server:8080 PILOTTREE_BIND=127.0.0.1:18080

cleanup() { compose down --volumes --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

sh deploy/init.sh
compose up -d --build --wait

code=$(compose logs server | sed -n 's/.* \([A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}-[A-Z2-7]\{5\}\)$/\1/p' | tail -1)
[ -n "$code" ] || { echo "no setup code in the server's output"; compose logs server; exit 1; }

browser() {
    docker run --rm --network "${PROJECT}_default" --user "$(id -u):$(id -g)" \
        -e HOME=/tmp -e BASE_URL=http://server:8080 -e SETUP_CODE="$code" -e PHASE="$1" \
        -v "$PWD/e2e:/e2e" -w /e2e "mcr.microsoft.com/playwright:v${PLAYWRIGHT}-noble" \
        sh -c 'npm ci --silent && node smoke.mjs'
}

rm -rf e2e/out
browser 1
# Ten minutes pass, as far as the server can tell.
compose exec -T db psql -q -U pilottree -d pilottree \
    -c "UPDATE login_session SET reauth_at = now() - interval '1 hour'" </dev/null
browser 2

compose exec -T server pt doctor </dev/null
echo "e2e passed"
