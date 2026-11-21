#!/bin/sh
# The stand-in machine of a demonstration: makes the repository its
# sessions work on, joins the demonstration's server the first time, and
# runs the agent. Nothing here is for a real machine: a real one is given a
# code by a person, in the console.
set -eu
server=${PILOTTREE_AGENT_SERVER:?the address of the demonstration\'s server}
state=${PILOTTREE_AGENT_STATE:-/var/lib/pilottree-agent}

if [ ! -d /srv/git/shop.git ]; then
    git init -q --bare -b main /srv/git/shop.git
    work=$(mktemp -d)
    cp -r /demo/shop/. "$work"
    git -C "$work" init -q -b main
    git -C "$work" add -A
    git -C "$work" -c user.name="The demonstration" -c user.email=demonstration@example.invalid \
        commit -q -m "The shop as it stands"
    git -C "$work" push -q /srv/git/shop.git main
    rm -rf "$work"
fi
# What deployments here write to, and a log for operations to read.
mkdir -p /srv/shop/log
[ -e /srv/shop/live ] || echo "1.3.0" > /srv/shop/live
[ -e /srv/shop/log/shop.log ] || printf '%s\n' \
    "09:00:01 the shop is open" "09:14:37 order 1041 paid" "09:15:02 order 1041 packed" \
    "10:02:19 stock of 'tea, green' is low: 3 left" "10:30:44 order 1042 paid" > /srv/shop/log/shop.log

# Only a demonstration hands a code to whoever asks.
if [ ! -e "$state/identity.json" ]; then
    echo "waiting for the demonstration's server at $server"
    until code=$(curl -fsS -X POST "$server/api/v1/demo/machine" 2>/dev/null) && [ -n "$code" ]; do sleep 2; done
    export PILOTTREE_AGENT_CODE="$code"
fi
exec pt-agent run
