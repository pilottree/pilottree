#!/bin/sh
# What a deployment of the shop runs: here it only notes the version.
set -eu
echo "$1" > /srv/shop/live
echo "the shop now runs $1"
