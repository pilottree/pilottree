#!/bin/sh
# Rebuilds common-passwords.txt from SecLists at a pinned commit: every entry
# of twelve characters or more (the shortest password PilotTree accepts), in
# lower case, sorted. Needs curl, awk and sort.
#
#   sh server/assets/common-passwords.sh
set -eu
cd "$(dirname "$0")"

COMMIT=fd15eaaa5ee6b1be059796a2e3058f3fa244243a
BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/$COMMIT/Passwords/Common-Credentials"

for list in xato-net-10-million-passwords-1000000.txt Pwdb_top-1000000.txt 100k-most-used-passwords-NCSC.txt; do
    curl -fsS "$BASE/$list"
done | LC_ALL=C awk '
    { sub(/\r$/, "") }
    length($0) >= 12 && length($0) <= 64 && $0 ~ /^[ -~]+$/ { print tolower($0) }
' | LC_ALL=C sort -u > common-passwords.txt
wc -l common-passwords.txt
