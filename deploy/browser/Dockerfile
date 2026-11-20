# A person's own browser for PilotTree.
#
# neko's Chromium image (https://github.com/m1k1o/neko, Apache-2.0), with
# four things changed:
#
# - Chromium is started with a control channel. It listens inside the
#   container only (Chromium binds it to 127.0.0.1 whatever it is told)
#   and no port of it is published: PilotTree's agent reaches it by
#   running `socat` in the container, so no other user of the machine can.
# - Chromium keeps what it is signed in to between runs, in the volume
#   the agent mounts at /home/neko/.config/chromium.
# - Chromium opens on the address the agent hands the container
#   (PT_BROWSER_HOME): where the nodes its owner sees are entered.
# - One of the two extensions neko installs is left out.
#
# Build it on the machine that is to run browsers, and name it in that
# machine's agent.toml:
#
#     docker build -t pilottree-browser:1 deploy/browser
#
# The agent fetches no image itself.
ARG NEKO=ghcr.io/m1k1o/neko/chromium:3.2.0@sha256:270face8b8111e639744fb7bcdbbf0deed227900bb89d58b2f8adfc12af8c41e
FROM ${NEKO}

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends socat; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*

COPY pt-chromium /usr/local/bin/pt-chromium

# Each change is made where neko's own files are known to say what is
# changed: a base image that says something else fails the build here
# rather than runs differently.
RUN set -eux; \
    chmod 0755 /usr/local/bin/pt-chromium; \
    launch=/etc/neko/supervisord/chromium.conf; \
    grep -q '^command=/usr/bin/chromium$' "$launch"; \
    sed -i 's|^command=/usr/bin/chromium$|command=/usr/local/bin/pt-chromium|' "$launch"; \
    policies=/etc/chromium/policies/managed/policies.json; \
    grep -q '"DeveloperToolsAvailability": 2,' "$policies"; \
    # 2 forbids the control channel along with the developer tools.
    sed -i 's|"DeveloperToolsAvailability": 2,|"DeveloperToolsAvailability": 0,\n  "DefaultCookiesSetting": 1,\n  "RestoreOnStartup": 1,|' "$policies"; \
    grep -q '"RestoreOnStartup": 1,' "$policies"; \
    # neko installs two extensions for watching video together. The one
    # that opens a page about itself in every new browser is left out.
    grep -c 'mnjggcdmjocbbbhaepdhchncahnbgone' "$policies" | grep -qx 2; \
    sed -i '/mnjggcdmjocbbbhaepdhchncahnbgone/d' "$policies"; \
    sed -i 's|\("ddkjiahejlhfcafbddmgiahcphecmpfh[^"]*"\),$|\1|' "$policies"; \
    python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$policies"
