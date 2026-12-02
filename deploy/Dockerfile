# syntax=docker/dockerfile:1
# PilotTree's images, from the repository root:
#
#   docker build -f deploy/Dockerfile -t pilottree:local .                         the server
#   docker build -f deploy/Dockerfile --target agent -t pilottree-agent:local .    the agent, as a container
#   docker build -f deploy/Dockerfile --target demo -t pilottree-demo:local .      the stand-in machine of the demonstration
#   docker build -f deploy/Dockerfile --target agents --output type=local,dest=out .   just the agent programs
#
# A release builds them for x86_64 and arm64 at once (--platform, see
# deploy/release/build.sh). Everything is compiled on the machine doing the
# building, for the other kind where it has to be: nothing of the other
# kind is run, so the server's and the agent's images need no emulation.
# (The demonstration's machine installs packages, and does.)
#
# The images this is built on are named by their digests: what a release is
# made from is then what was looked at. `docker buildx imagetools inspect
# <name>:<tag>` says what a tag points at now; move them on purpose, and
# say so in the changelog.

FROM --platform=$BUILDPLATFORM node:24-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
RUN npm run build

FROM --platform=$BUILDPLATFORM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS build
# How many compile jobs to run at once; lower it on a small machine.
ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
ARG TARGETARCH
# Agent programs for more kinds of machine than the image is for: a release
# names both (x86_64 aarch64), so that a server hands out the agent for
# either, whichever it runs on itself.
ARG PILOTTREE_AGENT_KINDS=
# The agent is linked statically, so that the one file runs on any Linux of
# the same processor family. For the other processor family: its C compiler.
COPY deploy/cross.sh /cross.sh
RUN . /cross.sh \
 && for cpu in $agent_cpus; do \
        toolchain "$cpu"; targets="${targets:-} $gnu $musl"; \
        if [ "$cpu" != "$(uname -m)" ]; then \
            case "$cpu" in aarch64) debian=arm64 ;; x86_64) debian=amd64 ;; esac; \
            cross="${cross:-} gcc-$(echo "$cpu" | tr _ -)-linux-gnu libc6-dev-$debian-cross"; \
        fi; \
    done \
 && apt-get update \
 && apt-get install -y --no-install-recommends musl-tools ${cross:-} \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add $targets
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY core core
COPY proto proto
COPY agent agent
COPY server server
COPY release release
# A release stamps its programs with its version; left empty, it is the
# workspace's (0.0.0: older than any release).
ARG PILOTTREE_VERSION=
# What is compiled stays in a cache between builds; what is kept is copied out of it.
# One build at a time has it (sharing=locked): a release builds for two
# kinds of machine at once, each in a container of its own, and cargo's
# own lock on the crates it unpacks is not in what the two share.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    . /cross.sh && toolchain "$image_cpu" \
 && PILOTTREE_BUILD_VERSION="${PILOTTREE_VERSION}" \
    cargo build --release --locked -p pilottree-server --bin pt --target "$gnu" \
 && mkdir -p /out && cp "target/$gnu/release/pt" /out/pt
# The agent may be stamped with a version of its own (the tests of
# updating need two). A release says who signs it — the public half of its
# key: an agent from a release takes a newer program only from that key,
# unless its machine says otherwise.
ARG PILOTTREE_AGENT_VERSION=
ARG PILOTTREE_RELEASE_SIGNER=
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    . /cross.sh \
 && stamped="${PILOTTREE_AGENT_VERSION:-$PILOTTREE_VERSION}" \
 && for cpu in $agent_cpus; do \
        toolchain "$cpu" \
     && PILOTTREE_BUILD_VERSION="$stamped" PILOTTREE_RELEASE_SIGNER="${PILOTTREE_RELEASE_SIGNER}" \
        cargo build --release --locked -p pilottree-agent --bin pt-agent --target "$musl" \
     && mkdir -p "/agents/$kind" \
     && cp "target/$musl/release/pt-agent" "/agents/$kind/pt-agent" \
        # The version it says it is, beside it: what it was stamped with, or the workspace's.
     && echo "${stamped:-$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)}" > "/agents/$kind/version" \
     && test -s "/agents/$kind/version" || exit 1; \
    done \
 && toolchain "$image_cpu" && cp "/agents/$kind/pt-agent" /out/pt-agent \
    # Where it can be run here, it is asked — and must say the same.
 && if [ "$image_cpu" = "$(uname -m)" ]; then test "$(/out/pt-agent version | cut -d' ' -f2)" = "$(cat "/agents/$kind/version")"; fi
# The tool a release is signed and listed with (release/), for the machine
# doing the building: deploy/release/build.sh runs it.
FROM --platform=$BUILDPLATFORM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS release-tool-build
ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY core core
COPY proto proto
COPY agent agent
COPY server server
COPY release release
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p pilottree-release \
 && cp target/release/pt-release /pt-release
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS release-tool
COPY --from=release-tool-build /pt-release /usr/local/bin/pt-release
ENTRYPOINT ["pt-release"]

# A release signs each agent program with its key. In a stage of its own:
# it holds the tool that signs and the programs to be signed, has no
# network, and never ran anyone else's code — the stage above compiled
# every dependency and ran what each of them runs as it is built. The key
# reaches this one step as a secret and is in no layer. (The step is run
# again whenever the public half changes, so that a build without the key
# is never taken for one with it.)
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS signed
ARG PILOTTREE_RELEASE_SIGNER=
COPY --from=release-tool-build /pt-release /usr/local/bin/pt-release
COPY --from=build /agents /agents
RUN --network=none --mount=type=secret,id=release_key,required=false \
    if [ -n "${PILOTTREE_RELEASE_SIGNER}" ]; then \
        test -s /run/secrets/release_key || { echo "PILOTTREE_RELEASE_SIGNER is given, and the key itself (the secret release_key) is not" >&2; exit 1; }; \
        for dir in /agents/*; do \
            pt-release sign-agent --key /run/secrets/release_key --public "${PILOTTREE_RELEASE_SIGNER}" \
                --version "$(cat "$dir/version")" --target "$(basename "$dir")" "$dir/pt-agent" > "$dir/signature" \
         && test -s "$dir/signature" || exit 1; \
        done; \
    fi

# The agent programs alone: <kind of machine>/pt-agent, its version, and
# the release's signature when there is one.
FROM scratch AS agents
COPY --from=signed /agents /

# What this build is made of besides PilotTree's own code — the crates in
# its programs, for every kind of machine it is built for, and the packages
# in its console — as a bill of materials and as the notices their licences
# ask to travel with it. Read from the lock files and from the sources the
# build itself was made from.
FROM build AS parts-build
ARG PILOTTREE_VERSION=
COPY --from=web /src/web/package-lock.json /web/package-lock.json
COPY --from=web /src/web/node_modules /web/node_modules
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    mkdir -p /metadata /parts \
 && for triple in x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-gnu aarch64-unknown-linux-musl; do \
        cargo metadata --locked --format-version 1 --filter-platform "$triple" > "/metadata/$triple.json" || exit 1; \
    done \
 && cargo run --quiet --release --locked -p pilottree-release -- parts \
        --version "${PILOTTREE_VERSION:-0.0.0}" --lock Cargo.lock \
        --npm-lock /web/package-lock.json --npm-modules /web/node_modules \
        --bom /parts/pilottree.cdx.json --notices /parts/THIRD-PARTY-NOTICES.txt /metadata/*.json
FROM scratch AS parts
COPY --from=parts-build /parts /

# The agent as a container, for a machine where nothing is to be installed.
# It sees the machine through what is mounted into it: see deploy/agent/compose.yml.
FROM scratch AS agent
COPY --from=build /out/pt-agent /usr/local/bin/pt-agent
COPY deploy/agent/agent.toml /etc/pilottree/agent.toml
ENV PILOTTREE_AGENT_STATE=/var/lib/pilottree-agent
VOLUME /var/lib/pilottree-agent
ENTRYPOINT ["/usr/local/bin/pt-agent"]
CMD ["run"]

# The stand-in machine of the demonstration: an agent with what sessions
# need (tmux, git), a repository to work on, and nothing real. See
# deploy/demo.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS demo
RUN apt-get update \
 && apt-get install -y --no-install-recommends tmux git ca-certificates curl procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10002 --shell /bin/bash pt-agent \
 && mkdir -p /etc/pilottree /var/lib/pilottree-agent /srv/git /srv/shop /etc/nginx/conf.d \
 && chown pt-agent:pt-agent /var/lib/pilottree-agent /srv/git /srv/shop
COPY --from=build /out/pt-agent /usr/local/bin/pt-agent
COPY deploy/demo/machine/ /demo/
RUN chmod 755 /demo/start.sh && cp /demo/agent.toml /etc/pilottree/agent.toml && cp /demo/nginx/*.conf /etc/nginx/conf.d/
ENV PILOTTREE_AGENT_STATE=/var/lib/pilottree-agent
VOLUME /var/lib/pilottree-agent
USER pt-agent
WORKDIR /home/pt-agent
ENTRYPOINT ["/demo/start.sh"]

# The account the server runs as, made where the making can be run: the
# server's image is then put together for either kind of machine without
# running anything in it.
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS account
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin pilottree \
 && mkdir -p /made/etc /made/data /made/backups \
 && cp -p /etc/passwd /etc/group /etc/shadow /made/etc/ \
 && chown pilottree:pilottree /made/data /made/backups

# The server: the `pt` binary, the built web console, and the agent programs
# it hands out.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=account /made/ /
COPY --from=build /out/pt /usr/local/bin/pt
COPY --from=signed /agents /app/agents
COPY --from=web /src/web/dist /app/web
COPY --from=parts /THIRD-PARTY-NOTICES.txt /app/THIRD-PARTY-NOTICES.txt
ENV PILOTTREE_DATA_DIR=/data \
    PILOTTREE_BACKUP_DIR=/backups \
    PILOTTREE_WEB_DIR=/app/web \
    PILOTTREE_AGENT_DIR=/app/agents \
    PILOTTREE_LISTEN=0.0.0.0:8080
USER pilottree
VOLUME ["/data", "/backups"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["pt", "healthcheck"]
ENTRYPOINT ["pt"]
CMD ["server"]
