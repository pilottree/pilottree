# syntax=docker/dockerfile:1
# PilotTree's images, from the repository root:
#
#   docker build -f deploy/Dockerfile -t pilottree:local .                         the server
#   docker build -f deploy/Dockerfile --target agent -t pilottree-agent:local .    the agent, as a container
#   docker build -f deploy/Dockerfile --target agents --output type=local,dest=out .   just the agent programs

FROM node:24-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
RUN npm run build

FROM rust:1.100.0-slim-trixie AS build
# How many compile jobs to run at once; lower it on a small machine.
ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
# The agent is linked statically, so that the one file runs on any Linux of
# the same processor family.
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add "$(uname -m)-unknown-linux-musl"
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY core core
COPY proto proto
COPY agent agent
COPY server server
# What is compiled stays in a cache between builds; what is kept is copied out of it.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p pilottree-server --bin pt \
 && mkdir -p /out && cp target/release/pt /out/pt
# A release stamps the agent with its version; left empty, it is the workspace's.
ARG PILOTTREE_AGENT_VERSION=
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    target="$(uname -m)-unknown-linux-musl" && kind="$(uname -m)-linux" \
 && PILOTTREE_BUILD_VERSION="${PILOTTREE_AGENT_VERSION}" \
    cargo build --release --locked -p pilottree-agent --bin pt-agent --target "$target" \
 && mkdir -p "/agents/$kind" \
 && cp "target/$target/release/pt-agent" "/agents/$kind/pt-agent" \
 && "/agents/$kind/pt-agent" version | cut -d' ' -f2 > "/agents/$kind/version" \
 && cp "/agents/$kind/pt-agent" /out/pt-agent

# The agent programs alone: <kind of machine>/pt-agent and its version.
FROM scratch AS agents
COPY --from=build /agents /

# The agent as a container, for a machine where nothing is to be installed.
# It sees the machine through what is mounted into it: see deploy/agent/compose.yml.
FROM scratch AS agent
COPY --from=build /out/pt-agent /usr/local/bin/pt-agent
COPY deploy/agent/agent.toml /etc/pilottree/agent.toml
ENV PILOTTREE_AGENT_STATE=/var/lib/pilottree-agent
VOLUME /var/lib/pilottree-agent
ENTRYPOINT ["/usr/local/bin/pt-agent"]
CMD ["run"]

# The server: the `pt` binary, the built web console, and the agent programs
# it hands out.
FROM debian:trixie-slim
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin pilottree \
 && mkdir -p /data /backups && chown pilottree:pilottree /data /backups
COPY --from=build /out/pt /usr/local/bin/pt
COPY --from=build /agents /app/agents
COPY --from=web /src/web/dist /app/web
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
