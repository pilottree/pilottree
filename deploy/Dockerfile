# The server image: the `pt` binary and the built web console.
# Build from the repository root:  docker build -f deploy/Dockerfile .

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
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY core core
COPY server server
RUN cargo build --release --locked -p pilottree-server --bin pt

FROM debian:trixie-slim
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin pilottree \
 && mkdir -p /data && chown pilottree:pilottree /data
COPY --from=build /src/target/release/pt /usr/local/bin/pt
COPY --from=web /src/web/dist /app/web
ENV PILOTTREE_DATA_DIR=/data \
    PILOTTREE_WEB_DIR=/app/web \
    PILOTTREE_LISTEN=0.0.0.0:8080
USER pilottree
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["pt", "healthcheck"]
ENTRYPOINT ["pt"]
CMD ["server"]
