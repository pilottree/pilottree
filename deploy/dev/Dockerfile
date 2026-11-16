# The development tools: everything `make check` needs, so that the host needs
# only Docker.
ARG RUST_VERSION
FROM rust:${RUST_VERSION}-slim-trixie

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git make pkg-config \
 && rm -rf /var/lib/apt/lists/*

RUN rustup component add rustfmt clippy

ARG CARGO_DENY_VERSION
RUN CARGO_BUILD_JOBS=4 cargo install --locked cargo-deny --version "${CARGO_DENY_VERSION}" \
 && rm -rf /usr/local/cargo/registry

# Build output and the registry cache live in a volume mounted here, writable
# by whichever host user runs the container.
RUN mkdir -p /cache && chmod 1777 /cache
ENV CARGO_HOME=/cache/cargo \
    CARGO_TARGET_DIR=/cache/target \
    HOME=/cache/home \
    PATH=/usr/local/cargo/bin:$PATH
WORKDIR /src
