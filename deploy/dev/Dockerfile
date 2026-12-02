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

# What the tests of sessions run: tmux for the sessions themselves, and SOPS
# with age for a secret backend to read; and openssl, which the script that
# updates an installation checks a release with. (After the slow layer
# above, so that changing these does not rebuild it.)
RUN apt-get update \
 && apt-get install -y --no-install-recommends tmux age curl procps openssl \
 && rm -rf /var/lib/apt/lists/*
ARG SOPS_VERSION=3.13.3
RUN arch="$(dpkg --print-architecture)" \
 && case "$arch" in \
      amd64) sum=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b ;; \
      arm64) sum=53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77 ;; \
      *) echo "no SOPS for $arch" >&2; exit 1 ;; \
    esac \
 && curl -fsSLo /usr/local/bin/sops \
      "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/sops-v${SOPS_VERSION}.linux.${arch}" \
 && echo "$sum  /usr/local/bin/sops" | sha256sum -c - \
 && chmod 755 /usr/local/bin/sops

# Build output and the registry cache live in a volume mounted here, writable
# by whichever host user runs the container.
RUN mkdir -p /cache && chmod 1777 /cache
ENV CARGO_HOME=/cache/cargo \
    CARGO_TARGET_DIR=/cache/target \
    HOME=/cache/home \
    PATH=/usr/local/cargo/bin:$PATH
WORKDIR /src
