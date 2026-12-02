# A machine for the walk-through that hosts sessions. It runs a real init
# (systemd), so that installing the agent there is what it is on a server:
# two services, session users, and each session a unit with limits.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus \
      tmux git curl ca-certificates age procps netcat-openbsd polkitd busybox-static python3 \
      podman nftables openssl \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask getty.target console-getty.service systemd-logind.service systemd-udevd.service
# SOPS, for the secrets a session is given (the same release, by checksum,
# as the tools image).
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
# Containers inside this container: no layered filesystem below them, and
# no network of their own to set up.
RUN mkdir -p /etc/containers \
 && printf '[storage]\ndriver = "vfs"\nrunroot = "/run/containers/storage"\ngraphroot = "/var/lib/containers/storage"\n' \
      > /etc/containers/storage.conf
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
