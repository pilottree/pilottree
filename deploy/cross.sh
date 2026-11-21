# Sourced by the build (deploy/Dockerfile): how to compile and link for a
# kind of machine that is not the one doing the building. Nothing of the
# other kind is ever run.
#
#   image_cpu        the processor family the image being built is for
#   agent_cpus       the families agent programs are built for: that one,
#                    and any others named in PILOTTREE_AGENT_KINDS
#   toolchain CPU    sets, for that family:
#                      gnu    the target the server is built for (it runs in a Debian image)
#                      musl   the target the agent is built for (one file that runs anywhere)
#                      kind   what PilotTree calls that kind of machine: x86_64-linux
case "${TARGETARCH:-}" in
    amd64) image_cpu=x86_64 ;;
    arm64) image_cpu=aarch64 ;;
    "") image_cpu=$(uname -m) ;;
    *) echo "PilotTree is not built for $TARGETARCH" >&2; exit 1 ;;
esac
agent_cpus=$image_cpu
for named in ${PILOTTREE_AGENT_KINDS:-}; do
    case "$named" in
        x86_64|aarch64) ;;
        *) echo "PILOTTREE_AGENT_KINDS names x86_64 and aarch64, not $named" >&2; exit 1 ;;
    esac
    case " $agent_cpus " in *" $named "*) ;; *) agent_cpus="$agent_cpus $named" ;; esac
done

toolchain() {
    gnu="$1-unknown-linux-gnu"
    musl="$1-unknown-linux-musl"
    kind="$1-linux"
    if [ "$1" != "$(uname -m)" ]; then
        cc="$1-linux-gnu-gcc"
        upper=$(echo "$1" | tr '[:lower:]' '[:upper:]')
        # The server: that machine's C compiler links it against that machine's libc.
        export "CARGO_TARGET_${upper}_UNKNOWN_LINUX_GNU_LINKER=$cc" "CC_${1}_unknown_linux_gnu=$cc"
        # The agent: the same compiler for the little C there is (the TLS
        # library's arithmetic), and the linker and the libc that come with Rust.
        export "CC_${1}_unknown_linux_musl=$cc" \
            "CARGO_TARGET_${upper}_UNKNOWN_LINUX_MUSL_LINKER=rust-lld" \
            "CARGO_TARGET_${upper}_UNKNOWN_LINUX_MUSL_RUSTFLAGS=-C link-self-contained=yes"
    fi
}
