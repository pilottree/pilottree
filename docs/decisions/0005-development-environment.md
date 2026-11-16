# 0005 — Everything runs in Docker

2026-11-16 · decided by the owner

- The host has Docker and `make`. The Rust toolchain, the linters and (later)
  Node and PostgreSQL run in containers defined in `deploy/dev/`.
- The tools container is capped (4 CPUs, 6 GB by default; `TOOLS_CPUS`,
  `TOOLS_MEMORY`) because the build machine is shared.
- It runs as the invoking user, with the cargo registry and the build output
  in a named volume, so nothing root-owned appears in the checkout.
- Deployment is Docker as well: one compose file with the server and
  PostgreSQL, and one data directory.
- The Rust version is pinned in `rust-toolchain.toml` and in the tools image;
  they change together.
- `make check` is what a commit must pass: `cargo fmt --check`, `clippy -D
  warnings`, `cargo deny check` (licences compatible with MIT, no known
  vulnerability), and the tests.
