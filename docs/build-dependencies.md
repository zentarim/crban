# Build dependencies

- Rust toolchain `1.97.1` (see [`rust-toolchain.toml`](../rust-toolchain.toml))
- `libnftnl-dev`, `libmnl-dev` (nftables + IPSET netlink FFI; pkg-config + bindgen)
- `libsystemd-dev` (journal FFI; pkg-config + bindgen)
- clang / libclang (bindgen)
- `valgrind` (system package) for `make unit-test` / `make all`
- `cargo-valgrind` `2.4.1` — `make unit-test` installs it with `--locked` if missing

SQLite is linked via `rusqlite` with the `bundled` feature — no system `libsqlite3-dev`.

```bash
cargo build --release
```

The binary is `target/release/crban`.
