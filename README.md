# crban

A systemd-timer-driven ban runner that reads journal lines, counts IPv4 matches, and adds or removes addresses from Ban Sets (nftables or ipset).

The basic usage is protecting an SSH server from brute-force logins; the packaged examples and default Instance (`ssh`) are built around that. The same pattern works for other journal-backed services.

Use repo-root `tmp/` for local scratch (plans, drafts, etc.); it is gitignored.

## Why crban

[fail2ban](https://github.com/fail2ban/fail2ban) is industry-grade software: it supports a plethora of OSes and log backends (iptables, nftables, and more), is written in a platform-independent interpreted language (Python), and is designed with high loads in mind.

That same design is multithreaded by nature and keeps a Python interpreter resident in memory for as long as the service runs — which can also make it hang at stop, since threads have to unwind cleanly. For something as simple as watching an SSH log on a single-core, few-hundred-MB VPS, that adds up to a persistent process idling at tens of MB of RAM and steadily accumulating CPU time, even when nothing is actually happening.

crban trades fail2ban's breadth (many log sources, long-running daemon) for a narrower job done cheaply: it speaks Ban Sets (nftables or ipset) and only reads the systemd journal, and it is invoked by a systemd timer, does one pass, and exits — no daemon, no interpreter, nothing resident between runs. On the same kind of tiny VPS, that's the difference between a service that's always there and one that's a rounding error:

```
# fail2ban: always-on Python daemon
● fail2ban.service - Fail2Ban Service
     Active: active (running) since Sun 2026-07-12 07:18:42 UTC; 4h 34min ago
   Main PID: 96527 (fail2ban-server)
      Tasks: 199 (limit: 805)
     Memory: 37.6M (peak: 46.3M swap: 2.8M swap peak: 3.1M)
        CPU: 5min 16.430s

# crban: one timer-triggered run per minute
○ crban@ssh.service - crban oneshot for Instance ssh
     Active: inactive (dead) since Sun 2026-07-12 12:31:19 MSK; 44s ago
    Process: 4721 ExecStart=/usr/bin/crban --command exec --config /etc/crban/ssh.toml (code=exited, status=0/SUCCESS)
   Main PID: 4721 (code=exited, status=0/SUCCESS)
   Mem peak: 1.9M
        CPU: 30ms
```

## Build dependencies

- Rust toolchain `1.97.1` (see `rust-toolchain.toml`)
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

### Unit tests (Valgrind)

`make unit-test` runs debug unit tests under Valgrind via `cargo valgrind test`
(no `--features integration`). `VALGRINDFLAGS` enables full leak checking and
treats definite, indirect, and possible leaks as errors. Still-reachable blocks
are neither shown nor failing: Valgrind classifies them as "probably ok"
(common process-lifetime allocations such as Rust std), and including them
would trip the gate on intentional unfreed memory -- see
[Valgrind FAQ 5.2](https://valgrind.org/docs/manual/faq.html#faq.deflost).
Project suppressions live in [`valgrind.supp`](valgrind.supp). `make all` runs
this gate before the privileged integration suite.

## Operator setup

crban does **not** create Ban Sets or drop/reject rules. Before it can Ban, you must provide:

1. A Ban Set named in the Instance config:
   - **nft:** an `ip` family nftables table and set, plus a chain/rule that drops or rejects traffic matching that set.
   - **ipset:** a plain `hash:ip family inet` Ipset **without** `timeout`, `counters`, or `skbinfo`, plus an iptables (or equivalent) rule matching that set.
2. A systemd oneshot + timer (or equivalent) that runs `crban --command exec --config …` with enough privilege for the Ban Set backend and journal (often `CAP_NET_ADMIN` / root, and journal read access).
3. A writable directory for `sqlite_path` and the per-Instance lock file `{dir(sqlite_path)}/crban-<instance_name>.lock`.

Choose the realization with required `firewall = "nft"` or `firewall = "ipset"`. For `exec`, nft needs `nft_table` / `nft_set`; ipset needs `ipset`. After merge, keys for the opposite backend are ignored (ADR-0014).

Optional `exclude_networks` lists IPv4 CIDR prefixes (Excluded Networks) whose addresses are never Banned when Occurrences reach the threshold. Addresses already banned stay banned if you add them to the list later — timer `exec` and `sync` only Unban on expiry; use `--command unban` to clear manually (ADR-0012).

### Example nftables objects

Declarative ruleset (table + set + drop rule), aligned with [`examples/ssh-nft.toml`](examples/ssh-nft.toml):

- [`examples/ssh.nft`](examples/ssh.nft)

```bash
sudo nft -f examples/ssh.nft
```

If `ip filter` / `input` already exists on the host, merge the `crban_ssh` set and drop rule into your policy instead of loading this file as-is.

Equivalent one-shot commands:

```bash
sudo nft add table ip filter
sudo nft add set ip filter crban_ssh '{ type ipv4_addr; }'
sudo nft add chain ip filter input '{ type filter hook input priority filter; policy accept; }'
sudo nft add rule ip filter input ip saddr @crban_ssh drop
```

### Example ipset / iptables objects

- [`examples/ssh-ipset.toml`](examples/ssh-ipset.toml) — Instance config with `firewall = "ipset"`
- [`examples/ssh.iptables`](examples/ssh.iptables) — create `crban_ssh` + INPUT drop match

```bash
sudo sh examples/ssh.iptables
```

#### Persist with iptables-persistent + ipset-persistent (Debian/Ubuntu)

Install the persistence plugins, enable boot restore, load the ssh example
objects, then save the running Ipset + iptables rules:

```bash
# 1. Install (debconf may ask whether to save current rules — Yes/No either way;
#    you will save explicitly after loading the example below)
sudo apt-get update
sudo apt-get install -y iptables-persistent ipset-persistent

# 2. Enable boot restore (iptables-persistent pulls in netfilter-persistent)
sudo systemctl enable --now netfilter-persistent.service

# 3. Create the plain Ipset + INPUT drop match (examples/ssh.iptables)
sudo sh examples/ssh.iptables

# 4. Persist current ipset + iptables (and ip6tables) into
#    /etc/iptables/ipsets and /etc/iptables/rules.v{4,6}
sudo netfilter-persistent save
```

After reboot, `netfilter-persistent` restores the empty/plain `crban_ssh` set and
the INPUT match. Enable Sync with an `After=` on that bring-up so Ban Ledger
Elements return into the set:

```bash
# /etc/systemd/system/crban-sync@ssh.service.d/after-netfilter.conf
# [Unit]
# After=netfilter-persistent.service

sudo systemctl enable --now crban-sync@ssh.service
```

Do not rely on `netfilter-persistent save` alone to keep banned Elements across
reboot while crban is running: Ban Clock / Elements belong in the Ban Ledger;
Sync re-adds them. Save again only when you change the operator-owned set shape
or iptables policy (not after every Ban).

### Example config and systemd units

- [`examples/ssh-nft.toml`](examples/ssh-nft.toml) — Instance config (nft default path)
- [`examples/ssh.nft`](examples/ssh.nft) — nftables table / set / drop rule for that Instance
- [`examples/ssh-ipset.toml`](examples/ssh-ipset.toml) — Instance config (ipset path)
- [`examples/ssh.iptables`](examples/ssh.iptables) — ipset + iptables drop for that Instance
- [`examples/systemd/crban@.service`](examples/systemd/crban@.service) — oneshot template (`exec`)
- [`examples/systemd/crban@.timer`](examples/systemd/crban@.timer) — timer template
- [`examples/systemd/crban-sync@.service`](examples/systemd/crban-sync@.service) — boot Sync oneshot (restore Elements after reboot; add your own `After=` for Ban Set bring-up)
- [`examples/bash-completion/crban`](examples/bash-completion/crban) — bash completion for `--command`, `--config`, Instance long flags, and `--ipv4`

### Debian package (recommended)

Build an operator `.deb` on (or for) the same OS suite as the target host.
Installing a package built on a newer suite onto an older one may fail (glibc /
linked system libs); that is intentional.

**Native** (host must match the target suite and have the Rust + FFI toolchain):

```bash
cargo install cargo-deb --version 3.7.0 --locked   # same pin as CI / Docker builder
cargo deb
# or: make deb   # runs the full test suite first
sudo dpkg -i target/debian/crban_*.deb
```

**Docker** (chosen suite; no host Rust/FFI required; default `ubuntu:26.04`,
matching CI):

```bash
./docker/build-deb.sh
./docker/build-deb.sh ubuntu:22.04
# or: make docker-deb BASE_IMAGE=ubuntu:22.04
# artifact: target/debian/crban_*.deb
```

**Raspberry Pi / arm64** (Debian trixie or RPi OS trixie-class target; install
the resulting `.deb` on a matching trixie host):

```bash
PLATFORM=linux/arm64 ./docker/build-deb.sh debian:trixie
# or: make docker-deb BASE_IMAGE=debian:trixie PLATFORM=linux/arm64
```

On an amd64 host this cross-build needs Docker Buildx plus qemu/binfmt
(`docker run --privileged --rm tonistiigi/binfmt --install all` is one common
setup). Emulated arm64 builds are slow. With `PLATFORM` unset, the script uses
the host architecture. amd64 and arm64 artifacts can coexist under
`target/debian/` (stale cleanup is arch-scoped).

Default and CI: `ubuntu:26.04`. On `main`, GitHub Actions builds native `.deb`
artifacts for **amd64** (`ubuntu-26.04`) and **arm64** (`ubuntu-26.04-arm`) and
uploads them as `crban-deb-<arch>-<sha>`. The `deb` job runs inside the cached
prereqs image `ghcr.io/<owner>/crban/prereqs:ubuntu-26.04` (multi-arch). Build
or refresh that image with workflow
[`build-prereqs-image.yml`](.github/workflows/build-prereqs-image.yml)
(`workflow_dispatch`, or automatically when `docker/Dockerfile.prereqs`
changes). Bootstrap it once before the first `main` package run. Other Docker
tags (`ubuntu:24.04`, `ubuntu:22.04`, `debian:bookworm`, `debian:trixie`) are
optional suite targets — best-effort, not required for every change. If
`docker pull`/`build` cannot resolve `ubuntu:26.04`, the tag may be missing on
your registry (Hub lag or mirror); CI’s `ubuntu-26.04` / `ubuntu-26.04-arm`
runner images are separate from Docker Hub. The Docker path packages a release
binary only; it does not re-run Valgrind or privileged integration tests (use
host/`make test` or CI). The `check` job stays on the runner VM (nftables /
ipset / Valgrind), not in the prereqs container.

The package installs `/usr/bin/crban`, `man crban`, systemd templates, bash completion, examples under `/usr/share/doc/crban/examples/`, and a copy of the example Instance config at `/etc/crban/ssh.toml` (Debian conffile). It creates `/var/lib/crban` and does **not** enable any Instance. After install:

```bash
# adjust /etc/crban/ssh.toml; create Ban Set + drop rule
#   nft: examples/ssh.nft   |   ipset: examples/ssh-ipset.toml + examples/ssh.iptables
# optional: drop-in After= for Ban Set bring-up (nftables.service, ipset, …)
sudo systemctl enable --now crban@ssh.timer
sudo systemctl enable --now crban-sync@ssh.service
```

`apt remove` disables Instance units and deletes `/var/lib/crban` (Ban Ledger). `apt purge` also deletes `/etc/crban`. Upgrades keep both. See [ADR 0009](docs/adr/0009-deb-remove-drops-ban-ledger.md).

### Manual install (from source)

```bash
sudo install -m755 target/release/crban /usr/bin/crban
sudo install -d /etc/crban /var/lib/crban
sudo install -m644 examples/ssh-nft.toml /etc/crban/ssh.toml
sudo install -m644 examples/systemd/crban@.service /usr/lib/systemd/system/
sudo install -m644 examples/systemd/crban@.timer /usr/lib/systemd/system/
sudo install -m644 examples/systemd/crban-sync@.service /usr/lib/systemd/system/
sudo install -m644 examples/bash-completion/crban \
  /usr/share/bash-completion/completions/crban
sudo install -d /usr/share/man/man1
sudo install -m644 man/crban.1 /usr/share/man/man1/crban.1
sudo mandb -q
sudo systemctl daemon-reload
sudo systemctl enable --now crban@ssh.timer
sudo systemctl enable --now crban-sync@ssh.service
```

CLI reference: `man crban` (source: [`man/crban.1`](man/crban.1)).

### CLI and configuration merge

`--command` is required. Instance settings come from optional, repeatable `--config` TOML patches and/or long flags named after each TOML key (`--instance_name`, `--firewall`, `--nft_table`, …). Merge is **left-to-right argv**: each `--config` applies present keys only; later values win; flags before a patch lose to the file, flags after win. At most one `--config -` (stdin) per run. TOML format is unchanged.

Required fields after merge depend on `--command` (ADR-0014):

| Command | Required |
|---------|----------|
| `exec` | Full Instance; `ban_time_max_secs` / `exclude_networks` optional (`exclude_networks` default `[]`) |
| `sync`, `active` | `instance_name`, Ban Set, `sqlite_path` |
| `unban` | Above plus `--ipv4` |
| `history` | `instance_name`, `sqlite_path` only |

`--exclude_networks` is repeatable: first flag after a TOML list starts a new list; further flags append.

For the current shell only (no system install):

```bash
source examples/bash-completion/crban
```

Manual one-shot (`--config` is optional and repeatable; path or `-` for stdin):

```bash
sudo crban --command exec --config /etc/crban/ssh.toml

# Override one field after the file
sudo crban --command exec --config /etc/crban/ssh.toml --journal_window_secs 900

# Flags only (no --config)
sudo crban --command history \
  --instance_name ssh --sqlite_path /var/lib/crban/ssh.db

# Sync: Unban expired + re-add Elements for currently banned (e.g. after reboot / flushed set)
sudo crban --command sync --config /etc/crban/ssh.toml

# Manual Unban of one address (Active Ban → full Unban; otherwise Element delete only)
sudo crban --command unban --config /etc/crban/ssh.toml --ipv4 203.0.113.42

# Quieter runs (errors and warnings only):
sudo env RUST_LOG=warn crban --command exec --config /etc/crban/ssh.toml
```

Default log filter is `info` on **stderr** only (`exec` / `sync` / `unban` write no stdout on success). Overlapping runs for the same Instance are serialized with a non-blocking file lock.

### Status commands

```bash
# Active Bans (Ban Ledger `ban_clock > 0`); warns on stderr if an Element is missing
sudo crban --command active --config /etc/crban/ssh.toml

# Unban History (Ban Ledger `ban_clock < 0`); Ban Ledger only
sudo crban --command history --config /etc/crban/ssh.toml

# Optional: Unix seconds instead of default local YYYY-MM-DDThh:mm:ss
sudo env DATE_FORMAT=%s \
  crban --command active --config /etc/crban/ssh.toml
sudo env DATE_FORMAT=%s \
  crban --command exec --config /etc/crban/ssh.toml
```

### Monitoring Ban Set / Ban state

**Nft Set** names below match [`examples/ssh-nft.toml`](examples/ssh-nft.toml) (`ip filter` / `crban_ssh`). Adjust table and set to your config.

```bash
# Set definition and current Elements (banned IPv4 addresses)
sudo nft list set ip filter crban_ssh

# Compact element list only
sudo nft -j list set ip filter crban_ssh | jq '.nftables[] | select(.set) | .set.elem'

# Table overview (sets, chains, rules)
sudo nft list table ip filter

# Rules that reference the set
sudo nft list table ip filter | grep -n crban_ssh

# Element count (JSON; needs jq)
sudo nft -j list set ip filter crban_ssh \
  | jq '[.nftables[] | select(.set != null) | .set.elem // [] | length] | add // 0'
```

**Ipset** names below match [`examples/ssh-ipset.toml`](examples/ssh-ipset.toml) (`crban_ssh`).

```bash
# Set header (type/family/extensions) and Members (Elements)
sudo ipset list crban_ssh

# Members only
sudo ipset list crban_ssh -o save | grep '^add '
```

**Ban Ledger** (same for either backend); table name = `instance_name`:

```bash
# Active / expired ban clocks (positive):
sqlite3 /var/lib/crban/ssh.db \
  "SELECT printf('%d.%d.%d.%d', ipv4>>24&255, ipv4>>16&255, ipv4>>8&255, ipv4&255) AS ip,
          violations_count,
          datetime(ban_clock, 'unixepoch') AS ban_until_utc
   FROM ssh
   WHERE ban_clock > 0
   ORDER BY ban_clock;"

# Unban History (negative ban_clock = -unix_secs of last Unban):
sqlite3 /var/lib/crban/ssh.db \
  "SELECT printf('%d.%d.%d.%d', ipv4>>24&255, ipv4>>16&255, ipv4>>8&255, ipv4&255) AS ip,
          violations_count,
          datetime(-ban_clock, 'unixepoch') AS last_unban_utc
   FROM ssh
   WHERE ban_clock < 0
   ORDER BY ban_clock;"

# Timer / last oneshot result
systemctl status crban@ssh.timer crban@ssh.service
journalctl -u crban@ssh.service -n 50 --no-pager
```

## Integration tests

Need root (or sufficient caps/groups) for Ban Set netlink and a readable system journal.
`make test` creates the Ban Set fixtures if missing (`nft` table/set `crban_test` /
`crban_addrs`, plain Ipset `crban_test`, and timeout Ipset `crban_test_timeout`),
then runs the suite with your user `PATH`/`HOME` so rustup's `cargo` is found:

```bash
make test
```

Equivalent manual setup (if invoking `cargo test --features integration` directly):

```bash
sudo nft add table ip crban_test
sudo nft add set ip crban_test crban_addrs '{ type ipv4_addr; }'
sudo ipset create crban_test hash:ip family inet
sudo ipset create crban_test_timeout hash:ip family inet timeout 5
sudo env "PATH=$PATH" "HOME=$HOME" \
  CRBAN_TEST_NFT_TABLE=crban_test \
  CRBAN_TEST_NFT_SET=crban_addrs \
  CRBAN_TEST_IPSET=crban_test \
  CRBAN_TEST_JOURNAL_UNIT=systemd-journald.service \
  cargo test --features integration
```

When `CRBAN_TEST_IPSET` is set, the suite also expects `{name}_timeout` (e.g.
`crban_test_timeout`) for the resolve-reject path.

That suite includes nft and ipset Element round-trips (plus resolve reject of a timeout-enabled Ipset when `CRBAN_TEST_IPSET` is set), journal reads, `--command active` / `history` status tests, `--command exec` Ban (including `exclude_networks`), `--command sync` Ban Ledger ↔ Ban Set repair, and `--command unban` (Active Ban and not-banned paths).

Normal `cargo test` / `check.sh` never compiles these privileged tests.

Tests must run single-threaded (`RUST_TEST_THREADS=1` via `.cargo/config.toml`,
or `--test-threads 1`). Do not raise that above 1: Ban Ledger log-capture tests
use a process-global logger without locks and can race under parallel harness
threads.

## License

This project is licensed under the [MIT License](LICENSE).

By contributing, you agree that your contributions will be licensed under the same MIT License.
