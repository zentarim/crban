# Installation

## Operator setup

crban does **not** create Ban Sets or drop/reject rules. Before it can Ban, you must provide:

1. A Ban Set named in the Instance config:
   - **nft:** an `ip` family nftables table and set, plus a chain/rule that drops or rejects traffic matching that set.
   - **ipset:** a plain `hash:ip family inet` Ipset **without** `timeout`, `counters`, or `skbinfo`, plus an iptables (or equivalent) rule matching that set.
2. A systemd oneshot + timer (or equivalent) that runs `crban --command exec --config …` with enough privilege for the Ban Set backend and journal (often `CAP_NET_ADMIN` / root, and journal read access).
3. A writable directory for `sqlite_path` and the Ban Ledger table lock file `{sqlite_path}.<instance_name>.lock` (ADR-0018).

Choose the realization with required `firewall = "nft"` or `firewall = "ipset"`. For `exec`, nft needs `nft_table` / `nft_set`; ipset needs `ipset`. After merge, keys for the opposite backend are ignored (ADR-0014).

Optional `exclude_networks` lists IPv4 CIDR prefixes (Excluded Networks) whose addresses are never Banned when Occurrences reach the threshold. Addresses already banned stay banned if you add them to the list later — timer `exec` and `sync` only Unban on expiry; use `--command unban` to clear manually (ADR-0012).

## Example nftables objects

Declarative ruleset (table + set + drop rule), aligned with [`examples/ssh-nft.toml`](../examples/ssh-nft.toml):

- [`examples/ssh.nft`](../examples/ssh.nft)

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

## Persist with nftables (Debian/Ubuntu)

Install `nftables` if needed, put the operator ruleset where `nftables.service`
loads it (`/etc/nftables.conf` by default), then enable boot restore:

```bash
# 1. Install (often already present)
sudo apt-get update
sudo apt-get install -y nftables

# 2. Install the example ruleset (merge into an existing /etc/nftables.conf
#    instead if the host already has policy — do not overwrite blindly)
sudo install -m644 examples/ssh.nft /etc/nftables.conf

# 3. Load now and enable boot restore
sudo systemctl enable --now nftables.service
```

After reboot, `nftables.service` restores the empty/plain `crban_ssh` set and
the drop rule. The next timer `exec` re-adds Ban Ledger Elements into the set
(ADR-0019). Optionally enable Sync with an `After=` on that bring-up so they
return before the first tick:

```bash
# /etc/systemd/system/crban-sync@ssh.service.d/after-nftables.conf
# [Unit]
# After=nftables.service

sudo systemctl enable --now crban-sync@ssh.service
```

Do not rely on saving the live ruleset alone to keep banned Elements across
reboot while crban is running: Ban Clock / Elements belong in the Ban Ledger;
`exec` (or Sync) re-adds them. Update `/etc/nftables.conf` only when you change the
operator-owned set shape or nft policy (not after every Ban).

## Example ipset / iptables objects

- [`examples/ssh-ipset.toml`](../examples/ssh-ipset.toml) — Instance config with `firewall = "ipset"`
- [`examples/ssh.iptables`](../examples/ssh.iptables) — create `crban_ssh` + INPUT drop match
- [`examples/ssh-ipset-half-day.toml`](../examples/ssh-ipset-half-day.toml) — Ipset Instance for hourly pauses between login attempts (half-day Journal Window, one-day first Ban)
- [`examples/ssh-ipset-half-day.iptables`](../examples/ssh-ipset-half-day.iptables) — create `crban_ssh_half_day` + INPUT drop match
- [`examples/ssh-ipset-hour.toml`](../examples/ssh-ipset-hour.toml) — Ipset Instance for one failed password in the last hour (one-day first Ban, 30-minute timer)
- [`examples/ssh-ipset-hour.iptables`](../examples/ssh-ipset-hour.iptables) — create `crban_ssh_hour` + INPUT drop match

```bash
sudo sh examples/ssh.iptables
```

If INPUT already has rules on the host, merge the `crban_ssh` set and drop match into your policy instead of running this blindly.

Equivalent one-shot commands:

```bash
sudo ipset create crban_ssh hash:ip family inet
sudo iptables -I INPUT -m set --match-set crban_ssh src -j DROP
```

## Persist with iptables-persistent + ipset-persistent (Debian/Ubuntu)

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
the INPUT match. The next timer `exec` re-adds Ban Ledger Elements into the set
(ADR-0019). Optionally enable Sync with an `After=` on that bring-up so they
return before the first tick:

```bash
# /etc/systemd/system/crban-sync@ssh.service.d/after-netfilter.conf
# [Unit]
# After=netfilter-persistent.service

sudo systemctl enable --now crban-sync@ssh.service
```

Do not rely on `netfilter-persistent save` alone to keep banned Elements across
reboot while crban is running: Ban Clock / Elements belong in the Ban Ledger;
`exec` (or Sync) re-adds them. Save again only when you change the operator-owned set shape
or iptables policy (not after every Ban).

## Example config and systemd units

- [`examples/ssh-nft.toml`](../examples/ssh-nft.toml) — Instance config (nft default path)
- [`examples/ssh.nft`](../examples/ssh.nft) — nftables table / set / drop rule for that Instance
- [`examples/ssh-ipset.toml`](../examples/ssh-ipset.toml) — Instance config (ipset path)
- [`examples/ssh.iptables`](../examples/ssh.iptables) — ipset + iptables drop for that Instance
- [`examples/ssh-ipset-half-day.toml`](../examples/ssh-ipset-half-day.toml) — Instance config (ipset, half-day Journal Window; hourly pauses between attempts)
- [`examples/ssh-ipset-half-day.iptables`](../examples/ssh-ipset-half-day.iptables) — ipset + iptables drop for the half-day Journal Window Instance
- [`examples/ssh-ipset-hour.toml`](../examples/ssh-ipset-hour.toml) — Instance config (ipset, one-hour Journal Window; one failure bans for a day)
- [`examples/ssh-ipset-hour.iptables`](../examples/ssh-ipset-hour.iptables) — ipset + iptables drop for the one-hour Journal Window Instance
- [`examples/systemd/crban@.service`](../examples/systemd/crban@.service) — oneshot template (`exec`)
- [`examples/systemd/crban@.timer`](../examples/systemd/crban@.timer) — timer template
- [`examples/systemd/crban@ssh-ipset-half-day.timer`](../examples/systemd/crban@ssh-ipset-half-day.timer) — concrete hourly Instance Timer for the half-day example (ADR-0016)
- [`examples/systemd/crban@ssh-ipset-hour.timer`](../examples/systemd/crban@ssh-ipset-hour.timer) — concrete 30-minute Instance Timer for the one-hour example (ADR-0016)
- [`examples/systemd/crban-sync@.service`](../examples/systemd/crban-sync@.service) — optional boot Sync oneshot (restore Elements before the first timer `exec`; add your own `After=` for Ban Set bring-up)
- [`examples/bash-completion/crban`](../examples/bash-completion/crban) — bash completion for `--command`, `--config`, Instance long flags, and `--ipv4`

## Debian package (recommended)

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
[`build-prereqs-image.yml`](../.github/workflows/build-prereqs-image.yml)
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

The package installs `/usr/bin/crban`, `man crban`, systemd templates, bash completion, examples under `/usr/share/doc/crban/examples/`, and example Instance configs at `/etc/crban/ssh.toml` (nft), `/etc/crban/ssh-ipset-half-day.toml` (ipset half-day Journal Window), and `/etc/crban/ssh-ipset-hour.toml` (ipset one-hour Journal Window) as Debian conffiles. It creates `/var/lib/crban` and does **not** enable any Instance. After install:

```bash
# adjust /etc/crban/ssh.toml; create Ban Set + drop rule
#   nft: examples/ssh.nft   |   ipset: examples/ssh-ipset.toml + examples/ssh.iptables
# half-day ipset alternative (hourly pauses between attempts): /etc/crban/ssh-ipset-half-day.toml + examples/ssh-ipset-half-day.iptables
#   then enable crban@ssh-ipset-half-day.timer (hourly, shipped by the package, ADR-0016) /
#   crban-sync@ssh-ipset-half-day.service instead
# one-hour ipset alternative (one failure in the last hour): /etc/crban/ssh-ipset-hour.toml + examples/ssh-ipset-hour.iptables
#   then enable crban@ssh-ipset-hour.timer (every 30 minutes, shipped by the package, ADR-0016) /
#   crban-sync@ssh-ipset-hour.service instead
# optional: drop-in After= for Ban Set bring-up (nftables.service, ipset, …)
sudo systemctl enable --now crban@ssh.timer
sudo systemctl enable --now crban-sync@ssh.service
```

`apt remove` disables Instance units and deletes `/var/lib/crban` (Ban Ledger). `apt purge` also deletes `/etc/crban`. Upgrades keep both. See [ADR 0009](adr/0009-deb-remove-drops-ban-ledger.md).

## Manual install (from source)

```bash
sudo install -m755 target/release/crban /usr/bin/crban
sudo install -d /etc/crban /var/lib/crban
sudo install -m644 examples/ssh-nft.toml /etc/crban/ssh.toml
sudo install -m644 examples/ssh-ipset-half-day.toml /etc/crban/ssh-ipset-half-day.toml
sudo install -m644 examples/ssh-ipset-hour.toml /etc/crban/ssh-ipset-hour.toml
sudo install -m644 examples/systemd/crban@.service /usr/lib/systemd/system/
sudo install -m644 examples/systemd/crban@.timer /usr/lib/systemd/system/
sudo install -m644 examples/systemd/crban@ssh-ipset-half-day.timer /usr/lib/systemd/system/
sudo install -m644 examples/systemd/crban@ssh-ipset-hour.timer /usr/lib/systemd/system/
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

CLI reference: `man crban` (source: [`man/crban.1`](../man/crban.1)).
