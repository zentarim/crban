# crban — Technical Specification

Specification for implementers. Domain language lives in [`CONTEXT.md`](../CONTEXT.md). Architecture decisions live in [`docs/adr/`](./adr/).

crban is a simple Rust one-shot binary (a highly simplified fail2ban analogue) driven by a systemd timer. Each run: Unban expired addresses, scan recent systemd journal messages for one Instance, count IPv4 Occurrences, Ban addresses that reach the threshold, persist state in SQLite, enforce via Ban Set Elements (Nft Set or Ipset).

---

## 1. Goals and non-goals

### Goals

- One binary invocation processes exactly one Instance from merged CLI and TOML configuration (ADR-0014).
- Read journal messages for a configured unit over a lookback Journal Window.
- Match messages with a configured regexp; capture IPv4 via named group `ipv4`.
- Ban by adding an Element to an existing Ban Set (Nft Set via nftables, or Ipset).
- Track Violations and Ban Duration in a Ban Ledger (SQLite).
- Unban when Ban Clock (`ban_clock`) has passed (`0 < ban_clock <= now`).

### Non-goals (v1)

- Creating Ban Sets, tables, chains, or drop/reject rules (see ADR-0001, ADR-0010).
- IPv6.
- Multiple Instances per config file or per process.
- Persistent journal cursor / exactly-once line processing.
- Free-form ban-duration expression language.
- A long-running daemon (timer + oneshot only).
- Cargo feature-gated Ban Set backends (both FFI stacks always linked — ADR-0010).
- Shelling out to the `ipset` CLI (IPSET netlink via libmnl — ADR-0010).

---

## 2. Runtime model

1. systemd timer triggers a oneshot service.
2. Service runs: `crban --command exec --config /path/to/instance.toml`.
3. Process exits when the run completes (success or failure).
4. Overlapping runs for the same Instance are serialized with a file lock (ADR-0004).

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success (including “nothing banned/unbanned”) |
| non-zero | Config/parse error, lock failure, missing/invalid Ban Set, Ban Set backend error, or Ban Ledger error |

### Logging

All log output (errors, warnings, informational, debug) **must** go to **stderr**. Do not write logs to stdout. stdout is reserved for machine-readable command output (`active` / `history` TSV). `exec` and `sync` produce no stdout on success.

Default log filter when `RUST_LOG` is unset: **`info`** (via `env_logger`), so Ban/Unban/Sync summaries and per-address Ban/Unban lines appear by default. Operators set `RUST_LOG=warn` (or `error`) to quiet routine detail, or `debug`/`trace` for finer diagnostics.

---

## 3. CLI

```
crban --command <exec|sync|active|history|unban>
      [--config <path.toml>]...
      [--instance_name <name>]
      [--firewall <nft|ipset>]
      [--nft_table <name>] [--nft_set <name>] [--ipset <name>]
      [--journal_unit <unit>] [--journal_window_secs <n>]
      [--max_occurrence_count <n>]
      [--ban_time_secs <n>] [--ban_time_factor <f>] [--ban_time_max_secs <n>]
      [--regexp <pattern>] [--sqlite_path <path>]
      [--exclude_networks <cidr>]...
      [--ipv4 <dotted-quad>]
```

Flags may appear in any order; **merge order is left-to-right argv** (ADR-0014). Each `--config` applies that TOML document’s **present keys only** at that position. Later values replace earlier. CLI flags before a `--config` lose to the file; CLI flags after win. TOML format is unchanged (not OpenConnect option-line files).

### Global flags

- `--command` — required (no default). Values:
  - `exec` — Restore/Unban/Ban oneshot (timer path); re-adds missing Elements for currently banned rows (ADR-0019).
  - `sync` — Unban expired Active Bans, then ensure Elements for currently banned rows (ADR-0008). No journal read.
  - `active` — list Active Bans from the Ban Ledger; verify Elements in the Ban Set (ADR-0006).
  - `history` — list Unban History from the Ban Ledger only.
  - `unban` — manual Unban of one IPv4 address (ADR-0011). Requires `--ipv4`. No journal read.
- `--config` — optional, repeatable. Each value is a filesystem path to an Instance TOML patch, or `-` to read one patch from **stdin**. At most one `--config -` per invocation. Omitted when all required fields are supplied via other flags.
- `--ipv4` — required with `unban` and rejected with any other `--command`. One dotted-quad per run; invalid address fails before lock/Ban Set work.
- `--help` / `--version` — print help or version and exit.

### Instance flags (long only; no short forms)

Every Instance TOML key (§4) has a CLI flag of the same name: `--instance_name`, `--firewall`, `--nft_table`, `--nft_set`, `--ipset`, `--journal_unit`, `--journal_window_secs`, `--max_occurrence_count`, `--ban_time_secs`, `--ban_time_factor`, `--ban_time_max_secs`, `--regexp`, `--sqlite_path`, `--exclude_networks`. `--exclude_networks` is repeatable (see §4). Unknown flags are rejected.

### Required fields after merge

| `--command` | Required after merge |
|-------------|----------------------|
| `exec` | Full Instance (§4 fields for timer path); `ban_time_max_secs`, `exclude_networks`, and `instance_name` optional (`exclude_networks` defaults to `[]`; `instance_name` defaults to `crban`) |
| `sync`, `active` | Ban Set (`firewall` + backend keys), `sqlite_path` (`instance_name` defaults to `crban`) |
| `unban` | Same as `sync` / `active`, plus `--ipv4` |
| `history` | `sqlite_path` only (`instance_name` defaults to `crban`) |

Extra merged keys for leaner commands are allowed and ignored (e.g. `journal_unit` on `history`).

### Command behavior (unchanged)

- `active` / `history` write a TSV table to **stdout** (header + rows). Logs and drift warnings go to **stderr**.
- Time cells and Ban/Unban log timestamps (`ban_clock=`, `unbanned_at=`) use `strftime` in **host local** time (ADR-0015). If `DATE_FORMAT` is unset, the pattern is `%Y-%m-%dT%H:%M:%S` (local `YYYY-MM-DDThh:mm:ss`, no zone tag). If set, that pattern is used in local time (`DATE_FORMAT=%s` → raw Unix seconds). Empty / invalid → non-zero exit. `duration_secs=` and `Unban in` stay decimal durations.
- Read commands take the same per-Instance exclusive non-blocking lock as `exec` / `sync`, do not bootstrap a missing Ban Ledger, and fail if the Ban Set cannot be listed (`active` only).
- `sync` uses the same lock and Ban Ledger bootstrap as `exec`; fail-fast on Ban Set/ledger errors; stderr `info` reports `unbanned=` and `ensured=`.
- `unban` uses the same lock and Ban Ledger bootstrap as `exec` / `sync`; fail-fast on Ban Set/ledger errors; no stdout on success; stderr `info` only. Idempotent exit `0`: **Active Ban** (`ban_clock > 0`) → full Unban (Ban Set delete then Unban History); otherwise Ban Set delete only (no Ban Ledger rewrite).

---

## 4. Configuration (TOML and CLI)

One merged Instance configuration = one Instance. Values may come from `--config` TOML patches (present keys only per file), Instance long flags (§3), or both; merge order is argv left-to-right (ADR-0014). A standalone TOML file may still contain all fields (timer / systemd path). Suggested field names:

| Field | Type | Required for `exec` | Description |
|-------|------|---------------------|-------------|
| `instance_name` | string | no | Instance identity; also Ban Ledger table name. Default `crban`. Must match `^[A-Za-z_][A-Za-z0-9_]*$` and be at most 64 characters. |
| `firewall` | string | yes | Ban Set realization: `"nft"` or `"ipset"`. |
| `nft_table` | string | when `firewall = "nft"` | nftables table name (`ip` family is hardcoded). |
| `nft_set` | string | when `firewall = "nft"` | nftables set name within that table. |
| `ipset` | string | when `firewall = "ipset"` | Ipset Ban Set name. |
| `journal_unit` | string | yes | systemd unit name to filter journal entries |
| `journal_window_secs` | u64 | yes | Journal Window lookback length in seconds; must be ≥ 1 |
| `max_occurrence_count` | u64 | yes | Ban when in-window Occurrence count `>=` this value; must be ≥ 1 |
| `ban_time_secs` | u64 | yes | Base Ban Duration in seconds; must be ≥ 1 |
| `ban_time_factor` | f64 | yes | Multiplier ≥ 1.0 for exponential growth |
| `ban_time_max_secs` | u64 | no | Optional cap on Ban Duration; if set, must be ≥ 1 |
| `regexp` | string | yes | PCRE2 pattern with named capture group `ipv4` (ADR-0017) |
| `sqlite_path` | string | yes | Path to Ban Ledger database file |
| `exclude_networks` | string array | no | Excluded Networks: IPv4 CIDR strings (`a.b.c.d/n`, `n` in `0..=32`). Bare host without `/` rejected; non-zero host bits → load error. Missing or `[]` = none. Overlaps allowed. IPv6 rejected. Ban-only gate (ADR-0012). |

For `sync`, `active`, and `unban`, only Ban Set fields and `sqlite_path` are required after merge (§3). For `history`, only `sqlite_path`. Omitted `instance_name` defaults to `crban` (ADR-0020).

### Ban Set keys after merge (ADR-0010, ADR-0014)

- `firewall` is required when a Ban Set is needed: `"nft"` or `"ipset"` (no default; missing key is an error for those commands).
- `firewall = "nft"`: require non-empty `nft_table` and `nft_set`.
- `firewall = "ipset"`: require non-empty `ipset`.
- Build Ban Set identity from the **final** merged `firewall`. Keys for the opposite backend are **ignored** (no mutual-exclusion error on leftovers from patches or lean TOML).

### `exclude_networks` merge (ADR-0014)

- TOML array value assigns the **whole** list.
- CLI: the first `--exclude_networks` after a TOML patch (or after an earlier list) **starts a new list**; further `--exclude_networks` flags **append** to that list.
- Default when unset after merge: `[]`.

### Hardcoded / omitted

- **nft family**: always `ip` (IPv4). Not configurable.
- **Ipset constraints**: only plain `hash:ip` / `family inet` **without timeout** (Ban Clock owns expiry). Wrong type/family or timeout-enabled → fail at resolve.
- **Match rule description**: omitted (operator’s nftables or iptables ruleset owns policy).

### Example (nft)

```toml
firewall = "nft"
nft_table = "filter"
nft_set = "crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 5
ban_time_secs = 3600
ban_time_factor = 2.5
ban_time_max_secs = 604800
regexp = 'Failed password for .* from (?<ipv4>\\d+\\.\\d+\\.\\d+\\.\\d+) port \\d+'
sqlite_path = "/var/lib/crban/ssh.db"
```

### Example (ipset)

```toml
firewall = "ipset"
ipset = "crban_ssh"
journal_unit = "ssh.service"
journal_window_secs = 600
max_occurrence_count = 5
ban_time_secs = 3600
ban_time_factor = 2.5
ban_time_max_secs = 604800
regexp = 'Failed password for .* from (?<ipv4>\\d+\\.\\d+\\.\\d+\\.\\d+) port \\d+'
sqlite_path = "/var/lib/crban/ssh.db"
```

---

## 5. Types

| Concept | Type | Notes |
|---------|------|--------|
| IPv4 Address | `u32` | Integer host identity (not string). Canonical storage form. |
| Occurrence counter (in-memory) | `u64` | Per run, per address, within Journal Window |
| `violations_count` | `u64` | Persisted; incremented by 1 on each Ban |
| `ban_clock` | `i64` | Ban Clock: `> 0` expiry (Unix seconds); `< 0` Unban History (`-now` at Unban); **`0` = no expiry and no history** |
| `now` | `u64` | Unix seconds at run start (use consistently for the run) |

---

## 6. Ban Ledger (SQLite)

- Crate: **rusqlite** `0.40.1` with feature **`bundled`** (compile SQLite into the binary; do not link system `libsqlite3`).
- crban creates the DB file, Instance table, and indexes if missing (ADR-0003).
- Table name = `instance_name`.
- SQLite `INTEGER` is signed 64-bit (`i64`). Domain: `u32` / `u64` for unsigned columns (convert at this boundary); `i64` for Ban Clock (ADR-0003, ADR-0005).

### Schema

```sql
CREATE TABLE IF NOT EXISTS "<instance_name>" (
  ipv4 INTEGER PRIMARY KEY NOT NULL,  -- domain u32; stored as SQLite INTEGER (i64)
  violations_count INTEGER NOT NULL,  -- domain u64; stored as SQLite INTEGER (i64)
  ban_clock INTEGER NOT NULL          -- domain i64; >0 expiry; <0 Unban History; 0 = neither
);

CREATE INDEX IF NOT EXISTS "idx_<instance_name>_ban_clock"
  ON "<instance_name>" (ban_clock);
```

### Integer boundary (ADR-0003)

- **Write (`u64` / `u32` → bind as `i64`):** if the unsigned value is greater than `i64::MAX`, clamp to `i64::MAX` and log a warning to stderr (include Instance, column, original value, clamped value). `u32` IPv4 always fits. Ban Clock binds as `i64` directly (positive expiry from `now + duration`, or `-now` for Unban History). When deriving `-now`, if `now` exceeds `i64::MAX`, clamp `now` to `i64::MAX` before negating (and warn).
- **Read unsigned columns (`i64` → domain):** if the stored `INTEGER` is negative, or cannot represent the domain type (e.g. `ipv4` outside `0..=u32::MAX`), fail the run (non-zero). Emit a human-readable stderr diagnostic with: Instance name, `sqlite_path`, table name, column name, IPv4 key (dotted quad, or `n/a` if the primary key itself is invalid), `raw_i64`, expected constraint, and a copy-paste SQL hint (`UPDATE` / `DELETE`) so an operator can repair the row manually.
- **Read Ban Clock:** accept any `i64` as domain `ban_clock` (sign regimes are meaningful; ADR-0005).

### Queries (logical)

- **Currently banned?** `SELECT ban_clock FROM ... WHERE ipv4 = ?` → banned iff `ban_clock > now` (Unban History and `0` are never currently banned for realistic `now`).
- **Expired rows:** `SELECT ipv4 FROM ... WHERE ban_clock > 0 AND ban_clock <= now`.
- **After Ban:** upsert row; `violations_count = old + 1` (or `1` if insert); set `ban_clock = now + duration` (positive).
- **After Unban:** set `ban_clock = -now` (Unban History); leave `violations_count` unchanged. Ban and Unban never write `ban_clock = 0`; zero remains a valid read-time regime only.

---

## 7. Ban Set backends

Both backends are always compiled and linked (ADR-0010). Workflow talks only to a shared Ban Set trait: `resolve`, `add_element`, `delete_element`, `list_elements`. Ban Set identity is held in the backend constructed from config (not passed on each call).

### 7.1 Nft Set (`firewall = "nft"`)

- Access via **libnftnl** (FFI).
- Family: **`ip`** (hardcoded).
- Target: set `nft_table` / `nft_set`.
- Set must already exist; if missing → fail non-zero (ADR-0001).

### 7.2 Ipset (`firewall = "ipset"`)

- Access via **libmnl** + **IPSET netlink** (FFI), mirroring the nft stack’s access model (in-memory LIST dump; no temp files / print path).
- Target: named set `ipset`.
- At `resolve`: set must exist; type must be `hash:ip`; family must be `inet`; **timeout, counters, and skbinfo must not be enabled**. Otherwise fail non-zero with a clear error.
- crban does not create or destroy Ipsets.

### 7.3 Common Element semantics

- crban does not create tables, sets, chains, or verdict/match rules.
- **Ban add is idempotent:** if the IPv4 Element is already in the Ban Set, treat that as success and continue to the Ban Ledger write (ADR-0004 drift tolerance).
- **Unban delete is idempotent:** if the IPv4 Element is already absent from the Ban Set, treat that as success and continue to write Unban History (`ban_clock = -now`) in the Ban Ledger (ADR-0004).

---

## 8. Journal

- Access via **libsystemd** (FFI).
- Filter: configured `journal_unit` (unit match equivalent to `_SYSTEMD_UNIT=`).
- Time range: `[now - journal_window_secs, now]` (inclusive bounds as supported by the API).
- For each entry, read **MESSAGE** only; apply `regexp` with global matching.
- No persistent cursor; overlapping windows may recount lines (acceptable given Ban gating).

### Regexp rules

- PCRE2 syntax in byte mode (no UTF), compiled with JIT when available (ADR-0017). Lookaround and backreferences are allowed. MESSAGE bytes are matched as-is, including non-UTF-8 ones.
- Must define named group **`ipv4`**.
- Each match with a parseable IPv4 in `ipv4` → one Occurrence for that address.
- Missing / empty / invalid `ipv4` → skip match (do not fail the run).
- A PCRE2 match error (e.g. match limit from catastrophic backtracking) → `warn`, skip the rest of that MESSAGE (do not fail the run).
- One MESSAGE may produce multiple Occurrences (several matches and/or several addresses).

---

## 9. Ban Duration

Using the **pre-Ban** `violations_count` (ledger value before this Ban) as the exponent:

```
duration = ban_time_secs * ban_time_factor.pow(violations_count)
if ban_time_max_secs is set:
  duration = min(duration, ban_time_max_secs)
violations_count = violations_count + 1   -- or 1 if insert
ban_clock = now + duration_as_u64_secs   -- positive i64 Ban Clock (clamp at boundary if needed)
```

Equivalently, after incrementing, duration is `ban_time_secs * ban_time_factor^(violations_count - 1)`. First Ban (prior count `0`) equals `ban_time_secs`. Use saturating / explicit overflow handling so duration fits in `u64` seconds before conversion to Ban Clock. When persisting `ban_clock` / `violations_count`, apply the Ban Ledger integer boundary (ADR-0003 / §6).

---

## 10. Run workflow

Let `now` be Unix seconds at process start.

### 10.1 Startup

1. Walk argv left-to-right (ADR-0014): apply `--config` TOML patches (present keys only), Instance long flags, `--command`, and `--ipv4`; reject unknown flags and more than one `--config -`.
2. Finalize merged configuration for `--command`: command-scoped required checks (§3); validate ranges (`journal_window_secs`, `max_occurrence_count`, and `ban_time_secs` each ≥ 1; `ban_time_factor` ≥ 1.0; if `ban_time_max_secs` is set, it is ≥ 1); `exclude_networks` CIDR entries per §4; Ban Set keys per §4 (opposite-backend keys ignored).
3. Validate `instance_name` (`^[A-Za-z_][A-Za-z0-9_]*$`, length ≤ 64); for `exec`, compile regexp and ensure named group `ipv4` exists.
4. Acquire the **Ban Ledger table lock** at `{sqlite_path}.<instance_name>.lock` (exclusive, non-blocking; ADR-0018). If the lock is held or cannot be created → exit non-zero.
5. Open Ban Ledger; `CREATE TABLE IF NOT EXISTS` / indexes (when the command bootstraps the ledger).
6. Resolve Ban Set from merged config; fail if missing or invalid (ADR-0001, ADR-0010).
7. `exec` only — **Restore pass** (ADR-0019): list the Ban Set's Elements once (ipset reuses the resolve dump), then for each Ban Ledger row with `ban_clock > now` whose Element is absent, add it. Do **not** change Ban Clock or `violations_count`; Elements with no currently banned row are left alone. Log `instance=… restore ipv4=…` at `info` per address and a `warn` summary when any Element was restored. Fail-fast on Ban Set/ledger error.

### 10.2 Unban pass (first — ADR-0002)

For each ledger row with `0 < ban_clock <= now`:

1. Remove Element from Ban Set (ADR-0004: Ban Set first).
2. Set `ban_clock = -now` (Unban History) in Ban Ledger.
3. On Ban Set failure: do not update ledger; fail the run.
4. On ledger failure after Ban Set success: fail the run (drift possible; next run must tolerate).

### 10.3 Journal scan / Ban pass

In-memory state (fresh each run):

- `counts: Map<u32, u64>` — Occurrence counts
- `banned_this_run: Set<u32>` — addresses Banned in this invocation (starts **empty**)

For each journal MESSAGE in the Journal Window (oldest→newest or any order; counting is commutative):

1. Globally match `regexp`.
2. For each valid `ipv4` capture → parse to `u32` → `counts[ip] += 1`.
3. If `ip ∈ banned_this_run` → skip Ban handling for this address (still may count further Occurrences; optional).
4. Else if `counts[ip] >= max_occurrence_count`:
   - If `ip` is in any Excluded Network (`exclude_networks`) → skip Ban (no Element, no Violation, no Ban Clock rewrite); log once per address per run at `info` (`instance=… exclude ipv4=…`).
   - Else load ledger row (if any). If `ban_clock > now` → already banned → skip Ban (do not bump violations / refresh Ban Clock).
   - Else perform **Ban**:
     1. Compute new `violations_count` and positive `ban_clock` (Ban Duration).
     2. Add Element to Ban Set (Ban Set first).
     3. Upsert Ban Ledger.
     4. Insert `ip` into `banned_this_run`.
     5. On failure: same rules as ADR-0004.

### 10.4 Sync workflow (`--command sync` — ADR-0008)

Same startup as §10.1 (lock, bootstrap Ban Ledger, resolve Ban Set). Then:

1. **Unban pass** — identical to §10.2 (expired Active Bans only; ADR-0012).
2. **Ensure pass** — for each Ban Ledger row with `ban_clock > now`, idempotently add the Element to the Ban Set. Do **not** change Ban Clock or `violations_count`. Already-present Element → success. Elements in the Ban Set with no currently banned row are left alone.
3. Fail-fast on the first Ban Set/ledger error (no best-effort continue).
4. `exec` runs the diff-based Restore pass instead (§10.1 step 7, ADR-0019); Sync re-adds every currently banned Element and counts already-present ones in `ensured=`.

**Sync / `exec` Unban caveat (ADR-0012):** Neither Sync nor the timer `exec` Unban pass removes an address merely because it was added to `exclude_networks` between runs. An already-banned address that later matches an Excluded Network stays banned until Ban Clock expiry or `--command unban`.

### 10.5 Shutdown

Release lock; exit `0` if all steps succeeded.

---

## 11. Consistency and locking (ADR-0004)

| Step | Order | On failure |
|------|-------|------------|
| Ban | Ban Set add → ledger upsert | Ban Set fail → no ledger write; **already-present Element → success**; ledger fail after Ban Set → exit non-zero |
| Unban | Ban Set delete → ledger `ban_clock = -now` | Ban Set fail → no ledger write; **already-absent Element → success**; ledger fail after Ban Set → exit non-zero |
| Sync ensure | Ban Set add only | Ban Set fail → exit non-zero; **already-present Element → success**; Ban Ledger unchanged |

- No two-phase commit across Ban Set and SQLite.
- File lock prevents interleaved Ban/Unban/Sync on the same Instance.

---

## 12. Tech stack

| Concern | Choice |
|---------|--------|
| Language | Rust |
| Ban Ledger | `rusqlite` `0.40.1` with `bundled` |
| Nft Set | `libnftnl` via FFI |
| Ipset | `libmnl` (IPSET netlink) via FFI |
| journal | `libsystemd` via FFI |
| Regexp | PCRE2 (`libpcre2-8`) via `pcre2` `0.2.11`, byte mode + JIT (ADR-0017) |
| Config | TOML |
| Scheduling | systemd timer + oneshot service |
| Privileged tests | Cargo feature `integration` (not default); see plan / README |

---

## 13. Operator prerequisites

Before crban can Ban effectively, the operator must provide (outside this binary):

1. A Ban Set named in config:
   - **nft:** an `ip` family nftables table and set, plus a chain/rule that drops/rejects traffic matching that set.
   - **ipset:** a plain `hash:ip family inet` Ipset **without timeout/counters/skbinfo**, plus an iptables (or equivalent) rule that matches that set for drop/reject. On Debian/Ubuntu-style hosts, `iptables-persistent` may be used together with `ipset-persistent` (via `netfilter-persistent`): install both, `systemctl enable --now netfilter-persistent.service`, load the operator set/rules (e.g. `examples/ssh.iptables`), then `netfilter-persistent save`. Pair with Sync and `After=netfilter-persistent.service` so Elements return from the Ban Ledger (README has a full ssh example).
2. systemd unit + timer invoking `crban --command exec --config ...` with sufficient privileges (e.g. CAP_NET_ADMIN / root as required for Ban Set backends and journal). `exec` restores Elements lost across reboot on its first tick after the Ban Set exists (ADR-0019); the optional boot Sync oneshot (`crban-sync@.service`) restores them before that tick (ADR-0008). Shipped `crban@.service` / `crban-sync@.service` do not hard-depend on `nftables.service`; operators should add `After=` for their own Ban Set bring-up (nftables, `ipset-persistent` / `iptables-persistent` / `netfilter-persistent`, etc.).
3. Writable path for `sqlite_path` and the Instance lock file.

---

## 14. Decision index

| ADR | Summary |
|-----|---------|
| [0001](./adr/0001-crban-does-not-create-nftables-objects.md) | Do not create Ban Set or firewall policy objects |
| [0002](./adr/0002-unban-before-ban.md) | Unban expired before Ban pass |
| [0003](./adr/0003-crban-owns-ban-ledger.md) | crban owns Ban Ledger; bundled SQLite; INTEGER is i64 at the boundary; Ban Clock is domain `i64` |
| [0004](./adr/0004-nft-first-then-ledger.md) | Ban Set first, then ledger; per-Instance lock; idempotent Ban add and Unban delete |
| [0005](./adr/0005-signed-ban-clock.md) | Ban Clock sign regimes; Unban writes Unban History as `-now` |
| [0006](./adr/0006-cli-commands-active-ban-status.md) | Mandatory `--command`; `active` / `history` |
| [0007](./adr/0007-sync-only-element-repair.md) | Element repair is Sync-only; `exec` stays journal Ban/Unban (superseded by 0019) |
| [0008](./adr/0008-command-sync.md) | `--command sync`; example `crban-sync@.service` |
| [0009](./adr/0009-deb-remove-drops-ban-ledger.md) | Deb remove drops Ban Ledger under `/var/lib/crban` |
| [0010](./adr/0010-dual-ban-set-backends.md) | Dual Ban Set backends (nft + ipset); one trait; always linked; explicit `firewall` |
| [0011](./adr/0011-command-unban.md) | `--command unban` with required `--ipv4`; idempotent manual Unban |
| [0012](./adr/0012-exclude-networks.md) | `exclude_networks` Ban-only gate; Sync/`exec` do not Unban for mid-life list changes |
| [0013](./adr/0013-ban-duration-exponent.md) | Ban Duration uses pre-Ban `violations_count` as exponent; first Ban equals `ban_time_secs`; no ledger migration |
| [0014](./adr/0014-positional-config-merge.md) | Positional argv + optional/repeatable `--config`; last-wins merge; per-command required fields; `exclude_networks` replace-then-append; ignore opposite Ban Set keys |
| [0015](./adr/0015-local-date-format-default.md) | Default `DATE_FORMAT` is local `YYYY-MM-DDThh:mm:ss`; `%s` escape hatch; no zone tag |
| [0017](./adr/0017-pcre2-regexp-engine.md) | Instance regexp is PCRE2 (`pcre2` crate), byte mode + JIT; match error skips the MESSAGE |
| [0018](./adr/0018-lock-per-ban-ledger-table.md) | Lock file keyed on Ban Ledger table: `{sqlite_path}.<instance_name>.lock` |
| [0019](./adr/0019-exec-restores-missing-elements.md) | `exec` re-adds missing Elements for currently banned rows by diff; Ledger unchanged |
| [0020](./adr/0020-default-instance-name.md) | `instance_name` defaults to `crban` when omitted |
