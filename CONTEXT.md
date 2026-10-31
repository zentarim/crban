# CrustyBan

A systemd-timer-driven ban runner that reads journal lines, counts IPv4 matches, and adds or removes addresses from Ban Sets (nftables or ipset).

## Language

**CrustyBan**:
The full name of this project.
_Avoid_: using crban as the product name in prose

**crban**:
The short name of this project.
_Avoid_: using CrustyBan as the short name

**Ban Set**:
The operator-owned collection of banned IPv4 addresses that CrustyBan mutates for an Instance. Realized as either an Nft Set or an Ipset; CrustyBan never creates it.
_Avoid_: deny list (as a config field name), jail set

**Nft Set**:
The nftables realization of a Ban Set: a named set in the IPv4 (`ip`) family, identified by table name plus set name. Family is fixed to `ip`; only table and set names are configurable.
_Avoid_: using “Nft Set” when the Instance uses Ipset

**Ipset**:
The ipset realization of a Ban Set: a named IPv4 `hash:ip` / `family inet` set without timeout, counters, or skbinfo, identified by set name alone. Used with operator-owned iptables (or equivalent) match rules.
_Avoid_: using “Ipset” when the Instance uses an Nft Set; calling the Ban Set itself “ipset” in shared workflow language

**Element**:
A single IPv4 address present in a Ban Set.
_Avoid_: ipset entry, iptables rule (for the banned address itself)

**Ban**:
The act of adding an IPv4 as an Element to the configured Ban Set, incrementing `violations_count` by one, and setting Ban Clock from Ban Duration — only when the address is not already banned (`ban_clock > now` is false). Within a single run, an address is Banned at most once. If the Element is already present in the Ban Set, Ban still proceeds to update the Ban Ledger. The Ban Set is updated before the Ban Ledger; concurrent runs of the same Instance are file-locked.
_Avoid_: block, deny, jail (unless later scoped as a synonym)

**Unban**:
The act of removing an IPv4 Element from the Ban Set and recording Unban History by setting Ban Clock to `-now` (wall time of the Unban). If the Element is already absent from the Ban Set, Unban still writes that history in the Ban Ledger. Expired bans are processed at the start of each run, before any Ban.
_Avoid_: release, expire (as the verb for the action)

**Ban Clock**:
The Ban Ledger column `ban_clock` (signed `i64`): `> 0` is the Unix-seconds ban expiry; `< 0` is Unban History; `= 0` means no active ban expiry and no Unban History. Ban and Unban never write `0` (positive expiry or `-now` only); `0` is a read-time regime for empty/manual rows.
_Avoid_: unban_at (as the column or domain field name)

**Unban History**:
A Ban Clock value strictly less than zero: the negated Unix seconds of the last successful Unban for that IPv4 Address (`ban_clock = -now` at Unban time). Not an active ban expiry; it does not mean currently banned. Observational only — Ban gating and Ban Duration do not read it. A later Ban overwrites it with a positive ban expiry.
_Avoid_: cleared ban, ban_clock = 0 (as the history marker)

**Instance**:
A named ban pipeline identity: journal source, regexp, Ban Set target (Nft Set or Ipset), occurrence threshold, ban-duration formula, and Ban Ledger table are configured together under one name. Which settings must be supplied depends on the `--command` (full fields for `exec`; Ban Set and ledger subset for `sync`, `active`, and `unban`; ledger-only for `history`). The name matches `^[A-Za-z_][A-Za-z0-9_]*$` and is at most 64 characters.
_Avoid_: jail, filter, service (when meaning this config unit)

**IPv4 Address**:
An IPv4 host identity stored and compared as a 32-bit integer (`u32`), not as a string. In the Instance regexp, it is captured by the named group `ipv4` (not `ip`).
_Avoid_: IPv6 (out of scope), string form as the stored identity, named group `ip`

**Excluded Network**:
An IPv4 CIDR prefix whose host addresses must never be Banned for this Instance.
_Avoid_: ignoreip, whitelist, allowlist

**Instance Timer**:
The systemd timer unit that triggers an Instance's `exec` run: either the shared `crban@.timer` template (every minute) or a concrete per-Instance file with its own cadence (e.g. `crban@ssh-ipset-half-day.timer`, hourly, or `crban@ssh-ipset-hour.timer`, every 30 minutes). Named by the config file stem (`/etc/crban/<stem>.toml`), not by `instance_name`.
_Avoid_: cron job, scheduler

**Journal Window**:
The lookback interval ending at run start (`now - journal_window_secs` .. `now`) over which journal MESSAGE lines for the Instance’s unit are scanned. `journal_window_secs` is at least 1. Counters are in-memory per run only; there is no persistent journal cursor.
_Avoid_: findtime (as the public name), cursor, checkpoint

**Occurrence**:
One successful regexp match on a journal MESSAGE that yields a valid IPv4 Address from named group `ipv4`. The regexp is applied globally per MESSAGE (multiple Occurrences per line allowed). Invalid or missing `ipv4` captures are skipped. An address is Banned when its Occurrence count in the Journal Window reaches `max_occurrence_count` (`count >= max_occurrence_count`), subject to Ban gating rules. `max_occurrence_count` is at least 1.
_Avoid_: hit, match count (when meaning the per-address window counter)

**Ban Ledger**:
The SQLite store for an Instance: per–IPv4 Address rows of `violations_count` and Ban Clock. CrustyBan creates the database file, table (named after the Instance), and indexes if missing.
_Avoid_: database (as the domain name), jail database

**Violation**:
One Ban applied to an IPv4 Address in an Instance; persisted as `violations_count` and used to scale Ban Duration.
_Avoid_: offense, strike, hit (when meaning the persisted counter)

**Ban Duration**:
Time an IPv4 Address stays banned after a Ban: `ban_time_secs * ban_time_factor^prior_violations_count` (count before this Ban), equivalently `ban_time_secs * ban_time_factor^(violations_count - 1)` after the Ban increments `violations_count`, optionally capped by `ban_time_max_secs`. First Ban equals `ban_time_secs`. `ban_time_secs` is at least 1. On Ban, Ban Clock = `now + duration` (positive). Currently banned iff `ban_clock > now`.
_Avoid_: delay extension (as the public name), jail time

**Active Ban**:
A Ban Ledger row whose Ban Clock is strictly positive (`ban_clock > 0`): either currently banned (`ban_clock > now`) or expired and awaiting Unban (`0 < ban_clock ≤ now`). Distinct from currently banned; Unban History (`ban_clock < 0`) is not an Active Ban.
_Avoid_: currently banned (when meaning any positive Ban Clock), banned (as the name for this broader set)

**Sync**:
The act of Unbanning expired Active Bans, then ensuring each currently banned IPv4 Address (`ban_clock > now`) has an Element in the Ban Set, without changing Ban Clock or `violations_count` for those still-banned addresses. Not a Ban: no Violation increment and no Ban Duration rewrite. Element adds are idempotent (already present is success). Elements present in the Ban Set with no currently banned Ban Ledger row are left alone. Sync-only: the timer `exec` run does not repair missing Elements for currently banned addresses. Same per-Instance exclusive lock as other Instance runs.
_Avoid_: reconcile (as the public command name), repair, restore bans (when meaning this command)
