# crban

A systemd-timer-driven ban runner that reads journal lines, counts IPv4 matches, and adds or removes addresses from nftables sets.

## Language

**Nft Set**:
A named nftables set in the IPv4 (`ip`) family, identified by table name plus set name, that holds banned IPv4 addresses as elements. Family is fixed to `ip`; only table and set names are configurable.
_Avoid_: ipset, iptables set, deny list (as a config field name)

**Element**:
A single IPv4 address present in an Nft Set.
_Avoid_: ipset entry, iptables rule (for the banned address itself)

**Ban**:
The act of adding an IPv4 as an Element to the configured Nft Set, incrementing `violations_count` by one, and setting `unban_at` from Ban Duration — only when the address is not already banned (`unban_at > now` is false). Within a single run, an address is Banned at most once. If the Element is already present in the Nft Set, Ban still proceeds to update the Ban Ledger. The Nft Set is updated before the Ban Ledger; concurrent runs of the same Instance are file-locked.
_Avoid_: block, deny, jail (unless later scoped as a synonym)

**Unban**:
The act of removing an IPv4 Element from the Nft Set and clearing its ban clock (`unban_at = 0`). If the Element is already absent from the Nft Set, Unban still clears `unban_at` in the Ban Ledger. Expired bans are processed at the start of each run, before any Ban.
_Avoid_: release, expire (as the verb for the action)

**Instance**:
A named ban pipeline: one journal unit, one regexp, one Nft Set target, one occurrence threshold, one ban-duration formula, and one SQLite table named after the Instance. The name matches `^[A-Za-z_][A-Za-z0-9_]*$` and is at most 64 characters.
_Avoid_: jail, filter, service (when meaning this config unit)

**IPv4 Address**:
An IPv4 host identity stored and compared as a 32-bit integer (`u32`), not as a string. In the Instance regexp, it is captured by the named group `ipv4` (not `ip`).
_Avoid_: IPv6 (out of scope), string form as the stored identity, named group `ip`

**Journal Window**:
The lookback interval ending at run start (`now - journal_window_secs` .. `now`) over which journal MESSAGE lines for the Instance’s unit are scanned. `journal_window_secs` is at least 1. Counters are in-memory per run only; there is no persistent journal cursor.
_Avoid_: findtime (as the public name), cursor, checkpoint

**Occurrence**:
One successful regexp match on a journal MESSAGE that yields a valid IPv4 Address from named group `ipv4`. The regexp is applied globally per MESSAGE (multiple Occurrences per line allowed). Invalid or missing `ipv4` captures are skipped. An address is Banned when its Occurrence count in the Journal Window reaches `max_occurrence_count` (`count >= max_occurrence_count`), subject to Ban gating rules. `max_occurrence_count` is at least 1.
_Avoid_: hit, match count (when meaning the per-address window counter)

**Ban Ledger**:
The SQLite store for an Instance: per–IPv4 Address rows of `violations_count` and `unban_at`. crban creates the database file, table (named after the Instance), and indexes if missing. `unban_at = 0` means not currently banned; otherwise Unix seconds.
_Avoid_: database (as the domain name), jail database

**Violation**:
One Ban applied to an IPv4 Address in an Instance; persisted as `violations_count` and used to scale Ban Duration.
_Avoid_: offense, strike, hit (when meaning the persisted counter)

**Ban Duration**:
Time an IPv4 Address stays banned after a Ban: `ban_time_secs * ban_time_factor^violations_count`, optionally capped by `ban_time_max_secs`. `ban_time_secs` is at least 1. `unban_at = now + duration`; `unban_at = 0` means not currently banned.
_Avoid_: delay extension (as the public name), jail time
