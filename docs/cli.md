# CLI

## CLI and configuration merge

`--command` is required. Instance settings come from optional, repeatable `--config` TOML patches and/or long flags named after each TOML key (`--instance_name`, `--firewall`, `--nft_table`, …). Merge is **left-to-right argv**: each `--config` applies present keys only; later values win; flags before a patch lose to the file, flags after win. At most one `--config -` (stdin) per run. TOML format is unchanged.

Required fields after merge depend on `--command` (ADR-0014):

| Command          | Required                                                                                                                                                         |
|------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `exec`           | Full Instance; `ban_time_max_secs`, `exclude_networks`, and `instance_name` optional (`exclude_networks` default `[]`; `instance_name` default `crban`)          |
| `sync`, `active` | Ban Set, `sqlite_path` (`instance_name` default `crban`)                                                                                                         |
| `unban`          | Above plus `--ipv4`                                                                                                                                              |
| `history`        | `sqlite_path` only (`instance_name` default `crban`)                                                                                                             |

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

## Status commands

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

## Monitoring Ban Set / Ban state

**Nft Set** names below match [`examples/ssh-nft.toml`](../examples/ssh-nft.toml) (`ip filter` / `crban_ssh`). Adjust table and set to your config.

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

**Ipset** names below match [`examples/ssh-ipset.toml`](../examples/ssh-ipset.toml) (`crban_ssh`).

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
