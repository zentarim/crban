# CrustyBan

CrustyBan (short name **crban**) is a systemd-timer-driven ban runner that reads journal lines, counts IPv4 matches, and adds or removes addresses from Ban Sets (nftables or ipset).

The basic usage is protecting an SSH server from brute-force logins; the packaged examples and default Instance (`ssh`) are built around that. The same pattern works for other journal-backed services.

Use repo-root `tmp/` for local scratch (plans, drafts, etc.); it is gitignored.

## Why CrustyBan

[fail2ban](https://github.com/fail2ban/fail2ban) is industry-grade software: it supports a plethora of OSes and log backends (iptables, nftables, and more), is written in a platform-independent interpreted language (Python), and is designed with high loads in mind.

That same design is multithreaded by nature and keeps a Python interpreter resident in memory for as long as the service runs — which can also make it hang at stop, since threads have to unwind cleanly. For something as simple as watching an SSH log on a single-core, few-hundred-MB VPS, that adds up to a persistent process idling at tens of MB of RAM and steadily accumulating CPU time, even when nothing is actually happening.

CrustyBan trades fail2ban's breadth (many log sources, long-running daemon) for a narrower job done cheaply: it speaks Ban Sets (nftables or ipset) and only reads the systemd journal, and it is invoked by a systemd timer, does one pass, and exits — no daemon, no interpreter, nothing resident between runs. On the same kind of tiny VPS, that's the difference between a service that's always there and one that's a rounding error:

```
# fail2ban: always-on Python daemon
● fail2ban.service - Fail2Ban Service
     Active: active (running) since Sun 2026-07-12 07:18:42 UTC; 4h 34min ago
   Main PID: 96527 (fail2ban-server)
      Tasks: 199 (limit: 805)
     Memory: 37.6M (peak: 46.3M swap: 2.8M swap peak: 3.1M)
        CPU: 5min 16.430s

# CrustyBan: one timer-triggered run per minute
○ crban@ssh.service - crban oneshot for Instance ssh
     Active: inactive (dead) since Sun 2026-07-12 12:31:19 MSK; 44s ago
    Process: 4721 ExecStart=/usr/bin/crban --command exec --config /etc/crban/ssh.toml (code=exited, status=0/SUCCESS)
   Main PID: 4721 (code=exited, status=0/SUCCESS)
   Mem peak: 1.9M
        CPU: 30ms
```

## Installation

See [docs/installation.md](docs/installation.md) (operator setup, Ban Set examples, package and manual install).

## CLI

See [docs/cli.md](docs/cli.md) (configuration merge, status commands, monitoring).

## Build dependencies

See [docs/build-dependencies.md](docs/build-dependencies.md).

## Testing

See [docs/testing.md](docs/testing.md) (unit tests under Valgrind, privileged integration suite).

## License

This project is licensed under the [MIT License](LICENSE).

By contributing, you agree that your contributions will be licensed under the same MIT License.
