# Testing

## Unit tests (Valgrind)

`make unit-test` runs debug unit tests under Valgrind via `cargo valgrind test`
(no `--features integration`). `VALGRINDFLAGS` enables full leak checking and
treats definite, indirect, and possible leaks as errors. Still-reachable blocks
are neither shown nor failing: Valgrind classifies them as "probably ok"
(common process-lifetime allocations such as Rust std), and including them
would trip the gate on intentional unfreed memory -- see
[Valgrind FAQ 5.2](https://valgrind.org/docs/manual/faq.html#faq.deflost).
Project suppressions live in [`valgrind.supp`](../valgrind.supp).
`make unit-test` sets `CRBAN_TEST_NO_JIT=1` so Instance regexps compile without
PCRE2 JIT (test builds only): JIT code reads past the subject end with 16-byte
SIMD loads and has no symbols, so Memcheck reports `Addr16`/`Cond` errors that
could only be suppressed by hiding those error kinds process-wide. Plain
`cargo test` and `make test` run with JIT. `make all` runs
this gate before the privileged integration suite.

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

## Release cycle count

`exec_pass_user_cycles` is an ignored unit test, so `make unit-test` and CI
do not run it. It prints user-mode CPU cycles for one synthetic exec pass
built with the release profile. `cargo test` without `--release` uses the
test profile and does not apply `[profile.release]`.

`make cycles` runs that test. It unsets `CRBAN_TEST_NO_JIT` so the regexp
uses PCRE2 JIT, and pins the process to one CPU when `taskset` is available.
The test prints `min`, `median`, and `max` over 11 timed passes.
