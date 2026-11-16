SHELL := /bin/bash
.DEFAULT_GOAL := all

CARGO_VALGRIND_VERSION := 2.4.1
# Memcheck: full leak search. Fail on definite/indirect/possible only
# (not still-reachable — Valgrind FAQ: "probably ok"; Rust std keeps
# process-lifetime allocations). show-leak-kinds must match: cargo-valgrind
# treats any reported leak XML as failure. See:
# https://valgrind.org/docs/manual/faq.html#faq.deflost
# cargo-valgrind still applies its Rust std suppressions; project ones live
# in valgrind.supp.
VALGRINDFLAGS := --leak-check=full --show-leak-kinds=definite,indirect,possible --errors-for-leak-kinds=definite,indirect,possible --suppressions=$(CURDIR)/valgrind.supp
export VALGRINDFLAGS

all: lint unit-test test release

clean:
	cargo clean

debug:
	cargo build

release:
	cargo build --release

deb: test
	cargo deb

# Suite-matched .deb via Docker (default ubuntu:26.04). Does not run tests.
# Set PLATFORM for cross-arch builds (e.g. PLATFORM=linux/arm64 for Pi).
# Example: make docker-deb BASE_IMAGE=debian:trixie PLATFORM=linux/arm64
BASE_IMAGE ?= ubuntu:26.04

docker-deb:
	./docker/build-deb.sh "$(BASE_IMAGE)"

ensure-cargo-valgrind:
	@if ! cargo valgrind --help >/dev/null 2>&1; then \
		echo "Installing cargo-valgrind $(CARGO_VALGRIND_VERSION) (--locked)..."; \
		cargo install cargo-valgrind --version $(CARGO_VALGRIND_VERSION) --locked; \
	fi

# PCRE2 JIT off under Valgrind: Memcheck misreports its SIMD over-reads
# (see docs/testing.md); plain `cargo test` and `make test` exercise JIT.
unit-test: ensure-cargo-valgrind
	CRBAN_TEST_NO_JIT=1 cargo valgrind test

# Creates Ban Set fixtures if missing (see docs/testing.md):
#   nft: crban_test / crban_addrs
#   ipset: crban_test (plain) and crban_test_timeout (timeout 5; name = ${CRBAN_TEST_IPSET}_timeout)
test:
	sudo nft add table ip crban_test 2>/dev/null || true
	sudo nft add set ip crban_test crban_addrs '{ type ipv4_addr; }' 2>/dev/null || true
	sudo ipset create crban_test hash:ip family inet 2>/dev/null || true
	sudo ipset create crban_test_timeout hash:ip family inet timeout 5 2>/dev/null || true
	sudo env "PATH=$(PATH)" "HOME=$(HOME)" \
		CRBAN_TEST_NFT_TABLE=crban_test \
		CRBAN_TEST_NFT_SET=crban_addrs \
		CRBAN_TEST_IPSET=crban_test \
		CRBAN_TEST_JOURNAL_UNIT=systemd-journald.service \
		cargo test --features integration

lint:
	cargo clippy -- -D warnings

format:
	cargo fmt

# User-mode cycles for one synthetic exec pass (release profile).
# Not part of `all`: unit-test and CI skip ignored tests.
# Unsets CRBAN_TEST_NO_JIT so PCRE2 JIT stays on. Pins to one CPU when taskset exists.
cycles:
	@if command -v taskset >/dev/null 2>&1; then \
		env -u CRBAN_TEST_NO_JIT taskset -c 0 \
			cargo test --release --lib exec_pass_user_cycles -- --ignored --nocapture; \
	else \
		env -u CRBAN_TEST_NO_JIT \
			cargo test --release --lib exec_pass_user_cycles -- --ignored --nocapture; \
	fi
