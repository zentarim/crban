SHELL := /bin/bash
.DEFAULT_GOAL := all

CARGO_VALGRIND_VERSION := 2.4.1
VALGRINDFLAGS := --suppressions=$(CURDIR)/valgrind.supp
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

ensure-cargo-valgrind:
	@if ! cargo valgrind --help >/dev/null 2>&1; then \
		echo "Installing cargo-valgrind $(CARGO_VALGRIND_VERSION) (--locked)..."; \
		cargo install cargo-valgrind --version $(CARGO_VALGRIND_VERSION) --locked; \
	fi

unit-test: ensure-cargo-valgrind
	cargo valgrind test

test:
	sudo env "PATH=$(PATH)" "HOME=$(HOME)" \
		CRBAN_TEST_NFT_TABLE=crban_test \
		CRBAN_TEST_NFT_SET=crban_addrs \
		CRBAN_TEST_JOURNAL_UNIT=systemd-journald.service \
		cargo test --features integration

lint:
	cargo clippy -- -D warnings

format:
	cargo fmt
