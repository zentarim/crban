SHELL := /bin/bash
.DEFAULT_GOAL := all

all: lint test release

clean:
	cargo clean

debug:
	cargo build

release:
	cargo build --release

deb: test
	cargo deb

unit-test:
	cargo test --release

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
