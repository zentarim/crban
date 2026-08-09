#!/usr/bin/env bash
# Run Rust quality gates via Make: format, lint, unit-test.

set -euo pipefail

start_dir="$(pwd)"
dir="${start_dir}"

while true; do
	if [[ -f "${dir}/Makefile" ]]; then
		cd "${dir}"
		break
	fi
	parent="$(dirname "${dir}")"
	if [[ "${parent}" == "${dir}" ]]; then
		echo "error: no Makefile found from ${start_dir} upward; bootstrap the project before Rust checks" >&2
		exit 1
	fi
	dir="${parent}"
done

echo "rust-check: makefile root ${dir}"

make format
make lint
make unit-test
