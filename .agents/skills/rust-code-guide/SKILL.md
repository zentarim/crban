---
name: rust-code-guide
description: >-
  Enforces the project's Rust quality gates via make format, make lint, and
  make unit-test, plus per-module unit tests. Use when writing, editing, or
  reviewing Rust code, Cargo.toml, or when the user mentions Rust, cargo,
  clippy, rustfmt, or unit tests.
---

# Rust Code Guide

Apply these rules when creating or changing Rust sources or `Cargo.toml`.
Skip the quality gates for docs-only or skill-only turns.

## Requirements

- Add unit tests for every logic-bearing module you add or change.
- Split each tested module into `<module>/mod.rs` and `<module>/tests.rs`.
- Do not require unit tests for crate-root `main` or `lib`.
- Treat `tests/` integration tests as optional extras, not substitutes for
  per-module unit tests.

## Checks

From the repo root (or any directory inside the repo), run:

```bash
bash .agents/skills/rust-code-guide/scripts/check.sh
```

The script finds the nearest `Makefile` upward and runs `make format`,
`make lint`, then `make unit-test` (unprivileged Valgrind unit suite; not the
privileged `make test` integration suite). If no `Makefile` exists, bootstrap
the project first; do not skip the checks. Fix failures and re-run until the
script exits 0. Do not claim completion if it fails.
