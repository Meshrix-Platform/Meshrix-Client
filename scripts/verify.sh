#!/usr/bin/env bash
# Format, lint and test the whole workspace — the repo's single verify entry.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
