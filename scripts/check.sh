#!/usr/bin/env bash
# Initial offline test suite, for the dependency-free local simulator only.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
if [[ ! -f Cargo.toml || ! -f Cargo.lock ]]; then
  echo 'Сначала выполни первый этап из START-CODEX.ru.md. Ожидаются Cargo.toml и Cargo.lock в корне.' >&2
  exit 2
fi
if [[ -x "${CARGO_HOME:-$HOME/.cargo}/bin/rustup" ]]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi
if command -v rustup >/dev/null 2>&1 && [[ ! -e rust-toolchain.toml && ! -e rust-toolchain ]]; then
  export RUSTUP_TOOLCHAIN=stable
fi
export CARGO_NET_OFFLINE=true
set -x
cargo metadata --format-version 1 --locked --offline > /dev/null
cargo tree --workspace --all-features --locked --offline
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features --locked --offline
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo build --workspace --all-features --locked --offline
timeout 150s cargo test --workspace --all-features --locked --offline
for round in {1..10}; do
  printf 'Повтор проверки независимости TCP %d/10\n' "$round"
  timeout 100s cargo test --locked --offline --test process_isolation --quiet -- --test-threads=2 --nocapture
done
cargo run --locked --offline --bin ng-sim -- demo
