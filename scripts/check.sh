#!/usr/bin/env bash
# Offline workspace checks, local TCP fixtures, simulator and managed Linux processes.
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
# Check every target and include build and test dependencies. Compare the
# resolved local packages, allowing their versions to change independently.
graph=$(cargo tree --workspace --all-features --locked --offline --target all \
  --edges normal,build,dev --no-dedupe --prefix depth --format '{p}')
root=$(pwd -P)
mapfile -t nodes <<< "${graph//$'\n\n'/$'\n'}"
if [[ ${#nodes[@]} != 3 ||
      ${nodes[0]} != "0guardian v"*\ "($root/crates/guardian)" ||
      ${nodes[1]} != "0guardian-linux v"*\ "($root/crates/guardian-linux)" ||
      ${nodes[2]} != "1${nodes[0]#0}" ]]; then
  echo 'Ожидаются только локальные пакеты guardian-linux → guardian без других зависимостей.' >&2
  exit 1
fi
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
timeout 20s cargo run --locked --offline --bin ng-linux -- demo
timeout 20s cargo run --locked --offline --bin ng-linux -- supervise
