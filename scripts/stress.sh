#!/usr/bin/env bash
# Repeat the complete loopback suite, including both single-crash scenarios.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
for round in {1..100}; do
  printf 'TCP %d/100\n' "$round"
  timeout 100s cargo test --release --locked --offline --quiet --test process_isolation -- --test-threads=2
done
bash scripts/concurrency.sh 20
