#!/usr/bin/env bash
# Repeat the real-process stall and its mirror, one test binary at a time.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
rounds=${1:-20}
if (( $# > 1 )) || [[ ! $rounds =~ ^[1-9][0-9]{0,3}$ ]]; then
  echo 'Usage: bash scripts/concurrency.sh [1..9999]' >&2
  exit 2
fi
cargo test --release --locked --offline --test independence --no-run
for ((round=1; round<=rounds; ++round)); do
  printf 'Stall %d/%d\n' "$round" "$rounds"
  result=$(timeout 35s cargo test --release --locked --offline --quiet --test independence -- \
    --exact three_routes_stay_responsive_under_a_real_stall --test-threads=1 --nocapture)
  printf '%s\n' "$result"
  [[ $result == *'1 passed; 0 failed; 0 ignored;'* ]]
done
