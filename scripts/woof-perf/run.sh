#!/usr/bin/env bash
set -euo pipefail
experiment=$(realpath "$1")
evidence=$(realpath "$2")
mkdir -p "$evidence"
cp "$experiment"/*-revision.txt "$evidence/"
export CARGO_TARGET_DIR="$experiment/target"
cpu=$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')
printf "%s\n" "$cpu" > "$evidence/affinity.txt"
cat /proc/loadavg > "$evidence/load-before.txt"
lscpu > "$evidence/cpu.txt"
rustc -Vv > "$evidence/rustc.txt"
uname -a > "$evidence/kernel.txt"
for variant in rust asm; do
  (cd "$experiment/$variant" && cargo test --release --locked -p verity-node --test woof_performance --no-run --message-format=json > "$evidence/build-$variant.json")
  binary=$(python3 -c 'import json,sys; print([j["executable"] for l in open(sys.argv[1]) if (j:=json.loads(l)).get("executable")][-1])' "$evidence/build-$variant.json")
  cp "$binary" "$evidence/network-$variant"
done
(cd "$experiment/asm" && cargo build --release --locked -p verity-p2p --example woof_micro)
taskset -c "$cpu" "$CARGO_TARGET_DIR/release/examples/woof_micro" > "$evidence/micro.csv"
# Alternate complete process runs. Builds are entirely outside timed regions.
for round in $(seq 0 19); do
  if (( round % 2 == 0 )); then variants='rust asm'; else variants='asm rust'; fi
  for variant in $variants; do
    taskset -c "$cpu" "$evidence/network-$variant" --ignored --nocapture --test-threads=1 > "$evidence/network-$variant-$round.txt"
  done
done
cat /proc/loadavg > "$evidence/load-after.txt"
