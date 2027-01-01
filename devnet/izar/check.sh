#!/usr/bin/env bash
# Reports the devnet up.sh started. Without arguments: one line per node, head and
# finality, which must agree. With `watch <epochs>`: samples once a minute until the
# finalized epoch has advanced by one, epoch after epoch, <epochs> times in a row with
# every node within two epochs of its head, and fails as soon as it does not.
set -euo pipefail

ENCLAVE=${ENCLAVE:-izar}
NODES=(cl-1-lighthouse-geth cl-2-teku-geth cl-3-prysm-geth cl-4-lodestar-geth)

api() { curl -fsS -m 10 "$(kurtosis port print "$ENCLAVE" "$1" http)$2"; }

# head slot, head root, justified epoch, finalized epoch, finalized root
node() {
  local head finality
  head=$(api "$1" /eth/v1/beacon/headers/head)
  finality=$(api "$1" /eth/v1/beacon/states/head/finality_checkpoints)
  jq -rn --argjson h "$head" --argjson f "$finality" \
    '[$h.data.header.message.slot, $h.data.root[0:10], $f.data.current_justified.epoch,
      $f.data.finalized.epoch, $f.data.finalized.root[0:10]] | @tsv'
}

# The same from Verity's last `imported` line; its roots are logged without `0x`.
verity() {
  docker logs --tail 400 "verity-$ENCLAVE" 2>&1 | sed $'s/\x1b\\[[0-9;]*m//g' |
    awk '/ imported / { line = $0 } END { print line }' |
    sed -E 's/.*head_slot=([0-9]+) head=([0-9a-f]+).*justified=([0-9]+) finalized=([0-9]+).*/\1\t0x\2\t\3\t\4\t-/'
}

report() {
  printf '%-22s %s\n' node "$(printf 'head\troot\tjustified\tfinalized\tfinalized root')"
  for name in "${NODES[@]}"; do
    printf '%-22s %s\n' "$name" "$(node "$name")"
  done
  printf '%-22s %s\n' verity "$(verity)"
}

if [ "${1:-}" != watch ]; then
  report
  exit 0
fi

want=${2:-10}
slots=$(api "${NODES[0]}" /eth/v1/config/spec | jq -r .data.SLOTS_PER_EPOCH)
last=-1 run=0
while [ "$run" -lt "$want" ]; do
  finalized=-1
  for name in "${NODES[@]}" verity; do
    if [ "$name" = verity ]; then line=$(verity); else line=$(node "$name"); fi
    if [ -z "$line" ]; then
      echo "$(date -u +%T) $name has imported nothing yet"
      sleep 60
      continue 2
    fi
    IFS=$'\t' read -r slot _ _ epoch _ <<<"$line"
    lag=$((slot / slots - epoch))
    if [ "$epoch" -ge 1 ] && [ "$lag" -gt 2 ]; then
      echo "$(date -u +%T) $name: finalized epoch $epoch is $lag epochs behind head slot $slot" >&2
      exit 1
    fi
    # The slowest node's finalized epoch is the network's.
    if [ "$finalized" -lt 0 ] || [ "$epoch" -lt "$finalized" ]; then finalized=$epoch; fi
  done
  # Counted from the first finalized epoch on. That one is epoch 2: justification starts at
  # the end of epoch 2, so epoch 1 is never finalized by itself.
  if [ "$last" -ge 1 ] && [ "$finalized" -gt "$last" ]; then
    if [ "$finalized" -ne $((last + 1)) ]; then
      echo "$(date -u +%T) finalized epoch jumped from $last to $finalized" >&2
      exit 1
    fi
    run=$((run + 1))
    echo "$(date -u +%T) finalized epoch $finalized on every node ($run of $want in a row)"
    report
  fi
  last=$finalized
  [ "$run" -lt "$want" ] && sleep 60
done
echo "finalized epoch advanced $want epochs in a row, never more than 2 behind the head"
