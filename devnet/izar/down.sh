#!/usr/bin/env bash
# Removes the devnet up.sh started: Verity's container and the enclave.
set -euo pipefail
ENCLAVE=${ENCLAVE:-izar}
docker rm -f "verity-$ENCLAVE" >/dev/null 2>&1 || true
kurtosis enclave rm -f "$ENCLAVE"
