#!/usr/bin/env bash
# Starts the local Izar devnet of docs/design/izar.md ("On a devnet") from nothing:
# three clients over geth through Kurtosis, then Verity on the enclave's docker network
# as the validator of the 32 genesis accounts no other client holds.
#
# Needs docker, kurtosis, jq, yq and openssl. Run from anywhere; state goes to $WORK. Verity's
# image is built from this checkout unless IMAGE names one that exists.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

ENCLAVE=${ENCLAVE:-izar}
WORK=${WORK:-$repo/target/devnet-izar}
IMAGE=${IMAGE:-}
# ethereum-package, branch izar-v1.7.3. Fetched here and run from the directory: Kurtosis
# clones a package again for every enclave, and gives up on a slow connection.
PACKAGE_REPO=https://github.com/ethpandaops/ethereum-package.git
PACKAGE_REV=3541bc5a83d9f1db203df3c9b32ec13515b54cc3
# The key tool, held at the build PACKAGE_REV names: from ad2996f on it puts the public key
# into a keystore's checksum, and the validator clients of the orb-devnet-1 images then stop
# at start with "invalid password", so the chain has no block. Move it, with PACKAGE_REV,
# once the images of all three clients open the keystores of a later build.
VAL_TOOLS=ghcr.io/ethpandaops/eth2-val-tools:master-a75bec2@sha256:1abe868bd9cc8a7f8444a09b0c8d8cd4f171f03d1fca69b7b6773c211814bf11
# The ranges network_params.yaml has the network's keys built over; a key over another
# range is another key.
RANGE=0:16383
# Verity's accounts: the tail of network_params.yaml's preregistered_validator_count.
FIRST=9184
LAST=9216

if kurtosis enclave inspect "$ENCLAVE" >/dev/null 2>&1; then
  echo "enclave $ENCLAVE exists: $here/down.sh first" >&2
  exit 1
fi
# A new network: nothing of the last one is kept, its slashing-protection record included.
rm -rf "$WORK/genesis" "$WORK/jwt" "$WORK"/validator-keys.txt* "$WORK/node.key"
mkdir -p "$WORK"
# One network identity for the network's life. Without it a restarted Verity is a new
# peer at the old address, and the others go on dialling the one that is gone.
openssl rand -hex 32 >"$WORK/node.key"

if [ -z "$IMAGE" ]; then
  IMAGE=verity:izar-devnet
  docker build -t "$IMAGE" "$repo"
fi
package=$WORK/ethereum-package
if [ "$(git -C "$package" rev-parse HEAD 2>/dev/null)" != "$PACKAGE_REV" ]; then
  rm -rf "$package"
  git init -q "$package"
  git -C "$package" fetch -q --depth 1 "$PACKAGE_REPO" "$PACKAGE_REV"
  git -C "$package" checkout -q FETCH_HEAD
fi
kurtosis run --enclave "$ENCLAVE" "$package" --args-file "$here/network_params.yaml"

kurtosis files download "$ENCLAVE" el_cl_genesis_data "$WORK/genesis"
kurtosis files download "$ENCLAVE" jwt_file "$WORK/jwt"

# The node whose geth Verity takes over holds no validators.
kurtosis service stop "$ENCLAVE" cl-4-lighthouse-geth

docker run --rm "$VAL_TOOLS" pq-seeds \
  --mnemonic "$(yq -r '.[0].mnemonic' "$WORK/genesis/mnemonics.yaml")" \
  --chain-id "$(yq -r '.DEPOSIT_CHAIN_ID' "$WORK/genesis/config.yaml")" \
  --source-min "$FIRST" --source-max "$LAST" |
  jq -r '"\(.xmss_seed) \(.vrf_seed)"' >"$WORK/validator-keys.txt"

address() {
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
    "$(docker ps -q --filter "name=^$1--")"
}
cl=$(address cl-1-lighthouse-geth)
el=$(address el-4-geth-lighthouse)
own=${cl%.*}.200
enr=$(curl -fsS "$(kurtosis port print "$ENCLAVE" cl-1-lighthouse-geth http)/eth/v1/node/identity" | jq -r .data.enr)

docker rm -f "verity-$ENCLAVE" >/dev/null 2>&1 || true
docker run -d --name "verity-$ENCLAVE" --network "kt-$ENCLAVE" --ip "$own" \
  -v "$WORK:/data" "$IMAGE" beacon \
  --network-config /data/genesis/config.yaml \
  --checkpoint-sync-url "http://$cl:4000" \
  --bootnode "$enr" --enr-address "$own" --node-key /data/node.key \
  --execution-endpoint "http://$el:8551" --jwt-secret /data/jwt/jwtsecret \
  --validator-keys /data/validator-keys.txt \
  --xmss-leaves "$RANGE" --vrf-slots "$RANGE" \
  --fee-recipient 0x8943545177806ED17B9F23F0a21ee5948eCaa776

echo "started: docker logs -f verity-$ENCLAVE; $here/check.sh"
