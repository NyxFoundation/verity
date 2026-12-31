#!/bin/bash
# Builds what measure/ needs: node "base" (this commit's code) and "fix" (with the patched
# gossipsub), the peer that misbehaves, and the go-libp2p-pubsub peer.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); root=$(git -C "$here" rev-parse --show-toplevel)
work=${WORK:-$here/work}; bin=$here/measure/bin; mkdir -p "$work" "$bin"
export CARGO_TARGET_DIR=$work/target
build() { # <name> <directory>
  mkdir -p "$2/crates/verity-p2p/examples"; cp "$here"/measure/peers/*.rs "$2/crates/verity-p2p/examples/"
  (cd "$2" && cargo build --release -p verity-p2p --examples)
  cp "$CARGO_TARGET_DIR/release/examples/gnode" "$bin/gnode-$1"; cp "$CARGO_TARGET_DIR/release/examples/evil" "$bin/evil"
}
rm -rf "$work/base" "$work/verity" "$work/gossipsub"; mkdir "$work/base" "$work/verity"
git -C "$root" archive HEAD | tar xf - -C "$work/base"; git -C "$root" archive HEAD | tar xf - -C "$work/verity"
(cd "$root" && cargo fetch --locked)
cp -r "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/libp2p-gossipsub-0.50.1 "$work/gossipsub"; chmod -R u+w "$work/gossipsub"
patch -s -p1 -d "$work/gossipsub" < "$here/gossipsub-0.50.1.patch"
patch -s -p1 -d "$work/verity" < "$here/second-connection-tests.patch"
printf '\n[patch.crates-io]\nlibp2p-gossipsub = { path = "../gossipsub" }\n' >> "$work/verity/Cargo.toml"
build base "$work/base"; build fix "$work/verity"
(cd "$here/measure/peers" && go build -o "$bin/gopeer" .)
echo "tests: cd $work/verity && cargo test -p verity-p2p --all-features --test second_connection"
