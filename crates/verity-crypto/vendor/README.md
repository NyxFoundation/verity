# Vendored assembly

asm-crypto, the cryptography Verity takes from assembly. MIT licensed (Bitmine); the
directory keeps its `LICENSE`.

| Directory | Repository | Commit |
| --- | --- | --- |
| `asm-crypto/` | <https://github.com/bitminetech/asm-crypto> | `160e3959870a236ec4affc7b8c9d89bd58dbb77e` |

The commit is the one asm-ssz pins in its `platform/deps.sh`: asm-ssz (vendored in
`crates/verity-ssz/vendor/`) calls `crypto_sha256`, and there is one copy of it in the
workspace, this one. `verity-ssz` links it by depending on this crate.

## What is here

Only what `build.rs` assembles, copied without change: the core files for x86-64 and ARM64,
the definitions they include, and the platform macros for Linux and macOS. `SHA256SUMS`
lists every file, and

```sh
cd crates/verity-crypto/vendor && shasum -a 256 -c SHA256SUMS
```

fails if one changed.

## What asm-crypto does not have

SHAKE256 (it has Keccak-256 only, with no exported permutation), leanXMSS and the VRF tree.
Those come from the `sha3` crate and from leanVM's `lean-pq`; see `src/lib.rs`.

## Updating

Move together with asm-ssz. Copy the same paths, regenerate `SHA256SUMS` with
`find . -type f ! -name README.md ! -name SHA256SUMS | sort | xargs shasum -a 256`, update
the table above, and re-run both crates' tests.
