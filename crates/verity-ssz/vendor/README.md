# Vendored assembly

The SSZ library Verity uses. MIT licensed (Bitmine); the directory keeps its `LICENSE`.

| Directory | Repository | Commit |
| --- | --- | --- |
| `asm-ssz/` | <https://github.com/bitminetech/asm-ssz> | `17375d1` |

asm-ssz calls one function of another library, asm-crypto's `crypto_sha256`. That library is
vendored once, in `crates/verity-crypto/vendor/`, at the commit asm-ssz pins in its
`platform/deps.sh`; this crate links it by depending on `verity-crypto`.

## What is here

Only what `build.rs` assembles, copied without change:

- the core for x86-64 and ARM64 (`asm/core/<isa>/`),
- the shared definitions (`include/`),
- the platform macros for Linux and macOS (`platform/<os>/platform.inc`).

The RISC-V core, the Windows platform files, the Lean proofs, the test runner and the
benchmarks stay upstream. The proofs are about these exact instruction sequences, which is
why the files are copied and not edited: `SHA256SUMS` lists every file, and

```sh
cd crates/verity-ssz/vendor && shasum -a 256 -c SHA256SUMS
```

fails if one changed.

## Updating

Copy the same paths from the new commit, move `crates/verity-crypto/vendor/asm-crypto` to the
commit the new asm-ssz pins, regenerate `SHA256SUMS` with
`find . -type f ! -name README.md ! -name SHA256SUMS | sort | xargs shasum -a 256`, update
the table above and the commit named in `src/lib.rs`, and re-run the `ssz_static` reference
tests under both presets. `src/descriptor.rs` is a port of asm-ssz's
`tests/generator/descriptor.py`; re-read that file's diff on every bump.
