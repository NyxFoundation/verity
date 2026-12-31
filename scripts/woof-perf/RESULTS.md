# WOOF performance results — 2026-12-31

The no-regression requirement is **not met**. Across three CPU models in four CI
VMs, warm 1 MiB delivery took 3.9–6.4% longer. Connection-inclusive medians were
2.8–4.5% higher; their descriptive bootstrap range excludes parity on three VMs
and crosses parity on the fourth. Large ObjectPieces encoding is the main
observed bottleneck. Borrowed decoders improve, but not every owned result does.

[All four measurement jobs passed](https://github.com/NyxFoundation/verity/actions/runs/52899761587); this means correct data collection
and reconstruction, not performance acceptance. Production code is unchanged.

## CPU identities

| ID | Actual CPU | Artifact |
|---|---|---|
| C1 | AMD EPYC 9V45 96-Core Processor | `woof-perf-ubuntu-24.04-1` |
| C2 | Intel(R) Xeon(R) 6975P-C | `woof-perf-ubuntu-24.04-2` |
| C3 | AMD EPYC 7763 64-Core Processor | `woof-perf-ubuntu-22.04-1` |
| C4 | AMD EPYC 7763 64-Core Processor | `woof-perf-ubuntu-22.04-2` |

## Unit calls

Median ns/call: old Rust → current assembly API. The ratio is the median paired
ratio and can differ slightly from the ratio of the two displayed medians.

| Case | C1 | C2 | C3 | C4 |
|---|---|---|---|---|
| Chunk views / 1 MiB | 42.0 → 136.9 (3.26×) | 42.7 → 159.9 (3.74×) | 63.6 → 264.3 (4.16×) | 63.6 → 268.0 (4.21×) |
| Topic encode / 52 B | 27.8 → 31.9 (1.15×) | 32.9 → 42.5 (1.29×) | 49.7 → 58.6 (1.18×) | 49.7 → 59.2 (1.19×) |
| Topic decode, borrowed / 52 B | 21.8 → 13.7 (0.63×) | 27.5 → 13.9 (0.51×) | 42.4 → 30.2 (0.70×) | 42.6 → 30.2 (0.70×) |
| Object encode / 16 KiB | 302.1 → 4378.0 (14.51×) | 206.3 → 5157.7 (24.97×) | 441.8 → 6239.2 (14.17×) | 431.8 → 6240.7 (14.45×) |
| Object decode, borrowed / 16 KiB | 196.2 → 21.4 (0.11×) | 152.5 → 25.7 (0.17×) | 363.1 → 48.7 (0.13×) | 5528.2 → 48.6 (0.01×) |
| Topic decode, owned / 52 B | 21.7 → 20.4 (0.94×) | 27.1 → 21.8 (0.81×) | 42.5 → 43.8 (1.04×) | 41.9 → 43.1 (1.02×) |
| Object decode, owned / 16 KiB | 195.7 → 199.1 (1.02×) | 152.2 → 150.4 (0.99×) | 362.9 → 378.1 (1.04×) | 5528.4 → 5529.2 (1.00×) |

## Warm delivery

| CPU | Proof | Rust ms | Assembly ms | Ratio | Descriptive 95% range |
|---|---|---:|---:|---:|---:|
| C1 | empty | 1.518 | 1.513 | 0.997 | 0.979–1.011 |
| C1 | 65 B | 1.518 | 1.508 | 0.993 | 0.979–1.007 |
| C1 | 1 MiB | 5.042 | 5.355 | 1.062 | 1.050–1.071 |
| C2 | empty | 1.221 | 1.219 | 0.998 | 0.990–1.005 |
| C2 | 65 B | 1.225 | 1.218 | 0.994 | 0.984–1.007 |
| C2 | 1 MiB | 5.187 | 5.520 | 1.064 | 1.057–1.071 |
| C3 | empty | 2.919 | 2.929 | 1.003 | 0.992–1.009 |
| C3 | 65 B | 2.916 | 2.935 | 1.007 | 0.999–1.010 |
| C3 | 1 MiB | 9.403 | 9.840 | 1.047 | 1.036–1.078 |
| C4 | empty | 2.914 | 2.897 | 0.994 | 0.977–1.011 |
| C4 | 65 B | 2.928 | 2.920 | 0.997 | 0.972–1.016 |
| C4 | 1 MiB | 9.496 | 9.869 | 1.039 | 1.029–1.050 |

## Connection-inclusive delivery

| CPU | Proof | Rust ms | Assembly ms | Ratio | Descriptive 95% range |
|---|---|---:|---:|---:|---:|
| C1 | empty | 4.170 | 4.170 | 1.000 | 0.971–1.008 |
| C1 | 65 B | 4.092 | 4.088 | 0.999 | 0.970–1.007 |
| C1 | 1 MiB | 8.640 | 8.889 | 1.029 | 1.005–1.048 |
| C2 | empty | 3.664 | 3.667 | 1.001 | 0.992–1.011 |
| C2 | 65 B | 3.613 | 3.617 | 1.001 | 0.999–1.013 |
| C2 | 1 MiB | 8.171 | 8.541 | 1.045 | 1.031–1.113 |
| C3 | empty | 7.124 | 7.091 | 0.995 | 0.990–1.009 |
| C3 | 65 B | 7.070 | 7.061 | 0.999 | 0.992–1.015 |
| C3 | 1 MiB | 14.703 | 15.122 | 1.028 | 1.014–1.131 |
| C4 | empty | 7.164 | 7.080 | 0.988 | 0.971–1.004 |
| C4 | 65 B | 7.052 | 7.061 | 1.001 | 0.977–1.014 |
| C4 | 1 MiB | 14.805 | 15.362 | 1.038 | 0.954–1.135 |

## Attribution and limits

- The shipped encoder copies each byte in a scalar loop. The old Rust encoder
  calls `memcpy` in the measured release binary. On C1/C2, a preallocated 16 KiB
  FFI call still takes 4,254/5,009 ns, versus 4,378/5,158 ns for the public API.
  Allocation alone does not explain the regression.
- C1/C2 chunk FFI adapters take 47/73 ns, versus 137/160 ns through the public
  API. The latter validates and converts all 64 spans. These separate batches
  are cost indicators, not an exact additive decomposition.
- C1/C2 split and join phases remain similar; the rest of warm 1 MiB delivery
  grows by about 0.30/0.33 ms. The 16 KiB encoder delta × 64 is about 0.26/0.32 ms,
  consistent with encoding being a principal contributor. Snappy, SSZ, transport
  and branch checks are also in the remainder; this is not a causal isolation.
- C4 has an unexplained size-specific copy anomaly: owned 16 KiB decoding takes
  about 5.53 µs in both versions, versus 0.36–0.38 µs on the same-model C3.
  It persists across paired blocks and is retained, not discarded. Do not
  generalize C4 borrowed-decoder speedup to all machines.
- Borrowed/owned outputs, the old lazy chunk iterator materialization, lockfile
  changes, warm caches, process-block uncertainty and synthetic transport scope
  are detailed in [the procedure](README.md). The actual node Tracker/ChainHandle
  task, cryptographic validation and multi-peer scheduling are not timed.
- Full 42-case unit results, phase data and block medians are in `results/*.json`.
  Raw CSV/logs and CPU metadata are CI artifacts. `results/artifacts.json` records
  their IDs and SHA-256 digests, verified after downloading. Measurement code is
  commit `9c8948a1d9d55d220640f777e9b6dd8374e4fe78`; this later report and analyzer
  do not change or rerun that experiment. No optimizations were implemented.
