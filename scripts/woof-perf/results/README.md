# WOOF bulk-copy performance results

The final candidate passes the specified connected-delivery gate on all four
runners: for empty, 65-byte and 1-MiB proofs, every descriptive 95% assembly/Rust
ratio upper bound is at most 1.02. The largest upper bound is 1.005016.
This is the measured two-model result, not a universal speed guarantee or a claim
that every standalone entry point is faster.

Production PRs: [p2p-asm #21](https://github.com/NyxFoundation/p2p-asm/pull/21)
and [Verity #106](https://github.com/NyxFoundation/verity/pull/106).
Producer revision: `5f7d1221bea38d91cf4768def989710adcf4e208`.
Final consumer revision: `cd6b4e598179e364985d8210016f1ccfa86440d9`.

## Provenance

The [first experiment](https://github.com/NyxFoundation/verity/actions/runs/52905748830)
measured `59ba7ae4948695ba511a4454f23a9c2c6dc2bec5`, equivalent to production
`943df2c0c16699d3fd9cf04880921a06071af482` except for its temporary push trigger.
It used 20 process blocks and FAILED on both AMD EPYC 9V74 runners: 1-MiB upper
bounds were 1.023429 and 1.028371. Both Intel runners passed. All data are retained
under `first/`; these samples were not pooled into the final experiment.

After removing encoder output zeroing and intermediate chunk-descriptor copies,
the [final experiment](https://github.com/NyxFoundation/verity/actions/runs/52908638179)
measured `b29814a6c808aee21a587496d13b8d78a39520df`, equivalent to the final consumer
revision except for the temporary push trigger. Its 100 process blocks were fixed
before execution. The 1.02 threshold, bootstrap algorithm and seed did not change.
The EPYC 9V74 has not been measured with this final revision.

This later data-only commit archives the results and restores workflow_dispatch;
it is not presented as the measured source revision. Artifact ZIPs were verified
against GitHub's SHA-256 digests. Reanalysis of all final raw files reproduced the
CI summaries exactly. Artifact identifiers and digests accompany the summaries.

| Final runner | CPU | Empty upper95 | 65-byte upper95 | 1-MiB upper95 |
|---|---|---:|---:|---:|
| ubuntu-22.04-1 | AMD EPYC 7763 | 1.005016 | 1.000290 | 1.000373 |
| ubuntu-22.04-2 | AMD EPYC 7763 | 1.004295 | 1.003150 | 1.000579 |
| ubuntu-24.04-1 | Intel Xeon 6975P-C | 0.998125 | 0.996289 | 1.001882 |
| ubuntu-24.04-2 | Intel Xeon 6975P-C | 0.998473 | 0.996418 | 1.001298 |

## Data and interpretation

Each JSON keeps all 42 standalone conditions, their 25 raw paired samples, all
network phase/block medians, confidence summaries and machine/compiler metadata.
`micro_samples` entries preserve the original CSV fields as strings in the order
`sample_index, iterations, rust_ns, asm_ns`. `manifest.json` maps each file to its
run and measured commit. All measurements use Rust 1.97.1 and the unchanged Rust
baseline `abdf7597eac67712b98f88bcd137b9b5def43d9b`.

The safe chunk API is still 1.67-1.89 times slower in the final standalone samples;
16-KiB ObjectPieces encoding is 1.31-1.39 times slower on these Intel runners and
faster on these AMD runners. Borrowed and owned decoding results are separate.
The complete transport measurement includes ownership, Snappy, SSZ, split, branch
checks and join over actual connected loopback TCP/Noise/Yamux/Waggle services.
It excludes node Tracker/ChainHandle scheduling, signature/proof validation and WAN
behavior. Original per-revision lockfiles remain a comparison confound. See the
parent performance README for the procedure, warmup and confidence calculation.
