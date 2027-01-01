---
title: Design Documents
last_updated: 2027-01-01
tags:
  - design
  - index
---

# Design Documents

Internal design records: the decisions behind Verity's implementation, the evidence
they rest on, and the leanSpec revision each was read against. They are not part of the
published mdBook — [docs.verityclient.com](https://docs.verityclient.com) carries the
reader-facing documentation instead.

**The architecture is not here.** It is published, and lives at
[`docs/src/reference/architecture.md`](../src/reference/architecture.md). Everything below
elaborates one axis of it.

| Document | What it settles |
|---|---|
| [Domain Model](domain-model.md) | The consensus entities, value objects, and aggregates as leanSpec defines them, mapped onto the verification zones |
| [Concurrency Model](concurrency.md) | Which primitive enforces the single-writer discipline, where verification executes, and how inbound work reaches the consensus state |
| [Sync Pipeline](sync.md) | The sync mode lifecycle, the block-fetch pipeline, and peer management |
| [Storage Schema](storage.md) | What `verity-db` persists, how it is keyed, which transitions commit together, and what stays in memory |
| [Key Management](key-management.md) | The crash-safe XMSS no-reuse guarantee, key material loading, and preparation scheduling |
| [Gloas Interop](gloas-interop.md) | How Verity joins a Gloas beacon network in stages — wire-level interop, then following the chain to finality as a non-validating node — what each stage deliberately does not do, and how it is checked against Lighthouse |
| [Heze](heze.md) | What the Heze fork adds to the Gloas node at consensus-specs v1.7.0 (EIP-8015, EIP-8365, EIP-8483), why one type serves both forks, and how the vectors are run for each |
| [leanXMSS on the beacon chain](xmss.md) | What the fork after Heze adds (EIP-8530, EIP-8390, EIP-8205, EIP-8531), why none of it is a `pq` module, how a proposer proves the votes it heard, how keys and leaves are handled, and what a devnet beside Silver showed |
| [Receiving Req/Resp Messages](snappy-receive.md) | Where the proved Snappy receive step is used, what is proved and what is not, when the Rust reader is used instead, and how to move the pin |
| [Verification Tooling](model-check.md) | Which verification technique applies to which zone, classified by assurance strength |

Each document states its own status and the upstream revision it was read at. Where two
disagree, the one with the later `last_updated` is current — and the disagreement is a
defect worth reporting.
