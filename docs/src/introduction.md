---
title: Introduction
last_updated: 2026-12-14
tags:
  - introduction
---

# Introduction

**Verity** is the Provable Consensus Client — an Ethereum consensus client by
[Nyx Foundation](https://github.com/NyxFoundation) whose goal is a consensus core proven in
[Lean 4](https://leanprover.github.io/) to match the specification, wrapped in a Rust runtime.

Verity follows the **pq-orbit** fork of the consensus specifications: a beacon-chain fork on
top of Heze that replaces BLS with leanXMSS, a hash-based post-quantum signature, and does
not aggregate signatures.

> Verity is under active development and has not been released. The Rust runtime runs a
> network of its own, from a PQ genesis or from a Heze genesis that upgrades to PQ; no Lean
> code is linked into it yet, so nothing it runs is proven today. It has not joined a network
> of another client: no execution client implements the PQ fork, and the other clients'
> pq-orbit work does not yet read the specification's genesis.

## Why Verity

- **Proven, not only tested.** The aim is that the consensus core is shown to match the
  specification, ruling out whole classes of bugs before the code runs.
- **Built in Lean 4.** A theorem prover and dependently typed language for both proofs and
  programs.
- **Post-quantum.** It follows the specification's post-quantum fork from the start.

## Where to go next

- [Overview](./getting-started/overview.md) — build it, start a local network, run the tests.
- [Formal Verification](./concepts/formal-verification.md) — what "proven correct" means here,
  and where the client stands.
- [Architecture](./reference/architecture.md) — what runs today and how the crates fit.
