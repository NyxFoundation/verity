"""Write verity-crypto's test vectors from the specification's own crypto calls.

    .venv/bin/python -I <verity>/tools/pq-orbit/gen_crypto_vectors.py \
        <verity>/crates/verity-crypto/tests/vectors/pq_crypto.txt

Run from a consensus-specs checkout whose pyspec is built. Every value comes from the PQ
module's functions (`shake256`, SHA-256, `xmss_sign`, `xmss_verify`, `compute_vrf_leaf`, `compute_cells_and_kzg_proofs`) and from
py-lean-pq, the library those functions call. One `name = hex` per line.
"""
import sys

import py_lean_pq as leanpq
from eth_consensus_specs.pq import minimal as spec
from eth_consensus_specs.utils import xmss

out = []
emit = lambda name, value: out.append(f"{name} = {bytes(value).hex()}")

for i, data in enumerate([b"", b"abc", bytes(range(200))]):
    emit(f"shake256.{i}.data", data)
    emit(f"shake256.{i}.digest", spec.shake256(data))
    emit(f"hash.{i}.digest", spec.sha256_hash(data).digest())

# The specification's test key for seed 1: pruned to the range utils/xmss.py states.
first, last = xmss.TEST_KEY_FIRST_LEAF, xmss.TEST_KEY_FIRST_LEAF + xmss.TEST_KEY_LEAVES - 1
seed = (1).to_bytes(32, "big")
message = spec.Bytes36(bytes(range(36)))
emit("xmss.seed", seed)
emit("xmss.first_leaf", first.to_bytes(4, "little"))
emit("xmss.last_leaf", last.to_bytes(4, "little"))
emit("xmss.pubkey", xmss.SkToPk(1))
emit("xmss.message", message)
for leaf in (first, first + 7, last):
    signature = spec.xmss_sign(1, spec.Uint64(leaf), message)
    assert spec.xmss_verify(spec.XMSSPubkey(xmss.SkToPk(1)), message, signature)
    assert xmss.LeafIndex(signature) == leaf
    emit(f"xmss.signature.{leaf}", signature)

vrf_seed = b"\x03" * 32
key = leanpq.VrfKey.from_seed_pruned(vrf_seed, 1000, 1999)
emit("vrf.seed", vrf_seed)
emit("vrf.root", key.root())
for slot in (1000, 1500, 1999):
    proof = key.proof(slot)
    leanpq.vrf_verify(key.root(), slot, proof)
    emit(f"vrf.proof.{slot}", proof)
    emit(f"vrf.leaf.{slot}", spec.compute_vrf_leaf(spec.Bytes36(proof[:36]), spec.Uint64(slot)))

# KZG: three cells of one blob, with the blob's commitment and the cells' proofs.
from hashlib import sha256

# `spec.kzg` is the module the specification's own KZG calls go to (`utils/kzg.py`, c-kzg-4844).
kzg = spec.kzg
kzg.load_trusted_setup()
blob = bytes(b"".join(b"\x00" + sha256(i.to_bytes(8, "little")).digest()[1:] for i in range(4096)))
commitment = kzg.blob_to_kzg_commitment(blob)
cells, proofs = kzg.compute_cells_and_kzg_proofs(blob)
emit("kzg.commitment", commitment)
for index in (0, 5, 127):
    assert kzg.verify_cell_kzg_proof_batch([commitment], [index], [cells[index]], [proofs[index]])
    emit(f"kzg.cell.{index}", cells[index])
    emit(f"kzg.proof.{index}", proofs[index])

open(sys.argv[1], "w").write("\n".join(out) + "\n")
print(len(out), "values")
