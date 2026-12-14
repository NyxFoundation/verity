"""Write verity-crypto's trusted setup from the specification's.

    python3 -I <verity>/tools/pq-orbit/gen_trusted_setup.py \
        presets/mainnet/trusted_setups/trusted_setup_4096.json \
        <verity>/crates/verity-crypto/trusted_setup_4096.bin

The output is the file's three point lists as bytes, in the order asm-crypto's
`crypto_kzg_trusted_setup_of_bytes` takes them: the 4096 Lagrange points of G1 (48 bytes
each), the 4096 monomial points of G1, the 65 monomial points of G2 (96 bytes each).
"""
import json
import sys

setup = json.load(open(sys.argv[1]))
out = b""
for name, count, size in (("g1_lagrange", 4096, 48), ("g1_monomial", 4096, 48), ("g2_monomial", 65, 96)):
    points = [bytes.fromhex(p.removeprefix("0x")) for p in setup[name]]
    assert len(points) == count and all(len(p) == size for p in points), name
    out += b"".join(points)
open(sys.argv[2], "wb").write(out)
print(len(out), "bytes")
