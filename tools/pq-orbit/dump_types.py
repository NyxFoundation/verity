"""Dump every SSZ type of the pq spec module as a structural description."""
import importlib, sys, inspect
from ssz.bitfields import BitList, BitVector, ProgressiveBitList
from ssz.boolean import Boolean
from ssz.byte_arrays import ByteList, ByteVector
from ssz.collections import List, ProgressiveList, Vector
from ssz.container import Container, ProgressiveContainer
from ssz.uint import BaseUint

preset = sys.argv[1]
m = importlib.import_module(f"eth_consensus_specs.pq.{preset}")
names = {}
for k, v in vars(m).items():
    if inspect.isclass(v):
        names.setdefault(v, k)

def nm(t):
    return names.get(t, t.__name__)

def desc(t):
    if issubclass(t, Boolean): return "bool"
    if issubclass(t, BaseUint): return f"uint{t.BYTE_LENGTH*8}"
    if issubclass(t, ByteVector): return f"ByteVector[{t.LENGTH}]"
    if issubclass(t, ByteList): return f"ByteList[{t.LIMIT}]"
    if issubclass(t, BitVector): return f"BitVector[{t.LENGTH}]"
    if issubclass(t, ProgressiveBitList): return f"ProgressiveBitList[{t.LIMIT}]"
    if issubclass(t, BitList): return f"BitList[{t.LIMIT}]"
    if issubclass(t, ProgressiveList): return f"ProgressiveList[{nm(t.ELEMENT_TYPE)}, {t.LIMIT}]"
    if issubclass(t, Vector): return f"Vector[{nm(t.ELEMENT_TYPE)}, {t.LENGTH}]"
    if issubclass(t, List): return f"List[{nm(t.ELEMENT_TYPE)}, {t.LIMIT}]"
    if issubclass(t, ProgressiveContainer):
        af = "".join("1" if b else "0" for b in t.ACTIVE_FIELDS)
        return f"ProgressiveContainer({af}) " + "; ".join(f"{n}: {nm(f)}" for n, f in t._FIELD_TYPES)
    if issubclass(t, Container):
        return "Container " + "; ".join(f"{n}: {nm(f)}" for n, f in t._FIELD_TYPES)
    return None

seen = {}
def visit(t):
    if t in seen: return
    d = desc(t)
    if d is None: return
    seen[t] = d
    for c in ([f for _, f in getattr(t, "_FIELD_TYPES", [])] + ([t.ELEMENT_TYPE] if hasattr(t, "ELEMENT_TYPE") and inspect.isclass(getattr(t,"ELEMENT_TYPE",None)) else [])):
        visit(c)

for k, v in vars(m).items():
    if inspect.isclass(v):
        try:
            visit(v)
        except Exception as e:
            print("#ERR", k, e)
for t, d in sorted(seen.items(), key=lambda x: nm(x[0])):
    print(f"{nm(t)} := {d}")
