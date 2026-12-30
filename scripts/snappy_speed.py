"""Owner-approved receive-path regression limits, including allocation and CRC."""
import math

SIZE_BOUNDARY = 4096
MIN_RATIO = 0.4
MAX_ADDED_NS = 50.0


def accepts(size, native_ns, reference_ns):
    if size <= 0 or not all(math.isfinite(n) and n > 0 for n in (native_ns, reference_ns)):
        return False
    if size >= SIZE_BOUNDARY:
        return reference_ns / native_ns >= MIN_RATIO
    return native_ns - reference_ns <= MAX_ADDED_NS
