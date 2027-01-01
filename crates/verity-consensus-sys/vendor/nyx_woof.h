#ifndef NYX_WOOF_V1_H
#define NYX_WOOF_V1_H

#include <stdint.h>

#define NYX_WOOF_ABI_VERSION UINT64_C(1)
#define NYX_WOOF_CONTEXT_WORDS 32
#define NYX_WOOF_PROOF_CHUNKS 64
#define NYX_WOOF_MAX_PROOF_BYTES UINT64_C(1048576)
#define NYX_WOOF_LAYOUT_BYTES UINT64_C(1024)

typedef struct { uint64_t x[NYX_WOOF_CONTEXT_WORDS]; } nyx_woof_context_v1;
typedef struct { uint64_t offset; uint64_t length; } nyx_woof_span_v1;

enum nyx_woof_status_v1 {
    NYX_WOOF_OK = 0,
    NYX_WOOF_LENGTH = 1,
    NYX_WOOF_VALUE = 2,
    NYX_WOOF_GEOMETRY = 4,
    NYX_WOOF_CAPACITY = 5
};

/* Linux x86-64 SysV only. See docs/woof-x64-contract.md for ownership.
 * x[0] = 1; x[1..9] and x[14..31] = 0; no scratch or reserved stack.
 * x[10..13] = input address, input byte length, output address, capacity.
 * Return = x[10] = status. x[11..12] = 64,width on success, else 0,0.
 * Writes 64 LE64 offset/length pairs on success; leaves output unchanged
 * on rejection. Only x[10..12] change. Proof bytes are never read.
 * Context must be mapped, writable, aligned, and separate from data/code.
 */
#ifdef __cplusplus
extern "C" {
#endif
uint64_t nyx_woof_v1_compute_proof_chunks(nyx_woof_context_v1 *context);
#ifdef __cplusplus
}
#endif

#endif
