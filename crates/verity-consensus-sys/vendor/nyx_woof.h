#ifndef NYX_WOOF_V1_H
#define NYX_WOOF_V1_H

#include <stdint.h>

#define NYX_WOOF_ABI_VERSION UINT64_C(1)
#define NYX_WOOF_CONTEXT_WORDS 32
#define NYX_WOOF_PROOF_CHUNKS 64
#define NYX_WOOF_MAX_PROOF_BYTES UINT64_C(1048576)
#define NYX_WOOF_LAYOUT_BYTES UINT64_C(1024)
#define NYX_WOOF_TOPIC_SCRATCH_BYTES UINT64_C(816)
#define NYX_WOOF_TOPIC_SPAN_BYTES UINT64_C(16)
#define NYX_WOOF_TOPIC_MAX_DEPTH UINT64_C(100)
#define NYX_WOOF_OBJECTS_SCRATCH_BYTES UINT64_C(848)
#define NYX_WOOF_OBJECTS_SPANS_BYTES UINT64_C(48)

typedef struct { uint64_t x[NYX_WOOF_CONTEXT_WORDS]; } nyx_woof_context_v1;
typedef struct { uint64_t offset; uint64_t length; } nyx_woof_span_v1;

enum nyx_woof_status_v1 {
    NYX_WOOF_OK = 0,
    NYX_WOOF_LENGTH = 1,
    NYX_WOOF_VALUE = 2,
    NYX_WOOF_GEOMETRY = 4,
    NYX_WOOF_CAPACITY = 5,
    NYX_WOOF_MALFORMED = 6,
    NYX_WOOF_MISSING = 7,
    NYX_WOOF_RESOURCE = 8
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

/* See docs/topic-subscription-x64-contract.md for the complete contract.
 * x[0] = 1; x[2..3] = scratch address/capacity; x[1,4..9,14..31] = 0.
 * x[10..13] = input address, protobuf body length, output address/capacity.
 * Scratch is 816 writable bytes aligned to 8, with unspecified final contents.
 * Output is a 16-byte span aligned to 8, written only on success.
 * Return = x[10] = status; x[11..12] = topic offset/length, else 0,0.
 * Unknown fields are checked and skipped; the last top-level topic wins.
 * Only x[10..12], scratch, and successful output may change.
 */
uint64_t nyx_woof_v1_decode_topic_subscription(nyx_woof_context_v1 *context);

/* See docs/topic-encoding-x64-contract.md for the complete contract.
 * x[0] = 1; x[1..9,14..31] = 0; no scratch is used.
 * x[10..13] = topic address/length, output address/capacity.
 * Output contains the protobuf body, without the outer stream prefix.
 * Return = x[10] = status; x[11..12] = encoded length/topic length, else 0,0.
 * Only x[10..12] and the successful output body may change.
 */
uint64_t nyx_woof_v1_encode_topic_subscription(nyx_woof_context_v1 *context);

/* See docs/object-pieces-x64-contract.md for the complete contract.
 * x[0] = 1; x[2..3] = scratch address/capacity; x[1,4..9,14..31] = 0.
 * x[10..13] = input address, body length, output address/capacity.
 * Scratch is 848 writable bytes aligned to 8. Output is 48 bytes aligned to 8.
 * Output contains spans for objectID, metadata, and opaque compressed pieces.
 * An absent optional field has offset UINT64_MAX and length zero.
 * Return = x[10] = status; x[11..12] = optional presence mask/body length on
 * success, else 0,0. Mask bit 0 is metadata; bit 1 is pieces.
 * Rejection preserves output. Only x[10..12], scratch and successful output change.
 */
uint64_t nyx_woof_v1_decode_object_pieces(nyx_woof_context_v1 *context);

/* Encode required objectID and optional metadata/pieces bytes in canonical field order.
 * x10/11, x12/13, x14/15: read-only address/length pairs (may alias each other).
 * x16: presence mask (metadata = 1, pieces = 2); absent pairs are ignored.
 * x17/18: output address/capacity; all unused slots are zero. No scratch.
 * Success: x10/RAX = 0, x11 = body length, x12 = presence mask.
 * All checks precede input access and output writes; rejection preserves output.
 */
uint64_t nyx_woof_v1_encode_object_pieces(nyx_woof_context_v1 *context);

#ifdef __cplusplus
}
#endif

#endif
