#ifndef NYX_P2P_H
#define NYX_P2P_H

#include <stdint.h>

/* Linux GNU x86-64, SysV. All 32 words must be mapped and writable.
 * Input: x[10] points to x[11] readable, nonwrapping bytes, disjoint from
 * context, return address and code. Empty inputs need no readable byte.
 * Output: x[10] = status (0 success, 1 malformed); x[11] = value;
 * x[12] = consumed. Errors zero both outputs. Every other word is preserved.
 * No scratch, no allocation, no retained pointer. No ABI header is interpreted;
 * the symbol versions this layout. Pointer validity is the caller's obligation.
 */
typedef struct { uint64_t x[32]; } nyx_p2p_context_v1;

uint64_t nyx_p2p_v1_decode_varint(nyx_p2p_context_v1 *context);

/* Input: x[10] is any u64; x[11] points to ten mapped, writable,
 * nonwrapping bytes, disjoint from context, return address and code.
 * Output: x[10] = 0; x[11] = encoded length (1..10); x[12] = 0.
 * The shortest LEB128 representation is written at the original x[11].
 * The remaining output bytes and every other context word are preserved.
 * Returns zero; no input value can fail. Pointer validity and the fixed
 * ten-byte capacity are caller preconditions, not runtime checks.
 */
uint64_t nyx_p2p_v1_encode_varint(nyx_p2p_context_v1 *context);

#endif
