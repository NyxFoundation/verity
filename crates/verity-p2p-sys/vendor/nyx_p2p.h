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

#endif
