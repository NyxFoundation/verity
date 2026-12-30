#ifndef NYX_SNAPPY_H
#define NYX_SNAPPY_H

#include <stdint.h>

#if !defined(__x86_64__) || !defined(__linux__) || !defined(__ELF__)
#error "nyx-snappy requires x86-64 Linux ELF with the System V ABI"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* All calls require a disjoint 256-byte context and valid buffers.
 * See docs/design/frame-primitives.md and block-decompression.md for contracts. */
typedef struct { uint64_t words[32]; } nyx_snappy_context;

/* in: [10] three-byte pointer; out: [10]=0, [11]=value, [12]=3; return 0 */
uint64_t nyx_snappy_v1_read_u24_le(nyx_snappy_context *ctx);
/* in: [10] value, [11] three-byte output pointer
 * out: success 0/3/0, overflow 1/0/0 without writes; return status */
uint64_t nyx_snappy_v1_write_u24_le(nyx_snappy_context *ctx);
/* in: [10] input pointer, [11] length; out: 0/masked-crc/length; return 0
 * A zero length allows a null input pointer. */
uint64_t nyx_snappy_v1_masked_crc32c(nyx_snappy_context *ctx);

/* in: [10] input pointer, [11] compressed byte length
 * out: success 0/declared-u32-length/header-bytes; malformed 1/0/0.
 * Reads at most five bytes. Check the returned length before allocating. */
uint64_t nyx_snappy_v1_block_length(nyx_snappy_context *ctx);
/* in: [10] input pointer, [11] compressed byte length,
 *     [12] output pointer, [13] output capacity
 * out: [10] status (0 success, 1 malformed, 2 insufficient capacity),
 *      [11] completed output bytes, [12] input length on success, zero on error.
 * Input, output, and context must be disjoint. Null buffers require zero length.
 * Every unused output byte is preserved. Discard all output on any error. */
uint64_t nyx_snappy_v1_decompress_block(nyx_snappy_context *ctx);

#ifdef __cplusplus
}
static_assert(sizeof(nyx_snappy_context) == 256, "context size");
static_assert(alignof(nyx_snappy_context) == 8, "context alignment");
#else
_Static_assert(sizeof(nyx_snappy_context) == 256, "context size");
_Static_assert(_Alignof(nyx_snappy_context) == 8, "context alignment");
#endif
#endif
