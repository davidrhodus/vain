#ifndef SHA256_ARM_H
#define SHA256_ARM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __ARM_FEATURE_SHA2

/* Compress a single 64-byte block into an 8-word SHA-256 state. */
void sha256_compress(uint32_t state[8], const uint8_t block[64]);

/* Precompute the full W+K schedule for a constant block (64 uint32 values). */
void sha256_precompute_schedule(const uint8_t block[64], uint32_t wk[64]);

/* Compress a block using a precomputed W+K schedule (skips message expansion). */
void sha256_compress_precomputed(uint32_t state[8], const uint32_t wk[64]);

#endif /* __ARM_FEATURE_SHA2 */
#endif
