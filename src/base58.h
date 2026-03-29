#ifndef BASE58_H
#define BASE58_H

#include <stdint.h>

/* Base58 alphabet (Bitcoin/Solana variant) */
extern const char B58_ALPHABET[59];

/* ── Firedancer intermediate state (for partial prefix check) ── */

typedef struct {
    uint64_t intermediate[9]; /* base-58^5 groups, each < 656356768 */
    int      leading_ones;    /* leading zero bytes in input → '1' chars */
    int      skip;            /* leading raw zero digits to skip */
} b58_state_t;

/* Compute base-58^5 intermediates from 32 bytes. */
void b58_intermediates(const uint8_t in[32], b58_state_t *st);

/* Extract first n base58 chars from intermediates. buf must hold n+1 bytes. */
void b58_prefix(const b58_state_t *st, char *buf, int n);

/* Full digit extraction from precomputed intermediates. Returns string length. */
int b58_encode(const b58_state_t *st, char *buf);

/* Drop-in: intermediates + full encode in one call. buf >= 45 bytes. */
int b58enc32(const uint8_t in[32], char *buf);

/* Reference encoder (old division-based, for verification). */
int b58enc32_ref(const uint8_t in[32], char *buf);

/* Decode base58 string into 32 bytes. Returns 0 on success, -1 on error. */
int b58dec32(const char *str, uint8_t out[32]);

#endif
