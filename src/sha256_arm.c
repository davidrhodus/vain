#ifdef __ARM_FEATURE_SHA2

#include "sha256_arm.h"
#include <arm_neon.h>

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

/*
 * SHA-256 block compression using ARM Crypto Extensions.
 *
 * Based on the public-domain noloader/SHA-Intrinsics implementation
 * by Jeffrey Walton.  In each round group, su0 + su1 complete the
 * message schedule for the SAME target vector (not delayed).
 */
void sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32x4_t S0, S1, S0_SAVE, S1_SAVE;
    uint32x4_t M0, M1, M2, M3;
    uint32x4_t TMP0, TMP1, TMP2;

    S0 = vld1q_u32(&state[0]);
    S1 = vld1q_u32(&state[4]);
    S0_SAVE = S0;
    S1_SAVE = S1;

    M0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&block[0])));
    M1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&block[16])));
    M2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&block[32])));
    M3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&block[48])));

    TMP0 = vaddq_u32(M0, vld1q_u32(&K256[0x00]));

    /* Rounds 0-3 */
    M0 = vsha256su0q_u32(M0, M1);
    TMP2 = S0;
    TMP1 = vaddq_u32(M1, vld1q_u32(&K256[0x04]));
    S0 = vsha256hq_u32(S0, S1, TMP0);
    S1 = vsha256h2q_u32(S1, TMP2, TMP0);
    M0 = vsha256su1q_u32(M0, M2, M3);

    /* Rounds 4-7 */
    M1 = vsha256su0q_u32(M1, M2);
    TMP2 = S0;
    TMP0 = vaddq_u32(M2, vld1q_u32(&K256[0x08]));
    S0 = vsha256hq_u32(S0, S1, TMP1);
    S1 = vsha256h2q_u32(S1, TMP2, TMP1);
    M1 = vsha256su1q_u32(M1, M3, M0);

    /* Rounds 8-11 */
    M2 = vsha256su0q_u32(M2, M3);
    TMP2 = S0;
    TMP1 = vaddq_u32(M3, vld1q_u32(&K256[0x0c]));
    S0 = vsha256hq_u32(S0, S1, TMP0);
    S1 = vsha256h2q_u32(S1, TMP2, TMP0);
    M2 = vsha256su1q_u32(M2, M0, M1);

    /* Rounds 12-15 */
    M3 = vsha256su0q_u32(M3, M0);
    TMP2 = S0;
    TMP0 = vaddq_u32(M0, vld1q_u32(&K256[0x10]));
    S0 = vsha256hq_u32(S0, S1, TMP1);
    S1 = vsha256h2q_u32(S1, TMP2, TMP1);
    M3 = vsha256su1q_u32(M3, M1, M2);

    /* Rounds 16-19 */
    M0 = vsha256su0q_u32(M0, M1);
    TMP2 = S0;
    TMP1 = vaddq_u32(M1, vld1q_u32(&K256[0x14]));
    S0 = vsha256hq_u32(S0, S1, TMP0);
    S1 = vsha256h2q_u32(S1, TMP2, TMP0);
    M0 = vsha256su1q_u32(M0, M2, M3);

    /* Rounds 20-23 */
    M1 = vsha256su0q_u32(M1, M2);
    TMP2 = S0;
    TMP0 = vaddq_u32(M2, vld1q_u32(&K256[0x18]));
    S0 = vsha256hq_u32(S0, S1, TMP1);
    S1 = vsha256h2q_u32(S1, TMP2, TMP1);
    M1 = vsha256su1q_u32(M1, M3, M0);

    /* Rounds 24-27 */
    M2 = vsha256su0q_u32(M2, M3);
    TMP2 = S0;
    TMP1 = vaddq_u32(M3, vld1q_u32(&K256[0x1c]));
    S0 = vsha256hq_u32(S0, S1, TMP0);
    S1 = vsha256h2q_u32(S1, TMP2, TMP0);
    M2 = vsha256su1q_u32(M2, M0, M1);

    /* Rounds 28-31 */
    M3 = vsha256su0q_u32(M3, M0);
    TMP2 = S0;
    TMP0 = vaddq_u32(M0, vld1q_u32(&K256[0x20]));
    S0 = vsha256hq_u32(S0, S1, TMP1);
    S1 = vsha256h2q_u32(S1, TMP2, TMP1);
    M3 = vsha256su1q_u32(M3, M1, M2);

    /* Rounds 32-35 */
    M0 = vsha256su0q_u32(M0, M1);
    TMP2 = S0;
    TMP1 = vaddq_u32(M1, vld1q_u32(&K256[0x24]));
    S0 = vsha256hq_u32(S0, S1, TMP0);
    S1 = vsha256h2q_u32(S1, TMP2, TMP0);
    M0 = vsha256su1q_u32(M0, M2, M3);

    /* Rounds 36-39 */
    M1 = vsha256su0q_u32(M1, M2);
    TMP2 = S0;
    TMP0 = vaddq_u32(M2, vld1q_u32(&K256[0x28]));
    S0 = vsha256hq_u32(S0, S1, TMP1);
    S1 = vsha256h2q_u32(S1, TMP2, TMP1);
    M1 = vsha256su1q_u32(M1, M3, M0);

    /* Rounds 40-43 */
    M2 = vsha256su0q_u32(M2, M3);
    TMP2 = S0;
    TMP1 = vaddq_u32(M3, vld1q_u32(&K256[0x2c]));
    S0 = vsha256hq_u32(S0, S1, TMP0);
    S1 = vsha256h2q_u32(S1, TMP2, TMP0);
    M2 = vsha256su1q_u32(M2, M0, M1);

    /* Rounds 44-47 */
    M3 = vsha256su0q_u32(M3, M0);
    TMP2 = S0;
    TMP0 = vaddq_u32(M0, vld1q_u32(&K256[0x30]));
    S0 = vsha256hq_u32(S0, S1, TMP1);
    S1 = vsha256h2q_u32(S1, TMP2, TMP1);
    M3 = vsha256su1q_u32(M3, M1, M2);

    /* Rounds 48-51 (no scheduling) */
    TMP2 = S0;
    TMP1 = vaddq_u32(M1, vld1q_u32(&K256[0x34]));
    S0 = vsha256hq_u32(S0, S1, TMP0);
    S1 = vsha256h2q_u32(S1, TMP2, TMP0);

    /* Rounds 52-55 */
    TMP2 = S0;
    TMP0 = vaddq_u32(M2, vld1q_u32(&K256[0x38]));
    S0 = vsha256hq_u32(S0, S1, TMP1);
    S1 = vsha256h2q_u32(S1, TMP2, TMP1);

    /* Rounds 56-59 */
    TMP2 = S0;
    TMP1 = vaddq_u32(M3, vld1q_u32(&K256[0x3c]));
    S0 = vsha256hq_u32(S0, S1, TMP0);
    S1 = vsha256h2q_u32(S1, TMP2, TMP0);

    /* Rounds 60-63 */
    TMP2 = S0;
    S0 = vsha256hq_u32(S0, S1, TMP1);
    S1 = vsha256h2q_u32(S1, TMP2, TMP1);

    /* Feed-forward */
    vst1q_u32(&state[0], vaddq_u32(S0, S0_SAVE));
    vst1q_u32(&state[4], vaddq_u32(S1, S1_SAVE));
}

void sha256_compress_precomputed(uint32_t state[8], const uint32_t wk[64])
{
    uint32x4_t S0 = vld1q_u32(&state[0]);
    uint32x4_t S1 = vld1q_u32(&state[4]);
    uint32x4_t S0_SAVE = S0, S1_SAVE = S1;
    uint32x4_t T, P;

    for (int i = 0; i < 16; i++) {
        T = vld1q_u32(&wk[4 * i]);
        P = S0;
        S0 = vsha256hq_u32(S0, S1, T);
        S1 = vsha256h2q_u32(S1, P, T);
    }

    vst1q_u32(&state[0], vaddq_u32(S0, S0_SAVE));
    vst1q_u32(&state[4], vaddq_u32(S1, S1_SAVE));
}

void sha256_precompute_schedule(const uint8_t block[64], uint32_t wk[64])
{
    uint32_t W[64];

    for (int i = 0; i < 16; i++)
        W[i] = ((uint32_t)block[4*i] << 24)
             | ((uint32_t)block[4*i+1] << 16)
             | ((uint32_t)block[4*i+2] << 8)
             |  (uint32_t)block[4*i+3];

    for (int i = 16; i < 64; i++) {
        uint32_t s0 = (W[i-15] >> 7  | W[i-15] << 25)
                    ^ (W[i-15] >> 18 | W[i-15] << 14)
                    ^ (W[i-15] >> 3);
        uint32_t s1 = (W[i-2] >> 17 | W[i-2] << 15)
                    ^ (W[i-2] >> 19 | W[i-2] << 13)
                    ^ (W[i-2] >> 10);
        W[i] = W[i-16] + s0 + W[i-7] + s1;
    }

    for (int i = 0; i < 64; i++)
        wk[i] = W[i] + K256[i];
}

#endif /* __ARM_FEATURE_SHA2 */
