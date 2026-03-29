#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <sodium.h>
#include "src/base58.h"
#include "src/sha256_arm.h"
#include "src/net.h"

static int failures = 0;
static int tests = 0;

#define CHECK(cond, ...) do { \
    tests++; \
    if (!(cond)) { \
        printf("FAIL [%s:%d] ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); \
        failures++; \
    } \
} while(0)

/* ── Base58 tests ────────────────────────────────────────────────────── */

static void test_b58_firedancer_vs_ref(void)
{
    printf("base58: firedancer vs reference...\n");
    uint8_t buf[32];
    char fd[46], ref[46];

    /* Edge: all zeros */
    memset(buf, 0, 32);
    b58enc32(buf, fd); b58enc32_ref(buf, ref);
    CHECK(strcmp(fd, ref) == 0, "all-zero: fd=%s ref=%s", fd, ref);

    /* Edge: all 0xFF */
    memset(buf, 0xFF, 32);
    b58enc32(buf, fd); b58enc32_ref(buf, ref);
    CHECK(strcmp(fd, ref) == 0, "all-FF: fd=%s ref=%s", fd, ref);

    /* Edge: single byte 1 */
    memset(buf, 0, 32); buf[31] = 1;
    b58enc32(buf, fd); b58enc32_ref(buf, ref);
    CHECK(strcmp(fd, ref) == 0, "0x01: fd=%s ref=%s", fd, ref);

    /* Edge: leading zeros */
    memset(buf, 0, 32); buf[30] = 0xAB; buf[31] = 0xCD;
    b58enc32(buf, fd); b58enc32_ref(buf, ref);
    CHECK(strcmp(fd, ref) == 0, "leading-zero: fd=%s ref=%s", fd, ref);

    /* 10000 random */
    srand(42);
    int rand_ok = 0;
    for (int t = 0; t < 10000; t++) {
        for (int i = 0; i < 32; i++) buf[i] = rand() & 0xFF;
        b58enc32(buf, fd); b58enc32_ref(buf, ref);
        if (strcmp(fd, ref) == 0) rand_ok++;
    }
    CHECK(rand_ok == 10000, "random: %d/10000 passed", rand_ok);
}

static void test_b58_roundtrip(void)
{
    printf("base58: encode/decode roundtrip...\n");
    srand(123);
    int ok = 0;
    for (int t = 0; t < 1000; t++) {
        uint8_t orig[32], decoded[32];
        for (int i = 0; i < 32; i++) orig[i] = rand() & 0xFF;
        char encoded[46];
        b58enc32(orig, encoded);
        int rc = b58dec32(encoded, decoded);
        if (rc == 0 && memcmp(orig, decoded, 32) == 0) ok++;
    }
    CHECK(ok == 1000, "roundtrip: %d/1000 passed", ok);
}

static void test_b58_partial_prefix(void)
{
    printf("base58: partial prefix extraction...\n");
    uint8_t buf[32];
    srand(999);
    int ok = 0;
    for (int t = 0; t < 1000; t++) {
        for (int i = 0; i < 32; i++) buf[i] = rand() & 0xFF;

        b58_state_t st;
        b58_intermediates(buf, &st);

        char full[46];
        b58_encode(&st, full);

        /* Check prefix extraction matches full encode */
        for (int n = 1; n <= 10 && n <= (int)strlen(full); n++) {
            char pfx[12];
            b58_prefix(&st, pfx, n);
            if (strncmp(pfx, full, n) == 0) ok++;
            else {
                printf("  mismatch at test %d, n=%d: pfx=%s full=%.10s\n",
                       t, n, pfx, full);
                break;
            }
        }
    }
    CHECK(ok == 10000, "prefix extraction: %d/10000 passed", ok);
}

/* ── SHA-256 tests ───────────────────────────────────────────────────── */

static void test_sha256_arm(void)
{
#ifdef __ARM_FEATURE_SHA2
    printf("sha256: ARM HW vs libsodium...\n");

    /* Test vector: SHA-256("abc") */
    static const uint32_t IV[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };
    uint8_t block[64] = {0};
    block[0]=0x61; block[1]=0x62; block[2]=0x63; block[3]=0x80;
    block[63]=0x18;

    uint32_t state[8];
    memcpy(state, IV, 32);
    sha256_compress(state, block);

    uint8_t hash_arm[32];
    for (int i = 0; i < 8; i++) {
        hash_arm[4*i]   = state[i] >> 24;
        hash_arm[4*i+1] = state[i] >> 16;
        hash_arm[4*i+2] = state[i] >> 8;
        hash_arm[4*i+3] = state[i];
    }

    uint8_t hash_sodium[32];
    crypto_hash_sha256(hash_sodium, (const uint8_t*)"abc", 3);

    CHECK(memcmp(hash_arm, hash_sodium, 32) == 0,
          "SHA-256(\"abc\") ARM vs libsodium");

    /* Test precomputed schedule path */
    /* Hash 80 bytes: zeros(32) | "test_seed_12345!" | zeros(32) */
    uint8_t msg[80] = {0};
    memcpy(msg + 32, "test_seed_12345!", 16);

    /* libsodium */
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, msg, 80);
    crypto_hash_sha256_final(&st, hash_sodium);

    /* ARM: two blocks */
    uint8_t block1[64];
    memcpy(block1, msg + 64, 16);
    block1[16] = 0x80;
    memset(block1 + 17, 0, 64 - 17 - 8);
    block1[56]=0; block1[57]=0; block1[58]=0; block1[59]=0;
    block1[60]=0; block1[61]=0; block1[62]=0x02; block1[63]=0x80;

    uint32_t wk[64];
    sha256_precompute_schedule(block1, wk);

    memcpy(state, IV, 32);
    sha256_compress(state, msg); /* block 0 */
    sha256_compress_precomputed(state, wk); /* block 1 */

    for (int i = 0; i < 8; i++) {
        hash_arm[4*i]   = state[i] >> 24;
        hash_arm[4*i+1] = state[i] >> 16;
        hash_arm[4*i+2] = state[i] >> 8;
        hash_arm[4*i+3] = state[i];
    }

    CHECK(memcmp(hash_arm, hash_sodium, 32) == 0,
          "SHA-256 two-block precomputed vs libsodium");

    /* 100 random 80-byte messages */
    srand(77);
    int ok = 0;
    for (int t = 0; t < 100; t++) {
        for (int i = 0; i < 80; i++) msg[i] = rand() & 0xFF;

        crypto_hash_sha256_init(&st);
        crypto_hash_sha256_update(&st, msg, 80);
        crypto_hash_sha256_final(&st, hash_sodium);

        memcpy(block1, msg + 64, 16);
        block1[16] = 0x80;
        memset(block1 + 17, 0, 64 - 17 - 8);
        block1[56]=0; block1[57]=0; block1[58]=0; block1[59]=0;
        block1[60]=0; block1[61]=0; block1[62]=0x02; block1[63]=0x80;
        sha256_precompute_schedule(block1, wk);

        memcpy(state, IV, 32);
        sha256_compress(state, msg);
        sha256_compress_precomputed(state, wk);

        for (int i = 0; i < 8; i++) {
            hash_arm[4*i]   = state[i] >> 24;
            hash_arm[4*i+1] = state[i] >> 16;
            hash_arm[4*i+2] = state[i] >> 8;
            hash_arm[4*i+3] = state[i];
        }
        if (memcmp(hash_arm, hash_sodium, 32) == 0) ok++;
    }
    CHECK(ok == 100, "SHA-256 random 80-byte: %d/100 passed", ok);
#else
    printf("sha256: ARM HW not available, skipping\n");
#endif
}

/* ── Ed25519 keypair test ────────────────────────────────────────────── */

static void test_keypair_validity(void)
{
    printf("ed25519: keypair validity...\n");

    /* Generate a few keypairs with libsodium and verify base58 */
    srand(55);
    int ok = 0;
    for (int t = 0; t < 100; t++) {
        uint8_t seed[32], pk[32], sk[64];
        for (int i = 0; i < 32; i++) seed[i] = rand() & 0xFF;
        crypto_sign_ed25519_seed_keypair(pk, sk, seed);

        /* Verify sk = seed || pk */
        CHECK(memcmp(sk, seed, 32) == 0, "sk[0:32] != seed at t=%d", t);
        CHECK(memcmp(sk + 32, pk, 32) == 0, "sk[32:64] != pk at t=%d", t);

        /* Verify base58 roundtrip */
        char addr[46];
        b58enc32(pk, addr);
        uint8_t decoded[32];
        int rc = b58dec32(addr, decoded);
        if (rc == 0 && memcmp(pk, decoded, 32) == 0) ok++;
    }
    CHECK(ok == 100, "keypair base58 roundtrip: %d/100", ok);
}

/* ── Seed mode (CreateAccountWithSeed) test ──────────────────────────── */

static void test_seed_mode(void)
{
    printf("seed mode: SHA-256(base||seed||owner)...\n");

    /* Known test: base=1, owner=3, seed="test" */
    uint8_t base_pk[32] = {0}; base_pk[31] = 1;
    uint8_t owner_pk[32] = {0}; owner_pk[31] = 3;
    const char *seed = "abcdefghijklmnop"; /* 16 chars */

    /* Compute with libsodium */
    uint8_t hash[32];
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, base_pk, 32);
    crypto_hash_sha256_update(&st, (const uint8_t *)seed, 16);
    crypto_hash_sha256_update(&st, owner_pk, 32);
    crypto_hash_sha256_final(&st, hash);

    char addr[46];
    b58enc32(hash, addr);

    /* Verify it's a valid base58 string */
    uint8_t decoded[32];
    int rc = b58dec32(addr, decoded);
    CHECK(rc == 0, "seed mode address decodes");
    CHECK(memcmp(hash, decoded, 32) == 0, "seed mode roundtrip");

#ifdef __ARM_FEATURE_SHA2
    /* Verify ARM SHA-256 gives same result */
    static const uint32_t IV[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };

    uint8_t block0[64];
    memcpy(block0, base_pk, 32);
    memcpy(block0 + 32, seed, 16);
    memcpy(block0 + 48, owner_pk, 16);

    uint8_t block1[64];
    memcpy(block1, owner_pk + 16, 16);
    block1[16] = 0x80;
    memset(block1 + 17, 0, 64 - 17 - 8);
    block1[56]=0; block1[57]=0; block1[58]=0; block1[59]=0;
    block1[60]=0; block1[61]=0; block1[62]=0x02; block1[63]=0x80;

    uint32_t wk[64];
    sha256_precompute_schedule(block1, wk);

    uint32_t state[8];
    memcpy(state, IV, 32);
    sha256_compress(state, block0);
    sha256_compress_precomputed(state, wk);

    uint8_t hash_arm[32];
    for (int i = 0; i < 8; i++) {
        hash_arm[4*i]   = state[i] >> 24;
        hash_arm[4*i+1] = state[i] >> 16;
        hash_arm[4*i+2] = state[i] >> 8;
        hash_arm[4*i+3] = state[i];
    }
    CHECK(memcmp(hash, hash_arm, 32) == 0, "seed mode: ARM SHA vs libsodium");
#endif
}

/* ── Wire protocol test ──────────────────────────────────────────────── */

static void test_net_structs(void)
{
    printf("net: struct packing...\n");
    /* Verify packed structs have expected sizes */
    CHECK(sizeof(net_config_pkt) == 1 + 4 + 64 + 4 + 64 + 4 + 4 + 4 + 32 + 32,
          "net_config_pkt size=%zu expected=%d",
          sizeof(net_config_pkt), 1+4+64+4+64+4+4+4+32+32);

    /* Verify type field is at offset 0 */
    net_config_pkt pkt;
    pkt.type = 0xAB;
    CHECK(*(uint8_t *)&pkt == 0xAB, "type field at offset 0");
}

/* ── Main ────────────────────────────────────────────────────────────── */

int main(void)
{
    sodium_init();

    test_b58_firedancer_vs_ref();
    test_b58_roundtrip();
    test_b58_partial_prefix();
    test_sha256_arm();
    test_keypair_validity();
    test_seed_mode();
    test_net_structs();

    printf("\n%d tests, %d failures\n", tests, failures);
    return failures ? 1 : 0;
}
