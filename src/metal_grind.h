#ifndef METAL_GRIND_H
#define METAL_GRIND_H

#include <stdint.h>
#include <stdatomic.h>

typedef struct {
    uint8_t  base_pk[32];
    uint8_t  owner_pk[32];
    char     prefix[64];
    int      prefix_len;
    char     suffix[64];
    int      suffix_len;
    int      case_insensitive;
} metal_grind_config_t;

typedef void (*metal_match_cb)(const uint8_t *pubkey, const char *addr,
                               const char *seed_str, void *ctx);

/* Keypair mode config (no base/owner keys needed) */
typedef struct {
    char     prefix[64];
    int      prefix_len;
    char     suffix[64];
    int      suffix_len;
    int      case_insensitive;
} metal_keypair_config_t;

typedef void (*metal_keypair_match_cb)(const uint8_t *seed, const uint8_t *pubkey,
                                       const char *addr, void *ctx);

/* Check if Metal GPU is available at runtime. */
int metal_available(void);

/* Launch the Metal grind thread for seed mode. */
int metal_grind_start(const metal_grind_config_t *cfg,
                      _Atomic int *done,
                      _Atomic uint64_t *attempts,
                      metal_match_cb cb,
                      void *cb_ctx);

/* Launch the Metal grind thread for keypair mode. */
int metal_grind_keypair_start(const metal_keypair_config_t *cfg,
                              _Atomic int *done,
                              _Atomic uint64_t *attempts,
                              metal_keypair_match_cb cb,
                              void *cb_ctx);

#endif
