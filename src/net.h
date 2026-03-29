#ifndef NET_H
#define NET_H

#include <stdint.h>
#include <stdatomic.h>

/* Wire protocol packet types */
#define PKT_CONFIG  0x01
#define PKT_RESULT  0x02
#define PKT_STOP    0x03
#define PKT_STATS   0x04

/* Config sent from coordinator to workers */
typedef struct __attribute__((packed)) {
    uint8_t  type;              /* PKT_CONFIG */
    int32_t  seed_mode;
    char     prefix[64];
    int32_t  prefix_len;
    char     suffix[64];
    int32_t  suffix_len;
    int32_t  case_insensitive;
    int32_t  count;
    uint8_t  base_pk[32];
    uint8_t  owner_pk[32];
} net_config_pkt;

/* Result sent from worker to coordinator */
typedef struct __attribute__((packed)) {
    uint8_t  type;              /* PKT_RESULT */
    uint8_t  sk[64];
    uint8_t  pubkey[32];
    char     address[48];
    char     seed_str[20];
    int32_t  seed_mode;
} net_result_pkt;

/* Stats sent from worker to coordinator */
typedef struct __attribute__((packed)) {
    uint8_t  type;              /* PKT_STATS */
    uint64_t attempts;
} net_stats_pkt;

/* Coordinator: start listening for workers. Spawns accept thread.
 * Calls result_cb when a worker sends a match (thread-safe).
 * Aggregates worker attempts into *attempts. */
typedef void (*net_result_cb)(const net_result_pkt *pkt, void *ctx);

int net_listen(int port,
               _Atomic int *done,
               _Atomic uint64_t *attempts,
               const void *cfg_data, int cfg_len,
               net_result_cb cb, void *cb_ctx);

/* Worker: connect to coordinator, receive config.
 * Populates cfg_out (net_config_pkt, without type byte parsed).
 * Spawns a thread that polls for STOP and sends periodic STATS. */
int net_connect(const char *host, int port,
                _Atomic int *done,
                _Atomic uint64_t *attempts,
                net_config_pkt *cfg_out);

/* Worker: send a result to coordinator. */
int net_send_result(const net_result_pkt *pkt);

#endif
