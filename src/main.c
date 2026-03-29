#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <ctype.h>
#include <time.h>
#include <math.h>
#include <signal.h>
#include <sodium.h>

#include "base58.h"
#include "sha256_arm.h"
#include "net.h"

#ifdef ENABLE_METAL
#include "metal_grind.h"
#endif

#define SEED_STR_LEN 16          /* alphanumeric seed length for seed mode */

/* ── types ───────────────────────────────────────────────────────────── */

typedef struct {
    char     prefix[64];
    int      prefix_len;
    char     suffix[64];
    int      suffix_len;
    int      case_insensitive;
    int      num_threads;
    int      count;
    int      seed_mode;          /* 0 = keypair, 1 = create_with_seed */
    uint8_t  base_pk[32];
    uint8_t  owner_pk[32];
} config_t;

typedef struct {
    uint8_t  sk[64];             /* [seed‖pubkey] — Solana CLI format  */
    uint8_t  pubkey[32];
    char     address[46];
    char     seed_str[SEED_STR_LEN + 1];
} result_t;

/* ── globals ─────────────────────────────────────────────────────────── */

static _Atomic int      g_found;
static _Atomic int      g_done;
static _Atomic uint64_t g_attempts;
static config_t         g_cfg;
static int              g_target;
static pthread_mutex_t  g_mtx = PTHREAD_MUTEX_INITIALIZER;
static result_t        *g_results;

/* ── signal handler ──────────────────────────────────────────────────── */

static void on_sigint(int sig)
{
    (void)sig;
    atomic_store(&g_done, 1);
}

/* ── helpers ─────────────────────────────────────────────────────────── */

static inline char b58lower(char c)
{
    return c == 'L' ? 'L' : (char)tolower((unsigned char)c);
}

static int valid_b58(const char *s)
{
    for (; *s; s++)
        if (!memchr(B58_ALPHABET, *s, 58))
            return 0;
    return 1;
}

/* ── Optimized matching using firedancer intermediates ────────────── */

/* Check prefix against first chars from intermediates (early reject). */
static inline int check_prefix(const b58_state_t *st)
{
    if (!g_cfg.prefix_len) return 1;

    char buf[64];
    b58_prefix(st, buf, g_cfg.prefix_len);

    for (int i = 0; i < g_cfg.prefix_len; i++) {
        char a = g_cfg.case_insensitive ? b58lower(buf[i]) : buf[i];
        if (a != g_cfg.prefix[i]) return 0;
    }
    return 1;
}

/* Check suffix against last chars of full address string. */
static inline int check_suffix(const char *addr, int alen)
{
    if (!g_cfg.suffix_len) return 1;
    if (alen < g_cfg.suffix_len) return 0;

    const char *tail = addr + alen - g_cfg.suffix_len;
    for (int i = 0; i < g_cfg.suffix_len; i++) {
        char a = g_cfg.case_insensitive ? b58lower(tail[i]) : tail[i];
        if (a != g_cfg.suffix[i]) return 0;
    }
    return 1;
}

/* ── networking (forward decl) ────────────────────────────────────────── */

static int g_is_worker = 0;
static void net_send_match(const uint8_t *sk, const uint8_t *pk,
                           const char *addr, const char *seed_str,
                           int seed_mode);

/* ── emit results ────────────────────────────────────────────────────── */

static void emit_keypair(const uint8_t sk[64], const uint8_t pk[32],
                         const char *addr)
{
    pthread_mutex_lock(&g_mtx);
    int idx = atomic_load(&g_found);
    if (idx >= g_target) { pthread_mutex_unlock(&g_mtx); return; }

    memcpy(g_results[idx].sk, sk, 64);
    memcpy(g_results[idx].pubkey, pk, 32);
    strcpy(g_results[idx].address, addr);

    fprintf(stderr, "\r\033[K");
    fprintf(stdout, "address: %s\n", addr);
    fprintf(stdout, "seed:    ");
    for (int j = 0; j < 32; j++) fprintf(stdout, "%02x", sk[j]);
    fprintf(stdout, "\nkeypair: [");
    for (int j = 0; j < 64; j++)
        fprintf(stdout, "%u%s", sk[j], j < 63 ? "," : "");
    fprintf(stdout, "]\n\n");
    fflush(stdout);

    if (atomic_fetch_add(&g_found, 1) + 1 >= g_target)
        atomic_store(&g_done, 1);
    if (g_is_worker) net_send_match(sk, pk, addr, NULL, 0);
    pthread_mutex_unlock(&g_mtx);
}

static void emit_seed(const uint8_t pk[32], const char *addr,
                      const char *seed_str)
{
    pthread_mutex_lock(&g_mtx);
    int idx = atomic_load(&g_found);
    if (idx >= g_target) { pthread_mutex_unlock(&g_mtx); return; }

    memcpy(g_results[idx].pubkey, pk, 32);
    strcpy(g_results[idx].address, addr);
    memcpy(g_results[idx].seed_str, seed_str, SEED_STR_LEN);
    g_results[idx].seed_str[SEED_STR_LEN] = '\0';

    fprintf(stderr, "\r\033[K");
    fprintf(stdout, "address: %s\n", addr);
    fprintf(stdout, "seed:    \"%s\"\n\n", seed_str);
    fflush(stdout);

    if (atomic_fetch_add(&g_found, 1) + 1 >= g_target)
        atomic_store(&g_done, 1);
    if (g_is_worker) net_send_match(NULL, pk, addr, seed_str, 1);
    pthread_mutex_unlock(&g_mtx);
}

/* ── grind threads ───────────────────────────────────────────────────── */

static void *grind_keypair_fn(void *arg)
{
    (void)arg;
    uint8_t seed[32], pk[32], sk[64];
    uint64_t local = 0;

    while (!atomic_load(&g_done)) {
        randombytes_buf(seed, 32);
        crypto_sign_ed25519_seed_keypair(pk, sk, seed);

        /* Firedancer intermediates → early prefix reject */
        b58_state_t st;
        b58_intermediates(pk, &st);

        if (!check_prefix(&st)) { local++; goto next_kp; }

        /* Full encode only on prefix match */
        char addr[46];
        int alen = b58_encode(&st, addr);

        if (!check_suffix(addr, alen)) { local++; goto next_kp; }

        emit_keypair(sk, pk, addr);
        local++;
next_kp:
        if ((local & 0x3FF) == 0)
            atomic_fetch_add(&g_attempts, 0x400);
    }
    atomic_fetch_add(&g_attempts, local & 0x3FF);
    return NULL;
}

static const char ALNUM[] =
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/* SHA-256 IV */
static const uint32_t SHA256_IV[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

static void *grind_seed_fn(void *arg)
{
    (void)arg;

    uint8_t hash[32];
    char    seed_str[SEED_STR_LEN + 1];
    seed_str[SEED_STR_LEN] = '\0';
    uint64_t local = 0;

#ifdef __ARM_FEATURE_SHA2
    /*
     * Hardware SHA-256 path.
     *
     * Message layout (80 bytes → 2 blocks after padding):
     *   Block 0 (bytes 0-63):  base_pk[32] | seed[16] | owner_pk[0:16]
     *   Block 1 (bytes 64-127): owner_pk[16:32] | 0x80 | zeros | len=640
     *
     * Block 1 is constant → precompute its W+K schedule.
     * Block 0 only changes in the seed[16] portion → pre-fill the rest.
     */
    uint8_t block0[64];
    memcpy(block0, g_cfg.base_pk, 32);
    /* block0[32..47] = seed (written each iteration) */
    memcpy(block0 + 48, g_cfg.owner_pk, 16);

    uint8_t block1[64];
    memcpy(block1, g_cfg.owner_pk + 16, 16);
    block1[16] = 0x80;                        /* padding start */
    memset(block1 + 17, 0, 64 - 17 - 8);     /* zero padding */
    /* 64-bit big-endian bit length: 80 * 8 = 640 = 0x280 */
    block1[56] = 0; block1[57] = 0; block1[58] = 0; block1[59] = 0;
    block1[60] = 0; block1[61] = 0; block1[62] = 0x02; block1[63] = 0x80;

    uint32_t block1_wk[64];
    sha256_precompute_schedule(block1, block1_wk);

    while (!atomic_load(&g_done)) {
        uint8_t rb[SEED_STR_LEN];
        randombytes_buf(rb, SEED_STR_LEN);
        for (int i = 0; i < SEED_STR_LEN; i++)
            seed_str[i] = ALNUM[rb[i] % 62];

        /* Write seed into block0 */
        memcpy(block0 + 32, seed_str, SEED_STR_LEN);

        /* Two-block SHA-256 */
        uint32_t state[8];
        memcpy(state, SHA256_IV, 32);
        sha256_compress(state, block0);
        sha256_compress_precomputed(state, block1_wk);

        /* Convert state to big-endian hash */
        for (int i = 0; i < 8; i++) {
            hash[4*i]   = (uint8_t)(state[i] >> 24);
            hash[4*i+1] = (uint8_t)(state[i] >> 16);
            hash[4*i+2] = (uint8_t)(state[i] >> 8);
            hash[4*i+3] = (uint8_t)(state[i]);
        }

        b58_state_t st;
        b58_intermediates(hash, &st);

        if (!check_prefix(&st)) { local++; goto next_hw; }

        char addr[46];
        int alen = b58_encode(&st, addr);
        if (!check_suffix(addr, alen)) { local++; goto next_hw; }

        emit_seed(hash, addr, seed_str);
        local++;
next_hw:
        if ((local & 0xFFF) == 0)
            atomic_fetch_add(&g_attempts, 0x1000);
    }
#else
    /* Fallback: libsodium streaming SHA-256 */
    crypto_hash_sha256_state base_st;
    crypto_hash_sha256_init(&base_st);
    crypto_hash_sha256_update(&base_st, g_cfg.base_pk, 32);

    while (!atomic_load(&g_done)) {
        uint8_t rb[SEED_STR_LEN];
        randombytes_buf(rb, SEED_STR_LEN);
        for (int i = 0; i < SEED_STR_LEN; i++)
            seed_str[i] = ALNUM[rb[i] % 62];

        crypto_hash_sha256_state st = base_st;
        crypto_hash_sha256_update(&st, (const uint8_t *)seed_str,
                                  SEED_STR_LEN);
        crypto_hash_sha256_update(&st, g_cfg.owner_pk, 32);
        crypto_hash_sha256_final(&st, hash);

        b58_state_t bst;
        b58_intermediates(hash, &bst);

        if (!check_prefix(&bst)) { local++; goto next_sw; }

        char addr[46];
        int alen = b58_encode(&bst, addr);
        if (!check_suffix(addr, alen)) { local++; goto next_sw; }

        emit_seed(hash, addr, seed_str);
        local++;
next_sw:
        if ((local & 0xFFF) == 0)
            atomic_fetch_add(&g_attempts, 0x1000);
    }
#endif

    atomic_fetch_add(&g_attempts, local & 0xFFF);
    return NULL;
}

/* ── progress reporter ───────────────────────────────────────────────── */

static void fmt_count(uint64_t n, char *buf, size_t sz)
{
    if      (n >= 1000000000ULL) snprintf(buf, sz, "%.2fB", n / 1e9);
    else if (n >= 1000000ULL)    snprintf(buf, sz, "%.2fM", n / 1e6);
    else if (n >= 1000ULL)       snprintf(buf, sz, "%.1fK", n / 1e3);
    else                         snprintf(buf, sz, "%llu", (unsigned long long)n);
}

static void *progress_fn(void *arg)
{
    (void)arg;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    while (!atomic_load(&g_done)) {
        sleep(2);
        if (atomic_load(&g_done)) break;

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        double dt = (now.tv_sec - t0.tv_sec)
                  + (now.tv_nsec - t0.tv_nsec) / 1e9;
        uint64_t att = atomic_load(&g_attempts);
        int found    = atomic_load(&g_found);

        if (dt > 0.01) {
            char att_s[32], rate_s[32];
            fmt_count(att, att_s, sizeof att_s);
            fmt_count((uint64_t)(att / dt), rate_s, sizeof rate_s);
            fprintf(stderr, "\r\033[K  %s attempts | %s/s | %d found",
                    att_s, rate_s, found);
        }
    }
    return NULL;
}

/* ── Metal GPU callback ─────────────────────────────────────────────── */

/* ── Network callbacks ────────────────────────────────────────────────── */

static void net_send_match(const uint8_t *sk, const uint8_t *pk,
                           const char *addr, const char *seed_str,
                           int seed_mode)
{
    if (!g_is_worker) return;
    net_result_pkt pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.type = PKT_RESULT;
    if (sk) memcpy(pkt.sk, sk, 64);
    if (pk) memcpy(pkt.pubkey, pk, 32);
    strncpy(pkt.address, addr, sizeof(pkt.address) - 1);
    if (seed_str) strncpy(pkt.seed_str, seed_str, sizeof(pkt.seed_str) - 1);
    pkt.seed_mode = seed_mode;
    net_send_result(&pkt);
}

/* Coordinator: handle result from a remote worker */
static void net_result_handler(const net_result_pkt *pkt, void *ctx)
{
    (void)ctx;
    if (pkt->seed_mode) {
        uint8_t zero_pk[32] = {0};
        emit_seed(zero_pk, pkt->address, pkt->seed_str);
    } else {
        emit_keypair(pkt->sk, pkt->pubkey, pkt->address);
    }
}

#ifdef ENABLE_METAL
static void gpu_match_cb(const uint8_t *pk, const char *addr,
                         const char *seed_str, void *ctx)
{
    (void)ctx;
    uint8_t zero_pk[32] = {0};
    emit_seed(pk ? pk : zero_pk, addr, seed_str);
}

static void gpu_keypair_match_cb(const uint8_t *seed, const uint8_t *pubkey,
                                  const char *addr, void *ctx)
{
    (void)ctx;
    uint8_t sk[64];
    memcpy(sk, seed, 32);
    memcpy(sk + 32, pubkey, 32);
    emit_keypair(sk, pubkey, addr);
}
#endif

/* ── CLI ─────────────────────────────────────────────────────────────── */

static void usage(void)
{
    fprintf(stderr,
        "vain — Solana vanity address generator\n\n"
        "Usage:\n"
        "  vain keypair  -p <prefix> [-s <suffix>] [-i] [-t N] [-c N]\n"
        "  vain seed     -p <prefix> -b <base> -o <owner> [-s <suffix>]"
                        " [-i] [-t N] [-c N]\n\n"
        "Options:\n"
        "  -p <str>     Base58 prefix to search for\n"
        "  -s <str>     Base58 suffix to search for\n"
        "  -i           Case-insensitive matching\n"
        "  -t <N>       Thread count (default: all CPUs)\n"
        "  -c <N>       Matches to find (default: 1)\n"
        "  -b <pubkey>  Base public key   (seed mode only)\n"
        "  -o <pubkey>  Owner program key (seed mode only)\n\n"
        "Distributed:\n"
        "  --listen <port>      Coordinator: accept workers on port\n"
        "  --connect <host:port> Worker: connect to coordinator\n\n"
        "Modes:\n"
        "  keypair  Grind ed25519 keypairs. Outputs Solana-CLI-compatible\n"
        "           64-byte JSON keypair array.\n"
        "  seed     Grind CreateAccountWithSeed seeds (SHA-256 only,\n"
        "           much faster). Outputs the seed string.\n");
}

int main(int argc, char **argv)
{
    if (sodium_init() < 0) {
        fprintf(stderr, "error: sodium_init failed\n");
        return 1;
    }

    if (argc < 2) { usage(); return 1; }

    g_cfg.num_threads = (int)sysconf(_SC_NPROCESSORS_ONLN);
    g_cfg.count       = 1;

    const char *cmd = argv[1];
    if (strcmp(cmd, "keypair") == 0)
        g_cfg.seed_mode = 0;
    else if (strcmp(cmd, "seed") == 0)
        g_cfg.seed_mode = 1;
    else if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0)
        { usage(); return 0; }
    else {
        fprintf(stderr, "error: unknown command '%s'\n\n", cmd);
        usage();
        return 1;
    }

    char *base_str = NULL, *owner_str = NULL;
    char *prefix_raw = NULL, *suffix_raw = NULL;
    int listen_port = 0;
    char *connect_host = NULL;
    int connect_port = 0;

    /* Parse --listen/--connect before getopt (long opts) */
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--listen") == 0 && i+1 < argc) {
            listen_port = atoi(argv[++i]);
            /* Remove these args so getopt doesn't see them */
            argv[i-1] = argv[i] = (char *)"";
        } else if (strcmp(argv[i], "--connect") == 0 && i+1 < argc) {
            char *arg = argv[++i];
            char *colon = strrchr(arg, ':');
            if (!colon) {
                fprintf(stderr, "error: --connect requires host:port\n");
                return 1;
            }
            *colon = '\0';
            connect_host = arg;
            connect_port = atoi(colon + 1);
            argv[i-1] = argv[i] = (char *)"";
        }
    }

    int opt;
    optind = 2;

    while ((opt = getopt(argc, argv, "p:s:it:c:b:o:h")) != -1) {
        switch (opt) {
        case 'p': prefix_raw = optarg;          break;
        case 's': suffix_raw = optarg;          break;
        case 'i': g_cfg.case_insensitive = 1;   break;
        case 't': g_cfg.num_threads = atoi(optarg); break;
        case 'c': g_cfg.count = atoi(optarg);   break;
        case 'b': base_str  = optarg;           break;
        case 'o': owner_str = optarg;           break;
        case 'h': usage(); return 0;
        default:  usage(); return 1;
        }
    }

    /* ── Worker mode: connect to coordinator and receive config ── */
    if (connect_host) {
        net_config_pkt ncfg;
        if (net_connect(connect_host, connect_port, &g_done, &g_attempts,
                        &ncfg) != 0)
            return 1;

        /* Populate g_cfg from received config */
        g_cfg.seed_mode = ncfg.seed_mode;
        memcpy(g_cfg.prefix, ncfg.prefix, 64);
        g_cfg.prefix_len = ncfg.prefix_len;
        memcpy(g_cfg.suffix, ncfg.suffix, 64);
        g_cfg.suffix_len = ncfg.suffix_len;
        g_cfg.case_insensitive = ncfg.case_insensitive;
        g_cfg.count = ncfg.count;
        memcpy(g_cfg.base_pk, ncfg.base_pk, 32);
        memcpy(g_cfg.owner_pk, ncfg.owner_pk, 32);
        g_is_worker = 1;
        fprintf(stderr, "config: mode=%s prefix=\"%s\" suffix=\"%s\"\n",
                g_cfg.seed_mode ? "seed" : "keypair",
                g_cfg.prefix, g_cfg.suffix_len ? g_cfg.suffix : "");
        goto start_grind;
    }

    if (!prefix_raw && !suffix_raw) {
        fprintf(stderr, "error: at least -p <prefix> or -s <suffix> required\n");
        return 1;
    }

    if (prefix_raw) {
        int plen = (int)strlen(prefix_raw);
        if (plen >= (int)sizeof g_cfg.prefix) {
            fprintf(stderr, "error: prefix too long\n"); return 1;
        }
        for (int i = 0; i < plen; i++)
            g_cfg.prefix[i] = g_cfg.case_insensitive
                             ? b58lower(prefix_raw[i]) : prefix_raw[i];
        g_cfg.prefix[plen] = '\0';
        g_cfg.prefix_len   = plen;
    }
    if (suffix_raw) {
        int slen = (int)strlen(suffix_raw);
        if (slen >= (int)sizeof g_cfg.suffix) {
            fprintf(stderr, "error: suffix too long\n"); return 1;
        }
        for (int i = 0; i < slen; i++)
            g_cfg.suffix[i] = g_cfg.case_insensitive
                             ? b58lower(suffix_raw[i]) : suffix_raw[i];
        g_cfg.suffix[slen] = '\0';
        g_cfg.suffix_len   = slen;
    }

    if (g_cfg.prefix_len && !valid_b58(g_cfg.prefix)) {
        fprintf(stderr,
            "error: prefix contains invalid base58 characters\n"
            "  valid: %s\n", B58_ALPHABET);
        return 1;
    }
    if (g_cfg.suffix_len && !valid_b58(g_cfg.suffix)) {
        fprintf(stderr,
            "error: suffix contains invalid base58 characters\n"
            "  valid: %s\n", B58_ALPHABET);
        return 1;
    }

    if (g_cfg.seed_mode) {
        if (!base_str || !owner_str) {
            fprintf(stderr,
                "error: seed mode requires -b <base> and -o <owner>\n");
            return 1;
        }
        if (b58dec32(base_str, g_cfg.base_pk) != 0) {
            fprintf(stderr, "error: invalid base pubkey\n");
            return 1;
        }
        if (b58dec32(owner_str, g_cfg.owner_pk) != 0) {
            fprintf(stderr, "error: invalid owner pubkey\n");
            return 1;
        }
    }

    if (g_cfg.num_threads < 1) g_cfg.num_threads = 1;
    if (g_cfg.count < 1)       g_cfg.count = 1;
    g_target = g_cfg.count;

    int match_chars = g_cfg.prefix_len + g_cfg.suffix_len;
    double base     = g_cfg.case_insensitive ? 33.0 : 58.0;
    double diff     = pow(base, match_chars);
    char diff_s[32];
    fmt_count((uint64_t)diff, diff_s, sizeof diff_s);

    fprintf(stderr,
        "mode: %s | prefix: \"%s\" | suffix: \"%s\" | case-%s\n"
        "threads: %d | target: %d match%s | ~%s expected attempts\n",
        g_cfg.seed_mode ? "seed" : "keypair",
        g_cfg.prefix_len ? g_cfg.prefix : "",
        g_cfg.suffix_len ? g_cfg.suffix : "",
        g_cfg.case_insensitive ? "insensitive" : "sensitive",
        g_cfg.num_threads,
        g_cfg.count, g_cfg.count > 1 ? "es" : "",
        diff_s);

#ifdef __ARM_FEATURE_SHA2
    if (g_cfg.seed_mode)
        fprintf(stderr, "accel: ARM SHA-256 (hardware)\n");
#endif

    fprintf(stderr, "\n");

start_grind:
    g_results = calloc((size_t)g_cfg.count, sizeof(result_t));
    if (!g_results) { perror("calloc"); return 1; }

    signal(SIGINT, on_sigint);

    /* ── Coordinator mode: broadcast config to workers ── */
    if (listen_port > 0) {
        net_config_pkt ncfg;
        ncfg.type = PKT_CONFIG;
        ncfg.seed_mode = g_cfg.seed_mode;
        memcpy(ncfg.prefix, g_cfg.prefix, 64);
        ncfg.prefix_len = g_cfg.prefix_len;
        memcpy(ncfg.suffix, g_cfg.suffix, 64);
        ncfg.suffix_len = g_cfg.suffix_len;
        ncfg.case_insensitive = g_cfg.case_insensitive;
        ncfg.count = g_cfg.count;
        memcpy(ncfg.base_pk, g_cfg.base_pk, 32);
        memcpy(ncfg.owner_pk, g_cfg.owner_pk, 32);
        net_listen(listen_port, &g_done, &g_attempts,
                   &ncfg, sizeof(ncfg), net_result_handler, NULL);
    }

    int nt = g_cfg.num_threads;
    pthread_t *tids = malloc(((size_t)nt + 1) * sizeof(pthread_t));

    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    pthread_create(&tids[nt], NULL, progress_fn, NULL);
    for (int i = 0; i < nt; i++)
        pthread_create(&tids[i], NULL,
                       g_cfg.seed_mode ? grind_seed_fn : grind_keypair_fn,
                       NULL);

#ifdef ENABLE_METAL
    if (g_cfg.seed_mode && metal_available()) {
        metal_grind_config_t mcfg;
        memcpy(mcfg.base_pk, g_cfg.base_pk, 32);
        memcpy(mcfg.owner_pk, g_cfg.owner_pk, 32);
        memcpy(mcfg.prefix, g_cfg.prefix, 64);
        mcfg.prefix_len = g_cfg.prefix_len;
        memcpy(mcfg.suffix, g_cfg.suffix, 64);
        mcfg.suffix_len = g_cfg.suffix_len;
        mcfg.case_insensitive = g_cfg.case_insensitive;
        metal_grind_start(&mcfg, &g_done, &g_attempts,
                          gpu_match_cb, NULL);
        fprintf(stderr, "accel: Metal GPU (seed) active\n");
    }
    if (!g_cfg.seed_mode && metal_available()) {
        metal_keypair_config_t kcfg;
        memcpy(kcfg.prefix, g_cfg.prefix, 64);
        kcfg.prefix_len = g_cfg.prefix_len;
        memcpy(kcfg.suffix, g_cfg.suffix, 64);
        kcfg.suffix_len = g_cfg.suffix_len;
        kcfg.case_insensitive = g_cfg.case_insensitive;
        metal_grind_keypair_start(&kcfg, &g_done, &g_attempts,
                                   gpu_keypair_match_cb, NULL);
    }
#endif

    for (int i = 0; i < nt; i++)
        pthread_join(tids[i], NULL);
    atomic_store(&g_done, 1);
    pthread_join(tids[nt], NULL);
    free(tids);

    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double elapsed = (t1.tv_sec - t0.tv_sec)
                   + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    uint64_t att = atomic_load(&g_attempts);
    int nfound   = atomic_load(&g_found);

    char att_s[32], rate_s[32];
    fmt_count(att, att_s, sizeof att_s);
    fmt_count(elapsed > 0.001 ? (uint64_t)(att / elapsed) : 0,
              rate_s, sizeof rate_s);

    fprintf(stderr, "\r\033[K%d match%s in %.2fs  (%s attempts, %s/s)\n",
            nfound, nfound == 1 ? "" : "es",
            elapsed, att_s, rate_s);

    free(g_results);
    return nfound > 0 ? 0 : 1;
}
