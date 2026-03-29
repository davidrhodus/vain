#include "net.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <poll.h>

/* ── Helpers ─────────────────────────────────────────────────────────── */

static int send_all(int fd, const void *buf, int len)
{
    const char *p = buf;
    while (len > 0) {
        int n = (int)send(fd, p, len, 0);
        if (n <= 0) return -1;
        p += n; len -= n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, int len)
{
    char *p = buf;
    while (len > 0) {
        int n = (int)recv(fd, p, len, 0);
        if (n <= 0) return -1;
        p += n; len -= n;
    }
    return 0;
}

/* ── Coordinator ─────────────────────────────────────────────────────── */

#define MAX_WORKERS 64

typedef struct {
    int              listen_fd;
    int              worker_fds[MAX_WORKERS];
    int              nworkers;
    pthread_mutex_t  mtx;
    _Atomic int     *done;
    _Atomic uint64_t *attempts;
    const void      *cfg_data;
    int              cfg_len;
    net_result_cb    cb;
    void            *cb_ctx;
} coordinator_t;

static coordinator_t g_coord;

/* Thread: handle one connected worker */
static void *worker_handler(void *arg)
{
    int fd = (int)(intptr_t)arg;

    /* Send config */
    if (send_all(fd, g_coord.cfg_data, g_coord.cfg_len) != 0) {
        close(fd);
        return NULL;
    }

    /* Read packets until done */
    while (!atomic_load(g_coord.done)) {
        struct pollfd pfd = {fd, POLLIN, 0};
        int r = poll(&pfd, 1, 500); /* 500ms timeout */
        if (r <= 0) continue;
        if (!(pfd.revents & POLLIN)) continue;

        uint8_t type;
        if (recv_all(fd, &type, 1) != 0) break;

        if (type == PKT_RESULT) {
            net_result_pkt pkt;
            pkt.type = type;
            if (recv_all(fd, ((char*)&pkt) + 1, (int)sizeof(pkt) - 1) != 0)
                break;
            if (g_coord.cb)
                g_coord.cb(&pkt, g_coord.cb_ctx);
        } else if (type == PKT_STATS) {
            net_stats_pkt pkt;
            pkt.type = type;
            if (recv_all(fd, ((char*)&pkt) + 1, (int)sizeof(pkt) - 1) != 0)
                break;
            atomic_fetch_add(g_coord.attempts, pkt.attempts);
        }
    }

    /* Send STOP */
    uint8_t stop = PKT_STOP;
    send_all(fd, &stop, 1);
    close(fd);
    return NULL;
}

/* Thread: accept incoming connections */
static void *accept_thread(void *arg)
{
    (void)arg;
    while (!atomic_load(g_coord.done)) {
        struct pollfd pfd = {g_coord.listen_fd, POLLIN, 0};
        int r = poll(&pfd, 1, 1000);
        if (r <= 0) continue;

        struct sockaddr_in addr;
        socklen_t alen = sizeof(addr);
        int fd = accept(g_coord.listen_fd, (struct sockaddr *)&addr, &alen);
        if (fd < 0) continue;

        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        pthread_mutex_lock(&g_coord.mtx);
        if (g_coord.nworkers < MAX_WORKERS)
            g_coord.worker_fds[g_coord.nworkers++] = fd;
        pthread_mutex_unlock(&g_coord.mtx);

        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addr.sin_addr, ip, sizeof(ip));
        fprintf(stderr, "worker connected: %s (total: %d)\n",
                ip, g_coord.nworkers);

        pthread_t tid;
        pthread_create(&tid, NULL, worker_handler, (void *)(intptr_t)fd);
        pthread_detach(tid);
    }

    /* Send STOP to all workers */
    uint8_t stop = PKT_STOP;
    pthread_mutex_lock(&g_coord.mtx);
    for (int i = 0; i < g_coord.nworkers; i++)
        send_all(g_coord.worker_fds[i], &stop, 1);
    pthread_mutex_unlock(&g_coord.mtx);

    close(g_coord.listen_fd);
    return NULL;
}

int net_listen(int port,
               _Atomic int *done,
               _Atomic uint64_t *attempts,
               const void *cfg_data, int cfg_len,
               net_result_cb cb, void *cb_ctx)
{
    memset(&g_coord, 0, sizeof(g_coord));
    pthread_mutex_init(&g_coord.mtx, NULL);
    g_coord.done = done;
    g_coord.attempts = attempts;
    /* Copy config data so it outlives the caller's stack frame */
    g_coord.cfg_data = malloc(cfg_len);
    if (!g_coord.cfg_data) return -1;
    memcpy((void *)g_coord.cfg_data, cfg_data, cfg_len);
    g_coord.cfg_len = cfg_len;
    g_coord.cb = cb;
    g_coord.cb_ctx = cb_ctx;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return -1; }

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(fd); return -1;
    }
    if (listen(fd, 16) < 0) {
        perror("listen"); close(fd); return -1;
    }

    g_coord.listen_fd = fd;
    fprintf(stderr, "listening on port %d for workers...\n", port);

    pthread_t tid;
    pthread_create(&tid, NULL, accept_thread, NULL);
    pthread_detach(tid);
    return 0;
}

/* ── Worker ──────────────────────────────────────────────────────────── */

static int g_worker_fd = -1;
static _Atomic int *g_worker_done;
static _Atomic uint64_t *g_worker_attempts;

/* Thread: poll for STOP and send periodic stats */
static void *worker_net_thread(void *arg)
{
    (void)arg;
    uint64_t last_att = 0;

    while (!atomic_load(g_worker_done)) {
        /* Check for STOP */
        struct pollfd pfd = {g_worker_fd, POLLIN, 0};
        int r = poll(&pfd, 1, 2000); /* 2s */
        if (r > 0 && (pfd.revents & POLLIN)) {
            uint8_t type;
            if (recv_all(g_worker_fd, &type, 1) == 0 && type == PKT_STOP) {
                atomic_store(g_worker_done, 1);
                break;
            }
        }

        /* Send stats */
        uint64_t att = atomic_load(g_worker_attempts);
        uint64_t delta = att - last_att;
        if (delta > 0) {
            net_stats_pkt pkt = { .type = PKT_STATS, .attempts = delta };
            send_all(g_worker_fd, &pkt, sizeof(pkt));
            last_att = att;
        }
    }

    close(g_worker_fd);
    return NULL;
}

int net_connect(const char *host, int port,
                _Atomic int *done,
                _Atomic uint64_t *attempts,
                net_config_pkt *cfg_out)
{
    struct addrinfo hints = {0}, *res;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    if (getaddrinfo(host, port_s, &hints, &res) != 0) {
        fprintf(stderr, "error: cannot resolve '%s'\n", host);
        return -1;
    }

    int fd = socket(res->ai_family, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); freeaddrinfo(res); return -1; }

    fprintf(stderr, "connecting to %s:%d...\n", host, port);
    if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        perror("connect"); close(fd); freeaddrinfo(res); return -1;
    }
    freeaddrinfo(res);

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    fprintf(stderr, "connected, receiving config...\n");

    /* Receive config */
    if (recv_all(fd, cfg_out, sizeof(*cfg_out)) != 0) {
        fprintf(stderr, "error: failed to receive config\n");
        close(fd);
        return -1;
    }

    if (cfg_out->type != PKT_CONFIG) {
        fprintf(stderr, "error: unexpected packet type 0x%02x\n", cfg_out->type);
        close(fd);
        return -1;
    }

    g_worker_fd = fd;
    g_worker_done = done;
    g_worker_attempts = attempts;

    pthread_t tid;
    pthread_create(&tid, NULL, worker_net_thread, NULL);
    pthread_detach(tid);
    return 0;
}

int net_send_result(const net_result_pkt *pkt)
{
    if (g_worker_fd < 0) return -1;
    return send_all(g_worker_fd, pkt, sizeof(*pkt));
}
