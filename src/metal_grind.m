#ifdef ENABLE_METAL

#import <Metal/Metal.h>
#import <Foundation/Foundation.h>
#include <pthread.h>
#include <stdatomic.h>
#include "metal_grind.h"
#include "metal_shader_src.h"
#include "metal_keypair_shader_src.h"

/* Must match the Metal shader struct layout */
struct gpu_config {
    uint8_t  base_pk[32];
    uint8_t  owner_pk[32];
    char     prefix[64];
    int32_t  prefix_len;
    char     suffix[64];
    int32_t  suffix_len;
    int32_t  case_insensitive;
    int32_t  iters;
    uint32_t block1_wk[64];
    uint8_t  block0_template[64];
};

struct gpu_result {
    char    address[48];
    char    seed_str[20];
    int32_t found;
};

/* SHA-256 schedule precomputation (scalar, called once) */
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};

static void precompute_schedule(const uint8_t block[64], uint32_t wk[64])
{
    uint32_t W[64];
    for (int i = 0; i < 16; i++)
        W[i] = ((uint32_t)block[4*i] << 24)
             | ((uint32_t)block[4*i+1] << 16)
             | ((uint32_t)block[4*i+2] << 8)
             |  (uint32_t)block[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ((W[i-15]>>7)|(W[i-15]<<25)) ^ ((W[i-15]>>18)|(W[i-15]<<14)) ^ (W[i-15]>>3);
        uint32_t s1 = ((W[i-2]>>17)|(W[i-2]<<15)) ^ ((W[i-2]>>19)|(W[i-2]<<13)) ^ (W[i-2]>>10);
        W[i] = W[i-16] + s0 + W[i-7] + s1;
    }
    for (int i = 0; i < 64; i++) wk[i] = W[i] + K256[i];
}

/* ��─ Thread context ──────────────────────────────────────────────────── */

typedef struct {
    metal_grind_config_t  cfg;
    _Atomic int          *done;
    _Atomic uint64_t     *attempts;
    metal_match_cb        cb;
    void                 *cb_ctx;
} metal_thread_ctx;

static void *metal_thread_fn(void *arg)
{
    metal_thread_ctx *ctx = (metal_thread_ctx *)arg;

    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) goto done;

        /* Compile shader from embedded source at runtime */
        NSError *err = nil;
        NSString *src = [[NSString alloc]
            initWithBytes:grind_seed_metal_src
            length:sizeof(grind_seed_metal_src) - 1
            encoding:NSUTF8StringEncoding];
        MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
        opts.mathMode = MTLMathModeFast;
        id<MTLLibrary> lib = [device newLibraryWithSource:src options:opts error:&err];
        if (!lib) {
            fprintf(stderr, "metal: shader compile error: %s\n",
                    err.localizedDescription.UTF8String);
            goto done;
        }

        id<MTLFunction> fn = [lib newFunctionWithName:@"grind_seed"];
        if (!fn) { fprintf(stderr, "metal: kernel function not found\n"); goto done; }

        id<MTLComputePipelineState> pipeline =
            [device newComputePipelineStateWithFunction:fn error:&err];
        if (!pipeline) { fprintf(stderr, "metal: pipeline error: %s\n",
                                 err.localizedDescription.UTF8String); goto done; }

        id<MTLCommandQueue> queue = [device newCommandQueue];

        /* Determine grid size — saturate the GPU */
        NSUInteger maxThreads = pipeline.maxTotalThreadsPerThreadgroup;
        NSUInteger threadgroupSize = MIN(maxThreads, 256);
        NSUInteger gridSize = threadgroupSize * 2048; /* ~512K threads */

        /* Build gpu_config */
        struct gpu_config gcfg;
        memset(&gcfg, 0, sizeof(gcfg));
        memcpy(gcfg.base_pk, ctx->cfg.base_pk, 32);
        memcpy(gcfg.owner_pk, ctx->cfg.owner_pk, 32);
        memcpy(gcfg.prefix, ctx->cfg.prefix, 64);
        gcfg.prefix_len = ctx->cfg.prefix_len;
        memcpy(gcfg.suffix, ctx->cfg.suffix, 64);
        gcfg.suffix_len = ctx->cfg.suffix_len;
        gcfg.case_insensitive = ctx->cfg.case_insensitive;
        gcfg.iters = 2048;

        /* block0 template: base_pk[32] | zeros[16] | owner_pk[0:16] */
        memcpy(gcfg.block0_template, ctx->cfg.base_pk, 32);
        memset(gcfg.block0_template + 32, 0, 16);
        memcpy(gcfg.block0_template + 48, ctx->cfg.owner_pk, 16);

        /* block1: owner_pk[16:32] | 0x80 | zeros | length */
        uint8_t block1[64];
        memcpy(block1, ctx->cfg.owner_pk + 16, 16);
        block1[16] = 0x80;
        memset(block1 + 17, 0, 64 - 17 - 8);
        block1[56]=0; block1[57]=0; block1[58]=0; block1[59]=0;
        block1[60]=0; block1[61]=0; block1[62]=0x02; block1[63]=0x80;
        precompute_schedule(block1, gcfg.block1_wk);

        /* Allocate buffers */
        id<MTLBuffer> configBuf = [device newBufferWithBytes:&gcfg
                                   length:sizeof(gcfg)
                                   options:MTLResourceStorageModeShared];
        id<MTLBuffer> foundBuf = [device newBufferWithLength:sizeof(uint32_t)
                                  options:MTLResourceStorageModeShared];
        id<MTLBuffer> resultBuf = [device newBufferWithLength:16 * sizeof(struct gpu_result)
                                   options:MTLResourceStorageModeShared];
        id<MTLBuffer> prngBuf = [device newBufferWithLength:gridSize * 16
                                 options:MTLResourceStorageModeShared];
        id<MTLBuffer> attemptBuf = [device newBufferWithLength:sizeof(uint32_t)
                                    options:MTLResourceStorageModeShared];

        /* Seed PRNG state */
        uint64_t *prng_seeds = (uint64_t *)prngBuf.contents;
        arc4random_buf(prng_seeds, gridSize * 16);

        memset(foundBuf.contents, 0, sizeof(uint32_t));
        memset(attemptBuf.contents, 0, sizeof(uint32_t));

        /* Double-buffered dispatch: enqueue next while current executes */
        id<MTLBuffer> foundBuf2 = [device newBufferWithLength:sizeof(uint32_t)
                                   options:MTLResourceStorageModeShared];
        id<MTLBuffer> resultBuf2 = [device newBufferWithLength:16 * sizeof(struct gpu_result)
                                    options:MTLResourceStorageModeShared];
        id<MTLBuffer> attemptBuf2 = [device newBufferWithLength:sizeof(uint32_t)
                                     options:MTLResourceStorageModeShared];
        memset(foundBuf2.contents, 0, sizeof(uint32_t));
        memset(attemptBuf2.contents, 0, sizeof(uint32_t));

        /* Ping-pong between two sets of result buffers */
        id<MTLBuffer> fBufs[2] = {foundBuf, foundBuf2};
        id<MTLBuffer> rBufs[2] = {resultBuf, resultBuf2};
        id<MTLBuffer> aBufs[2] = {attemptBuf, attemptBuf2};
        int cur = 0;

        id<MTLCommandBuffer> inflight = nil;

        while (!atomic_load(ctx->done)) {
            @autoreleasepool {
                /* Encode next dispatch */
                id<MTLCommandBuffer> cmdBuf = [queue commandBuffer];
                id<MTLComputeCommandEncoder> enc = [cmdBuf computeCommandEncoder];
                [enc setComputePipelineState:pipeline];
                [enc setBuffer:configBuf   offset:0 atIndex:0];
                [enc setBuffer:fBufs[cur]  offset:0 atIndex:1];
                [enc setBuffer:rBufs[cur]  offset:0 atIndex:2];
                [enc setBuffer:prngBuf     offset:0 atIndex:3];
                [enc setBuffer:aBufs[cur]  offset:0 atIndex:4];
                [enc dispatchThreads:MTLSizeMake(gridSize, 1, 1)
                       threadsPerThreadgroup:MTLSizeMake(threadgroupSize, 1, 1)];
                [enc endEncoding];
                [cmdBuf commit];

                /* While GPU works on 'cur', check results from previous ('prev') */
                if (inflight) {
                    [inflight waitUntilCompleted];
                    int prev = 1 - cur;

                    uint32_t nfound = *(uint32_t *)fBufs[prev].contents;
                    if (nfound > 0) {
                        struct gpu_result *res = (struct gpu_result *)rBufs[prev].contents;
                        for (uint32_t i = 0; i < nfound && i < 16; i++) {
                            if (res[i].found)
                                ctx->cb(NULL, res[i].address, res[i].seed_str, ctx->cb_ctx);
                        }
                        memset(fBufs[prev].contents, 0, sizeof(uint32_t));
                        memset(rBufs[prev].contents, 0, 16 * sizeof(struct gpu_result));
                    }

                    uint32_t *gpu_att = (uint32_t *)aBufs[prev].contents;
                    atomic_fetch_add(ctx->attempts, *gpu_att);
                    *gpu_att = 0;
                }

                inflight = cmdBuf;
                cur = 1 - cur;
            }
        }

        /* Drain last inflight */
        if (inflight) {
            [inflight waitUntilCompleted];
            int prev = 1 - cur;
            uint32_t *gpu_att = (uint32_t *)aBufs[prev].contents;
            atomic_fetch_add(ctx->attempts, *gpu_att);
        }
    }
done:
    free(ctx);
    return NULL;
}

int metal_available(void)
{
    @autoreleasepool {
        id<MTLDevice> d = MTLCreateSystemDefaultDevice();
        return d != nil;
    }
}

int metal_grind_start(const metal_grind_config_t *cfg,
                      _Atomic int *done,
                      _Atomic uint64_t *attempts,
                      metal_match_cb cb,
                      void *cb_ctx)
{
    metal_thread_ctx *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return -1;
    ctx->cfg = *cfg;
    ctx->done = done;
    ctx->attempts = attempts;
    ctx->cb = cb;
    ctx->cb_ctx = cb_ctx;

    pthread_t tid;
    if (pthread_create(&tid, NULL, metal_thread_fn, ctx) != 0) {
        free(ctx);
        return -1;
    }
    pthread_detach(tid);
    return 0;
}

/* ── Keypair mode ─────────────────────────────────────────────────────── */

struct gpu_keypair_config {
    char     prefix[64];
    int32_t  prefix_len;
    char     suffix[64];
    int32_t  suffix_len;
    int32_t  case_insensitive;
    int32_t  iters;
};

struct gpu_keypair_result {
    uint8_t  seed[32];
    uint8_t  pubkey[32];
    char     address[48];
    int32_t  found;
};

typedef struct {
    metal_keypair_config_t cfg;
    _Atomic int           *done;
    _Atomic uint64_t      *attempts;
    metal_keypair_match_cb cb;
    void                  *cb_ctx;
} metal_keypair_thread_ctx;

static void *metal_keypair_thread_fn(void *arg)
{
    metal_keypair_thread_ctx *ctx = (metal_keypair_thread_ctx *)arg;

    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) goto kp_done;

        NSError *err = nil;
        NSString *src = [[NSString alloc]
            initWithBytes:grind_keypair_metal_src
            length:sizeof(grind_keypair_metal_src) - 1
            encoding:NSUTF8StringEncoding];
        MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
        opts.mathMode = MTLMathModeFast;

        fprintf(stderr, "  compiling ed25519 shader...");
        id<MTLLibrary> lib = [device newLibraryWithSource:src options:opts error:&err];
        if (!lib) {
            fprintf(stderr, " error: %s\n", err.localizedDescription.UTF8String);
            goto kp_done;
        }
        fprintf(stderr, " ok\n");

        id<MTLFunction> fn = [lib newFunctionWithName:@"grind_keypair"];
        if (!fn) { fprintf(stderr, "metal: keypair kernel not found\n"); goto kp_done; }

        id<MTLComputePipelineState> pipeline =
            [device newComputePipelineStateWithFunction:fn error:&err];
        if (!pipeline) { fprintf(stderr, "metal: pipeline error: %s\n",
                                 err.localizedDescription.UTF8String); goto kp_done; }

        id<MTLCommandQueue> queue = [device newCommandQueue];

        /* Keypair mode grid */
        NSUInteger maxThreads = pipeline.maxTotalThreadsPerThreadgroup;
        NSUInteger threadgroupSize = MIN(maxThreads, 256);
        NSUInteger gridSize = threadgroupSize * 512; /* ~128K threads */

        struct gpu_keypair_config gcfg;
        memset(&gcfg, 0, sizeof(gcfg));
        memcpy(gcfg.prefix, ctx->cfg.prefix, 64);
        gcfg.prefix_len = ctx->cfg.prefix_len;
        memcpy(gcfg.suffix, ctx->cfg.suffix, 64);
        gcfg.suffix_len = ctx->cfg.suffix_len;
        gcfg.case_insensitive = ctx->cfg.case_insensitive;
        gcfg.iters = 128; /* 16 batches of 8 */

        id<MTLBuffer> configBuf = [device newBufferWithBytes:&gcfg
                                   length:sizeof(gcfg)
                                   options:MTLResourceStorageModeShared];
        id<MTLBuffer> foundBuf = [device newBufferWithLength:sizeof(uint32_t)
                                  options:MTLResourceStorageModeShared];
        id<MTLBuffer> resultBuf = [device newBufferWithLength:16 * sizeof(struct gpu_keypair_result)
                                   options:MTLResourceStorageModeShared];
        id<MTLBuffer> prngBuf = [device newBufferWithLength:gridSize * 16
                                 options:MTLResourceStorageModeShared];
        id<MTLBuffer> attemptBuf = [device newBufferWithLength:sizeof(uint32_t)
                                    options:MTLResourceStorageModeShared];

        arc4random_buf(prngBuf.contents, gridSize * 16);
        memset(foundBuf.contents, 0, sizeof(uint32_t));
        memset(attemptBuf.contents, 0, sizeof(uint32_t));

        /* Double-buffered dispatch */
        id<MTLBuffer> foundBuf2 = [device newBufferWithLength:sizeof(uint32_t)
                                   options:MTLResourceStorageModeShared];
        id<MTLBuffer> resultBuf2 = [device newBufferWithLength:16 * sizeof(struct gpu_keypair_result)
                                    options:MTLResourceStorageModeShared];
        id<MTLBuffer> attemptBuf2 = [device newBufferWithLength:sizeof(uint32_t)
                                     options:MTLResourceStorageModeShared];
        memset(foundBuf2.contents, 0, sizeof(uint32_t));
        memset(attemptBuf2.contents, 0, sizeof(uint32_t));

        id<MTLBuffer> fBufs[2] = {foundBuf, foundBuf2};
        id<MTLBuffer> rBufs[2] = {resultBuf, resultBuf2};
        id<MTLBuffer> aBufs[2] = {attemptBuf, attemptBuf2};
        int cur = 0;
        id<MTLCommandBuffer> inflight = nil;

        while (!atomic_load(ctx->done)) {
            @autoreleasepool {
                id<MTLCommandBuffer> cmdBuf = [queue commandBuffer];
                id<MTLComputeCommandEncoder> enc = [cmdBuf computeCommandEncoder];
                [enc setComputePipelineState:pipeline];
                [enc setBuffer:configBuf   offset:0 atIndex:0];
                [enc setBuffer:fBufs[cur]  offset:0 atIndex:1];
                [enc setBuffer:rBufs[cur]  offset:0 atIndex:2];
                [enc setBuffer:prngBuf     offset:0 atIndex:3];
                [enc setBuffer:aBufs[cur]  offset:0 atIndex:4];
                [enc dispatchThreads:MTLSizeMake(gridSize, 1, 1)
                       threadsPerThreadgroup:MTLSizeMake(threadgroupSize, 1, 1)];
                [enc endEncoding];
                [cmdBuf commit];

                if (inflight) {
                    [inflight waitUntilCompleted];
                    int prev = 1 - cur;

                    uint32_t nfound = *(uint32_t *)fBufs[prev].contents;
                    if (nfound > 0) {
                        struct gpu_keypair_result *res =
                            (struct gpu_keypair_result *)rBufs[prev].contents;
                        for (uint32_t i = 0; i < nfound && i < 16; i++) {
                            if (res[i].found)
                                ctx->cb(res[i].seed, res[i].pubkey,
                                        res[i].address, ctx->cb_ctx);
                        }
                        memset(fBufs[prev].contents, 0, sizeof(uint32_t));
                        memset(rBufs[prev].contents, 0,
                               16 * sizeof(struct gpu_keypair_result));
                    }

                    uint32_t *gpu_att = (uint32_t *)aBufs[prev].contents;
                    atomic_fetch_add(ctx->attempts, *gpu_att);
                    *gpu_att = 0;
                }

                inflight = cmdBuf;
                cur = 1 - cur;
            }
        }

        if (inflight) {
            [inflight waitUntilCompleted];
            int prev = 1 - cur;
            uint32_t *gpu_att = (uint32_t *)aBufs[prev].contents;
            atomic_fetch_add(ctx->attempts, *gpu_att);
        }
    }
kp_done:
    free(ctx);
    return NULL;
}

int metal_grind_keypair_start(const metal_keypair_config_t *cfg,
                              _Atomic int *done,
                              _Atomic uint64_t *attempts,
                              metal_keypair_match_cb cb,
                              void *cb_ctx)
{
    metal_keypair_thread_ctx *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return -1;
    ctx->cfg = *cfg;
    ctx->done = done;
    ctx->attempts = attempts;
    ctx->cb = cb;
    ctx->cb_ctx = cb_ctx;

    pthread_t tid;
    if (pthread_create(&tid, NULL, metal_keypair_thread_fn, ctx) != 0) {
        free(ctx);
        return -1;
    }
    pthread_detach(tid);
    return 0;
}

#endif /* ENABLE_METAL */
