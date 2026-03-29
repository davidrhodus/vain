#include <metal_stdlib>
using namespace metal;

/* ── SHA-256 ─────────────────────────────────────────────────────────── */

constant uint K256[64] = {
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

constant uint SHA256_IV[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

inline uint rotr(uint x, uint n) { return (x >> n) | (x << (32 - n)); }

inline uint ch(uint e, uint f, uint g)  { return (e & f) ^ (~e & g); }
inline uint maj(uint a, uint b, uint c) { return (a & b) ^ (a & c) ^ (b & c); }
inline uint sig0(uint x) { return rotr(x,2)  ^ rotr(x,13) ^ rotr(x,22); }
inline uint sig1(uint x) { return rotr(x,6)  ^ rotr(x,11) ^ rotr(x,25); }
inline uint ssig0(uint x) { return rotr(x,7)  ^ rotr(x,18) ^ (x >> 3); }
inline uint ssig1(uint x) { return rotr(x,17) ^ rotr(x,19) ^ (x >> 10); }

/* Load big-endian uint32 from byte array */
inline uint load_be32(const device uchar *p) {
    return ((uint)p[0] << 24) | ((uint)p[1] << 16) | ((uint)p[2] << 8) | p[3];
}

inline uint load_be32_t(thread const uchar *p) {
    return ((uint)p[0] << 24) | ((uint)p[1] << 16) | ((uint)p[2] << 8) | p[3];
}

void sha256_compress(thread uint state[8], thread const uchar block[64])
{
    /* Streaming W[16] — saves 192 bytes/thread vs W[64] */
    uint W[16];
    for (int i = 0; i < 16; i++)
        W[i] = load_be32_t(block + 4*i);

    uint a=state[0], b=state[1], c=state[2], d=state[3];
    uint e=state[4], f=state[5], g=state[6], h=state[7];

    for (int i = 0; i < 64; i++) {
        if (i >= 16)
            W[i & 15] = ssig1(W[(i-2) & 15]) + W[(i-7) & 15]
                       + ssig0(W[(i-15) & 15]) + W[i & 15];

        uint t1 = h + sig1(e) + ch(e,f,g) + K256[i] + W[i & 15];
        uint t2 = sig0(a) + maj(a,b,c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }

    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
    state[4]+=e; state[5]+=f; state[6]+=g; state[7]+=h;
}

void sha256_compress_precomputed(thread uint state[8], const device uint wk[64])
{
    uint a=state[0], b=state[1], c=state[2], d=state[3];
    uint e=state[4], f=state[5], g=state[6], h=state[7];

    for (int i = 0; i < 64; i++) {
        uint t1 = h + sig1(e) + ch(e,f,g) + wk[i];
        uint t2 = sig0(a) + maj(a,b,c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }

    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
    state[4]+=e; state[5]+=f; state[6]+=g; state[7]+=h;
}

/* ── XorShift128+ PRNG ───────────────────────────────────────────────── */

struct xorshift128p {
    ulong s0, s1;

    ulong next() {
        ulong x = s0, y = s1;
        s0 = y;
        x ^= x << 23;
        s1 = x ^ y ^ (x >> 17) ^ (y >> 26);
        return s1 + y;
    }
};

/* ── Firedancer Base58 ───────────────────────────────────────────────── */

constant ulong enc_table[8][8] = {
    {513735,77223048,437087610,300156666,605448490,214625350,141436834,379377856},
    {0,78508,646269101,118408823,91512303,209184527,413102373,153715680},
    {0,0,11997,486083817,3737691,294005210,247894721,289024608},
    {0,0,0,1833,324463681,385795061,551597588,21339008},
    {0,0,0,0,280,127692781,389432875,357132832},
    {0,0,0,0,0,42,537767569,410450016},
    {0,0,0,0,0,0,6,356826688},
    {0,0,0,0,0,0,0,1},
};

constant char B58_CHARS[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

int b58enc32_gpu(thread const uchar *input, thread char *out)
{
    int lz = 0;
    while (lz < 32 && input[lz] == 0) lz++;

    uint bin[8];
    for (int i = 0; i < 8; i++)
        bin[i] = ((uint)input[4*i]<<24) | ((uint)input[4*i+1]<<16)
               | ((uint)input[4*i+2]<<8) | input[4*i+3];

    ulong inter[9] = {0};
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            inter[j+1] += (ulong)bin[i] * enc_table[i][j];

    for (int i = 8; i > 0; i--) {
        inter[i-1] += inter[i] / 656356768;
        inter[i]   %= 656356768;
    }

    uchar raw[45];
    for (int i = 0; i < 9; i++) {
        uint v = (uint)inter[i];
        raw[5*i+4] = v % 58;
        raw[5*i+3] = (v / 58) % 58;
        raw[5*i+2] = (v / 3364) % 58;
        raw[5*i+1] = (v / 195112) % 58;
        raw[5*i+0] = v / 11316496;
    }

    int raw_lz = 0;
    while (raw_lz < 45 && raw[raw_lz] == 0) raw_lz++;
    int skip = raw_lz - lz;

    int pos = 0;
    for (int i = 0; i < lz; i++) out[pos++] = '1';
    for (int i = skip + lz; i < 45; i++) out[pos++] = B58_CHARS[raw[i]];
    out[pos] = '\0';
    return pos;
}

/* ── Config / result structures ──────────────────────────────────────── */

struct gpu_config {
    uchar base_pk[32];
    uchar owner_pk[32];
    char  prefix[64];
    int   prefix_len;
    char  suffix[64];
    int   suffix_len;
    int   case_insensitive;
    int   iters;
    uint  block1_wk[64];  /* precomputed W+K for constant block 1 */
    uchar block0_template[64]; /* base_pk + 00..00 + owner_pk[0:16] */
};

struct gpu_result {
    char  address[48];
    char  seed_str[20];
    int   found;
};

constant char ALNUM[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

inline char b58lower(char c) { return c == 'L' ? 'L' : (c >= 'A' && c <= 'Z' ? c + 32 : c); }

/* ── Kernel ──────────────────────────────────────────────────────────── */

kernel void grind_seed(
    device const gpu_config &config   [[buffer(0)]],
    device atomic_uint      &found    [[buffer(1)]],
    device gpu_result       *results  [[buffer(2)]],
    device ulong2           *prng     [[buffer(3)]],
    device atomic_uint      &attempts [[buffer(4)]],
    uint tid [[thread_position_in_grid]])
{
    xorshift128p rng;
    rng.s0 = prng[tid].x;
    rng.s1 = prng[tid].y;

    uchar block0[64];
    for (int i = 0; i < 64; i++)
        block0[i] = config.block0_template[i];

    int iters = config.iters;

    for (int iter = 0; iter < iters; iter++) {
        if (atomic_load_explicit(&found, memory_order_relaxed))
            break;

        /* Generate random alphanumeric seed */
        char seed_str[17];
        ulong r0 = rng.next();
        ulong r1 = rng.next();
        for (int i = 0; i < 8; i++)
            seed_str[i] = ALNUM[(r0 >> (i*8)) % 62];
        for (int i = 0; i < 8; i++)
            seed_str[8+i] = ALNUM[(r1 >> (i*8)) % 62];
        seed_str[16] = '\0';

        /* Write seed into block0 */
        for (int i = 0; i < 16; i++)
            block0[32+i] = (uchar)seed_str[i];

        /* SHA-256 two blocks */
        uint state[8];
        for (int i = 0; i < 8; i++) state[i] = SHA256_IV[i];
        sha256_compress(state, block0);
        sha256_compress_precomputed(state, config.block1_wk);

        /* State to big-endian bytes */
        uchar hash[32];
        for (int i = 0; i < 8; i++) {
            hash[4*i]   = (uchar)(state[i] >> 24);
            hash[4*i+1] = (uchar)(state[i] >> 16);
            hash[4*i+2] = (uchar)(state[i] >> 8);
            hash[4*i+3] = (uchar)(state[i]);
        }

        /* Base58 encode */
        char addr[48];
        int alen = b58enc32_gpu(hash, addr);

        /* Check prefix */
        bool match = true;
        if (config.prefix_len > 0) {
            for (int i = 0; i < config.prefix_len && match; i++) {
                char a = config.case_insensitive ? b58lower(addr[i]) : addr[i];
                char p = config.prefix[i];
                if (a != p) match = false;
            }
        }

        /* Check suffix */
        if (match && config.suffix_len > 0) {
            if (alen < config.suffix_len) {
                match = false;
            } else {
                int off = alen - config.suffix_len;
                for (int i = 0; i < config.suffix_len && match; i++) {
                    char a = config.case_insensitive ? b58lower(addr[off+i]) : addr[off+i];
                    char s = config.suffix[i];
                    if (a != s) match = false;
                }
            }
        }

        if (match) {
            uint slot = atomic_fetch_add_explicit(&found, 1, memory_order_relaxed);
            if (slot < 16) {
                for (int i = 0; i < 48; i++) results[slot].address[i] = addr[i];
                for (int i = 0; i < 17; i++) results[slot].seed_str[i] = seed_str[i];
                results[slot].found = 1;
            }
        }
    }

    atomic_fetch_add_explicit(&attempts, (uint)iters, memory_order_relaxed);
    prng[tid] = ulong2(rng.s0, rng.s1);
}
