#include <metal_stdlib>
using namespace metal;

/* ═══════════════════════════════════════════════════════════════════════
 *  Ed25519 keypair grinding kernel for Metal GPU
 *
 *  Pipeline: PRNG seed → SHA-512 → clamp → ge_scalarmult_base →
 *            ge_tobytes → base58 → prefix/suffix match
 * ═══════════════════════════════════════════════════════════════════════ */

/* ── SHA-512 ─────────────────────────────────────────────────────────── */

constant ulong K512[80] = {
    0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcf63bcd5beUL, 0xe9b5dba58189dbbcUL,
    0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
    0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
    0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
    0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
    0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
    0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
    0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
    0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
    0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
    0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
    0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
    0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
    0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
    0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
    0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
    0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
    0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
    0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
    0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL,
};

constant ulong SHA512_IV[8] = {
    0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL,
    0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
    0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL,
    0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL,
};

inline ulong rotr64(ulong x, uint n) { return (x >> n) | (x << (64 - n)); }
inline ulong ch64(ulong e, ulong f, ulong g)  { return (e & f) ^ (~e & g); }
inline ulong maj64(ulong a, ulong b, ulong c) { return (a & b) ^ (a & c) ^ (b & c); }
inline ulong Sig0(ulong x) { return rotr64(x,28) ^ rotr64(x,34) ^ rotr64(x,39); }
inline ulong Sig1(ulong x) { return rotr64(x,14) ^ rotr64(x,18) ^ rotr64(x,41); }
inline ulong sig0(ulong x) { return rotr64(x, 1) ^ rotr64(x, 8) ^ (x >> 7); }
inline ulong sig1(ulong x) { return rotr64(x,19) ^ rotr64(x,61) ^ (x >> 6); }

inline ulong load_be64(thread const uchar *p) {
    return ((ulong)p[0]<<56) | ((ulong)p[1]<<48) | ((ulong)p[2]<<40) | ((ulong)p[3]<<32)
         | ((ulong)p[4]<<24) | ((ulong)p[5]<<16) | ((ulong)p[6]<< 8) | (ulong)p[7];
}

/* Single-block SHA-512 for 32-byte input.
 * Padding is precomputed: W[4]=0x80<<56, W[5..14]=0, W[15]=256.
 * Eliminates building/zeroing a 128-byte block each call. */
void sha512_32(thread const uchar seed[32], thread uchar out[64])
{
    ulong W[16];
    W[0]  = load_be64(seed);    W[1]  = load_be64(seed+8);
    W[2]  = load_be64(seed+16); W[3]  = load_be64(seed+24);
    W[4]  = 0x8000000000000000UL;
    W[5]  = 0; W[6]  = 0; W[7]  = 0; W[8]  = 0;
    W[9]  = 0; W[10] = 0; W[11] = 0; W[12] = 0;
    W[13] = 0; W[14] = 0; W[15] = 256;

    ulong a=SHA512_IV[0], b=SHA512_IV[1], c=SHA512_IV[2], d=SHA512_IV[3];
    ulong e=SHA512_IV[4], f=SHA512_IV[5], g=SHA512_IV[6], h=SHA512_IV[7];

    for (int i = 0; i < 80; i++) {
        if (i >= 16)
            W[i&15] = sig1(W[(i-2)&15]) + W[(i-7)&15] + sig0(W[(i-15)&15]) + W[i&15];
        ulong t1 = h + Sig1(e) + ch64(e,f,g) + K512[i] + W[i&15];
        ulong t2 = Sig0(a) + maj64(a,b,c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }

    a+=SHA512_IV[0]; b+=SHA512_IV[1]; c+=SHA512_IV[2]; d+=SHA512_IV[3];
    e+=SHA512_IV[4]; f+=SHA512_IV[5]; g+=SHA512_IV[6]; h+=SHA512_IV[7];

    ulong st[8] = {a,b,c,d,e,f,g,h};
    for (int i = 0; i < 8; i++) {
        out[8*i]   = (uchar)(st[i]>>56); out[8*i+1] = (uchar)(st[i]>>48);
        out[8*i+2] = (uchar)(st[i]>>40); out[8*i+3] = (uchar)(st[i]>>32);
        out[8*i+4] = (uchar)(st[i]>>24); out[8*i+5] = (uchar)(st[i]>>16);
        out[8*i+6] = (uchar)(st[i]>> 8); out[8*i+7] = (uchar)(st[i]);
    }
}

/* ── Field element: fe[10] ref10 representation ──────────────────────── */

struct fe { int v[10]; };

inline void fe_0(thread fe &h) { for (int i=0;i<10;i++) h.v[i]=0; }
inline void fe_1(thread fe &h) { h.v[0]=1; for (int i=1;i<10;i++) h.v[i]=0; }
inline void fe_copy(thread fe &h, thread const fe &f) { for (int i=0;i<10;i++) h.v[i]=f.v[i]; }
inline void fe_copy_c(thread fe &h, constant const fe &f) { for (int i=0;i<10;i++) h.v[i]=f.v[i]; }
inline void fe_add(thread fe &h, thread const fe &f, thread const fe &g) {
    for (int i=0;i<10;i++) h.v[i]=f.v[i]+g.v[i];
}
inline void fe_sub(thread fe &h, thread const fe &f, thread const fe &g) {
    for (int i=0;i<10;i++) h.v[i]=f.v[i]-g.v[i];
}
inline void fe_neg(thread fe &h, thread const fe &f) {
    for (int i=0;i<10;i++) h.v[i]=-f.v[i];
}
inline void fe_cmov(thread fe &f, thread const fe &g, int b) {
    int mask = -b; /* b must be 0 or 1 */
    for (int i=0;i<10;i++) f.v[i] ^= mask & (f.v[i] ^ g.v[i]);
}

void fe_mul(thread fe &h, thread const fe &f, thread const fe &g)
{
    int f0=f.v[0],f1=f.v[1],f2=f.v[2],f3=f.v[3],f4=f.v[4];
    int f5=f.v[5],f6=f.v[6],f7=f.v[7],f8=f.v[8],f9=f.v[9];
    int g0=g.v[0],g1=g.v[1],g2=g.v[2],g3=g.v[3],g4=g.v[4];
    int g5=g.v[5],g6=g.v[6],g7=g.v[7],g8=g.v[8],g9=g.v[9];
    int g1_19=19*g1,g2_19=19*g2,g3_19=19*g3,g4_19=19*g4,g5_19=19*g5;
    int g6_19=19*g6,g7_19=19*g7,g8_19=19*g8,g9_19=19*g9;
    int f1_2=2*f1,f3_2=2*f3,f5_2=2*f5,f7_2=2*f7,f9_2=2*f9;

    long h0=(long)f0*g0+(long)f1_2*g9_19+(long)f2*g8_19+(long)f3_2*g7_19+(long)f4*g6_19+(long)f5_2*g5_19+(long)f6*g4_19+(long)f7_2*g3_19+(long)f8*g2_19+(long)f9_2*g1_19;
    long h1=(long)f0*g1+(long)f1*g0+(long)f2*g9_19+(long)f3*g8_19+(long)f4*g7_19+(long)f5*g6_19+(long)f6*g5_19+(long)f7*g4_19+(long)f8*g3_19+(long)f9*g2_19;
    long h2=(long)f0*g2+(long)f1_2*g1+(long)f2*g0+(long)f3_2*g9_19+(long)f4*g8_19+(long)f5_2*g7_19+(long)f6*g6_19+(long)f7_2*g5_19+(long)f8*g4_19+(long)f9_2*g3_19;
    long h3=(long)f0*g3+(long)f1*g2+(long)f2*g1+(long)f3*g0+(long)f4*g9_19+(long)f5*g8_19+(long)f6*g7_19+(long)f7*g6_19+(long)f8*g5_19+(long)f9*g4_19;
    long h4=(long)f0*g4+(long)f1_2*g3+(long)f2*g2+(long)f3_2*g1+(long)f4*g0+(long)f5_2*g9_19+(long)f6*g8_19+(long)f7_2*g7_19+(long)f8*g6_19+(long)f9_2*g5_19;
    long h5=(long)f0*g5+(long)f1*g4+(long)f2*g3+(long)f3*g2+(long)f4*g1+(long)f5*g0+(long)f6*g9_19+(long)f7*g8_19+(long)f8*g7_19+(long)f9*g6_19;
    long h6=(long)f0*g6+(long)f1_2*g5+(long)f2*g4+(long)f3_2*g3+(long)f4*g2+(long)f5_2*g1+(long)f6*g0+(long)f7_2*g9_19+(long)f8*g8_19+(long)f9_2*g7_19;
    long h7=(long)f0*g7+(long)f1*g6+(long)f2*g5+(long)f3*g4+(long)f4*g3+(long)f5*g2+(long)f6*g1+(long)f7*g0+(long)f8*g9_19+(long)f9*g8_19;
    long h8=(long)f0*g8+(long)f1_2*g7+(long)f2*g6+(long)f3_2*g5+(long)f4*g4+(long)f5_2*g3+(long)f6*g2+(long)f7_2*g1+(long)f8*g0+(long)f9_2*g9_19;
    long h9=(long)f0*g9+(long)f1*g8+(long)f2*g7+(long)f3*g6+(long)f4*g5+(long)f5*g4+(long)f6*g3+(long)f7*g2+(long)f8*g1+(long)f9*g0;

    long carry;
    carry=(h0+(1L<<25))>>26; h1+=carry; h0-=carry<<26;
    carry=(h4+(1L<<25))>>26; h5+=carry; h4-=carry<<26;
    carry=(h1+(1L<<24))>>25; h2+=carry; h1-=carry<<25;
    carry=(h5+(1L<<24))>>25; h6+=carry; h5-=carry<<25;
    carry=(h2+(1L<<25))>>26; h3+=carry; h2-=carry<<26;
    carry=(h6+(1L<<25))>>26; h7+=carry; h6-=carry<<26;
    carry=(h3+(1L<<24))>>25; h4+=carry; h3-=carry<<25;
    carry=(h7+(1L<<24))>>25; h8+=carry; h7-=carry<<25;
    carry=(h4+(1L<<25))>>26; h5+=carry; h4-=carry<<26;
    carry=(h8+(1L<<25))>>26; h9+=carry; h8-=carry<<26;
    carry=(h9+(1L<<24))>>25; h0+=carry*19; h9-=carry<<25;
    carry=(h0+(1L<<25))>>26; h1+=carry; h0-=carry<<26;

    h.v[0]=(int)h0;h.v[1]=(int)h1;h.v[2]=(int)h2;h.v[3]=(int)h3;h.v[4]=(int)h4;
    h.v[5]=(int)h5;h.v[6]=(int)h6;h.v[7]=(int)h7;h.v[8]=(int)h8;h.v[9]=(int)h9;
}

void fe_sq(thread fe &h, thread const fe &f)
{
    int f0=f.v[0],f1=f.v[1],f2=f.v[2],f3=f.v[3],f4=f.v[4];
    int f5=f.v[5],f6=f.v[6],f7=f.v[7],f8=f.v[8],f9=f.v[9];
    int f0_2=2*f0,f1_2=2*f1,f2_2=2*f2,f3_2=2*f3,f4_2=2*f4;
    int f5_2=2*f5,f6_2=2*f6,f7_2=2*f7;
    int f5_38=38*f5,f6_19=19*f6,f7_38=38*f7,f8_19=19*f8,f9_38=38*f9;

    long h0=(long)f0*f0+(long)f1_2*f9_38+(long)f2_2*f8_19+(long)f3_2*f7_38+(long)f4_2*f6_19+(long)f5*f5_38;
    long h1=(long)f0_2*f1+(long)f2*f9_38+(long)f3_2*f8_19+(long)f4*f7_38+(long)f5_2*f6_19;
    long h2=(long)f0_2*f2+(long)f1_2*f1+(long)f3_2*f9_38+(long)f4_2*f8_19+(long)f5_2*f7_38+(long)f6*f6_19;
    long h3=(long)f0_2*f3+(long)f1_2*f2+(long)f4*f9_38+(long)f5_2*f8_19+(long)f6*f7_38;
    long h4=(long)f0_2*f4+(long)f1_2*f3_2+(long)f2*f2+(long)f5_2*f9_38+(long)f6_2*f8_19+(long)f7*f7_38;
    long h5=(long)f0_2*f5+(long)f1_2*f4+(long)f2_2*f3+(long)f6*f9_38+(long)f7_2*f8_19;
    long h6=(long)f0_2*f6+(long)f1_2*f5_2+(long)f2_2*f4+(long)f3_2*f3+(long)f7_2*f9_38+(long)f8*f8_19;
    long h7=(long)f0_2*f7+(long)f1_2*f6+(long)f2_2*f5+(long)f3_2*f4+(long)f8*f9_38;
    long h8=(long)f0_2*f8+(long)f1_2*f7_2+(long)f2_2*f6+(long)f3_2*f5_2+(long)f4*f4+(long)f9*f9_38;
    long h9=(long)f0_2*f9+(long)f1_2*f8+(long)f2_2*f7+(long)f3_2*f6+(long)f4_2*f5;

    long carry;
    carry=(h0+(1L<<25))>>26; h1+=carry; h0-=carry<<26;
    carry=(h4+(1L<<25))>>26; h5+=carry; h4-=carry<<26;
    carry=(h1+(1L<<24))>>25; h2+=carry; h1-=carry<<25;
    carry=(h5+(1L<<24))>>25; h6+=carry; h5-=carry<<25;
    carry=(h2+(1L<<25))>>26; h3+=carry; h2-=carry<<26;
    carry=(h6+(1L<<25))>>26; h7+=carry; h6-=carry<<26;
    carry=(h3+(1L<<24))>>25; h4+=carry; h3-=carry<<25;
    carry=(h7+(1L<<24))>>25; h8+=carry; h7-=carry<<25;
    carry=(h4+(1L<<25))>>26; h5+=carry; h4-=carry<<26;
    carry=(h8+(1L<<25))>>26; h9+=carry; h8-=carry<<26;
    carry=(h9+(1L<<24))>>25; h0+=carry*19; h9-=carry<<25;
    carry=(h0+(1L<<25))>>26; h1+=carry; h0-=carry<<26;

    h.v[0]=(int)h0;h.v[1]=(int)h1;h.v[2]=(int)h2;h.v[3]=(int)h3;h.v[4]=(int)h4;
    h.v[5]=(int)h5;h.v[6]=(int)h6;h.v[7]=(int)h7;h.v[8]=(int)h8;h.v[9]=(int)h9;
}

void fe_frombytes(thread fe &h, thread const uchar *s)
{
    long h0=(long)((uint)s[0]|((uint)s[1]<<8)|((uint)s[2]<<16)|((uint)s[3]<<24));
    long h1=(long)((uint)s[4]|((uint)s[5]<<8)|((uint)s[6]<<16)|(((uint)s[7]&3)<<24))<<6;
    long h2=(long)((uint)(s[7]>>2)|((uint)s[8]<<6)|((uint)s[9]<<14)|(((uint)s[10]&7)<<22))<<5;
    long h3=(long)((uint)(s[10]>>3)|((uint)s[11]<<5)|((uint)s[12]<<13)|(((uint)s[13]&31)<<21))<<3;
    long h4=(long)((uint)(s[13]>>5)|((uint)s[14]<<3)|((uint)s[15]<<11)|((uint)s[16]<<19))<<2;
    long h5=(long)((uint)s[17]|((uint)s[18]<<8)|((uint)s[19]<<16)|(((uint)s[20]&1)<<24))<<7;
    long h6=(long)((uint)(s[20]>>1)|((uint)s[21]<<7)|((uint)s[22]<<15)|(((uint)s[23]&7)<<23))<<5;
    long h7=(long)((uint)(s[23]>>3)|((uint)s[24]<<5)|((uint)s[25]<<13)|(((uint)s[26]&15)<<21))<<4;
    long h8=(long)((uint)(s[26]>>4)|((uint)s[27]<<4)|((uint)s[28]<<12)|((uint)(s[29]&63)<<20))<<2;
    long h9=(long)((uint)(s[29]>>6)|((uint)s[30]<<2)|((uint)s[31]<<10))<<7;

    long carry;
    carry=(h9+(1L<<24))>>25; h0+=carry*19; h9-=carry<<25;
    carry=(h1+(1L<<24))>>25; h2+=carry; h1-=carry<<25;
    carry=(h3+(1L<<24))>>25; h4+=carry; h3-=carry<<25;
    carry=(h5+(1L<<24))>>25; h6+=carry; h5-=carry<<25;
    carry=(h7+(1L<<24))>>25; h8+=carry; h7-=carry<<25;
    carry=(h0+(1L<<25))>>26; h1+=carry; h0-=carry<<26;
    carry=(h2+(1L<<25))>>26; h3+=carry; h2-=carry<<26;
    carry=(h4+(1L<<25))>>26; h5+=carry; h4-=carry<<26;
    carry=(h6+(1L<<25))>>26; h7+=carry; h6-=carry<<26;
    carry=(h8+(1L<<25))>>26; h9+=carry; h8-=carry<<26;

    h.v[0]=(int)h0;h.v[1]=(int)h1;h.v[2]=(int)h2;h.v[3]=(int)h3;h.v[4]=(int)h4;
    h.v[5]=(int)h5;h.v[6]=(int)h6;h.v[7]=(int)h7;h.v[8]=(int)h8;h.v[9]=(int)h9;
}

void fe_tobytes(thread uchar *s, thread const fe &h)
{
    int h0=h.v[0],h1=h.v[1],h2=h.v[2],h3=h.v[3],h4=h.v[4];
    int h5=h.v[5],h6=h.v[6],h7=h.v[7],h8=h.v[8],h9=h.v[9];
    int q,carry;

    q=(19*h9+(1<<24))>>25;
    q=(h0+q)>>26; q=(h1+q)>>25; q=(h2+q)>>26; q=(h3+q)>>25;
    q=(h4+q)>>26; q=(h5+q)>>25; q=(h6+q)>>26; q=(h7+q)>>25;
    q=(h8+q)>>26; q=(h9+q)>>25;
    h0+=19*q;

    carry=h0>>26; h1+=carry; h0-=carry<<26;
    carry=h1>>25; h2+=carry; h1-=carry<<25;
    carry=h2>>26; h3+=carry; h2-=carry<<26;
    carry=h3>>25; h4+=carry; h3-=carry<<25;
    carry=h4>>26; h5+=carry; h4-=carry<<26;
    carry=h5>>25; h6+=carry; h5-=carry<<25;
    carry=h6>>26; h7+=carry; h6-=carry<<26;
    carry=h7>>25; h8+=carry; h7-=carry<<25;
    carry=h8>>26; h9+=carry; h8-=carry<<26;
    carry=h9>>25; h9-=carry<<25;

    s[0]=(uchar)(h0); s[1]=(uchar)(h0>>8); s[2]=(uchar)(h0>>16); s[3]=(uchar)((h0>>24)|(h1<<2));
    s[4]=(uchar)(h1>>6); s[5]=(uchar)(h1>>14); s[6]=(uchar)((h1>>22)|(h2<<3));
    s[7]=(uchar)(h2>>5); s[8]=(uchar)(h2>>13); s[9]=(uchar)((h2>>21)|(h3<<5));
    s[10]=(uchar)(h3>>3); s[11]=(uchar)(h3>>11); s[12]=(uchar)((h3>>19)|(h4<<6));
    s[13]=(uchar)(h4>>2); s[14]=(uchar)(h4>>10); s[15]=(uchar)(h4>>18);
    s[16]=(uchar)(h5); s[17]=(uchar)(h5>>8); s[18]=(uchar)(h5>>16); s[19]=(uchar)((h5>>24)|(h6<<1));
    s[20]=(uchar)(h6>>7); s[21]=(uchar)(h6>>15); s[22]=(uchar)((h6>>23)|(h7<<3));
    s[23]=(uchar)(h7>>5); s[24]=(uchar)(h7>>13); s[25]=(uchar)((h7>>21)|(h8<<4));
    s[26]=(uchar)(h8>>4); s[27]=(uchar)(h8>>12); s[28]=(uchar)((h8>>20)|(h9<<6));
    s[29]=(uchar)(h9>>2); s[30]=(uchar)(h9>>10); s[31]=(uchar)(h9>>18);
}

inline int fe_isnegative(thread const fe &f) {
    uchar s[32]; fe tmp; fe_copy(tmp, f); fe_tobytes(s, tmp);
    return s[0] & 1;
}

/* z^(2^252-3) — used for square root / inversion */
void fe_pow22523(thread fe &out, thread const fe &z)
{
    fe t0,t1,t2;
    fe_sq(t0,z); for(int i=1;i<1;i++) fe_sq(t0,t0);
    fe_sq(t1,t0); for(int i=1;i<2;i++) fe_sq(t1,t1);
    fe_mul(t1,z,t1);
    fe_mul(t0,t0,t1);
    fe_sq(t0,t0);
    fe_mul(t0,t1,t0);
    fe_sq(t1,t0); for(int i=1;i<5;i++) fe_sq(t1,t1);
    fe_mul(t0,t1,t0);
    fe_sq(t1,t0); for(int i=1;i<10;i++) fe_sq(t1,t1);
    fe_mul(t1,t1,t0);
    fe_sq(t2,t1); for(int i=1;i<20;i++) fe_sq(t2,t2);
    fe_mul(t1,t2,t1);
    fe_sq(t1,t1); for(int i=1;i<10;i++) fe_sq(t1,t1);
    fe_mul(t0,t1,t0);
    fe_sq(t1,t0); for(int i=1;i<50;i++) fe_sq(t1,t1);
    fe_mul(t1,t1,t0);
    fe_sq(t2,t1); for(int i=1;i<100;i++) fe_sq(t2,t2);
    fe_mul(t1,t2,t1);
    fe_sq(t1,t1); for(int i=1;i<50;i++) fe_sq(t1,t1);
    fe_mul(t0,t1,t0);
    fe_sq(t0,t0); for(int i=1;i<2;i++) fe_sq(t0,t0);
    fe_mul(out,t0,z);
}

void fe_invert(thread fe &out, thread const fe &z)
{
    fe t0,t1,t2,t3;
    fe_sq(t0,z); for(int i=1;i<1;i++) fe_sq(t0,t0);
    fe_sq(t1,t0); for(int i=1;i<2;i++) fe_sq(t1,t1);
    fe_mul(t1,z,t1);
    fe_mul(t0,t0,t1);
    fe_sq(t2,t0);
    fe_mul(t1,t1,t2);
    fe_sq(t2,t1); for(int i=1;i<5;i++) fe_sq(t2,t2);
    fe_mul(t1,t2,t1);
    fe_sq(t2,t1); for(int i=1;i<10;i++) fe_sq(t2,t2);
    fe_mul(t2,t2,t1);
    fe_sq(t3,t2); for(int i=1;i<20;i++) fe_sq(t3,t3);
    fe_mul(t2,t3,t2);
    fe_sq(t2,t2); for(int i=1;i<10;i++) fe_sq(t2,t2);
    fe_mul(t1,t2,t1);
    fe_sq(t2,t1); for(int i=1;i<50;i++) fe_sq(t2,t2);
    fe_mul(t2,t2,t1);
    fe_sq(t3,t2); for(int i=1;i<100;i++) fe_sq(t3,t3);
    fe_mul(t2,t3,t2);
    fe_sq(t2,t2); for(int i=1;i<50;i++) fe_sq(t2,t2);
    fe_mul(t1,t2,t1);
    fe_sq(t1,t1); for(int i=1;i<5;i++) fe_sq(t1,t1);
    fe_mul(out,t1,t0);
}

/* ── Group elements ──────────────────────────────────────────────────── */

struct ge_p2 { fe X; fe Y; fe Z; };
struct ge_p3 { fe X; fe Y; fe Z; fe T; };
struct ge_p1p1 { fe X; fe Y; fe Z; fe T; };
struct ge_precomp { fe yplusx; fe yminusx; fe xy2d; };

void ge_p3_to_p2(thread ge_p2 &r, thread const ge_p3 &p) {
    fe_copy(r.X, p.X); fe_copy(r.Y, p.Y); fe_copy(r.Z, p.Z);
}

void ge_p1p1_to_p2(thread ge_p2 &r, thread const ge_p1p1 &p) {
    fe_mul(r.X, p.X, p.T); fe_mul(r.Y, p.Y, p.Z); fe_mul(r.Z, p.Z, p.T);
}

void ge_p1p1_to_p3(thread ge_p3 &r, thread const ge_p1p1 &p) {
    fe_mul(r.X, p.X, p.T); fe_mul(r.Y, p.Y, p.Z); fe_mul(r.Z, p.Z, p.T);
    fe_mul(r.T, p.X, p.Y);
}

/* Point doubling: p2 → p1p1 */
void ge_p2_dbl(thread ge_p1p1 &r, thread const ge_p2 &p) {
    fe t0;
    fe_sq(r.X, p.X); fe_sq(r.Z, p.Y); fe_sq(r.T, p.Z);
    fe_add(r.T, r.T, r.T);
    fe_add(r.Y, p.X, p.Y); fe_sq(t0, r.Y);
    fe_add(r.Y, r.Z, r.X);
    fe_sub(r.Z, r.Z, r.X);
    fe_sub(r.X, t0, r.Y);
    fe_sub(r.T, r.T, r.Z);
}

/* Mixed addition: p3 + precomp → p1p1 */
void ge_madd(thread ge_p1p1 &r, thread const ge_p3 &p, thread const ge_precomp &q) {
    fe t0;
    fe_add(r.X, p.Y, p.X); fe_sub(r.Y, p.Y, p.X);
    fe_mul(r.Z, r.X, q.yplusx); fe_mul(r.Y, r.Y, q.yminusx);
    fe_mul(r.T, q.xy2d, p.T);
    fe_add(t0, p.Z, p.Z);
    fe_sub(r.X, r.Z, r.Y); fe_add(r.Y, r.Z, r.Y);
    fe_add(r.Z, t0, r.T); fe_sub(r.T, t0, r.T);
}

/* Mixed subtraction: p3 - precomp → p1p1 */
void ge_msub(thread ge_p1p1 &r, thread const ge_p3 &p, thread const ge_precomp &q) {
    fe t0;
    fe_add(r.X, p.Y, p.X); fe_sub(r.Y, p.Y, p.X);
    fe_mul(r.Z, r.X, q.yminusx); fe_mul(r.Y, r.Y, q.yplusx);
    fe_mul(r.T, q.xy2d, p.T);
    fe_add(t0, p.Z, p.Z);
    fe_sub(r.X, r.Z, r.Y); fe_add(r.Y, r.Z, r.Y);
    fe_sub(r.Z, t0, r.T); fe_add(r.T, t0, r.T);
}

void ge_tobytes(thread uchar *s, thread const ge_p3 &h) {
    fe recip, x, y;
    fe_invert(recip, h.Z);
    fe_mul(x, h.X, recip);
    fe_mul(y, h.Y, recip);
    fe_tobytes(s, y);
    s[31] ^= (uchar)(fe_isnegative(x) << 7);
}

/* ge_tobytes using a pre-inverted Z coordinate (for batch inversion) */
void ge_tobytes_zinv(thread uchar *s, thread const ge_p3 &h, thread const fe &zinv) {
    fe x, y;
    fe_mul(x, h.X, zinv);
    fe_mul(y, h.Y, zinv);
    fe_tobytes(s, y);
    s[31] ^= (uchar)(fe_isnegative(x) << 7);
}

/* ── Precomputed base point table ────────────────────────────────────── */
/* PLACEHOLDER: This will be replaced with the actual 32×8 table data */
/* Format: constant fe BASE[32][8][3] where [3] = {yplusx, yminusx, xy2d} */

#include "ed25519_base_table.h"

/* ── Table selection (constant-time) ─────────────────────────────────── */

void table_select(thread ge_precomp &t, int pos, int b)
{
    int bneg = (b >> 31) & 1;  /* 1 if negative */
    int babs = b - (((-bneg) & b) << 1);

    fe_1(t.yplusx); fe_1(t.yminusx); fe_0(t.xy2d);

    /* Constant-time select from base[pos][0..7] */
    for (int j = 0; j < 8; j++) {
        int eq = ((babs ^ (j+1)) - 1) >> 31; /* -1 if babs==j+1, 0 otherwise */
        /* MSL version of cmov: only copy if eq == -1 */
        for (int k = 0; k < 10; k++) {
            t.yplusx.v[k]  ^= eq & (t.yplusx.v[k]  ^ BASE_TABLE[pos][j][0][k]);
            t.yminusx.v[k] ^= eq & (t.yminusx.v[k] ^ BASE_TABLE[pos][j][1][k]);
            t.xy2d.v[k]    ^= eq & (t.xy2d.v[k]    ^ BASE_TABLE[pos][j][2][k]);
        }
    }

    /* If b was negative, negate the point: swap yplusx/yminusx, negate xy2d */
    fe tmp;
    fe_copy(tmp, t.yplusx);
    fe_cmov(t.yplusx, t.yminusx, bneg);
    fe_cmov(t.yminusx, tmp, bneg);
    fe neg_xy2d; fe_neg(neg_xy2d, t.xy2d);
    fe_cmov(t.xy2d, neg_xy2d, bneg);
}

/* ── ge_scalarmult_base ──────────────────────────────────────────────── */

void ge_scalarmult_base(thread ge_p3 &h, thread const uchar a[32])
{
    char e[64];
    for (int i = 0; i < 32; i++) {
        e[2*i+0] = (a[i] >> 0) & 15;
        e[2*i+1] = (a[i] >> 4) & 15;
    }
    int carry = 0;
    for (int i = 0; i < 63; i++) {
        e[i] += carry;
        carry = e[i] + 8;
        carry >>= 4;
        e[i] -= carry * 16;
    }
    e[63] += carry;

    /* Identity point */
    fe_0(h.X); fe_1(h.Y); fe_1(h.Z); fe_0(h.T);

    ge_precomp t;
    ge_p1p1 r;

    /* Odd-indexed digits */
    for (int i = 1; i < 64; i += 2) {
        table_select(t, i/2, e[i]);
        ge_madd(r, h, t);
        ge_p1p1_to_p3(h, r);
    }

    /* 4 doublings */
    ge_p2 s;
    ge_p3_to_p2(s, h);
    ge_p2_dbl(r, s); ge_p1p1_to_p2(s, r);
    ge_p2_dbl(r, s); ge_p1p1_to_p2(s, r);
    ge_p2_dbl(r, s); ge_p1p1_to_p2(s, r);
    ge_p2_dbl(r, s); ge_p1p1_to_p3(h, r);

    /* Even-indexed digits */
    for (int i = 0; i < 64; i += 2) {
        table_select(t, i/2, e[i]);
        ge_madd(r, h, t);
        ge_p1p1_to_p3(h, r);
    }
}

/* ── Firedancer Base58 (reused from seed shader) ─────────────────────── */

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
        bin[i] = ((uint)input[4*i]<<24)|((uint)input[4*i+1]<<16)
               |((uint)input[4*i+2]<<8)|input[4*i+3];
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
        raw[5*i+4]=v%58; raw[5*i+3]=(v/58)%58; raw[5*i+2]=(v/3364)%58;
        raw[5*i+1]=(v/195112)%58; raw[5*i+0]=v/11316496;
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

/* ── XorShift128+ PRNG ───────────────────────────────────────────────── */

struct xorshift128p {
    ulong s0, s1;
    ulong next() {
        ulong x = s0, y = s1;
        s0 = y; x ^= x << 23;
        s1 = x ^ y ^ (x >> 17) ^ (y >> 26);
        return s1 + y;
    }
};

/* ── Config / Result ─────────────────────────────────────────────────── */

struct gpu_keypair_config {
    char prefix[64];
    int  prefix_len;
    char suffix[64];
    int  suffix_len;
    int  case_insensitive;
    int  iters;
};

struct gpu_keypair_result {
    uchar seed[32];
    uchar pubkey[32];
    char  address[48];
    int   found;
};

inline char b58lower(char c) { return c == 'L' ? 'L' : (c >= 'A' && c <= 'Z' ? c + 32 : c); }

/* ── Kernel (batch inversion + chain PRNG) ───────────────────────────── */

#define BATCH 8

kernel void grind_keypair(
    device const gpu_keypair_config &config [[buffer(0)]],
    device atomic_uint               &found  [[buffer(1)]],
    device gpu_keypair_result        *results [[buffer(2)]],
    device ulong2                    *prng    [[buffer(3)]],
    device atomic_uint               &attempts [[buffer(4)]],
    uint tid [[thread_position_in_grid]])
{
    xorshift128p rng;
    rng.s0 = prng[tid].x;
    rng.s1 = prng[tid].y;

    int batches = config.iters / BATCH;
    int total = 0;

    for (int batch = 0; batch < batches; batch++) {
        if (atomic_load_explicit(&found, memory_order_relaxed))
            break;

        /* ── Phase 1: Generate BATCH scalarmults ── */
        ge_p3 points[BATCH];
        uchar seeds[BATCH][32];
        uchar hash[64]; /* reused each iteration */

        /* First seed from PRNG */
        for (int i = 0; i < 4; i++) {
            ulong r = rng.next();
            for (int j = 0; j < 8; j++)
                seeds[0][i*8+j] = (uchar)(r >> (j*8));
        }

        for (int k = 0; k < BATCH; k++) {
            sha512_32(seeds[k], hash);

            /* Chain PRNG: next seed = hash[32:63] */
            if (k + 1 < BATCH)
                for (int i = 0; i < 32; i++)
                    seeds[k+1][i] = hash[32+i];

            /* Clamp scalar */
            hash[0]  &= 248;
            hash[31] &= 127;
            hash[31] |= 64;

            ge_scalarmult_base(points[k], hash);
        }

        /* ── Phase 2: Montgomery batch inversion of Z coordinates ── */
        fe prods[BATCH]; /* partial products */
        fe_copy(prods[0], points[0].Z);
        for (int k = 1; k < BATCH; k++)
            fe_mul(prods[k], prods[k-1], points[k].Z);

        fe inv;
        fe_invert(inv, prods[BATCH-1]); /* single expensive inversion */

        fe zinvs[BATCH];
        for (int k = BATCH-1; k > 0; k--) {
            fe_mul(zinvs[k], inv, prods[k-1]); /* Z[k]^-1 = inv * P[k-1] */
            fe_mul(inv, inv, points[k].Z);      /* inv = inv * Z[k] */
        }
        fe_copy(zinvs[0], inv); /* Z[0]^-1 = final inv */

        /* ── Phase 3: tobytes + base58 + match ── */
        for (int k = 0; k < BATCH; k++) {
            uchar pubkey[32];
            ge_tobytes_zinv(pubkey, points[k], zinvs[k]);

            char addr[48];
            int alen = b58enc32_gpu(pubkey, addr);

            bool match = true;
            if (config.prefix_len > 0) {
                for (int i = 0; i < config.prefix_len && match; i++) {
                    char a = config.case_insensitive ? b58lower(addr[i]) : addr[i];
                    if (a != config.prefix[i]) match = false;
                }
            }
            if (match && config.suffix_len > 0) {
                if (alen < config.suffix_len) { match = false; }
                else {
                    int off = alen - config.suffix_len;
                    for (int i = 0; i < config.suffix_len && match; i++) {
                        char a = config.case_insensitive ? b58lower(addr[off+i]) : addr[off+i];
                        if (a != config.suffix[i]) match = false;
                    }
                }
            }

            if (match) {
                uint slot = atomic_fetch_add_explicit(&found, 1, memory_order_relaxed);
                if (slot < 16) {
                    for (int i = 0; i < 32; i++) results[slot].seed[i] = seeds[k][i];
                    for (int i = 0; i < 32; i++) results[slot].pubkey[i] = pubkey[i];
                    for (int i = 0; i < 48; i++) results[slot].address[i] = addr[i];
                    results[slot].found = 1;
                }
            }
        }

        total += BATCH;
    }

    atomic_fetch_add_explicit(&attempts, (uint)total, memory_order_relaxed);
    prng[tid] = ulong2(rng.s0, rng.s1);
}
