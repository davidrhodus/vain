#include "base58.h"
#include <string.h>

const char B58_ALPHABET[] =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/* ── Firedancer precomputed radix-conversion table ──
 *
 * enc_table[i][j] encodes the contribution of binary limb i (base 2^32)
 * to intermediate group j+1 (base 58^5).  The table is upper-triangular
 * because higher-order binary limbs don't contribute to lower groups.
 */
static const uint64_t enc_table[8][8] = {
    {  513735,  77223048, 437087610, 300156666, 605448490, 214625350, 141436834, 379377856},
    {       0,     78508, 646269101, 118408823,  91512303, 209184527, 413102373, 153715680},
    {       0,         0,     11997, 486083817,   3737691, 294005210, 247894721, 289024608},
    {       0,         0,         0,      1833, 324463681, 385795061, 551597588,  21339008},
    {       0,         0,         0,         0,       280, 127692781, 389432875, 357132832},
    {       0,         0,         0,         0,         0,        42, 537767569, 410450016},
    {       0,         0,         0,         0,         0,         0,         6, 356826688},
    {       0,         0,         0,         0,         0,         0,         0,         1},
};

#define R1DIV 656356768ULL  /* 58^5 */

/* Digit extraction: decompose a value < 58^5 into 5 base-58 digits. */
static inline int raw_digit(uint32_t v, int pos)
{
    switch (pos) {
    case 0: return (int)(v / 11316496);        /* v / 58^4 */
    case 1: return (int)((v / 195112) % 58);   /* (v / 58^3) % 58 */
    case 2: return (int)((v / 3364) % 58);     /* (v / 58^2) % 58 */
    case 3: return (int)((v / 58) % 58);
    default: return (int)(v % 58);
    }
}

void b58_intermediates(const uint8_t in[32], b58_state_t *st)
{
    /* Count leading zero bytes */
    int lz = 0;
    while (lz < 32 && in[lz] == 0) lz++;
    st->leading_ones = lz;

    /* Load 32 bytes as 8 big-endian uint32 limbs */
    uint32_t bin[8];
    for (int i = 0; i < 8; i++)
        bin[i] = ((uint32_t)in[4*i] << 24)
               | ((uint32_t)in[4*i+1] << 16)
               | ((uint32_t)in[4*i+2] << 8)
               |  (uint32_t)in[4*i+3];

    /* Multiply: accumulate into base-58^5 representation */
    uint64_t inter[9] = {0};
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++)
            inter[j + 1] += (uint64_t)bin[i] * enc_table[i][j];

    /* Carry propagation (right to left) */
    for (int i = 8; i > 0; i--) {
        inter[i - 1] += inter[i] / R1DIV;
        inter[i]     %= R1DIV;
    }

    for (int i = 0; i < 9; i++)
        st->intermediate[i] = inter[i];

    /* Count leading zero digits in the raw 45-digit output */
    int raw_lz = 0;
    for (int g = 0; g < 9; g++) {
        uint32_t v = (uint32_t)inter[g];
        if (v == 0) { raw_lz += 5; continue; }
        if (v < 11316496) { raw_lz++;          /* < 58^4 */
            if (v < 195112) { raw_lz++;        /* < 58^3 */
                if (v < 3364) { raw_lz++;      /* < 58^2 */
                    if (v < 58) raw_lz++;      /* < 58^1 */
                }
            }
        }
        break;
    }
    st->skip = raw_lz - lz;
}

void b58_prefix(const b58_state_t *st, char *buf, int n)
{
    int pos = 0;

    /* Leading '1's from leading zero bytes */
    while (pos < n && pos < st->leading_ones)
        buf[pos++] = '1';

    /* Remaining chars from raw digits, starting after skipped zeros */
    int rp = st->skip + st->leading_ones;   /* = raw_lz */
    while (pos < n && rp < 45) {
        int g = rp / 5, d = rp % 5;
        buf[pos++] = B58_ALPHABET[raw_digit((uint32_t)st->intermediate[g], d)];
        rp++;
    }
    buf[pos] = '\0';
}

int b58_encode(const b58_state_t *st, char *buf)
{
    int pos = 0;
    for (int i = 0; i < st->leading_ones; i++)
        buf[pos++] = '1';

    for (int rp = st->skip + st->leading_ones; rp < 45; rp++) {
        int g = rp / 5, d = rp % 5;
        buf[pos++] = B58_ALPHABET[raw_digit((uint32_t)st->intermediate[g], d)];
    }
    buf[pos] = '\0';
    return pos;
}

int b58enc32(const uint8_t in[32], char *buf)
{
    b58_state_t st;
    b58_intermediates(in, &st);
    return b58_encode(&st, buf);
}

/* ── Reference encoder (division-based, kept for verification) ── */

int b58enc32_ref(const uint8_t in[32], char *buf)
{
    uint8_t tmp[32];
    memcpy(tmp, in, 32);

    int lz = 0;
    while (lz < 32 && in[lz] == 0) lz++;

    char rev[45];
    int len = 0;

    int start = lz;
    while (start < 32) {
        uint32_t carry = 0;
        int new_start = 32;
        for (int i = start; i < 32; i++) {
            uint32_t val = carry * 256 + tmp[i];
            tmp[i] = (uint8_t)(val / 58);
            carry   = val % 58;
            if (tmp[i] != 0 && new_start == 32)
                new_start = i;
        }
        rev[len++] = B58_ALPHABET[carry];
        start = new_start;
    }

    int pos = 0;
    for (int i = 0; i < lz; i++)
        buf[pos++] = '1';
    for (int i = len - 1; i >= 0; i--)
        buf[pos++] = rev[i];
    buf[pos] = '\0';
    return pos;
}

/* ── Decoder (unchanged) ── */

static const int8_t B58_DECODE[128] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8,-1,-1,-1,-1,-1,-1,
    -1, 9,10,11,12,13,14,15,16,-1,17,18,19,20,21,-1,
    22,23,24,25,26,27,28,29,30,31,32,-1,-1,-1,-1,-1,
    -1,33,34,35,36,37,38,39,40,41,42,43,-1,44,45,46,
    47,48,49,50,51,52,53,54,55,56,57,-1,-1,-1,-1,-1,
};

int b58dec32(const char *str, uint8_t out[32])
{
    int slen = (int)strlen(str);
    if (slen == 0 || slen > 44) return -1;

    memset(out, 0, 32);

    for (int i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c >= 128)  return -1;
        int digit = B58_DECODE[c];
        if (digit < 0) return -1;

        uint32_t carry = (uint32_t)digit;
        for (int j = 31; j >= 0; j--) {
            uint32_t v = (uint32_t)out[j] * 58 + carry;
            out[j] = (uint8_t)(v & 0xFF);
            carry  = v >> 8;
        }
        if (carry) return -1;
    }
    return 0;
}
