#include "wa_crypto.h"
#include "wa_consts.h"
#include <string.h>
#include <ctype.h>

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

typedef struct { uint8_t buf[128]; size_t blen; uint64_t total; uint32_t s32[8]; uint64_t s64[8]; int algo; } wa_ctx;

static void blk_sha1(uint32_t h[8], const uint8_t *p) {
    uint32_t w[80], a, b, c, d, e, f, k, t; int i;
    for (i = 0; i < 16; i++) w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) | ((uint32_t)p[4*i+2] << 8) | p[4*i+3];
    for (i = 16; i < 80; i++) w[i] = ROL32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4];
    for (i = 0; i < 80; i++) {
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999U; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1U; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCU; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6U; }
        t = ROL32(a, 5) + f + e + k + w[i]; e = d; d = c; c = ROL32(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

static void blk_sha256(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64], v[8], t1, t2, s0, s1; int i;
    for (i = 0; i < 16; i++) w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) | ((uint32_t)p[4*i+2] << 8) | p[4*i+3];
    for (i = 16; i < 64; i++) {
        s0 = ROR32(w[i-15], 7) ^ ROR32(w[i-15], 18) ^ (w[i-15] >> 3);
        s1 = ROR32(w[i-2], 17) ^ ROR32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    memcpy(v, h, 32);
    for (i = 0; i < 64; i++) {
        s1 = ROR32(v[4], 6) ^ ROR32(v[4], 11) ^ ROR32(v[4], 25);
        t1 = v[7] + s1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + WA_K256[i] + w[i];
        s0 = ROR32(v[0], 2) ^ ROR32(v[0], 13) ^ ROR32(v[0], 22);
        t2 = s0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) h[i] += v[i];
}

static void blk_sha512(uint64_t h[8], const uint8_t *p) {
    uint64_t w[80], v[8], t1, t2, s0, s1; int i, j;
    for (i = 0; i < 16; i++) { w[i] = 0; for (j = 0; j < 8; j++) w[i] = (w[i] << 8) | p[8*i+j]; }
    for (i = 16; i < 80; i++) {
        s0 = ROR64(w[i-15], 1) ^ ROR64(w[i-15], 8) ^ (w[i-15] >> 7);
        s1 = ROR64(w[i-2], 19) ^ ROR64(w[i-2], 61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    memcpy(v, h, 64);
    for (i = 0; i < 80; i++) {
        s1 = ROR64(v[4], 14) ^ ROR64(v[4], 18) ^ ROR64(v[4], 41);
        t1 = v[7] + s1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + WA_K512[i] + w[i];
        s0 = ROR64(v[0], 28) ^ ROR64(v[0], 34) ^ ROR64(v[0], 39);
        t2 = s0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) h[i] += v[i];
}

static size_t block_size(int algo) { return algo == WA_ALGO_SHA512 ? 128 : 64; }

size_t wa_hash_len(int algo) { return algo == WA_ALGO_SHA1 ? 20 : algo == WA_ALGO_SHA256 ? 32 : algo == WA_ALGO_SHA512 ? 64 : 0; }

static void ctx_init(wa_ctx *c, int algo) {
    memset(c, 0, sizeof *c); c->algo = algo;
    if (algo == WA_ALGO_SHA1) { c->s32[0] = 0x67452301U; c->s32[1] = 0xEFCDAB89U; c->s32[2] = 0x98BADCFEU; c->s32[3] = 0x10325476U; c->s32[4] = 0xC3D2E1F0U; }
    else if (algo == WA_ALGO_SHA256) memcpy(c->s32, WA_H256, 32);
    else memcpy(c->s64, WA_H512, 64);
}
static void ctx_block(wa_ctx *c, const uint8_t *p) {
    if (c->algo == WA_ALGO_SHA1) blk_sha1(c->s32, p);
    else if (c->algo == WA_ALGO_SHA256) blk_sha256(c->s32, p);
    else blk_sha512(c->s64, p);
}
static void ctx_update(wa_ctx *c, const uint8_t *d, size_t n) {
    size_t bs = block_size(c->algo);
    c->total += n;
    while (n) {
        size_t take = bs - c->blen; if (take > n) take = n;
        memcpy(c->buf + c->blen, d, take); c->blen += take; d += take; n -= take;
        if (c->blen == bs) { ctx_block(c, c->buf); c->blen = 0; }
    }
}
static void ctx_final(wa_ctx *c, uint8_t *out) {
    size_t bs = block_size(c->algo), lenbytes = bs == 128 ? 16 : 8, i;
    uint64_t bits = c->total * 8;
    c->buf[c->blen++] = 0x80;
    if (c->blen > bs - lenbytes) { memset(c->buf + c->blen, 0, bs - c->blen); ctx_block(c, c->buf); c->blen = 0; }
    memset(c->buf + c->blen, 0, bs - c->blen);
    for (i = 0; i < 8; i++) c->buf[bs - 1 - i] = (uint8_t)(bits >> (8 * i));   /* length is < 2^64 bits */
    ctx_block(c, c->buf);
    if (c->algo == WA_ALGO_SHA512) for (i = 0; i < 64; i++) out[i] = (uint8_t)(c->s64[i / 8] >> (56 - 8 * (i % 8)));
    else { size_t n = wa_hash_len(c->algo); for (i = 0; i < n; i++) out[i] = (uint8_t)(c->s32[i / 4] >> (24 - 8 * (i % 4))); }
}

size_t wa_hmac(int algo, const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t *out) {
    uint8_t k[128], pad[128], inner[64]; size_t bs = block_size(algo), hl = wa_hash_len(algo), i; wa_ctx c;
    if (!hl) return 0;
    memset(k, 0, sizeof k);
    if (klen > bs) { ctx_init(&c, algo); ctx_update(&c, key, klen); ctx_final(&c, k); } else memcpy(k, key, klen);
    for (i = 0; i < bs; i++) pad[i] = k[i] ^ 0x36;
    ctx_init(&c, algo); ctx_update(&c, pad, bs); ctx_update(&c, msg, mlen); ctx_final(&c, inner);
    for (i = 0; i < bs; i++) pad[i] = k[i] ^ 0x5c;
    ctx_init(&c, algo); ctx_update(&c, pad, bs); ctx_update(&c, inner, hl); ctx_final(&c, out);
    memset(k, 0, sizeof k); memset(pad, 0, sizeof pad);
    return hl;
}

void wa_sha256(const uint8_t *d, size_t n, uint8_t out[32]) { wa_ctx c; ctx_init(&c, WA_ALGO_SHA256); ctx_update(&c, d, n); ctx_final(&c, out); }

int wa_algo_from_name(const char *name) {
    char t[16]; size_t n = 0;
    if (!name) return 0;
    for (; *name && n < 15; name++) { if (*name == '-' || *name == '_' || *name == ' ') continue; t[n++] = (char)toupper((unsigned char)*name); }
    if (*name) return 0;
    t[n] = 0;
    if (!strcmp(t, "SHA1")) return WA_ALGO_SHA1;
    if (!strcmp(t, "SHA256")) return WA_ALGO_SHA256;
    if (!strcmp(t, "SHA512")) return WA_ALGO_SHA512;
    return 0;
}

int wa_b32_decode(const char *s, uint8_t *out, size_t cap, size_t *outlen) {
    uint32_t acc = 0; int bits = 0; size_t n = 0, seen = 0;
    for (; s && *s; s++) {
        int v; unsigned char ch = (unsigned char)*s;
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-' || ch == '=') continue;
        ch = (unsigned char)toupper(ch);
        if (ch >= 'A' && ch <= 'Z') v = ch - 'A'; else if (ch >= '2' && ch <= '7') v = ch - '2' + 26; else return -1;
        seen++; acc = (acc << 5) | (uint32_t)v; bits += 5;
        if (bits >= 8) { bits -= 8; if (n >= cap) return -1; out[n++] = (uint8_t)(acc >> bits); acc &= (1U << bits) - 1; }
    }
    if (outlen) *outlen = n;
    return seen == 0 ? -2 : 0;
}

int wa_totp_counter(const uint8_t *key, size_t klen, int algo, uint64_t counter, int digits, char *out) {
    uint8_t msg[8], mac[64]; size_t hl, o; uint32_t bin, mod = 1; int i;
    if (digits < 6 || digits > 8 || !wa_hash_len(algo)) return WA_ERR_ARG;
    for (i = 7; i >= 0; i--) { msg[i] = (uint8_t)(counter & 0xFF); counter >>= 8; }
    hl = wa_hmac(algo, key, klen, msg, 8, mac);
    o = mac[hl - 1] & 0x0F;
    bin = ((uint32_t)(mac[o] & 0x7F) << 24) | ((uint32_t)mac[o+1] << 16) | ((uint32_t)mac[o+2] << 8) | mac[o+3];
    for (i = 0; i < digits; i++) mod *= 10;
    bin %= mod;
    for (i = digits - 1; i >= 0; i--) { out[i] = (char)('0' + bin % 10); bin /= 10; }
    out[digits] = 0;
    return WA_OK;
}
