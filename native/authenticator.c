/* Authenticator.dll - TOTP generation / verification */
#include "wa_crypto.h"
#include <string.h>
#include <math.h>

WA_API int wa_version(void) { return 300; }

WA_API int wa_b32_valid(const char *secret) {
    uint8_t k[WA_MAX_KEY]; size_t n;
    return wa_b32_decode(secret, k, sizeof k, &n);   /* 0 ok, -1 invalid, -2 empty */
}

static int code_at(const char *secret, int period, int digits, const char *algo, double t, char *out) {
    uint8_t k[WA_MAX_KEY]; size_t kl; int a, r;
    if (!secret || !out || period < WA_MIN_PERIOD || period > WA_MAX_PERIOD) return WA_ERR_ARG;
    a = wa_algo_from_name(algo ? algo : "SHA1"); if (!a) return WA_ERR_ALGO;
    r = wa_b32_decode(secret, k, sizeof k, &kl);
    if (r == -2) return WA_ERR_SECRET_EMPTY;
    if (r) return WA_ERR_SECRET_BASE32;
    r = wa_totp_counter(k, kl, a, (uint64_t)floor(t / period), digits, out);
    memset(k, 0, sizeof k);
    return r;
}

/* out must hold digits+1 bytes. Returns 0 or a WA_ERR_* code. */
WA_API int wa_totp(const char *secret, int period, int digits, const char *algo, double unix_time, char *out, size_t outlen) {
    if (outlen < (size_t)digits + 1) return WA_ERR_ARG;
    return code_at(secret, period, digits, algo, unix_time, out);
}

/* Returns the matched time-step counter (>=0) or -1 when the code is wrong (window = +/- steps). */
WA_API long long wa_verify(const char *secret, const char *code, int period, int digits, const char *algo, int window, double unix_time) {
    char want[16]; int i; size_t n = 0; char clean[16];
    if (!code) return -1;
    for (; *code && n < 15; code++) if (*code != ' ') clean[n++] = *code;
    clean[n] = 0;
    if (n != (size_t)digits) return -1;
    for (i = -window; i <= window; i++) {
        double t = unix_time + (double)i * period; unsigned diff = 0; size_t j;
        if (code_at(secret, period, digits, algo, t, want)) return -1;
        for (j = 0; j < n; j++) diff |= (unsigned)(want[j] ^ clean[j]);     /* constant time */
        if (!diff) return (long long)floor(t / period);
    }
    return -1;
}
