/* bypass.dll - validates accounts dropped into the "bypass" folder (JSON / .conf / .authwin) */
#include "wa_crypto.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>

WA_API int bp_version(void) { return 300; }

/* Cleans a secret: removes spaces, '-' and '=', upper-cases. out must be >= strlen(in)+1. */
WA_API int bp_normalize_secret(const char *in, char *out, size_t cap) {
    size_t n = 0;
    if (!in || !out || !cap) return -1;
    for (; *in; in++) {
        unsigned char c = (unsigned char)*in;
        if (isspace(c) || c == '-' || c == '=') continue;
        if (n + 1 >= cap) return -1;
        out[n++] = (char)toupper(c);
    }
    out[n] = 0; return 0;
}

static int blank(const char *s) { if (!s) return 1; while (*s) { if (!isspace((unsigned char)*s)) return 0; s++; } return 1; }

static void add(char *err, size_t cap, const char *msg) {
    size_t l = strlen(err);
    if (l + 1 >= cap) return;
    snprintf(err + l, cap - l, "%s%s", l ? "\n" : "", msg);
}

/* Returns WA_OK (0) or the FIRST error code; err receives every problem, one per line.
   Required: issuer, secret. Optional: account. algo "" -> SHA1, digits 0 -> 6, period 0 -> 30. */
WA_API int bp_validate(const char *issuer, const char *account, const char *secret, const char *algo,
                       int digits, int period, char *err, size_t errlen) {
    uint8_t key[WA_MAX_KEY]; size_t kl = 0; int first = WA_OK, r; char msg[200]; (void)account;
    if (!err || !errlen) return WA_ERR_ARG;
    err[0] = 0;
    if (blank(issuer)) { add(err, errlen, "Issuer is required but missing."); first = first ? first : WA_ERR_ISSUER; }
    if (blank(secret)) { add(err, errlen, "Secret Key is required but missing."); first = first ? first : WA_ERR_SECRET_EMPTY; }
    else {
        r = wa_b32_decode(secret, key, sizeof key, &kl);
        if (r) { add(err, errlen, "Secret Key is not valid Base32 (use only A-Z and 2-7)."); first = first ? first : WA_ERR_SECRET_BASE32; }
        else if (kl < 10) { add(err, errlen, "Secret Key is too short (needs at least 16 Base32 characters)."); first = first ? first : WA_ERR_SECRET_SHORT; }
        memset(key, 0, sizeof key);
    }
    if (!blank(algo) && !wa_algo_from_name(algo)) {
        snprintf(msg, sizeof msg, "Algorithm '%.40s' is not supported (use SHA1, SHA256 or SHA512).", algo);
        add(err, errlen, msg); first = first ? first : WA_ERR_ALGO;
    }
    if (digits != 0 && (digits < 6 || digits > 8)) {
        snprintf(msg, sizeof msg, "Digits must be 6, 7 or 8 (got %d).", digits);
        add(err, errlen, msg); first = first ? first : WA_ERR_DIGITS;
    }
    if (period != 0 && (period < WA_MIN_PERIOD || period > WA_MAX_PERIOD)) {
        snprintf(msg, sizeof msg, "Code lifetime must be %d-%d seconds (got %d).", WA_MIN_PERIOD, WA_MAX_PERIOD, period);
        add(err, errlen, msg); first = first ? first : WA_ERR_PERIOD;
    }
    return first;
}
