/* Security.dll - hashing, secure random, secure wipe, integrity helpers */
#include "wa_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <stdlib.h>
#endif

WA_API int sec_version(void) { return 300; }

WA_API void sec_zero(void *p, size_t n) { volatile uint8_t *v = (volatile uint8_t *)p; while (n--) *v++ = 0; }

WA_API int sec_ct_equal(const void *a, const void *b, size_t n) {
    const uint8_t *x = a, *y = b; uint8_t d = 0; size_t i;
    for (i = 0; i < n; i++) d |= x[i] ^ y[i];
    return d == 0;
}

WA_API int sec_random(uint8_t *buf, size_t n) {
#ifdef _WIN32
    return BCryptGenRandom(NULL, buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#else
    FILE *f = fopen("/dev/urandom", "rb"); size_t r; if (!f) return -1;
    r = fread(buf, 1, n, f); fclose(f); return r == n ? 0 : -1;
#endif
}

static void hex(const uint8_t *d, size_t n, char *out) {
    static const char H[] = "0123456789abcdef"; size_t i;
    for (i = 0; i < n; i++) { out[2*i] = H[d[i] >> 4]; out[2*i+1] = H[d[i] & 15]; }
    out[2*n] = 0;
}

/* out must hold 65 bytes */
WA_API int sec_sha256_hex(const uint8_t *data, size_t n, char *out) {
    uint8_t h[32]; if (!out) return -1; wa_sha256(data, n, h); hex(h, 32, out); return 0;
}

/* SHA-256 of a file (path is UTF-8). Streams the file, so it handles large files. out must hold 65 bytes. */
WA_API int sec_sha256_file(const char *path, char *out) {
    FILE *f; uint8_t *buf, *all = NULL; size_t n, len = 0, cap = 0; uint8_t h[32];
#ifdef _WIN32
    wchar_t wp[1024];
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wp, 1024)) return -1;
    f = _wfopen(wp, L"rb");
#else
    f = fopen(path, "rb");
#endif
    if (!f || !out) return -1;
    buf = (uint8_t *)malloc(65536); if (!buf) { fclose(f); return -1; }
    while ((n = fread(buf, 1, 65536, f)) > 0) {
        if (len + n > cap) { size_t nc = cap ? cap * 2 : 131072; uint8_t *t; while (nc < len + n) nc *= 2; t = (uint8_t *)realloc(all, nc); if (!t) { free(all); free(buf); fclose(f); return -1; } all = t; cap = nc; }
        memcpy(all + len, buf, n); len += n;
    }
    fclose(f); free(buf);
    wa_sha256(all ? all : (const uint8_t *)"", len, h); free(all);
    hex(h, 32, out);
    return 0;
}
