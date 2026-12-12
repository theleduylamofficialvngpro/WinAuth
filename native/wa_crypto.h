/* wa_crypto.h - tiny portable SHA-1/256/512, HMAC, Base32 and TOTP (RFC 4226 / 6238). */
#ifndef WA_CRYPTO_H
#define WA_CRYPTO_H
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WA_API __declspec(dllexport)
#else
#define WA_API __attribute__((visibility("default")))
#endif

enum { WA_ALGO_NONE = 0, WA_ALGO_SHA1 = 1, WA_ALGO_SHA256 = 2, WA_ALGO_SHA512 = 3 };
enum {
    WA_OK = 0, WA_ERR_ISSUER = 1, WA_ERR_SECRET_EMPTY = 2, WA_ERR_SECRET_BASE32 = 3,
    WA_ERR_ALGO = 4, WA_ERR_DIGITS = 5, WA_ERR_PERIOD = 6, WA_ERR_ARG = 7, WA_ERR_SECRET_SHORT = 8
};
#define WA_MAX_PERIOD 60
#define WA_MIN_PERIOD 5
#define WA_MAX_KEY 256

int    wa_algo_from_name(const char *name);            /* "SHA1"/"sha-256"/... -> WA_ALGO_* or 0 */
size_t wa_hash_len(int algo);
size_t wa_hmac(int algo, const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t *out);
void   wa_sha256(const uint8_t *d, size_t n, uint8_t out[32]);
/* Base32: returns 0 ok, -1 invalid character, -2 empty. Spaces, '-' and '=' are ignored. */
int    wa_b32_decode(const char *s, uint8_t *out, size_t cap, size_t *outlen);
int    wa_totp_counter(const uint8_t *key, size_t klen, int algo, uint64_t counter, int digits, char *out);

#endif
