// adhoc-crypto on a microcontroller: the calls of BoringSSL that Noise, its records, the chain and the primitives make, over the mbedTLS of
// the SDK of the chip ( ESP-IDF, STM32Cube, the Pico SDK, Zephyr, MCUXpresso: mbedTLS 3 or 4 ). The same adhoc_crypto.c builds on them,
// with no TLS and no Zstd: those stay BoringSSL's. Ed25519 is Monocypher's curve ( src/third_party/monocypher ) over the SHA-512 of mbedTLS.
// No library is loaded: the firmware links this code, and the runtimes take the plain C calls of adhoc_crypto.h directly.
//
// Nothing is allocated: a context of AEAD holds its key, ChaCha20-Poly1305 is set up on the stack per record. mbedTLS keeps ChaCha20,
// Poly1305 and SHA-256 behind its private headers since version 4 ( the same functions as in 3 ); X25519 and random go through PSA.
#ifndef ADHOC_CRYPTO_MBEDTLS_H
#define ADHOC_CRYPTO_MBEDTLS_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// mbedTLS 4 declares its own ciphers only on asking, before any of its headers: ESP-IDF's port of it asks the same way. mbedTLS 3 has
// them in the open.
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include <psa/crypto.h>
#if __has_include(<mbedtls/private/chachapoly.h>)
#include <mbedtls/private/chacha20.h>
#include <mbedtls/private/chachapoly.h>
#include <mbedtls/private/poly1305.h>
#include <mbedtls/private/sha256.h>
#else
#include <mbedtls/chacha20.h>
#include <mbedtls/chachapoly.h>
#include <mbedtls/poly1305.h>
#include <mbedtls/sha256.h>
#endif
#include <mbedtls/platform_util.h>
#if __has_include(<mbedtls/private/sha512.h>)
#include <mbedtls/private/sha512.h>
#else
#include <mbedtls/sha512.h>
#endif

#include "adhoc_crypto_nojni.h"

#define ADHOC_WIPE(p, n) mbedtls_platform_zeroize((p), (n))

static inline void OPENSSL_cleanse(void *p, size_t n) { mbedtls_platform_zeroize(p, n); }
static inline void ERR_clear_error(void) {}

//#region AEAD: ChaCha20-Poly1305 only, the cipher of Noise; AES-GCM is not offered ( its init fails )
typedef struct
{
    uint8_t key[32];
} EVP_AEAD_CTX;
typedef struct
{
    size_t key_len;
} EVP_AEAD;
static const EVP_AEAD adhoc_chacha20_poly1305 = {32};
static inline const EVP_AEAD *EVP_aead_chacha20_poly1305(void) { return &adhoc_chacha20_poly1305; }
static inline const EVP_AEAD *EVP_aead_aes_128_gcm(void) { return NULL; }
static inline const EVP_AEAD *EVP_aead_aes_256_gcm(void) { return NULL; }
static inline size_t EVP_AEAD_key_length(const EVP_AEAD *aead) { return aead->key_len; }

static inline int EVP_AEAD_CTX_init(EVP_AEAD_CTX *ctx, const EVP_AEAD *aead, const uint8_t *key, size_t key_len, size_t tag_len, void *engine)
{
    (void)engine;
    if (!aead || key_len != 32 || tag_len != 16)
        return 0;
    memcpy(ctx->key, key, 32);
    return 1;
}

static inline void EVP_AEAD_CTX_cleanup(EVP_AEAD_CTX *ctx) { mbedtls_platform_zeroize(ctx->key, sizeof ctx->key); }

static inline int EVP_AEAD_CTX_seal_scatter(const EVP_AEAD_CTX *ctx, uint8_t *out, uint8_t *out_tag, size_t *out_tag_len, size_t max_out_tag_len,
                                            const uint8_t *nonce, size_t nonce_len, const uint8_t *in, size_t in_len, const uint8_t *extra_in,
                                            size_t extra_in_len, const uint8_t *ad, size_t ad_len)
{
    if (max_out_tag_len < 16 || nonce_len != 12 || extra_in_len != 0)
        return 0;
    (void)extra_in;
    mbedtls_chachapoly_context c;
    mbedtls_chachapoly_init(&c);
    const int ok = mbedtls_chachapoly_setkey(&c, ctx->key) == 0 && mbedtls_chachapoly_encrypt_and_tag(&c, in_len, nonce, ad, ad_len, in, out, out_tag) == 0;
    mbedtls_chachapoly_free(&c);
    *out_tag_len = 16;
    return ok;
}

// A forged record: mbedTLS clears what it wrote, as BoringSSL does.
static inline int EVP_AEAD_CTX_open_gather(const EVP_AEAD_CTX *ctx, uint8_t *out, const uint8_t *nonce, size_t nonce_len, const uint8_t *in, size_t in_len,
                                           const uint8_t *in_tag, size_t in_tag_len, const uint8_t *ad, size_t ad_len)
{
    if (nonce_len != 12 || in_tag_len != 16)
        return 0;
    mbedtls_chachapoly_context c;
    mbedtls_chachapoly_init(&c);
    const int ok = mbedtls_chachapoly_setkey(&c, ctx->key) == 0 && mbedtls_chachapoly_auth_decrypt(&c, in_len, nonce, ad, ad_len, in_tag, in, out) == 0;
    mbedtls_chachapoly_free(&c);
    return ok;
}
// The tag at the end of `in`.
static inline int EVP_AEAD_CTX_open(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t *out_len, size_t max_out_len, const uint8_t *nonce, size_t nonce_len,
                                    const uint8_t *in, size_t in_len, const uint8_t *ad, size_t ad_len)
{
    if (in_len < 16 || max_out_len < in_len - 16)
        return 0;
    *out_len = in_len - 16;
    return EVP_AEAD_CTX_open_gather(ctx, out, nonce, nonce_len, in, in_len - 16, in + in_len - 16, 16, ad, ad_len);
}
//#endregion

//#region ChaCha20 and Poly1305 alone
static inline void CRYPTO_chacha_20(uint8_t *out, const uint8_t *in, size_t len, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter)
{
    mbedtls_chacha20_crypt(key, nonce, counter, len, in, out);
}

typedef mbedtls_poly1305_context poly1305_state;
static inline void CRYPTO_poly1305_init(poly1305_state *state, const uint8_t key[32])
{
    mbedtls_poly1305_init(state);
    mbedtls_poly1305_starts(state, key);
}
static inline void CRYPTO_poly1305_update(poly1305_state *state, const uint8_t *in, size_t len) { mbedtls_poly1305_update(state, in, len); }
static inline void CRYPTO_poly1305_finish(poly1305_state *state, uint8_t mac[16])
{
    mbedtls_poly1305_finish(state, mac);
    mbedtls_poly1305_free(state);
}
//#endregion

//#region SHA-256, HMAC, HKDF
typedef mbedtls_sha256_context SHA256_CTX;
static inline int SHA256_Init(SHA256_CTX *c)
{
    mbedtls_sha256_init(c);
    return mbedtls_sha256_starts(c, 0) == 0;
}
static inline int SHA256_Update(SHA256_CTX *c, const void *data, size_t len) { return mbedtls_sha256_update(c, (const unsigned char *)data, len) == 0; }
static inline int SHA256_Final(uint8_t out[32], SHA256_CTX *c)
{
    const int ok = mbedtls_sha256_finish(c, out) == 0;
    mbedtls_sha256_free(c);
    return ok;
}
static inline uint8_t *SHA256(const uint8_t *data, size_t len, uint8_t out[32])
{
    mbedtls_sha256(data, len, out, 0);
    return out;
}

#include "adhoc_crypto_hkdf.h"
//#endregion

//#region Random and X25519, through PSA: psa_crypto_init is called once and is cheap after that
static inline int RAND_bytes(uint8_t *buf, size_t len) { return psa_crypto_init() == PSA_SUCCESS && psa_generate_random(buf, len) == PSA_SUCCESS; }

static inline psa_key_id_t adhoc_x25519_key(const uint8_t secret[32])
{
    if (psa_crypto_init() != PSA_SUCCESS)
        return 0;
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&a, 255);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&a, PSA_ALG_ECDH);
    psa_key_id_t id = 0;
    return psa_import_key(&a, secret, 32, &id) == PSA_SUCCESS ? id : 0;
}

// False on a peer key of low order: the shared secret is all zeros, as BoringSSL refuses it.
static inline int X25519(uint8_t shared[32], const uint8_t secret[32], const uint8_t peer[32])
{
    const psa_key_id_t id = adhoc_x25519_key(secret);
    size_t n = 0;
    const int ok = id && psa_raw_key_agreement(PSA_ALG_ECDH, id, peer, 32, shared, 32, &n) == PSA_SUCCESS && n == 32;
    psa_destroy_key(id);
    uint8_t any = 0;
    for (int i = 0; i < 32; i++)
        any |= shared[i];
    return ok && any;
}

static inline void X25519_public_from_private(uint8_t pub[32], const uint8_t secret[32])
{
    const psa_key_id_t id = adhoc_x25519_key(secret);
    size_t n = 0;
    if (!id || psa_export_public_key(id, pub, 32, &n) != PSA_SUCCESS)
        memset(pub, 0, 32);
    psa_destroy_key(id);
}

static inline void X25519_keypair(uint8_t pub[32], uint8_t secret[32])
{
    RAND_bytes(secret, 32);
    secret[0] &= 248; // clamped: X25519 clamps on use anyway, a stored key is the usual one
    secret[31] &= 127;
    secret[31] |= 64;
    X25519_public_from_private(pub, secret);
}
//#endregion

//#region Ed25519ph: the curve of Monocypher, the digest of mbedTLS ( a hardware one on the chips that have it )
#define ADHOC_SHA512_CTX mbedtls_sha512_context
static inline void adhoc_sha512_init(mbedtls_sha512_context *c)
{
    mbedtls_sha512_init(c);
    mbedtls_sha512_starts(c, 0);
}
static inline void adhoc_sha512_update(mbedtls_sha512_context *c, const uint8_t *data, size_t len) { mbedtls_sha512_update(c, data, len); }
static inline void adhoc_sha512_final(mbedtls_sha512_context *c, uint8_t out[64])
{
    mbedtls_sha512_finish(c, out);
    mbedtls_sha512_free(c);
}
#include "adhoc_crypto_ed25519.h"
//#endregion
#endif
