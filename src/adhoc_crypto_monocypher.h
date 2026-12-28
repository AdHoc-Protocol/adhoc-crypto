// adhoc-crypto on a microcontroller, with nothing but this directory: the calls of BoringSSL that Noise, its records, the chain, the pairs
// and the signatures make, over Monocypher ( src/third_party/monocypher: X25519, ChaCha20, Poly1305, Ed25519 and SHA-512 ) and a SHA-256 of
// a hundred lines written here. No SDK of a chip, no PSA, no global state; every secret stays on the stack and is wiped. ( adhoc_crypto.c itself
// takes malloc and free for the buffer of a Noise message and of a batch of records. )
// Choose it with -DADHOC_CRYPTO_MONOCYPHER. The same adhoc_crypto.c builds on it with no TLS and no Zstd ( those stay BoringSSL's ).
//
// The platform gives one function: int adhoc_crypto_random( uint8_t *buf, size_t len ) - the bytes of its hardware generator, 1 when it
// filled them all. Without it a key pair cannot be made, and the linker says so. A host build links src/adhoc_crypto_random_host.c.
// Constant-time: Monocypher's ChaCha20, Poly1305, X25519 and the scalar of Ed25519 have no branch and no table index on a secret.
// The SHA-256 here handles only public data and Noise keys; as the rest of the world's, it has no secret-dependent branch either.
#ifndef ADHOC_CRYPTO_MONOCYPHER_H
#define ADHOC_CRYPTO_MONOCYPHER_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "adhoc_crypto_nojni.h"
#include "monocypher-ed25519.h"
#include "monocypher.h"

#define ADHOC_WIPE(p, n) crypto_wipe((p), (n))
static inline void OPENSSL_cleanse(void *p, size_t n) { crypto_wipe(p, n); }
static inline void ERR_clear_error(void) {}

extern int adhoc_crypto_random(uint8_t *buf, size_t len);
static inline int RAND_bytes(uint8_t *buf, size_t len) { return adhoc_crypto_random(buf, len); }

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

static inline void EVP_AEAD_CTX_cleanup(EVP_AEAD_CTX *ctx) { crypto_wipe(ctx->key, sizeof ctx->key); }

static inline int EVP_AEAD_CTX_seal_scatter(const EVP_AEAD_CTX *ctx, uint8_t *out, uint8_t *out_tag, size_t *out_tag_len, size_t max_out_tag_len,
                                            const uint8_t *nonce, size_t nonce_len, const uint8_t *in, size_t in_len, const uint8_t *extra_in,
                                            size_t extra_in_len, const uint8_t *ad, size_t ad_len)
{
    if (max_out_tag_len < 16 || nonce_len != 12 || extra_in_len != 0)
        return 0;
    (void)extra_in;
    crypto_aead_ctx c;
    crypto_aead_init_ietf(&c, ctx->key, nonce);
    crypto_aead_write(&c, out, out_tag, ad, ad_len, in, in_len); // the text may be the place it comes from
    crypto_wipe(&c, sizeof c);
    *out_tag_len = 16;
    return 1;
}

// A forged record: the text is cleared, as BoringSSL does - nothing of it can be taken for data.
static inline int EVP_AEAD_CTX_open_gather(const EVP_AEAD_CTX *ctx, uint8_t *out, const uint8_t *nonce, size_t nonce_len, const uint8_t *in, size_t in_len,
                                           const uint8_t *in_tag, size_t in_tag_len, const uint8_t *ad, size_t ad_len)
{
    if (nonce_len != 12 || in_tag_len != 16)
        return 0;
    crypto_aead_ctx c;
    crypto_aead_init_ietf(&c, ctx->key, nonce);
    const int bad = crypto_aead_read(&c, out, in_tag, ad, ad_len, in, in_len);
    crypto_wipe(&c, sizeof c);
    if (bad)
    {
        if (in_len)
            memset(out, 0, in_len);
        return 0;
    }
    return 1;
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
    crypto_chacha20_ietf(out, in, len, key, nonce, counter);
}

typedef crypto_poly1305_ctx poly1305_state;
static inline void CRYPTO_poly1305_init(poly1305_state *state, const uint8_t key[32]) { crypto_poly1305_init(state, key); }
static inline void CRYPTO_poly1305_update(poly1305_state *state, const uint8_t *in, size_t len) { crypto_poly1305_update(state, in, len); }
static inline void CRYPTO_poly1305_finish(poly1305_state *state, uint8_t mac[16])
{
    crypto_poly1305_final(state, mac);
    crypto_wipe(state, sizeof *state);
}
//#endregion

//#region SHA-256, HMAC, HKDF. SHA-256 of FIPS 180-4. A chip with a hardware one names a header with -DADHOC_SHA256_EXTERNAL=\"its.h\": it defines
// SHA256_CTX, SHA256_Init, SHA256_Update, SHA256_Final and SHA256 as below, and nothing here is built
#if defined(ADHOC_SHA256_EXTERNAL)
#include ADHOC_SHA256_EXTERNAL
#else
typedef struct
{
    uint32_t h[8];
    uint64_t bytes;
    uint8_t block[64];
} SHA256_CTX;

static inline uint32_t adhoc_ror32(uint32_t x, int n) { return x >> n | x << (32 - n); }

static inline void adhoc_sha256_compress(uint32_t h[8], const uint8_t in[64])
{
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74,
        0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d,
        0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e,
        0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    uint32_t w[64], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)in[4 * i] << 24 | (uint32_t)in[4 * i + 1] << 16 | (uint32_t)in[4 * i + 2] << 8 | in[4 * i + 3];
    for (int i = 16; i < 64; i++)
    {
        const uint32_t s0 = adhoc_ror32(w[i - 15], 7) ^ adhoc_ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = adhoc_ror32(w[i - 2], 17) ^ adhoc_ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    for (int i = 0; i < 64; i++)
    {
        const uint32_t t1 = hh + (adhoc_ror32(e, 6) ^ adhoc_ror32(e, 11) ^ adhoc_ror32(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        const uint32_t t2 = (adhoc_ror32(a, 2) ^ adhoc_ror32(a, 13) ^ adhoc_ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += hh;
    crypto_wipe(w, sizeof w);
}

static inline int SHA256_Init(SHA256_CTX *c)
{
    static const uint32_t H0[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, H0, sizeof H0);
    c->bytes = 0;
    return 1;
}

static inline int SHA256_Update(SHA256_CTX *c, const void *data, size_t len)
{
    if (len == 0)
        return 1;
    const uint8_t *p = (const uint8_t *)data;
    size_t used = (size_t)(c->bytes & 63);
    c->bytes += len;
    if (used != 0)
    {
        const size_t room = 64 - used, n = len < room ? len : room;
        memcpy(c->block + used, p, n);
        p += n, len -= n;
        if (used + n < 64)
            return 1;
        adhoc_sha256_compress(c->h, c->block);
    }
    for (; len >= 64; p += 64, len -= 64)
        adhoc_sha256_compress(c->h, p);
    if (len)
        memcpy(c->block, p, len);
    return 1;
}

static inline int SHA256_Final(uint8_t out[32], SHA256_CTX *c)
{
    const uint64_t bits = c->bytes << 3;
    size_t used = (size_t)(c->bytes & 63);
    c->block[used++] = 0x80;
    if (used > 56)
    {
        memset(c->block + used, 0, 64 - used);
        adhoc_sha256_compress(c->h, c->block);
        used = 0;
    }
    memset(c->block + used, 0, 56 - used);
    for (int i = 0; i < 8; i++)
        c->block[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    adhoc_sha256_compress(c->h, c->block);
    for (int i = 0; i < 8; i++)
        out[4 * i] = (uint8_t)(c->h[i] >> 24), out[4 * i + 1] = (uint8_t)(c->h[i] >> 16), out[4 * i + 2] = (uint8_t)(c->h[i] >> 8), out[4 * i + 3] = (uint8_t)c->h[i];
    crypto_wipe(c, sizeof *c);
    return 1;
}

static inline uint8_t *SHA256(const uint8_t *data, size_t len, uint8_t out[32])
{
    SHA256_CTX c;
    SHA256_Init(&c);
    SHA256_Update(&c, data, len);
    SHA256_Final(out, &c);
    return out;
}
#endif
#include "adhoc_crypto_hkdf.h"
//#endregion

//#region SHA-512 for Ed25519: Monocypher's own
#define ADHOC_SHA512_CTX crypto_sha512_ctx
static inline void adhoc_sha512_init(crypto_sha512_ctx *c) { crypto_sha512_init(c); }
static inline void adhoc_sha512_update(crypto_sha512_ctx *c, const uint8_t *data, size_t len) { crypto_sha512_update(c, data, len); }
static inline void adhoc_sha512_final(crypto_sha512_ctx *c, uint8_t out[64]) { crypto_sha512_final(c, out); }
//#endregion

//#region X25519 of RFC 7748 and Ed25519ph
// False on a peer key of low order: the shared secret is all zeros, as BoringSSL refuses it.
static inline int X25519(uint8_t shared[32], const uint8_t secret[32], const uint8_t peer[32])
{
    crypto_x25519(shared, secret, peer);
    uint8_t any = 0;
    for (int i = 0; i < 32; i++)
        any |= shared[i];
    return any != 0;
}

static inline void X25519_public_from_private(uint8_t pub[32], const uint8_t secret[32]) { crypto_x25519_public_key(pub, secret); }

static inline void X25519_keypair(uint8_t pub[32], uint8_t secret[32])
{
    RAND_bytes(secret, 32);
    secret[0] &= 248; // clamped: X25519 clamps on use anyway, a stored key is the usual one
    secret[31] &= 127;
    secret[31] |= 64;
    crypto_x25519_public_key(pub, secret);
}

#include "adhoc_crypto_ed25519.h"
//#endregion
#endif
