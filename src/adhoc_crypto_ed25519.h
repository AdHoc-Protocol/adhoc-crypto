// Ed25519ph of RFC 8032 section 5.1 for the builds with no BoringSSL, over the building blocks of Monocypher ( the curve, the scalars mod L ):
// the same calls as the ones adhoc_crypto.c makes of BoringSSL, the same bytes. The backend includes this file after Monocypher and gives
// it the digest: ADHOC_SHA512_CTX, adhoc_sha512_init( ctx ), adhoc_sha512_update( ctx, data, len ), adhoc_sha512_final( ctx, out[64] ), and
// ADHOC_WIPE( pointer, size ) and RAND_bytes.
//
// Unlike BoringSSL, Monocypher checks the equation of a signature multiplied by 8 ( RFC 8032 allows both ) and accepts a point that is not in
// its shortest form: a signature made of the small-order parts of the points can pass here and fail there. S >= L is refused by both.
#ifndef ADHOC_CRYPTO_ED25519_H
#define ADHOC_CRYPTO_ED25519_H
#include "monocypher.h"

#define ADHOC_HAVE_ED25519 1

typedef struct
{
    ADHOC_SHA512_CTX hash;
} adhoc_ed_hash;

// dom2( 1, context ): the prefix of Ed25519ph and Ed25519ctx in every hash of the signature.
static inline void adhoc_ed_dom2(adhoc_ed_hash *h, const uint8_t *context, size_t context_len)
{
    static const uint8_t DOM[32] = {'S', 'i', 'g', 'E', 'd', '2', '5', '5', '1', '9', ' ', 'n', 'o', ' ', 'E', 'd', '2', '5', '5', '1', '9', ' ', 'c', 'o', 'l', 'l', 'i', 's', 'i', 'o', 'n', 's'};
    const uint8_t flags[2] = {1, (uint8_t)context_len};
    adhoc_sha512_init(&h->hash);
    adhoc_sha512_update(&h->hash, DOM, sizeof DOM);
    adhoc_sha512_update(&h->hash, flags, 2);
    if (context_len)
        adhoc_sha512_update(&h->hash, context, context_len);
}

// The secret scalar and the prefix of a seed.
static inline void adhoc_ed_expand(uint8_t scalar[32], uint8_t prefix[32], const uint8_t seed[32])
{
    ADHOC_SHA512_CTX c;
    uint8_t h[64];
    adhoc_sha512_init(&c);
    adhoc_sha512_update(&c, seed, 32);
    adhoc_sha512_final(&c, h);
    crypto_eddsa_trim_scalar(scalar, h);
    memcpy(prefix, h + 32, 32);
    ADHOC_WIPE(h, sizeof h);
}

static inline void ED25519_keypair_from_seed(uint8_t pub[32], uint8_t secret[64], const uint8_t seed[32])
{
    uint8_t a[32], prefix[32];
    adhoc_ed_expand(a, prefix, seed);
    crypto_eddsa_scalarbase(pub, a);
    memcpy(secret, seed, 32);
    memcpy(secret + 32, pub, 32);
    ADHOC_WIPE(a, sizeof a);
    ADHOC_WIPE(prefix, sizeof prefix);
}

static inline void ED25519_keypair(uint8_t pub[32], uint8_t secret[64])
{
    uint8_t seed[32];
    RAND_bytes(seed, sizeof seed);
    ED25519_keypair_from_seed(pub, secret, seed);
    ADHOC_WIPE(seed, sizeof seed);
}

// digest: the SHA-512 of the message. secret: the seed and the public key. 1 - signed.
static inline int ED25519_sign_prehashed(uint8_t out[64], const uint8_t *context, size_t context_len, const uint8_t digest[64], const uint8_t secret[64])
{
    if (context_len > 255)
        return 0;
    uint8_t a[32], prefix[32], big[64], r[32], R[32], k[32];
    adhoc_ed_hash h;
    adhoc_ed_expand(a, prefix, secret);
    adhoc_ed_dom2(&h, context, context_len); // r = H( dom2 || prefix || PH( M ) )
    adhoc_sha512_update(&h.hash, prefix, 32);
    adhoc_sha512_update(&h.hash, digest, 64);
    adhoc_sha512_final(&h.hash, big);
    crypto_eddsa_reduce(r, big);
    crypto_eddsa_scalarbase(R, r);
    adhoc_ed_dom2(&h, context, context_len); // k = H( dom2 || R || A || PH( M ) )
    adhoc_sha512_update(&h.hash, R, 32);
    adhoc_sha512_update(&h.hash, secret + 32, 32);
    adhoc_sha512_update(&h.hash, digest, 64);
    adhoc_sha512_final(&h.hash, big);
    crypto_eddsa_reduce(k, big);
    memcpy(out, R, 32);
    crypto_eddsa_mul_add(out + 32, k, a, r); // S = ( r + k * a ) mod L
    ADHOC_WIPE(a, sizeof a);
    ADHOC_WIPE(prefix, sizeof prefix);
    ADHOC_WIPE(r, sizeof r);
    ADHOC_WIPE(big, sizeof big);
    return 1;
}

static inline int ED25519_verify_prehashed(const uint8_t *context, size_t context_len, const uint8_t digest[64], const uint8_t signature[64], const uint8_t pub[32])
{
    if (context_len > 255)
        return 0;
    uint8_t big[64], k[32];
    adhoc_ed_hash h;
    adhoc_ed_dom2(&h, context, context_len);
    adhoc_sha512_update(&h.hash, signature, 32);
    adhoc_sha512_update(&h.hash, pub, 32);
    adhoc_sha512_update(&h.hash, digest, 64);
    adhoc_sha512_final(&h.hash, big);
    crypto_eddsa_reduce(k, big);
    return crypto_eddsa_check_equation(signature, pub, k) == 0;
}

// The digest of the message, for the callers that hold the message.
static inline void SHA512(const uint8_t *data, size_t len, uint8_t out[64])
{
    ADHOC_SHA512_CTX c;
    adhoc_sha512_init(&c);
    if (len)
        adhoc_sha512_update(&c, data, len);
    adhoc_sha512_final(&c, out);
}
#endif
