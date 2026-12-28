// HMAC-SHA-256 and HKDF over it: the only MAC and the only KDF Noise and the key of a pair use. Written over SHA256_CTX of a backend, which
// includes this file after its SHA-256 and defines ADHOC_WIPE( pointer, size ).
#ifndef ADHOC_CRYPTO_HKDF_H
#define ADHOC_CRYPTO_HKDF_H

#define SHA256_DIGEST_LENGTH 32
#define EVP_MAX_MD_SIZE 64
typedef struct
{
    int sha256;
} EVP_MD;
static const EVP_MD adhoc_sha256 = {1};
static inline const EVP_MD *EVP_sha256(void) { return &adhoc_sha256; }

// HMAC-SHA-256 of RFC 2104.
static inline uint8_t *HMAC(const EVP_MD *md, const void *key, size_t key_len, const uint8_t *data, size_t len, uint8_t *out, unsigned *out_len)
{
    (void)md;
    uint8_t k[64] = {0}, pad[64], inner[32];
    if (key_len > 64)
        SHA256((const uint8_t *)key, key_len, k);
    else if (key_len)
        memcpy(k, key, key_len);
    SHA256_CTX c;
    for (int i = 0; i < 64; i++)
        pad[i] = (uint8_t)(k[i] ^ 0x36);
    SHA256_Init(&c);
    SHA256_Update(&c, pad, 64);
    SHA256_Update(&c, data, len);
    SHA256_Final(inner, &c);
    for (int i = 0; i < 64; i++)
        pad[i] = (uint8_t)(k[i] ^ 0x5c);
    SHA256_Init(&c);
    SHA256_Update(&c, pad, 64);
    SHA256_Update(&c, inner, 32);
    SHA256_Final(out, &c);
    ADHOC_WIPE(k, sizeof k);
    ADHOC_WIPE(pad, sizeof pad);
    ADHOC_WIPE(inner, sizeof inner);
    if (out_len)
        *out_len = 32;
    return out;
}

// HKDF of RFC 5869 over HMAC-SHA-256.
static inline int HKDF(uint8_t *out, size_t out_len, const EVP_MD *md, const uint8_t *secret, size_t secret_len, const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len)
{
    if (out_len > 255 * 32 || info_len > 512)
        return 0;
    uint8_t prk[32], t[32 + 512 + 1];
    HMAC(md, salt, salt_len, secret, secret_len, prk, NULL);
    size_t done = 0, have = 0;
    for (uint8_t i = 1; done < out_len; i++)
    {
        if (info_len)
            memcpy(t + have, info, info_len); // info may be NULL when empty: memcpy(NULL, 0) is undefined
        t[have + info_len] = i;
        HMAC(md, prk, 32, t, have + info_len + 1, t, NULL);
        have = 32;
        const size_t n = out_len - done < 32 ? out_len - done : 32;
        memcpy(out + done, t, n);
        done += n;
    }
    ADHOC_WIPE(prk, sizeof prk);
    ADHOC_WIPE(t, sizeof t);
    return 1;
}
#endif
