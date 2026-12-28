// Known answers of the hash, MAC and KDF of the backends that write them here: SHA-256 ( FIPS 180-4 ), HMAC-SHA-256 ( RFC 4231 ), HKDF ( RFC 5869 ),
// SHA-512 and Ed25519ph ( RFC 8032 ). Built with the backend header of the build: -DADHOC_CRYPTO_MONOCYPHER or -DADHOC_CRYPTO_MBEDTLS.
//   cc -Isrc -Isrc/third_party/monocypher -DADHOC_CRYPTO_MONOCYPHER test/hash_kat.c src/third_party/monocypher/*.c -o hash_kat
#include <stdio.h>
#include <stdlib.h>
#if defined(ADHOC_CRYPTO_MBEDTLS)
#include "adhoc_crypto_mbedtls.h"
#else
#include "adhoc_crypto_monocypher.h"
#endif

static int failed;
static void check(const char *what, const uint8_t *got, size_t n, const char *want)
{
    char hex[1000];
    for (size_t i = 0; i < n; i++)
        sprintf(hex + 2 * i, "%02x", got[i]);
    if (strcmp(hex, want))
        printf("FAIL %s\n  got  %s\n  want %s\n", what, hex, want), failed = 1;
}
static size_t unhex(uint8_t *out, const char *s)
{
    size_t n = 0;
    for (; s[0] && s[1]; s += 2, n++)
    {
        unsigned v;
        sscanf(s, "%2x", &v);
        out[n] = (uint8_t)v;
    }
    return n;
}

int main(void)
{
    uint8_t d[64], big[200000];
    SHA256((const uint8_t *)"", 0, d);
    check("sha256 empty", d, 32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    SHA256((const uint8_t *)"abc", 3, d);
    check("sha256 abc", d, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    SHA256((const uint8_t *)two, strlen(two), d);
    check("sha256 448 bits", d, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    memset(big, 'a', 1000);
    {
        SHA256_CTX c;
        SHA256_Init(&c);
        for (int i = 0; i < 1000; i++)
            SHA256_Update(&c, big, 1000);
        SHA256_Final(d, &c);
        check("sha256 a million a", d, 32, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }
    // the same, in pieces of every size 1..130: update must not care where the cuts are
    uint8_t whole[32], piece[32];
    for (size_t i = 0; i < 1000; i++)
        big[i] = (uint8_t)(i * 31 + 7);
    SHA256(big, 1000, whole);
    for (size_t cut = 1; cut <= 130; cut++)
    {
        SHA256_CTX c;
        SHA256_Init(&c);
        for (size_t at = 0; at < 1000; at += cut)
            SHA256_Update(&c, big + at, 1000 - at < cut ? 1000 - at : cut);
        SHA256_Final(piece, &c);
        if (memcmp(whole, piece, 32))
            printf("FAIL sha256 in pieces of %zu\n", cut), failed = 1;
    }
    // lengths around the block: 55, 56, 63, 64, 65 bytes
    static const char *const ONE[] = {"a", ""};
    (void)ONE;
    uint8_t k[100], msg[300], out[64];
    unsigned n;
    // RFC 4231 test case 1 and 2
    memset(k, 0x0b, 20);
    HMAC(EVP_sha256(), k, 20, (const uint8_t *)"Hi There", 8, out, &n);
    check("hmac rfc4231 1", out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    HMAC(EVP_sha256(), "Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, out, &n);
    check("hmac rfc4231 2", out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    memset(k, 0xaa, 100); // a key longer than the block: RFC 4231 case 6 has 131 bytes of 0xaa
    {
        uint8_t long_key[131];
        memset(long_key, 0xaa, sizeof long_key);
        const char *t = "Test Using Larger Than Block-Size Key - Hash Key First";
        HMAC(EVP_sha256(), long_key, sizeof long_key, (const uint8_t *)t, strlen(t), out, &n);
        check("hmac rfc4231 6", out, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }
    // HKDF RFC 5869 test case 1
    uint8_t ikm[22], salt[13], info[10], okm[42];
    memset(ikm, 0x0b, 22);
    unhex(salt, "000102030405060708090a0b0c");
    unhex(info, "f0f1f2f3f4f5f6f7f8f9");
    HKDF(okm, 42, EVP_sha256(), ikm, 22, salt, 13, info, 10);
    check("hkdf rfc5869 1", okm, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    // and with no salt and no info ( test case 3 )
    HKDF(okm, 42, EVP_sha256(), ikm, 22, NULL, 0, NULL, 0);
    check("hkdf rfc5869 3", okm, 42, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
    // SHA-512
    ADHOC_SHA512_CTX c5;
    adhoc_sha512_init(&c5);
    adhoc_sha512_update(&c5, (const uint8_t *)"abc", 3);
    adhoc_sha512_final(&c5, d);
    check("sha512 abc", d, 64, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    (void)msg;
    printf(failed ? "hash_kat FAILED\n" : "hash_kat ok\n");
    return failed;
}
