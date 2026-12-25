// Differential and known-answer test of the plain C calls of adhoc-crypto (src/adhoc_crypto.h). Every build of the library - BoringSSL
// (a .so, loaded) or mbedTLS/Monocypher (a static library, linked) - runs the same operations on the same fixed inputs and prints the
// same lines; `diff` of two outputs is the differential test. Lines "FAIL ..." are known-answer failures (RFC 7748, 8439, 8032).
//
//   loaded:  cc test/vectors.c -DVEC_DLOPEN -ldl -o vec_dl && ./vec_dl libadhoc-crypto-0.1.so
//   linked:  cc test/vectors.c -o vec_st libadhoc_crypto_static.a [mbedtls libs] && ./vec_st
//
// Lines starting with "cap " tell what a build can do (AES-GCM, Ed25519, TLS...) and may differ between builds; everything else must not.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(VEC_DLOPEN)
#include <dlfcn.h>
#endif

typedef struct
{
    int32_t (*abi)(void);
    int32_t (*aead_size)(void);
    int32_t (*aead_init)(int32_t, void *, const uint8_t *, int32_t);
    int32_t (*seal)(int64_t, int64_t, int64_t, int32_t, int64_t, int32_t);
    int32_t (*open)(int64_t, int64_t, int64_t, int32_t, int64_t, int32_t);
    int32_t (*seal_nonce)(int64_t, const uint8_t *, const uint8_t *, int32_t, uint8_t *, int32_t);
    int32_t (*open_nonce)(int64_t, const uint8_t *, const uint8_t *, int32_t, uint8_t *, int32_t);
    int64_t (*seal_records)(int64_t, int64_t, int64_t, int32_t);
    int64_t (*open_records)(int64_t, int64_t, int64_t, int32_t, int32_t);
    int32_t (*stream_size)(void);
    void (*stream_xor)(int64_t, int64_t, int32_t);
    int32_t (*x25519)(uint8_t *, const uint8_t *, const uint8_t *);
    void (*x25519_public)(uint8_t *, const uint8_t *);
    void (*x25519_keypair)(uint8_t *, uint8_t *);
    int32_t (*noise_size)(void);
    int32_t (*noise_tx)(void);
    int32_t (*noise_rx)(void);
    void (*noise_init)(int64_t, int32_t, int32_t, const uint8_t *, int32_t, const uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *);
    int32_t (*noise_write)(int64_t, uint8_t *, int32_t, const uint8_t *, int32_t);
    int32_t (*noise_read)(int64_t, const uint8_t *, int32_t, uint8_t *, int32_t);
    void (*ed25519_keypair)(uint8_t *, uint8_t *, const uint8_t *);
    int32_t (*ed25519_sign)(uint8_t *, const uint8_t *, const uint8_t *, int64_t);
    int32_t (*ed25519_verify)(const uint8_t *, const uint8_t *, const uint8_t *, int64_t);
    int32_t (*pair_key)(uint8_t *, uint8_t *, int32_t *, const uint8_t *, const uint8_t *, const uint8_t *, int32_t);
    int32_t (*pack_seal)(int64_t, int64_t, int64_t, int64_t, int32_t, int32_t);
    int32_t (*pack_open)(int64_t, int64_t, int64_t, int64_t, int32_t, int32_t);
    int32_t (*chain_size)(void);
    int32_t (*chain_tx)(int64_t);
    int64_t (*chain_rx)(int64_t, uint8_t *, int32_t, int32_t);
    int32_t (*stages_size)(void);
    int64_t (*tls_context)(void);
} Api;

#if !defined(VEC_DLOPEN)
#define DECL(ret, name, args) extern ret adhoc_##name args;
DECL(int32_t, abi, (void))
DECL(int32_t, aead_size, (void))
DECL(int32_t, aead_init, (int32_t, void *, const uint8_t *, int32_t))
DECL(int32_t, seal, (int64_t, int64_t, int64_t, int32_t, int64_t, int32_t))
DECL(int32_t, open, (int64_t, int64_t, int64_t, int32_t, int64_t, int32_t))
DECL(int32_t, seal_nonce, (int64_t, const uint8_t *, const uint8_t *, int32_t, uint8_t *, int32_t))
DECL(int32_t, open_nonce, (int64_t, const uint8_t *, const uint8_t *, int32_t, uint8_t *, int32_t))
DECL(int64_t, seal_records, (int64_t, int64_t, int64_t, int32_t))
DECL(int64_t, open_records, (int64_t, int64_t, int64_t, int32_t, int32_t))
DECL(int32_t, stream_size, (void))
DECL(void, stream_xor, (int64_t, int64_t, int32_t))
DECL(int32_t, x25519, (uint8_t *, const uint8_t *, const uint8_t *))
DECL(void, x25519_public, (uint8_t *, const uint8_t *))
DECL(void, x25519_keypair, (uint8_t *, uint8_t *))
DECL(int32_t, noise_size, (void))
DECL(int32_t, noise_tx, (void))
DECL(int32_t, noise_rx, (void))
DECL(void, noise_init, (int64_t, int32_t, int32_t, const uint8_t *, int32_t, const uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *))
DECL(int32_t, noise_write, (int64_t, uint8_t *, int32_t, const uint8_t *, int32_t))
DECL(int32_t, noise_read, (int64_t, const uint8_t *, int32_t, uint8_t *, int32_t))
DECL(void, ed25519_keypair, (uint8_t *, uint8_t *, const uint8_t *))
DECL(int32_t, ed25519_sign, (uint8_t *, const uint8_t *, const uint8_t *, int64_t))
DECL(int32_t, ed25519_verify, (const uint8_t *, const uint8_t *, const uint8_t *, int64_t))
DECL(int32_t, pair_key, (uint8_t *, uint8_t *, int32_t *, const uint8_t *, const uint8_t *, const uint8_t *, int32_t))
DECL(int32_t, pack_seal, (int64_t, int64_t, int64_t, int64_t, int32_t, int32_t))
DECL(int32_t, pack_open, (int64_t, int64_t, int64_t, int64_t, int32_t, int32_t))
DECL(int32_t, chain_size, (void))
DECL(int32_t, chain_tx, (int64_t))
DECL(int64_t, chain_rx, (int64_t, uint8_t *, int32_t, int32_t))
DECL(int32_t, stages_size, (void))
DECL(int64_t, tls_context, (void))
#endif

static Api A;

static int failed = 0;
#define FAIL(...) (printf("FAIL " __VA_ARGS__), printf("\n"), failed = 1)

static void hex(const char *name, const uint8_t *p, size_t n)
{
    printf("%s ", name);
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static uint64_t fnv(const uint8_t *p, size_t n)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 1099511628211ull;
    return h;
}

// the C library of a microcontroller ( newlib ) has no %llx: a 64-bit result is printed as two halves, the same on every target
#define HI64(v) ((unsigned long)((unsigned long long)(v) >> 32))
#define LO64(v) ((unsigned long)((unsigned long long)(v) & 0xffffffffu))
static void digest(const char *name, const uint8_t *p, size_t n) { { const unsigned long long f = fnv(p, n); printf("%s n=%lu fnv=%08lx%08lx\n", name, (unsigned long)n, (unsigned long)(f >> 32), (unsigned long)(f & 0xffffffffu)); } }

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint8_t rnd(void)
{
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return (uint8_t)((z ^ (z >> 31)) >> 24);
}
static void fill(uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        p[i] = rnd();
}

static int unhex(uint8_t *out, const char *s)
{
    int n = 0;
    for (; s[0] && s[1]; s += 2, n++)
    {
        unsigned v;
        sscanf(s, "%2x", &v);
        out[n] = (uint8_t)v;
    }
    return n;
}

#define P(x) ((int64_t)(intptr_t)(x))

static void check_hex(const char *what, const uint8_t *got, const char *want)
{
    uint8_t w[512];
    const int n = unhex(w, want);
    if (memcmp(got, w, (size_t)n) != 0)
        FAIL("%s", what);
}

// ---- X25519 -------------------------------------------------------------------------------------------------------
static void t_x25519(void)
{
    uint8_t k[32], u[32], out[32];
    unhex(k, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    unhex(u, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    if (!A.x25519(out, k, u))
        FAIL("x25519 rfc7748 5.2 #1 refused");
    check_hex("x25519 rfc7748 5.2 #1", out, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    hex("x25519.v1", out, 32);
    unhex(k, "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    unhex(u, "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    A.x25519(out, k, u);
    check_hex("x25519 rfc7748 5.2 #2", out, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    hex("x25519.v2", out, 32);
    // iterated: k = u = 9, 1 and 1000 times
    uint8_t kk[32] = {9}, uu[32] = {9}, t[32];
    for (int i = 1; i <= 1000; i++)
    {
        A.x25519(t, kk, uu);
        memcpy(uu, kk, 32);
        memcpy(kk, t, 32);
        if (i == 1)
        {
            check_hex("x25519 iter 1", kk, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
            hex("x25519.iter1", kk, 32);
        }
    }
    check_hex("x25519 iter 1000", kk, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    hex("x25519.iter1000", kk, 32);
    // RFC 7748 6.1
    uint8_t as[32], bs[32], ap[32], bp[32], s1[32], s2[32];
    unhex(as, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    unhex(bs, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    A.x25519_public(ap, as);
    A.x25519_public(bp, bs);
    check_hex("x25519 public alice", ap, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    check_hex("x25519 public bob", bp, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    A.x25519(s1, as, bp);
    A.x25519(s2, bs, ap);
    check_hex("x25519 shared", s1, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    if (memcmp(s1, s2, 32))
        FAIL("x25519 dh not symmetric");
    // a secret that is not clamped gives the same public key as its clamped form
    uint8_t raw[32], cl[32], p1[32], p2[32];
    fill(raw, 32);
    memcpy(cl, raw, 32);
    cl[0] &= 248, cl[31] &= 127, cl[31] |= 64;
    A.x25519_public(p1, raw);
    A.x25519_public(p2, cl);
    if (memcmp(p1, p2, 32))
        FAIL("x25519_public of an unclamped secret differs from the clamped one");
    hex("x25519.pub_raw", p1, 32);
    // low-order points: the DH is refused
    static const char *const LOW[] = {
        "0000000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"};
    for (size_t i = 0; i < sizeof LOW / sizeof *LOW; i++)
    {
        uint8_t low[32];
        unhex(low, LOW[i]);
        const int ok = A.x25519(out, as, low);
        printf("x25519.low[%lu] %d\n", (unsigned long)i, ok);
        if (ok)
            FAIL("x25519 accepted the low-order point %lu", (unsigned long)i);
    }
    // a key pair
    uint8_t sec[32], pub[32], chk[32];
    A.x25519_keypair(sec, pub);
    A.x25519_public(chk, sec);
    if (memcmp(pub, chk, 32))
        FAIL("x25519_keypair: public is not the public of secret");
    printf("x25519.keypair clamped=%d\n", (sec[0] & 7) == 0 && (sec[31] & 0x80) == 0 && (sec[31] & 0x40) != 0);
}

// ---- AEAD ChaCha20-Poly1305 -------------------------------------------------------------------------------------------
static void t_aead(void)
{
    const int size = A.aead_size();
    uint8_t *ctx = (uint8_t *)aligned_alloc(16, ((size_t)size + 15) & ~(size_t)15);
    uint8_t key[32], nonce[12], ad[12], text[200], work[256];
    unhex(key, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    unhex(nonce, "070000004041424344454647");
    unhex(ad, "50515253c0c1c2c3c4c5c6c7");
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const size_t n = strlen(pt);
    if (!A.aead_init(0, ctx, key, 32))
        FAIL("aead_init chacha20-poly1305");
    memcpy(work, pt, n);
    if (!A.seal_nonce(P(ctx), nonce, ad, 12, work, (int32_t)n))
        FAIL("seal_nonce");
    check_hex("aead rfc8439 2.8.2 text", work, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116");
    check_hex("aead rfc8439 2.8.2 tag", work + n, "1ae10b594f09e26a7e902ecbd0600691");
    digest("aead.rfc", work, n + 16);
    if (!A.open_nonce(P(ctx), nonce, ad, 12, work, (int32_t)n) || memcmp(work, pt, n))
        FAIL("open_nonce round trip");
    // every length, 0..300, with a nonce and an associated data of the same lengths
    uint64_t acc = 0;
    for (int len = 0; len <= 300; len++)
    {
        uint8_t *buf = (uint8_t *)malloc((size_t)len + 16), *copy = (uint8_t *)malloc((size_t)len + 16);
        uint8_t a[40];
        fill(buf, (size_t)len);
        fill(nonce, 12);
        fill(a, sizeof a);
        const int adl = len % 33;
        if (!A.seal_nonce(P(ctx), nonce, adl ? a : NULL, adl, buf, len))
            FAIL("seal len %d", len);
        acc ^= fnv(buf, (size_t)len + 16) * (uint64_t)(len + 1);
        memcpy(copy, buf, (size_t)len + 16);
        if (!A.open_nonce(P(ctx), nonce, adl ? a : NULL, adl, buf, len))
            FAIL("open len %d", len);
        // forged: a flipped bit in the text, or the tag, or the ad: refused, and the text is not left readable
        for (int where = 0; where < 3; where++)
        {
            memcpy(buf, copy, (size_t)len + 16);
            uint8_t a2[40];
            memcpy(a2, a, sizeof a);
            if (where == 0 && len)
                buf[len / 2] ^= 1;
            else if (where == 1)
                buf[len + 3] ^= 0x80;
            else if (adl)
                a2[0] ^= 1;
            else
                buf[len] ^= 1;
            if (A.open_nonce(P(ctx), nonce, adl ? a2 : NULL, adl, buf, len))
                FAIL("forged accepted len %d where %d", len, where);
            acc ^= fnv(buf, (size_t)len) * 31 + (uint64_t)where;
        }
        free(buf);
        free(copy);
    }
    printf("aead.lengths acc=%016llx\n", (unsigned long long)acc);
    // the nonce of Noise: n little-endian after four zero bytes
    for (int64_t n2 = 0; n2 < 4; n2++)
    {
        memcpy(text, "noise nonce text", 16);
        uint8_t ad2[2] = {16, 0};
        A.seal(P(ctx), n2 * 0x0101010101ll, P(ad2), 2, P(text), 16);
        hex("aead.noise_n", text, 32);
        if (!A.open(P(ctx), n2 * 0x0101010101ll, P(ad2), 2, P(text), 16) || memcmp(text, "noise nonce text", 16))
            FAIL("seal/open of a Noise nonce");
    }
    // other kinds, and a key of the wrong length
    uint8_t wk[32] = {0};
    printf("cap aead_init.aes128gcm %d\n", A.aead_init(1, ctx, wk, 16));
    printf("cap aead_init.aes256gcm %d\n", A.aead_init(2, ctx, wk, 32));
    printf("aead_init.bad_len %d %d\n", A.aead_init(0, ctx, wk, 16), A.aead_init(0, ctx, wk, 31));
    printf("aead_init.bad_kind %d %d\n", A.aead_init(3, ctx, wk, 32), A.aead_init(-1, ctx, wk, 32));
    free(ctx);
}

// ---- the keystream ----------------------------------------------------------------------------------------------------
typedef struct
{
    uint8_t key[32], nonce[12];
    uint32_t counter, pos;
    uint8_t ks[64];
} Stream;

static void t_stream(void)
{
    if ((size_t)A.stream_size() != sizeof(Stream))
        FAIL("stream_size %d != %lu", A.stream_size(), (unsigned long)sizeof(Stream));
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const size_t n = strlen(pt);
    static const size_t CUTS[][9] = {{114, 0}, {1, 113, 0}, {63, 51, 0}, {64, 50, 0}, {65, 49, 0}, {13, 1, 64, 36, 0}, {7, 7, 7, 7, 7, 7, 7, 65, 0}};
    for (size_t c = 0; c < sizeof CUTS / sizeof *CUTS; c++)
    {
        Stream s;
        memset(&s, 0xA5, sizeof s);
        for (int i = 0; i < 32; i++)
            s.key[i] = (uint8_t)i;
        memset(s.nonce, 0, 12);
        s.nonce[7] = 0x4a;
        s.counter = 1;
        s.pos = 64;
        uint8_t buf[200];
        memcpy(buf, pt, n);
        size_t at = 0;
        for (int k = 0; CUTS[c][k] && at < n; k++)
        {
            size_t len = CUTS[c][k] < n - at ? CUTS[c][k] : n - at;
            A.stream_xor(P(&s), P(buf + at), (int32_t)len);
            at += len;
        }
        if (at < n)
            A.stream_xor(P(&s), P(buf + at), (int32_t)(n - at));
        check_hex("chacha20 rfc8439 2.4.2", buf, "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d");
        if (c == 0)
            digest("stream.rfc", buf, n);
        digest("stream.cut", buf, n);
        printf("stream.state c=%lu counter=%u pos=%u\n", (unsigned long)c, s.counter, s.pos);
    }
}

// ---- records of Noise.Stream --------------------------------------------------------------------------------------------
static void t_records(void)
{
    const int size = A.aead_size();
    uint8_t *tx = (uint8_t *)aligned_alloc(16, ((size_t)size + 15) & ~(size_t)15), *rx = (uint8_t *)aligned_alloc(16, ((size_t)size + 15) & ~(size_t)15);
    uint8_t key[32];
    fill(key, 32);
    A.aead_init(0, tx, key, 32);
    A.aead_init(0, rx, key, 32);
    static const int LENS[] = {1, 5, 100, 1, 16384 > 5000 ? 5000 : 0, 2, 17};
    uint8_t buf[20000], plain[20000], copy[20000];
    size_t at = 0;
    for (size_t i = 0; i < sizeof LENS / sizeof *LENS; i++)
    {
        buf[at] = (uint8_t)LENS[i], buf[at + 1] = (uint8_t)(LENS[i] >> 8);
        fill(buf + at + 2, (size_t)LENS[i]);
        at += 2 + (size_t)LENS[i] + 16;
    }
    memcpy(plain, buf, at);
    const int64_t next = A.seal_records(P(tx), 7, P(buf), (int32_t)at);
    printf("records.seal next=%ld bytes=%lu\n", (long)next, (unsigned long)at);
    digest("records.sealed", buf, at);
    memcpy(copy, buf, at);
    int64_t r = A.open_records(P(rx), 7, P(buf), (int32_t)at, 16384);
    printf("records.open all=%08lx%08lx\n", HI64(r), LO64(r));
    if ((size_t)(r >> 32) != at || (r & 0xFFFFFFFF) != (int64_t)(sizeof LENS / sizeof *LENS))
        FAIL("open_records all");
    // the texts are opened where they lie: the lengths and the gaps of the tags stay
    size_t p = 0;
    for (size_t i = 0; i < sizeof LENS / sizeof *LENS; i++)
    {
        if (memcmp(buf + p + 2, plain + p + 2, (size_t)LENS[i]))
            FAIL("record %lu text", (unsigned long)i);
        p += 2 + (size_t)LENS[i] + 16;
    }
    // a cut buffer: whole records only
    memcpy(buf, copy, at);
    r = A.open_records(P(rx), 7, P(buf), (int32_t)(at - 5), 16384);
    printf("records.cut %08lx%08lx\n", HI64(r), LO64(r));
    memcpy(buf, copy, at);
    r = A.open_records(P(rx), 7, P(buf), 1, 16384);
    printf("records.one_byte %08lx%08lx\n", HI64(r), LO64(r));
    // the maximum: a record longer than it is refused
    memcpy(buf, copy, at);
    r = A.open_records(P(rx), 7, P(buf), (int32_t)at, 100);
    printf("records.over_max %08lx%08lx\n", HI64(r), LO64(r));
    // a zero length
    memcpy(buf, copy, at);
    buf[0] = buf[1] = 0;
    r = A.open_records(P(rx), 7, P(buf), (int32_t)at, 16384);
    printf("records.zero_len %08lx%08lx\n", HI64(r), LO64(r));
    // a wrong count
    memcpy(buf, copy, at);
    r = A.open_records(P(rx), 8, P(buf), (int32_t)at, 16384);
    printf("records.wrong_n %08lx%08lx\n", HI64(r), LO64(r));
    // a forged tag in the third
    memcpy(buf, copy, at);
    buf[2 + 1 + 16 + 2 + 5 + 16 + 2 + 100 + 3] ^= 4;
    r = A.open_records(P(rx), 7, P(buf), (int32_t)at, 16384);
    printf("records.forged %08lx%08lx\n", HI64(r), LO64(r));
    free(tx);
    free(rx);
}

// ---- Noise -------------------------------------------------------------------------------------------------------------
static void keys(uint8_t *p, uint8_t first) { for (int i = 0; i < 32; i++) p[i] = (uint8_t)(first + 7 * i); }

static void t_noise_pattern(int pattern, const char *name, int prologue_len, int payload_len)
{
    const int size = A.noise_size();
    uint8_t *I = (uint8_t *)aligned_alloc(16, ((size_t)size + 15) & ~(size_t)15), *R = (uint8_t *)aligned_alloc(16, ((size_t)size + 15) & ~(size_t)15);
    uint8_t is[32], ie[32], rs[32], re[32], ip[32], rp[32];
    keys(is, 1), keys(ie, 2), keys(rs, 3), keys(re, 4);
    A.x25519_public(ip, is);
    A.x25519_public(rp, rs);
    uint8_t *pro = (uint8_t *)malloc((size_t)prologue_len + 1);
    for (int i = 0; i < prologue_len; i++)
        pro[i] = (uint8_t)('a' + i % 23);
    memset(I, 0xEE, (size_t)size), memset(R, 0xEE, (size_t)size);
    // initiator knows the responder's static key in NK, IK, KK; the responder knows the initiator's in KK
    const uint8_t *i_peer = pattern == 2 ? NULL : rp, *r_peer = pattern == 3 ? ip : NULL;
    A.noise_init(P(I), pattern, 1, pro, prologue_len, pattern == 0 ? NULL : is, pattern == 0 ? NULL : (pattern == 1 ? NULL : ip), i_peer, ie);
    A.noise_init(P(R), pattern, 0, pro, prologue_len, rs, pattern == 2 ? NULL : rp, r_peer, re);
    const int count = pattern == 2 ? 3 : 2;
    uint8_t text[600], msg[1400], got[1400];
    for (int k = 0; k < count; k++)
    {
        uint8_t *w = (k & 1) ? R : I, *d = (k & 1) ? I : R;
        const int len = payload_len >= 0 ? payload_len : k * 5;
        for (int i = 0; i < len; i++)
            text[i] = (uint8_t)(0x40 + k + i);
        // out of turn: refused
        if (A.noise_write(P(d), msg, sizeof msg, text, len) != -1)
            FAIL("%s noise_write out of turn accepted (k=%d)", name, k);
        // too little room: refused, and the state is as it was
        if (!getenv("VEC_SKIP_NOROOM") && A.noise_write(P(w), msg, 3, text, len) != -1) // VEC_SKIP_NOROOM: a build from before the fix of noise_write
            FAIL("%s noise_write with no room accepted (k=%d)", name, k);
        const int n = A.noise_write(P(w), msg, sizeof msg, text, len);
        if (n < 0)
        {
            FAIL("%s noise_write k=%d", name, k);
            break;
        }
        char label[64];
        snprintf(label, sizeof label, "noise.%s.p%d.l%d.m%d", name, prologue_len, payload_len, k);
        hex(label, msg, (size_t)n);
        // the reader out of turn
        if (A.noise_read(P(w), msg, n, got, sizeof got) != -1)
            FAIL("%s noise_read out of turn accepted", name);
        // forged and cut messages are refused where the message is authenticated ( the first of XX is the key alone ); tried on a copy of the reader
        if (!(pattern == 2 && k == 0))
        {
            uint8_t bad[1400], *copy = (uint8_t *)malloc((size_t)size);
            for (int where = 0; where < 3; where++)
            {
                memcpy(copy, d, (size_t)size);
                memcpy(bad, msg, (size_t)n);
                int len2 = n;
                if (where == 0)
                    bad[n - 1] ^= 1;
                else if (where == 1)
                    bad[0] ^= 0x40;
                else
                    len2 = n - 1;
                if (A.noise_read(P(copy), bad, len2, got, sizeof got) != -1)
                    FAIL("%s message %d damaged (%d) accepted", name, k, where);
            }
            free(copy);
        }
        // too little room for the payload
        if (len > 0 && A.noise_read(P(d), msg, n, got, len - 1) != -1)
            FAIL("%s noise_read with no room accepted (k=%d)", name, k);
        const int got_len = A.noise_read(P(d), msg, n, got, sizeof got);
        if (got_len != len || memcmp(got, text, (size_t)len))
            FAIL("%s noise_read k=%d got %d want %d", name, k, got_len, len);
    }
    // the state after the handshake: done flag 76, peer 80, pack key 32, pack iv 64; the first fields where Java reads them
    int32_t done_i, done_r;
    memcpy(&done_i, I + 76, 4), memcpy(&done_r, R + 76, 4);
    printf("noise.%s.done %d %d\n", name, done_i, done_r);
    hex("noise.pack_key.i", I + 32, 32);
    hex("noise.pack_key.r", R + 32, 32);
    hex("noise.pack_iv.i", I + 64, 12);
    if (memcmp(I + 32, R + 32, 44))
        FAIL("%s the keys of the packs differ", name);
    if (pattern != 0)
        hex("noise.peer.r", R + 80, 32);
    if (pattern != 3 || 1)
        hex("noise.peer.i", I + 80, 32);
    // a record each way
    uint8_t nonce[12] = {0}, ad2[2] = {11, 0}, rec[11 + 16];
    memcpy(rec, "AdHoc lamp!", 11);
    if (!A.seal_nonce(P(I + A.noise_tx()), nonce, ad2, 2, rec, 11))
        FAIL("%s seal after the handshake", name);
    hex("noise.record.i", rec, sizeof rec);
    if (!A.open_nonce(P(R + A.noise_rx()), nonce, ad2, 2, rec, 11) || memcmp(rec, "AdHoc lamp!", 11))
        FAIL("%s open after the handshake", name);
    memcpy(rec, "AdHoc panel", 11);
    A.seal_nonce(P(R + A.noise_tx()), nonce, ad2, 2, rec, 11);
    hex("noise.record.r", rec, sizeof rec);
    if (!A.open_nonce(P(I + A.noise_rx()), nonce, ad2, 2, rec, 11) || memcmp(rec, "AdHoc panel", 11))
        FAIL("%s open back", name);
    // after the handshake no more messages
    if (A.noise_write(P(I), msg, sizeof msg, text, 1) != -1 || A.noise_write(P(R), msg, sizeof msg, text, 1) != -1)
        FAIL("%s noise_write after done accepted", name);
    free(I);
    free(R);
    free(pro);
}

static void t_noise_random(void)
{
    // no fixed ephemeral: the keys come from the random generator; the handshake must still agree
    const int size = A.noise_size();
    for (int pattern = 0; pattern < 4; pattern++)
    {
        uint8_t *I = (uint8_t *)aligned_alloc(16, ((size_t)size + 15) & ~(size_t)15), *R = (uint8_t *)aligned_alloc(16, ((size_t)size + 15) & ~(size_t)15);
        uint8_t is[32], rs[32], ip[32], rp[32], msg[300], got[300];
        A.x25519_keypair(is, ip);
        A.x25519_keypair(rs, rp);
        A.noise_init(P(I), pattern, 1, (const uint8_t *)"x", 1, pattern == 0 ? NULL : is, NULL, pattern == 2 ? NULL : rp, NULL);
        A.noise_init(P(R), pattern, 0, (const uint8_t *)"x", 1, rs, NULL, pattern == 3 ? ip : NULL, NULL);
        int ok = 1;
        for (int k = 0; k < (pattern == 2 ? 3 : 2) && ok; k++)
        {
            uint8_t *w = (k & 1) ? R : I, *d = (k & 1) ? I : R;
            const int n = A.noise_write(P(w), msg, sizeof msg, (const uint8_t *)"payload", 7);
            ok = n > 0 && A.noise_read(P(d), msg, n, got, sizeof got) == 7 && !memcmp(got, "payload", 7);
        }
        uint8_t nonce[12] = {0}, rec[16 + 4];
        memcpy(rec, "ping", 4);
        ok = ok && A.seal_nonce(P(I + A.noise_tx()), nonce, NULL, 0, rec, 4) && A.open_nonce(P(R + A.noise_rx()), nonce, NULL, 0, rec, 4) && !memcmp(rec, "ping", 4);
        printf("noise.random.%d %d\n", pattern, ok);
        if (!ok)
            FAIL("noise with random keys, pattern %d", pattern);
        free(I);
        free(R);
    }
}

// a handshake message that was damaged ahead of the real one spoils nothing
static void t_noise_forged_first(void)
{
    const int size = A.noise_size();
    uint8_t *I = (uint8_t *)calloc(1, (size_t)size), *R = (uint8_t *)calloc(1, (size_t)size);
    uint8_t is[32], ie[32], rs[32], re[32], msg[300], bad[300], got[300];
    keys(is, 11), keys(ie, 12), keys(rs, 13), keys(re, 14);
    A.noise_init(P(I), 2, 1, NULL, 0, is, NULL, NULL, ie);
    A.noise_init(P(R), 2, 0, NULL, 0, rs, NULL, NULL, re);
    int n = A.noise_write(P(I), msg, sizeof msg, (const uint8_t *)"one", 3);
    if (A.noise_read(P(R), msg, n, got, sizeof got) != 3)
        FAIL("xx message 1");
    n = A.noise_write(P(R), msg, sizeof msg, (const uint8_t *)"two", 3);
    for (int at = 0; at < n; at += 7)
    {
        memcpy(bad, msg, (size_t)n);
        bad[at] ^= 1;
        if (A.noise_read(P(I), bad, n, got, sizeof got) != -1 && at >= 32)
            FAIL("xx message 2 damaged at %d accepted", at);
    }
    if (A.noise_read(P(I), msg, n, got, sizeof got) != 3)
        FAIL("xx message 2 after damaged ones");
    n = A.noise_write(P(I), msg, sizeof msg, (const uint8_t *)"three", 5);
    if (A.noise_read(P(R), msg, n, got, sizeof got) != 5)
        FAIL("xx message 3");
    printf("noise.forged_first ok\n");
    free(I);
    free(R);
}

// ---- pair key and Ed25519 ------------------------------------------------------------------------------------------------
static void t_pair(void)
{
    uint8_t a[32], b[32], ap[32], bp[32], k1[32], k2[32], v1[12], v2[12];
    int32_t id1 = 0, id2 = 0;
    keys(a, 21), keys(b, 22);
    A.x25519_public(ap, a), A.x25519_public(bp, b);
    static const char *const LABELS[] = {"", "envelope", "AdHoc packs", "a label that is a bit longer than the usual ones, with symbols: ✓ ✓ ✓"};
    for (size_t i = 0; i < sizeof LABELS / sizeof *LABELS; i++)
    {
        const int len = (int)strlen(LABELS[i]);
        const int r1 = A.pair_key(k1, v1, &id1, a, bp, (const uint8_t *)LABELS[i], len);
        const int r2 = A.pair_key(k2, v2, &id2, b, ap, (const uint8_t *)LABELS[i], len);
        if (!r1 || !r2 || memcmp(k1, k2, 32) || memcmp(v1, v2, 12) || id1 != id2 || id1 == 0)
            FAIL("pair_key label %lu", (unsigned long)i);
        char name[40];
        snprintf(name, sizeof name, "pair.key.%lu", (unsigned long)i);
        hex(name, k1, 32);
        hex("pair.iv", v1, 12);
        printf("pair.id %d\n", id1);
    }
    uint8_t lab[300] = {0};
    printf("pair.label255 %d\n", A.pair_key(k1, v1, &id1, a, bp, lab, 255));
    printf("pair.label256 %d\n", A.pair_key(k1, v1, &id1, a, bp, lab, 256));
    uint8_t zero[32] = {0};
    printf("pair.low_order %d\n", A.pair_key(k1, v1, &id1, a, zero, lab, 1));
}

static void t_ed25519(void)
{
    uint8_t seed[32], secret[64], pub[32], sig[64];
    unhex(seed, "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
    memset(secret, 0, 64), memset(pub, 0, 32);
    A.ed25519_keypair(secret, pub, seed);
    int cap = memcmp(pub, seed, 32) != 0 && (pub[0] | pub[1] | pub[2]) != 0;
    printf("cap ed25519 %d\n", cap);
    if (!cap)
        return;
    check_hex("ed25519 rfc8032 public", pub, "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
    hex("ed25519.secret", secret, 64);
    if (!A.ed25519_sign(sig, secret, (const uint8_t *)"abc", 3))
        FAIL("ed25519_sign");
    check_hex("ed25519ph rfc8032 abc", sig, "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406");
    hex("ed25519.sig.abc", sig, 64);
    if (!A.ed25519_verify(sig, pub, (const uint8_t *)"abc", 3))
        FAIL("ed25519_verify");
    for (int len = 0; len <= 300; len += 7)
    {
        uint8_t msg[320];
        fill(msg, 320);
        if (!A.ed25519_sign(sig, secret, msg, len))
            FAIL("ed25519_sign len %d", len);
        char name[40];
        snprintf(name, sizeof name, "ed25519.sig.%d", len);
        hex(name, sig, 64);
        if (!A.ed25519_verify(sig, pub, msg, len))
            FAIL("ed25519_verify len %d", len);
        sig[10] ^= 1;
        if (A.ed25519_verify(sig, pub, msg, len))
            FAIL("ed25519_verify accepted a damaged signature, len %d", len);
        sig[10] ^= 1;
        if (len && (msg[len - 1] ^= 1, A.ed25519_verify(sig, pub, msg, len)))
            FAIL("ed25519_verify accepted a damaged message, len %d", len);
    }
    // a random key pair
    uint8_t s2[64], p2[32];
    A.ed25519_keypair(s2, p2, NULL);
    A.ed25519_sign(sig, s2, (const uint8_t *)"abc", 3);
    if (!A.ed25519_verify(sig, p2, (const uint8_t *)"abc", 3) || A.ed25519_verify(sig, pub, (const uint8_t *)"abc", 3))
        FAIL("ed25519 random key pair");
    // S + L is the same S for the equation: a verifier that does not check S < L accepts a second signature of the same message
    {
        static const uint8_t L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                                      0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};
        uint8_t bad[64];
        A.ed25519_sign(sig, secret, (const uint8_t *)"abc", 3);
        memcpy(bad, sig, 64);
        unsigned carry = 0;
        for (int i = 0; i < 32; i++)
        {
            const unsigned v = (unsigned)bad[32 + i] + L[i] + carry;
            bad[32 + i] = (uint8_t)v;
            carry = v >> 8;
        }
        const int ok = A.ed25519_verify(bad, pub, (const uint8_t *)"abc", 3);
        printf("ed25519.malleable %d\n", ok);
        if (ok)
            FAIL("ed25519_verify accepted S + L");
    }
    // the all-zero signature
    memset(sig, 0, 64);
    printf("ed25519.zero_sig %d\n", A.ed25519_verify(sig, pub, (const uint8_t *)"abc", 3));
}

// ---- a pack on its own: signed by its author ( Ed25519ph ), sealed under the key of a pair ( ChaCha20-Poly1305 ), in place -----------------------
static void t_pack(void)
{
    uint8_t key[32], seed[32], secret[64], pub[32], ctx[1024];
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)(i * 5 + 1), seed[i] = (uint8_t)(i * 3 + 7);
    if (A.aead_size() > (int32_t)sizeof ctx || !A.aead_init(0, ctx, key, 32))
    {
        FAIL("pack: aead_init");
        return;
    }
    A.ed25519_keypair(secret, pub, seed);
    static const size_t LENS[] = {0, 1, 17, 100, 300};
    for (size_t li = 0; li < sizeof LENS / sizeof *LENS; li++)
        for (int mode = 0; mode < 4; mode++)
        {
            const int sealed = mode & 1, signed_ = mode >> 1, len = (int)LENS[li], header = 8;
            uint8_t buf[8 + 300 + 64 + 16], copy[sizeof buf];
            memset(buf, 0, sizeof buf);
            memcpy(buf, "HDR-pack", 8);
            for (int i = 0; i < len; i++)
                buf[8 + i] = (uint8_t)(i * 7 + 3);
            const int64_t n = 0x0102030400ll + len;
            const int expect = header + len + (signed_ ? 64 : 0) + (sealed ? 16 : 0);
            const int r = A.pack_seal(sealed ? P(ctx) : 0, n, signed_ ? P(secret) : 0, P(buf), header, len);
            char name[48];
            snprintf(name, sizeof name, "pack.seal.%lu.%d", (unsigned long)LENS[li], mode);
            printf("%s r=%d\n", name, r);
            if (r != expect)
            {
                FAIL("%s returned %d, expected %d", name, r, expect);
                continue;
            }
            digest(name, buf, (size_t)r);
            memcpy(copy, buf, sizeof buf);
            const int o = A.pack_open(sealed ? P(ctx) : 0, n, signed_ ? P(pub) : 0, P(buf), header, r);
            if (o != len)
                FAIL("%s opened to %d, expected %d", name, o, len);
            for (int i = 0; i < len; i++)
                if (buf[8 + i] != (uint8_t)(i * 7 + 3))
                {
                    FAIL("%s the text differs at %d", name, i);
                    break;
                }
            // a flipped byte of the text or of the signature must not open ( the tag, or the signature, says so )
            if (sealed || signed_)
            {
                for (int at = header; at < r; at += (r - header) / 4 + 1)
                {
                    memcpy(buf, copy, sizeof buf);
                    buf[at] ^= 1;
                    if (A.pack_open(sealed ? P(ctx) : 0, n, signed_ ? P(pub) : 0, P(buf), header, r) >= 0)
                        FAIL("%s a flipped byte %d opened", name, at);
                }
                memcpy(buf, copy, sizeof buf);
                if (sealed && A.pack_open(P(ctx), n + 1, signed_ ? P(pub) : 0, P(buf), header, r) >= 0)
                    FAIL("%s opened with another number", name);
            }
        }
}

// ---- what a build holds ---------------------------------------------------------------------------------------------------
static void t_caps(void)
{
    printf("abi %d\n", A.abi());
    printf("sizes aead>0=%d stream=%d chain=%d\n", A.aead_size() > 0, A.stream_size(), A.chain_size());
    printf("cap tls %d\n", A.tls_context != NULL); /* the entry exists in every build: calling it needs a JVM in some */
    printf("cap stages %d\n", A.stages_size() > 0);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0); /* what was done shows when a call crashes */
#if defined(VEC_DLOPEN)
    void *lib = argc > 1 ? dlopen(argv[1], RTLD_NOW) : NULL;
    if (!lib)
        return printf("usage: vec <libadhoc-crypto.so> (%s)\n", dlerror()), 2;
#define S(n) *(void **)&A.n = dlsym(lib, "adhoc_" #n)
#else
    (void)argc, (void)argv;
#define S(n) A.n = adhoc_##n
#endif
    S(abi), S(aead_size), S(aead_init), S(seal), S(open), S(seal_nonce), S(open_nonce), S(seal_records), S(open_records), S(stream_size), S(stream_xor);
    S(x25519), S(x25519_public), S(x25519_keypair), S(noise_size), S(noise_tx), S(noise_rx), S(noise_init), S(noise_write), S(noise_read);
    S(ed25519_keypair), S(ed25519_sign), S(ed25519_verify), S(pair_key), S(pack_seal), S(pack_open), S(chain_size), S(chain_tx), S(chain_rx), S(stages_size), S(tls_context);
    t_caps();
    t_x25519();
    t_aead();
    t_stream();
    t_records();
    for (int pattern = 0; pattern < 4; pattern++)
    {
        static const char *const NAMES[] = {"NK", "IK", "XX", "KK"};
        t_noise_pattern(pattern, NAMES[pattern], 0, 0);
        t_noise_pattern(pattern, NAMES[pattern], 3, -1);
        t_noise_pattern(pattern, NAMES[pattern], 300, 33);
        t_noise_pattern(pattern, NAMES[pattern], 1, 400);
    }
    t_noise_random();
    t_noise_forged_first();
    t_pair();
    t_ed25519();
    t_pack();
    printf(failed ? "vectors FAILED\n" : "vectors ok\n");
    return failed;
}
