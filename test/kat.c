// The same bytes from every build of adhoc-crypto: X25519 of RFC 7748, then a whole Noise XX with fixed keys, its messages and a record of
// each side, printed in hex. A build on BoringSSL and one on mbedTLS ( a microcontroller ) print the same lines, or they do not talk.
//
//   PC:    clang test/kat.c -o kat.exe && kat.exe <path of libadhoc-crypto-<version>.dll | .so>
//   chip:  the firmware compiles this file with adhoc_crypto.c and calls kat_run( printf-like ) once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
    int32_t (*x25519)(uint8_t *shared, const uint8_t *secret, const uint8_t *peer);
    void (*x25519_public)(uint8_t *pub, const uint8_t *secret);
    int32_t (*noise_size)(void);
    int32_t (*noise_tx)(void);
    int32_t (*noise_rx)(void);
    void (*noise_init)(int64_t state, int32_t pattern, int32_t initiator, const uint8_t *prologue, int32_t prologue_len, const uint8_t *static_secret,
                       const uint8_t *static_public, const uint8_t *peer, const uint8_t *ephemeral);
    int32_t (*noise_write)(int64_t state, uint8_t *dst, int32_t cap, const uint8_t *payload, int32_t len);
    int32_t (*noise_read)(int64_t state, const uint8_t *msg, int32_t len, uint8_t *payload, int32_t room);
    int32_t (*seal_nonce)(int64_t ctx, const uint8_t *nonce, const uint8_t *ad, int32_t ad_len, uint8_t *text, int32_t len);
    int32_t (*open_nonce)(int64_t ctx, const uint8_t *nonce, const uint8_t *ad, int32_t ad_len, uint8_t *text, int32_t len);
} KatApi;

typedef int (*KatPrint)(const char *format, ...);

static void kat_hex(KatPrint print, const char *name, const uint8_t *p, int n)
{
    static const char D[] = "0123456789abcdef";
    char line[2 * 160 + 1];
    if (n > 160)
        n = 160;
    for (int i = 0; i < n; i++)
        line[2 * i] = D[p[i] >> 4], line[2 * i + 1] = D[p[i] & 15];
    line[2 * n] = 0;
    print("%s %s\n", name, line);
}

static void kat_bytes(uint8_t *out, uint8_t first, int n)
{
    for (int i = 0; i < n; i++)
        out[i] = (uint8_t)(first + 7 * i);
}

// 0 - every check passed; the lines are printed either way, to compare between builds
int kat_run(const KatApi *a, KatPrint print)
{
    static const uint8_t ALICE[32] = {0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
                                      0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
    static const uint8_t BOB_PUBLIC[32] = {0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
                                           0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f};
    static const uint8_t SHARED[32] = {0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
                                       0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42};
    int failed = 0;
    uint8_t shared[32], pub[32];
    a->x25519_public(pub, ALICE);
    kat_hex(print, "x25519.public", pub, 32);
    const int ok = a->x25519(shared, ALICE, BOB_PUBLIC);
    kat_hex(print, "x25519.shared", shared, 32);
    if (!ok || memcmp(shared, SHARED, 32) != 0)
        print("FAIL x25519 of RFC 7748\n"), failed = 1;

    // Noise XX ( pattern 2 ) with fixed static and ephemeral keys on both sides
    const int size = a->noise_size();
    uint8_t *i = (uint8_t *)calloc(1, (size_t)size), *r = (uint8_t *)calloc(1, (size_t)size);
    uint8_t is[32], ie[32], rs[32], re[32], m[256], payload[64];
    static const uint8_t PROLOGUE[] = "kat";
    kat_bytes(is, 1, 32), kat_bytes(ie, 2, 32), kat_bytes(rs, 3, 32), kat_bytes(re, 4, 32);
    a->noise_init((int64_t)(intptr_t)i, 2, 1, PROLOGUE, 3, is, NULL, NULL, ie);
    a->noise_init((int64_t)(intptr_t)r, 2, 0, PROLOGUE, 3, rs, NULL, NULL, re);
    static const char *const NAMES[3] = {"xx.1", "xx.2", "xx.3"};
    for (int k = 0; k < 3; k++)
    {
        uint8_t *w = k == 1 ? r : i, *d = k == 1 ? i : r;
        uint8_t text[5] = {'h', 'e', 'l', 'l', (uint8_t)('0' + k)};
        const int n = a->noise_write((int64_t)(intptr_t)w, m, sizeof m, text, 5);
        if (n < 0)
        {
            print("FAIL noise_write %d\n", k);
            failed = 1;
            break;
        }
        kat_hex(print, NAMES[k], m, n);
        const int got = a->noise_read((int64_t)(intptr_t)d, m, n, payload, sizeof payload);
        if (got != 5 || memcmp(payload, text, 5) != 0)
            print("FAIL noise_read %d: %d\n", k, got), failed = 1;
    }
    // a record each way: the nonce of Noise for n = 0, the length as the associated data
    uint8_t nonce[12] = {0}, ad[2] = {11, 0}, record[11 + 16];
    memcpy(record, "AdHoc lamp!", 11);
    if (!a->seal_nonce((int64_t)(intptr_t)(i + a->noise_tx()), nonce, ad, 2, record, 11))
        print("FAIL seal\n"), failed = 1;
    kat_hex(print, "record.i", record, sizeof record);
    if (!a->open_nonce((int64_t)(intptr_t)(r + a->noise_rx()), nonce, ad, 2, record, 11) || memcmp(record, "AdHoc lamp!", 11) != 0)
        print("FAIL open\n"), failed = 1;
    memcpy(record, "AdHoc panel", 11);
    a->seal_nonce((int64_t)(intptr_t)(r + a->noise_tx()), nonce, ad, 2, record, 11);
    kat_hex(print, "record.r", record, sizeof record);
    if (!a->open_nonce((int64_t)(intptr_t)(i + a->noise_rx()), nonce, ad, 2, record, 11) || memcmp(record, "AdHoc panel", 11) != 0)
        print("FAIL open back\n"), failed = 1;
    record[3] ^= 1; // forged
    a->seal_nonce((int64_t)(intptr_t)(r + a->noise_tx()), nonce, ad, 2, record, 11);
    record[0] ^= 1;
    if (a->open_nonce((int64_t)(intptr_t)(i + a->noise_rx()), nonce, ad, 2, record, 11))
        print("FAIL a forged record opened\n"), failed = 1;
    free(i), free(r);
    print(failed ? "kat FAILED\n" : "kat ok\n");
    return failed;
}

#if !defined(ESP_PLATFORM)
#include <stdio.h>
#if defined(_WIN32)
#include <windows.h>
#define KAT_OPEN(file) ((void *)LoadLibraryA(file))
#define KAT_SYMBOL(lib, name) ((void *)GetProcAddress((HMODULE)(lib), name))
#else
#include <dlfcn.h>
#define KAT_OPEN(file) dlopen(file, RTLD_NOW)
#define KAT_SYMBOL(lib, name) dlsym(lib, name)
#endif
int main(int argc, char **argv)
{
    void *lib = argc > 1 ? KAT_OPEN(argv[1]) : NULL;
    if (!lib)
        return printf("usage: kat <libadhoc-crypto>\n"), 2;
    KatApi a;
    *(void **)&a.x25519 = KAT_SYMBOL(lib, "adhoc_x25519");
    *(void **)&a.x25519_public = KAT_SYMBOL(lib, "adhoc_x25519_public");
    *(void **)&a.noise_size = KAT_SYMBOL(lib, "adhoc_noise_size");
    *(void **)&a.noise_tx = KAT_SYMBOL(lib, "adhoc_noise_tx");
    *(void **)&a.noise_rx = KAT_SYMBOL(lib, "adhoc_noise_rx");
    *(void **)&a.noise_init = KAT_SYMBOL(lib, "adhoc_noise_init");
    *(void **)&a.noise_write = KAT_SYMBOL(lib, "adhoc_noise_write");
    *(void **)&a.noise_read = KAT_SYMBOL(lib, "adhoc_noise_read");
    *(void **)&a.seal_nonce = KAT_SYMBOL(lib, "adhoc_seal_nonce");
    *(void **)&a.open_nonce = KAT_SYMBOL(lib, "adhoc_open_nonce");
    return kat_run(&a, printf);
}
#endif
