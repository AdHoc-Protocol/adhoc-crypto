// adhoc_crypto_random for a build that runs on an OS ( tests, a Linux target with a static library ): the bytes of the kernel's generator.
// A microcontroller gives its own, from its hardware generator.
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
int adhoc_crypto_random(uint8_t *buf, size_t len) { return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0; }
#else
#include <stdio.h>
#if defined(__has_include) && __has_include(<sys/random.h>)
#include <sys/random.h>
#endif
int adhoc_crypto_random(uint8_t *buf, size_t len)
{
#if defined(__has_include) && __has_include(<sys/random.h>)
    while (len)
    {
        const ssize_t n = getrandom(buf, len, 0);
        if (n <= 0)
            break;
        buf += n, len -= (size_t)n;
    }
    if (!len)
        return 1;
#endif
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f)
        return 0;
    const size_t got = fread(buf, 1, len, f);
    fclose(f);
    return got == len;
}
#endif
