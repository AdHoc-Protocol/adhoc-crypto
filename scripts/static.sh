#!/usr/bin/env bash
# Builds the static library of adhoc-crypto for a target with no BoringSSL, no JNI and no loader: out/static/<backend>/libadhoc_crypto_static.a
# The plain C calls of src/adhoc_crypto.h, linked into the program. The C lib takes it with -DADHOC_CRYPTO_STATIC=ON
# -DADHOC_CRYPTO_STATIC_LIB=<the .a and what it needs> ( InC/lib/CMakeLists.txt ).
#
#   static.sh <backend> [outdir]
#     backend  monocypher   self-contained: Monocypher + a SHA-256 of this repo; the platform gives adhoc_crypto_random() ( or HOST=1 )
#              mbedtls      mbedTLS 3 or 4 of the SDK of the chip ( MBEDTLS_INC ) for SHA, ChaCha20-Poly1305 and X25519; Monocypher's curve for Ed25519
#   CC, AR           the compiler and the archiver ( arm-none-eabi-gcc, xtensa-esp32s3-elf-gcc, ... ) ; default gcc, ar
#   CFLAGS           the target: -mcpu=cortex-m4 -mthumb -Os ...; -ffunction-sections -fdata-sections are added
#   MBEDTLS_INC      the include directories of mbedTLS, with -I: "-I/path/include" ( mbedtls backend )
#   HOST=1           adds adhoc_crypto_random_host.c, the generator of the kernel: tests and Linux targets ( the chip gives its own )
#   SHA256_HEADER    monocypher backend: a header with a hardware SHA-256 ( see adhoc_crypto_monocypher.h )
set -euo pipefail
BACKEND=${1:?usage: static.sh <monocypher|mbedtls> [outdir]}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${2:-$ROOT/out/static/$BACKEND}
CC=${CC:-gcc}
AR=${AR:-ar}
mkdir -p "$OUT"
MONO=$ROOT/src/third_party/monocypher
COMMON=(-std=gnu11 -Wall -Wextra -fvisibility=hidden -ffunction-sections -fdata-sections ${CFLAGS:-})
INC=(-I"$ROOT/src" -I"$MONO")
case $BACKEND in
  monocypher) DEFS=(-DADHOC_CRYPTO_MONOCYPHER); EXTRA=("$MONO/monocypher-ed25519.c") ;;
  mbedtls) DEFS=(-DADHOC_CRYPTO_MBEDTLS); EXTRA=(); INC+=(${MBEDTLS_INC:-}) ;;
  *) echo "unknown backend $BACKEND" >&2; exit 2 ;;
esac
[ -n "${SHA256_HEADER:-}" ] && DEFS+=("-DADHOC_SHA256_EXTERNAL=\"$SHA256_HEADER\"")
SOURCES=("$ROOT/src/adhoc_crypto.c" "$MONO/monocypher.c" "${EXTRA[@]}")
[ -n "${HOST:-}" ] && SOURCES+=("$ROOT/src/adhoc_crypto_random_host.c")
OBJ=()
for c in "${SOURCES[@]}"; do
  o="$OUT/$(basename "${c%.c}").o"
  # Monocypher is third-party code of its own warnings policy: its objects are compiled as they come
  W=(); case $c in "$MONO"/*) W=(-w) ;; esac
  "$CC" "${COMMON[@]}" "${DEFS[@]}" "${INC[@]}" "${W[@]}" -c "$c" -o "$o"
  OBJ+=("$o")
done
rm -f "$OUT/libadhoc_crypto_static.a"
"$AR" rcs "$OUT/libadhoc_crypto_static.a" "${OBJ[@]}"
echo "$OUT/libadhoc_crypto_static.a"
