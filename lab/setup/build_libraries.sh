#!/bin/bash
# Clone and compile wolfSSL, s2n-tls, and Mbed TLS inside $LIBSRC.
# build/ holds each library's default configuration, whereas build_ed/ enables 0-RTT early data.
#
# Environment variables:
#   LIBSRC       target checkout/build directory (default: lab/libsrc)
#   WOLFSSL_REF  git commit override for wolfssl
#   MBEDTLS_REF  git commit override for mbedtls
#   S2N_REF      git commit override for s2n-tls
#   J            parallel build jobs passed to ninja (default: nproc)
set -euo pipefail
LAB=$(cd "$(dirname "$0")/.." && pwd)
LIBSRC=${LIBSRC:-$LAB/libsrc}
mkdir -p "$LIBSRC"
cd "$LIBSRC"

WOLFSSL_REF=${WOLFSSL_REF:-2badd22d60d62cf93253ae76d98357f3178866bd}
MBEDTLS_REF=${MBEDTLS_REF:-36aa375ab8ad61cc41970664e52b1d4050a8ea53}
S2N_REF=${S2N_REF:-998d4bb19073d8d92c5cb6a076221209457f6421}
J=${J:-$(nproc)}

fetch() {
    [ -d "$1/.git" ] || git init -q "$1"
    git -C "$1" fetch -q --depth 1 "$2" "$3"
    git -C "$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
    git -C "$1" submodule update -q --init --depth 1 2>/dev/null || true
}

fetch wolfssl https://github.com/wolfSSL/wolfssl.git "$WOLFSSL_REF"
fetch mbedtls https://github.com/Mbed-TLS/mbedtls.git "$MBEDTLS_REF"
fetch s2n-tls https://github.com/aws/s2n-tls.git "$S2N_REF"

# Build wolfSSL twice: default config (with ALPN/SNI) and 0-RTT config in build_ed/.
WED="-G Ninja -DWOLFSSL_TLS13=yes -DWOLFSSL_SESSION_TICKET=yes -DWOLFSSL_EXAMPLES=yes -DWOLFSSL_CRYPT_TESTS=no -DWOLFSSL_CURVE25519=yes -DWOLFSSL_EARLYDATA=yes"
W="-G Ninja -DWOLFSSL_TLS13=yes -DWOLFSSL_SESSION_TICKET=yes -DWOLFSSL_EXAMPLES=yes -DWOLFSSL_CRYPT_TESTS=no -DWOLFSSL_ALPN=yes -DWOLFSSL_SNI=yes -DWOLFSSL_CURVE25519=yes"
(
    cd wolfssl
    cmake -B build $W >/dev/null
    ninja -C build -j"$J" >/dev/null
    cmake -B build_ed $WED >/dev/null
    ninja -C build_ed -j"$J" >/dev/null
)
echo "wolfSSL OK"

# note: s2nd demo server is only registered when BUILD_TESTING=ON; build only that target
(
    cd s2n-tls
    cmake -B build -G Ninja -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release >/dev/null
    ninja -C build -j"$J" s2nd >/dev/null
)
echo "s2n-tls OK"

# Build Mbed TLS with early data using a separate header copy so the source tree stays clean.
(
    cd mbedtls
    cmake -B build -G Ninja -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=ON >/dev/null
    ninja -C build -j"$J" ssl_server2 >/dev/null
    mkdir -p build_ed
    cp include/mbedtls/mbedtls_config.h build_ed/mbedtls_config_ed.h
    python3 scripts/config.py -f build_ed/mbedtls_config_ed.h set MBEDTLS_SSL_EARLY_DATA
    cmake -B build_ed -G Ninja -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=ON -DMBEDTLS_CONFIG_FILE="$PWD/build_ed/mbedtls_config_ed.h" >/dev/null
    ninja -C build_ed -j"$J" ssl_server2 >/dev/null
)
echo "Mbed TLS OK"

echo "libraries built in $LIBSRC"
