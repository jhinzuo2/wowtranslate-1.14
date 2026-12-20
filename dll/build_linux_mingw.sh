#!/usr/bin/env bash
# build_linux_mingw.sh - cross-builds WoWTranslate.dll (x64) on Linux with
# the llvm-mingw toolchain (clang targeting x86_64-w64-mingw32).
#
# This is the script that produced build/bin/Release/WoWTranslate.dll in the
# distributed zip: static OpenSSL 3.5.4 + static libcurl 8.16.0 (OpenSSL TLS
# backend, no Schannel anywhere) + vendored MinHook, all linked into one DLL
# with no runtime dependencies beyond the Windows system libraries.
#
# Requirements (downloaded/built automatically into $WORK unless present):
#   - llvm-mingw ucrt x86_64 toolchain on PATH or in $TOOLCHAIN_DIR
#     (https://github.com/mstorsjo/llvm-mingw/releases - pick the
#      "ubuntu-22.04-x86_64" tarball, NOT the .zip - that one is a Windows
#      hosted toolchain)
#   - perl, make, python3 + pip 'cmake' (or a native cmake >= 3.20)
#   - network access to openssl.org and curl.se
#
# Usage:
#   ./build_linux_mingw.sh [work_dir]
#   Everything lands in build/ (DLL) - see the tail of this script for paths.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DLL_DIR="$SCRIPT_DIR"
WORK="${1:-$HOME/.cache/wowtranslate-x64-build}"
mkdir -p "$WORK"

OPENSSL_VER=3.5.4
CURL_VER=8.16.0
OPENSSL_PREFIX="$WORK/openssl-mingw64"
CURL_PREFIX="$WORK/curl-mingw64"

# ---------------------------------------------------------------------------
# 0. Toolchain discovery
# ---------------------------------------------------------------------------
if ! command -v x86_64-w64-mingw32-clang >/dev/null 2>&1; then
    # Try a conventional install location
    for cand in "$WORK/llvm-mingw"*/bin; do
        if [ -x "$cand/x86_64-w64-mingw32-clang" ]; then
            export PATH="$cand:$PATH"
            break
        fi
    done
fi
if ! command -v x86_64-w64-mingw32-clang >/dev/null 2>&1; then
    echo "llvm-mingw toolchain not found. Download it:"
    echo "  https://github.com/mstorsjo/llvm-mingw/releases"
    echo "  (llvm-mingw-<date>-ucrt-ubuntu-22.04-x86_64.tar.xz)"
    echo "extract it under $WORK and re-run, or add its bin/ to PATH."
    exit 1
fi

# windres alias (OpenSSL's make calls plain 'windres')
ALIAS_BIN="$WORK/aliasbin"
mkdir -p "$ALIAS_BIN"
[ -e "$ALIAS_BIN/windres" ] || ln -sf "$(command -v x86_64-w64-mingw32-windres)" "$ALIAS_BIN/windres"
export PATH="$ALIAS_BIN:$PATH"

# cmake: pip wheel or native
if ! command -v cmake >/dev/null 2>&1; then
    python3 -m pip install --user cmake >/dev/null
fi

echo "==> Toolchain: $(x86_64-w64-mingw32-clang --version | head -1)"

# ---------------------------------------------------------------------------
# 1. OpenSSL (static, no asm - nasm not required)
# ---------------------------------------------------------------------------
if [ ! -f "$OPENSSL_PREFIX/lib64/libssl.a" ]; then
    echo "==> Building OpenSSL $OPENSSL_VER (mingw64, static)"
    cd "$WORK"
    if [ ! -d "openssl-$OPENSSL_VER" ]; then
        curl -fSL -o openssl.tar.gz "https://www.openssl.org/source/openssl-$OPENSSL_VER.tar.gz"
        tar xf openssl.tar.gz
    fi
    cd "openssl-$OPENSSL_VER"
    perl ./Configure mingw64 no-shared no-tests no-asm no-ui-console \
        --prefix="$OPENSSL_PREFIX" \
        CC=x86_64-w64-mingw32-clang CXX=x86_64-w64-mingw32-clang++
    make -j"$(nproc)" build_sw
    make install_sw
fi

# ---------------------------------------------------------------------------
# 2. libcurl (static, OpenSSL TLS backend)
# ---------------------------------------------------------------------------
if [ ! -f "$CURL_PREFIX/lib/libcurl.a" ]; then
    echo "==> Building curl $CURL_VER (mingw64, static, OpenSSL)"
    cd "$WORK"
    if [ ! -d "curl-$CURL_VER" ]; then
        curl -fSL -o curl.tar.xz "https://curl.se/download/curl-$CURL_VER.tar.xz"
        tar xf curl.tar.xz
    fi
    cd "curl-$CURL_VER"
    export CC=x86_64-w64-mingw32-clang
    export CXX=x86_64-w64-mingw32-clang++
    export AR=llvm-ar
    export RANLIB=llvm-ranlib
    # LIBS: system libs OpenSSL's static archives reference (sockets, cert
    # store, bcrypt RNG). Without these the configure link test fails.
    export LIBS="-lws2_32 -lcrypt32 -lgdi32 -lbcrypt"
    ./configure --host=x86_64-w64-mingw32 \
        --prefix="$CURL_PREFIX" \
        --with-openssl="$OPENSSL_PREFIX" \
        --disable-shared --enable-static \
        --disable-docs --disable-manual \
        --disable-ldap --disable-ldaps \
        --without-libpsl --without-zlib --without-brotli --without-zstd \
        --without-nghttp2 --without-libidn2 --without-librtmp
    make -j"$(nproc)"
    make install
fi

# ---------------------------------------------------------------------------
# 3. WoWTranslate.dll
# ---------------------------------------------------------------------------
echo "==> Building WoWTranslate.dll (x64)"
cd "$DLL_DIR"
rm -rf build
cmake -S . -B build \
    -DCMAKE_SYSTEM_NAME=Windows \
    -DCMAKE_SYSTEM_PROCESSOR=x86_64 \
    -DCMAKE_C_COMPILER=x86_64-w64-mingw32-clang \
    -DCMAKE_CXX_COMPILER=x86_64-w64-mingw32-clang++ \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY \
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY \
    -DCURL_INCLUDE_DIR="$CURL_PREFIX/include" \
    -DCURL_LIBRARY="$CURL_PREFIX/lib/libcurl.a" \
    -DCMAKE_CXX_STANDARD_LIBRARIES="-L$OPENSSL_PREFIX/lib64 -lssl -lcrypto -lws2_32 -lcrypt32 -lgdi32 -lbcrypt"
cmake --build build --config Release -j"$(nproc)"

# ---------------------------------------------------------------------------
# 4. cacert.pem (OpenSSL static build has no Windows cert store access)
# ---------------------------------------------------------------------------
if [ ! -f build/bin/cacert.pem ]; then
    curl -fSL -o build/bin/cacert.pem "https://curl.se/ca/cacert.pem"
fi

echo
echo "==> Done:"
ls -la build/bin/WoWTranslate.dll build/bin/cacert.pem 2>/dev/null || true
echo "    Install both files next to the WoW 1.14.2 client, fill"
echo "    WoWTranslate.ini [Addresses] (see PORTING_NOTES.md), inject the DLL."
