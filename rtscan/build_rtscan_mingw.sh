#!/usr/bin/env bash
# build_rtscan_mingw.sh - cross-builds RtScan.exe (x64) with llvm-mingw.
# The toolchain is fetched automatically if not present (no OpenSSL/curl
# needed here - the scanner only uses the Windows API).
#
# Usage: ./build_rtscan_mingw.sh [work_dir]
#
# v4.2 note - no-root fallback (e.g. a sandbox without sudo): the Debian
# gcc-mingw packages work just as well, extracted into a user prefix:
#   mkdir -p ~/x-tools && cd ~/x-tools
#   apt-get download gcc-mingw-w64-x86-64-posix g++-mingw-w64-x86-64-posix \
#                   binutils-mingw-w64-x86-64 mingw-w64-x86-64-dev mingw-w64-common
#   for f in *.deb; do dpkg -x "$f" ~/x-tools/root; done
#   ~/x-tools/root/usr/bin/x86_64-w64-mingw32-g++-posix -O2 -std=c++17 \
#       -static rtscan.cpp hde64.c -o RtScan.exe
# (mingw-w64-common is required - the -dev package's headers are symlinks
#  into /usr/share/mingw-w64/include.)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${1:-$HOME/.cache/wowtranslate-x64-build}"
mkdir -p "$WORK"

if ! command -v x86_64-w64-mingw32-clang++ >/dev/null 2>&1; then
    for cand in "$WORK"/llvm-mingw*/bin; do
        if [ -x "$cand/x86_64-w64-mingw32-clang++" ]; then
            export PATH="$cand:$PATH"
            break
        fi
    done
fi

if ! command -v x86_64-w64-mingw32-clang++ >/dev/null 2>&1; then
    echo "llvm-mingw toolchain not found - downloading into $WORK ..."
    URL="$(curl -fsSL https://api.github.com/repos/mstorsjo/llvm-mingw/releases/latest \
        | grep -o 'https://[^"]*ubuntu-22.04-x86_64.tar.xz' | head -1)"
    if [ -z "$URL" ]; then
        echo "Could not resolve the llvm-mingw release URL - download it manually:"
        echo "  https://github.com/mstorsjo/llvm-mingw/releases"
        echo "  (llvm-mingw-<date>-ucrt-ubuntu-22.04-x86_64.tar.xz)"
        echo "extract under $WORK and re-run."
        exit 1
    fi
    echo "  $URL"
    curl -fSL -o "$WORK/llvm-mingw.tar.xz" "$URL"
    tar xf "$WORK/llvm-mingw.tar.xz" -C "$WORK"
    for cand in "$WORK"/llvm-mingw*/bin; do
        if [ -x "$cand/x86_64-w64-mingw32-clang++" ]; then
            export PATH="$cand:$PATH"
            break
        fi
    done
fi

echo "==> Toolchain: $(x86_64-w64-mingw32-clang++ --version | head -1)"
cd "$SCRIPT_DIR"
x86_64-w64-mingw32-clang++ -O2 -std=c++17 -static \
    rtscan.cpp hde64.c -o RtScan.exe
file RtScan.exe
echo "==> Built $(pwd)/RtScan.exe"
