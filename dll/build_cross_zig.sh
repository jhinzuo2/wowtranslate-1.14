#!/usr/bin/env bash
# build_cross_zig.sh - cross-build WoWTranslate.dll (x64) on Linux/macOS
# with zig cc. No libcurl/OpenSSL build needed: uses the WinINet
# transport shim (curl_bridge_wininet.cpp), same as build_local_msvc.bat.
#
# Usage:  ./build_cross_zig.sh [path-to-zig]
# Output: build_zig/WoWTranslate.dll (+ .pdb for crash dumps)
set -euo pipefail
cd "$(dirname "$0")"
ZIG="${1:-zig}"
mkdir -p build_zig
"$ZIG" c++ -target x86_64-windows-gnu -O2 -std=c++17 -shared \
    -fms-extensions \
    -DWIN32_LEAN_AND_MEAN -DNOMINMAX -DCURL_STATICLIB \
    -Iinclude -Ithird_party \
    src/dllmain.cpp src/lua_interface.cpp src/address_config.cpp \
    src/translator_core.cpp src/curl_bridge_wininet.cpp \
    src/logging.cpp src/utils.cpp src/wininet_bridge.cpp \
    -o build_zig/WoWTranslate.dll \
    -luser32 -lshell32 -lwinhttp -lwininet -lws2_32 -lcrypt32 \
    -lbcrypt -ladvapi32
echo "Built build_zig/WoWTranslate.dll"
