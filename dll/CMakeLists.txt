cmake_minimum_required(VERSION 3.20)
project(WoWTranslate VERSION 0.19.6.1142)

# WoWTranslate x64 - WoW 1.14.2 Classic Era client.
#
# Two supported build paths:
#   1. MSVC (Windows):  build.bat - vcpkg x64-windows-static triplet
#                       (vcpkg install curl[openssl]:x64-windows-static)
#   2. MinGW cross (Linux/mac): build_linux_mingw.sh - clang targeting
#                       x86_64-w64-mingw32 with a locally built static
#                       OpenSSL + libcurl (the script builds them).
#
# The 32-bit/WOW64 rationale of the 1.12 build does not apply here (this DLL
# is native x64 inside a native x64 client), but the OpenSSL-backed curl
# backend is kept as the Google Free transport so behavior matches upstream.

# x64 only - the client address scheme assumes a 64-bit process.
if(CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "WoWTranslate 1.14.2 must be built as 64-bit (Win64 / x86_64-w64-mingw32)")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# ---------------------------------------------------------------------------
# MinHook - vendored source, built unconditionally (works for MSVC and mingw;
# removes the prebuilt MinHook.x86.lib dance of the 1.12 tree)
# ---------------------------------------------------------------------------
add_subdirectory(third_party/MinHook EXCLUDE_FROM_ALL)

# The vendored MinHook above is always available (unlike the 1.12 tree, which
# shipped prebuilt .lib files and only defined this when one was present).
add_compile_definitions(MINHOOK_AVAILABLE)

set(WOWTRANSLATE_MINHOOK_TARGET minhook)

# ---------------------------------------------------------------------------
# libcurl (static, OpenSSL backend)
# ---------------------------------------------------------------------------
# MSVC/vcpkg: build via vcpkg BEFORE running cmake:
#     vcpkg install curl[openssl]:x64-windows-static
#   then configure with vcpkg's toolchain file:
#     cmake .. -G "Visual Studio 17 2022" -A x64
#       -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake
#       -DVCPKG_TARGET_TRIPLET=x64-windows-static
#
# MinGW cross: pass explicit cache vars instead (build_linux_mingw.sh does):
#     -DCURL_INCLUDE_DIR=<prefix>/include -DCURL_LIBRARY=<prefix>/lib/libcurl.a
find_package(CURL REQUIRED)
if(NOT CURL_FOUND)
    message(FATAL_ERROR
        "libcurl not found. Install via vcpkg first:\n"
        "  vcpkg install curl[openssl]:x64-windows-static\n"
        "then re-run cmake with -DCMAKE_TOOLCHAIN_FILE pointing to vcpkg.cmake "
        "and -DVCPKG_TARGET_TRIPLET=x64-windows-static")
endif()

add_compile_definitions(CURL_STATICLIB)

# ---------------------------------------------------------------------------
# The WoWTranslate DLL
# ---------------------------------------------------------------------------
add_library(WoWTranslate SHARED
    src/dllmain.cpp
    src/lua_interface.cpp
    src/address_config.cpp
    src/translator_core.cpp
    src/curl_bridge.cpp
    src/logging.cpp
    src/utils.cpp
    src/wininet_bridge.cpp
)

# The .def only declares "no exports needed"; keep it MSVC-only (link.exe
# consumes .def, ld does not need it).
if(MSVC)
    target_sources(WoWTranslate PRIVATE src/WoWTranslate.def)
endif()

target_include_directories(WoWTranslate PRIVATE
    include
    third_party
)

target_link_libraries(WoWTranslate PRIVATE
    kernel32
    user32
    shell32
    winhttp
    wininet
    CURL::libcurl
    ${WOWTRANSLATE_MINHOOK_TARGET}
)

# ws2_32, crypt32, bcrypt are pulled in transitively by OpenSSL's socket /
# cert store access on Windows even in a static build.
if(MINGW)
    target_link_libraries(WoWTranslate PRIVATE ws2_32 crypt32 bcrypt)
endif()

if(MSVC)
    target_link_libraries(WoWTranslate PRIVATE ws2_32 crypt32 bcrypt)

    # Static runtime for release builds
    set_property(TARGET WoWTranslate PROPERTY
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

    target_compile_options(WoWTranslate PRIVATE
        /W4
        /permissive-
        /bigobj
    )
else()
    # mingw/clang cross build - keep warnings sane, exports minimal
    target_compile_options(WoWTranslate PRIVATE -Wall -Wextra -Wno-unused-parameter)
    # v0.19.5: -fms-extensions enables MSVC SEH (__try/__except) in clang
    # (llvm-mingw x64 then emits real SEH tables for it). The lua_interface
    # pushcclosure probe uses __try to catch access violations so a wrong
    # [Addresses] pick can never take the client down again (2026-12-19
    # ERROR #132 postmortem).
    target_compile_options(WoWTranslate PRIVATE -fms-extensions)
    # Small DLL, no stdlib dependencies beyond msvcrt/ucrt
    target_compile_definitions(WoWTranslate PRIVATE WIN32_LEAN_AND_MEAN)
    # Fully static link: no libc++.dll / libunwind.dll next to the game,
    # no MSVC runtime redist needed. The remaining api-ms-win-crt-* imports
    # are the OS UCRT, present on every Windows 10/11 install.
    target_link_options(WoWTranslate PRIVATE -static)
endif()

set_target_properties(WoWTranslate PROPERTIES
    DEBUG_POSTFIX "_d"
    PREFIX ""
)

install(TARGETS WoWTranslate
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
)
