@echo off
REM ===========================================================================
REM build_local_msvc.bat - build WoWTranslate.dll on THIS machine with plain
REM MSVC (no cmake, no vcpkg, no libcurl/OpenSSL).
REM
REM v0.19.13 notes:
REM  - curl_bridge_wininet.cpp replaces curl_bridge.cpp (WinINet transport,
REM    see that file's header for why that is OK on native x64).
REM  - MinHook is no longer referenced by any translation unit (the v0.19
REM    hookless bridge needs no code hooks), so it is not compiled here.
REM  - /GUARD:NO is deliberate: our bridge makes indirect calls into the
REM    client's code (the probed lua_pushcclosure) and CFG would validate
REM    those targets against the client's GFIDS bitmap (an obfuscated load
REM    config) and fail-fast the process. Same reason the mingw build works:
REM    it never instruments calls either.
REM  - /MT: fully static CRT - no redist needed next to the game.
REM ===========================================================================

setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
    echo ERROR: vcvars64.bat failed - is Visual Studio installed?
    exit /b 1
)

cd /d "%~dp0"
if not exist build_local mkdir build_local

set SRC=src
set OUT=build_local\WoWTranslate.dll

set FLAGS=/nologo /O2 /W3 /EHsc /MT /bigobj /utf-8 ^
  /D WIN32_LEAN_AND_MEAN /D NOMINMAX /D CURL_STATICLIB /D MINHOOK_AVAILABLE ^
  /I include /I third_party

set LIBS=user32.lib shell32.lib winhttp.lib wininet.lib ws2_32.lib crypt32.lib bcrypt.lib advapi32.lib /GUARD:NO

cl %FLAGS% ^
  %SRC%\dllmain.cpp ^
  %SRC%\lua_interface.cpp ^
  %SRC%\address_config.cpp ^
  %SRC%\translator_core.cpp ^
  %SRC%\curl_bridge_wininet.cpp ^
  %SRC%\logging.cpp ^
  %SRC%\utils.cpp ^
  %SRC%\wininet_bridge.cpp ^
  /link /DLL /OUT:%OUT% %LIBS%
if errorlevel 1 (
    echo ERROR: build failed
    exit /b 1
)

echo.
echo Build OK: %OUT%
REM deploy copy: the release folder the client's build_release is synced from
if not exist "..\build_release" mkdir "..\build_release"
copy /y "%OUT%" "..\build_release\WoWTranslate.dll" >nul
echo Copied to ..\build_release\WoWTranslate.dll
endlocal
