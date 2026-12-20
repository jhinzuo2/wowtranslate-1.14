@echo off
REM WoWTranslate DLL Build Script for Windows (x64, WoW 1.14.2 Classic Era)
REM Requires: Visual Studio 2022 with C++ workload, CMake 3.20+,
REM           vcpkg with: vcpkg install curl[openssl]:x64-windows-static
REM Set VCPKG_ROOT below (or as an env var) before running.

echo ============================================
echo WoWTranslate x64 DLL Build Script
echo ============================================
echo.

REM Check for CMake
where cmake >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERROR: CMake not found. Please install CMake 3.20+ and add to PATH.
    exit /b 1
)

REM Check for Visual Studio
if not exist "%ProgramFiles%\Microsoft Visual Studio\2022" (
    if not exist "%ProgramFiles(x86)%\Microsoft Visual Studio\2022" (
        echo WARNING: Visual Studio 2022 not found in default location.
        echo Make sure you have Visual Studio 2022 with C++ workload installed.
    )
)

REM Create build directory
if not exist build mkdir build
cd build

echo.
echo Configuring CMake for 64-bit build...
echo.

if "%VCPKG_ROOT%"=="" (
    echo ERROR: VCPKG_ROOT is not set. Install vcpkg, run:
    echo   vcpkg install curl[openssl]:x64-windows-static
    echo then set VCPKG_ROOT to your vcpkg checkout path and re-run this script.
    cd ..
    exit /b 1
)

cmake .. -G "Visual Studio 17 2022" -A x64 ^
    -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake ^
    -DVCPKG_TARGET_TRIPLET=x64-windows-static

if %ERRORLEVEL% neq 0 (
    echo ERROR: CMake configuration failed.
    cd ..
    exit /b 1
)

echo.
echo Building Release configuration...
echo.

cmake --build . --config Release

if %ERRORLEVEL% neq 0 (
    echo ERROR: Build failed.
    cd ..
    exit /b 1
)

echo.
echo ============================================
echo Build successful!
echo ============================================
echo.

REM cacert.pem is required next to the DLL: the statically-linked OpenSSL
REM backend has no access to the Windows certificate store, so it needs its
REM own CA bundle file to verify Google's cert or every HTTPS request fails
REM with "unable to get local issuer certificate".
echo Fetching cacert.pem (CA bundle for curl's OpenSSL backend)...
curl.exe -fsSL -o bin\Release\cacert.pem https://curl.se/ca/cacert.pem
if %ERRORLEVEL% neq 0 (
    echo WARNING: Failed to download cacert.pem automatically.
    echo Download it manually from https://curl.se/ca/cacert.pem and place it
    echo in build\bin\Release\ next to WoWTranslate.dll before installing.
)

echo.
echo Output: build\bin\Release\WoWTranslate.dll
echo         build\bin\Release\cacert.pem
echo.
echo Installation:
echo 1. Copy WoWTranslate.dll AND cacert.pem next to WowClassic.exe
echo 2. Copy WoWTranslate.ini.example to WoWTranslate.ini and fill [Addresses]
echo    (see PORTING_NOTES.md - Ghidra workflow, ~30 min, one time)
echo 3. Inject WoWTranslate.dll into the client with any x64 DLL loader
echo 4. Copy WoWTranslate addon folder to Interface\AddOns\
echo.

cd ..
