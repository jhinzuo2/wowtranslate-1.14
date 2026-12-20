@echo off
rem build_rtscan.bat - MSVC build of RtScan.exe
rem Run from an "x64 Native Tools Command Prompt for VS" inside this folder.
where cl >nul 2>nul
if errorlevel 1 (
    echo cl.exe not found - run this from an "x64 Native Tools Command
    echo Prompt for VS", or use build_rtscan_mingw.sh on Linux instead.
    exit /b 1
)
cl /nologo /O2 /EHsc /std:c++17 /W4 rtscan.cpp hde64.c /Fe:RtScan.exe
if errorlevel 1 exit /b 1
del rtscan.obj hde64.obj >nul 2>nul
echo Built RtScan.exe
