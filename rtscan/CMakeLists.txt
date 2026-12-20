# RtScan - standalone RVA scanner for the WoWTranslate 1.14.2 port.
# Windows x64 console tool. Build with MSVC (x64 Native Tools prompt):
#   build_rtscan.bat
cmake_minimum_required(VERSION 3.16)
project(RtScan CXX C)

add_executable(RtScan
    rtscan.cpp
    hde64.c
)
target_compile_features(RtScan PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(RtScan PRIVATE /O2 /EHsc /W4)
else()
    target_compile_options(RtScan PRIVATE -O2)
    target_link_options(RtScan PRIVATE -static)
endif()

# host selftest: cmake -DSELFTEST=ON
if(SELFTEST)
    add_executable(RtScanSelftest rtscan.cpp hde64.c)
    target_compile_features(RtScanSelftest PRIVATE cxx_std_17)
    target_compile_definitions(RtScanSelftest PRIVATE SELFTEST)
    target_compile_options(RtScanSelftest PRIVATE -O2)
endif()
