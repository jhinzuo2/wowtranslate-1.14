// utils.cpp - Utility functions for WoWTranslate

#include <windows.h>
#include <string>
#include <vector>
#include <sstream>
#include <algorithm>
#include <iomanip>
#include <ctime>

#include "../include/utils.h"

using namespace std;

string GetCurrentTimestamp() {
    time_t now = time(0);
    tm timeinfo;
    // localtime_s is available in MSVC and mingw CRTs alike; plain
    // localtime() is not thread-safe and this runs on several threads.
    if (localtime_s(&timeinfo, &now) != 0) {
        timeinfo = tm();
    }

    ostringstream oss;
    oss << put_time(&timeinfo, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

string GetDllPath() {
    HMODULE hModule = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCWSTR>(&GetDllPath),
                           &hModule) == 0) {
        return "";
    }
    // Wide path + UTF-8 conversion: the ANSI version mangled non-ASCII
    // install paths and truncated at MAX_PATH, so the ini/log next to
    // the DLL silently weren't found for those users.
    wchar_t path[32768];
    DWORD n = GetModuleFileNameW(hModule, path,
                                 static_cast<DWORD>(sizeof(path) / sizeof(path[0])));
    if (n == 0 || n >= sizeof(path) / sizeof(path[0])) {
        return "";
    }
    int bytes = WideCharToMultiByte(CP_UTF8, 0, path, -1,
                                    nullptr, 0, nullptr, nullptr);
    if (bytes <= 1) return "";
    string out(static_cast<size_t>(bytes - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, path, -1, &out[0], bytes,
                        nullptr, nullptr);
    return out;
}

vector<string> SplitString(const string& str, char delimiter) {
    vector<string> tokens;
    stringstream ss(str);
    string token;

    while (getline(ss, token, delimiter)) {
        tokens.push_back(token);
    }

    return tokens;
}

string TrimString(const string& str) {
    size_t start = str.find_first_not_of(" \t\n\r\f\v");
    if (start == string::npos) {
        return "";
    }

    size_t end = str.find_last_not_of(" \t\n\r\f\v");
    return str.substr(start, end - start + 1);
}

bool IsValidMemoryAddress(const void* addr) {
    if (addr == nullptr) {
        return false;
    }

    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(addr, &mbi, sizeof(mbi)) == 0) {
        return false;
    }

    if (mbi.State != MEM_COMMIT) return false;
    // Guard pages fault on access (that's their job - stack growth);
    // treating one as "valid" and then reading it is a crash. Same for
    // PAGE_NOACCESS. Note this is still a point-in-time check (TOCTOU):
    // it filters obviously-wrong pointers, it cannot make dereferencing
    // foreign memory safe.
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    return (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                           PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY |
                           PAGE_READONLY | PAGE_READWRITE |
                           PAGE_WRITECOPY)) != 0;
}

void* SafeGetProcAddress(HMODULE hModule, const char* procName) {
    if (!hModule || !procName) {
        return nullptr;
    }

#if defined(_MSC_VER) || defined(__clang__)
    __try {
        return reinterpret_cast<void*>(GetProcAddress(hModule, procName));
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
#else
    // GetProcAddress with a valid non-null HMODULE is well-defined; the SEH
    // guard above only matters for MSVC builds of the 1.12 tree. Cast needed
    // because GetProcAddress returns FARPROC (a function pointer).
    return reinterpret_cast<void*>(GetProcAddress(hModule, procName));
#endif
}
