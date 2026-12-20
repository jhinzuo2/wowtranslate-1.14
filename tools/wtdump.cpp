// WTDump.cpp - full-memory minidump of the Classic Era client (read-only)
//
// Usage: WTDump.exe [output.dmp]
//   Picks the running WowClassic.exe whose image path contains "_classic_era_"
//   (NOT the .capy\relay stub), writes a MiniDumpWithFullMemory dump.
//
// Build (MSVC x64): cl /O2 /W3 /MT WTDump.cpp /Fe:WTDump.exe

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <tlhelp32.h>
#include <DbgHelp.h>

typedef BOOL (WINAPI *MiniDumpWriteDump_t)(
    HANDLE hProcess, DWORD ProcessId, HANDLE hFile,
    MINIDUMP_TYPE DumpType,
    PMINIDUMP_EXCEPTION_INFORMATION ExceptionParam,
    PMINIDUMP_USER_STREAM_INFORMATION UserStreamParam,
    PMINIDUMP_CALLBACK_INFORMATION CallbackParam);

static bool PathContainsSub(const wchar_t* path, const char* subAscii) {
    wchar_t sub[128];
    size_t n = strlen(subAscii);
    for (size_t i = 0; i < n && i + 1 < sizeof(sub) / sizeof(sub[0]); ++i)
        sub[i] = (wchar_t)subAscii[i];
    sub[n] = 0;
    wchar_t low[1024], sublow[128];
    size_t i = 0;
    for (; path[i] && i + 1 < sizeof(low) / sizeof(low[0]); ++i)
        low[i] = (wchar_t)towlower(path[i]);
    low[i] = 0;
    for (size_t j = 0; sub[j] && j + 1 < sizeof(sublow) / sizeof(sublow[0]); ++j)
        sublow[j] = (wchar_t)towlower(sub[j]);
    sublow[wcslen(sublow)] = 0;
    return wcsstr(low, sublow) != NULL;
}

int wmain(int argc, wchar_t** argv) {
    const wchar_t* outPath =
        (argc >= 2) ? argv[1] : L"E:\\Capy1.14\\client\\wt_client_dump.dmp";

    // find the game client process
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        wprintf(L"CreateToolhelp32Snapshot failed %lu\n", GetLastError());
        return 1;
    }
    PROCESSENTRY32W pe = { sizeof(pe) };
    DWORD pid = 0;
    wchar_t exePath[1024] = L"";
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"WowClassic.exe") == 0) {
                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (h) {
                    wchar_t path[1024] = L"";
                    DWORD sz = sizeof(path) / sizeof(path[0]);
                    if (QueryFullProcessImageNameW(h, 0, path, &sz) && sz > 0) {
                        bool isEra = PathContainsSub(path, "_classic_era_");
                        wprintf(L"candidate pid=%lu  %s  -> %s\n",
                                pe.th32ProcessID, path, isEra ? L"PICK" : L"skip");
                        if (isEra && !pid) {
                            pid = pe.th32ProcessID;
                            wcscpy_s(exePath, path);
                        }
                    } else {
                        wprintf(L"candidate pid=%lu  (QueryFullProcessImageName failed %lu)\n",
                                pe.th32ProcessID, GetLastError());
                    }
                    CloseHandle(h);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (!pid) {
        wprintf(L"No _classic_era_ WowClassic.exe process found. Launch the client and get IN-WORLD first.\n");
        return 2;
    }
    wprintf(L"dumping pid=%lu  %s\n", pid, exePath);

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) {
        wprintf(L"OpenProcess failed %lu\n", GetLastError());
        return 3;
    }

    HMODULE dh = LoadLibraryW(L"DbgHelp.dll");
    if (!dh) {
        wprintf(L"LoadLibrary DbgHelp failed %lu\n", GetLastError());
        return 4;
    }
    MiniDumpWriteDump_t mdd =
        (MiniDumpWriteDump_t)GetProcAddress(dh, "MiniDumpWriteDump");
    if (!mdd) {
        wprintf(L"GetProcAddress MiniDumpWriteDump failed\n");
        return 5;
    }

    HANDLE hFile = CreateFileW(outPath, GENERIC_WRITE, 0, NULL,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        wprintf(L"CreateFile(%s) failed %lu\n", outPath, GetLastError());
        return 6;
    }

    wprintf(L"writing full-memory dump (this takes 30-120s for a ~2GB process)...\n");
    fflush(stdout);

    MINIDUMP_TYPE mtype = (MINIDUMP_TYPE)(
        MiniDumpWithFullMemory |           // everything: decrypted .text + heap + data
        MiniDumpWithProcessThreadData |
        MiniDumpIgnoreInaccessibleMemory); // skip guard pages instead of failing

    LARGE_INTEGER t0, t1, freq;
    QueryPerformanceCounter(&t0);
    QueryPerformanceFrequency(&freq);

    BOOL ok = mdd(hProc, pid, hFile, mtype, NULL, NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(hFile);
    CloseHandle(hProc);
    QueryPerformanceCounter(&t1);

    if (!ok) {
        wprintf(L"MiniDumpWriteDump FAILED err=%lu (partial file may remain)\n", err);
        return 7;
    }
    LARGE_INTEGER fsize = {};
    HANDLE h2 = CreateFileW(outPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, 0, NULL);
    if (h2 != INVALID_HANDLE_VALUE) {
        GetFileSizeEx(h2, &fsize);
        CloseHandle(h2);
    }
    wprintf(L"OK: %s (%.2f GB) in %.1f s\n", outPath,
            (double)fsize.QuadPart / 1073741824.0,
            (double)(t1.QuadPart - t0.QuadPart) / (double)freq.QuadPart);
    wprintf(L"Send this file back for analysis. Keep the client running if you can.\n");
    return 0;
}
