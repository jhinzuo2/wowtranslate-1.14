// dllmain.cpp - Main DLL entry point for WoWTranslate
// Chinese to English translation for WoW 1.14.2 Classic Era (x64)
//
// DllMain does the minimum: remember the module handle and spawn the
// init thread. Everything else (logging file I/O, ini parsing, WinHTTP
// session setup, translator worker thread, Lua bridge setup) runs on
// that thread, outside loader lock. The previous version did all of it
// inside DLL_PROCESS_ATTACH - including MessageBoxW on failure - which
// is a classic loader-lock deadlock/crash recipe, and its detach path
// waited up to 8 s and joined threads under loader lock as well.

#include <windows.h>
#include <string>

#include "../include/lua_interface.h"
#include "../include/translator_core.h"
#include "../include/curl_bridge.h"
#include "../include/logging.h"

HMODULE g_hModule = nullptr;
static HANDLE g_hInitThread = nullptr;
static volatile LONG g_shuttingDown = 0;

static DWORD WINAPI InitThreadFunc(LPVOID)
{
    // Logging failure is not fatal: the bridge can still work, we just
    // lose diagnostics. (Previously it failed the whole DLL load.)
    InitializeLogging();
    LOG_INFO("WoWTranslate v0.24.0-1142 x64 initializing "
             "(hookless bridge, SEH-guarded setup, no VEH, "
             "no guessed-address probing)");

    g_translator = std::make_unique<TranslationClient>();
    if (g_translator && !g_translator->LoadConfigFromIni()) {
        if (!g_translator->ConfigureGoogleFree()) {
            LOG_WARNING("Translation client failed to initialize at load time");
        }
    }

    if (!InitializeLuaInterface()) {
        LOG_ERROR("Failed to initialize Lua interface - see "
                  "WoWTranslate_debug.log; check the [Addresses] section "
                  "of WoWTranslate.ini next to the DLL");
    }
    LOG_INFO("WoWTranslate initialization complete");
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        g_hModule = hModule;
        DisableThreadLibraryCalls(hModule);
        g_hInitThread = CreateThread(nullptr, 0, InitThreadFunc,
                                     nullptr, 0, nullptr);
        if (!g_hInitThread) {
            // Without an init thread there is no safe way to set up
            // (doing it inline would run under loader lock). Fail the
            // load cleanly; the game keeps running vanilla.
            return FALSE;
        }
        break;

    case DLL_PROCESS_DETACH:
        if (lpReserved != nullptr) {
            // Process termination: the address space is going away.
            // Touch nothing - other threads may already be dead, and
            // waiting/joining here under loader lock can hang exit.
            break;
        }
        // Dynamic FreeLibrary unload. Restore the Lua global and remove
        // the window subclass before our code disappears, then stop the
        // translator worker. Bounded waits only; never MessageBox here.
        InterlockedExchange(&g_shuttingDown, 1);
        if (g_hInitThread) {
            WaitForSingleObject(g_hInitThread, 2000);
            CloseHandle(g_hInitThread);
            g_hInitThread = nullptr;
        }
        CleanupLuaInterface(false);
        if (g_translator) {
            g_translator->Cleanup();
            g_translator.reset();
        }
        CurlBridgeGlobalCleanup();
        CleanupLogging();
        break;

    default:
        break;
    }
    return TRUE;
}
