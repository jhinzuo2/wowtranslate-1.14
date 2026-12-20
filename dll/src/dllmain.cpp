// dllmain.cpp - Main DLL entry point for WoWTranslate
// Chinese to English translation for WoW 1.14.2 Classic Era (x64)
//
// Port notes vs the 1.12 original:
//   * InitializeLuaInterface() failing no longer aborts the DLL load. On
//     1.14.2 the most likely early failure is an unfilled [Addresses] table
//     in WoWTranslate.ini - the translator still initializes and logs, the
//     client keeps running, the addon simply reports the DLL as unavailable.
//     The log (WoWTranslate_debug.log, next to the DLL) says exactly which
//     addresses are missing.

#include <windows.h>
#include <string>

#include "../include/address_config.h"
#include "../include/lua_interface.h"
#include "../include/translator_core.h"
#include "../include/curl_bridge.h"
#include "../include/logging.h"
#include "../include/utils.h"

using namespace std;

// Global module handle
HMODULE g_hModule = nullptr;

// Background init thread handle (installing the GetBuildInfo hook).
static HANDLE g_hInitThread = nullptr;

// ---------------------------------------------------------------------------
// Bridge setup runs on this background thread, NOT in DllMain.
//
// The setup waits for the client's Lua state, subclasses its window and
// requests the registration pass - several seconds of sleeping at worst, and
// DllMain must return quickly and clean (the injector only calls
// LoadLibrary). The addon re-checks the bridge on its poll timer, so nothing
// is lost by the delay.
static DWORD WINAPI LuaInitThreadFunc(LPVOID)
{
    if (!InitializeLuaInterface()) {
        LOG_ERROR("Failed to initialize Lua interface - see WoWTranslate_debug.log "
                   "and PORTING_NOTES.md (the [Addresses] section of "
                   "WoWTranslate.ini is most likely incomplete)");
    }
    return 0;
}

// DLL entry point
BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
    {
        // Store module handle
        g_hModule = hModule;

        // Initialize logging first
        if (!InitializeLogging()) {
            MessageBoxW(NULL, L"Failed to initialize logging system.", L"WoWTranslate", MB_OK | MB_ICONERROR);
            return FALSE;
        }

        LOG_INFO("WoWTranslate: DLL_PROCESS_ATTACH (WoW 1.14.2 x64 port)");
        LOG_INFO("Initializing WoWTranslate library v0.19.13-1142 x64 (hookless bridge, client-fn pushcclosure + heap closure patch, phase-B VM call gate, all-fatal VEH filter)...");

        // Initialize translation client
        g_translator = std::make_unique<TranslationClient>();
        if (!g_translator) {
            LOG_ERROR("Failed to create translation client");
            MessageBoxW(NULL, L"Failed to initialize translation system.", L"WoWTranslate", MB_OK | MB_ICONERROR);
            return FALSE;
        }

        // Load WoWTranslate.ini next to the DLL if present (lets a custom HTTPS
        // endpoint be configured without in-game commands); otherwise fall back
        // to the Google Free endpoint immediately - no API key needed.
        if (!g_translator->LoadConfigFromIni()) {
            if (!g_translator->ConfigureGoogleFree()) {
                LOG_WARNING("Translation client failed to initialize at load time");
            }
        }

        // Set up the hookless bridge on a background thread (keeps DllMain
        // quick - see LuaInitThreadFunc above). Non-fatal: on failure the
        // DLL still loads and logs; the addon reports the DLL as unavailable
        // until the client is restarted with a fixed WoWTranslate.ini.
        g_hInitThread = CreateThread(nullptr, 0, LuaInitThreadFunc, nullptr, 0, nullptr);
        if (g_hInitThread == nullptr) {
            // Out of thread handles is as good as it gets - try inline so the
            // bridge still comes up (same context the 0.13 build used).
            LOG_WARNING("CreateThread for Lua init failed - initializing inline");
            if (!InitializeLuaInterface()) {
                LOG_ERROR("Failed to initialize Lua interface - see WoWTranslate_debug.log "
                           "and PORTING_NOTES.md (the [Addresses] section of "
                           "WoWTranslate.ini is most likely incomplete)");
            }
        }

        // Note: curl_global_init() is deliberately NOT called here. It happens
        // lazily on the worker thread's first HTTP request (see curl_bridge.cpp)
        // to avoid calling LoadLibrary from inside DllMain/loader lock.

        LOG_INFO("WoWTranslate initialization complete");
        break;
    }
    case DLL_PROCESS_DETACH:
    {
        LOG_INFO("WoWTranslate: DLL_PROCESS_DETACH");

        // lpReserved != nullptr means process termination (no need to
        // restore anything - the whole address space is going away);
        // nullptr means a dynamic FreeLibrary, where the Lua global and the
        // window subclass must be restored first (see CleanupLuaInterface).
        const bool processExiting = (lpReserved != nullptr);

        // Wait (bounded) for the init thread so cleanup never races a hook
        // install that is still retrying.
        if (g_hInitThread != nullptr) {
            WaitForSingleObject(g_hInitThread, 8000);
            CloseHandle(g_hInitThread);
            g_hInitThread = nullptr;
        }

        // Cleanup in reverse order
        CleanupLuaInterface(processExiting);

        if (g_translator) {
            g_translator->Cleanup();
            g_translator.reset();
        }

        // curl_global_cleanup() here is fine (cleanup doesn't LoadLibrary), but
        // if unloading became async/lpReserved != NULL in the future this could
        // still race a lingering worker-thread request. The worker thread is
        // joined via g_translator->Cleanup() above before this runs, so there's
        // no concurrent curl use left by this point.
        CurlBridgeGlobalCleanup();

        CleanupLogging();
        break;
    }
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
        break;
    }
    return TRUE;
}
