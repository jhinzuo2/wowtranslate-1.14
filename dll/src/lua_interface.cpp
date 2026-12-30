// lua_interface.cpp - Lua interface for WoWTranslate (WoW 1.14.2 Classic Era, x64)
//
// 1.12 -> 1.14.2 port notes (upstream: jhinzuo2/wow-translate):
//   * The 1.12 DLL hooked "UnitXP" at 0x517350 — a script function that only
//     existed because the separate UnitXP_SP3 binary patch injected it into the
//     client. 1.14.2 has no UnitXP_SP3, so the bridge rides on a built-in
//     script C function instead: the one registered as the global
//     "GetBuildInfo". (v0.19: "rides on" means the Lua GLOBAL is replaced -
//     no code is patched anymore; see the hookless bridge section below.)
//     Normal GetBuildInfo() calls pass straight through to the original; a
//     call with first argument "WoWTranslate" is intercepted and handled as
//     a WoWTranslate command. The addon reaches it through a tiny Lua shim
//     (WoWTranslate_Compat.lua) so the addon code can keep calling
//     UnitXP("WoWTranslate", ...) unchanged.
//   * All 32-bit absolute addresses are gone. The client functions are
//     addressed as RVA + runtime module base of WowClassic.exe, with the RVAs
//     supplied via WoWTranslate.ini [Addresses] or -DWTADDR_* defines.
//   * On x64 there is one calling convention, so every __fastcall from the
//     32-bit build disappears (plain function pointers).

#include <windows.h>
#include <string>
#include <vector>
#include <memory>
#include <cstdint>
#include <fstream>
#include <cstdio>

#include "../include/address_config.h"
#include "../include/lua_interface.h"
#include "../include/translator_core.h"
#include "../include/logging.h"
#include "../include/utils.h"

using namespace std;

// Resolved client function pointers (absolute, computed at init).
static LUA_CFUNCTION    p_GetBuildInfo = nullptr;   // hook target
static LUA_PUSHSTRING   p_lua_pushstring = nullptr;
static LUA_PUSHBOOLEAN  p_lua_pushboolean = nullptr;
static LUA_PUSHNUMBER   p_lua_pushnumber = nullptr;
static LUA_PUSHNIL      p_lua_pushnil = nullptr;
static LUA_TOSTRING     p_lua_tostring = nullptr;
static LUA_TONUMBER     p_lua_tonumber = nullptr;
static LUA_TOBOOLEAN    p_lua_toboolean = nullptr;
static LUA_GETTOP       p_lua_gettop = nullptr;
static LUA_ISNUMBER     p_lua_isnumber = nullptr;
static LUA_ISSTRING     p_lua_isstring = nullptr;

// Original GetBuildInfo, called for every non-WoWTranslate call. The
// hookless bridge never patches the client's code, so this is simply the
// untouched entry point - no trampoline involved.
static LUA_CFUNCTION p_original_GetBuildInfo = nullptr;

// State tracking
static bool g_initialized = false;
static HMODULE g_clientModule = nullptr;

ClientAddressTable g_addresses = {
    WTADDR_GETBUILDINFO,
    WTADDR_LUA_PUSHSTRING,
    WTADDR_LUA_PUSHNUMBER,
    WTADDR_LUA_PUSHBOOLEAN,
    WTADDR_LUA_PUSHNIL,
    WTADDR_LUA_TOSTRING,
    WTADDR_LUA_TONUMBER,
    WTADDR_LUA_TOBOOLEAN,
    WTADDR_LUA_GETTOP,
    WTADDR_LUA_ISNUMBER,
    WTADDR_LUA_ISSTRING,
    WTADDR_LUA_PUSHCCLOSURE,
    WTADDR_LUA_SETFIELD,
    WTADDR_LUA_STATE_PTR,
};

// ---------------------------------------------------------------------------
// Hookless-bridge pointers (resolved from [Addresses]; see the bridge section
// at the bottom of this file for what they are used for)
// ---------------------------------------------------------------------------

typedef void (*LUA_PUSHCCLOSURE)(void* L, int (*fn)(void*), int n);
typedef void (*LUA_SETFIELD)(void* L, int idx, const char* k);
typedef void (*LUA_GETFIELD)(void* L, int idx, const char* k);
// lua_getfield, verified by disassembly 2026-12-20 (index2adr + strlen +
// luaS_new + luaV_gettable + top+=0x18). Resolved in Initialize.
static LUA_GETFIELD p_lua_getfield = nullptr;
static LUA_PUSHCCLOSURE p_lua_pushcclosure = nullptr;
static LUA_SETFIELD     p_lua_setfield     = nullptr;
// Address OF the client's .data qword that holds the lua_State*.
static void**           g_lua_state_slot   = nullptr;

// ---------------------------------------------------------------------------
// Lua stack helpers (thin, checked wrappers over the resolved pointers)
// ---------------------------------------------------------------------------

void lua_pushstring(void* L, const string& str) {
    if (p_lua_pushstring && L) {
        p_lua_pushstring(L, str.c_str());
    }
}

void lua_pushboolean(void* L, bool value) {
    if (p_lua_pushboolean && L) {
        p_lua_pushboolean(L, value ? 1 : 0);
    }
}

void lua_pushnumber(void* L, double value) {
    if (p_lua_pushnumber && L) {
        p_lua_pushnumber(L, value);
    }
}

void lua_pushnil(void* L) {
    if (p_lua_pushnil && L) {
        p_lua_pushnil(L);
    }
}

string lua_tostring(void* L, int index) {
    if (!p_lua_tostring || !L) return "";
    // 3-arg lua_tolstring(L, idx, size_t* len); nullptr len is valid Lua 5.1.
    const char* ptr = p_lua_tostring(L, index, nullptr);
    return ptr ? string(ptr) : "";
}

double lua_tonumber(void* L, int index) {
    if (!p_lua_tonumber || !L) return 0.0;
    return p_lua_tonumber(L, index);
}

bool lua_toboolean(void* L, int index) {
    if (!p_lua_toboolean || !L) return false;
    return p_lua_toboolean(L, index) != 0;
}

int lua_gettop(void* L) {
    if (!p_lua_gettop || !L) return 0;
    return p_lua_gettop(L);
}

bool lua_isnumber(void* L, int index) {
    if (!p_lua_isnumber || !L) return false;
    return p_lua_isnumber(L, index) != 0;
}

bool lua_isstring(void* L, int index) {
    if (!p_lua_isstring || !L) return false;
    return p_lua_isstring(L, index) != 0;
}

// Pushes "ok" on success, or "error|" (preferring the translator's last
// recorded error over the generic fallback) on failure.
static void PushConfigureResult(void* L, bool ok, const string& fallbackError) {
    if (ok) {
        lua_pushstring(L, "ok");
        return;
    }
    string error = fallbackError;
    if (g_translator && !g_translator->GetLastError().empty()) {
        error = g_translator->GetLastError();
    }
    lua_pushstring(L, "error|" + error);
}

// ---------------------------------------------------------------------------
// The detour: WoWTranslate command handler
// ---------------------------------------------------------------------------
// Commands (unchanged wire protocol from the 1.12 UnitXP hook):
//   ("WoWTranslate", "ping") -> "pong"
//   ("WoWTranslate", "version") -> version string
//   ("WoWTranslate", "status") -> status string
//   ("WoWTranslate", "configure_google_free", [backend]) -> "ok" or "error|..."
//     backend: omit/"" for the auto fallback chain, or one of list_free_backends
//   ("WoWTranslate", "configure_custom", endpoint, apiKey, authHeader,
//    authScheme, template, path) -> "ok" or "error|..."
//   ("WoWTranslate", "provider_status") -> JSON status string
//   ("WoWTranslate", "list_free_backends") -> pipe-delimited backend ids
//   ("WoWTranslate", "last_error") -> last provider error
//   ("WoWTranslate", "translate_async", requestId, text, [sourceLang], [targetLang]) -> "ok" or "error|..."
//   ("WoWTranslate", "poll") -> "requestId|ok|translation" /
//     "requestId|error|message" or ""
//   ("WoWTranslate", "translate", text, [sourceLang], [targetLang]) -> translated text or "error|..."
// Anything else — including every normal GetBuildInfo() call — falls through
// to the original client function untouched.

// Bridge telemetry (bumped from the detour and the registration path,
// reported by the worker thread every 30s - see translator_core.cpp). Plain
// interlocked counters so any thread can bump them.
static volatile LONG g_bridgeDetourEntries = 0;  // detour invocations
static volatile LONG g_bridgePassthroughs  = 0;  // calls forwarded to original
static volatile LONG g_bridgeRegistrations = 0;  // successful global swaps

int detoured_GetBuildInfo(void* L) {
    // Call ordinal of this detour - used for the first-calls instrumentation
    // and to skip logging after call #3 so the hot path stays quiet.
    const LONG callNo = InterlockedIncrement(&g_bridgeDetourEntries);
    if (callNo <= 3) {
        LOG_INFO("detour: GetBuildInfo call #" + to_string(callNo)
                 + " entered (called from Lua, bridge active)");
    }
    try {
        // Fast path: a normal GetBuildInfo() call has no arguments on the
        // stack. Only calls with >= 1 arg are even candidates for inspection.
        // The !lua_isnumber guard matters: lua_isstring(L,1) is also true for
        // numbers, and lua_tostring on a number CONVERTS the slot in place -
        // which would mutate a value of the caller's frame. Real strings only.
        if (lua_gettop(L) >= 1 && lua_isstring(L, 1) && !lua_isnumber(L, 1)) {
            string cmd{ lua_tostring(L, 1) };
            if (cmd == "WoWTranslate") {
                LOG_DEBUG("WoWTranslate command intercepted via GetBuildInfo");
                if (lua_gettop(L) >= 2) {
                    string subcmd{ lua_tostring(L, 2) };
                    // PING - Check if DLL is loaded
                    if (subcmd == "ping") {
                        // "pong" means the translator is actually ready,
                        // not merely that the bridge exists - otherwise
                        // the addon reports the DLL available while every
                        // translation fails.
                        if (!g_translator || !g_translator->IsInitialized()) {
                            lua_pushstring(L, "error|translator not initialized");
                            return 1;
                        }
                        lua_pushstring(L, "pong");
                        LOG_DEBUG("Ping -> Pong");
                        return 1;
                    }
                    // VERSION - Get version string
                    else if (subcmd == "version") {
                        lua_pushstring(L, "WoWTranslate v0.24.0-1142 x64 - hookless bridge, SEH-guarded setup, no guessed-address probing");
                        return 1;
                    }
                    // STATUS - Get current status
                    else if (subcmd == "status") {
                        string status = "WoWTranslate: DLL Active, Translator ";
                        status += (g_translator && g_translator->IsInitialized()) ? "Ready" : "Not Ready";
                        if (g_translator) {
                            status += ", Provider: " + g_translator->GetProviderName();
                            status += ", Endpoint: " + g_translator->GetProviderEndpoint();
                            status += ", Pending: " + to_string(g_translator->GetPendingCount());
                            if (g_translator->GetLastHttpStatus() > 0) {
                                status += ", HTTP: " + to_string(g_translator->GetLastHttpStatus());
                            }
                            if (!g_translator->GetLastError().empty()) {
                                status += ", Last error: " + g_translator->GetLastError();
                            }
                        }
                        lua_pushstring(L, status);
                        return 1;
                    }
                    // CONFIGURE_GOOGLE_FREE - Switch to the free provider, either the auto
                    // fallback chain (no args) or pinned to one specific backend (3rd arg,
                    // one of list_free_backends - e.g. "gtx", "tw-ob").
                    else if (subcmd == "configure_google_free") {
                        string backend = lua_gettop(L) >= 3 ? lua_tostring(L, 3) : "";
                        if (!g_translator) {
                            g_translator = make_unique<TranslationClient>();
                        }
                        bool ok = g_translator->ConfigureGoogleFree(backend);
                        PushConfigureResult(L, ok, "failed to configure Google Free provider");
                        return 1;
                    }
                    // LIST_FREE_BACKENDS - Pipe-delimited list of valid backend ids
                    else if (subcmd == "list_free_backends") {
                        auto names = TranslationClient::GetFreeBackendNames();
                        string joined;
                        for (size_t i = 0; i < names.size(); ++i) {
                            if (i > 0) joined += "|";
                            joined += names[i];
                        }
                        lua_pushstring(L, joined);
                        return 1;
                    }
                    // CONFIGURE_CUSTOM - Point the translator at a user-supplied HTTPS JSON endpoint
                    else if (subcmd == "configure_custom") {
                        if (lua_gettop(L) < 3) {
                            lua_pushstring(L, "error|custom endpoint required");
                            return 1;
                        }
                        string endpoint{ lua_tostring(L, 3) };
                        string apiKey = lua_gettop(L) >= 4 ? lua_tostring(L, 4) : "";
                        string authHeader = lua_gettop(L) >= 5 ? lua_tostring(L, 5) : "Authorization";
                        string authScheme = lua_gettop(L) >= 6 ? lua_tostring(L, 6) : "Bearer";
                        string requestTemplate = lua_gettop(L) >= 7 ? lua_tostring(L, 7) : "";
                        string responsePath = lua_gettop(L) >= 8 ? lua_tostring(L, 8) : "translation";
                        if (!g_translator) {
                            g_translator = make_unique<TranslationClient>();
                        }
                        bool ok = g_translator->ConfigureCustomHttp(
                            endpoint, apiKey, authHeader, authScheme, requestTemplate, responsePath);
                        PushConfigureResult(L, ok, "failed to configure custom provider");
                        return 1;
                    }
                    // PROVIDER_STATUS - JSON status blob
                    else if (subcmd == "provider_status") {
                        if (!g_translator) {
                            lua_pushstring(L, "{\"provider\":\"google_free\",\"configured\":true,\"ready\":false,\"endpoint\":\"\",\"lastHttpStatus\":0}");
                        } else {
                            lua_pushstring(L, g_translator->GetProviderStatusJson());
                        }
                        return 1;
                    }
                    // LAST_ERROR - Most recent provider error message
                    else if (subcmd == "last_error") {
                        lua_pushstring(L, g_translator ? g_translator->GetLastError() : "");
                        return 1;
                    }
                    // TRANSLATE_ASYNC - Queue async translation request
                    else if (subcmd == "translate_async") {
                        if (lua_gettop(L) >= 4) {
                            string requestId{ lua_tostring(L, 3) };
                            string text{ lua_tostring(L, 4) };
                            string sourceLang = "zh";
                            string targetLang = "en";
                            if (lua_gettop(L) >= 6) {
                                sourceLang = lua_tostring(L, 5);
                                targetLang = lua_tostring(L, 6);
                            }
                            if (!g_translator || !g_translator->IsInitialized()) {
                                lua_pushstring(L, "error|translator not initialized");
                                return 1;
                            }
                            if (text.empty()) {
                                lua_pushstring(L, "error|empty text");
                                return 1;
                            }
                            if (g_translator->TranslateAsync(requestId, text, sourceLang, targetLang)) {
                                lua_pushstring(L, "ok");
                                LOG_DEBUG("Async translation queued: " + requestId + " (" + sourceLang + " -> " + targetLang + ")");
                            } else {
                                lua_pushstring(L, "error|failed to queue request");
                            }
                            return 1;
                        }
                        lua_pushstring(L, "error|requestId and text required");
                        return 1;
                    }
                    // POLL - Poll for completed translation
                    else if (subcmd == "poll") {
                        if (!g_translator) {
                            lua_pushstring(L, "");
                            return 1;
                        }
                        string requestId, translation, error;
                        if (g_translator->PollResult(requestId, translation, error)) {
                            // "id|ok|<translation>" / "id|error|<error>":
                            // only the first two separators are structural,
                            // so a translation containing '|' survives
                            // intact (the old id|text|error format
                            // truncated it at the first pipe).
                            string result = error.empty()
                                ? requestId + "|ok|" + translation
                                : requestId + "|error|" + error;
                            lua_pushstring(L, result);
                            LOG_DEBUG("Poll returned: " + requestId);
                        } else {
                            lua_pushstring(L, "");
                        }
                        return 1;
                    }
                    // TRANSLATE (synchronous) - For testing
                    else if (subcmd == "translate") {
                        if (lua_gettop(L) >= 3) {
                            string text{ lua_tostring(L, 3) };
                            string sourceLang = "zh";
                            string targetLang = "en";
                            if (lua_gettop(L) >= 5) {
                                sourceLang = lua_tostring(L, 4);
                                targetLang = lua_tostring(L, 5);
                            }
                            if (!g_translator || !g_translator->IsInitialized()) {
                                lua_pushstring(L, "error|translator not initialized");
                                return 1;
                            }
                            string result;
                            TranslationResult tr = g_translator->TranslateText(text, result, sourceLang, targetLang);
                            if (tr == TranslationResult::SUCCESS) {
                                lua_pushstring(L, result);
                                LOG_DEBUG("Sync translation: " + text + " -> " + result);
                            } else {
                                string error = "error|";
                                switch (tr) {
                                    case TranslationResult::NETWORK_ERROR:  error += "network error"; break;
                                    case TranslationResult::API_ERROR:     error += "API error"; break;
                                    case TranslationResult::ENCODING_ERROR: error += "encoding error"; break;
                                    case TranslationResult::TIMEOUT_ERROR:  error += "timeout"; break;
                                    case TranslationResult::INVALID_PARAMS:  error += "invalid parameters"; break;
                                    default: error += "unknown error"; break;
                                }
                                lua_pushstring(L, error);
                            }
                            return 1;
                        }
                        lua_pushstring(L, "error|text required");
                        return 1;
                    }
                    else {
                        string error = "error|unknown command: " + subcmd;
                        lua_pushstring(L, error);
                        return 1;
                    }
                } else {
                    lua_pushstring(L, "error|no subcommand specified");
                    return 1;
                }
            }
        }
    } catch (const exception& e) {
        string error = "WoWTranslate Exception: " + string(e.what());
        LOG_ERROR(error);
        lua_pushstring(L, "error|" + string(e.what()));
        return 1;
    } catch (...) {
        LOG_ERROR("WoWTranslate Unknown Exception");
        lua_pushstring(L, "error|unknown exception");
        return 1;
    }

    // Not our command - call the original GetBuildInfo for real.
    if (p_original_GetBuildInfo) {
        if (callNo <= 3) {
            LOG_INFO("detour: passthrough #" + to_string(callNo)
                     + " - calling original GetBuildInfo");
        }
        const int ret = p_original_GetBuildInfo(L);
        InterlockedIncrement(&g_bridgePassthroughs);
        if (callNo <= 3) {
            LOG_INFO("detour: original GetBuildInfo returned " + to_string(ret));
        }
        return ret;
    }
    // Should never happen: the hook is only installed with a valid original.
    return 0;
}

// ---------------------------------------------------------------------------
// The hookless bridge (v0.19): replace the Lua GLOBAL, not the code
// ---------------------------------------------------------------------------
// Field verdict from the v0.16-v0.18 rounds (FIX_NOTES.md has the full logs):
//   * the client's code pages are a READ-ONLY MAPPED view - every byte patch
//     is impossible (VirtualProtect fails with ERROR_INVALID_PARAMETER,
//     WriteProcessMemory with ERROR_NOACCESS 998);
//   * a DR0 hardware-breakpoint hook (armed on the main thread only) plus a
//     VEH makes the game die the moment you LOAD INTO THE WORLD - in ACTIVE
//     mode without a single detour entry, and in OBSERVER mode (context
//     completely untouched, game 100% vanilla behavior) still with traps=0:
//     the client's protection reacts to the armed debug register / the
//     foreign exception handler itself. Exceptions and debug registers are
//     therefore dead on this client.
//
// What still works: the client's OWN Lua C API. The client registers every
// script native (GetBuildInfo included) by calling
//     lua_pushcclosure(L, fn, 0);
//     lua_setfield(L, LUA_GLOBALSINDEX, name);      // -10002
// from its own registration loops. The bridge does exactly the same thing
// once, on the game's MAIN THREAD, to point the "GetBuildInfo" global at
// detoured_GetBuildInfo:
//
//   1. a window-proc subclass gives the DLL a callback ON the main thread:
//      the client pumps messages between frames, and while it pumps, its
//      Lua state is guaranteed idle (WoW runs all script code on the main
//      thread, between pumps). No thread suspension, no concurrent API use,
//      no loader-lock games - the freeze-and-suspend alternative would have
//      to guess a safe moment to interrupt the main thread; the message
//      pump IS the safe moment, provided by the game itself.
//   2. inside the callback: lua_pushcclosure(L, detoured_GetBuildInfo, 0)
//      and lua_setfield(L, -10002, "GetBuildInfo") - two calls into the
//      client's own unmodified code. The only memory that changes is an
//      entry in the Lua global table (a heap object the client itself
//      rewrites thousands of times); the equivalent of the Lua assignment
//      GetBuildInfo = <our function>.
//   3. the detour is a plain LUA_CFUNCTION: Lua calls it with a normal
//      return address pushed by the VM - no trampoline, no context
//      rewriting, nothing an integrity scan of the code pages could ever
//      notice. Every non-WoWTranslate call is forwarded to the original
//      GetBuildInfo through its untouched entry point.
//   4. the worker thread re-posts the registration message every 15 s
//      (WoWTranslateBridgeTick, translator_core.cpp), so a client-side
//      re-registration pass (glue cleanup at world load, /reload) cannot
//      silently orphan the bridge - the next tick simply installs it again.
//      Each swap is idempotent and takes microseconds.
//
// Net runtime footprint: zero code hooks, zero debug registers, zero
// exception handlers, zero client memory writes outside the Lua heap, one
// subclassed window proc. If any step fails, the DLL logs it and leaves
// the game running vanilla (the addon then reports "DLL not loaded").

static string ToHex(uint64_t v) {
    // v0.19.5: plain %llX. Two call sites glue their own "0x" before the
    // result (the bridge-registered and window-subclassed lines), and the
    // old "0x%llX" body made those print "0x0x20D4596F400" - the doubled
    // prefix seen throughout the live 2026-12-19 log. All other callers
    // rely on ToHex itself adding the prefix, so the prefix stays HERE and
    // the two gluing sites drop theirs below.
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)v);
    return string(buf);
}

// Bridge state
static HWND     g_bridgeWindow      = nullptr;   // client's main window
static WNDPROC  g_bridgeOrigProc    = nullptr;   // its previous wndproc
static bool     g_bridgeWinUnicode  = false;      // matched A/W subclass
static UINT     g_bridgeMsg        = 0;          // "do a registration pass"
static DWORD    g_bridgeMainThreadTid = 0;       // window owner = Lua thread
static volatile LONG g_bridgeRestoreDone = 0;    // 1 = global restored
static volatile LONG g_probeCleanupDone = 0;     // v0.19.13: probe global cleaned after swap #1

// Committed-executable-memory check for a function pointer (rejects a
// wrong RVA before it is ever called).
static bool IsExecutableAddress(void* p) {
    if (!p) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return false;
    return mbi.State == MEM_COMMIT
        && (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ
                           | PAGE_EXECUTE_READWRITE
                           | PAGE_EXECUTE_WRITECOPY)) != 0;
}

// Set by LooksLikeLuaState for the most recently validated L.
static bool g_lastLWasMainThread = false;

// v0.19.9: EMPIRICAL LAYOUT (replaces v0.19.8's two-pack guess - the v4.9
// field run proved the fixed tt@+0x08 gate is the blocker: the funnel saw
// tt8=50 yet 0 validated, while the code-proven global 0x2d20b20 FAILED
// "tt != LUA_TTHREAD at +0x08". This client RESTRUCTURED its lua_State:
// top@+0x28 (pushnumber/pushnil/gettop all start "48 8B 51 28"), ~0x18
// extra header bytes, tt elsewhere). The check is now empirical:
//   - top  : offset from the client's own lua_gettop code (ONE
//            [rcx+disp8] load - the live shape), else 0x28/0x10 candidates
//   - base : FOUND in the header (aligned pointer, L < base <= top)
//   - l_G  : FOUND by iterating the header's aligned pointer fields for
//            one whose [+0x10] is L (main_thread backlink) - the arbiter
//            a restructured header cannot break
// tt is never gated at a fixed offset.
struct LuaLayout { uint32_t top, base, lG; };
static const LuaLayout LAYOUT_A = { 0x10, 0x18, 0x20 };  // vanilla Lua 5.1
static LuaLayout g_derivedLayout = LAYOUT_A;
static bool g_haveDerivedLayout = false;
static LuaLayout g_lastLayout    = LAYOUT_A;

// Parse the gettop code: accept ONE or TWO "mov r64,[rcx+disp8]" loads
// (byte shape 48 8B modrm(mod=01, reg=any, rm=001) d8; the live gettop
// has exactly one - top@+0x28 - v0.19.8's two-load requirement never
// matched it). The first load is top; a second (when present) is base.
static bool DeriveLuaLayoutFromGetTop(const uint8_t* code, size_t n,
                                      LuaLayout& out) {
    uint32_t offT = 0, offB = 0;
    int loads = 0;
    size_t i = 0;
    while (i + 8 <= n && i < 48) {
        if (code[i] == 0x48 && code[i+1] == 0x8B
            && (code[i+2] & 0xC7) == 0x41) {   // mod=01 rm=001 -> [rcx+d8]
            uint32_t d = (uint32_t)(int8_t)code[i+3];
            if (loads == 0) offT = d;
            else if (loads == 1) offB = d;
            loads++;
            i += 4;
            if (loads >= 2) break;
            continue;
        }
        i++;
    }
    if (loads < 1 || !offT) return false;
    out.top = offT;
    out.base = offB;   // 0 = "find per candidate"
    out.lG = 0;
    return true;
}

// Sanity-check a candidate lua_State* EMPIRICALLY (Lua 5.1 family, x64):
// a sane top (from the code-derived offset or the classic candidates),
// a stack base found in the header (L < base <= top), and an l_G field
// whose [+0x10] backlinks to L (or, failing that, at least one readable
// non-self pointer field - an unusual state must still be usable and
// the SEH-probed first registration is the hard safety net).
// Every read is guarded by a committed-memory check first, so a wrong
// lua_state_ptr RVA is rejected instead of faulting.
static bool LooksLikeLuaState(void* L) {
    if (!IsValidMemoryAddress(L)) return false;
    uint8_t* p = static_cast<uint8_t*>(L);
    if (!IsValidMemoryAddress(p + 0x60)) return false;  // wide header read
    // candidate top offsets: the code-derived one first, then this
    // client's proven 0x28, then vanilla 0x10
    uint32_t topTry[3];
    int nTop = 0;
    if (g_haveDerivedLayout && g_derivedLayout.top)
        topTry[nTop++] = g_derivedLayout.top;
    topTry[nTop++] = 0x28;   // proven by pushnumber/pushnil/gettop bytes
    topTry[nTop++] = 0x10;   // vanilla
    for (int t = 0; t < nTop; t++) {
        uint32_t topOff = topTry[t];
        uint64_t top = *reinterpret_cast<uint64_t*>(p + topOff);
        if (!top || (top & 7)) continue;
        uint64_t Lu = reinterpret_cast<uint64_t>(L);
        if (top <= Lu || top - Lu > 0x100000) continue;
        // base: known offset, or FOUND - aligned pointer field with
        // L < base <= top (the live client's base FIELD is above top's)
        uint32_t baseOff = 0;
        uint64_t base = 0;
        if (g_haveDerivedLayout && g_derivedLayout.base
            && (uint32_t)t < 1) {
            baseOff = g_derivedLayout.base;
            base = *reinterpret_cast<uint64_t*>(p + baseOff);
        } else {
            for (uint32_t o = 0x08; o + 8 <= 0x60; o += 8) {
                if (o == topOff) continue;
                uint64_t v = *reinterpret_cast<uint64_t*>(p + o);
                if (!v || (v & 7)) continue;
                if (v <= Lu || v > top || top - v >= 0x100000) continue;
                base = v;
                baseOff = o;
                break;
            }
        }
        if (!base || base > top) continue;
        if (!IsValidMemoryAddress(reinterpret_cast<void*>(top))
            || !IsValidMemoryAddress(reinterpret_cast<void*>(base)))
            continue;
        // l_G: iterate the aligned pointer fields; [+0x10] == L is the
        // arbiter (v0.19.5: main_thread backlink). A field set that
        // fails it is still acceptable (unusual state) but flagged.
        g_lastLayout.top = topOff;
        g_lastLayout.base = baseOff;
        g_lastLayout.lG = 0;
        g_lastLWasMainThread = false;
        for (uint32_t off = 0x08; off + 8 <= 0x60; off += 8) {
            if (off == topOff || off == baseOff) continue;
            uint64_t lG = *reinterpret_cast<uint64_t*>(p + off);
            if (!lG || (lG & 0xF)) continue;
            if (lG == Lu) continue;
            if (!IsValidMemoryAddress(reinterpret_cast<void*>(lG))) continue;
            if (IsValidMemoryAddress(
                    reinterpret_cast<uint8_t*>(lG) + 0x17)) {
                uint64_t mainThread =
                    *reinterpret_cast<uint64_t*>(
                        reinterpret_cast<uint8_t*>(lG) + 0x10);
                if (mainThread == Lu) {
                    g_lastLWasMainThread = true;
                    g_lastLayout.lG = off;   // the REAL l_G for this state
                    return true;
                }
            }
        }
        // no backlinking field: accept if at least one other pointer
        // field is a readable non-self pointer (stack/env pointers) -
        // flagged unusual; the SEH-probed registration is the safety net
        for (uint32_t off = 0x08; off + 8 <= 0x60; off += 8) {
            if (off == topOff || off == baseOff) continue;
            uint64_t lG = *reinterpret_cast<uint64_t*>(p + off);
            if (!lG || (lG & 0xF) || lG == Lu) continue;
            if (IsValidMemoryAddress(reinterpret_cast<void*>(lG))) {
                g_lastLayout.lG = off;
                return true;
            }
        }
    }
    return false;
}

// Exactly one candidate: the ini pick. We never call guessed addresses
// (see the SEH guard note below); a wrong pick is a config error that
// must be fixed in WoWTranslate.ini, not probed around at runtime.
static void* g_pushcclosureFn = nullptr;
static void* g_pushcclosureProbeFailedForL = nullptr;  // latch is per lua_State
// true once the configured address passed the main-thread probe; only
// then may registration run.
static bool  g_pushcclosureValid = false;

// ---------------------------------------------------------------------------
// SEH guard for the three client calls the bridge makes during setup.
//
// History: v0.19.10-v0.19.13 recovered from faults in these calls with a
// vectored exception handler that longjmp()ed back into the probe frame.
// That is what crashed the client on 2026-12-20 (ERROR #132,
// 0xC0000028 STATUS_BAD_STACK): on x64, longjmp is not a register
// restore, it is RtlUnwindEx through every intermediate frame, and the
// unwind could not walk back through the client's frames to the setjmp
// frame. The recovery raised a second, unhandled exception.
//
// The replacement is deliberately boring:
//   * No VEH, no setjmp/longjmp, no calling guessed addresses. The only
//     functions ever called are the exact RVAs from WoWTranslate.ini,
//     after the signature/bounds checks in InitializeLuaInterface().
//   * Each call is wrapped in __try/__except (real SEH; supported by
//     MSVC and by clang with -fms-extensions, which both build scripts
//     use). If a configured address is wrong and faults, we log the
//     exception code/RIP and refuse to install the bridge instead of
//     taking the client down with us.
//   * Guarded functions contain no C++ objects with destructors, as
//     __try requires (MSVC C2712).
// ---------------------------------------------------------------------------
static DWORD g_lastGuardFaultCode = 0;
static void* g_lastGuardFaultRip  = nullptr;

static int GuardSehFilter(EXCEPTION_POINTERS* ep) {
    if (ep && ep->ExceptionRecord) {
        g_lastGuardFaultCode = ep->ExceptionRecord->ExceptionCode;
        g_lastGuardFaultRip  = ep->ExceptionRecord->ExceptionAddress;
    }
    // Only swallow hardware-style faults from the client call. Anything
    // else (breakpoints, C++ exceptions, guard-page stack growth) must
    // keep propagating so the client's own machinery still works.
    switch (g_lastGuardFaultCode) {
        case STATUS_ACCESS_VIOLATION:
        case STATUS_IN_PAGE_ERROR:
        case STATUS_ILLEGAL_INSTRUCTION:
        case STATUS_PRIVILEGED_INSTRUCTION:
        case STATUS_INTEGER_DIVIDE_BY_ZERO:
        case STATUS_FLOAT_DIVIDE_BY_ZERO:
        case STATUS_FLOAT_INVALID_OPERATION:
        case STATUS_DATATYPE_MISALIGNMENT:
            return EXCEPTION_EXECUTE_HANDLER;
        default:
            return EXCEPTION_CONTINUE_SEARCH;
    }
}

// runs `fn(L, original_GetBuildInfo, 0)` guarded; false if it faulted.
// The second argument is always a client-native function pointer, never
// our detour; the closure's f field is patched on the heap afterwards.
static bool GuardedCallPushCClosure(void* L, void* fnp) {
    if (!L || !fnp) return false;
    g_lastGuardFaultCode = 0;
    __try {
        LUA_PUSHCCLOSURE fn = reinterpret_cast<LUA_PUSHCCLOSURE>(fnp);
        fn(L, p_original_GetBuildInfo, 0);
    } __except (GuardSehFilter(GetExceptionInformation())) {
        return false;
    }
    return true;
}

// guarded setfield(L, -10002, key); false if it faulted
static bool GuardedCallSetfield(void* L, const char* key) {
    if (!L || !key || !p_lua_setfield) return false;
    g_lastGuardFaultCode = 0;
    __try {
        p_lua_setfield(L, -10002, key);
    } __except (GuardSehFilter(GetExceptionInformation())) {
        return false;
    }
    return true;
}

static bool GuardedCallGetfield(void* L, const char* key) {
    if (!L || !key || !p_lua_getfield) return false;
    g_lastGuardFaultCode = 0;
    __try {
        p_lua_getfield(L, -10002, key);
    } __except (GuardSehFilter(GetExceptionInformation())) {
        return false;
    }
    return true;
}

static bool GuardedCallPushNil(void* L) {
    if (!L || !p_lua_pushnil) return false;
    g_lastGuardFaultCode = 0;
    __try {
        p_lua_pushnil(L);
    } __except (GuardSehFilter(GetExceptionInformation())) {
        return false;
    }
    return true;
}

// runs `gettop(L)` guarded; returns -1 on fault, else the (int) result.
// Main thread only: lua_State is not thread-safe, and the old init-thread
// oracle raced the VM (and could call into a freed state on reload).
static int GuardedCallGettop(void* L) {
    if (!L || !p_lua_gettop) return -1;
    g_lastGuardFaultCode = 0;
    int n = -1;
    __try {
        n = p_lua_gettop(L);
    } __except (GuardSehFilter(GetExceptionInformation())) {
        return -1;
    }
    return n;
}

// ---------------------------------------------------------------------------
// v0.19.13: closure f-field patching (the heart of the new bridge).
//
// Live-code ground truth (decrypted bytes recovered from the 2026-12-19
// crash dumps, RVA 0x58f970 = the real lua_pushcclosure):
//     mov rdi, rdx              ; fn (2nd arg)
//     ...
//     call 0x59c4e0             ; luaF_newCclosure -> rax = new Closure
//     mov [rax+0x30], rdi       ; cl->c.f = fn   <- f sits at +0x30
//     ...
//     mov [rcx], rbp            ; TValue of the pushed closure: [+0] = cl
// (TValue stride is 24 bytes on this client: "add qword [rcx+0x28], 0x18",
// i.e. L->top at +0x28; the pushed TValue occupies [top-24, top)).
//
// So: push a CLIENT function (passes whatever pointer validation the
// obfuscator runs - the client itself does exactly this thousands of times),
// then walk the fresh closure object and overwrite every qword equal to that
// client function with our detour pointer. The client's registration path
// never sees a foreign pointer; the only foreign pointer in the process is
// one heap qword the client's own code never reads except when the VM calls
// the closure (which is the whole point of the bridge). All offsets are
// found per-closure, never assumed.
// ---------------------------------------------------------------------------
static const uint32_t kClosureScanBytes = 0x60;   // header + f + slack

static void* ReadTopValueClosure(void* L, uint32_t* outTopOff) {
    if (!L) return nullptr;
    uint8_t* p = static_cast<uint8_t*>(L);
    // L->top offset: code-derived (proven 0x28 on this client), then the
    // classic candidates. The value must be a readable pointer above L.
    uint32_t tryOffs[3];
    int n = 0;
    if (g_haveDerivedLayout && g_derivedLayout.top) tryOffs[n++] = g_derivedLayout.top;
    if (n == 0 || tryOffs[0] != 0x28) tryOffs[n++] = 0x28;
    tryOffs[n++] = 0x10;
    for (int t = 0; t < n; t++) {
        uint32_t off = tryOffs[t];
        if (!IsValidMemoryAddress(p + off + 7)) continue;
        uint64_t top = *reinterpret_cast<uint64_t*>(p + off);
        if (!top || (top & 7)) continue;
        // the Lua stack is a SEPARATE allocation on this client (not adjacent
        // to the state object) - only readability and alignment are required
        if (!IsValidMemoryAddress(reinterpret_cast<void*>(top - kClosureScanBytes)))
            continue;
        if (outTopOff) *outTopOff = off;
        // the pushed TValue occupies [top-24, top); its [+0] qword is the
        // GCObject pointer (the closure) - live code: "mov [rcx], rbp"
        uint64_t cl = *reinterpret_cast<uint64_t*>(top - 24);
        if (!cl || (cl & 7)) return nullptr;
        if (!IsValidMemoryAddress(reinterpret_cast<void*>(cl))) return nullptr;
        if (!IsValidMemoryAddress(reinterpret_cast<uint8_t*>(cl) + kClosureScanBytes - 1))
            return nullptr;
        return reinterpret_cast<void*>(cl);
    }
    return nullptr;
}

// Patch the closure's f field. Live-code evidence puts cl->c.f at +0x30
// (luaF_newCclosure result, "mov [rax+0x30], rdi" in lua_pushcclosure).
// The old code scanned/wrote 0x60 bytes and patched EVERY qword equal to
// the old pointer - an out-of-bounds heap write for a 0-upvalue closure,
// which is smaller than 0x60 bytes. Now: exactly one field, verified
// before and after the write; anything else is rejected untouched.
static const uint32_t kClosureFOffset = 0x30;
static int PatchClosureFunctionFields(void* cl, void* oldFn, void* newFn,
                                      uint32_t* outOffsets, int maxOffsets) {
    if (!cl || !oldFn || !newFn) return 0;
    uint8_t* p = static_cast<uint8_t*>(cl);
    if (!IsValidMemoryAddress(p + kClosureFOffset + 7)) return 0;
    uint64_t* field = reinterpret_cast<uint64_t*>(p + kClosureFOffset);
    if (*field != reinterpret_cast<uint64_t>(oldFn)) return 0;
    *field = reinterpret_cast<uint64_t>(newFn);
    if (*field != reinterpret_cast<uint64_t>(newFn)) return 0;
    if (outOffsets && maxOffsets > 0) outOffsets[0] = kClosureFOffset;
    return 1;
}

// v0.19.10: THE GETTOP ORACLE. lua_gettop(L) is the client's own,
// witness-confirmed (select's pick), side-effect-free pure function: it
// reads L->top and L->base and divides. If L is a real lua_State and
// gettop is the real function, the result is a small non-negative
// integer (the stack depth at rest, typically < 200). A wrong L or a
// wrong function gives a huge/negative value or faults - all caught by
// the SEH guard. This oracle validates the (L, gettop) PAIR before ANY
// registration call is attempted, on the init thread, harmlessly. It is
// ALSO re-run by every main-thread bridge pass (the stack depth is
// stable in-world; a state the oracle rejects is never registered).
static bool ProbeGettopOracle(void* L) {
    int n = GuardedCallGettop(L);
    return n >= 0 && n < 1024;
}

static uint64_t* TopSlot(void* L, uint32_t* outTopOff);

// Probe ONE lua_pushcclosure candidate.
// v0.19.13 contract (rewritten after the 22:14:52 anti-tamper crash):
//   - L must be oracle-validated (gettop plausible) - the caller checked.
//   - candidate must be committed executable memory.
//   - NO foreign function pointer is ever passed into the candidate: the
//     guarded call is candidate(L, original_GetBuildInfo, 0) - the same
//     pointer the client itself registers with. The 22:14 crash trap (a
//     deliberate obfuscator div-by-zero whose rdi held the offending pointer)
//     fired exactly because the old probe handed the candidate our detour.
//   - the pushcclosure call is SEH-guarded (see GuardSehFilter).
//   - behavioral acceptance, three steps:
//       1. gettop grows by exactly 1 (a real pushcclosure pushes);
//       2. the pushed TValue's [+0] qword is a readable object containing
//          the client function pointer we passed (a real CClosure; the
//          live-proven f offset is +0x30, but the scan is offset-agnostic);
//       3. the f field(s) patch to our detour and read back correctly.
//   - the patched closure is then parked in the throwaway global
//     "WoWTranslateProbe" via a guarded setfield - which also exercises the
//     setfield half under the same guard. The closure stays REACHABLE there
//     until the real swap has happened: the addon calls it once through the
//     client VM (phase B - see PerformBridgePass), which proves the exact
//     VM -> cl->c.f path the real swap relies on.
//   - fault reporting: the faulting RIP and exception code are captured for
//     the log line, so a rejected candidate names WHERE it faulted.
static bool ProbePushCClosure(void* L, void* candidate) {
    if (!L || !candidate) return false;
    if (!IsExecutableAddress(candidate)) return false;
    int topBefore = GuardedCallGettop(L);
    if (topBefore < 0) return false;      // state unreadable right now
    {
        // Field diagnostics: which state, how deep, and the exact bytes
        // at the candidate entry (signature check only verified 5).
        const uint8_t* cb = static_cast<const uint8_t*>(candidate);
        string bytes;
        if (IsValidMemoryAddress(cb + 15)) {
            for (int i = 0; i < 16; i++) {
                char tmp[4];
                snprintf(tmp, sizeof(tmp), "%02X ", cb[i]);
                bytes += tmp;
            }
        }
        LOG_INFO("pushcclosure probe: L=" + ToHex(reinterpret_cast<uint64_t>(L))
                 + " gettop=" + to_string(topBefore)
                 + " candidate bytes: " + bytes);
    }
    // Pre-test: pushnil + setfield on a junk global, step by step.
    // If THIS faults, L or lua_setfield is wrong. If it succeeds and
    // pushcclosure then faults, the fault is specific to the
    // closure-creation path (e.g. the client's foreign-call trap).
    {
        uint64_t* ts = TopSlot(L, nullptr);
        uint64_t saved = ts ? *ts : 0;
        auto faultNote = [&]() {
            return string(" fault code 0x")
                + ToHex(static_cast<uint64_t>(g_lastGuardFaultCode))
                + " RIP RVA 0x"
                + ToHex(static_cast<uint64_t>(
                      reinterpret_cast<uintptr_t>(g_lastGuardFaultRip)
                      - reinterpret_cast<uintptr_t>(g_clientModule)));
        };
        bool step1 = GuardedCallPushNil(L);
        int top1 = GuardedCallGettop(L);
        LOG_INFO(string("pre-test: pushnil ") + (step1 ? "OK" : "FAULTED")
                 + " gettop " + to_string(topBefore) + "->" + to_string(top1)
                 + (step1 ? "" : faultNote()));
        bool step2 = step1 && GuardedCallSetfield(L, "WoWTranslateProbeJunk");
        int top2 = GuardedCallGettop(L);
        LOG_INFO(string("pre-test: setfield ") + (step2 ? "OK" : "FAULTED")
                 + " gettop ->" + to_string(top2)
                 + (step2 ? "" : faultNote()));
        if (ts && *ts != saved) *ts = saved;
        bool preOk = step1 && step2 && top1 == topBefore + 1 && top2 == topBefore;
        LOG_INFO(string("pushcclosure probe: pushnil+setfield pre-test ")
                 + (preOk ? "OK (L and lua_setfield work)"
                          : "FAILED (see step lines above)"));
        if (!preOk) {
            // Dump the first 0x80 bytes of the supposed lua_State as
            // qwords so the real layout (top/base/l_G) can be identified
            // from the log instead of guessed.
            const uint64_t* q = static_cast<const uint64_t*>(L);
            for (int row = 0; row < 4; row++) {
                string line = "L dump +" + ToHex((uint64_t)(row * 0x20)) + ":";
                for (int col = 0; col < 4; col++) {
                    const uint64_t* slot = q + row * 4 + col;
                    line += " " + (IsValidMemoryAddress(slot)
                        ? ToHex(*slot) : string("<unreadable>"));
                }
                LOG_INFO(line);
            }
            return false;
        }
    }
    // pushcclosure half (guarded, client-side fn only)
    if (!GuardedCallPushCClosure(L, candidate)) {
        LOG_INFO("pushcclosure probe: candidate "
                 + ToHex(reinterpret_cast<uint64_t>(candidate))
                 + " FAULTED (code 0x"
                 + ToHex(static_cast<uint64_t>(g_lastGuardFaultCode))
                 + ", RIP "
                 + ToHex(reinterpret_cast<uint64_t>(g_lastGuardFaultRip))
                 + ", client RVA 0x"
                 + ToHex(static_cast<uint64_t>(
                       reinterpret_cast<uintptr_t>(g_lastGuardFaultRip)
                       - reinterpret_cast<uintptr_t>(g_clientModule)))
                 + ") - rejected");
        return false;
    }
    // behavioral check 1: the stack must have grown by exactly one
    int topAfter = GuardedCallGettop(L);
    if (topAfter != topBefore + 1) {
        LOG_INFO("pushcclosure probe: candidate "
                 + ToHex(reinterpret_cast<uint64_t>(candidate))
                 + " did not push (gettop " + to_string(topBefore) + " -> "
                 + to_string(topAfter) + ") - no-op stub, rejected");
        // if something WAS pushed (delta > 0), clean it up so the stack
        // stays balanced for the next candidate
        if (topAfter > topBefore) {
            if (GuardedCallSetfield(L, "WoWTranslateProbeJunk")) {
                // consumed one value into a junk global - nil it out
                if (p_lua_pushnil) p_lua_pushnil(L);
                GuardedCallSetfield(L, "WoWTranslateProbeJunk");
            }
        }
        return false;
    }
    // behavioral check 2 + 3: locate the new CClosure and patch its f field
    void* cl = ReadTopValueClosure(L, nullptr);
    if (!cl) {
        LOG_INFO("pushcclosure probe: candidate "
                 + ToHex(reinterpret_cast<uint64_t>(candidate))
                 + " pushed but the stack top holds no readable closure "
                   "object - rejected");
        return false;
    }
    uint32_t patchOffsets[8] = {};
    int patched = PatchClosureFunctionFields(
        cl, reinterpret_cast<void*>(p_original_GetBuildInfo),
        reinterpret_cast<void*>(&detoured_GetBuildInfo),
        patchOffsets, 8);
    if (patched <= 0) {
        LOG_INFO("pushcclosure probe: candidate "
                 + ToHex(reinterpret_cast<uint64_t>(candidate))
                 + " pushed a closure that does not reference the client "
                   "function (cl="
                 + ToHex(reinterpret_cast<uint64_t>(cl))
                 + ") - rejected");
        return false;
    }
    string offs;
    for (int i = 0; i < patched && i < 8; i++) {
        if (i) offs += ",";
        offs += "+0x" + ToHex(patchOffsets[i]);
    }
    // setfield half (guarded, same throwaway key) - parks the PATCHED
    // closure in a reachable global for the phase-B VM-call test
    if (!GuardedCallSetfield(L, "WoWTranslateProbe")) {
        LOG_INFO("pushcclosure probe: candidate "
                 + ToHex(reinterpret_cast<uint64_t>(candidate))
                 + " pushed+patched OK (f@" + offs
                 + ") but lua_setfield FAULTED (code 0x"
                 + ToHex(static_cast<uint64_t>(g_lastGuardFaultCode))
                 + ", RIP "
                 + ToHex(reinterpret_cast<uint64_t>(g_lastGuardFaultRip))
                 + ") - rejected");
        return false;
    }
    int topFinal = GuardedCallGettop(L);
    LOG_INFO("pushcclosure probe: candidate "
             + ToHex(reinterpret_cast<uint64_t>(candidate))
             + " SURVIVED (push delta=1, closure "
             + ToHex(reinterpret_cast<uint64_t>(cl))
             + ", f patched @" + offs
             + ", setfield OK, gettop " + to_string(topBefore) + "->"
             + to_string(topAfter) + "->" + to_string(topFinal)
             + ")");
    return true;
}

// v0.19.13: L->top pointer (same offset discovery as ReadTopValueClosure).
static uint64_t* TopSlot(void* L, uint32_t* outTopOff) {
    if (!L) return nullptr;
    uint8_t* p = static_cast<uint8_t*>(L);
    uint32_t tryOffs[3];
    int n = 0;
    if (g_haveDerivedLayout && g_derivedLayout.top) tryOffs[n++] = g_derivedLayout.top;
    if (n == 0 || tryOffs[0] != 0x28) tryOffs[n++] = 0x28;
    tryOffs[n++] = 0x10;
    for (int t = 0; t < n; t++) {
        uint32_t off = tryOffs[t];
        if (!IsValidMemoryAddress(p + off + 7)) continue;
        uint64_t top = *reinterpret_cast<uint64_t*>(p + off);
        if (!top || (top & 7)) continue;
        if (!IsValidMemoryAddress(reinterpret_cast<void*>(top))) continue;
        if (outTopOff) *outTopOff = off;
        return reinterpret_cast<uint64_t*>(p + off);
    }
    return nullptr;
}


// ---------------------------------------------------------------------------
// One-shot diagnostic dump: stop guessing addresses from scanner votes and
// look at the actual bytes. Writes WoWTranslate_dump.txt next to the DLL:
//   * 160 bytes of code at every configured lua_* / GetBuildInfo address
//     (disassemble offline to verify each function's identity)
//   * 0x200 bytes of the supposed lua_State as qwords
//   * every qword in the client image equal to L (real state slot hunt)
//   * heap hits for the GetBuildInfo native pointer (closure hunt: a
//     CClosure's f field holds exactly that value)
// Read-only memory access only; no client function is called here.
// ---------------------------------------------------------------------------
static void WriteDiagnosticDump(void* L) {
    static volatile LONG done = 0;
    if (InterlockedCompareExchange(&done, 1, 0) != 0) return;
    string dllPath = GetDllPath();
    size_t slash = dllPath.find_last_of("\\/");
    string dir = (slash == string::npos) ? "." : dllPath.substr(0, slash);
    string path = dir + "\\WoWTranslate_dump.txt";
    std::ofstream out(path, std::ios::trunc);
    if (!out) {
        LOG_ERROR("diagnostic dump: cannot open " + path);
        return;
    }
    auto hexBytes = [&](const char* name, const void* addr, size_t len) {
        out << name << " @ " << ToHex(reinterpret_cast<uint64_t>(addr))
            << " RVA 0x" << ToHex(static_cast<uint64_t>(
                   reinterpret_cast<uintptr_t>(addr)
                   - reinterpret_cast<uintptr_t>(g_clientModule))) << "\n";
        const uint8_t* b = static_cast<const uint8_t*>(addr);
        for (size_t i = 0; i < len; i += 16) {
            char line[128];
            int n = snprintf(line, sizeof(line), "  +%03zx:", i);
            for (size_t j = 0; j < 16 && i + j < len; j++) {
                if (IsValidMemoryAddress(b + i + j))
                    n += snprintf(line + n, sizeof(line) - n, " %02X", b[i + j]);
                else
                    n += snprintf(line + n, sizeof(line) - n, " ??");
            }
            out << line << "\n";
        }
    };
    struct NamedAddr { const char* name; const void* addr; };
    const NamedAddr addrs[] = {
        {"GetBuildInfo",    reinterpret_cast<const void*>(p_GetBuildInfo)},
        {"lua_pushstring",  reinterpret_cast<const void*>(p_lua_pushstring)},
        {"lua_pushnumber",  reinterpret_cast<const void*>(p_lua_pushnumber)},
        {"lua_pushboolean", reinterpret_cast<const void*>(p_lua_pushboolean)},
        {"lua_pushnil",     reinterpret_cast<const void*>(p_lua_pushnil)},
        {"lua_tolstring",   reinterpret_cast<const void*>(p_lua_tostring)},
        {"lua_tonumber",    reinterpret_cast<const void*>(p_lua_tonumber)},
        {"lua_toboolean",   reinterpret_cast<const void*>(p_lua_toboolean)},
        {"lua_gettop",      reinterpret_cast<const void*>(p_lua_gettop)},
        {"lua_isnumber",    reinterpret_cast<const void*>(p_lua_isnumber)},
        {"lua_isstring",    reinterpret_cast<const void*>(p_lua_isstring)},
        {"lua_pushcclosure",reinterpret_cast<const void*>(p_lua_pushcclosure)},
        {"lua_setfield",    reinterpret_cast<const void*>(p_lua_setfield)},
    };
    for (const auto& a : addrs) hexBytes(a.name, a.addr, 160);

    out << "\nlua_State candidate L=" << ToHex(reinterpret_cast<uint64_t>(L))
        << " slot=" << ToHex(reinterpret_cast<uint64_t>(g_lua_state_slot))
        << " RVA 0x" << ToHex(static_cast<uint64_t>(
               reinterpret_cast<uintptr_t>(g_lua_state_slot)
               - reinterpret_cast<uintptr_t>(g_clientModule))) << "\n";
    const uint64_t* q = static_cast<const uint64_t*>(L);
    for (int i = 0; i < 0x200 / 8; i += 4) {
        out << "  L+" << ToHex((uint64_t)(i * 8)) << ":";
        for (int c = 0; c < 4; c++) {
            const uint64_t* slot = q + i + c;
            out << " " << (IsValidMemoryAddress(slot) ? ToHex(*slot)
                                                      : string("<unreadable>"));
        }
        out << "\n";
    }

    // Scan writable sections of the client image for qwords equal to L.
    // (r5 VirtualQuery'd every qword of the whole image on the main
    // thread - millions of syscalls, froze the game.)
    out << "\nclient-image qwords == L:\n";
    out.flush();
    {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_clientModule);
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
            reinterpret_cast<uintptr_t>(g_clientModule) + dos->e_lfanew);
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        int hits = 0;
        for (int i = 0; i < nt->FileHeader.NumberOfSections && hits < 64; i++) {
            if (!(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
            const uint64_t* base = reinterpret_cast<const uint64_t*>(
                reinterpret_cast<uintptr_t>(g_clientModule)
                + sec[i].VirtualAddress);
            size_t count = sec[i].Misc.VirtualSize / 8;
            __try {
                for (size_t j = 0; j < count && hits < 64; j++) {
                    if (base[j] == reinterpret_cast<uint64_t>(L)) {
                        out << "  RVA 0x"
                            << ToHex(sec[i].VirtualAddress + j * 8) << "\n";
                        hits++;
                    }
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                out << "  (section " << i << " unreadable partway)\n";
            }
        }
        if (!hits) out << "  (none)\n";
    }
    out.flush();

    // Scan committed private heap for the GetBuildInfo native pointer.
    out << "\nheap qwords == GetBuildInfo native "
        << ToHex(reinterpret_cast<uint64_t>(p_GetBuildInfo)) << ":\n";
    {
        int hits = 0;
        uintptr_t addr = 0x10000;
        MEMORY_BASIC_INFORMATION mbi;
        while (addr < 0x7FFFFFFFFFFFULL && hits < 64 &&
               VirtualQuery(reinterpret_cast<void*>(addr), &mbi,
                            sizeof(mbi)) == sizeof(mbi)) {
            uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress)
                                  + mbi.RegionSize;
            bool readable = mbi.State == MEM_COMMIT
                && mbi.Type == MEM_PRIVATE
                && mbi.RegionSize <= 512u * 1024 * 1024
                && (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE))
                && !(mbi.Protect & PAGE_GUARD);
            if (readable) {
                const uint64_t* p = static_cast<const uint64_t*>(mbi.BaseAddress);
                size_t count = mbi.RegionSize / 8;
                __try {
                for (size_t i = 0; i < count && hits < 64; i++) {
                    if (p[i] == reinterpret_cast<uint64_t>(p_GetBuildInfo)) {
                        out << "  hit " << ToHex(reinterpret_cast<uint64_t>(p + i))
                            << " context:";
                        for (int c = -6; c <= 6; c++) {
                            const uint64_t* slot = p + i + c;
                            out << " " << (IsValidMemoryAddress(slot)
                                               ? ToHex(*slot)
                                               : string("<?>"));
                        }
                        out << "\n";
                        hits++;
                    }
                }
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    // region changed under us; move on
                }
            }
            if (regionEnd <= addr) break;
            addr = regionEnd;
        }
        if (!hits) out << "  (none)\n";
    }
    out.close();

    // Raw code region around the lua_* API cluster, for offline
    // disassembly. r6 dump proved every configured address is the real
    // function except lua_setfield: 0x58FE40 is lua_gettable (replaces
    // the key on the stack with the value, top unchanged - exactly the
    // observed pre-test behavior). The real lua_setfield/lua_settable
    // are in this region; identify them by structure, not scanner vote.
    {
        const uintptr_t regionRva = 0x58D000;
        const size_t regionLen = 0x5A0000 - regionRva;
        const uint8_t* region = reinterpret_cast<const uint8_t*>(
            reinterpret_cast<uintptr_t>(g_clientModule) + regionRva);
        string binPath = dir + "\\WoWTranslate_code.bin";
        std::ofstream bin(binPath, std::ios::binary | std::ios::trunc);
        if (bin) {
            __try {
                bin.write(reinterpret_cast<const char*>(region), regionLen);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
            }
            bin.close();
            LOG_INFO("diagnostic code region written: " + binPath
                     + " (RVA 0x58D000..0x5A0000)");
        }
    }
    LOG_INFO("diagnostic dump written: " + path);
}

// Probe the ONE configured lua_pushcclosure address, on the main thread.
// Earlier versions called up to 32 guessed addresses around the ini pick
// and relied on fault recovery to survive the wrong ones; that recovery
// is what crashed the client (see the SEH guard note). A failed probe
// now latches: we log once, restore the Lua stack top, and never retry
// until the client restarts with a corrected ini.
static bool ProbePushCClosureOnce(void* L) {
    if (g_pushcclosureValid) return true;
    // Latch per lua_State, not for the session: if the first pass ran
    // on the glue/login state, the real in-world state (a different L)
    // must still get its probe. Same L is never re-probed - repeatedly
    // tripping a client trap is asking for a tamper response.
    if (g_pushcclosureProbeFailedForL == L) return false;
    uint64_t* topSlot = TopSlot(L, nullptr);
    uint64_t savedTop = topSlot ? *topSlot : 0;
    void* cand = reinterpret_cast<void*>(p_lua_pushcclosure);
    LOG_INFO("pushcclosure probe: testing configured address "
             + ToHex(reinterpret_cast<uint64_t>(cand))
             + " on main thread " + to_string(GetCurrentThreadId()));
    if (ProbePushCClosure(L, cand)) {
        g_pushcclosureFn = cand;
        g_pushcclosureValid = true;
        return true;
    }
    if (topSlot && *topSlot != savedTop) *topSlot = savedTop;
    g_pushcclosureProbeFailedForL = L;
    LOG_ERROR("pushcclosure probe: configured address "
              + ToHex(reinterpret_cast<uint64_t>(cand))
              + " failed validation for this lua_State (L="
              + ToHex(reinterpret_cast<uint64_t>(L))
              + "). Bridge NOT installed for this state (game runs "
                "vanilla); a different L (world load / reload) will be "
                "probed again.");
    return false;
}

// v0.19.13: shared registration sequence used by every main-thread pass.
// Push a CLIENT function (never our detour - see the 22:14:52 trap), then
// patch the fresh closure's f field(s) on the heap, then setfield. The setfield
// installs the PATCHED closure as the named global: from then on the client VM
// calls cl->c.f -> our detour. Everything runs guarded; any fault unwinds via
// the SEH guard and reports false (the pass aborts).
// ---------------------------------------------------------------------------
// Bridge installation WITHOUT lua_pushcclosure.
//
// Field result (r8): lua_pushcclosure itself traps with
// STATUS_INTEGER_DIVIDE_BY_ZERO at client RVA 0x234DA66 (the obfuscator
// region) when called from this DLL, even with the client's own
// GetBuildInfo pointer as the function argument. Closure creation from
// foreign code is simply not available on this client.
//
// So don't create a closure. The client already registered GetBuildInfo
// as a CClosure in the globals table. Fetch it with lua_getfield
// (verified working: same family as the now-correct lua_setfield),
// verify its f field at +0x30 holds the original native, and patch
// that one qword to our detour. The VM then calls the detour for every
// GetBuildInfo() call; normal calls pass through to the original.
// Restore patches the same qword back. No closure is created, no
// global is replaced, nothing is left pointing into this DLL after
// restore.
// ---------------------------------------------------------------------------
static void* g_patchedClosure = nullptr;

// The VM validates C function pointers at call time: luaD_precall
// (0x594C70) calls 0x11E3850 with cl->c.f, which fatals with
// "Invalid function pointer" for any address outside the client image
// (field crash 2026-12-20 19:03, our detour in WoWTranslate.dll).
// So f must point inside WowClassic.exe. Use a 13-byte int3 padding
// cave at RVA 0x590393 (verified in the dumped code region) holding
// an absolute jump to the detour: mov rax, detour; jmp rax.
static const uintptr_t kCaveRva = 0x590393;
static const size_t kCaveSize = 13;
static uint8_t g_caveOriginal[kCaveSize] = {0};
static bool g_caveInstalled = false;

static void* CaveAddress() {
    return reinterpret_cast<uint8_t*>(g_clientModule) + kCaveRva;
}

static bool EnsureCaveInstalled() {
    if (g_caveInstalled) return true;
    uint8_t* cave = static_cast<uint8_t*>(CaveAddress());
    for (size_t i = 0; i < kCaveSize; i++) {
        if (cave[i] != 0xCC) {
            LOG_ERROR("bridge: cave at RVA 0x" + ToHex(kCaveRva)
                      + " is not int3 padding (byte "
                      + ToHex(cave[i]) + ") - refusing to write");
            return false;
        }
        g_caveOriginal[i] = cave[i];
    }
    uint8_t code[12];
    code[0] = 0x48; code[1] = 0xB8;              // mov rax, imm64
    uint64_t target = reinterpret_cast<uint64_t>(&detoured_GetBuildInfo);
    memcpy(code + 2, &target, 8);
    code[10] = 0xFF; code[11] = 0xE0;            // jmp rax
    DWORD oldProtect = 0;
    if (!VirtualProtect(cave, kCaveSize, PAGE_EXECUTE_READWRITE,
                        &oldProtect)) {
        LOG_ERROR("bridge: VirtualProtect on cave failed");
        return false;
    }
    memcpy(cave, code, sizeof(code));
    DWORD dummy = 0;
    VirtualProtect(cave, kCaveSize, oldProtect, &dummy);
    FlushInstructionCache(GetCurrentProcess(), cave, kCaveSize);
    g_caveInstalled = true;
    LOG_INFO("bridge: detour trampoline installed in client cave RVA 0x"
             + ToHex(kCaveRva));
    return true;
}

static void RemoveCave() {
    if (!g_caveInstalled) return;
    uint8_t* cave = static_cast<uint8_t*>(CaveAddress());
    DWORD oldProtect = 0;
    if (VirtualProtect(cave, kCaveSize, PAGE_EXECUTE_READWRITE,
                       &oldProtect)) {
        memcpy(cave, g_caveOriginal, kCaveSize);
        DWORD dummy = 0;
        VirtualProtect(cave, kCaveSize, oldProtect, &dummy);
        FlushInstructionCache(GetCurrentProcess(), cave, kCaveSize);
    }
    g_caveInstalled = false;
}

static bool PatchExistingGetBuildInfoClosure(void* L, bool patchToDetour) {
    uint64_t* topSlot = TopSlot(L, nullptr);
    uint64_t savedTop = topSlot ? *topSlot : 0;
    auto restoreTop = [&]() {
        if (topSlot && *topSlot != savedTop) *topSlot = savedTop;
    };
    int topBefore = GuardedCallGettop(L);
    if (topBefore < 0) return false;
    if (!GuardedCallGetfield(L, "GetBuildInfo")) {
        LOG_ERROR("bridge: lua_getfield(GetBuildInfo) faulted code 0x"
                  + ToHex(static_cast<uint64_t>(g_lastGuardFaultCode))
                  + " RIP RVA 0x"
                  + ToHex(static_cast<uint64_t>(
                        reinterpret_cast<uintptr_t>(g_lastGuardFaultRip)
                        - reinterpret_cast<uintptr_t>(g_clientModule))));
        restoreTop();
        return false;
    }
    if (GuardedCallGettop(L) != topBefore + 1) {
        LOG_ERROR("bridge: lua_getfield did not push exactly one value");
        restoreTop();
        return false;
    }
    void* cl = ReadTopValueClosure(L, nullptr);
    restoreTop();
    if (!cl) {
        LOG_ERROR("bridge: GetBuildInfo global is not a readable closure");
        return false;
    }
    uint64_t* fField = reinterpret_cast<uint64_t*>(
        static_cast<uint8_t*>(cl) + kClosureFOffset);
    if (!IsValidMemoryAddress(fField)) return false;
    if (patchToDetour && !EnsureCaveInstalled()) return false;
    void* wantOld = patchToDetour
        ? reinterpret_cast<void*>(p_original_GetBuildInfo)
        : CaveAddress();
    void* wantNew = patchToDetour
        ? CaveAddress()
        : reinterpret_cast<void*>(p_original_GetBuildInfo);
    if (*fField == reinterpret_cast<uint64_t>(wantNew)) {
        g_patchedClosure = cl;
        return true;   // already in the desired state
    }
    if (*fField != reinterpret_cast<uint64_t>(wantOld)) {
        LOG_ERROR("bridge: GetBuildInfo closure f field is "
                  + ToHex(*fField) + ", expected "
                  + ToHex(reinterpret_cast<uint64_t>(wantOld))
                  + " - refusing to patch");
        return false;
    }
    *fField = reinterpret_cast<uint64_t>(wantNew);
    if (*fField != reinterpret_cast<uint64_t>(wantNew)) return false;
    g_patchedClosure = cl;
    LOG_INFO(string("bridge: GetBuildInfo closure ")
             + ToHex(reinterpret_cast<uint64_t>(cl))
             + (patchToDetour ? " f patched -> detour"
                              : " f restored -> original native"));
    return true;
}

static bool RestoreOriginalGlobal(void* L) {
    bool ok = PatchExistingGetBuildInfoClosure(L, false);
    if (ok) RemoveCave();
    return ok;
}

// Runs ON THE MAIN THREAD (message pump). L is re-read fresh from the
// client global every time.

// ---------------------------------------------------------------------------
// Globals channel bridge (v0.24).
//
// Every closure-based route is closed on this client, proven in the field:
//   * lua_pushcclosure traps (divide-by-zero, RVA 0x234DA66) when called
//     from this DLL;
//   * a foreign cl->c.f fatals at call time ("Invalid function pointer",
//     validator RVA 0x11E3850);
//   * code pages are a read-only MEM_MAPPED view, so no cave trampoline
//     can be written (VirtualProtect fails, r10 log 2026-12-20).
//
// What works: lua_getfield / lua_setfield / lua_pushstring / lua_tolstring
// (all verified by disassembly + field pre-tests) called on the main
// thread from the window-proc subclass. So the bridge is three globals:
//   WoWTranslateCmd   addon -> DLL, one command string, DLL clears it
//   WoWTranslateState DLL -> addon, \x01-separated status fields
//   WoWTranslatePoll  DLL -> addon, one completed result, addon clears it
// The addon's Compat shim exposes this as the old synchronous UnitXP()
// API using cached state + a Lua-side command queue.
// ---------------------------------------------------------------------------
static bool ReadGlobalString(void* L, const char* name, string& out) {
    out.clear();
    uint64_t* topSlot = TopSlot(L, nullptr);
    uint64_t savedTop = topSlot ? *topSlot : 0;
    bool ok = false;
    if (GuardedCallGetfield(L, name)) {
        __try {
            if (lua_isstring(L, -1)) {
                out = lua_tostring(L, -1);
                ok = true;
            }
        } __except (GuardSehFilter(GetExceptionInformation())) {
            ok = false;
        }
    }
    if (topSlot) *topSlot = savedTop;
    return ok;
}

static bool WriteGlobalString(void* L, const char* name,
                              const string& value) {
    uint64_t* topSlot = TopSlot(L, nullptr);
    uint64_t savedTop = topSlot ? *topSlot : 0;
    bool ok = false;
    __try {
        lua_pushstring(L, value);
        ok = GuardedCallSetfield(L, name);
    } __except (GuardSehFilter(GetExceptionInformation())) {
        ok = false;
    }
    if (topSlot) *topSlot = savedTop;
    return ok;
}

static void ClearGlobal(void* L, const char* name) {
    uint64_t* topSlot = TopSlot(L, nullptr);
    uint64_t savedTop = topSlot ? *topSlot : 0;
    if (GuardedCallPushNil(L)) GuardedCallSetfield(L, name);
    if (topSlot) *topSlot = savedTop;
}

static vector<string> SplitChannel(const string& s, size_t maxParts) {
    vector<string> parts;
    size_t pos = 0;
    while (parts.size() + 1 < maxParts) {
        size_t sep = s.find('\x01', pos);
        if (sep == string::npos) break;
        parts.push_back(s.substr(pos, sep - pos));
        pos = sep + 1;
    }
    parts.push_back(s.substr(pos));
    return parts;
}

static void ProcessChannelCommand(const string& cmd) {
    auto parts = SplitChannel(cmd, 9);
    if (parts.empty()) return;
    const string& sub = parts[0];
    auto arg = [&](size_t i) -> string {
        return i < parts.size() ? parts[i] : string();
    };
    if (sub == "translate_async") {
        // id, text, from, to (text may contain any bytes except \x01)
        if (g_translator && g_translator->IsInitialized()
            && !arg(2).empty()) {
            g_translator->TranslateAsync(arg(1), arg(2),
                                         arg(3).empty() ? "zh" : arg(3),
                                         arg(4).empty() ? "en" : arg(4));
        }
    } else if (sub == "configure_google_free") {
        if (!g_translator) g_translator = make_unique<TranslationClient>();
        g_translator->ConfigureGoogleFree(arg(1));
    } else if (sub == "configure_custom") {
        if (!g_translator) g_translator = make_unique<TranslationClient>();
        g_translator->ConfigureCustomHttp(
            arg(1), arg(2),
            arg(3).empty() ? "Authorization" : arg(3),
            arg(4).empty() ? "Bearer" : arg(4), arg(5),
            arg(6).empty() ? "translation" : arg(6));
    }
}

static string BuildChannelState() {
    const char sep = '\x01';
    string state;
    state += (g_translator && g_translator->IsInitialized())
                 ? "pong" : "error|translator not initialized";
    state += sep;
    state += "WoWTranslate v0.24.0-1142 x64 - globals channel bridge";
    state += sep;
    state += g_translator ? g_translator->GetProviderStatusJson()
                          : "{\"provider\":\"google_free\",\"configured\":true,\"ready\":false,\"endpoint\":\"\",\"lastHttpStatus\":0}";
    state += sep;
    state += g_translator ? g_translator->GetLastError() : "";
    state += sep;
    auto names = TranslationClient::GetFreeBackendNames();
    for (size_t i = 0; i < names.size(); ++i) {
        if (i > 0) state += "|";
        state += names[i];
    }
    return state;
}

static void PollChannel() {
    static DWORD lastPoll = 0;
    static DWORD lastState = 0;
    static bool announced = false;
    DWORD now = GetTickCount();
    if (now - lastPoll < 25) return;
    lastPoll = now;
    if (!g_lua_state_slot) return;
    void* L = *reinterpret_cast<void**>(g_lua_state_slot);
    if (!L || GuardedCallGettop(L) < 0) return;

    string cmd;
    if (ReadGlobalString(L, "WoWTranslateCmd", cmd) && !cmd.empty()) {
        ClearGlobal(L, "WoWTranslateCmd");
        ProcessChannelCommand(cmd);
    }
    string existing;
    bool hasPoll = ReadGlobalString(L, "WoWTranslatePoll", existing)
                   && !existing.empty();
    if (!hasPoll && g_translator) {
        string requestId, translation, error;
        if (g_translator->PollResult(requestId, translation, error)) {
            string result = error.empty()
                ? requestId + "|ok|" + translation
                : requestId + "|error|" + error;
            WriteGlobalString(L, "WoWTranslatePoll", result);
        }
    }
    if (now - lastState >= 500) {
        lastState = now;
        if (WriteGlobalString(L, "WoWTranslateState",
                              BuildChannelState()) && !announced) {
            announced = true;
            LOG_INFO("Bridge registered (globals channel): "
                     "WoWTranslateState/Cmd/Poll live on main thread");
        }
    }
}

static void PerformBridgePass(bool restore) {
    if (!g_lua_state_slot) return;
    void* L = *g_lua_state_slot;
    // v0.19.11: the ORACLE vets every pass, not the structural check. The
    // 21:19/21:23 field runs showed LooksLikeLuaState rejects this client's
    // real state (restructured header - stack not contiguous with the
    // object, backlink rarely present); gating the pass on it left the
    // bridge dead on a live state. The gettop oracle is the real-world
    // validator: gettop(L) in [0,1024) proves the (L, gettop) pair, which
    // is the pair the bridge actually uses. LooksLikeLuaState runs as a
    // pure diagnostic (logged once, never vetoes).
    if (!L || !ProbeGettopOracle(L)) {
        static LONG oracleSkips = 0;
        const LONG w = InterlockedIncrement(&oracleSkips);
        if (w <= 3) {
            LOG_WARNING("Bridge pass skipped: gettop oracle rejected the "
                        "current state (mid-reload, transient, or wrong "
                        "lua_state_ptr/lua_gettop RVA) - will retry on the "
                        "next pass");
        }
        return;
    }
    {
        static LONG structuralNotes = 0;
        if (!LooksLikeLuaState(L)) {
            const LONG w = InterlockedIncrement(&structuralNotes);
            if (w <= 1) {
                LOG_INFO("Bridge pass note: the structural state check "
                         "does not recognize this state (restructured "
                         "header - diagnostic only; the gettop oracle is "
                         "the validator, and it passed)");
            }
        }
    }
    if (!g_lastLWasMainThread) {
        // v0.19.5: diagnostics for the L->l_G->main_thread backlink (a
        // non-main state accepted by the header checks - coroutine or a
        // client VM layout shift). The pass proceeds; the log carries the
        // flag so a field report can rule the class of failure in/out.
        static LONG backlinkWarned = 0;
        const LONG w = InterlockedIncrement(&backlinkWarned);
        if (w <= 3) {
            LOG_WARNING("Bridge pass note: L fails the main-thread backlink "
                        "(L->l_G->main_thread != L) - if commands do not "
                        "arrive, capture WoWTranslate_debug.log and the "
                        "RtScan v4.6 sweep line for this session");
        }
    }
    if (restore) {
        if (!g_patchedClosure) return;   // nothing was ever swapped
        if (RestoreOriginalGlobal(L)) {
            InterlockedExchange(&g_bridgeRestoreDone, 1);
            LOG_INFO("Bridge restored: GetBuildInfo global points at the "
                     "original native again (DLL unload)");
        } else {
            LOG_ERROR("Bridge restore pass faulted (guarded; the game "
                      "keeps running) - the stale global would crash on "
                      "the next GetBuildInfo call if this DLL unloads");
        }
        return;
    }
    PollChannel();
    return;
}

static LRESULT CALLBACK WoWTranslateBridgeWndProcW(HWND hwnd, UINT msg,
                                                   WPARAM wp, LPARAM lp) {
    if (msg == g_bridgeMsg) {
        PerformBridgePass(wp != 0);
        return 0;
    }
    PollChannel();
    if (msg == WM_NCDESTROY) {
        // window is dying (client shutdown): stop posting, do nothing else
        g_bridgeWindow = nullptr;
    }
    return CallWindowProcW(g_bridgeOrigProc, hwnd, msg, wp, lp);
}

static LRESULT CALLBACK WoWTranslateBridgeWndProcA(HWND hwnd, UINT msg,
                                                   WPARAM wp, LPARAM lp) {
    if (msg == g_bridgeMsg) {
        PerformBridgePass(wp != 0);
        return 0;
    }
    PollChannel();
    if (msg == WM_NCDESTROY) {
        g_bridgeWindow = nullptr;
    }
    return CallWindowProcA(g_bridgeOrigProc, hwnd, msg, wp, lp);
}

// Find the client's main window: a top-level window of this process. The
// game's render window is the big visible one (GxWindowClass); tooltips or
// helper windows are skipped by preferring visible windows and the largest
// client area.
struct FindWindowCtx {
    DWORD  pid = 0;
    HWND   best = nullptr;
    bool   bestVisible = false;
    LONG64 bestArea = 0;
};

static BOOL CALLBACK FindClientWindowEnum(HWND hwnd, LPARAM lp) {
    FindWindowCtx* ctx = reinterpret_cast<FindWindowCtx*>(lp);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != ctx->pid) return TRUE;
    if (GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;  // owned: no
    bool visible = IsWindowVisible(hwnd) != FALSE;
    RECT rc{};
    LONG64 area = 0;
    if (GetClientRect(hwnd, &rc) && rc.right > rc.left && rc.bottom > rc.top)
        area = (LONG64)(rc.right - rc.left) * (rc.bottom - rc.top);
    if (!ctx->best
        || (visible && !ctx->bestVisible)
        || (visible == ctx->bestVisible && area > ctx->bestArea)) {
        ctx->best = hwnd;
        ctx->bestVisible = visible;
        ctx->bestArea = area;
    }
    return TRUE;
}

static HWND FindClientWindow() {
    FindWindowCtx ctx;
    ctx.pid = GetCurrentProcessId();
    EnumWindows(FindClientWindowEnum, reinterpret_cast<LPARAM>(&ctx));
    return ctx.best;
}

// Subclass the client's window and request the first registration pass.
// Returns false when the window (or subclass) is unavailable - the init
// thread retries via WoWTranslateBridgeTick.
static bool EnsureWindowBridge() {
    if (g_bridgeWindow && IsWindow(g_bridgeWindow)) {
        return true;    // already subclassed
    }
    // Init thread and keeper tick can both land here; only one installs.
    // (Double-subclassing would record our own proc as the "original"
    // and recurse forever.)
    static volatile LONG installing = 0;
    if (InterlockedCompareExchange(&installing, 1, 0) != 0) return false;
    struct InstallGuard {
        volatile LONG* flag;
        ~InstallGuard() { InterlockedExchange(flag, 0); }
    } guard{&installing};

    if (!g_bridgeMsg) {
        g_bridgeMsg = RegisterWindowMessageW(L"WoWTranslateBridge");
        if (!g_bridgeMsg) g_bridgeMsg = WM_USER + 0x5157;    // fallback id
    }
    HWND hwnd = FindClientWindow();
    if (!hwnd) return false;

    const bool unicode = IsWindowUnicode(hwnd) != FALSE;
    WNDPROC orig = reinterpret_cast<WNDPROC>(unicode
        ? GetWindowLongPtrW(hwnd, GWLP_WNDPROC)
        : GetWindowLongPtrA(hwnd, GWLP_WNDPROC));
    if (!orig) return false;
    if (orig == &WoWTranslateBridgeWndProcW ||
        orig == &WoWTranslateBridgeWndProcA) {
        g_bridgeWindow = hwnd;   // already ours
        return true;
    }
    // Publish orig/window BEFORE installing our proc, so a dispatch on
    // the window thread can never call through a null original.
    g_bridgeOrigProc = orig;
    g_bridgeWinUnicode = unicode;
    g_bridgeWindow = hwnd;
    g_bridgeMainThreadTid = GetWindowThreadProcessId(hwnd, nullptr);
    LONG_PTR prev = unicode
        ? SetWindowLongPtrW(hwnd, GWLP_WNDPROC,
                            reinterpret_cast<LONG_PTR>(&WoWTranslateBridgeWndProcW))
        : SetWindowLongPtrA(hwnd, GWLP_WNDPROC,
                            reinterpret_cast<LONG_PTR>(&WoWTranslateBridgeWndProcA));
    if (!prev) {
        g_bridgeWindow = nullptr;
        g_bridgeOrigProc = nullptr;
        return false;
    }
    char cls[64] = {0};
    GetClassNameA(hwnd, cls, sizeof(cls) - 1);
    LOG_INFO(string("Client window subclassed: ") + ToHex(reinterpret_cast<uint64_t>(hwnd))
             + " class '" + cls + "' (owned by thread " + to_string(g_bridgeMainThreadTid)
             + "); bridge registration requested");
    PostMessageW(hwnd, g_bridgeMsg, 0, 0);    // first pass on the next pump
    return true;
}

// ---------------------------------------------------------------------------
// Bridge telemetry + keeper tick (called from the translator worker thread)
// ---------------------------------------------------------------------------

extern "C" const char* WoWTranslateBridgeTelemetry()
{
    static char buf[256];
    uint64_t L = 0;
    if (g_lua_state_slot && IsValidMemoryAddress(g_lua_state_slot)) {
        L = *reinterpret_cast<uint64_t*>(g_lua_state_slot);
    }
    snprintf(buf, sizeof(buf),
             "registered=%d detourEntries=%ld passthroughs=%ld L=0x%llX window=%p",
             (int)g_bridgeRegistrations, (long)g_bridgeDetourEntries,
             (long)g_bridgePassthroughs, (unsigned long long)L,
             (void*)g_bridgeWindow);
    return buf;
}

// Re-request a registration pass (idempotent; also re-establishes the
// subclass after a failed attempt). Called every 15 s by the worker thread.
extern "C" void WoWTranslateBridgeTick()
{
    // init failed: stay passive, never subclass (v0.19.5: also covers the
    // probe failing - no survivor, no bridge, the game stays vanilla)
    // v0.19.13: no g_pushcclosureValid gate here any more - the probe itself
    // runs inside the main-thread pass, so the tick must reach it.
    if (!g_initialized) return;
    if (g_bridgeWindow && IsWindow(g_bridgeWindow)) {
        PostMessageW(g_bridgeWindow, g_bridgeMsg, 0, 0);
    } else {
        g_bridgeWindow = nullptr;
        EnsureWindowBridge();
    }
}

// ---------------------------------------------------------------------------
// Init / cleanup
// ---------------------------------------------------------------------------

bool InitializeLuaInterface() {
    if (g_initialized) {
        LOG_WARNING("Lua interface already initialized");
        return true;
    }
    LOG_INFO("Initializing WoWTranslate Lua interface (WoW 1.14.2 x64, "
              "hookless bridge)...");

    // Locate the client module. The 1.14.2 Classic Era client executable is
    // WowClassic.exe; keep a fallback for renamed copies.
    const wchar_t* candidates[] = { L"WowClassic.exe", L"Wow.exe", L"WowClassicT.exe" };
    for (const wchar_t* name : candidates) {
        g_clientModule = GetModuleHandleW(name);
        if (g_clientModule) {
            char narrow[64] = {0};
            WideCharToMultiByte(CP_UTF8, 0, name, -1, narrow, sizeof(narrow) - 1, nullptr, nullptr);
            LOG_INFO(string("Client module found: ") + narrow);
            break;
        }
    }
    if (!g_clientModule) {
        LOG_ERROR("WowClassic.exe module not found in this process - not running inside "
                  "the WoW 1.14.2 client? Lua hook not installed.");
        return false;
    }

    // Pull address overrides from WoWTranslate.ini next to the DLL (values
    // present there win over the compiled-in WTADDR_* defaults).
    LoadAddressesFromIni("", g_addresses);

    if (!AddressTableComplete(g_addresses)) {
        LOG_ERROR("Client address table incomplete - missing: "
                  + AddressTableMissingReport(g_addresses)
                  + ". Fill the [Addresses] section of WoWTranslate.ini next to "
                    "WoWTranslate.dll (run the updated RtScan v4 - it fills all "
                    "14 entries - or see PORTING_NOTES.md) and restart the client.");
        return false;
    }

    uintptr_t base = reinterpret_cast<uintptr_t>(g_clientModule);
    LOG_INFO("Client image base: " + ToHex(base));

    p_GetBuildInfo    = reinterpret_cast<LUA_CFUNCTION>(base + g_addresses.getBuildInfo);
    p_lua_pushstring  = reinterpret_cast<LUA_PUSHSTRING>(base + g_addresses.luaPushString);
    p_lua_pushnumber  = reinterpret_cast<LUA_PUSHNUMBER>(base + g_addresses.luaPushNumber);
    p_lua_pushboolean = reinterpret_cast<LUA_PUSHBOOLEAN>(base + g_addresses.luaPushBoolean);
    p_lua_pushnil     = reinterpret_cast<LUA_PUSHNIL>(base + g_addresses.luaPushNil);
    p_lua_tostring    = reinterpret_cast<LUA_TOSTRING>(base + g_addresses.luaToString);
    p_lua_tonumber   = reinterpret_cast<LUA_TONUMBER>(base + g_addresses.luaToNumber);
    p_lua_toboolean   = reinterpret_cast<LUA_TOBOOLEAN>(base + g_addresses.luaToBoolean);
    p_lua_gettop      = reinterpret_cast<LUA_GETTOP>(base + g_addresses.luaGetTop);
    p_lua_isnumber    = reinterpret_cast<LUA_ISNUMBER>(base + g_addresses.luaIsNumber);
    p_lua_isstring    = reinterpret_cast<LUA_ISSTRING>(base + g_addresses.luaIsString);
    p_lua_pushcclosure = reinterpret_cast<LUA_PUSHCCLOSURE>(base + g_addresses.luaPushCclosure);
    p_lua_setfield     = reinterpret_cast<LUA_SETFIELD>(base + g_addresses.luaSetfield);
    // lua_getfield: verified RVA 0x58F0E0 (disassembly 2026-12-20).
    p_lua_getfield     = reinterpret_cast<LUA_GETFIELD>(base + 0x58F0E0);
    g_lua_state_slot   = reinterpret_cast<void**>(base + g_addresses.luaStatePtr);

    LOG_INFO("GetBuildInfo native      : " + ToHex(reinterpret_cast<uint64_t>(p_GetBuildInfo)));
    LOG_INFO("lua_pushcclosure         : " + ToHex(reinterpret_cast<uint64_t>(p_lua_pushcclosure)));
    LOG_INFO("lua_setfield             : " + ToHex(reinterpret_cast<uint64_t>(p_lua_setfield)));
    LOG_INFO("lua_State* global slot   : " + ToHex(reinterpret_cast<uint64_t>(g_lua_state_slot)));

    // Every RVA must land inside the client image. A typo'd or stale ini
    // (or an absolute VA pasted where an RVA belongs) otherwise becomes
    // a call/dereference of arbitrary memory.
    {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        uint32_t imageSize = 0;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
                base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE)
                imageSize = nt->OptionalHeader.SizeOfImage;
        }
        const uint64_t rvas[] = {
            g_addresses.getBuildInfo, g_addresses.luaPushString,
            g_addresses.luaPushNumber, g_addresses.luaPushBoolean,
            g_addresses.luaPushNil, g_addresses.luaToString,
            g_addresses.luaToNumber, g_addresses.luaToBoolean,
            g_addresses.luaGetTop, g_addresses.luaIsNumber,
            g_addresses.luaIsString, g_addresses.luaPushCclosure,
            g_addresses.luaSetfield, g_addresses.luaStatePtr,
        };
        for (uint64_t rva : rvas) {
            if (!imageSize || rva >= imageSize) {
                LOG_ERROR("An [Addresses] RVA (" + ToHex(rva) + ") lies "
                          "outside the client image (size "
                          + ToHex(imageSize) + ") - wrong ini for this "
                          "build. Bridge NOT installed.");
                return false;
            }
        }
        // Signature check for the one function whose identity caused
        // repeated crashes: lua_pushcclosure at 0x58f970 on
        // 1.14.2.42597 starts with "mov [rsp+8], rbx" (48 89 5C 24 08).
        // The interior label 0x58f9f0 that earlier versions called does
        // not. If the bytes don't match, refuse rather than call it.
        static const uint8_t kPushCClosureSig[] = {0x48,0x89,0x5C,0x24,0x08};
        const uint8_t* pc = reinterpret_cast<const uint8_t*>(p_lua_pushcclosure);
        if (!IsValidMemoryAddress(pc + sizeof(kPushCClosureSig) - 1) ||
            memcmp(pc, kPushCClosureSig, sizeof(kPushCClosureSig)) != 0) {
            LOG_ERROR("lua_pushcclosure signature mismatch at "
                      + ToHex(reinterpret_cast<uint64_t>(pc))
                      + " - refusing to call it. Check [Addresses] "
                        "(expected 0x58f970 for 1.14.2.42597).");
            return false;
        }
    }

    // Validate the entry points the bridge will actually call are committed
    // executable memory (rejects wrong [Addresses] for this build before
    // anything is called).
    if (!IsExecutableAddress(reinterpret_cast<void*>(p_GetBuildInfo))
        || !IsExecutableAddress(reinterpret_cast<void*>(p_lua_pushcclosure))
        || !IsExecutableAddress(reinterpret_cast<void*>(p_lua_setfield))) {
        LOG_ERROR("GetBuildInfo / lua_pushcclosure / lua_setfield does not "
                  "point at committed executable memory - wrong [Addresses] "
                  "entry for this client build? Bridge NOT installed (game "
                  "runs vanilla).");
        return false;
    }

    // The bridge calls the original native directly (no patch, no
    // trampoline) - point the passthrough at it.
    p_original_GetBuildInfo = p_GetBuildInfo;

    // Sanity-check the lua_State slot and wait for the client to fill it
    // with a LIVE main state.
    if (!IsValidMemoryAddress(g_lua_state_slot)) {
        LOG_ERROR("lua_state_ptr does not point at committed memory - wrong "
                  "[Addresses] entry for this client build? Bridge NOT "
                  "installed (game runs vanilla).");
        return false;
    }
    // v0.19.11: THE ORACLE IS THE ACQUISITION TEST. The 21:19/21:23 field
    // runs proved the flaw: LooksLikeLuaState (the structural check) sat in
    // front of the wait loop and NEVER passed on this client's real state
    // (restructured header, stack not contiguous with the state object,
    // backlink rarely present - RtScan's own funnel saw 11/603 backlink),
    // so the loop spun for 10 minutes on a LIVE state (telemetry showed a
    // constant non-null L the whole time) while the VEH guard and gettop
    // oracle - the checks that actually WORK on this client - were only
    // armed after it and never ran. The order is now: install the VEH
    // guard FIRST, then acquire on the oracle alone: gettop(L) in
    // [0,1024) means a real (state, function) pair, which is exactly the
    // pair the bridge needs. LooksLikeLuaState is demoted to a diagnostic
    // (it explains WHY a state looks unusual; it never vetoes anything).
    // v0.19.9: derive the TOP offset from the client's OWN gettop code
    // before validating anything - its first [rcx+disp8] load (the live
    // gettop has exactly one; v0.19.8 demanded two and never matched).
    // base and l_G are found per state empirically; tt is never gated at
    // a fixed offset (this client's restructured header carries tt
    // elsewhere - the v4.9 field result proved it).
    {
        uint8_t code[48];
        LuaLayout derived = LAYOUT_A;
        if (IsExecutableAddress(reinterpret_cast<void*>(p_lua_gettop))
            && IsValidMemoryAddress(reinterpret_cast<uint8_t*>(p_lua_gettop)
                                    + sizeof(code) - 1)) {
            memcpy(code, reinterpret_cast<void*>(p_lua_gettop), sizeof(code));
            if (DeriveLuaLayoutFromGetTop(code, sizeof(code), derived)) {
                g_derivedLayout = derived;
                g_haveDerivedLayout = true;
                LOG_INFO("lua_State top offset derived from the client's "
                         "lua_gettop code: top@+0x"
                         + ToHex((uint64_t)derived.top)
                         + (derived.base
                              ? " base@+0x" + ToHex((uint64_t)derived.base)
                              : " (base found per state)")
                         + "; base/l_G identified per state via the "
                           "main-thread backlink; tt not gated");
            } else {
                LOG_INFO("lua_gettop code did not yield a [rcx+d8] load - "
                         "using empirical top candidates (+0x28, +0x10); "
                         "send WoWTranslate_debug.log if the state check "
                         "keeps failing");
            }
        }
    }
    // Wait for the client to fill the lua_State slot. This thread only
    // READS the slot; it never calls into Lua. The old code ran the
    // gettop oracle here every 250 ms, racing the VM and risking a call
    // into a state freed by reload/logout. Validation (gettop oracle,
    // pushcclosure probe, registration) happens exclusively on the
    // client's main thread in PerformBridgePass, via the window subclass
    // below; the keeper tick re-requests a pass every 15 s, so injecting
    // at the login screen still arms once the world loads.
    for (int attempt = 1;; attempt++) {
        if (*g_lua_state_slot) break;
        if (attempt >= 2400) {   // 250 ms x 2400 = 10 minutes
            LOG_ERROR("The client's lua_State* global stayed null for "
                      "10 minutes (wrong lua_state_ptr RVA?) - bridge NOT "
                      "installed (game runs vanilla).");
            return false;
        }
        if ((attempt % 40) == 0) {
            LOG_INFO("Waiting for the client to create its Lua state ("
                     + to_string(attempt / 4) + " s)...");
        }
        Sleep(250);
    }
    LOG_INFO("lua_State slot is populated; bridge validation will run "
             "on the client main thread");

    // Subclass the client's window and request the first registration pass.
    // The main thread executes it during its next message pump.
    if (!EnsureWindowBridge()) {
        // Not fatal: the keeper tick retries every 15 s (the client may not
        // have created its window yet at very early injection).
        LOG_WARNING("Client window not subclassed yet - the worker thread "
                    "keeps retrying every 15 s (WoWTranslateBridgeTick)");
    }

    g_initialized = true;
    LOG_INFO("WoWTranslate Lua interface initialization complete (hookless "
             "bridge - no code hooks, no debug registers, no exception "
             "handlers)");
    return true;
}

// Cleanup the Lua interface. `processExiting` is true on process termination
// (nothing to do - the address space is torn down as a whole) and false on a
// dynamic FreeLibrary unload (the Lua global must be restored and the
// subclass removed before our code disappears).
void CleanupLuaInterface(bool processExiting) {
    if (g_bridgeWindow && IsWindow(g_bridgeWindow) && !processExiting) {
        // Ask the main thread to restore the original global first: the
        // replacement closure points into this DLL, and Lua must never call
        // into freed code.
        InterlockedExchange(&g_bridgeRestoreDone, 0);
        PostMessageW(g_bridgeWindow, g_bridgeMsg, 1, 0);
        for (int i = 0; i < 100 && !g_bridgeRestoreDone; i++) {
            Sleep(30);
        }
        if (!g_bridgeRestoreDone) {
            LOG_ERROR("Could not confirm the GetBuildInfo global restore "
                      "within 3 s (message pump busy?) - removing the "
                      "subclass anyway; a stale global would crash on the "
                      "next GetBuildInfo call");
        }
        // Remove the subclass: SetWindowLongPtr back to the original proc.
        if (g_bridgeOrigProc) {
            if (g_bridgeWinUnicode) {
                SetWindowLongPtrW(g_bridgeWindow, GWLP_WNDPROC,
                                  reinterpret_cast<LONG_PTR>(g_bridgeOrigProc));
            } else {
                SetWindowLongPtrA(g_bridgeWindow, GWLP_WNDPROC,
                                  reinterpret_cast<LONG_PTR>(g_bridgeOrigProc));
            }
            g_bridgeOrigProc = nullptr;
            Sleep(50);    // let any in-flight dispatch drain
        }
        g_bridgeWindow = nullptr;
    } else if (g_bridgeWindow) {
        LOG_INFO("Process exiting with the bridge installed - no restore "
                 "needed (the Lua state dies with the process)");
    }

    p_original_GetBuildInfo = nullptr;

    if (!g_initialized) {
        return;
    }
    LOG_INFO("Cleaning up WoWTranslate Lua interface...");
    g_initialized = false;
    LOG_INFO("WoWTranslate Lua interface cleanup complete");
}
