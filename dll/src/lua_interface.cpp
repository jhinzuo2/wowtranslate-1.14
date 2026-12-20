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
#include <csetjmp>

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
//   ("WoWTranslate", "poll") -> "requestId|translation|error" or ""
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
                        lua_pushstring(L, "pong");
                        LOG_DEBUG("Ping -> Pong");
                        return 1;
                    }
                    // VERSION - Get version string
                    else if (subcmd == "version") {
                        lua_pushstring(L, "WoWTranslate v0.19.13-1142 x64 - hookless bridge, client-fn pushcclosure + heap closure patch, phase-B VM call gate");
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
                            string result = requestId + "|" + translation + "|" + error;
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

// The two registration calls. Every pointer involved was validated at init
// (executable lua_pushcclosure/lua_setfield, valid lua_State* re-checked
// per pass by LooksLikeLuaState), the arguments cannot error inside Lua
// (plain string key, no metatable on the globals table), so the calls are
// made directly - exactly how the rest of this DLL always called the
// client's lua_* API. Runs on the MAIN thread.
//
// v0.19.5 crash postmortem (the live 2026-12-19 ERROR #132): the ini's
// lua_pushcclosure RVA was a FALSE START 0x20 bytes inside the real function
// (RtScan's fncensus/tableloop witnesses had voted for an interior label;
// the gap enumerator had even flagged it). Calling it faulted at +0x4D on a
// garbage operand and took the client down on the FIRST registration pass.
// Two lessons are baked in below:
//   1. the FIRST registration pass runs inside an SEH shield: a faulting
//      candidate is logged and caught, not fatal;
//   2. the candidate list is not one address but an ORDERED fallback chain:
//      the ini value first, then the 16-aligned entries around it (the same
//      structural window RtScan's gap enumerator scores), so a bad pick
//      self-heals onto the real entry instead of leaving the bridge dead.
// The probe happens on the INIT thread against a THROWAWAY key (never the
// real "GetBuildInfo" global), and only a surviving candidate is used on
// the main thread from then on.

// The candidate chain for lua_pushcclosure, resolved at init:
// [ini pick, then 16-aligned starts within +-0x100 of it, best-effort order]
static void* g_pushcclosureChain[32] = {};
static int   g_pushcclosureChainLen = 0;
// true once a candidate survived the SEH probe on the init thread; only
// then may the main-thread bridge pass run.
static bool  g_pushcclosureValid = false;

// v0.19.10: the VEH probe state (see VehProbeHandler below). The handler
// is installed ONCE at init and stays for the DLL's life: every guarded
// call sets g_vehProbeActive only around the call window, so ordinary
// client faults outside our probes never touch it.
static volatile LONG g_vehProbeActive  = 0;
static volatile LONG g_vehProbeFaulted  = 0;
static void*  g_vehProbeReturn = nullptr;   // (v0.19.12: unused - jmp_buf recovery replaced the ret gadget; kept for ABI calm)
static PVOID  g_vehHandle = nullptr;
static bool    g_vehInstalled = false;

// SEH shield: run `body` and return false if it raises. MinGW/clang x64
// supports MSVC SEH via _setjmp_seh-style vtables when built with SEH
// enabled (llvm-mingw default for x64); C++ exceptions cannot catch AVs.
#if defined(__SEH__) || defined(_MSC_VER)
#define WWT_SEH_AVAILABLE 1
#else
#define WWT_SEH_AVAILABLE 0
#endif

// v0.19.10: the 20:49 field crash proved the SEH arm was compiled OUT
// (llvm-mingw clang does NOT define __SEH__; __try does not even compile
// - verified on the exact build toolchain), so the probe silently
// degraded to IsExecutableAddress and handed the main thread the false
// start 0x58f9f0. The crash address 0x58f9fd = pick+0xD reading
// [rbx+0x28] with rbx=-1 confirms it: an internal worker (L in rbx,
// never rcx), called with our L in rcx.
// v0.19.12: the VEH-based safe-call probe. The 21:48 field run exposed the
// flaw in the ret-gadget recovery of v0.19.10/11: on a fault INSIDE the
// candidate, the impostor had already pushed registers (its prologue ran),
// so RSP sat below the real return address; "RIP := ret" popped a saved
// register value as the return address and detonated later in the probe
// loop itself (the log's impossible "0 probed" was the corrupted frame).
// The correct recovery is a longjmp back into the probe frame: the probe
// saves a jmp_buf BEFORE the call, the handler flags the fault, and the
// probe wrapper longjmps out with "returned 0" - the callee-saved state
// (RSP and all non-volatile registers) is restored by the CRT, exactly as
// an exception would. The client never sees the access violation, and
// the probe thread's frame survives ANY depth of faulting callee.
// Works on every x64 compiler (no __try - the 20:49 crash proved __try
// does not compile on the llvm-mingw clang toolchain).
static jmp_buf g_vehProbeJmp;
static bool    g_vehProbeJmpValid = false;
static void*   g_vehLastFaultRip = nullptr;   // captured by the handler for the probe log
static DWORD   g_vehProbeOwnerTid = 0;        // v0.19.13: thread that armed the guard
static DWORD   g_vehProbeFaultCode = 0;       // v0.19.13: code of the caught fault

// v0.19.13: the 22:14:52 field crash was INT_DIVIDE_BY_ZERO - the client's
// obfuscated anti-tamper abort (opaque-constant chain 0x108d-0x457-0xc36 == 0,
// then div rcx with rcx = 0) - and the old filter only swallowed
// STATUS_ACCESS_VIOLATION, so the trap sailed through to the game's own
// handler and killed the process. The guarded window must now catch EVERY
// fatal exception class a wrong candidate can raise. Deliberately NOT caught:
// STATUS_BREAKPOINT / STATUS_SINGLE_STEP (the client's own debug machinery -
// swallowing those would corrupt the client's internals).
static bool IsFatalForProbe(DWORD code) {
    switch (code) {
        case STATUS_ACCESS_VIOLATION:           // 0xC0000005
        case STATUS_IN_PAGE_ERROR:              // 0xC0000006
        case STATUS_ILLEGAL_INSTRUCTION:        // 0xC000001D
        case STATUS_INTEGER_DIVIDE_BY_ZERO:     // 0xC0000094  <- the trap class
        case STATUS_FLOAT_DIVIDE_BY_ZERO:       // 0xC000008E
        case STATUS_FLOAT_INVALID_OPERATION:    // 0xC0000090
        case STATUS_FLOAT_OVERFLOW:             // 0xC0000091
        case STATUS_FLOAT_UNDERFLOW:            // 0xC0000093
        case STATUS_FLOAT_INEXACT_RESULT:       // 0xC0000095
        case STATUS_PRIVILEGED_INSTRUCTION:     // 0xC0000096
        case STATUS_STACK_OVERFLOW:             // 0xC00000FD
        case STATUS_GUARD_PAGE_VIOLATION:       // 0x80000001
            return true;
    }
    return false;
}

static LONG WINAPI VehProbeHandler(EXCEPTION_POINTERS* ep) {
    // v0.19.13: only the thread that armed the guard may recover through the
    // jmp_buf - a client fault on any OTHER thread while a probe window is
    // open must continue to the client's own handlers untouched (the old
    // code would have hijacked that thread into our setjmp frame).
    if (g_vehProbeActive
        && g_vehProbeJmpValid
        && g_vehProbeOwnerTid == GetCurrentThreadId()
        && IsFatalForProbe(ep->ExceptionRecord->ExceptionCode)) {
        g_vehLastFaultRip = (void*)ep->ExceptionRecord->ExceptionAddress;
        g_vehProbeFaultCode = ep->ExceptionRecord->ExceptionCode;
        g_vehProbeJmpValid = false;
        InterlockedExchange(&g_vehProbeFaulted, 1);
        longjmp(g_vehProbeJmp, 1);   // never returns
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
// runs `fn(L, clientFn, 0)` guarded; false if it faulted.
//
// v0.19.13: the second argument is now ALWAYS a client-native function
// pointer (p_original_GetBuildInfo), never our detour. The 22:14:52 crash
// proved the client's closure-creation path validates the function pointer
// it is handed (the trap's rdi held the offending foreign pointer) - the
// real closure patching happens afterwards, on the heap, where the client's
// own registration code never looks. (The 2026-12-19 log line "called from
// the probe with the detour pointer" class of crash is gone for good.)
static bool GuardedCallPushCClosure(void* L, void* fnp) {
    if (!g_vehInstalled) return false;   // no guard -> never call
    g_vehProbeFaulted = 0;
    g_vehProbeActive = 1;
    g_vehProbeOwnerTid = GetCurrentThreadId();
    g_vehProbeJmpValid = true;
    if (setjmp(g_vehProbeJmp) == 0) {
        LUA_PUSHCCLOSURE fn = reinterpret_cast<LUA_PUSHCCLOSURE>(fnp);
        fn(L, p_original_GetBuildInfo, 0);
        g_vehProbeJmpValid = false;
        g_vehProbeActive = 0;
        g_vehProbeOwnerTid = 0;
    } else {
        // longjmp recovery: the faulting call is unwound; the callee-saved
        // registers and RSP are back to the setjmp point
        g_vehProbeActive = 0;
        g_vehProbeOwnerTid = 0;
        return false;
    }
    return g_vehProbeFaulted == 0;
}
// guarded setfield(L, -10002, key); false if it faulted
static bool GuardedCallSetfield(void* L, const char* key) {
    if (!g_vehInstalled || !p_lua_setfield) return false;
    g_vehProbeFaulted = 0;
    g_vehProbeActive = 1;
    g_vehProbeOwnerTid = GetCurrentThreadId();
    g_vehProbeJmpValid = true;
    if (setjmp(g_vehProbeJmp) == 0) {
        p_lua_setfield(L, -10002, key);
        g_vehProbeJmpValid = false;
        g_vehProbeActive = 0;
        g_vehProbeOwnerTid = 0;
    } else {
        g_vehProbeActive = 0;
        g_vehProbeOwnerTid = 0;
        return false;
    }
    return g_vehProbeFaulted == 0;
}
// runs `gettop(L)` guarded; returns -1 on fault, else the (int) result
static int GuardedCallGettop(void* L) {
    if (!g_vehInstalled || !p_lua_gettop) return -1;
    g_vehProbeFaulted = 0;
    g_vehProbeActive = 1;
    g_vehProbeOwnerTid = GetCurrentThreadId();
    g_vehProbeJmpValid = true;
    int n = 0;
    if (setjmp(g_vehProbeJmp) == 0) {
        n = p_lua_gettop(L);
        g_vehProbeJmpValid = false;
        g_vehProbeActive = 0;
        g_vehProbeOwnerTid = 0;
    } else {
        g_vehProbeActive = 0;
        g_vehProbeOwnerTid = 0;
        return -1;
    }
    return g_vehProbeFaulted ? -1 : n;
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

// Patch every qword in [cl, cl+kClosureScanBytes) that equals oldFn to newFn.
// Returns the number of patched fields (0 = closure not recognized). Every
// write is verified by read-back.
static int PatchClosureFunctionFields(void* cl, void* oldFn, void* newFn,
                                      uint32_t* outOffsets, int maxOffsets) {
    if (!cl || !oldFn || !newFn) return 0;
    uint8_t* p = static_cast<uint8_t*>(cl);
    int patched = 0;
    for (uint32_t off = 0; off + 8 <= kClosureScanBytes; off += 8) {
        uint64_t v = *reinterpret_cast<uint64_t*>(p + off);
        if (v != reinterpret_cast<uint64_t>(oldFn)) continue;
        *reinterpret_cast<uint64_t*>(p + off) = reinterpret_cast<uint64_t>(newFn);
        // read-back verification
        if (*reinterpret_cast<uint64_t*>(p + off)
            != reinterpret_cast<uint64_t>(newFn)) {
            continue;
        }
        if (outOffsets && patched < maxOffsets) outOffsets[patched] = off;
        patched++;
    }
    return patched;
}

// v0.19.10: THE GETTOP ORACLE. lua_gettop(L) is the client's own,
// witness-confirmed (select's pick), side-effect-free pure function: it
// reads L->top and L->base and divides. If L is a real lua_State and
// gettop is the real function, the result is a small non-negative
// integer (the stack depth at rest, typically < 200). A wrong L or a
// wrong function gives a huge/negative value or faults - all caught by
// the VEH guard. This oracle validates the (L, gettop) PAIR before ANY
// registration call is attempted, on the init thread, harmlessly. It is
// ALSO re-run by every main-thread bridge pass (the stack depth is
// stable in-world; a state the oracle rejects is never registered).
static bool ProbeGettopOracle(void* L) {
    int n = GuardedCallGettop(L);
    return n >= 0 && n < 1024;
}

// Probe ONE lua_pushcclosure candidate.
// v0.19.13 contract (rewritten after the 22:14:52 anti-tamper crash):
//   - L must be oracle-validated (gettop plausible) - the caller checked.
//   - candidate must be committed executable memory.
//   - NO foreign function pointer is ever passed into the candidate: the
//     guarded call is candidate(L, original_GetBuildInfo, 0) - the same
//     pointer the client itself registers with. The 22:14 crash trap (a
//     deliberate obfuscator div-by-zero whose rdi held the offending pointer)
//     fired exactly because the old probe handed the candidate our detour.
//   - the pushcclosure call is guarded (jmp_buf VEH recovery, all fatal
//     exception classes now caught - see VehProbeHandler).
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
    // pushcclosure half (guarded, client-side fn only)
    if (!GuardedCallPushCClosure(L, candidate)) {
        LOG_INFO("pushcclosure probe: candidate "
                 + ToHex(reinterpret_cast<uint64_t>(candidate))
                 + " FAULTED (code 0x"
                 + ToHex(static_cast<uint64_t>(g_vehProbeFaultCode))
                 + ", RIP "
                 + ToHex(reinterpret_cast<uint64_t>(g_vehLastFaultRip))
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
                 + ToHex(static_cast<uint64_t>(g_vehProbeFaultCode))
                 + ", RIP "
                 + ToHex(reinterpret_cast<uint64_t>(g_vehLastFaultRip))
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

// Build the ordered candidate chain: the ini pick first, then the 16-aligned
// starts within +-0x100 of it (deduplicated, cap 32).
static void BuildPushcclosureChain(uint64_t base, uint64_t pickRVA) {
    g_pushcclosureChainLen = 0;
    auto pushCand = [&](uint64_t rva) {
        if (g_pushcclosureChainLen >= 32) return;
        for (int i = 0; i < g_pushcclosureChainLen; i++)
            if (g_pushcclosureChain[i] == reinterpret_cast<void*>(base + rva)) return;
        g_pushcclosureChain[g_pushcclosureChainLen++] =
            reinterpret_cast<void*>(base + rva);
    };
    pushCand(pickRVA);
    uint64_t alignedPick = pickRVA & ~uint64_t(0xF);
    for (uint64_t off = 0x10; off <= 0x100; off += 0x10) {
        pushCand(alignedPick + off);
        if (alignedPick >= off) pushCand(alignedPick - off);
    }
}

// Probe the whole chain ON THE MAIN THREAD (message pump). The first
// behavioral survivor becomes the only candidate the bridge ever calls. If a
// candidate faulted after partially pushing, L->top is put back where it was
// (the stack is idle here, so the slot value is exactly the pre-call top) -
// otherwise a stale extra value would shift every later lua_call.
static bool ProbePushCClosureChain(void* L) {
    uint32_t topOff = 0;
    uint64_t* topSlot = TopSlot(L, &topOff);
    uint64_t savedTop = topSlot ? *topSlot : 0;
    void* iniPick = reinterpret_cast<void*>(p_lua_pushcclosure);
    LOG_INFO("pushcclosure probe: " + to_string(g_pushcclosureChainLen)
             + " candidate(s), ini pick " + ToHex(reinterpret_cast<uint64_t>(iniPick))
             + " first (main thread " + to_string(GetCurrentThreadId()) + ")");
    for (int i = 0; i < g_pushcclosureChainLen; i++) {
        void* cand = g_pushcclosureChain[i];
        if (ProbePushCClosure(L, cand)) {
            g_pushcclosureChain[0] = cand;
            g_pushcclosureChainLen = 1;
            g_pushcclosureValid = true;
            if (cand != iniPick) {
                LOG_WARNING("pushcclosure probe: ini pick "
                            + ToHex(reinterpret_cast<uint64_t>(iniPick))
                            + " did not survive (wrong entry - likely an "
                              "interior label of the real function); using "
                              "survivor "
                            + ToHex(reinterpret_cast<uint64_t>(cand))
                            + " instead. Set lua_pushcclosure to that value in "
                              "WoWTranslate.ini (ground truth for this client: "
                              "0x58f970).");
            }
            return true;
        }
        // a rejected candidate may have left the stack unbalanced: reset it
        if (topSlot && *topSlot != savedTop) *topSlot = savedTop;
    }
    static LONG failedLogged = 0;
    if (InterlockedIncrement(&failedLogged) <= 2) {
        LOG_ERROR("pushcclosure probe: no candidate survived ("
                  + to_string(g_pushcclosureChainLen) + " probed) - wrong "
                  "[Addresses] for this build. Bridge NOT installed (game "
                  "runs vanilla). Ground truth for this client: "
                  "lua_pushcclosure = 0x58f970.");
    }
    return false;
}

// v0.19.13: shared registration sequence used by every main-thread pass.
// Push a CLIENT function (never our detour - see the 22:14:52 trap), then
// patch the fresh closure's f field(s) on the heap, then setfield. The setfield
// installs the PATCHED closure as the named global: from then on the client VM
// calls cl->c.f -> our detour. Everything runs guarded; any fault unwinds via
// the VEH jmp_buf and reports false (the pass aborts, the keeper retries).
static bool RegisterBridgeGlobalImpl(void* L, const char* globalName, bool patchToDetour) {
    void* fnp = g_pushcclosureValid ? g_pushcclosureChain[0]
                                    : reinterpret_cast<void*>(p_lua_pushcclosure);
    int topBefore = GuardedCallGettop(L);
    if (topBefore < 0) return false;
    if (!GuardedCallPushCClosure(L, fnp)) return false;
    int topAfter = GuardedCallGettop(L);
    if (topAfter != topBefore + 1) return false;   // not a real pushcclosure
    if (patchToDetour) {
        void* cl = ReadTopValueClosure(L, nullptr);
        if (!cl) return false;
        int patched = PatchClosureFunctionFields(
            cl, reinterpret_cast<void*>(p_original_GetBuildInfo),
            reinterpret_cast<void*>(&detoured_GetBuildInfo), nullptr, 0);
        if (patched <= 0) return false;
    }
    if (!GuardedCallSetfield(L, globalName)) return false;
    return true;
}

// Restore the original native as the global (dynamic unload only - the
// game must never call into a freed DLL). No patching: a plain client-side
// closure wrapping the original native, exactly what the client itself
// would register. Runs on the MAIN thread, guarded.
static bool RestoreOriginalGlobal(void* L) {
    return RegisterBridgeGlobalImpl(L, "GetBuildInfo", false);
}

// Runs ON THE MAIN THREAD (message pump). L is re-read fresh from the
// client global every time.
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
        if (!g_pushcclosureValid) return;   // nothing was ever swapped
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
    // v0.19.5: use the probe-validated candidate (g_pushcclosureChain[0]),
    // never the raw ini pick.
    //
    // v0.19.13: the probe now runs HERE, on the main thread inside the message
    // pump, not on the init thread. lua_pushcclosure allocates in the client's
    // Lua heap (luaF_newCclosure, GC bookkeeping) - doing that from a foreign
    // thread while the game may be executing Lua is a data race. The pump is
    // the one point where the client's own state is idle.
    if (!g_pushcclosureValid) {
        ProbePushCClosureChain(L);
        return;
    }
    // (the gettop oracle already vetted this L at the top of the pass -
    // v0.19.11 moved it there, so the 20:49 crash class is still covered)
    //
    // v0.19.13 PHASE B GATE: do not swap the real global until the probe
    // closure has been CALLED once through the client's own VM. The addon
    // (WoWTranslate_Compat.lua) pings the "WoWTranslateProbe" global on its
    // OnUpdate as soon as it appears; that call enters our detour (this is
    // the first bump of g_bridgeDetourEntries) and proves end-to-end that
    // the client VM executes a patched CClosure - the exact mechanism the
    // real swap relies on - before anything points at the live global.
    if (g_bridgeDetourEntries == 0) {
        static LONG gateLogged = 0;
        const LONG w = InterlockedIncrement(&gateLogged);
        if (w == 1 || (w % 8) == 0) {
            LOG_INFO("Bridge pass: waiting for the probe-call test (the "
                     "addon must call the WoWTranslateProbe global once; "
                     "detour entries so far: " + to_string(g_bridgeDetourEntries)
                     + ")");
        }
        return;
    }
    if (!RegisterBridgeGlobalImpl(L, "GetBuildInfo", true)) {
        LOG_WARNING("Bridge registration pass faulted (guarded; the game "
                    "keeps running) - will retry on the next pass");
        return;
    }
    // first successful real swap: clean up the probe global so no reachable
    // patched closure remains besides GetBuildInfo itself
    if (InterlockedCompareExchange(&g_probeCleanupDone, 1, 0) == 0) {
        if (p_lua_pushnil) p_lua_pushnil(L);
        if (!GuardedCallSetfield(L, "WoWTranslateProbe")) {
            InterlockedExchange(&g_probeCleanupDone, 0);   // retry next pass
        }
    }
    const LONG n = InterlockedIncrement(&g_bridgeRegistrations);
    if (n <= 3 || (n % 20) == 0) {
        LOG_INFO("Bridge registered (swap #" + to_string(n) + "): Lua global "
                 "GetBuildInfo -> WoWTranslate handler (L="
                 + ToHex(reinterpret_cast<uint64_t>(L)) + ", main thread "
                 + to_string(g_bridgeMainThreadTid) + ")");
    }
}

static LRESULT CALLBACK WoWTranslateBridgeWndProcW(HWND hwnd, UINT msg,
                                                   WPARAM wp, LPARAM lp) {
    if (msg == g_bridgeMsg) {
        PerformBridgePass(wp != 0);
        return 0;
    }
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
    if (!g_bridgeMsg) {
        g_bridgeMsg = RegisterWindowMessageW(L"WoWTranslateBridge");
        if (!g_bridgeMsg) g_bridgeMsg = WM_USER + 0x5157;    // fallback id
    }
    HWND hwnd = FindClientWindow();
    if (!hwnd) return false;

    g_bridgeMainThreadTid = GetWindowThreadProcessId(hwnd, nullptr);
    if (IsWindowUnicode(hwnd)) {
        WNDPROC prev = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC,
                              reinterpret_cast<LONG_PTR>(&WoWTranslateBridgeWndProcW)));
        if (!prev) return false;
        g_bridgeOrigProc = prev;
        g_bridgeWinUnicode = true;
    } else {
        WNDPROC prev = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrA(hwnd, GWLP_WNDPROC,
                              reinterpret_cast<LONG_PTR>(&WoWTranslateBridgeWndProcA)));
        if (!prev) return false;
        g_bridgeOrigProc = prev;
        g_bridgeWinUnicode = false;
    }
    g_bridgeWindow = hwnd;
    char cls[64] = {0};
    GetClassNameA(hwnd, cls, sizeof(cls) - 1);
    LOG_INFO(string("Client window subclassed: ") + ToHex(reinterpret_cast<uint64_t>(hwnd))
             + " class '" + cls + "' (owned by thread " + to_string(g_bridgeMainThreadTid)
             + " - WoW's Lua thread); bridge registration requested");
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
    g_lua_state_slot   = reinterpret_cast<void**>(base + g_addresses.luaStatePtr);

    LOG_INFO("GetBuildInfo native      : " + ToHex(reinterpret_cast<uint64_t>(p_GetBuildInfo)));
    LOG_INFO("lua_pushcclosure         : " + ToHex(reinterpret_cast<uint64_t>(p_lua_pushcclosure)));
    LOG_INFO("lua_setfield             : " + ToHex(reinterpret_cast<uint64_t>(p_lua_setfield)));
    LOG_INFO("lua_State* global slot   : " + ToHex(reinterpret_cast<uint64_t>(g_lua_state_slot)));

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
    // v0.19.11: install the VEH guard BEFORE the wait loop, not after it.
    // Every lua_* call from here on (the oracle in the loop, the probes
    // below, the main-thread passes) is guarded (see VehProbeHandler).
    {
        g_vehHandle = AddVectoredExceptionHandler(1, &VehProbeHandler);
        g_vehInstalled = (g_vehHandle != nullptr);
        LOG_INFO(string("VEH guard: ")
                 + (g_vehInstalled ? "installed (all lua_* calls probed "
                                    "safely; faults never reach the client)"
                                  : "NOT installed - REFUSING to call any "
                                    "lua_* function (the game runs vanilla)"));
        if (!g_vehInstalled) return false;
    }
    // v0.19.6 kept the 10-minute retry: injected at the login screen, the
    // slot first holds the glue-screen pointer; the real in-game state
    // appears only when the world loads. v0.19.11 acquires on the oracle:
    // a non-null slot whose gettop is a plausible stack depth.
    void* L = nullptr;
    bool structuralOk = false;
    for (int attempt = 1;; attempt++) {
        L = *g_lua_state_slot;
        if (L && ProbeGettopOracle(L)) {
            structuralOk = LooksLikeLuaState(L);   // diagnostic only
            break;
        }
        if (attempt >= 2400) {   // 250 ms x 2400 = 10 minutes
            LOG_ERROR("The client's lua_State* global never produced a "
                      "plausible gettop within 10 minutes (login screen "
                      "never left? wrong lua_state_ptr or lua_gettop RVA?) "
                      "- Bridge NOT installed (game runs vanilla). If you "
                      "were still at the login screen, log into the world "
                      "and re-inject.");
            return false;
        }
        if ((attempt % 40) == 0) {
            LOG_INFO("Waiting for the client to create its in-game Lua state "
                     "(" + to_string(attempt / 4) + " s; a login-screen "
                     "injection is fine - the bridge arms once the world "
                     "loads)...");
        }
        Sleep(250);
    }
    LOG_INFO("gettop oracle OK: lua_gettop(L) = "
             + to_string(GuardedCallGettop(L))
             + " (a plausible stack depth - the (L, gettop) pair is "
               "validated before any registration call)");
    LOG_INFO("lua_State* acquired from the client global: "
             + ToHex(reinterpret_cast<uint64_t>(L))
             + string(g_lastLWasMainThread ? " (main-thread backlink OK)"
                                           : " (WARNING: L->l_G->main_thread "
                                             "backlink FAILED - coroutine or "
                                             "unusual state; if commands do "
                                             "not arrive, capture this log)"));

    // v0.19.5: probe the pushcclosure candidate chain BEFORE any bridge
    // installation. The ini pick goes first, then the 16-aligned starts in
    // the +-0x100 window around it (the same structural window RtScan's gap
    // enumerator scores). v0.19.12: cap raised 16 -> 32.
    //
    // v0.19.13 GROUND TRUTH (decrypted live bytes from the 2026-12-19 crash
    // dumps): the REAL lua_pushcclosure entry is 0x58f970 - the witness pick
    // was correct all along; the "false start" verdict came from a misaligned
    // decode of the obfuscator's junk padding before it. 0x58f9f0 is an
    // interior loop label (the upvalue-copy loop) and must never be called
    // as an entry. The crash class is different too: the client's
    // closure-creation path VALIDATES the function pointer it is handed
    // (the trap's rdi held the offending foreign pointer), so the probe no
    // longer passes our detour into any candidate - it passes the client's
    // own GetBuildInfo native and patches the fresh closure's f field on the
    // heap afterwards (see PatchClosureFunctionFields). Each candidate is
    // guarded on THIS init thread (jmp_buf VEH recovery, all fatal exception
    // classes caught); the first survivor becomes chain slot 0 and the only
    // candidate the main-thread bridge pass ever calls. A fault here is
    // caught and logged, never a client crash.
    {
        BuildPushcclosureChain(base, g_addresses.luaPushCclosure);
        LOG_INFO("pushcclosure candidate chain built (" + to_string(g_pushcclosureChainLen)
                 + " entries, ini pick first) - probed on the MAIN thread by the "
                   "first bridge pass (see PerformBridgePass)");
    }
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

    // v0.19.13: on a dynamic FreeLibrary unload the handler code would be
    // freed with the DLL - remove the VEH before that can happen. On process
    // exit everything is torn down together, leaving it is fine (and the
    // cleanup runs while other threads may still fault).
    if (!processExiting && g_vehInstalled && g_vehHandle) {
        RemoveVectoredExceptionHandler(g_vehHandle);
        g_vehHandle = nullptr;
        g_vehInstalled = false;
        g_vehProbeActive = 0;
        g_vehProbeJmpValid = false;
        g_vehProbeOwnerTid = 0;
        LOG_INFO("VEH guard removed");
    }

    if (!g_initialized) {
        return;
    }
    LOG_INFO("Cleaning up WoWTranslate Lua interface...");
    g_initialized = false;
    LOG_INFO("WoWTranslate Lua interface cleanup complete");
}
