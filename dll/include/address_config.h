// address_config.h - RVAs of the client functions WoWTranslate hooks/calls
// for the WoW 1.14.2 (Classic Era) x64 client.
//
// WHY RVAs, NOT ABSOLUTE ADDRESSES:
//   WowClassic.exe is built with /DYNAMICBASE; its image base is 0x140000000
//   on disk but is relocated at runtime. The DLL resolves the real module
//   base with GetModuleHandleW(L"WowClassic.exe") at load time and computes
//   absolute = base + rva for every entry. That makes the table below valid
//   for the whole build family instead of one particular boot.
//
// WHERE THE NUMBERS COME FROM:
//   Your own copy of WowClassic.exe, opened in Ghidra (see PORTING_NOTES.md
//   for the exact 30-minute workflow). The reference build is
//     SHA-256 43f407c791568c74a22aa8a0d542f92b54502057fb63a9b3f5f873f4be175f44
//     (Classic 1.14.2, built 2022-03-04 UTC, 188,594 functions)
//   Different client builds (other patches/hotfixes of 1.14.x) need fresh RVAs.
//
// HOW TO SUPPLY THEM (checked in this order):
//   1. WoWTranslate.ini, section [Addresses], next to the DLL  (recommended:
//      no rebuild needed; sample keys in WoWTranslate.ini.example)
//   2. Compile-time -D defines (see WTADDR_* defaults below), e.g.
//      -DWTADDR_GETBUILDINFO=0x1234AB0. Useful for shipping a prebuilt DLL
//      pinned to one known build.
//   If neither is supplied, the DLL loads, the translator initializes, but the
//   Lua hook is not installed and the addon will report the DLL unavailable.
#pragma once

#include <cstdint>
#include <string>

struct ClientAddressTable {
    // All values are RVAs (offsets from the image base of WowClassic.exe).
    uint64_t getBuildInfo;    // C function registered as script global "GetBuildInfo" (hook target)
    uint64_t luaPushString;   // lua_pushstring(lua_State*, const char*)
    uint64_t luaPushNumber;   // lua_pushnumber(lua_State*, double)
    uint64_t luaPushBoolean;  // lua_pushboolean(lua_State*, int)
    uint64_t luaPushNil;      // lua_pushnil(lua_State*)
    uint64_t luaToString;     // lua_tolstring(lua_State*, int, size_t*) -> const char*
                              // (the ini key is lua_tolstring; the DLL always
                              // passes nullptr for the len out-parameter)
    uint64_t luaToNumber;     // lua_tonumber (lua_State*, int)  -> double
    uint64_t luaToBoolean;    // lua_toboolean(lua_State*, int)  -> int
    uint64_t luaGetTop;       // lua_gettop   (lua_State*)        -> int
    uint64_t luaIsNumber;     // lua_isnumber (lua_State*, int)   -> int
    uint64_t luaIsString;     // lua_isstring (lua_State*, int)   -> int
    // v0.19 hookless bridge: the registration pair + the lua_State* global.
    uint64_t luaPushCclosure; // lua_pushcclosure(lua_State*, lua_CFunction, int)
    uint64_t luaSetfield;     // lua_setfield(lua_State*, int idx, const char* k)
                              // (called with LUA_GLOBALSINDEX = -10002)
    uint64_t luaStatePtr;     // RVA of the client's .data qword holding the
                              // lua_State* (RtScan v4 "regloop" witness)
};

// Compile-time defaults (0 = unset). Override with -DWTADDR_<name>=0x<hex>.
#ifndef WTADDR_GETBUILDINFO
#define WTADDR_GETBUILDINFO 0
#endif
#ifndef WTADDR_LUA_PUSHSTRING
#define WTADDR_LUA_PUSHSTRING 0
#endif
#ifndef WTADDR_LUA_PUSHNUMBER
#define WTADDR_LUA_PUSHNUMBER 0
#endif
#ifndef WTADDR_LUA_PUSHBOOLEAN
#define WTADDR_LUA_PUSHBOOLEAN 0
#endif
#ifndef WTADDR_LUA_PUSHNIL
#define WTADDR_LUA_PUSHNIL 0
#endif
#ifndef WTADDR_LUA_TOSTRING
#define WTADDR_LUA_TOSTRING 0
#endif
#ifndef WTADDR_LUA_TONUMBER
#define WTADDR_LUA_TONUMBER 0
#endif
#ifndef WTADDR_LUA_TOBOOLEAN
#define WTADDR_LUA_TOBOOLEAN 0
#endif
#ifndef WTADDR_LUA_GETTOP
#define WTADDR_LUA_GETTOP 0
#endif
#ifndef WTADDR_LUA_ISNUMBER
#define WTADDR_LUA_ISNUMBER 0
#endif
#ifndef WTADDR_LUA_ISSTRING
#define WTADDR_LUA_ISSTRING 0
#endif
#ifndef WTADDR_LUA_PUSHCCLOSURE
#define WTADDR_LUA_PUSHCCLOSURE 0
#endif
#ifndef WTADDR_LUA_SETFIELD
#define WTADDR_LUA_SETFIELD 0
#endif
#ifndef WTADDR_LUA_STATE_PTR
#define WTADDR_LUA_STATE_PTR 0
#endif

// Singleton table (values copied from the WTADDR_* defaults at startup,
// then overridden by WoWTranslate.ini if present).
extern ClientAddressTable g_addresses;

// Reads the [Addresses] section of an ini file. Values accept 0x-hex or
// decimal RVAs. Entries that are missing or zero in the ini are left
// unchanged in `out`, so a partially-filled ini only overrides what it sets.
// Returns true if the file was readable at all.
bool LoadAddressesFromIni(const std::string& iniPath, ClientAddressTable& out);

// True when every entry of the table is non-zero.
bool AddressTableComplete(const ClientAddressTable& t);

// Human-readable list of the entries still at zero ("GetBuildInfo, lua_gettop, ...").
std::string AddressTableMissingReport(const ClientAddressTable& t);
