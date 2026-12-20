#pragma once

#include <string>
#include <cstdint>
#include <cstddef>

// Lua C API function pointers for the WoW 1.14.2 x64 client.
//
// On x64 there is a single calling convention: the first integer/pointer
// argument rides RCX (Win x64 ABI), which is exactly the layout of every
// lua_State* function in the client's statically-linked Lua. No __fastcall
// or other decorations are needed (that was 32-bit-only).
//
// NOTE on lua_tolstring: the client function is the real Lua 5.1
// lua_tolstring(lua_State*, int idx, size_t* len) - there is no separate
// 2-arg lua_tostring in the compiled client (that one is a #define in the
// Lua headers). We therefore declare the 3-arg signature and always pass
// nullptr for len, which is perfectly valid (the client only writes through
// a non-NULL len pointer).
typedef int  (*LUA_CFUNCTION)(void* L);
typedef void (*LUA_PUSHSTRING)(void* L, const char* s);
typedef void (*LUA_PUSHBOOLEAN)(void* L, int boolean_value);
typedef void (*LUA_PUSHNUMBER)(void* L, double n);
typedef void (*LUA_PUSHNIL)(void* L);
typedef const char* (*LUA_TOSTRING)(void* L, int index, size_t* len);
typedef double (*LUA_TONUMBER)(void* L, int index);
typedef int  (*LUA_TOBOOLEAN)(void* L, int index);
typedef int  (*LUA_GETTOP)(void* L);
typedef int  (*LUA_ISNUMBER)(void* L, int index);
typedef int  (*LUA_ISSTRING)(void* L, int index);

// Main WoWTranslate command handler.
// v0.19 hookless bridge: this function is registered as the Lua global
// "GetBuildInfo" (the client's own lua_pushcclosure + lua_setfield, called on
// the game's main thread) - no client code is patched. Normal calls pass
// through to the original native untouched; a call whose first argument is
// the string "WoWTranslate" is intercepted as a WoWTranslate command (same
// wire protocol the 1.12 UnitXP hook used).
int detoured_GetBuildInfo(void* L);

// Lua interface functions
bool InitializeLuaInterface();
// processExiting: true on process termination (nothing to restore - the
// address space is torn down whole), false on a dynamic FreeLibrary unload
// (the GetBuildInfo global and the window subclass must be restored).
void CleanupLuaInterface(bool processExiting = true);

// Helper functions for Lua interaction
void lua_pushstring(void* L, const std::string& str);
void lua_pushboolean(void* L, bool value);
void lua_pushnumber(void* L, double value);
void lua_pushnil(void* L);
std::string lua_tostring(void* L, int index);
double lua_tonumber(void* L, int index);
bool lua_toboolean(void* L, int index);
int lua_gettop(void* L);
bool lua_isnumber(void* L, int index);
bool lua_isstring(void* L, int index);
