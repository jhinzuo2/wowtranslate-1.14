// address_config.cpp - see address_config.h
//
// Reads the [Addresses] section of WoWTranslate.ini (the same file, resolved
// the same way next to the DLL, that translator_core reads [provider]/[custom]
// from) and the compiled-in WTADDR_* defaults, producing the final RVA table.

#include <windows.h>
#include <string>
#include <vector>
#include <fstream>
#include <cstdint>
#include <cerrno>
#include <cstdlib>

#include "../include/address_config.h"
#include "../include/logging.h"
#include "../include/utils.h"

using namespace std;

// Parses "value" as an RVA: 0x-prefixed hex, plain hex, or decimal.
// Returns 0 when the string is absent/empty/unparseable (treated as unset).
static uint64_t ParseRva(const string& raw) {
    if (raw.empty() || raw[0] == '-' || raw[0] == '+') {
        return 0;
    }
    char* end = nullptr;
    errno = 0;
    unsigned long long v = strtoull(raw.c_str(), &end, 0);
    // Reject trailing garbage ("0x58f970junk"), plain hex without 0x
    // ("58f970" would parse as decimal 58), overflow, and values that
    // cannot be an RVA in this client (also catches absolute VAs).
    if (errno != 0 || end == raw.c_str() || *end != '\0' ||
        v == 0 || v > 0x40000000ULL) {
        return 0;
    }
    return static_cast<uint64_t>(v);
}

bool LoadAddressesFromIni(const string& iniPathIn, ClientAddressTable& out) {
    // Resolve the ini next to this DLL unless an explicit path was handed in.
    string iniPath = iniPathIn;
    if (iniPath.empty()) {
        string dllPath = GetDllPath();
        if (dllPath.empty()) {
            return false;
        }
        size_t slash = dllPath.find_last_of("\\/");
        string dllDir = (slash == string::npos) ? "." : dllPath.substr(0, slash);
        iniPath = dllDir + "\\WoWTranslate.ini";
    }

    ifstream iniFile(iniPath);
    if (!iniFile.is_open()) {
        LOG_INFO("No WoWTranslate.ini found next to DLL - using compiled-in "
                 "WTADDR_* defaults for the client address table");
        return false;
    }

    static const vector<pair<const char*, uint64_t ClientAddressTable::*>> keys = {
        // NOTE: every key here MUST be all-lowercase. The parser lowercases
        // ini keys before comparing (see the tolower loop below), so a mixed-
        // case entry like "GetBuildInfo" would never match and the address
        // would be silently dropped from the table (seen in the wild: the DLL
        // reported "Loaded 10 ... missing: GetBuildInfo" with a complete ini).
        { "getbuildinfo",    &ClientAddressTable::getBuildInfo },
        { "lua_pushstring",  &ClientAddressTable::luaPushString },
        { "lua_pushnumber",  &ClientAddressTable::luaPushNumber },
        { "lua_pushboolean", &ClientAddressTable::luaPushBoolean },
        { "lua_pushnil",     &ClientAddressTable::luaPushNil },
        { "lua_tolstring",   &ClientAddressTable::luaToString },
        { "lua_tostring",    &ClientAddressTable::luaToString },   // legacy alias (pre-v3 inis)
        { "lua_tonumber",    &ClientAddressTable::luaToNumber },
        { "lua_toboolean",   &ClientAddressTable::luaToBoolean },
        { "lua_gettop",      &ClientAddressTable::luaGetTop },
        { "lua_isnumber",    &ClientAddressTable::luaIsNumber },
        { "lua_isstring",    &ClientAddressTable::luaIsString },
        { "lua_pushcclosure", &ClientAddressTable::luaPushCclosure },
        { "lua_setfield",     &ClientAddressTable::luaSetfield },
        { "lua_state_ptr",    &ClientAddressTable::luaStatePtr },
    };

    bool inAddressesSection = false;
    string line;
    int applied = 0;

    while (getline(iniFile, line)) {
        string trimmed = TrimString(line);
        if (trimmed.empty() || trimmed[0] == ';' || trimmed[0] == '#') {
            continue;
        }
        if (trimmed.front() == '[' && trimmed.back() == ']') {
            string section = trimmed.substr(1, trimmed.length() - 2);
            for (auto& c : section) {
                c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
            }
            inAddressesSection = (section == "addresses");
            continue;
        }
        if (!inAddressesSection) {
            continue;
        }

        size_t eq = trimmed.find('=');
        if (eq == string::npos) {
            continue;
        }
        string key = TrimString(trimmed.substr(0, eq));
        string value = TrimString(trimmed.substr(eq + 1));
        for (auto& c : key) {
            c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
        }

        for (const auto& k : keys) {
            if (key == k.first) {
                uint64_t rva = ParseRva(value);
                if (rva) {
                    out.*k.second = rva;
                    ++applied;
                }
            }
        }
    }

    if (applied) {
        LOG_INFO("Loaded " + to_string(applied) + " client address RVA(s) from "
                 + iniPath + " ([Addresses])");
    } else {
        LOG_INFO("WoWTranslate.ini has no usable [Addresses] entries - using "
                 "compiled-in WTADDR_* defaults");
    }
    return true;
}

bool AddressTableComplete(const ClientAddressTable& t) {
    // All 14 entries. The old version omitted luaPushCclosure,
    // luaSetfield and luaStatePtr, so a partial ini passed validation
    // and the DLL probed/dereferenced base+0.
    return t.getBuildInfo && t.luaPushString && t.luaPushNumber && t.luaPushBoolean
        && t.luaPushNil && t.luaToString && t.luaToNumber && t.luaToBoolean
        && t.luaGetTop && t.luaIsNumber && t.luaIsString
        && t.luaPushCclosure && t.luaSetfield && t.luaStatePtr;
}

string AddressTableMissingReport(const ClientAddressTable& t) {
    vector<string> missing;
    if (!t.getBuildInfo)    missing.push_back("GetBuildInfo");
    if (!t.luaPushString)   missing.push_back("lua_pushstring");
    if (!t.luaPushNumber)   missing.push_back("lua_pushnumber");
    if (!t.luaPushBoolean)  missing.push_back("lua_pushboolean");
    if (!t.luaPushNil)      missing.push_back("lua_pushnil");
    if (!t.luaToString)     missing.push_back("lua_tolstring");
    if (!t.luaToNumber)     missing.push_back("lua_tonumber");
    if (!t.luaToBoolean)    missing.push_back("lua_toboolean");
    if (!t.luaGetTop)       missing.push_back("lua_gettop");
    if (!t.luaIsNumber)     missing.push_back("lua_isnumber");
    if (!t.luaIsString)     missing.push_back("lua_isstring");
    if (!t.luaPushCclosure) missing.push_back("lua_pushcclosure");
    if (!t.luaSetfield)     missing.push_back("lua_setfield");
    if (!t.luaStatePtr)     missing.push_back("lua_state_ptr");
    if (missing.empty()) {
        return "all present";
    }
    string report;
    for (size_t i = 0; i < missing.size(); ++i) {
        if (i) report += ", ";
        report += missing[i];
    }
    return report;
}
