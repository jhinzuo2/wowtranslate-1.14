-- WoWTranslate_Compat.lua
-- Compatibility layer + DLL bridge for the WoW 1.14.2 Classic Era client.
-- Loaded first (see the .toc) so every other addon file sees the shims.

-- ===========================================================================
-- 1.12-era globals removed from the modern-era API
-- ===========================================================================
if getglobal == nil then
    getglobal = function(name)
        return _G[name]
    end
end

if setglobal == nil then
    setglobal = function(name, value)
        _G[name] = value
    end
end

-- ===========================================================================
-- DLL bridge
-- ===========================================================================
-- On 1.12, WoWTranslate talked to WoWTranslate.dll through the UnitXP script
-- function that the separate UnitXP_SP3 binary patch injected into the client.
-- The 1.14.2 DLL port hooks the client's own GetBuildInfo C function instead:
-- a call whose first argument is the string "WoWTranslate" is routed to the DLL
-- (same wire protocol as before); every other call reaches the real
-- GetBuildInfo untouched.
--
-- Exposing that here as a global named UnitXP lets the rest of the addon keep
-- its UnitXP("WoWTranslate", ...) call sites unchanged. When the DLL is not
-- injected, the real GetBuildInfo answers the ping with a version string
-- instead of "pong", and WoWTranslate_API.CheckDLL() correctly reports the
-- DLL as unavailable.
if UnitXP == nil and GetBuildInfo ~= nil then
    UnitXP = function(...)
        return GetBuildInfo(...)
    end
end

-- ===========================================================================
-- Probe-call test (v0.19.13, DLL "phase B")
-- ===========================================================================
-- The DLL no longer hands its own function pointer to the client's
-- lua_pushcclosure (the client's closure-creation path rejects foreign
-- pointers with a deliberate crash - see FIX_NOTES.md round 8). Instead it
-- pushes a client-native closure and patches the closure's f field on the
-- Lua heap afterwards. Before the DLL points the real GetBuildInfo global
-- at that patched closure, it parks one in the global "WoWTranslateProbe"
-- and waits until the closure has been CALLED once through the client's own
-- VM - the exact call path the real swap relies on. This poll supplies that
-- call: as soon as the probe global appears, we invoke it once (guarded by
-- pcall), and the DLL's detour logs the entry and opens the phase-B gate.
do
    if WoWTranslateProbePollFrame == nil then
        local f = CreateFrame("Frame", "WoWTranslateProbePollFrame", UIParent)
        local elapsed = 0
        f:SetScript("OnUpdate", function(self, tick)
            elapsed = elapsed + (tick or 0)
            if elapsed < 0.5 then return end
            elapsed = 0
            local probe = rawget(_G, "WoWTranslateProbe")
            if probe ~= nil then
                self:SetScript("OnUpdate", nil)   -- one call is all the gate needs
                pcall(probe, "WoWTranslate", "ping")
            end
        end)
    end
end
