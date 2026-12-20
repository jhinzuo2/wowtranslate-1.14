#!/usr/bin/env python3
"""port_addon.py - ports the WoWTranslate 1.12 addon to the 1.14.2 Era client.

Mechanical, anchor-verified transformations (each asserts its anchor exists):

  WoWTranslate_API.lua
    1. pollFrame OnUpdate        : implicit arg1 -> (self, tick) params
    2. healthCheckFrame OnUpdate  : implicit arg1 -> (self, tick) params

  WoWTranslate.lua
    3. wtTargetRefreshFrame OnUpdate : this -> self
    4. wtTooltipFrame OnUpdate      : implicit arg1 -> (self, tick) params
    5. chat frame OnEvent hook      : 1.12 implicit handler globals ->
                                      Era (self, event, arg1..arg9) params;
                                      origScript now receives them too
    6. deferFrame OnUpdate          : this -> self
    7. eventFrame OnEvent           : implicit event/arg1 -> params
    8. hookWatchdogFrame OnUpdate   : implicit arg1 -> (self, tick) params
    9. ChatFrame_OnHyperlinkShow hook: this -> first arg (the frame)

Plus: new WoWTranslate_Compat.lua (getglobal/setglobal shims + UnitXP ->
GetBuildInfo DLL bridge) and a TOC pinned to Interface 11402.

Anything NOT converted on purpose (harmless on Era):
  * `plate = plate or this` sites - `this` reads as nil there, callers pass plate
  * local variables named arg - real locals, not the 1.12 arg table
  * the Lua 5.0 strsplit fallback - Era ships strsplit; the local shadows it
"""

import os
import re
import sys


MINIMAP_EDITS = [('button:SetScript("OnDragStart", function()\n    isDragging = true\n    this:SetScript("OnUpdate", function()', 'button:SetScript("OnDragStart", function(self)\n    isDragging = true\n    self:SetScript("OnUpdate", function(self)'), ('button:SetScript("OnDragStop", function()\n    isDragging = false\n    this:SetScript("OnUpdate", nil)', 'button:SetScript("OnDragStop", function(self)\n    isDragging = false\n    self:SetScript("OnUpdate", nil)'), ('button:SetScript("OnEnter", function()\n    if isDragging then return end\n    GameTooltip:SetOwner(this, "ANCHOR_LEFT")', 'button:SetScript("OnEnter", function(self)\n    if isDragging then return end\n    GameTooltip:SetOwner(self, "ANCHOR_LEFT")')]
CONFIG_EDITS = [('configFrame:SetScript("OnMouseDown", function()\n    this:StartMoving()', 'configFrame:SetScript("OnMouseDown", function(self)\n    self:StartMoving()'), ('configFrame:SetScript("OnMouseUp", function()\n    this:StopMovingOrSizing()', 'configFrame:SetScript("OnMouseUp", function(self)\n    self:StopMovingOrSizing()'), ('    cb:SetScript("OnClick", function()\n        -- Use GetParent() like language selector does\n        local parent = this:GetParent()', '    cb:SetScript("OnClick", function(self)\n        -- Use GetParent() like language selector does\n        local parent = self:GetParent()'), ('        local isChecked = this:GetChecked()', '        local isChecked = self:GetChecked()'), ('    slider:SetScript("OnValueChanged", function()\n        ApplyScaleValue(this:GetValue())', '    slider:SetScript("OnValueChanged", function(self)\n        ApplyScaleValue(self:GetValue())'), ('    slider:SetScript("OnMouseWheel", function()\n        local step = valueStep\n        local v = this:GetValue()\n        if arg1 and arg1 > 0 then\n            v = math.min(maxV, v + step)\n        else\n            v = math.max(minV, v - step)\n        end\n        this:SetValue(ApplyScaleValue(v))', '    slider:SetScript("OnMouseWheel", function(self, delta)\n        local step = valueStep\n        local v = self:GetValue()\n        if delta and delta > 0 then\n            v = math.min(maxV, v + step)\n        else\n            v = math.max(minV, v - step)\n        end\n        self:SetValue(ApplyScaleValue(v))'), ('    leftBtn:SetScript("OnClick", function()\n        local parent = this:GetParent()', '    leftBtn:SetScript("OnClick", function(self)\n        local parent = self:GetParent()'), ('    rightBtn:SetScript("OnClick", function()\n        local parent = this:GetParent()', '    rightBtn:SetScript("OnClick", function(self)\n        local parent = self:GetParent()')]

ADDON = os.path.join(os.path.dirname(__file__), "..", "Interface", "AddOns", "WoWTranslate")


def apply(path, edits):
    full = os.path.join(ADDON, path)
    with open(full, "r", encoding="utf-8") as f:
        s = f.read()
    for old, new in edits:
        if old not in s:
            print("MISSING ANCHOR in %s:\n%s" % (path, old[:120]))
            sys.exit(1)
        if s.count(old) != 1:
            print("AMBIGUOUS ANCHOR (%d hits) in %s:\n%s" % (s.count(old), path, old[:120]))
            sys.exit(1)
        s = s.replace(old, new)
    with open(full, "w", encoding="utf-8") as f:
        f.write(s)
    print("patched %s (%d edits)" % (path, len(edits)))


# ---------------------------------------------------------------------------
# WoWTranslate_API.lua
# ---------------------------------------------------------------------------
apply("WoWTranslate_API.lua", [
    # 1. pollFrame
    (
        '''    pollFrame:SetScript("OnUpdate", function()
        elapsed = elapsed + arg1''',
        '''    pollFrame:SetScript("OnUpdate", function(self, tick)
        elapsed = elapsed + tick''',
    ),
    # 2. healthCheckFrame
    (
        '''healthCheckFrame:SetScript("OnUpdate", function()
    healthCheckElapsed = healthCheckElapsed + arg1''',
        '''healthCheckFrame:SetScript("OnUpdate", function(self, tick)
    healthCheckElapsed = healthCheckElapsed + tick''',
    ),
])

# ---------------------------------------------------------------------------
# WoWTranslate.lua
# ---------------------------------------------------------------------------
apply("WoWTranslate.lua", [
    # 3. wtTargetRefreshFrame OnUpdate (this -> self)
    (
        '''    wtTargetRefreshFrame:SetScript("OnUpdate", function()
        if not this.wtRefreshTicks or this.wtRefreshTicks <= 0 then
            this:SetScript("OnUpdate", nil)
            return
        end
        this.wtRefreshTicks = this.wtRefreshTicks - 1''',
        '''    wtTargetRefreshFrame:SetScript("OnUpdate", function(self)
        if not self.wtRefreshTicks or self.wtRefreshTicks <= 0 then
            self:SetScript("OnUpdate", nil)
            return
        end
        self.wtRefreshTicks = self.wtRefreshTicks - 1''',
    ),
    # 4. wtTooltipFrame OnUpdate (arg1 -> tick)
    (
        '''            wtTooltipFrame:SetScript("OnUpdate", function()
                if not TooltipIsShown(GameTooltip) then''',
        '''            wtTooltipFrame:SetScript("OnUpdate", function(self, tick)
                if not TooltipIsShown(GameTooltip) then''',
    ),
    (
        '''                wtTooltipFrame.elapsed = wtTooltipFrame.elapsed + arg1''',
        '''                wtTooltipFrame.elapsed = wtTooltipFrame.elapsed + tick''',
    ),
    # 5. chat frame OnEvent hook - the core translation entry point
    (
        '''                    frame:SetScript("OnEvent", function()
                        hookCallCount = hookCallCount + 1

                        -- Capture event globals before origScript may clobber them
                        local capturedEvent = event
                        local capturedArg1  = arg1
                        local capturedArg2  = arg2
                        local capturedArg4  = arg4  -- channel name string for CHAT_MSG_CHANNEL
                        local capturedThis  = this''',
        '''                    -- 1.14.2: handlers receive (self, event, arg1, ...) instead of
                    -- the 1.12 implicit handler globals; the captured* locals below
                    -- now read the parameters.
                    frame:SetScript("OnEvent", function(self, event, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9)
                        local this = self
                        hookCallCount = hookCallCount + 1

                        -- Capture event params before origScript may clobber them
                        local capturedEvent = event
                        local capturedArg1  = arg1
                        local capturedArg2  = arg2
                        local capturedArg4  = arg4  -- channel name string for CHAT_MSG_CHANNEL
                        local capturedThis  = this''',
    ),
    (
        '''                            local origOk, origErr = pcall(origScript)''',
        '''                            -- 1.14.2: the original handler needs the args too
                            local origOk, origErr = pcall(origScript, this, event,
                                                         arg1, arg2, arg3, arg4,
                                                         arg5, arg6, arg7, arg8, arg9)''',
    ),
    # 6. deferFrame OnUpdate (this -> self)
    (
        '''                deferFrame:SetScript("OnUpdate", function()
                    this:SetScript("OnUpdate", nil)''',
        '''                deferFrame:SetScript("OnUpdate", function(self)
                    self:SetScript("OnUpdate", nil)''',
    ),
    # 7. eventFrame OnEvent (implicit event/arg1 -> params)
    (
        '''eventFrame:SetScript("OnEvent", function()
    if event == "ADDON_LOADED" and arg1 == "WoWTranslate" then''',
        '''eventFrame:SetScript("OnEvent", function(self, event, arg1, arg2, arg3, arg4, arg5)
    if event == "ADDON_LOADED" and arg1 == "WoWTranslate" then''',
    ),
    # 8. hookWatchdogFrame OnUpdate (arg1 -> tick)
    (
        '''hookWatchdogFrame:SetScript("OnUpdate", function()
    hookWatchdogElapsed = hookWatchdogElapsed + arg1''',
        '''hookWatchdogFrame:SetScript("OnUpdate", function(self, tick)
    hookWatchdogElapsed = hookWatchdogElapsed + tick''',
    ),
    # 9. ChatFrame_OnHyperlinkShow hook (this -> frame param)
    (
        '''    ChatFrame_OnHyperlinkShow = function(link, text, button)
        local capturedFrame = this''',
        '''    ChatFrame_OnHyperlinkShow = function(frame, link, text, button)
        local capturedFrame = frame''',
    ),
    # 10. wtNamePollFrame OnUpdate (arg1 -> tick)
    (
        '''        wtNamePollFrame:SetScript("OnUpdate", function()
            local key = wtNamePollFrame.pollKey
            if not key then return end
            wtNamePollFrame.pollElapsed = wtNamePollFrame.pollElapsed + arg1''',
        '''        wtNamePollFrame:SetScript("OnUpdate", function(self, tick)
            local key = wtNamePollFrame.pollKey
            if not key then return end
            wtNamePollFrame.pollElapsed = wtNamePollFrame.pollElapsed + tick''',
    ),
    # 11. wtGuildPollFrame OnUpdate (arg1 -> tick)
    (
        '''        wtGuildPollFrame:SetScript("OnUpdate", function()
            wtGuildPollFrame.pollElapsed = wtGuildPollFrame.pollElapsed + arg1''',
        '''        wtGuildPollFrame:SetScript("OnUpdate", function(self, tick)
            wtGuildPollFrame.pollElapsed = wtGuildPollFrame.pollElapsed + tick''',
    ),
    # 12. wtRankPollFrame OnUpdate (arg1 -> tick)
    (
        '''        wtRankPollFrame:SetScript("OnUpdate", function()
            wtRankPollFrame.pollElapsed = wtRankPollFrame.pollElapsed + arg1''',
        '''        wtRankPollFrame:SetScript("OnUpdate", function(self, tick)
            wtRankPollFrame.pollElapsed = wtRankPollFrame.pollElapsed + tick''',
    ),
    # 13. wtTooltipFrame watch OnUpdate (arg1 -> tick)
    (
        '''    wtTooltipFrame:SetScript("OnUpdate", function()
        local tip = wtTooltipFrame.watchTooltip''',
        '''    wtTooltipFrame:SetScript("OnUpdate", function(self, tick)
        local tip = wtTooltipFrame.watchTooltip''',
    ),
    (
        '''        wtTooltipFrame.watchElapsed = wtTooltipFrame.watchElapsed + arg1''',
        '''        wtTooltipFrame.watchElapsed = wtTooltipFrame.watchElapsed + tick''',
    ),
    (
        '''            wtTooltipFrame.layoutDelay = wtTooltipFrame.layoutDelay + arg1''',
        '''            wtTooltipFrame.layoutDelay = wtTooltipFrame.layoutDelay + tick''',
    ),
    # 14. refFrame (ItemRefTooltip) OnUpdate (arg1 -> tick)
    (
        '''            refFrame:SetScript("OnUpdate", function()
                if not TooltipIsShown(ItemRefTooltip) then''',
        '''            refFrame:SetScript("OnUpdate", function(self, tick)
                if not TooltipIsShown(ItemRefTooltip) then''',
    ),
    (
        '''                refFrame.elapsed = refFrame.elapsed + arg1''',
        '''                refFrame.elapsed = refFrame.elapsed + tick''',
    ),
    # 15. wtNameplateScanFrame OnUpdate (arg1 -> tick)
    (
        '''    wtNameplateScanFrame:SetScript("OnUpdate", function()
        wtNameplateScanElapsed = wtNameplateScanElapsed + arg1''',
        '''    wtNameplateScanFrame:SetScript("OnUpdate", function(self, tick)
        wtNameplateScanElapsed = wtNameplateScanElapsed + tick''',
    ),
    # 16. cleanupFrame OnUpdate (arg1 -> tick)
    (
        '''cleanupFrame:SetScript("OnUpdate", function()
    cleanupElapsed = cleanupElapsed + arg1''',
        '''cleanupFrame:SetScript("OnUpdate", function(self, tick)
    cleanupElapsed = cleanupElapsed + tick''',
    ),
    # 18. outgoing-toggle button OnMouseUp (implicit arg1 button -> param)
    (
        '''    f:SetScript("OnMouseUp", function()
        if arg1 == "LeftButton" then''',
        '''    f:SetScript("OnMouseUp", function(self, button)
        if button == "LeftButton" then''',
    ),
    # 17. itemCacheFrame OnUpdate (arg1 -> tick)
    (
        '''itemCacheFrame:SetScript("OnUpdate", function()
    itemCacheElapsed = itemCacheElapsed + arg1''',
        '''itemCacheFrame:SetScript("OnUpdate", function(self, tick)
    itemCacheElapsed = itemCacheElapsed + tick''',
    ),
])


# ---------------------------------------------------------------------------
# WoWTranslate_Minimap.lua
# ---------------------------------------------------------------------------
apply("WoWTranslate_Minimap.lua", MINIMAP_EDITS)

# ---------------------------------------------------------------------------
# WoWTranslate_Config.lua
# ---------------------------------------------------------------------------
apply("WoWTranslate_Config.lua", CONFIG_EDITS)
# ---------------------------------------------------------------------------
# WoWTranslate_Compat.lua
# ---------------------------------------------------------------------------
compat = '''-- WoWTranslate_Compat.lua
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
'''
with open(os.path.join(ADDON, "WoWTranslate_Compat.lua"), "w", encoding="utf-8") as f:
    f.write(compat)
print("wrote WoWTranslate_Compat.lua")

# ---------------------------------------------------------------------------
# TOC
# ---------------------------------------------------------------------------
toc = '''## Interface: 11402
## Title: WoWTranslate
## Notes: Real-time chat translation for WoW 1.14.2 Classic Era
## OptionalDeps: WIM
## Version: 1.3-1142
## Author: belthazor, WoWTranslateTeam
## SavedVariables: WoWTranslateDB WoWTranslateCache WoWTranslateDebugLog

WoWTranslate_Compat.lua
WoWTranslate_Glossary.lua
WoWTranslate_OutGlossary.lua
WoWTranslate_Cache.lua
WoWTranslate_API.lua
WoWTranslate_Config.lua
WoWTranslate_Minimap.lua
WoWTranslate_OutgoingToggle.lua
WoWTranslate.lua
Bindings.xml
'''
with open(os.path.join(ADDON, "WoWTranslate.toc"), "w", encoding="utf-8") as f:
    f.write(toc)
print("wrote WoWTranslate.toc (Interface 11402)")

# ---------------------------------------------------------------------------
# Post-conditions
# ---------------------------------------------------------------------------
must_exist = [
    ("WoWTranslate_Compat.lua", "UnitXP = function("),
    ("WoWTranslate.lua", "function(self, event, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9)"),
    ("WoWTranslate.lua", "pcall(origScript, this, event,"),
]
for f, needle in must_exist:
    with open(os.path.join(ADDON, f), encoding="utf-8") as fh:
        if needle not in fh.read():
            print("POST-CHECK FAILED: %s does not contain %r" % (f, needle))
            sys.exit(1)

# Remaining implicit-global uses inside SetScript handlers should now be zero
# (plain `this` reads outside handlers and local `arg` variables are fine).
body = open(os.path.join(ADDON, "WoWTranslate.lua"), encoding="utf-8").read()
handlers = re.findall(r'SetScript\("(?:OnUpdate|OnEvent)"[^\n]*\n(?:(?!\n\w|\nlocal \w|\nfor |\nend\)|\nfunction ).)*', body)
leaks = [h for h in handlers if re.search(r'\bthis\.[A-Za-z]|\barg[1-9]\b', h)]
if leaks:
    print("WARNING: %d handler(s) may still read implicit globals:" % len(leaks))
    for h in leaks:
        print(h.splitlines()[0])
print("addon port complete")
