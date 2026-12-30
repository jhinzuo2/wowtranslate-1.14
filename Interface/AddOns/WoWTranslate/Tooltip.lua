-- Player tooltips: Chinese name, guild name and guild rank shown in English (display only).
-- Uses the same name translations as chat; a name not known yet is asked from the proxy and
-- the tooltip updates when the answer comes while you still hover that player.

local _, WT = ...

local WARSANS = "Interface\\AddOns\\WoWTranslate\\Fonts\\WarSansTT-Bliz-500.ttf"

local changedFonts = {}  -- tooltip line -> its font object before we touched it
local current = {}       -- raw strings of the player under the tooltip, for refreshing

local function Enabled()
    local db = WoWTranslateDB
    return db.enabled and db.translateNames and db.translateTooltips
end

local function Plain(text)
    return text:gsub("([%(%)%.%%%+%-%*%?%[%]%^%$])", "%%%1")
end

-- Lines that still show Chinese ("原名 | English") get WarSans so they aren't drawn bigger.
local function UseWarSans(line)
    if changedFonts[line] then return end
    local _, size, flags = line:GetFont()
    changedFonts[line] = line:GetFontObject()
    line:SetFont(WARSANS, size or 12, flags or "")
end

local function RestoreFonts()
    for line, fontObject in pairs(changedFonts) do
        if fontObject then line:SetFontObject(fontObject) end
    end
    wipe(changedFonts)
end

-- Replaces raw (once) in any left-hand line with its display form.
-- Idempotent: with keep-original style the shown form still contains
-- raw, so re-applying (timer/pfUI refresh) used to append
-- "| English*" again every pass -- name shown 2-4x. If the line
-- already carries the shown form or the English segment, skip.
local function ReplaceInLines(tooltip, raw, fromLine)
    local shown = WT.NameDisplay(raw, "plate")
    if not shown or shown == raw then return false end -- CN-only style
    local english = WT.LookupName and WT.LookupName(raw)
    local name = tooltip:GetName()
    for i = fromLine, tooltip:NumLines() do
        local line = _G[name .. "TextLeft" .. i]
        local text = line and line:GetText()
        if text and (text:find(shown, 1, true)
            or (english and text:find(english .. "*", 1, true))) then
            return false -- already translated, do not append again
        end
        if text and text:find(raw, 1, true) then
            line:SetText((text:gsub(Plain(raw), (shown:gsub("%%", "%%%%")), 1)))
            if WT.HasChinese(shown) then UseWarSans(line) end
            return true
        end
    end
    return false
end

local function Apply(tooltip)
    if not Enabled() then return end
    local _, unit = tooltip:GetUnit()
    if not unit or not UnitIsPlayer(unit) then return end

    local name = UnitName(unit)
    local guild, rank = GetGuildInfo(unit)
    current.name = name and WT.HasChinese(name) and name or nil
    current.guild = guild and WT.HasChinese(guild) and guild or nil
    current.rank = rank and WT.HasChinese(rank) and rank or nil
    if not (current.name or current.guild or current.rank) then return end

    local changed = false
    if current.name and ReplaceInLines(tooltip, current.name, 1) then changed = true end
    -- guild/rank handled by the direct line rewrite below (English only)
    -- pfUI rebuilds tooltip lines after OnTooltipSetUnit; if the guild
    -- line still shows raw Chinese, rewrite that line directly.
    if current.guild then
        -- Guild/rank: English only (never CN), marked with *.
        local guildEn = WT.LookupName and WT.LookupName(current.guild)
        local shownGuild = guildEn and (guildEn .. "*") or nil
        local rankEn = current.rank and WT.LookupName
            and WT.LookupName(current.rank)
        local shownRank = rankEn and (rankEn .. "*") or nil
        if shownGuild then
            local name = tooltip:GetName()
            local newText = "<" .. shownGuild .. ">"
            if shownRank then
                newText = newText .. " [" .. shownRank .. "]"
            elseif current.rank then
                newText = newText .. " [" .. current.rank .. "]"
            end
            -- pfUI adds its own green guild line below Blizzard's white
            -- one. Keep the LAST matching line (the green pfUI one,
            -- its font color survives SetText), blank the duplicates.
            local matches = {}
            for i = 1, tooltip:NumLines() do
                local line = _G[name .. "TextLeft" .. i]
                local text = line and line:GetText()
                if text and (text:find(current.guild, 1, true)
                    or (guildEn and text:find(guildEn, 1, true))) then
                    table.insert(matches, line)
                end
            end
            for idx, line in ipairs(matches) do
                if idx < #matches then
                    line:SetText("")
                else
                    line:SetText(newText)
                    if WT.HasChinese(newText) then UseWarSans(line) end
                end
                changed = true
            end
        end
    end
    if changed then tooltip:Show() end -- resize to the new text
end

local applyTicker
WT.AddLoadedHook(function()
    GameTooltip:HookScript("OnTooltipSetUnit", function(tooltip)
        Apply(tooltip)
        -- pfUI rebuilds tooltip lines on its own refresh cycle after
        -- us; with english-only style that restored the raw CN name
        -- and nothing re-applied. Re-apply while shown (Apply is
        -- idempotent now, so this cannot duplicate segments).
        if applyTicker then applyTicker:Cancel() end
        applyTicker = C_Timer.NewTicker(0.3, function()
            if tooltip:IsShown() then
                Apply(tooltip)
            else
                applyTicker:Cancel()
                applyTicker = nil
            end
        end)
    end)
    GameTooltip:HookScript("OnTooltipCleared", function()
        if applyTicker then applyTicker:Cancel(); applyTicker = nil end
        RestoreFonts()
        wipe(current)
    end)

    -- Answer for the player still under the mouse: rebuild the tooltip so it shows up now.
    WT.AddNameListener(function(raw)
        if not GameTooltip:IsShown() then return end
        if raw ~= current.name and raw ~= current.guild and raw ~= current.rank then return end
        local _, unit = GameTooltip:GetUnit()
        if unit then GameTooltip:SetUnit(unit) end
    end)
end)
