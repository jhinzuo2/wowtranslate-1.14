-- Chat translation engine (the part HermesProxy used to do in packets).
-- Incoming: message-event filters; the original line is suppressed and a
-- tagged [X-WT] line replaces it when the translation is ready
-- (show-original appends the Chinese on that same line instead).
-- Outgoing: chat-editbox Enter handler holds the message, translates, sends.
-- The global SendChatMessage is deliberately NOT replaced: doing so puts
-- this addon in every other addon's call stack, and their protected chat
-- calls then get ADDON_ACTION_BLOCKED blamed on WoWTranslate (seen with
-- RavenTurtle's RavenStockUI). Only text the user types is intercepted.

local _, WT = ...

local cache = {}       -- "from>to\001text" -> translation
local cacheOrder = {}
local function CacheGet(key) return cache[key] end
local function CachePut(key, value)
    if cache[key] then return end
    cache[key] = value
    table.insert(cacheOrder, key)
    if #cacheOrder > 500 then
        cache[table.remove(cacheOrder, 1)] = nil
    end
end
function WT.ClearTranslationCache()
    cache, cacheOrder = {}, {}
    if WT.ClearChannelCache then WT.ClearChannelCache() end
end

-- Text starting with /, . or # (after optional spaces) is a command,
-- never chat: never translate it, never sit in its Enter stack.
local function IsCommandText(text)
    if type(text) ~= "string" then return false end
    local first = text:match("^%s*(.)")
    return first == "/" or first == "." or first == "#"
end

-- Item/quest/spell links: the client already knows the English
-- name, Google translating the CN display text only mangles it and
-- loses the link. Protect links with placeholders before sending,
-- restore after, swapping display text to the client's EN name
-- where resolvable (link itself stays clickable either way).
local function EnglishLinkName(linkType, id)
    id = tonumber(id)
    if not id then return nil end
    if linkType == "item" and GetItemInfo then
        return (GetItemInfo(id))
    elseif linkType == "spell" and GetSpellInfo then
        return (GetSpellInfo(id))
    elseif linkType == "quest" and C_QuestLog
        and C_QuestLog.GetTitleForQuestID then
        return C_QuestLog.GetTitleForQuestID(id)
    end
    return nil
end

local function ProtectLinks(msg)
    local links = {}
    local text = msg:gsub("(|c%x%x%x%x%x%x%x%x)?(|H(%a+):(%d+)[^|]*|h)(%b[])(|h)(|r)?",
        function(color, open, linkType, id, display, close)
            local en = EnglishLinkName(linkType, id)
            local restored = (color or "") .. open
                .. (en and ("[" .. en .. "]") or display) .. close .. "|r"
            table.insert(links, restored)
            return "[[WTLink" .. #links .. "]]"
        end)
    -- links without color wrapper / non-bracket display
    text = text:gsub("(|H(%a+):(%d+)[^|]*|h)(.-)(|h)",
        function(open, linkType, id, display, close)
            local en = EnglishLinkName(linkType, id)
            local restored = open
                .. (en and ("[" .. en .. "]") or display) .. close
            table.insert(links, restored)
            return "[[WTLink" .. #links .. "]]"
        end)
    return text, links
end

local function RestoreLinks(text, links)
    if not links or #links == 0 then return text end
    local used = {}
    text = text:gsub("%[%[%s*WTLink%s*(%d+)%s*%]%]", function(n)
        n = tonumber(n)
        if links[n] then
            used[n] = true
            return links[n]
        end
        return ""
    end)
    -- translator dropped a placeholder: append the link so it
    -- is not lost entirely
    for i, link in ipairs(links) do
        if not used[i] then text = text .. " " .. link end
    end
    return text
end

local EVENT_CODE = {
    CHAT_MSG_SAY = "s", CHAT_MSG_YELL = "y", CHAT_MSG_WHISPER = "w",
    CHAT_MSG_PARTY = "p", CHAT_MSG_PARTY_LEADER = "p",
    CHAT_MSG_RAID = "r", CHAT_MSG_RAID_LEADER = "r", CHAT_MSG_RAID_WARNING = "r",
    CHAT_MSG_GUILD = "g", CHAT_MSG_OFFICER = "o",
    CHAT_MSG_BATTLEGROUND = "b", CHAT_MSG_BATTLEGROUND_LEADER = "b",
    CHAT_MSG_INSTANCE_CHAT = "b", CHAT_MSG_INSTANCE_CHAT_LEADER = "b",
    CHAT_MSG_EMOTE = "e", CHAT_MSG_TEXT_EMOTE = "e",
    CHAT_MSG_CHANNEL = "c", CHAT_MSG_SYSTEM = "x",
}
local CHAT_TYPE_CODE = {
    SAY = "s", YELL = "y", WHISPER = "w", PARTY = "p", RAID = "r",
    RAID_WARNING = "r", GUILD = "g", OFFICER = "o", BATTLEGROUND = "b",
    INSTANCE_CHAT = "b", EMOTE = "e", CHANNEL = "c",
}

local function IncomingEnabled(code)
    local db = WoWTranslateDB
    if not (db.enabled and db.incoming and WT.proxyVersion) then return false end
    if db.pauseWhileAfk and WT.afk then return false end
    return db.inTypes[code] and true or false
end

local CODE_TAG = {
    s = "SAY", y = "Y", w = "W", p = "P", r = "R", g = "G",
    o = "O", b = "BG", e = "E", c = "C", x = "SYS",
}

-- Numbered channels keep their identity in the tag ("[World-WT]"):
-- with the original line suppressed, a plain "[C-WT]" would not say
-- whether the message came from World, Trade or LookingForGroup.
local function LineTag(event, code, channelNumber, channelName)
    if event == "CHAT_MSG_CHANNEL" and channelNumber then
        local name = channelName
        -- Respect the channel-names toggle: with it off the tag
        -- keeps the raw Chinese channel name ("[世界-WT]"), it must
        -- not silently become "[World-WT]" via the dictionary.
        if name and WoWTranslateDB.translateChannels
            and WT.TranslateChannelText then
            name = WT.TranslateChannelText(name)
        end
        if name and name ~= "" then
            name = name:gsub("^%d+%.%s*", "")
            -- No channel number (Leon: not needed): "[世界-WT]".
            -- Also dodges pfUI channelnumonly, which reduced
            -- "[4. 世界-WT]" to "[4]".
            return "[" .. name .. "-WT]"
        end
        return "[" .. channelNumber .. "-WT]"
    end
    return "[" .. (CODE_TAG[code] or "?") .. "-WT]"
end

local function ChatColorHex(event, channelNumber)
    if not WoWTranslateDB.matchChatColor then return nil end
    local chatType = event:gsub("^CHAT_MSG_", "")
    local info = ChatTypeInfo[chatType]
    if chatType == "CHANNEL" and channelNumber then
        info = ChatTypeInfo["CHANNEL" .. channelNumber] or info
    end
    if not info then return nil end
    return string.format("%02x%02x%02x",
        info.r * 255, info.g * 255, info.b * 255)
end

-- Clickable player link around the display name (class-colored when the
-- sender GUID resolves). With the original line suppressed, this is the
-- only name left to click for whisper/invite, so it must stay a link;
-- the link target keeps the real name.
local function NameLink(rawSender, display, senderGUID)
    local shown = "[" .. display .. "]"
    if senderGUID and GetPlayerInfoByGUID then
        local _, class = GetPlayerInfoByGUID(senderGUID)
        local color = class and RAID_CLASS_COLORS
            and RAID_CLASS_COLORS[class]
        if color then
            shown = string.format("|cff%02x%02x%02x[%s]|r",
                color.r * 255, color.g * 255, color.b * 255, display)
        end
    end
    if rawSender and rawSender ~= ""
        and not rawSender:find("|", 1, true) then
        return "|Hplayer:" .. rawSender .. "|h" .. shown .. "|h"
    end
    return shown
end

local function ComposeLine(tag, nameText, body, hex)
    if not hex then
        local text = (nameText and (nameText .. " ") or "") .. body
        return "|cff33ccff" .. tag .. "|r " .. text
    end
    -- Item/spell links inside the body (mostly the appended
    -- original) end in |r, which reset the whole rest of the line
    -- to default color. Reopen the chat color after every |r so
    -- bracketed links don't break formatting; links stay clickable.
    body = body:gsub("|r", "|r|cff" .. hex)
    if nameText then
        -- The name may end in a class-color |r inside its link, so
        -- reopen the chat color for the message part.
        return "|cff" .. hex .. tag .. " " .. nameText
            .. " |cff" .. hex .. body .. "|r"
    end
    return "|cff" .. hex .. tag .. " " .. body .. "|r"
end

-- Does this chat frame/tab actually subscribe to this event?
-- pfUI delivers events to every frame and classifies by type in its
-- AddMessage hook; our [X-WT] line carries no type metadata, so it
-- showed in EVERY tab (World channel in General leaked into combat/
-- guild tabs, and disabling a chat type in a tab didn't hide it).
-- Respect the frame's own subscription lists instead.
local function FrameWantsEvent(frame, event, channelName, channelNumber)
    if not frame then return false end
    local chatType = event:gsub("^CHAT_MSG_", "")
    -- Window settings live in GetChatWindowMessages/Channels.
    -- frame.messageTypeList is only registration defaults: Leon's
    -- combat/guild windows carry CHANNEL+GUILD there with empty
    -- channelList, which is exactly how WT lines bled through
    -- r41 (chatTypeList, nonexistent) and r43 (messageTypeList).
    local id = frame.GetID and frame:GetID() or nil
    local types, channels
    if id and GetChatWindowMessages then
        types = { GetChatWindowMessages(id) }
    end
    if id and GetChatWindowChannels then
        channels = { GetChatWindowChannels(id) }
    end
    if not types or #types == 0 then
        types = frame.messageTypeList or frame.chatTypeList
    end
    if type(types) == "table" and #types > 0 then
        local found = false
        for _, t in ipairs(types) do
            if t == event or t == chatType then found = true break end
        end
        if not found then return false end
    elseif frame ~= DEFAULT_CHAT_FRAME then
        -- no subscription info at all: only the default frame
        -- gets the line, never every empty window
        return false
    end
    if chatType == "CHANNEL" then
        if not channels then channels = frame.channelList end
        local zones = frame.zoneChannelList
        if channelName and type(channels) == "table" then
            local want = channelName:lower()
            local base = want:match("^(.-)%s*%-") or want
            for _, name in ipairs(channels) do
                if type(name) == "string" then
                    local have = name:lower()
                    if have == want or have == base then
                        return true
                    end
                end
            end
        end
        if channelNumber and type(zones) == "table" then
            for _, zid in ipairs(zones) do
                if zid == channelNumber then return true end
            end
        end
        -- Custom channel not in this window's channel list (empty
        -- list included) rejects. Zone channels ("综合 - 奥格瑞玛")
        -- are governed by the CHANNEL type subscription above.
        if channelName and not channelName:find(" - ", 1, true) then
            return false
        end
    end
    return true
end

-- /wt chatdebug: per-window subscription dump, so a bleed report
-- shows exactly which lists each frame carries.
function WT.ChatDebug()
    for i = 1, NUM_CHAT_WINDOWS or 10 do
        local f = _G["ChatFrame" .. i]
        if f then
            local types = GetChatWindowMessages and { GetChatWindowMessages(i) }
            if not types or #types == 0 then types = f.messageTypeList end
            local hasChannel, hasGuild = false, false
            if type(types) == "table" then
                for _, t in ipairs(types) do
                    if t == "CHAT_MSG_CHANNEL" or t == "CHANNEL" then
                        hasChannel = true
                    end
                    if t == "CHAT_MSG_GUILD" or t == "GUILD" then
                        hasGuild = true
                    end
                end
            end
            WT.Print(string.format(
                "CF%d %s types=%s channel=%s guild=%s channels=[%s]",
                i, tostring(GetChatWindowInfo and GetChatWindowInfo(i)),
                type(types) == "table" and #types or "nil",
                tostring(hasChannel), tostring(hasGuild),
                GetChatWindowChannels and table.concat({ GetChatWindowChannels(i) }, ",") or "nil"))
        end
    end
end

local function MakeFilter(event)
    local code = EVENT_CODE[event]
    return function(chatFrame, _, msg, sender, ...)
        if type(msg) ~= "string" or not IncomingEnabled(code) then
            return false
        end
        if not WT.HasChinese(msg) then return false end
        if IsCommandText(msg) then return false end
        -- Own messages come back through say/whisper-inform paths; the
        -- outgoing hook already handled them.
        if sender and ((WT.NormalizeName and WT.NormalizeName(sender))
            or sender) == UnitName("player") then
            return false
        end
        -- No duplicate suppression: if a player spams the same line
        -- 3x, Leon wants to see 3 lines. Cache/dedupe still makes
        -- repeats instant without extra DLL requests.
        local key = "zh>en\001" .. msg
        -- Cached translations go through the same tagged-line path
        -- below (DLL cache makes repeats fast) for a uniform format.
        local senderName = sender
        local channelNumber = select(6, ...)
        local channelName = select(7, ...)
        local senderGUID = select(10, ...)
        local channelName = select(7, ...) or select(2, ...)
        local tag = LineTag(event, code, channelNumber, channelName)
        -- Kick the sender-name lookup NOW, not in the callback below:
        -- otherwise the name request only starts after the message
        -- translation lands and the next lines still show raw CN.
        if senderName and WT.NameDisplay then
            -- Verbatim sender (spaced CN names!); NormalizeName in
            -- Lookup strips only a -Realm suffix. Ambiguate dropped
            -- the first token of "新手 戰火".
            local who = WT.NormalizeName and WT.NormalizeName(senderName)
                or senderName
            if who and who ~= "" then WT.NameDisplay(who) end
        end
        local protectedMsg, msgLinks = ProtectLinks(msg)
        WT.Translate(protectedMsg, "zh", "en", function(translation)
            if translation and translation ~= "" then
                translation = RestoreLinks(translation, msgLinks)
            end
            if not translation or translation == "" then
                -- Translation failed: show the original we suppressed,
                -- with the same tag/name/color the translation would get.
                local who = senderName
                    and ((WT.NormalizeName and WT.NormalizeName(senderName))
                        or senderName) or nil
                if who == "" then who = senderName end
                local display = who
                if who and WT.NameDisplay then
                    display = WT.NameDisplay(who) or who
                end
                local fallback = ComposeLine(tag,
                    display and NameLink(senderName, display, senderGUID)
                        or nil,
                    msg, ChatColorHex(event, channelNumber))
                if chatFrame and chatFrame.AddMessage
                    and FrameWantsEvent(chatFrame, event, channelName, channelNumber) then
                    chatFrame:AddMessage(fallback)
                end
                return
            end
            CachePut(key, translation)
            -- Always show a name: translated if known, else the raw
            -- Chinese name (Lookup inside NameDisplay also asks the DLL,
            -- so later lines get the English name).
            local who = senderName
                and ((WT.NormalizeName and WT.NormalizeName(senderName))
                    or senderName) or nil
            if who == "" then who = senderName end
            if who and WT.NameDisplay then
                local display = WT.NameDisplay(who)
                WT.lastSenderDebug = "sender=" .. tostring(senderName)
                    .. " who=" .. tostring(who)
                    .. " display=" .. tostring(display)
                    .. " cached=" .. tostring(WoWTranslateDB.names[who])
                who = display or who
            end
            -- System lines ("X has gone offline.") carry the name inside
            -- the translated text; bracket it like the client does.
            if event == "CHAT_MSG_SYSTEM" then
                local rawName = msg:match("^[\128-\255]+")
                if rawName and WT.HasChinese(rawName) then
                    local display = (WT.NameDisplay and WT.NameDisplay(rawName))
                        or rawName
                    -- translation text has the English name without the
                    -- * marker; search for that, bracket with marker.
                    local plain = display:gsub("%*$", "")
                    local at = translation:find(plain, 1, true)
                        or translation:find(display, 1, true)
                    if at and translation:sub(at, at + #display - 1) == display then
                        plain = display
                    end
                    if at then
                        translation = translation:sub(1, at - 1)
                            .. NameLink(rawName, display, senderGUID)
                            .. translation:sub(at + #plain)
                    end
                end
            end
            local nameText = nil
            if who and who ~= "" then
                nameText = NameLink(senderName, who, senderGUID)
            end
            if WoWTranslateDB.showOriginalIn then
                -- Inside the ComposeLine color wrapper, and sender
                -- color codes stripped: spam text carrying
                -- |cffffffff[...]|r rendered white/unclickable-
                -- looking. Links in the original stay clickable.
                local orig = msg:gsub("|c%x%x%x%x%x%x%x%x", "")
                    :gsub("|r", "")
                translation = translation .. " (" .. orig .. ")"
            end
            local line = ComposeLine(tag, nameText, translation,
                ChatColorHex(event, channelNumber))
            if chatFrame and chatFrame.AddMessage
                and FrameWantsEvent(chatFrame, event, channelName, channelNumber) then
                chatFrame:AddMessage(line)
            end
        end)
        return true -- suppress original; [X-WT] line replaces it
    end
end

-- Outgoing -----------------------------------------------------------------
-- Intercept only the chat editboxes' Enter key. Other addons calling
-- SendChatMessage themselves never pass through WoWTranslate code, so
-- their calls keep their own taint/hardware-event standing.
local function OutgoingEnabled(chatType)
    local db = WoWTranslateDB
    if not (db.enabled and db.outgoing and WT.proxyVersion) then return false end
    local code = CHAT_TYPE_CODE[chatType or "SAY"]
    return code and db.outTypes[code] and true or false
end

-- These chat types may only be sent from a hardware event (key press /
-- click). An async translation callback has none, so for them the
-- translation is put back in the editbox and the user's next Enter --
-- a hardware event, and the text is Chinese so it passes straight
-- through -- sends it. All other types can be sent from the callback.
local HARDWARE_CHAT = { SAY = true, YELL = true, EMOTE = true }

local editBoxState = {} -- [editBox] = { original, pending, bypassText }


local function DeactivateChat(editBox, typedMsg)
    if typedMsg and editBox.AddHistoryLine then
        editBox:AddHistoryLine(typedMsg)
    end
    if ChatEdit_DeactivateChat then
        ChatEdit_DeactivateChat(editBox)
    else
        editBox:ClearFocus()
        editBox:Hide()
    end
end

local function SendOutgoing(text, typedMsg, chatType, language, target)
    SendChatMessage(text, chatType, language, target)
    if WoWTranslateDB.showOriginalOut then
        WT.Print("sent: " .. text .. " (typed: " .. typedMsg .. ")")
    end
end

local function EditBoxEnterPressed(editBox, ...)
    local state = editBoxState[editBox]
    if not state then return end
    local msg = editBox:GetText()
    if state.pending then
        if IsCommandText(msg) then
            -- Command while a translation is in flight: cancel the
            -- pending send and let the command run now.
            state.pending = false
            state.cancelled = (state.cancelled or 0) + 1
            return state.original(editBox, ...)
        end
        WT.Print("still translating...")
        return
    end
    if state.bypassText and msg == state.bypassText then
        -- Previous translation failed; this Enter sends the original.
        state.bypassText = nil
        return state.original(editBox, ...)
    end
    state.bypassText = nil
    local chatType = editBox:GetAttribute("chatType") or "SAY"
    if type(msg) ~= "string" or msg == ""
        or IsCommandText(msg) or WT.HasChinese(msg)
        or not OutgoingEnabled(chatType) then
        return state.original(editBox, ...)
    end
    local target
    if chatType == "WHISPER" then
        target = editBox:GetAttribute("tellTarget")
    elseif chatType == "CHANNEL" then
        target = editBox:GetAttribute("channelTarget")
    end
    local language = editBox.language
    local key = "en>zh\001" .. msg
    local cached = CacheGet(key)
    if cached then
        -- Still inside the Enter hardware event: safe for every type.
        DeactivateChat(editBox, msg)
        SendOutgoing(cached, msg, chatType, language, target)
        return
    end
    state.pending = true
    local token = state.cancelled or 0
    WT.Print("translating...")
    -- Close the chatbox NOW so movement/combat work while waiting.
    -- Non-hardware types send from the callback; say/yell/emote stash
    -- the translation and prefill it next time the box opens.
    DeactivateChat(editBox, msg)
    -- Never lock the editbox for the full 30s channel timeout.
    C_Timer.After(10, function()
        if state.pending and (state.cancelled or 0) == token then
            state.pending = false
            state.cancelled = token + 1
            WT.Print("|cffff5555translation timed out - original is in chat history (arrow up)|r")
        end
    end)
    WT.Translate(msg, "en", "zh", function(translation, err)
        if (state.cancelled or 0) ~= token then return end
        state.pending = false
        if translation and translation ~= "" then
            CachePut(key, translation)
            if HARDWARE_CHAT[chatType] then
                state.readyText = translation
                state.readyType = chatType
                WT.Print("translated - open chat and press Enter to send")
            else
                SendOutgoing(translation, msg, chatType, language, target)
            end
        elseif HARDWARE_CHAT[chatType] then
            WT.Print("|cffff5555translation failed (" .. tostring(err)
                .. ") - original is in chat history (arrow up)|r")
        else
            WT.Print("|cffff5555translation failed (" .. tostring(err) .. "), sending original|r")
            SendOutgoing(msg, msg, chatType, language, target)
        end
    end)
end

local function InstallEditBox(editBox)
    if not editBox or editBoxState[editBox] then return end
    local original = editBox:GetScript("OnEnterPressed")
    if not original then return end
    local state = { original = original, hooked = true }
    editBoxState[editBox] = state
    editBox:SetScript("OnEnterPressed", EditBoxEnterPressed)
    -- Slash commands must execute with NO addon code in the stack:
    -- forwarding /target through our handler taints it and the client
    -- forbids the protected TargetUnit call (ADDON_ACTION_FORBIDDEN
    -- blamed on WoWTranslate). So while the text starts with /, . or #
    -- the ORIGINAL Enter handler is restored; our handler only sits
    -- on plain chat text.
    local function SyncHandler(box)
        local command = IsCommandText(box:GetText() or "")
        if command and state.pending then
            state.pending = false
            state.cancelled = (state.cancelled or 0) + 1
        end
        if command then state.readyText = nil end
        if command and state.hooked then
            state.hooked = false
            box:SetScript("OnEnterPressed", state.original)
        elseif not command and not state.hooked then
            state.hooked = true
            box:SetScript("OnEnterPressed", EditBoxEnterPressed)
        end
    end
    state.sync = SyncHandler
    editBox:HookScript("OnTextChanged", SyncHandler)
    editBox:HookScript("OnEditFocusGained", function(box)
        SyncHandler(box)
        if state.readyText and (box:GetText() or "") == "" then
            box:SetText(state.readyText)
            if box.SetCursorPosition then
                box:SetCursorPosition(#state.readyText)
            end
            state.readyText = nil
            SyncHandler(box)
        end
    end)
end

local function InstallAllEditBoxes()
    -- 1..NUM_CHAT_WINDOWS are the permanent windows; scan a few past
    -- them so temporary windows (whisper pop-outs) are covered too.
    for i = 1, math.max(NUM_CHAT_WINDOWS or 10, 20) do
        InstallEditBox(_G["ChatFrame" .. i .. "EditBox"])
    end
end

local watchdog = CreateFrame("Frame")
local watchdogElapsed = 0
watchdog:SetScript("OnUpdate", function(_, tick)
    watchdogElapsed = watchdogElapsed + tick
    if watchdogElapsed < 0.2 then return end
    watchdogElapsed = 0
    for box, state in pairs(editBoxState) do
        if box:IsShown() and state.sync then state.sync(box) end
    end
end)

WT.AddLoadedHook(function()
    for event in pairs(EVENT_CODE) do
        ChatFrame_AddMessageEventFilter(event, MakeFilter(event))
    end
    InstallAllEditBoxes()
    -- Temporary chat windows created later get their editbox hooked too.
    for _, fnName in ipairs({ "FCF_OpenNewWindow", "FCF_OpenTemporaryWindow" }) do
        if _G[fnName] then
            hooksecurefunc(fnName, function()
                C_Timer.After(0, InstallAllEditBoxes)
            end)
        end
    end
end)

-- Guild message of the day (the "m" type) ----------------------------------
local lastMotd = nil
local function TranslateMotd()
    local db = WoWTranslateDB
    if not (db.enabled and db.incoming and db.inTypes.m and WT.proxyVersion) then
        return
    end
    local motd = GetGuildInfoText and GetGuildInfoText() or nil
    if not motd or motd == "" or motd == lastMotd or not WT.HasChinese(motd) then
        return
    end
    lastMotd = motd
    WT.Translate(motd, "zh", "en", function(translation)
        if translation and translation ~= "" then
            DEFAULT_CHAT_FRAME:AddMessage(ComposeLine("[G-WT]", nil,
                "Guild MOTD: " .. translation,
                ChatColorHex("CHAT_MSG_GUILD", nil)))
        end
    end)
end

local motdFrame = CreateFrame("Frame")
motdFrame:RegisterEvent("PLAYER_ENTERING_WORLD")
motdFrame:RegisterEvent("GUILD_MOTD")
motdFrame:SetScript("OnEvent", function(_, event, motd)
    if event == "GUILD_MOTD" and motd then
        lastMotd = nil
        C_Timer.After(1, TranslateMotd)
    else
        C_Timer.After(3, TranslateMotd)
    end
end)
