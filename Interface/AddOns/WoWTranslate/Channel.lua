-- DLL globals channel: replaces the HermesProxy addon-message link.
-- The injected WoWTranslate.dll polls/writes three globals on the main
-- thread (lua_getfield/lua_setfield - the only bridge this client allows):
--   WoWTranslateCmd   addon -> DLL command string (DLL clears it)
--   WoWTranslateState DLL -> addon status fields (\001-separated)
--   WoWTranslatePoll  DLL -> addon one completed result (addon clears it)

local _, WT = ...

local SEP = "\001"
local queue = {}    -- command strings waiting for WoWTranslateCmd to free up
local pending = {}  -- request id -> callback(translation, err)
local counter = 0

local function Enqueue(...)
    local parts = { ... }
    for i = 1, #parts do parts[i] = tostring(parts[i] or "") end
    table.insert(queue, table.concat(parts, SEP))
end

local function EnqueueFront(...)
    local parts = { ... }
    for i = 1, #parts do parts[i] = tostring(parts[i] or "") end
    table.insert(queue, 1, table.concat(parts, SEP))
end

-- Addon-side cache + in-flight dedupe. World-channel LFG spam repeats
-- the same lines constantly and every chat window's filter asks again;
-- without this the DLL log fills with thousands of cache hits and fresh
-- lines queue behind them on the one-result-at-a-time Poll channel.
local resultCache = {}
local resultOrder = {}
local inflight = {} -- key -> { callback, ... }
function WT.ClearChannelCache()
    resultCache, resultOrder = {}, {}
end

-- Async translation through the DLL. callback(text) or callback(nil, err).
function WT.Translate(text, fromLang, toLang, callback, priority)
    local key = (fromLang or "zh") .. ">" .. (toLang or "en")
        .. "\001" .. text
    local cached = resultCache[key]
    if cached then
        if callback then callback(cached, nil) end
        return nil
    end
    if inflight[key] then
        table.insert(inflight[key], callback)
        return nil
    end
    inflight[key] = { callback }
    counter = counter + 1
    local id = "wt" .. counter
    pending[id] = function(translation, err)
        local callbacks = inflight[key]
        inflight[key] = nil
        if translation and translation ~= "" then
            resultCache[key] = translation
            table.insert(resultOrder, key)
            if #resultOrder > 1000 then
                resultCache[table.remove(resultOrder, 1)] = nil
            end
        end
        if callbacks then
            for _, cb in ipairs(callbacks) do
                if cb then cb(translation, err) end
            end
        end
    end
    if priority then
        EnqueueFront("translate_async", id, text, fromLang or "zh", toLang or "en")
    else
        Enqueue("translate_async", id, text, fromLang or "zh", toLang or "en")
    end
    -- Never leak a pending slot if the DLL is not injected.
    C_Timer.After(30, function()
        if pending[id] then
            local cb = pending[id]
            pending[id] = nil
            cb(nil, "timeout")
        end
    end)
    return id
end

function WT.SetBackendLive(name)
    if name and name ~= "auto" then
        Enqueue("configure_google_free", name)
    elseif name == "auto" then
        Enqueue("configure_google_free", "")
    end
    WT.proxyBackend = name
end

local function StateField(state, n)
    local pos = 1
    for _ = 1, n - 1 do
        local sepAt = state:find(SEP, pos, true)
        if not sepAt then return nil end
        pos = sepAt + 1
    end
    local sepAt = state:find(SEP, pos, true)
    if sepAt then return state:sub(pos, sepAt - 1) end
    return state:sub(pos)
end

local frame = CreateFrame("Frame")
local elapsed, stateElapsed = 0, 0
frame:SetScript("OnUpdate", function(_, tick)
    elapsed = elapsed + tick
    if elapsed < 0.05 then return end
    elapsed = 0

    if #queue > 0 and rawget(_G, "WoWTranslateCmd") == nil then
        _G.WoWTranslateCmd = table.remove(queue, 1)
    end

    local result = rawget(_G, "WoWTranslatePoll")
    if type(result) == "string" and result ~= "" then
        _G.WoWTranslatePoll = nil
        local id, status, payload = result:match("^([^|]*)|([^|]*)|(.*)$")
        local callback = id and pending[id]
        if callback then
            pending[id] = nil
            if status == "ok" then
                callback(payload, nil)
            else
                callback(nil, payload or status)
            end
        end
    end

    stateElapsed = stateElapsed + 0.05
    if stateElapsed >= 0.5 then
        stateElapsed = 0
        local state = rawget(_G, "WoWTranslateState")
        if type(state) == "string" then
            local pong = StateField(state, 1)
            local version = StateField(state, 2)
            if pong == "pong" then
                if not WT.proxyVersion then
                    WT.proxyVersion = version or "dll"
                    WT.proxyBackend = WoWTranslateDB.backend or "auto"
                    if WoWTranslateDB.backend then
                        WT.SetBackendLive(WoWTranslateDB.backend)
                    end
                    WT.Print("connected to DLL translation. /wt for options.")
                    WT.UpdateStatusText()
                end
            elseif WT.proxyVersion then
                WT.proxyVersion = nil
                WT.UpdateStatusText()
            end
        elseif WT.proxyVersion then
            WT.proxyVersion = nil
            WT.UpdateStatusText()
        end
    end
end)
