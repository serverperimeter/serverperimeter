-- ServerPerimeter helpers for HAProxy (Lua 5.3 or newer)
--   hpm_fp        : fingerprint of the visitor's request headers -> txn.fp (8 hex digits)
--   hpm_challenge : the proof-of-work page

local CHALLENGE_FILE = "@MAP_DIR@/challenge.html"

local function fnv1a(s)
    local h = 0x811c9dc5
    for i = 1, #s do
        h = h ~ s:byte(i)
        h = (h * 0x01000193) & 0xffffffff
    end
    return string.format("%08x", h)
end

local FP_HEADERS = {
    "user-agent", "accept", "accept-language", "accept-encoding",
    "sec-ch-ua", "sec-ch-ua-platform", "sec-fetch-mode", "sec-fetch-site", "upgrade-insecure-requests",
}

-- Headers added by a proxy or CDN, or that change per request, say nothing about the client
local IGNORE = {
    ["x-forwarded-for"] = true, ["x-forwarded-proto"] = true, ["x-real-ip"] = true,
    ["cf-connecting-ip"] = true, ["cf-ipcountry"] = true, ["cf-ray"] = true, ["cf-visitor"] = true,
    ["cdn-loop"] = true, ["cf-worker"] = true, ["true-client-ip"] = true,
    ["x-hpm-hcc"] = true, ["x-hpm-u"] = true, ["cookie"] = true, ["host"] = true,
    ["content-length"] = true, ["content-type"] = true, ["referer"] = true,
    ["connection"] = true,       -- hidden from Lua since HAProxy 2.4: ignored so that fingerprints survive an upgrade
}

core.register_action("hpm_fp", { "http-req" }, function(txn)
    local hdrs = txn.http:req_get_headers()
    local parts = {}
    for _, name in ipairs(FP_HEADERS) do
        local v = hdrs[name]
        parts[#parts + 1] = name .. "=" .. ((v and v[0]) or "")
    end
    local names = {}
    for name, _ in pairs(hdrs) do
        if not IGNORE[name] then names[#names + 1] = name end
    end
    table.sort(names)
    parts[#parts + 1] = "h=" .. table.concat(names, ",")
    txn:set_var("txn.fp", fnv1a(table.concat(parts, "|")))
end)

local function read_page()
    local f = io.open(CHALLENGE_FILE, "r")
    if not f then return nil end
    local s = f:read("*a")
    f:close()
    return s
end

-- Read once at start: with a `chroot` line in haproxy.cfg the file cannot be opened later.
-- Without chroot, edits to the page show up immediately; with chroot, after a reload.
local page = read_page() or "<!doctype html><title>Check</title><p>Browser verification is required.</p>"

core.register_service("hpm_challenge", "http", function(applet)
    local body = read_page() or page
    applet:set_status(403)
    applet:add_header("content-type", "text/html; charset=utf-8")
    applet:add_header("cache-control", "no-store")
    applet:add_header("content-length", tostring(#body))
    applet:start_response()
    applet:send(body)
end)
