/**
 * Script Shield - Roblox Loader Platform
 * Cloudflare Worker + KV (binding: DB)
 *
 * What it does:
 * - Admin dashboard to manage scripts/keys
 * - One-click loadstring URL per script
 * - Protected loader delivery + encrypted payload
 * - HWID lock, expiry, place lock, bans, rate limits
 * - Broadcast / kick / logs
 */

const ADMIN_PASSWORD = "ChangeMe_12345";   // <-- غيّرها
const SERVER_SECRET  = "ChangeMe_ServerSecret_9832"; // <-- غيّرها (تبقى على السيرفر فقط)
const DISCORD_WEBHOOK = ""; // اختياري

const TTL = {
  nonce: 120,          // seconds
  ban: 30 * 60,        // 30 min
  fails: 10 * 60,
  adminLock: 10 * 60,
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const ip = request.headers.get("CF-Connecting-IP") || "0.0.0.0";
    const origin = url.origin;

    try {
      // Dashboard
      if (method === "GET" && path === "/") return html(renderDashboard(origin));
      if (method === "GET" && path === "/reset") return html(renderResetPage());
      if (method === "POST" && path === "/reset") return apiSelfReset(request, env);

      // Public loader endpoint (this is the loadstring target)
      const loadMatch = path.match(/^\/l\/([a-zA-Z0-9_-]{6,64})$/);
      if (method === "GET" && loadMatch) {
        return serveLoader(loadMatch[1], origin, env, request);
      }

      // Loader runtime API
      if (method === "POST" && path === "/api/v1/challenge") return apiChallenge(request, env, ip);
      if (method === "POST" && path === "/api/v1/handshake") return apiHandshake(request, env, ip);
      if (method === "POST" && path === "/api/v1/pulse") return apiPulse(request, env, ip);
      if (method === "POST" && path === "/api/v1/report") return apiReport(request, env);

      // Admin API
      if (path.startsWith("/api/admin/")) {
        const guard = await guardAdmin(request, env, ip);
        if (guard) return guard;
        return handleAdmin(request, env, path, method, origin);
      }

      return json({ ok: false, error: "Not found" }, 404);
    } catch (e) {
      return json({ ok: false, error: "Internal error" }, 500);
    }
  },
};

/* ========================= ADMIN ========================= */

async function guardAdmin(request, env, ip) {
  const lock = await env.DB.get(`adm_lock:${ip}`);
  if (lock) return json({ ok: false, error: "محاولات كثيرة. حاول بعد 10 دقائق." }, 429);

  const pass = request.headers.get("x-admin-pass") || "";
  if (pass !== ADMIN_PASSWORD) {
    const k = `adm_fail:${ip}`;
    const n = Number(await env.DB.get(k) || 0) + 1;
    if (n >= 8) {
      await env.DB.put(`adm_lock:${ip}`, "1", { expirationTtl: TTL.adminLock });
      await env.DB.delete(k);
    } else {
      await env.DB.put(k, String(n), { expirationTtl: TTL.adminLock });
    }
    return json({ ok: false, error: "كلمة المرور غير صحيحة" }, 401);
  }
  await env.DB.delete(`adm_fail:${ip}`);
  return null;
}

async function handleAdmin(request, env, path, method, origin) {
  if (path === "/api/admin/bootstrap" && method === "GET") {
    const scripts = await getScripts(env);
    const keys = await getKeys(env);
    const logs = await getLogs(env);
    const settings = await getSettings(env);
    const online = await getOnline(env);
    const now = Date.now();
    const onlineCount = Object.values(online).filter(v => now - (v.ts || 0) < 45000).length;
    return json({ ok: true, scripts, keys, logs, settings, onlineCount, origin });
  }

  if (path === "/api/admin/settings" && method === "POST") {
    const body = await request.json();
    const s = await getSettings(env);
    s.discordWebhook = typeof body.discordWebhook === "string" ? body.discordWebhook.trim().slice(0, 300) : s.discordWebhook;
    s.defaultBrand = typeof body.defaultBrand === "string" ? body.defaultBrand.trim().slice(0, 40) : s.defaultBrand;
    await env.DB.put("settings", JSON.stringify(s));
    return json({ ok: true, settings: s });
  }

  // Create script
  if (path === "/api/admin/scripts/create" && method === "POST") {
    const body = await request.json();
    const scripts = await getScripts(env);
    const id = makeId("sc");
    scripts[id] = {
      id,
      name: String(body.name || "سكريبت جديد").slice(0, 50),
      source: String(body.source || "-- ضع الكود هنا").slice(0, 400000),
      enabled: true,
      maintenance: false,
      placeId: String(body.placeId || "").trim().slice(0, 30),
      getKeyUrl: String(body.getKeyUrl || "").trim().slice(0, 300),
      brandColor: String(body.brandColor || "#22c55e").slice(0, 20),
      createdAt: Date.now(),
      updatedAt: Date.now(),
      version: 1,
    };
    await env.DB.put("scripts", JSON.stringify(scripts));
    await addLog(env, "script_create", "-", "-", `تم إنشاء سكربت: ${scripts[id].name}`);
    return json({ ok: true, script: scripts[id] });
  }

  // Update script
  if (path === "/api/admin/scripts/update" && method === "POST") {
    const body = await request.json();
    const id = String(body.id || "");
    const scripts = await getScripts(env);
    if (!scripts[id]) return json({ ok: false, error: "السكربت غير موجود" }, 404);
    const s = scripts[id];
    if (typeof body.name === "string") s.name = body.name.slice(0, 50);
    if (typeof body.source === "string") { s.source = body.source.slice(0, 400000); s.version = (s.version || 1) + 1; }
    if (typeof body.enabled === "boolean") s.enabled = body.enabled;
    if (typeof body.maintenance === "boolean") s.maintenance = body.maintenance;
    if (typeof body.placeId === "string") s.placeId = body.placeId.trim().slice(0, 30);
    if (typeof body.getKeyUrl === "string") s.getKeyUrl = body.getKeyUrl.trim().slice(0, 300);
    if (typeof body.brandColor === "string") s.brandColor = body.brandColor.slice(0, 20);
    s.updatedAt = Date.now();
    scripts[id] = s;
    await env.DB.put("scripts", JSON.stringify(scripts));
    return json({ ok: true, script: s });
  }

  // Delete script
  if (path === "/api/admin/scripts/delete" && method === "POST") {
    const body = await request.json();
    const id = String(body.id || "");
    const scripts = await getScripts(env);
    if (!scripts[id]) return json({ ok: false, error: "غير موجود" }, 404);
    const name = scripts[id].name;
    delete scripts[id];
    await env.DB.put("scripts", JSON.stringify(scripts));
    await addLog(env, "script_delete", "-", "-", `تم حذف سكربت: ${name}`);
    return json({ ok: true });
  }

  // Keys
  if (path === "/api/admin/keys/create" && method === "POST") {
    const body = await request.json();
    const keys = await getKeys(env);
    const count = Math.min(50, Math.max(1, Number(body.count) || 1));
    const hours = Math.max(0, Number(body.hours) || 0);
    const scriptId = String(body.scriptId || "ALL");
    const note = String(body.note || "").slice(0, 60);
    const maxUses = Math.max(0, Number(body.maxUses) || 0);
    const created = [];
    for (let i = 0; i < count; i++) {
      const key = "SK-" + rand(4).toUpperCase() + "-" + rand(4).toUpperCase() + "-" + rand(4).toUpperCase();
      keys[key] = {
        key,
        scriptId, // ALL or specific script id
        note,
        hwid: "",
        user: "",
        banned: false,
        createdAt: Date.now(),
        expiresAt: hours > 0 ? Date.now() + hours * 3600000 : 0,
        maxUses,
        uses: 0,
        lastUseAt: 0,
        lastResetAt: 0,
      };
      created.push(key);
    }
    await env.DB.put("keys", JSON.stringify(keys));
    await addLog(env, "keys_create", "-", "-", `تم إنشاء ${created.length} مفتاح`);
    return json({ ok: true, created });
  }

  if (path === "/api/admin/keys/action" && method === "POST") {
    const body = await request.json();
    const action = String(body.action || "");
    const key = String(body.key || "");
    const keys = await getKeys(env);
    if (action === "reset_all") {
      for (const k of Object.keys(keys)) keys[k].hwid = "";
    } else if (action === "delete_expired") {
      const now = Date.now();
      for (const k of Object.keys(keys)) { if (keys[k].expiresAt > 0 && keys[k].expiresAt < now) delete keys[k]; }
    } else if (keys[key]) {
      if (action === "ban") keys[key].banned = true;
      if (action === "unban") keys[key].banned = false;
      if (action === "reset_hwid") { keys[key].hwid = ""; keys[key].user = ""; }
      if (action === "delete") delete keys[key];
      if (action === "pause_toggle") {
        // pause by pushing expiry forward handled separately; simple toggle: set banned-like pause flag
        keys[key].paused = !keys[key].paused;
      }
    } else {
      return json({ ok: false, error: "المفتاح غير موجود" }, 404);
    }
    await env.DB.put("keys", JSON.stringify(keys));
    return json({ ok: true });
  }

  // Broadcast
  if (path === "/api/admin/broadcast" && method === "POST") {
    const body = await request.json();
    const text = String(body.text || "").trim().slice(0, 500);
    const b = {
      id: text ? String(Date.now()) : "0",
      text,
      kind: ["info", "warn", "danger"].includes(body.kind) ? body.kind : "info",
      mode: ["card", "banner", "overlay"].includes(body.mode) ? body.mode : "card",
      seconds: Math.max(0, Math.min(120, Number(body.seconds) || 0)),
    };
    await env.DB.put("broadcast", JSON.stringify(b));
    return json({ ok: true, broadcast: b });
  }

  // Kick / command
  if (path === "/api/admin/kick" && method === "POST") {
    const body = await request.json();
    const target = String(body.target || "ALL").trim();
    const clear = Boolean(body.clear);
    if (clear) {
      await env.DB.put("kick_list", JSON.stringify([]));
    } else {
      const list = await env.DB.get("kick_list", "json") || [];
      if (target && !list.includes(target)) list.push(target);
      await env.DB.put("kick_list", JSON.stringify(list.slice(-300)));
    }
    return json({ ok: true });
  }

  if (path === "/api/admin/clear_logs" && method === "POST") {
    await env.DB.put("logs", JSON.stringify([]));
    return json({ ok: true });
  }

  return json({ ok: false, error: "Not found" }, 404);
}
/* ========================= LOADER DELIVERY ========================= */

async function serveLoader(scriptId, origin, env, request) {
  const scripts = await getScripts(env);
  const script = scripts[scriptId];
  if (!script) {
    return new Response("-- Script not found", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
  }

  // Ensure per-script client token exists (used in signature, can be rotated by admin later if needed)
  if (!script.clientToken) {
    script.clientToken = rand(24);
    scripts[scriptId] = script;
    await env.DB.put("scripts", JSON.stringify(scripts));
  }

  const ua = (request.headers.get("user-agent") || "").toLowerCase();
  const isRoblox = ua.includes("roblox") || ua.includes("synapse") || ua.includes("krnl") || ua.includes("fluxus") || ua.includes("scriptware") || ua.includes("delta") || ua.includes("arceus") || ua.includes("solara");
  const isBrowser = !isRoblox && ua.includes("mozilla") && (ua.includes("chrome") || ua.includes("safari") || ua.includes("firefox") || ua.includes("edg"));
  if (isBrowser) {
    // Show a harmless page instead of raw loader source
    return html(`<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>${esc(script.name)}</title>
    <style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1220;color:#e5e7eb;font-family:Tahoma,Arial} .box{background:#121b2e;border:1px solid #26324d;border-radius:16px;padding:24px;max-width:520px} h1{margin:0 0 8px;color:#7dd3fc;font-size:22px} p{color:#9fb0cc;line-height:1.8} code{background:#0b1220;padding:3px 6px;border-radius:6px;direction:ltr;display:inline-block}</style></head>
    <body><div class="box"><h1>${esc(script.name)}</h1><p>هذا الرابط مخصص للاستخدام داخل اللودر فقط.</p><p>استخدمه بالشكل التالي داخل المنفذ:</p>
    <p><code>loadstring(game:HttpGet("${origin}/l/${script.id}"))()</code></p></div></body></html>`);
  }

  const lua = buildBootstrapLua({
    base: origin,
    scriptId: script.id,
    clientToken: script.clientToken,
    brandName: script.name,
    brandColor: script.brandColor || "#22c55e",
    getKeyUrl: script.getKeyUrl || (origin + "/reset"),
  });

  return new Response(lua, {
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "no-store, no-cache, must-revalidate, max-age=0",
      "x-content-type-options": "nosniff",
    },
  });
}

function buildBootstrapLua(cfg) {
  // Lua bootstrap. Keep it readable here; the security comes from server-side checks,
  // per-request encryption, nonce, HWID lock, and anti-tamper checks.
  // (You can obfuscate this output later if you want.)
  const base = JSON.stringify(cfg.base);
  const scriptId = JSON.stringify(cfg.scriptId);
  const clientToken = JSON.stringify(cfg.clientToken);
  const brandName = JSON.stringify(cfg.brandName);
  const brandColor = JSON.stringify(cfg.brandColor);
  const getKeyUrl = JSON.stringify(cfg.getKeyUrl);

  return `-- Script Shield Loader
-- Generated for: ${cfg.scriptId}

local BASE = ${base}
local SCRIPT_ID = ${scriptId}
local CLIENT_TOKEN = ${clientToken}
local BRAND_NAME = ${brandName}
local BRAND_COLOR = ${brandColor}
local GET_KEY_URL = ${getKeyUrl}

local HttpService = game:GetService("HttpService")
local Players = game:GetService("Players")
local TweenService = game:GetService("TweenService")
local CoreGui = game:GetService("CoreGui")
local RbxAnalyticsService = game:GetService("RbxAnalyticsService")

local LP = Players.LocalPlayer

-- ============ Utils ============
local function getParentGui()
    local ok, hui = pcall(function()
        if gethui then return gethui() end
        return nil
    end)
    if ok and hui then return hui end
    return CoreGui
end

local function protectGui(g)
    pcall(function()
        if syn and syn.protect_gui then syn.protect_gui(g) end
    end)
    g.Parent = getParentGui()
end

local function hexFromBytes(bytes)
    local t = {}
    for i = 1, #bytes do t[i] = string.format("%02x", string.byte(bytes, i)) end
    return table.concat(t)
end

local function sha256(msg)
    -- Pure Lua SHA-256 (small implementation)
    local bit = bit32 or bit
    local function rrotate(x, n) return bit.bor(bit.rshift(x, n), bit.lshift(x, 32-n)) % 4294967296 end
    local function rshift(x, n) return bit.rshift(x, n) end
    local k = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    }
    local H = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
    msg = tostring(msg)
    local len = #msg
    local bytes = {string.byte(msg, 1, len)}
    bytes[#bytes+1] = 128
    while (#bytes % 64) ~= 56 do bytes[#bytes+1] = 0 end
    local bitLen = len * 8
    for i = 7, 0, -1 do
        bytes[#bytes+1] = math.floor(bitLen / (2^(i*8))) % 256
    end
    for chunkStart = 1, #bytes, 64 do
        local w = {}
        for i = 0, 15 do
            local j = chunkStart + i*4
            w[i+1] = ((bytes[j] or 0) * 16777216) + ((bytes[j+1] or 0) * 65536) + ((bytes[j+2] or 0) * 256) + (bytes[j+3] or 0)
        end
        for i = 17, 64 do
            local s0 = bit.bxor(rrotate(w[i-15],7), rrotate(w[i-15],18), rshift(w[i-15],3))
            local s1 = bit.bxor(rrotate(w[i-2],17), rrotate(w[i-2],19), rshift(w[i-2],10))
            w[i] = (w[i-16] + s0 + w[i-7] + s1) % 4294967296
        end
        local a,b,c,d,e,f,g,h = H[1],H[2],H[3],H[4],H[5],H[6],H[7],H[8]
        for i = 1, 64 do
            local S1 = bit.bxor(rrotate(e,6), rrotate(e,11), rrotate(e,25))
            local ch = bit.bxor(bit.band(e,f), bit.band(bit.bnot(e), g))
            local temp1 = (h + S1 + ch + k[i] + w[i]) % 4294967296
            local S0 = bit.bxor(rrotate(a,2), rrotate(a,13), rrotate(a,22))
            local maj = bit.bxor(bit.band(a,b), bit.band(a,c), bit.band(b,c))
            local temp2 = (S0 + maj) % 4294967296
            h=g; g=f; f=e; e=(d+temp1)%4294967296; d=c; c=b; b=a; a=(temp1+temp2)%4294967296
        end
        H[1]=(H[1]+a)%4294967296; H[2]=(H[2]+b)%4294967296; H[3]=(H[3]+c)%4294967296; H[4]=(H[4]+d)%4294967296
        H[5]=(H[5]+e)%4294967296; H[6]=(H[6]+f)%4294967296; H[7]=(H[7]+g)%4294967296; H[8]=(H[8]+h)%4294967296
    end
    local out = {}
    for i=1,8 do out[i]=string.format("%08x", H[i]) end
    return table.concat(out)
end

local function xorHexToString(hex, key)
    local out = {}
    local klen = #key
    local j = 1
    for i = 1, #hex, 2 do
        local byte = tonumber(string.sub(hex, i, i+1), 16)
        if not byte then return nil end
        local kb = string.byte(key, ((j-1) % klen) + 1)
        out[j] = string.char(bit32.bxor(byte, kb))
        j = j + 1
    end
    return table.concat(out)
end

local function getReq()
    return (syn and syn.request) or (http and http.request) or http_request or request
end

local function getExecutor()
    local name = "Unknown"
    pcall(function()
        if identifyexecutor then name = tostring(identifyexecutor()) end
    end)
    return name
end

local function getHwid()
    local ok, id = pcall(function() return RbxAnalyticsService:GetClientId() end)
    if ok and type(id) == "string" and #id > 5 then return id end
    local ok2, id2 = pcall(function() return game:GetService("Players").LocalPlayer.UserId end)
    if ok2 then return "uid:" .. tostring(id2) end
    return "unknown"
end

-- ============ Security checks ============
local reqFunc = getReq()
if not reqFunc then
    warn("[Shield] Executor HTTP function not found")
    return
end

local function isHooked(fn)
    if type(fn) ~= "function" then return true end
    local ok, src = pcall(function()
        if debug and debug.info then return debug.info(fn, "s") end
        return nil
    end)
    -- in executors, C functions usually return [C]
    if ok and src and src ~= "[C]" then return true end
    local ok2, isl = pcall(function()
        if islclosure then return islclosure(fn) end
        return false
    end)
    if ok2 and isl == true then return true end
    return false
end

local function securityCheck()
    if isHooked(reqFunc) then return false, "HTTP function hooked" end
    if type(loadstring) ~= "function" then return false, "loadstring missing" end
    if isHooked(loadstring) then return false, "loadstring hooked" end
    if not bit32 or type(bit32.bxor) ~= "function" then return false, "bit32 missing" end
    return true, "ok"
end

local okSec, secMsg = securityCheck()
if not okSec then
    -- Show red lock screen
    pcall(function()
        local g = Instance.new("ScreenGui")
        g.Name = "SecurityBlock"
        g.IgnoreGuiInset = true
        g.DisplayOrder = 999999
        protectGui(g)
        local f = Instance.new("Frame", g)
        f.Size = UDim2.fromScale(1,1)
        f.BackgroundColor3 = Color3.fromRGB(140, 15, 15)
        local t = Instance.new("TextLabel", f)
        t.Size = UDim2.new(1,-40,0,120)
        t.Position = UDim2.new(0,20,0.35,0)
        t.BackgroundTransparency = 1
        t.TextWrapped = true
        t.Font = Enum.Font.GothamBold
        t.TextSize = 24
        t.TextColor3 = Color3.new(1,1,1)
        t.Text = "تم إيقاف التشغيل لأسباب أمنية\n\nDetected: " .. tostring(secMsg)
    end)
    return
end

-- ============ UI ============
local gui = Instance.new("ScreenGui")
gui.Name = "ShieldUI"
gui.ResetOnSpawn = false
gui.IgnoreGuiInset = true
gui.DisplayOrder = 900000
protectGui(gui)

local frame = Instance.new("Frame", gui)
frame.Size = UDim2.new(0, 390, 0, 250)
frame.Position = UDim2.new(0.5, -195, 0.5, -125)
frame.BackgroundColor3 = Color3.fromRGB(15, 23, 42)
frame.BorderSizePixel = 0
frame.Active = true
frame.Draggable = true
Instance.new("UICorner", frame).CornerRadius = UDim.new(0, 16)
local stroke = Instance.new("UIStroke", frame)
stroke.Thickness = 2
stroke.Color = Color3.fromRGB(34, 197, 94)

local title = Instance.new("TextLabel", frame)
title.BackgroundTransparency = 1
title.Position = UDim2.new(0, 16, 0, 14)
title.Size = UDim2.new(1, -32, 0, 28)
title.Font = Enum.Font.GothamBold
title.TextSize = 20
title.TextXAlignment = Enum.TextXAlignment.Left
title.TextColor3 = Color3.fromRGB(240, 253, 244)
title.Text = BRAND_NAME

local sub = Instance.new("TextLabel", frame)
sub.BackgroundTransparency = 1
sub.Position = UDim2.new(0, 16, 0, 42)
sub.Size = UDim2.new(1, -32, 0, 20)
sub.Font = Enum.Font.Gotham
sub.TextSize = 12
sub.TextXAlignment = Enum.TextXAlignment.Left
sub.TextColor3 = Color3.fromRGB(148, 163, 184)
sub.Text = "أدخل المفتاح للتشغيل"

local keyBox = Instance.new("TextBox", frame)
keyBox.Position = UDim2.new(0, 16, 0, 82)
keyBox.Size = UDim2.new(1, -32, 0, 44)
keyBox.BackgroundColor3 = Color3.fromRGB(30, 41, 59)
keyBox.TextColor3 = Color3.fromRGB(255,255,255)
keyBox.PlaceholderText = "SK-XXXX-XXXX-XXXX"
keyBox.PlaceholderColor3 = Color3.fromRGB(100,116,139)
keyBox.Font = Enum.Font.Code
keyBox.TextSize = 16
keyBox.Text = ""
keyBox.ClearTextOnFocus = false
Instance.new("UICorner", keyBox).CornerRadius = UDim.new(0, 10)
local pad = Instance.new("UIPadding", keyBox)
pad.PaddingLeft = UDim.new(0,12); pad.PaddingRight = UDim.new(0,12)

local status = Instance.new("TextLabel", frame)
status.BackgroundTransparency = 1
status.Position = UDim2.new(0, 16, 0, 134)
status.Size = UDim2.new(1, -32, 0, 36)
status.Font = Enum.Font.Gotham
status.TextSize = 13
status.TextWrapped = true
status.TextXAlignment = Enum.TextXAlignment.Left
status.TextColor3 = Color3.fromRGB(147, 197, 253)
status.Text = "جاهز."

local runBtn = Instance.new("TextButton", frame)
runBtn.Position = UDim2.new(0, 16, 0, 180)
runBtn.Size = UDim2.new(0.5, -20, 0, 42)
runBtn.BackgroundColor3 = Color3.fromRGB(34, 197, 94)
runBtn.TextColor3 = Color3.fromRGB(10, 20, 10)
runBtn.Font = Enum.Font.GothamBold
runBtn.TextSize = 15
runBtn.Text = "تشغيل"
Instance.new("UICorner", runBtn).CornerRadius = UDim.new(0, 10)

local copyBtn = Instance.new("TextButton", frame)
copyBtn.Position = UDim2.new(0.5, 4, 0, 180)
copyBtn.Size = UDim2.new(0.5, -20, 0, 42)
copyBtn.BackgroundColor3 = Color3.fromRGB(51, 65, 85)
copyBtn.TextColor3 = Color3.fromRGB(255,255,255)
copyBtn.Font = Enum.Font.GothamBold
copyBtn.TextSize = 14
copyBtn.Text = "نسخ رابط المفتاح"
Instance.new("UICorner", copyBtn).CornerRadius = UDim.new(0, 10)

copyBtn.MouseButton1Click:Connect(function()
    pcall(function()
        if setclipboard then setclipboard(GET_KEY_URL) end
    end)
    status.TextColor3 = Color3.fromRGB(134, 239, 172)
    status.Text = "تم نسخ الرابط."
end)

-- saved key
local savedKeyPath = "shield_key_" .. SCRIPT_ID .. ".txt"
pcall(function()
    if isfile and isfile(savedKeyPath) then
        keyBox.Text = readfile(savedKeyPath)
    end
end)

local busy = false

local function mul32(a, b)
    a = a % 4294967296
    b = b % 4294967296
    local alo = a % 65536
    local ahi = math.floor(a / 65536)
    local blo = b % 65536
    local bhi = math.floor(b / 65536)
    local lo = alo * blo
    local mid = ahi * blo + alo * bhi
    return (lo + (mid % 65536) * 65536) % 4294967296
end

local function simpleHash(s)
    -- FNV-1a 32-bit, returned as hex (must match server)
    local hash = 2166136261
    for i = 1, #s do
        hash = bit32.bxor(hash, string.byte(s, i))
        hash = mul32(hash, 16777619)
    end
    return string.format("%08x", hash)
end

local function makeProof(key, hwid, ts, nonce, challengeToken)
    -- must match server
    local msg = table.concat({SCRIPT_ID, key, hwid, tostring(ts), nonce, challengeToken, CLIENT_TOKEN}, "|")
    -- two rounds for a bit more mixing (not crypto, just obfuscation + server nonce makes it safe)
    local a = simpleHash(msg)
    local b = simpleHash(a .. "|" .. msg .. "|" .. CLIENT_TOKEN)
    return b .. a
end

local function notify(kind, text, seconds)
    kind = kind or "info"
    text = tostring(text or "")
    seconds = tonumber(seconds) or 6
    local accent = Color3.fromRGB(34,197,94)
    if kind == "warn" then accent = Color3.fromRGB(245,158,11) end
    if kind == "danger" then accent = Color3.fromRGB(239,68,68) end

    local n = Instance.new("Frame", gui)
    n.Size = UDim2.new(0, 360, 0, 90)
    n.Position = UDim2.new(1, 20, 0, 20)
    n.BackgroundColor3 = Color3.fromRGB(20, 28, 45)
    n.BorderSizePixel = 0
    Instance.new("UICorner", n).CornerRadius = UDim.new(0, 12)
    local st = Instance.new("UIStroke", n); st.Color = accent; st.Thickness = 2

    local tl = Instance.new("TextLabel", n)
    tl.BackgroundTransparency = 1
    tl.Position = UDim2.new(0,12,0,8)
    tl.Size = UDim2.new(1,-24,0,20)
    tl.Font = Enum.Font.GothamBold
    tl.TextSize = 14
    tl.TextXAlignment = Enum.TextXAlignment.Left
    tl.TextColor3 = accent
    tl.Text = BRAND_NAME

    local body = Instance.new("TextLabel", n)
    body.BackgroundTransparency = 1
    body.Position = UDim2.new(0,12,0,30)
    body.Size = UDim2.new(1,-24,0,50)
    body.Font = Enum.Font.Gotham
    body.TextSize = 13
    body.TextWrapped = true
    body.TextXAlignment = Enum.TextXAlignment.Left
    body.TextYAlignment = Enum.TextYAlignment.Top
    body.TextColor3 = Color3.fromRGB(226,232,240)
    body.Text = text

    TweenService:Create(n, TweenInfo.new(0.25, Enum.EasingStyle.Quad, Enum.EasingDirection.Out), {Position = UDim2.new(1, -380, 0, 20)}):Play()
    task.delay(seconds, function()
        if n and n.Parent then
            TweenService:Create(n, TweenInfo.new(0.25, Enum.EasingStyle.Quad, Enum.EasingDirection.In), {Position = UDim2.new(1, 20, 0, 20)}):Play()
            task.wait(0.3)
            pcall(function() n:Destroy() end)
        end
    end)
end

local lastBroadcastId = "0"
local function showBroadcast(b)
    if type(b) ~= "table" then return end
    if not b.id or b.id == "0" or b.text == "" then return end
    if b.id == lastBroadcastId then return end
    lastBroadcastId = b.id

    local kind = b.kind or "info"
    local mode = b.mode or "card"
    local text = tostring(b.text or "")
    local seconds = tonumber(b.seconds) or 0
    local accent = Color3.fromRGB(34,197,94)
    if kind == "warn" then accent = Color3.fromRGB(245,158,11) end
    if kind == "danger" then accent = Color3.fromRGB(239,68,68) end

    if mode == "banner" then
        local bar = Instance.new("Frame", gui)
        bar.Size = UDim2.new(0, 500, 0, 56)
        bar.Position = UDim2.new(0.5, -250, 0, -70)
        bar.BackgroundColor3 = Color3.fromRGB(15,23,42)
        bar.BorderSizePixel = 0
        Instance.new("UICorner", bar).CornerRadius = UDim.new(0, 12)
        local st = Instance.new("UIStroke", bar); st.Color = accent; st.Thickness = 2
        local lbl = Instance.new("TextLabel", bar)
        lbl.BackgroundTransparency = 1
        lbl.Size = UDim2.new(1,-24,1,0)
        lbl.Position = UDim2.new(0,12,0,0)
        lbl.Font = Enum.Font.GothamBold
        lbl.TextSize = 14
        lbl.TextWrapped = true
        lbl.TextColor3 = Color3.fromRGB(241,245,249)
        lbl.Text = text
        TweenService:Create(bar, TweenInfo.new(0.3), {Position = UDim2.new(0.5,-250,0,18)}):Play()
        task.delay(seconds > 0 and seconds or 8, function()
            if bar and bar.Parent then
                TweenService:Create(bar, TweenInfo.new(0.25), {Position = UDim2.new(0.5,-250,0,-70)}):Play()
                task.wait(0.3)
                pcall(function() bar:Destroy() end)
            end
        end)
        return
    end

    local overlay = nil
    if mode == "overlay" then
        overlay = Instance.new("Frame", gui)
        overlay.Size = UDim2.fromScale(1,1)
        overlay.BackgroundColor3 = Color3.fromRGB(0,0,0)
        overlay.BackgroundTransparency = 0.35
        overlay.BorderSizePixel = 0
    end

    local card = Instance.new("Frame", gui)
    card.Size = UDim2.new(0, 420, 0, 190)
    card.Position = UDim2.new(0.5, -210, 0.5, -95)
    card.BackgroundColor3 = Color3.fromRGB(15,23,42)
    card.BorderSizePixel = 0
    Instance.new("UICorner", card).CornerRadius = UDim.new(0, 16)
    local st = Instance.new("UIStroke", card); st.Color = accent; st.Thickness = 2

    local ttl = Instance.new("TextLabel", card)
    ttl.BackgroundTransparency = 1
    ttl.Position = UDim2.new(0,16,0,12)
    ttl.Size = UDim2.new(1,-32,0,24)
    ttl.Font = Enum.Font.GothamBold
    ttl.TextSize = 16
    ttl.TextXAlignment = Enum.TextXAlignment.Left
    ttl.TextColor3 = accent
    ttl.Text = (kind=="danger" and "تحذير" or (kind=="warn" and "تنبيه" or "رسالة")) .. " - " .. BRAND_NAME

    local msg = Instance.new("TextLabel", card)
    msg.BackgroundTransparency = 1
    msg.Position = UDim2.new(0,16,0,44)
    msg.Size = UDim2.new(1,-32,0,90)
    msg.Font = Enum.Font.Gotham
    msg.TextSize = 14
    msg.TextWrapped = true
    msg.TextXAlignment = Enum.TextXAlignment.Left
    msg.TextYAlignment = Enum.TextYAlignment.Top
    msg.TextColor3 = Color3.fromRGB(226,232,240)
    msg.Text = text

    local close = Instance.new("TextButton", card)
    close.Position = UDim2.new(1, -110, 1, -44)
    close.Size = UDim2.new(0, 94, 0, 32)
    close.BackgroundColor3 = accent
    close.TextColor3 = Color3.fromRGB(15,23,42)
    close.Font = Enum.Font.GothamBold
    close.TextSize = 13
    close.Text = "حسنًا"
    Instance.new("UICorner", close).CornerRadius = UDim.new(0, 8)
    close.MouseButton1Click:Connect(function()
        pcall(function() card:Destroy() end)
        pcall(function() if overlay then overlay:Destroy() end end)
    end)

    if seconds > 0 then
        task.delay(seconds, function()
            pcall(function() if card then card:Destroy() end end)
            pcall(function() if overlay then overlay:Destroy() end end)
        end)
    end
end

local function postJson(path, body)
    local ok, res = pcall(function()
        return reqFunc({
            Url = BASE .. path,
            Method = "POST",
            Headers = { ["Content-Type"] = "application/json" },
            Body = HttpService:JSONEncode(body)
        })
    end)
    if not ok or not res then return false, "فشل الاتصال بالسيرفر" end
    local bodyText = res.Body or res.body or ""
    local ok2, data = pcall(function() return HttpService:JSONDecode(bodyText) end)
    if not ok2 then return false, "رد غير صالح من السيرفر" end
    return true, data
end

local function runLoader()
    if busy then return end
    busy = true
    status.TextColor3 = Color3.fromRGB(147, 197, 253)
    status.Text = "جاري التحقق..."

    local key = tostring(keyBox.Text or ""):gsub("%s+", "")
    if key == "" then
        status.TextColor3 = Color3.fromRGB(252,165,165)
        status.Text = "أدخل المفتاح أولاً."
        busy = false
        return
    end

    local secOk, secReason = securityCheck()
    if not secOk then
        status.TextColor3 = Color3.fromRGB(252,165,165)
        status.Text = "تم رفض التشغيل: فحص أمني فشل."
        busy = false
        return
    end

    local hwid = getHwid()
    local username = (LP and LP.Name) or "Unknown"
    local placeId = tostring(game.PlaceId)
    local executor = getExecutor()
    local ts = os.time()
    local nonce = HttpService:GenerateGUID(false):gsub("[{}%-]", "")

    -- Step 1: challenge
    local ok1, ch = postJson("/api/v1/challenge", {
        scriptId = SCRIPT_ID,
        key = key,
        hwid = hwid,
        placeId = placeId,
        username = username,
        executor = executor,
        ts = ts,
        nonce = nonce
    })
    if not ok1 then
        status.TextColor3 = Color3.fromRGB(252,165,165)
        status.Text = tostring(ch)
        busy = false
        return
    end
    if not ch.ok then
        status.TextColor3 = Color3.fromRGB(252,165,165)
        status.Text = tostring(ch.error or "رفض السيرفر الطلب")
        busy = false
        return
    end

    local challengeToken = tostring(ch.challengeToken or "")
    if challengeToken == "" then
        status.TextColor3 = Color3.fromRGB(252,165,165)
        status.Text = "فشل التحدي الأمني."
        busy = false
        return
    end

    -- Step 2: handshake with proof
    local proof = makeProof(key, hwid, ts, nonce, challengeToken)
    local ok2, hs = postJson("/api/v1/handshake", {
        scriptId = SCRIPT_ID,
        key = key,
        hwid = hwid,
        placeId = placeId,
        username = username,
        executor = executor,
        ts = ts,
        nonce = nonce,
        challengeToken = challengeToken,
        proof = proof
    })
    if not ok2 then
        status.TextColor3 = Color3.fromRGB(252,165,165)
        status.Text = tostring(hs)
        busy = false
        return
    end
    if not hs.ok then
        status.TextColor3 = Color3.fromRGB(252,165,165)
        status.Text = tostring(hs.error or "فشل التحقق")
        busy = false
        return
    end

    -- Save key locally
    pcall(function()
        if writefile then writefile(savedKeyPath, key) end
    end)

    status.TextColor3 = Color3.fromRGB(134,239,172)
    status.Text = "تم التحقق. جاري تحميل السكربت..."

    if hs.broadcast then pcall(function() showBroadcast(hs.broadcast) end) end

    -- decrypt payload
    local src = xorHexToString(tostring(hs.payload or ""), tostring(hs.sessionKey or ""))
    if not src or #src < 1 then
        status.TextColor3 = Color3.fromRGB(252,165,165)
        status.Text = "فشل فك التشفير."
        busy = false
        return
    end

    -- Start pulse loop (broadcast/kick)
    task.spawn(function()
        while gui and gui.Parent do
            task.wait(12)
            local pok, pres = postJson("/api/v1/pulse", {
                scriptId = SCRIPT_ID,
                key = key,
                hwid = hwid,
                username = username,
                nonce = HttpService:GenerateGUID(false):gsub("[{}%-]", "")
            })
            if pok and type(pres) == "table" then
                if pres.kick then
                    pcall(function() LP:Kick("تم فصلك من قبل الإدارة.") end)
                    break
                end
                if pres.broadcast then pcall(function() showBroadcast(pres.broadcast) end) end
            end
        end
    end)

    -- run script
    task.delay(0.2, function()
        pcall(function() gui:Destroy() end)
        local fn, err = loadstring(src)
        if not fn then
            warn("[Shield] loadstring error: " .. tostring(err))
            return
        end
        local okRun, runErr = pcall(fn)
        if not okRun then
            warn("[Shield] runtime error: " .. tostring(runErr))
        end
    end)
end

runBtn.MouseButton1Click:Connect(runLoader)

-- auto-run if key saved
if keyBox.Text ~= "" then
    task.delay(0.4, runLoader)
end
`;
}
/* ========================= RUNTIME API ========================= */

async function apiChallenge(request, env, ip) {
  const blocked = await isIpBanned(env, ip);
  if (blocked) return json({ ok: false, error: "IP محظور مؤقتًا." }, 403);

  let body;
  try { body = await request.json(); } catch { return json({ ok: false, error: "Bad request" }, 400); }

  const scriptId = String(body.scriptId || "");
  const key = String(body.key || "").trim();
  const hwid = String(body.hwid || "").trim();
  const placeId = String(body.placeId || "").trim();
  const username = String(body.username || "Unknown").slice(0, 40);
  const executor = String(body.executor || "Unknown").slice(0, 60);
  const ts = Number(body.ts || 0);
  const nonce = String(body.nonce || "").trim().slice(0, 80);

  if (!scriptId || !key || !hwid || !nonce || !ts) {
    return json({ ok: false, error: "بيانات ناقصة." }, 400);
  }
  if (!/^[a-zA-Z0-9_{}-]{8,80}$/.test(nonce)) {
    return json({ ok: false, error: "Nonce غير صالح." }, 400);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > 90) {
    await markFail(env, ip, username, key, "timestamp قديم/غير صحيح");
    return json({ ok: false, error: "وقت الطلب غير صالح. تأكد من وقت الجهاز." }, 403);
  }

  // nonce replay check
  const nonceKey = `nonce:${scriptId}:${nonce}`;
  const used = await env.DB.get(nonceKey);
  if (used) {
    await markFail(env, ip, username, key, "إعادة استخدام nonce");
    return json({ ok: false, error: "طلب مكرر مرفوض." }, 403);
  }

  const scripts = await getScripts(env);
  const script = scripts[scriptId];
  if (!script) return json({ ok: false, error: "السكربت غير موجود." }, 404);
  if (!script.enabled) return json({ ok: false, error: "السكربت متوقف مؤقتًا." }, 403);
  if (script.placeId && script.placeId !== placeId) {
    await markFail(env, ip, username, key, `PlaceId غير مطابق (${placeId})`);
    return json({ ok: false, error: "هذا السكربت غير مخصص لهذه اللعبة." }, 403);
  }

  const keyCheck = await validateKeyForScript(env, script, key, hwid, username, { dryRun: true });
  if (!keyCheck.ok) {
    await markFail(env, ip, username, key, keyCheck.error);
    return json({ ok: false, error: keyCheck.error }, 403);
  }

  const challengeToken = rand(24);
  const record = {
    scriptId, key, hwid, placeId, username, executor, ts, nonce, challengeToken,
    ip, createdAt: Date.now(),
  };
  await env.DB.put(nonceKey, JSON.stringify(record), { expirationTtl: TTL.nonce });

  return json({ ok: true, challengeToken });
}

async function apiHandshake(request, env, ip) {
  const blocked = await isIpBanned(env, ip);
  if (blocked) return json({ ok: false, error: "IP محظور مؤقتًا." }, 403);

  let body;
  try { body = await request.json(); } catch { return json({ ok: false, error: "Bad request" }, 400); }

  const scriptId = String(body.scriptId || "");
  const key = String(body.key || "").trim();
  const hwid = String(body.hwid || "").trim();
  const placeId = String(body.placeId || "").trim();
  const username = String(body.username || "Unknown").slice(0, 40);
  const executor = String(body.executor || "Unknown").slice(0, 60);
  const ts = Number(body.ts || 0);
  const nonce = String(body.nonce || "").trim().slice(0, 80);
  const challengeToken = String(body.challengeToken || "").trim();
  const proof = String(body.proof || "").trim();

  if (!scriptId || !key || !hwid || !nonce || !ts || !challengeToken || !proof) {
    return json({ ok: false, error: "بيانات ناقصة." }, 400);
  }

  const nonceKey = `nonce:${scriptId}:${nonce}`;
  const record = await env.DB.get(nonceKey, "json");
  if (!record) {
    await markFail(env, ip, username, key, "challenge مفقود/منتهي");
    return json({ ok: false, error: "انتهت جلسة التحقق. أعد المحاولة." }, 403);
  }

  // One-time use
  await env.DB.delete(nonceKey);

  // Match challenge record
  if (record.scriptId !== scriptId || record.key !== key || record.hwid !== hwid || record.nonce !== nonce || record.challengeToken !== challengeToken) {
    await markFail(env, ip, username, key, "challenge mismatch");
    return json({ ok: false, error: "فشل التحقق الأمني." }, 403);
  }
  if (Math.abs(Number(record.ts) - ts) > 5) {
    await markFail(env, ip, username, key, "ts mismatch");
    return json({ ok: false, error: "فشل التحقق الأمني." }, 403);
  }

  const scripts = await getScripts(env);
  const script = scripts[scriptId];
  if (!script) return json({ ok: false, error: "السكربت غير موجود." }, 404);
  if (!script.enabled) return json({ ok: false, error: "السكربت متوقف." }, 403);
  if (script.placeId && script.placeId !== placeId) {
    await markFail(env, ip, username, key, "PlaceId mismatch");
    return json({ ok: false, error: "هذه اللعبة غير مصرح بها." }, 403);
  }

  // Verify proof (must match Lua makeProof)
  const expectedProof = makeProofServer(scriptId, key, hwid, ts, nonce, challengeToken, script.clientToken || "");
  if (!safeEq(proof, expectedProof)) {
    await markFail(env, ip, username, key, "proof غير صحيح");
    return json({ ok: false, error: "فشل التحقق الأمني." }, 403);
  }

  // Validate and commit key usage
  const keyResult = await validateKeyForScript(env, script, key, hwid, username, { dryRun: false, executor, ip });
  if (!keyResult.ok) {
    await markFail(env, ip, username, key, keyResult.error);
    return json({ ok: false, error: keyResult.error }, 403);
  }

  // Build encrypted payload
  const sessionKey = rand(16);
  const source = String(script.source || "-- empty");
  const payload = xorToHex(source, sessionKey);

  await addLog(env, "auth_ok", username, maskKey(key), `تشغيل ناجح (${executor}) [${script.name}]`);
  await notifyDiscord(`✅ **تشغيل ناجح**\nالسكربت: ${script.name}\nالمستخدم: ${username}\nالمفتاح: ${maskKey(key)}\nExecutor: ${executor}\nPlace: ${placeId}`);

  const broadcast = await env.DB.get("broadcast", "json") || { id: "0" };
  return json({
    ok: true,
    payload,
    sessionKey,
    broadcast,
  });
}

async function validateKeyForScript(env, script, key, hwid, username, opts = {}) {
  const keys = await getKeys(env);
  const item = keys[key];
  if (!item) return { ok: false, error: "المفتاح غير صحيح." };
  if (item.banned) return { ok: false, error: "هذا المفتاح محظور." };
  if (item.paused) return { ok: false, error: "هذا المفتاح موقوف مؤقتًا." };
  if (item.expiresAt > 0 && Date.now() > item.expiresAt) return { ok: false, error: "انتهت صلاحية المفتاح." };
  if (item.maxUses > 0 && (item.uses || 0) >= item.maxUses) return { ok: false, error: "تم استهلاك عدد تشغيلات المفتاح." };

  // script scope
  if (item.scriptId && item.scriptId !== "ALL" && item.scriptId !== script.id) {
    return { ok: false, error: "هذا المفتاح غير مخصص لهذا السكربت." };
  }

  // maintenance: allow existing VIP? (simple: block all if maintenance unless key note contains VIP? no, keep simple)
  if (script.maintenance) {
    // allow keys marked as premium-like via note "VIP" or scriptId-specific admin decision? keep simple:
    // we'll use a "premium" flag on key
    if (!item.premium) return { ok: false, error: "السكربت تحت الصيانة حاليًا." };
  }

  // HWID lock
  if (item.hwid && item.hwid !== hwid) {
    return { ok: false, error: "المفتاح مربوط بجهاز آخر. افتح /reset لفك الارتباط." };
  }

  if (!opts.dryRun) {
    if (!item.hwid) item.hwid = hwid;
    item.user = username;
    item.uses = (item.uses || 0) + 1;
    item.lastUseAt = Date.now();
    if (opts.executor) item.executor = opts.executor;
    if (opts.ip) item.lastIp = opts.ip;
    keys[key] = item;
    await env.DB.put("keys", JSON.stringify(keys));
  }

  return { ok: true, item };
}

async function apiPulse(request, env, ip) {
  let body;
  try { body = await request.json(); } catch { return json({ ok: false }, 400); }
  const scriptId = String(body.scriptId || "");
  const username = String(body.username || "Unknown").slice(0, 40);
  const key = String(body.key || "");
  const hwid = String(body.hwid || "").slice(0, 120);

  // light validation
  if (!scriptId || !key || !hwid) return json({ ok: false }, 400);

  const online = await getOnline(env);
  online[username] = { ts: Date.now(), scriptId, key: maskKey(key) };
  // prune
  const now = Date.now();
  for (const [k, v] of Object.entries(online)) {
    if (now - (v.ts || 0) > 120000) delete online[k];
  }
  await env.DB.put("online", JSON.stringify(online));

  const [broadcast, kickList] = await Promise.all([
    env.DB.get("broadcast", "json"),
    env.DB.get("kick_list", "json").then(v => v || []),
  ]);
  const kick = kickList.includes("ALL") || kickList.includes(username);
  return json({ ok: true, broadcast: broadcast || { id: "0" }, kick });
}

async function apiReport(request, env) {
  let body;
  try { body = await request.json(); } catch { return json({ ok: false }, 400); }
  const logs = await getLogs(env);
  logs.unshift({
    at: new Date().toLocaleString("ar-SA"),
    type: "report",
    user: String(body.username || "Unknown").slice(0, 40),
    key: maskKey(String(body.key || "")),
    msg: String(body.message || "").slice(0, 400),
  });
  await env.DB.put("logs", JSON.stringify(logs.slice(0, 100)));
  await notifyDiscord(`🐞 **بلاغ**\nمن: ${String(body.username || "")}\n${String(body.message || "").slice(0, 500)}`);
  return json({ ok: true });
}

async function apiSelfReset(request, env) {
  let body;
  try { body = await request.json(); } catch { return json({ ok: false, error: "Bad request" }, 400); }
  const key = String(body.key || "").trim();
  if (!key) return json({ ok: false, error: "أدخل المفتاح" }, 400);
  const keys = await getKeys(env);
  const item = keys[key];
  if (!item) return json({ ok: false, error: "المفتاح غير موجود" }, 404);
  if (item.banned) return json({ ok: false, error: "المفتاح محظور" }, 403);

  const week = 7 * 24 * 3600 * 1000;
  if (item.lastResetAt && Date.now() - item.lastResetAt < week) {
    const hrs = Math.ceil((week - (Date.now() - item.lastResetAt)) / 3600000);
    return json({ ok: false, error: `يمكن الفك مرة كل 7 أيام. المتبقي: ${hrs} ساعة` }, 429);
  }
  item.hwid = "";
  item.user = "";
  item.lastResetAt = Date.now();
  keys[key] = item;
  await env.DB.put("keys", JSON.stringify(keys));
  await addLog(env, "self_reset", item.user || "-", maskKey(key), "فك HWID ذاتي");
  return json({ ok: true, message: "تم فك ارتباط الجهاز. جرّب التشغيل الآن." });
}
/* ========================= HELPERS ========================= */

function defaultSettings() {
  return { discordWebhook: DISCORD_WEBHOOK || "", defaultBrand: "Script Shield" };
}
async function getSettings(env) { return { ...defaultSettings(), ...((await env.DB.get("settings", "json")) || {}) }; }
async function getScripts(env) { return (await env.DB.get("scripts", "json")) || {}; }
async function getKeys(env) { return (await env.DB.get("keys", "json")) || {}; }
async function getLogs(env) { return (await env.DB.get("logs", "json")) || []; }
async function getOnline(env) { return (await env.DB.get("online", "json")) || {}; }

async function addLog(env, type, user, key, msg) {
  const logs = await getLogs(env);
  logs.unshift({ at: new Date().toLocaleString("ar-SA"), type, user: user || "-", key: key || "-", msg: String(msg || "").slice(0, 240) });
  await env.DB.put("logs", JSON.stringify(logs.slice(0, 120)));
}

async function isIpBanned(env, ip) {
  return Boolean(await env.DB.get(`ipban:${ip}`));
}
async function markFail(env, ip, user, key, reason) {
  await addLog(env, "fail", user, maskKey(key), `${reason} | ip=${ip}`);
  const settings = await getSettings(env);
  const webhook = settings.discordWebhook || DISCORD_WEBHOOK;
  await notifyDiscord(`🚫 **رفض**\nسبب: ${reason}\nمستخدم: ${user || "-"}\nمفتاح: ${maskKey(key)}\nIP: ${ip}`, webhook);
  const k = `fail:${ip}`;
  const n = Number(await env.DB.get(k) || 0) + 1;
  if (n >= 8) {
    await env.DB.put(`ipban:${ip}`, "1", { expirationTtl: TTL.ban });
    await env.DB.delete(k);
  } else {
    await env.DB.put(k, String(n), { expirationTtl: TTL.fails });
  }
}

async function notifyDiscord(content, webhook = DISCORD_WEBHOOK) {
  const url = webhook || DISCORD_WEBHOOK;
  if (!url) return;
  try {
    await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ content: String(content).slice(0, 1900) })
    });
  } catch {}
}

function makeProofServer(scriptId, key, hwid, ts, nonce, challengeToken, clientToken) {
  const msg = [scriptId, key, hwid, String(ts), nonce, challengeToken, clientToken].join("|");
  const a = simpleHash(msg);
  const b = simpleHash(a + "|" + msg + "|" + clientToken);
  return b + a;
}

function simpleHash(s) {
  // FNV-1a 32-bit (must match Lua)
  let hash = 0x811c9dc5; // 2166136261
  for (let i = 0; i < s.length; i++) {
    hash ^= s.charCodeAt(i);
    // hash * 16777619 (FNV prime) with 32-bit overflow
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

function xorToHex(text, key) {
  const bytes = new TextEncoder().encode(String(text));
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] ^ key.charCodeAt(i % key.length);
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

function rand(n = 16) {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = new Uint8Array(n);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < n; i++) out += chars[bytes[i] % chars.length];
  return out;
}
function makeId(prefix = "id") { return prefix + "_" + rand(10); }
function maskKey(key) {
  const s = String(key || "");
  if (s.length <= 8) return s || "-";
  return s.slice(0, 5) + "..." + s.slice(-4);
}
function safeEq(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  let x = 0;
  for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return x === 0;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}
function html(body, status = 200) {
  return new Response(body, {
    status,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, m => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[m]));
}
/* ========================= PAGES ========================= */

function renderResetPage() {
  return `<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>فك ارتباط الجهاز</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1220;color:#e5e7eb;font-family:Tahoma,Arial;padding:16px}
  .box{width:min(460px,100%);background:#121b2e;border:1px solid #26324d;border-radius:18px;padding:22px}
  h1{margin:0 0 8px;color:#7dd3fc;font-size:24px}
  p{margin:0 0 14px;color:#9fb0cc;line-height:1.8;font-size:14px}
  input,button{width:100%;padding:13px;border-radius:12px;border:1px solid #314164;background:#0b1220;color:#fff;font-size:15px;box-sizing:border-box}
  button{margin-top:10px;background:#16a34a;border:none;font-weight:700;cursor:pointer}
  #msg{margin-top:12px;min-height:20px;font-size:14px}
</style>
</head>
<body>
  <div class="box">
    <h1>فك ارتباط الجهاز</h1>
    <p>إذا تغيّر جهازك ولم يعد المفتاح يعمل، أدخل المفتاح هنا. يمكن الفك مرة واحدة كل 7 أيام.</p>
    <input id="key" placeholder="SK-XXXX-XXXX-XXXX">
    <button onclick="go()">فك الارتباط</button>
    <div id="msg"></div>
  </div>
<script>
async function go(){
  const key=document.getElementById('key').value.trim();
  const msg=document.getElementById('msg');
  if(!key){msg.style.color='#fca5a5';msg.textContent='أدخل المفتاح.';return;}
  msg.style.color='#93c5fd';msg.textContent='جاري التنفيذ...';
  try{
    const r=await fetch('/reset',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({key})});
    const d=await r.json();
    msg.style.color=d.ok?'#86efac':'#fca5a5';
    msg.textContent=d.message||d.error||'خطأ';
  }catch(e){msg.style.color='#fca5a5';msg.textContent='تعذر الاتصال.';}
}
</script>
</body></html>`;
}

function renderDashboard(origin) {
  return `<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Script Shield - لوحة التحكم</title>
<style>
  :root{--bg:#0a1120;--card:#121b2e;--card2:#0e1728;--line:#25324d;--text:#e8eef8;--muted:#9aacc7;--green:#22c55e;--blue:#38bdf8;--red:#ef4444;--amber:#f59e0b;}
  *{box-sizing:border-box}
  body{margin:0;background:linear-gradient(180deg,#08101d,#0a1120 30%);color:var(--text);font-family:Tahoma,Arial,sans-serif}
  .wrap{max-width:1280px;margin:0 auto;padding:16px}
  .hero{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px}
  .hero h1{margin:0;font-size:28px;color:#7dd3fc}
  .hero p{margin:5px 0 0;color:var(--muted);font-size:13px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:16px;margin-bottom:14px}
  .card h2{margin:0 0 12px;font-size:18px;color:#a5f3fc}
  .grid{display:grid;gap:14px}
  .g2{grid-template-columns:repeat(2,minmax(0,1fr))}
  .g3{grid-template-columns:repeat(3,minmax(0,1fr))}
  .g4{grid-template-columns:repeat(4,minmax(0,1fr))}
  @media(max-width:980px){.g2,.g3,.g4{grid-template-columns:1fr}}
  label{display:block;margin:0 0 6px;color:var(--muted);font-size:12px}
  input,select,textarea,button{width:100%;padding:11px 12px;border-radius:12px;border:1px solid #314164;background:var(--card2);color:var(--text);font-size:14px}
  textarea{min-height:110px;resize:vertical}
  textarea.code{min-height:220px;direction:ltr;text-align:left;font-family:Consolas,monospace;line-height:1.5}
  button{border:none;background:#2563eb;font-weight:700;cursor:pointer}
  button:hover{filter:brightness(1.07)}
  .b-green{background:#16a34a}.b-red{background:#dc2626}.b-amber{background:#d97706}.b-gray{background:#475569}.b-dark{background:#1e293b;border:1px solid #334155}
  .row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1}
  .stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}
  @media(max-width:980px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
  .stat{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px}
  .stat .n{font-size:30px;font-weight:800;color:#7dd3fc}
  .stat .l{font-size:12px;color:var(--muted);margin-top:4px}
  .hidden{display:none!important}
  .muted{color:var(--muted);font-size:13px}
  .small{font-size:12px;color:var(--muted)}
  .mono{font-family:Consolas,monospace;direction:ltr;text-align:left}
  .pill{display:inline-block;padding:4px 10px;border-radius:999px;font-size:11px;background:#1e293b;border:1px solid #334155}
  .ok{color:#86efac}.bad{color:#fca5a5}.warn{color:#fcd34d}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{padding:10px 8px;border-bottom:1px solid var(--line);text-align:right;vertical-align:middle}
  th{color:#93c5fd;font-size:12px;white-space:nowrap}
  .scroll{overflow:auto}
  .actions{display:flex;gap:6px;flex-wrap:wrap}
  .actions button{width:auto;padding:7px 10px;font-size:12px;border-radius:8px}
  .script-card{background:#0f182a;border:1px solid #2a3a58;border-radius:16px;padding:14px;margin-bottom:12px}
  .script-head{display:flex;justify-content:space-between;gap:10px;align-items:flex-start;flex-wrap:wrap;margin-bottom:10px}
  .script-head h3{margin:0;font-size:18px;color:#e2e8f0}
  .loadstring-box{background:#09111f;border:1px solid #2d3f60;border-radius:12px;padding:10px;font-family:Consolas,monospace;direction:ltr;text-align:left;font-size:12px;color:#86efac;word-break:break-all;white-space:pre-wrap}
  .login{max-width:430px;margin:70px auto}
  .topbar{display:flex;gap:8px;align-items:center}
  .divider{height:1px;background:var(--line);margin:14px 0}
  .notice{padding:10px 12px;border-radius:10px;background:#0f1a2d;border:1px solid #2a3a58;color:#bfd3ee;font-size:13px;line-height:1.7}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>Script Shield</h1>
      <p>لوحة تحكم لسكربتات Roblox: مفاتيح + HWID + حماية + رابط لودر جاهز</p>
    </div>
    <div id="topbar" class="topbar hidden">
      <span id="statusText" class="small"></span>
      <button class="b-gray" style="width:auto;padding:10px 14px" onclick="refresh()">تحديث</button>
      <button class="b-dark" style="width:auto;padding:10px 14px" onclick="logout()">خروج</button>
    </div>
  </div>

  <div id="loginView" class="card login">
    <h2 style="margin:0 0 8px;color:#a5f3fc">تسجيل الدخول</h2>
    <p class="muted" style="margin:0 0 14px">كلمة المرور من متغير <span class="mono">ADMIN_PASSWORD</span> داخل worker.js</p>
    <label>كلمة المرور</label>
    <input id="pass" type="password" placeholder="أدخل كلمة المرور">
    <div style="height:10px"></div>
    <button class="b-green" onclick="login()">دخول</button>
    <div id="loginMsg" class="small" style="margin-top:10px;color:#fca5a5"></div>
  </div>

  <div id="app" class="hidden">
    <div class="stats">
      <div class="stat"><div class="n" id="stOnline">0</div><div class="l">متصل الآن</div></div>
      <div class="stat"><div class="n" id="stScripts">0</div><div class="l">عدد السكربتات</div></div>
      <div class="stat"><div class="n" id="stKeys">0</div><div class="l">عدد المفاتيح</div></div>
      <div class="stat"><div class="n" id="stLogs">0</div><div class="l">السجلات</div></div>
    </div>

    <div class="card">
      <div class="row" style="align-items:center;margin-bottom:10px">
        <h2 style="margin:0;flex:1">سكربتاتي</h2>
        <button class="b-green" style="width:auto;padding:10px 16px" onclick="createScript()">+ سكربت جديد</button>
      </div>
      <div class="notice">لكل سكربت رابط لودر خاص. الصق الكود واضغط "حفظ" ثم انسخ رابط <span class="mono">loadstring</span> وأعطه للمستخدمين. التحقق والمفاتيح وHWID والتشفير تتم تلقائيًا عبر السيرفر.</div>
      <div style="height:12px"></div>
      <div id="scriptsList"></div>
    </div>

    <div class="grid g2">
      <div class="card">
        <h2>إنشاء مفاتيح</h2>
        <div class="grid g2">
          <div>
            <label>عدد المفاتيح</label>
            <input id="kCount" type="number" min="1" max="50" value="1">
          </div>
          <div>
            <label>المدة بالساعات (0 = دائم)</label>
            <input id="kHours" type="number" min="0" value="24">
          </div>
          <div>
            <label>مرتبط بـ</label>
            <select id="kScript"></select>
          </div>
          <div>
            <label>حد التشغيل (0 = غير محدود)</label>
            <input id="kMaxUses" type="number" min="0" value="0">
          </div>
        </div>
        <div style="margin-top:10px">
          <label>ملاحظة (اسم العميل / رقم الطلب)</label>
          <input id="kNote" placeholder="مثال: عميل رقم 15">
        </div>
        <div class="row" style="margin-top:10px">
          <button class="b-green" onclick="createKeys()">إنشاء المفاتيح</button>
          <button class="b-gray" onclick="copyCreated()">نسخ الناتج</button>
        </div>
        <label style="margin-top:10px">المفاتيح المنشأة حديثًا</label>
        <textarea id="createdOut" class="mono" style="min-height:90px" readonly placeholder="ستظهر هنا..."></textarea>
      </div>

      <div class="card">
        <h2>رسالة بث (Broadcast)</h2>
        <label>النص</label>
        <textarea id="bcText" placeholder="رسالة تظهر داخل اللعبة للمستخدمين..." style="min-height:90px"></textarea>
        <div class="grid g3" style="margin-top:10px">
          <div>
            <label>النوع</label>
            <select id="bcKind">
              <option value="info">معلومة</option>
              <option value="warn">تنبيه</option>
              <option value="danger">تحذير</option>
            </select>
          </div>
          <div>
            <label>العرض</label>
            <select id="bcMode">
              <option value="card">بطاقة</option>
              <option value="banner">شريط علوي</option>
              <option value="overlay">تغطية</option>
            </select>
          </div>
          <div>
            <label>المدة (ثانية، 0 = يدوي)</label>
            <input id="bcSeconds" type="number" min="0" max="120" value="8">
          </div>
        </div>
        <div class="row" style="margin-top:10px">
          <button class="b-green" onclick="sendBroadcast()">إرسال</button>
          <button class="b-red" onclick="clearBroadcast()">مسح</button>
        </div>

        <div class="divider"></div>
        <h2>طرد لاعب</h2>
        <div class="row">
          <input id="kickTarget" class="mono" placeholder="اسم اللاعب أو ALL">
          <button class="b-amber" style="max-width:160px" onclick="kickUser()">طرد</button>
          <button class="b-gray" style="max-width:160px" onclick="clearKick()">مسح القائمة</button>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="row" style="align-items:center;margin-bottom:10px">
        <h2 style="margin:0;flex:1">المفاتيح</h2>
        <input id="keySearch" placeholder="بحث..." style="max-width:260px" oninput="renderKeys()">
        <button class="b-gray" style="width:auto;padding:10px 12px" onclick="keyAction('reset_all','')">فك HWID للكل</button>
        <button class="b-amber" style="width:auto;padding:10px 12px" onclick="keyAction('delete_expired','')">حذف المنتهي</button>
      </div>
      <div class="scroll">
        <table>
          <thead><tr>
            <th>المفتاح</th><th>السكربت</th><th>المستخدم</th><th>HWID</th><th>الانتهاء</th><th>الاستخدام</th><th>حالة</th><th>إجراءات</th>
          </tr></thead>
          <tbody id="keysBody"><tr><td colspan="8" class="muted">لا توجد مفاتيح</td></tr></tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="row" style="align-items:center;margin-bottom:10px">
        <h2 style="margin:0;flex:1">السجلات</h2>
        <button class="b-gray" style="width:auto;padding:10px 12px" onclick="clearLogs()">مسح السجلات</button>
      </div>
      <div class="scroll" style="max-height:360px">
        <table>
          <thead><tr><th>الوقت</th><th>النوع</th><th>المستخدم</th><th>المفتاح</th><th>التفاصيل</th></tr></thead>
          <tbody id="logsBody"></tbody>
        </table>
      </div>
    </div>
  </div>
</div>

<script>
const S = { pass: localStorage.getItem('shield_pass') || '', data: null, origin: ${JSON.stringify(origin)} };

function $(id){ return document.getElementById(id); }
function esc(s){ return String(s ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
function toast(msg){ $('statusText').textContent = msg; setTimeout(()=>{ if($('statusText').textContent===msg) $('statusText').textContent=''; }, 2500); }

async function api(path, body){
  const r = await fetch(path, {
    method: body ? 'POST' : 'GET',
    headers: { 'content-type':'application/json', 'x-admin-pass': S.pass },
    body: body ? JSON.stringify(body) : undefined
  });
  const d = await r.json().catch(()=>({ok:false,error:'رد غير صالح'}));
  if(!r.ok || d.ok === false) throw new Error(d.error || ('HTTP '+r.status));
  return d;
}

async function login(){
  S.pass = $('pass').value;
  $('loginMsg').textContent = 'جاري التحقق...';
  try{
    await refresh();
    localStorage.setItem('shield_pass', S.pass);
    $('loginView').classList.add('hidden');
    $('app').classList.remove('hidden');
    $('topbar').classList.remove('hidden');
    $('loginMsg').textContent = '';
  }catch(e){
    $('loginMsg').textContent = e.message || 'فشل الدخول';
  }
}
function logout(){
  localStorage.removeItem('shield_pass');
  S.pass=''; S.data=null;
  $('app').classList.add('hidden');
  $('topbar').classList.add('hidden');
  $('loginView').classList.remove('hidden');
}

async function refresh(){
  S.data = await api('/api/admin/bootstrap');
  render();
}

function render(){
  const d = S.data; if(!d) return;
  const scripts = Object.values(d.scripts || {}).sort((a,b)=>(b.createdAt||0)-(a.createdAt||0));
  const keys = Object.values(d.keys || {});
  $('stOnline').textContent = d.onlineCount || 0;
  $('stScripts').textContent = scripts.length;
  $('stKeys').textContent = keys.length;
  $('stLogs').textContent = (d.logs || []).length;

  // key script select
  const sel = $('kScript');
  const prev = sel.value;
  sel.innerHTML = '<option value="ALL">كل السكربتات (ALL)</option>' + scripts.map(s=>'<option value="'+esc(s.id)+'">'+esc(s.name)+'</option>').join('');
  if ([...sel.options].some(o=>o.value===prev)) sel.value = prev;

  renderScripts();
  renderKeys();
  renderLogs();
}

function loadstringFor(id){
  return 'loadstring(game:HttpGet("' + S.origin + '/l/' + id + '"))()';
}

function renderScripts(){
  const d=S.data; const list=$('scriptsList');
  const scripts = Object.values(d.scripts||{}).sort((a,b)=>(b.createdAt||0)-(a.createdAt||0));
  if(!scripts.length){ list.innerHTML='<div class="muted">لا يوجد سكربت بعد. اضغط "+ سكربت جديد".</div>'; return; }
  list.innerHTML = scripts.map(s=>{
    const url = loadstringFor(s.id);
    const badge = s.enabled ? '<span class="pill ok">مفعّل</span>' : '<span class="pill bad">متوقف</span>';
    const maint = s.maintenance ? '<span class="pill warn">صيانة</span>' : '';
    return '<div class="script-card" id="sc_'+esc(s.id)+'">'
      + '<div class="script-head"><div><h3>'+esc(s.name)+'</h3><div class="small mono" style="margin-top:4px">ID: '+esc(s.id)+'</div></div>'
      + '<div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">'+badge+maint+'</div></div>'
      + '<div class="grid g2">'
      +   '<div><label>اسم السكربت</label><input id="name_'+esc(s.id)+'" value="'+esc(s.name)+'"></div>'
      +   '<div><label>PlaceId (اختياري لقفل الماب)</label><input id="place_'+esc(s.id)+'" class="mono" value="'+esc(s.placeId||'')+'" placeholder="123456789"></div>'
      + '</div>'
      + '<div style="margin-top:10px"><label>كود السكربت (Lua)</label><textarea id="src_'+esc(s.id)+'" class="code">'+esc(s.source||'')+'</textarea></div>'
      + '<div class="grid g3" style="margin-top:10px">'
      +   '<div><label>الحالة</label><select id="en_'+esc(s.id)+'"><option value="true"'+(s.enabled?' selected':'')+'>مفعّل</option><option value="false"'+(!s.enabled?' selected':'')+'>متوقف</option></select></div>'
      +   '<div><label>الصيانة</label><select id="mnt_'+esc(s.id)+'"><option value="false"'+(!s.maintenance?' selected':'')+'>إيقاف</option><option value="true"'+(s.maintenance?' selected':'')+'>تشغيل</option></select></div>'
      +   '<div><label>رابط الحصول على المفتاح</label><input id="gku_'+esc(s.id)+'" class="mono" value="'+esc(s.getKeyUrl||'')+'" placeholder="https://..."></div>'
      + '</div>'
      + '<div class="row" style="margin-top:10px">'
      +   '<button class="b-green" onclick="saveScript(\''+esc(s.id)+'\')">حفظ التعديلات</button>'
      +   '<button class="b-red" onclick="deleteScript(\''+esc(s.id)+'\')">حذف السكربت</button>'
      + '</div>'
      + '<div class="divider"></div>'
      + '<label>رابط اللودر (Loadstring) — انسخه وضعه للمستخدم</label>'
      + '<div class="loadstring-box" id="ls_'+esc(s.id)+'">'+esc(url)+'</div>'
      + '<div class="row" style="margin-top:8px">'
      +   '<button class="b-gray" onclick="copyText(\\''+esc(url)+'\\')">نسخ loadstring</button>'
      +   '<button class="b-dark" onclick="copyText(\\''+esc(S.origin + '/l/' + s.id)+'\\')">نسخ الرابط الخام</button>'
      + '</div>'
      + '</div>';
  }).join('');
}

function renderKeys(){
  const d=S.data; if(!d) return;
  const scripts = d.scripts || {};
  const q = ($('keySearch').value||'').toLowerCase().trim();
  const keys = Object.values(d.keys||{}).sort((a,b)=>(b.createdAt||0)-(a.createdAt||0)).filter(k=>{
    if(!q) return true;
    const hay = [k.key,k.user,k.note,k.hwid,k.scriptId].join(' ').toLowerCase();
    return hay.includes(q);
  });
  const body = $('keysBody');
  if(!keys.length){ body.innerHTML='<tr><td colspan="8" class="muted">لا توجد مفاتيح</td></tr>'; return; }
  body.innerHTML = keys.map(k=>{
    const scriptName = k.scriptId === 'ALL' ? '<span class="pill">ALL</span>' : esc((scripts[k.scriptId]&&scripts[k.scriptId].name)||k.scriptId);
    const exp = !k.expiresAt ? '<span class="ok">دائم</span>' : (k.expiresAt < Date.now() ? '<span class="bad">'+new Date(k.expiresAt).toLocaleString('ar-SA')+'</span>' : esc(new Date(k.expiresAt).toLocaleString('ar-SA')));
    const status = k.banned ? '<span class="bad">محظور</span>' : (k.paused ? '<span class="warn">موقوف</span>' : (k.expiresAt && k.expiresAt < Date.now() ? '<span class="warn">منتهي</span>' : '<span class="ok">نشط</span>'));
    const hwid = k.hwid ? '<span class="mono">'+esc(k.hwid.slice(0,10))+'…</span>' : '<span class="muted">غير مربوط</span>';
    const uses = (k.uses||0) + (k.maxUses ? ' / '+k.maxUses : '');
    return '<tr>'
      + '<td class="mono">'+esc(k.key)+(k.note?'<div class="small">'+esc(k.note)+'</div>':'')+'</td>'
      + '<td>'+scriptName+'</td>'
      + '<td>'+esc(k.user||'-')+'</td>'
      + '<td>'+hwid+'</td>'
      + '<td>'+exp+'</td>'
      + '<td>'+uses+'</td>'
      + '<td>'+status+'</td>'
      + '<td><div class="actions">'
      + '<button class="b-gray" onclick="keyAction(\\'reset_hwid\\',\\''+esc(k.key)+'\\')">فك HWID</button>'
      + '<button class="b-amber" onclick="keyAction(\\''+(k.banned?'unban':'ban')+'\\',\\''+esc(k.key)+'\\')">'+(k.banned?'فك حظر':'حظر')+'</button>'
      + '<button class="b-red" onclick="keyAction(\\'delete\\',\\''+esc(k.key)+'\\')">حذف</button>'
      + '</div></td></tr>';
  }).join('');
}

function renderLogs(){
  const logs = (S.data && S.data.logs) || [];
  $('logsBody').innerHTML = logs.length ? logs.map(l=>{
    const cls = l.type==='fail' ? 'bad' : (l.type==='auth_ok' ? 'ok' : '');
    return '<tr><td class="small">'+esc(l.at)+'</td><td class="'+cls+'">'+esc(l.type)+'</td><td>'+esc(l.user)+'</td><td class="mono">'+esc(l.key)+'</td><td>'+esc(l.msg)+'</td></tr>';
  }).join('') : '<tr><td colspan="5" class="muted">لا توجد سجلات</td></tr>';
}

async function createScript(){
  const name = prompt('اسم السكربت:', 'سكربتي الجديد');
  if(name===null) return;
  await api('/api/admin/scripts/create', { name: name || 'سكربت جديد', source: "-- ضع كودك هنا\\nprint('Hello')" });
  toast('تم إنشاء السكربت');
  await refresh();
}
async function saveScript(id){
  const body = {
    id,
    name: $('name_'+id).value,
    source: $('src_'+id).value,
    placeId: $('place_'+id).value,
    getKeyUrl: $('gku_'+id).value,
    enabled: $('en_'+id).value === 'true',
    maintenance: $('mnt_'+id).value === 'true'
  };
  await api('/api/admin/scripts/update', body);
  toast('تم حفظ السكربت');
  await refresh();
}
async function deleteScript(id){
  if(!confirm('حذف هذا السكربت نهائيًا؟')) return;
  await api('/api/admin/scripts/delete', { id });
  toast('تم الحذف');
  await refresh();
}

async function createKeys(){
  const body = {
    count: Number($('kCount').value||1),
    hours: Number($('kHours').value||0),
    scriptId: $('kScript').value || 'ALL',
    maxUses: Number($('kMaxUses').value||0),
    note: $('kNote').value || ''
  };
  const d = await api('/api/admin/keys/create', body);
  $('createdOut').value = (d.created||[]).join('\\n');
  toast('تم إنشاء المفاتيح');
  await refresh();
}
async function keyAction(action, key){
  if((action==='delete' || action==='ban') && !confirm('متأكد؟')) return;
  if(action==='reset_all' && !confirm('فك HWID لكل المفاتيح؟')) return;
  if(action==='delete_expired' && !confirm('حذف المفاتيح المنتهية؟')) return;
  await api('/api/admin/keys/action', { action, key });
  toast('تم');
  await refresh();
}

async function sendBroadcast(){
  await api('/api/admin/broadcast', {
    text: $('bcText').value,
    kind: $('bcKind').value,
    mode: $('bcMode').value,
    seconds: Number($('bcSeconds').value||0)
  });
  toast('تم إرسال الرسالة');
}
async function clearBroadcast(){
  $('bcText').value='';
  await api('/api/admin/broadcast', { text:'', kind:'info', mode:'card', seconds:0 });
  toast('تم مسح الرسالة');
}
async function kickUser(){
  const target = $('kickTarget').value.trim() || 'ALL';
  await api('/api/admin/kick', { target, clear:false });
  toast('تم إرسال أمر الطرد');
}
async function clearKick(){
  await api('/api/admin/kick', { target:'', clear:true });
  toast('تم مسح قائمة الطرد');
}
async function clearLogs(){
  if(!confirm('مسح السجلات؟')) return;
  await api('/api/admin/clear_logs', {});
  toast('تم المسح');
  await refresh();
}

function copyText(t){
  navigator.clipboard.writeText(t).then(()=>toast('تم النسخ')).catch(()=>{
    const ta=document.createElement('textarea'); ta.value=t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); toast('تم النسخ');
  });
}
function copyCreated(){ copyText($('createdOut').value); }
function copyLoadstring(id){ copyText(loadstringFor(id)); }
function copyRawLink(id){ copyText(S.origin + '/l/' + id); }

if(S.pass){ $('pass').value=S.pass; login().catch(()=>{}); }
</script>
</body></html>`;
}
