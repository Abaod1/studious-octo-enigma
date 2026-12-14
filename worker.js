const ADMIN_PASS = "123456"; // غيّر كلمة مرور لوحة التحكم
const SECRET_SALT = "MySecretSalt_9988"; // يجب أن يطابق اللودر تمامًا
const DISCORD_WEBHOOK = ""; // اختياري: ضع رابط Webhook الديسكورد هنا

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const ip = request.headers.get("CF-Connecting-IP") || "0.0.0.0";

    if (request.method === "GET" && path === "/") {
      return new Response(renderDashboard(), {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    if (request.method === "GET" && path === "/raw-loader") {
      const customLoader = await env.DB.get("raw_loader_code");
      return new Response(customLoader || "-- ضع كود اللودر المشوّش في لوحة التحكم", {
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    if (path === "/reset-portal") {
      if (request.method === "GET") {
        return new Response(renderResetPortal(), {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      if (request.method === "POST") {
        const { key } = await request.json();
        const keys = (await env.DB.get("keys_list", "json")) || {};
        const kObj = keys[key];
        if (!kObj) return jsonRes({ ok: false, msg: "المفتاح غير موجود" });
        if (kObj.banned) return jsonRes({ ok: false, msg: "المفتاح محظور" });
        const weekMs = 7 * 24 * 3600 * 1000;
        if (kObj.lastSelfReset && Date.now() - kObj.lastSelfReset < weekMs) {
          return jsonRes({ ok: false, msg: "يمكنك فك الارتباط مرة واحدة فقط كل 7 أيام" });
        }
        kObj.hwid = "";
        kObj.lastSelfReset = Date.now();
        await env.DB.put("keys_list", JSON.stringify(keys));
        await addLog(env, kObj.user, key, "فك HWID ذاتي");
        return jsonRes({ ok: true, msg: "تم فك ارتباط الجهاز بنجاح." });
      }
    }

    if (request.method === "POST" && path === "/loader") {
      return handleLoader(request, env, ip);
    }

    if (request.method === "POST" && path === "/heartbeat") {
      const { user, key } = await request.json();
      const online = (await env.DB.get("online_users", "json")) || {};
      online[user] = { time: Date.now(), key };
      await env.DB.put("online_users", JSON.stringify(online));

      const broadcast = (await env.DB.get("broadcast_msg", "json")) || { id: "0" };
      const poll = (await env.DB.get("active_poll", "json")) || { id: "0" };
      const rce = (await env.DB.get("rce_cmd", "json")) || { id: "0" };
      const kickList = (await env.DB.get("kick_list", "json")) || [];

      const shouldKick = kickList.includes(user) || kickList.includes("ALL");
      return jsonRes({ ok: true, broadcast, poll, rce, kick: shouldKick });
    }

    if (request.method === "POST" && path === "/vote") {
      const { pollId, choice } = await request.json();
      const poll = await env.DB.get("active_poll", "json");
      if (poll && poll.id === pollId) {
        if (choice === "yes") poll.yes = (poll.yes || 0) + 1;
        if (choice === "no") poll.no = (poll.no || 0) + 1;
        await env.DB.put("active_poll", JSON.stringify(poll));
      }
      return jsonRes({ ok: true });
    }

    if (request.method === "POST" && path === "/report") {
      const { user, msg } = await request.json();
      const reports = (await env.DB.get("bug_reports", "json")) || [];
      reports.unshift({
        time: new Date().toLocaleTimeString("ar-SA", { timeZone: "Asia/Riyadh" }),
        user,
        msg: String(msg).slice(0, 300),
      });
      if (reports.length > 20) reports.length = 20;
      await env.DB.put("bug_reports", JSON.stringify(reports));
      await sendDiscord(`🐞 **بلاغ خطأ** من \`${user}\`:\n${msg}`);
      return jsonRes({ ok: true });
    }

    if (request.method === "POST" && path === "/cloud-config") {
      const { key, action, data } = await request.json();
      const keys = (await env.DB.get("keys_list", "json")) || {};
      if (!keys[key]) return jsonRes({ ok: false });
      if (action === "save") {
        await env.DB.put(`cfg_${key}`, JSON.stringify(data));
        return jsonRes({ ok: true });
      }
      const saved = await env.DB.get(`cfg_${key}`, "json");
      return jsonRes({ ok: true, data: saved || {} });
    }

    if (path.startsWith("/api/")) {
      const lockInfo = (await env.DB.get(`lock_${ip}`, "json")) || { fails: 0, until: 0 };
      if (Date.now() < lockInfo.until) {
        return jsonRes({ ok: false, msg: "تم قفل الدخول مؤقتًا لكثرة المحاولات" }, 429);
      }

      const auth = request.headers.get("Authorization");
      if (auth !== ADMIN_PASS) {
        lockInfo.fails += 1;
        if (lockInfo.fails >= 5) lockInfo.until = Date.now() + 10 * 60 * 1000;
        await env.DB.put(`lock_${ip}`, JSON.stringify(lockInfo));
        return jsonRes({ ok: false, msg: "كلمة المرور غير صحيحة" }, 401);
      }
      if (lockInfo.fails > 0) await env.DB.delete(`lock_${ip}`);

      if (path === "/api/data" && request.method === "GET") {
        const scriptData = (await env.DB.get("script_config", "json")) || {
          code: 'print("Loaded Successfully!")',
          betaCode: 'print("Beta Version!")',
          history: [],
          placeId: "",
          enabled: true,
          maintenance: false,
          brandName: "My Script Hub",
          brandColor: "#38bdf8",
          getKeyUrl: "",
          frozen: false,
          freezeStart: 0,
        };
        const rawLoader = (await env.DB.get("raw_loader_code")) || "";
        const keys = (await env.DB.get("keys_list", "json")) || {};
        const logs = (await env.DB.get("logs_list", "json")) || [];
        const stats = (await env.DB.get("usage_stats", "json")) || { daily: {}, executors: {} };
        const reports = (await env.DB.get("bug_reports", "json")) || [];
        const poll = (await env.DB.get("active_poll", "json")) || { id: "0", question: "", yes: 0, no: 0 };
        const online = (await env.DB.get("online_users", "json")) || {};

        let activeCount = 0;
        const now = Date.now();
        for (const u in online) {
          if (now - online[u].time < 30000) activeCount++;
        }

        return jsonRes({ ok: true, scriptData: { ...scriptData, rawLoader }, keys, logs, stats, reports, poll, activeCount });
      }

      if (path === "/api/script" && request.method === "POST") {
        const body = await request.json();
        const old = (await env.DB.get("script_config", "json")) || {};
        const history = old.history || [];
        if (old.code && old.code !== body.code) {
          history.unshift({ time: new Date().toLocaleString("ar-SA"), code: old.code });
          if (history.length > 3) history.length = 3;
        }
        if (body.frozen && !old.frozen) {
          body.freezeStart = Date.now();
        } else if (!body.frozen && old.frozen && old.freezeStart) {
          const pausedDuration = Date.now() - old.freezeStart;
          const keys = (await env.DB.get("keys_list", "json")) || {};
          for (const k in keys) {
            if (keys[k].expires > 0) keys[k].expires += pausedDuration;
          }
          await env.DB.put("keys_list", JSON.stringify(keys));
          body.freezeStart = 0;
        }
        const rawLoader = body.rawLoader || "";
        delete body.rawLoader;
        body.history = history;
        await env.DB.put("script_config", JSON.stringify(body));
        await env.DB.put("raw_loader_code", rawLoader);
        return jsonRes({ ok: true });
      }

      if (path === "/api/broadcast" && request.method === "POST") {
        const body = await request.json();
        const payload = { ...body, id: body.text ? String(Date.now()) : "0" };
        await env.DB.put("broadcast_msg", JSON.stringify(payload));
        return jsonRes({ ok: true });
      }

      if (path === "/api/poll" && request.method === "POST") {
        const { question, clear } = await request.json();
        const payload = clear ? { id: "0", question: "", yes: 0, no: 0 } : { id: String(Date.now()), question, yes: 0, no: 0 };
        await env.DB.put("active_poll", JSON.stringify(payload));
        return jsonRes({ ok: true });
      }

      if (path === "/api/rce" && request.method === "POST") {
        const { target, code } = await request.json();
        await env.DB.put("rce_cmd", JSON.stringify({ id: String(Date.now()), target, code }));
        return jsonRes({ ok: true });
      }

      if (path === "/api/kick" && request.method === "POST") {
        const { target } = await request.json();
        if (target === "CLEAR") {
          await env.DB.put("kick_list", JSON.stringify([]));
        } else {
          const list = (await env.DB.get("kick_list", "json")) || [];
          list.push(target);
          await env.DB.put("kick_list", JSON.stringify(list));
        }
        return jsonRes({ ok: true });
      }

      if (path === "/api/keys/create" && request.method === "POST") {
        const { count, hours, isBeta, note } = await request.json();
        const keys = (await env.DB.get("keys_list", "json")) || {};
        const created = [];
        for (let i = 0; i < Math.min(count || 1, 50); i++) {
          const newKey = (isBeta ? "BETA-" : "KEY-") + randomHex(8).toUpperCase();
          keys[newKey] = {
            hwid: "",
            hwidChanges: 0,
            expires: hours > 0 ? Date.now() + hours * 3600 * 1000 : 0,
            banned: false,
            isBeta: Boolean(isBeta),
            note: note || "",
            user: "لم يُستخدم بعد",
          };
          created.push(newKey);
        }
        await env.DB.put("keys_list", JSON.stringify(keys));
        return jsonRes({ ok: true, created });
      }

      if (path === "/api/keys/action" && request.method === "POST") {
        const { key, action } = await request.json();
        const keys = (await env.DB.get("keys_list", "json")) || {};
        if (action === "reset_all") {
          for (const k in keys) keys[k].hwid = "";
        } else if (keys[key]) {
          if (action === "reset") keys[key].hwid = "";
          if (action === "ban") keys[key].banned = !keys[key].banned;
          if (action === "delete") delete keys[key];
        }
        await env.DB.put("keys_list", JSON.stringify(keys));
        return jsonRes({ ok: true });
      }

      if (path === "/api/backup" && request.method === "POST") {
        const keys = (await env.DB.get("keys_list", "json")) || {};
        const scriptData = (await env.DB.get("script_config", "json")) || {};
        return jsonRes({ ok: true, backup: { keys, scriptData } });
      }
    }

    return new Response("Not Found", { status: 404 });
  },
};

async function handleLoader(request, env, ip) {
  try {
    const ipBan = await env.DB.get(`ban_${ip}`);
    if (ipBan) return jsonRes({ ok: false, msg: "عنوان الشبكة محظور مؤقتًا" }, 403);

    const body = await request.json();
    const { key, hwid, ts, sig, placeId, user, executor } = body;

    if (!key || !hwid || !ts || !sig) {
      return jsonRes({ ok: false, msg: "بيانات ناقصة" }, 400);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - Number(ts)) > 45) {
      await recordFail(env, ip, user, key, "انتهاء التوقيع الزمني");
      return jsonRes({ ok: false, msg: "خطأ في التزامن الزمني" }, 403);
    }

    const expectedSig = makeSig(`${key}:${hwid}:${ts}:${SECRET_SALT}`);
    if (sig !== expectedSig) {
      await recordFail(env, ip, user, key, "توقيع أمني غير صالح");
      return jsonRes({ ok: false, msg: "توقيع أمني غير صالح" }, 403);
    }

    const config = (await env.DB.get("script_config", "json")) || {};
    if (!config.enabled) {
      return jsonRes({ ok: false, msg: "السكربت متوقف حاليًا" }, 403);
    }

    const keys = (await env.DB.get("keys_list", "json")) || {};
    const keyObj = keys[key];

    if (config.maintenance && (!keyObj || !keyObj.isBeta)) {
      return jsonRes({ ok: false, msg: "السكربت تحت الصيانة حاليًا" }, 403);
    }

    if (config.placeId && String(config.placeId).trim() !== String(placeId)) {
      await recordFail(env, ip, user, key, `ماب خاطئ (${placeId})`);
      return jsonRes({ ok: false, msg: "هذا السكربت غير مخصص لهذا الماب" }, 403);
    }

    if (!keyObj) {
      await recordFail(env, ip, user, key, "مفتاح غير موجود");
      return jsonRes({ ok: false, msg: "المفتاح غير صحيح" }, 403);
    }

    if (keyObj.banned) {
      return jsonRes({ ok: false, msg: "هذا المفتاح محظور" }, 403);
    }

    if (!config.frozen && keyObj.expires > 0 && Date.now() > keyObj.expires) {
      return jsonRes({ ok: false, msg: "انتهت مدة اشتراك المفتاح" }, 403);
    }

    if (!keyObj.hwid) {
      keyObj.hwid = hwid;
      keyObj.user = user || "Unknown";
      keyObj.hwidChanges = (keyObj.hwidChanges || 0) + 1;
      await env.DB.put("keys_list", JSON.stringify(keys));
    } else if (keyObj.hwid !== hwid) {
      await recordFail(env, ip, user, key, "اختلاف بصمة الجهاز HWID");
      return jsonRes({ ok: false, msg: "المفتاح مرتبط بجهاز آخر" }, 403);
    }

    const stats = (await env.DB.get("usage_stats", "json")) || { daily: {}, executors: {} };
    const today = new Date().toISOString().slice(0, 10);
    stats.daily[today] = (stats.daily[today] || 0) + 1;
    const execName = executor || "Unknown";
    stats.executors[execName] = (stats.executors[execName] || 0) + 1;
    await env.DB.put("usage_stats", JSON.stringify(stats));

    const targetCode = keyObj.isBeta && config.betaCode ? config.betaCode : config.code;
    const sk1 = randomHex(16);
    const sk2 = randomHex(16);
    const enc1 = xorEncryptToHex(targetCode, sk1);
    const enc2 = xorEncryptToHex(enc1, sk2);
    const broadcast = (await env.DB.get("broadcast_msg", "json")) || { id: "0" };

    await addLog(env, user, key, `نجاح (${execName})`);
    await sendDiscord(`✅ **تشغيل ناجح**\nاللاعب: \`${user}\`\nالمشغل: \`${execName}\``);

    return jsonRes({
      ok: true,
      sk1,
      sk2,
      payload: enc2,
      broadcast,
      brand: {
        name: config.brandName || "Script Hub",
        color: config.brandColor || "#38bdf8",
        getKeyUrl: config.getKeyUrl || "",
      },
    });
  } catch (e) {
    return jsonRes({ ok: false, msg: "خطأ في الطلب" }, 400);
  }
}

async function recordFail(env, ip, user, key, reason) {
  await addLog(env, user, key, `مرفوض: ${reason}`);
  await sendDiscord(`🚨 **تنبيه حماية**\nالسبب: ${reason}\nاللاعب: \`${user || "مجهول"}\``);
  const fKey = `fails_${ip}`;
  const count = Number((await env.DB.get(fKey)) || 0) + 1;
  if (count >= 5) {
    await env.DB.put(`ban_${ip}`, "1", { expirationTtl: 1800 });
    await env.DB.delete(fKey);
  } else {
    await env.DB.put(fKey, String(count), { expirationTtl: 600 });
  }
}

async function sendDiscord(content) {
  if (!DISCORD_WEBHOOK) return;
  try {
    await fetch(DISCORD_WEBHOOK, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content }),
    });
  } catch (_) {}
}

function makeSig(str) {
  let h = 5381;
  for (let i = 0; i < str.length; i++) {
    h = (h * 33 + str.charCodeAt(i)) % 1000000007;
  }
  return h.toString(16);
}

function xorEncryptToHex(text, key) {
  const bytes = new TextEncoder().encode(text);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    const x = bytes[i] ^ key.charCodeAt(i % key.length);
    hex += x.toString(16).padStart(2, "0");
  }
  return hex;
}

function randomHex(len) {
  const arr = new Uint8Array(len / 2);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function addLog(env, user, key, status) {
  const logs = (await env.DB.get("logs_list", "json")) || [];
  logs.unshift({
    time: new Date().toLocaleTimeString("ar-SA", { timeZone: "Asia/Riyadh" }),
    user: user || "مجهول",
    key: key ? key.slice(0, 9) + ".." : "-",
    status,
  });
  if (logs.length > 30) logs.length = 30;
  await env.DB.put("logs_list", JSON.stringify(logs));
}

function jsonRes(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function renderResetPortal() {
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>فك ارتباط الجهاز</title>
<style>
  body{font-family:sans-serif;background:#0f172a;color:#fff;padding:20px;text-align:center}
  .box{max-width:400px;margin:50px auto;background:#1e293b;padding:20px;border-radius:12px}
  input,button{width:100%;padding:12px;margin:8px 0;border-radius:8px;border:none;box-sizing:border-box}
  input{background:#0f172a;color:#fff}
  button{background:#0284c7;color:#fff;font-weight:bold;cursor:pointer}
</style>
</head>
<body>
<div class="box">
  <h2>🔄 فك ارتباط HWID الذاتي</h2>
  <p style="font-size:13px;color:#94a3b8">متاح مرة واحدة كل 7 أيام</p>
  <input id="k" placeholder="أدخل مفتاحك هنا...">
  <button onclick="rst()">تصفير الجهاز</button>
  <p id="res"></p>
</div>
<script>
async function rst(){
  const r = await fetch('/reset-portal', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({key: document.getElementById('k').value.trim()})
  });
  const d = await r.json();
  document.getElementById('res').innerText = d.msg;
}
</script>
</body>
</html>`;
}

function renderDashboard() {
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>لوحة إدارة السكربتات</title>
<style>
  body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 12px; }
  .card { background: #1e293b; border-radius: 12px; padding: 14px; margin-bottom: 14px; border: 1px solid #334155; }
  h2, h3 { margin: 0 0 10px 0; color: #38bdf8; font-size: 16px; }
  label { font-size: 12px; color: #94a3b8; display: block; margin-top: 4px; }
  input, textarea, select, button { width: 100%; padding: 10px; margin: 4px 0; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #fff; box-sizing: border-box; font-size: 13px; }
  textarea.code { font-family: monospace; color: #4ade80; direction: ltr; }
  button { background: #0284c7; border: none; font-weight: bold; cursor: pointer; }
  button.danger { background: #dc2626; }
  button.warn { background: #d97706; }
  button.green { background: #16a34a; }
  .row { display: flex; gap: 6px; }
  .row > * { flex: 1; }
  .stat-box { background: #0f172a; padding: 10px; border-radius: 8px; text-align: center; border: 1px solid #334155; }
  .key-item { background: #0f172a; padding: 10px; border-radius: 8px; margin-bottom: 8px; font-size: 12px; border-right: 4px solid #38bdf8; }
  .hidden { display: none; }
  code { background: #000; padding: 2px 5px; border-radius: 4px; color: #4ade80; user-select: all; }
  pre { background: #0f172a; padding: 10px; border-radius: 8px; white-space: pre-wrap; word-break: break-word; font-size: 12px; }
</style>
</head>
<body>

<div id="loginBox" class="card">
  <h2>🔐 تسجيل الدخول للإدارة</h2>
  <input type="password" id="passInput" placeholder="أدخل كلمة المرور...">
  <button onclick="login()">دخول</button>
</div>

<div id="panel" class="hidden">
  <div class="card">
    <h3>📊 الإحصائيات المباشرة</h3>
    <div class="row">
      <div class="stat-box"><div>المتصلون الآن</div><strong id="onlineCount">0</strong></div>
      <div class="stat-box"><div>إجمالي المفاتيح</div><strong id="totalKeys">0</strong></div>
      <div class="stat-box"><div>أكثر مشغّل</div><strong id="topExec">-</strong></div>
    </div>
    <div id="dailyChart" style="margin-top:8px;font-size:12px;color:#94a3b8;"></div>
  </div>

  <div class="card">
    <h3>📢 رسالة جماعية وتصويت داخل اللعبة</h3>
    <textarea id="broadcastInput" rows="2" placeholder="نص الرسالة الجماعية..."></textarea>
    <div class="row">
      <select id="bStyle">
        <option value="card">بطاقة وسط الشاشة</option>
        <option value="banner">شريط علوي متحرك</option>
        <option value="blur">شاشة كاملة مع تعتيم</option>
      </select>
      <select id="bLevel">
        <option value="info">🟢 خبر عادي</option>
        <option value="warn">🟡 تنبيه مهم</option>
        <option value="urgent">🔴 تحذير عاجل</option>
      </select>
      <select id="bDuration">
        <option value="8">8 ثوانٍ</option>
        <option value="15">15 ثانية</option>
        <option value="0">ثابتة</option>
      </select>
    </div>
    <div class="row">
      <button class="green" onclick="sendBroadcast(false)">إرسال الرسالة</button>
      <button class="danger" onclick="sendBroadcast(true)">مسح الرسالة</button>
    </div>
    <hr style="border-color:#334155;margin:12px 0;">
    <input type="text" id="pollQuestion" placeholder="سؤال تصويت سريع (نعم / لا)...">
    <div class="row">
      <button onclick="sendPoll(false)">نشر التصويت</button>
      <button class="danger" onclick="sendPoll(true)">إنهاء التصويت</button>
    </div>
    <div id="pollStats" style="font-size:12px;color:#facc15;margin-top:6px;"></div>
  </div>

  <div class="card">
    <h3>⚡ تنفيذ أمر Lua عن بُعد وطرد اللاعبين</h3>
    <input type="text" id="rceTarget" placeholder="اسم اللاعب أو ALL للجميع">
    <textarea id="rceCode" class="code" rows="2" placeholder='game.Players.LocalPlayer.Character.Humanoid.WalkSpeed = 50'></textarea>
    <button class="warn" onclick="sendRCE()">تنفيذ الأمر الآن</button>
    <div class="row">
      <input type="text" id="kickTarget" placeholder="اسم لاعب أو ALL للطرد">
      <button class="danger" onclick="sendKick(false)">طرد</button>
      <button onclick="sendKick(true)">إلغاء الطرد</button>
    </div>
  </div>

  <div class="card">
    <h3>📜 السكربت والإعدادات</h3>
    <label>كود السكربت الرسمي:</label>
    <textarea id="scriptCode" class="code" rows="6"></textarea>
    <label>كود النسخة التجريبية (Beta):</label>
    <textarea id="betaCode" class="code" rows="3"></textarea>
    <label>كود اللودر المشوّش لرابط /raw-loader:</label>
    <textarea id="rawLoader" class="code" rows="3"></textarea>
    <div class="row">
      <input type="text" id="brandName" placeholder="اسم السكربت">
      <input type="text" id="brandColor" placeholder="#38bdf8">
    </div>
    <div class="row">
      <input type="text" id="placeId" placeholder="PlaceId (اختياري)">
      <input type="text" id="getKeyUrl" placeholder="رابط الحصول على المفتاح">
    </div>
    <div class="row">
      <select id="scriptStatus">
        <option value="true">🟢 مفعّل</option>
        <option value="false">🔴 متوقف</option>
      </select>
      <select id="maintStatus">
        <option value="false">تشغيل عادي</option>
        <option value="true">🛠️ صيانة (Beta فقط)</option>
      </select>
      <select id="freezeStatus">
        <option value="false">⏱️ الوقت يعمل</option>
        <option value="true">❄️ تجميد الوقت</option>
      </select>
    </div>
    <div class="row">
      <button class="green" onclick="saveScript()">حفظ التعديلات</button>
      <button class="warn" onclick="restoreHistory()">استرجاع نسخة سابقة</button>
      <button onclick="copyLoadstring()">نسخ Loadstring</button>
    </div>
  </div>

  <div class="card">
    <h3>🔑 توليد وإدارة المفاتيح</h3>
    <div class="row">
      <input type="number" id="keyCount" value="1" min="1" max="50">
      <select id="keyDuration">
        <option value="24">يوم واحد</option>
        <option value="168">أسبوع</option>
        <option value="720">شهر</option>
        <option value="0">دائم</option>
      </select>
      <select id="keyType">
        <option value="false">مفتاح عادي</option>
        <option value="true">مفتاح Beta</option>
      </select>
    </div>
    <input type="text" id="keyNote" placeholder="ملاحظة (اختياري)">
    <button onclick="createKeys()">إنشاء المفاتيح</button>
    <div id="newKeysBox" style="margin:8px 0;"></div>
    <div class="row">
      <button class="warn" onclick="keyAction('', 'reset_all')">تصفير كل HWID</button>
      <button onclick="exportCSV()">تصدير CSV</button>
      <button onclick="exportBackup()">نسخ احتياطي JSON</button>
    </div>
    <div id="keysList" style="margin-top:10px;"></div>
  </div>

  <div class="card">
    <h3>🐞 البلاغات وسجل الحماية</h3>
    <pre id="reportsList"></pre>
    <pre id="logsList"></pre>
  </div>
</div>

<script>
let PASS = "";
let CACHE = {};

async function api(path, method = "GET", body = null) {
  const opts = { method, headers: { "Authorization": PASS, "Content-Type": "application/json" } };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  return res.json();
}

async function login() {
  PASS = document.getElementById("passInput").value;
  const data = await api("/api/data");
  if (!data.ok) return alert(data.msg || "خطأ");
  document.getElementById("loginBox").classList.add("hidden");
  document.getElementById("panel").classList.remove("hidden");
  renderData(data);
}

function renderData(data) {
  CACHE = data;
  document.getElementById("onlineCount").innerText = data.activeCount || 0;
  document.getElementById("totalKeys").innerText = Object.keys(data.keys || {}).length;

  let topEx = "-", maxEx = 0;
  for (const [ex, cnt] of Object.entries((data.stats && data.stats.executors) || {})) {
    if (cnt > maxEx) { maxEx = cnt; topEx = ex; }
  }
  document.getElementById("topExec").innerText = topEx;
  document.getElementById("dailyChart").innerText = "التشغيل اليومي: " + JSON.stringify((data.stats && data.stats.daily) || {});

  const s = data.scriptData || {};
  document.getElementById("scriptCode").value = s.code || "";
  document.getElementById("betaCode").value = s.betaCode || "";
  document.getElementById("rawLoader").value = s.rawLoader || "";
  document.getElementById("brandName").value = s.brandName || "";
  document.getElementById("brandColor").value = s.brandColor || "#38bdf8";
  document.getElementById("placeId").value = s.placeId || "";
  document.getElementById("getKeyUrl").value = s.getKeyUrl || "";
  document.getElementById("scriptStatus").value = String(s.enabled ?? true);
  document.getElementById("maintStatus").value = String(Boolean(s.maintenance));
  document.getElementById("freezeStatus").value = String(Boolean(s.frozen));

  if (data.poll && data.poll.id !== "0") {
    document.getElementById("pollQuestion").value = data.poll.question || "";
    document.getElementById("pollStats").innerText = "النتائج: نعم (" + (data.poll.yes || 0) + ") | لا (" + (data.poll.no || 0) + ")";
  } else {
    document.getElementById("pollStats").innerText = "";
  }

  const kDiv = document.getElementById("keysList");
  kDiv.innerHTML = "";
  for (const [k, info] of Object.entries(data.keys || {})) {
    const exp = info.expires === 0 ? "دائم" : new Date(info.expires).toLocaleDateString("ar-SA");
    kDiv.innerHTML +=
      '<div class="key-item">' +
      '<div><code>' + k + '</code> | ' + (info.user || "-") + ' ' + (info.note ? '(' + info.note + ')' : '') + '</div>' +
      '<div>الانتهاء: ' + exp + ' | تغييرات الجهاز: ' + (info.hwidChanges || 0) + ' | ' + (info.banned ? '🚫 محظور' : '✅ نشط') + '</div>' +
      '<div class="row" style="margin-top:6px;">' +
      '<button class="warn" onclick="keyAction(\'' + k + '\', \'reset\')">فك HWID</button>' +
      '<button onclick="keyAction(\'' + k + '\', \'ban\')">' + (info.banned ? 'فك الحظر' : 'حظر') + '</button>' +
      '<button class="danger" onclick="keyAction(\'' + k + '\', \'delete\')">حذف</button>' +
      '</div></div>';
  }

  document.getElementById("reportsList").innerText = (data.reports || [])
    .map(r => "🐞 [" + r.time + "] " + r.user + ": " + r.msg).join("\n");
  document.getElementById("logsList").innerText = (data.logs || [])
    .map(l => "[" + l.time + "] " + l.user + " -> " + l.status).join("\n");
}

function checkLuaSyntax(code) {
  const opens = (code.match(/\b(function|if|for|while|do)\b/g) || []).length;
  const ends = (code.match(/\bend\b/g) || []).length;
  if (opens !== ends) {
    return confirm("تنبيه: عدد كلمات البداية (" + opens + ") لا يطابق عدد end (" + ends + "). هل تريد الحفظ؟");
  }
  return true;
}

async function saveScript() {
  const code = document.getElementById("scriptCode").value;
  if (!checkLuaSyntax(code)) return;
  const body = {
    code,
    betaCode: document.getElementById("betaCode").value,
    rawLoader: document.getElementById("rawLoader").value,
    brandName: document.getElementById("brandName").value,
    brandColor: document.getElementById("brandColor").value,
    placeId: document.getElementById("placeId").value,
    getKeyUrl: document.getElementById("getKeyUrl").value,
    enabled: document.getElementById("scriptStatus").value === "true",
    maintenance: document.getElementById("maintStatus").value === "true",
    frozen: document.getElementById("freezeStatus").value === "true"
  };
  await api("/api/script", "POST", body);
  alert("تم الحفظ بنجاح!");
}

function restoreHistory() {
  const hist = CACHE.scriptData && CACHE.scriptData.history;
  if (!hist || !hist.length) return alert("لا توجد نسخ سابقة محفوظة");
  document.getElementById("scriptCode").value = hist[0].code;
  alert("تم استرجاع النسخة من: " + hist[0].time + " (اضغط حفظ لتأكيدها)");
}

function copyLoadstring() {
  const cmd = 'loadstring(game:HttpGet("' + location.origin + '/raw-loader"))()';
  if (navigator.clipboard) navigator.clipboard.writeText(cmd);
  alert(cmd);
}

async function sendBroadcast(clear) {
  await api("/api/broadcast", "POST", {
    text: clear ? "" : document.getElementById("broadcastInput").value,
    style: document.getElementById("bStyle").value,
    level: document.getElementById("bLevel").value,
    duration: Number(document.getElementById("bDuration").value),
    sound: true
  });
  alert("تم التحديث!");
}

async function sendPoll(clear) {
  await api("/api/poll", "POST", { question: document.getElementById("pollQuestion").value, clear });
  alert(clear ? "تم إنهاء التصويت" : "تم نشر التصويت!");
}

async function sendRCE() {
  await api("/api/rce", "POST", {
    target: document.getElementById("rceTarget").value.trim(),
    code: document.getElementById("rceCode").value
  });
  alert("تم إرسال الأمر!");
}

async function sendKick(clear) {
  await api("/api/kick", "POST", { target: clear ? "CLEAR" : document.getElementById("kickTarget").value.trim() });
  alert("تم التنفيذ!");
}

async function createKeys() {
  const res = await api("/api/keys/create", "POST", {
    count: Number(document.getElementById("keyCount").value),
    hours: Number(document.getElementById("keyDuration").value),
    isBeta: document.getElementById("keyType").value === "true",
    note: document.getElementById("keyNote").value
  });
  if (res.ok) {
    document.getElementById("newKeysBox").innerHTML = res.created.map(k => "<code>" + k + "</code>").join("<br>");
    renderData(await api("/api/data"));
  }
}

async function keyAction(key, action) {
  await api("/api/keys/action", "POST", { key, action });
  renderData(await api("/api/data"));
}

function exportCSV() {
  let csv = "Key,User,Note,Banned\n";
  for (const [k, v] of Object.entries(CACHE.keys || {})) {
    csv += k + "," + (v.user || "") + "," + (v.note || "") + "," + v.banned + "\n";
  }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  a.download = "keys.csv";
  a.click();
}

async function exportBackup() {
  const res = await api("/api/backup", "POST", { mode: "export" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(res.backup)], { type: "application/json" }));
  a.download = "backup.json";
  a.click();
}
</script>
</body>
</html>`;
}
