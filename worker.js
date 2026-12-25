// Balabos — семейные приглашения поверх статики: одна ссылка — один
// список Todoist. Первый пользователь привязывает ссылку к проекту
// «Покупки»; следующие члены семьи по той же ссылке проходят, только
// если у них доступ к тому же проекту. Чужая семья по ссылке не войдёт.
// GET /i/<token>            — короткая Share-страница приложения (НЕ сжигает: превью мессенджеров
//                             сами делают GET и сожгли бы ссылку до человека)
// POST /i/<token>           — нажатие кнопки: НЕ сжигает сразу; ставит cookie
//                             с одноразовым resume-токеном и открывает мастер.
//                             На iPhone cookie копируется в приложение с главного
//                             экрана (iOS 17.2+), localStorage из Safari — нет.
// POST /resume/exchange     — приложение по иконке обменивает resume-cookie
//                             на completion-токен и продолжает мастер (один раз)
// POST /invite/complete     — Todoist подключён: первый привязывает инвайт
//                             к хэшу project_id, следующие проверяются по нему
// POST /owner/check         — владелец ли этот аккаунт Todoist (токен
//                             проверяется у Todoist, не хранится/не пишется)
// POST /owner/register      — один раз: старый ключ владельца + токен
//                             Todoist -> хэш user id владельца в KV
// POST /owner/new           — семейная ссылка для владельца по аккаунту
// POST /owner/stats         — статистика ссылок/использования (только владелец)
// POST /usage/event         — анонимные счётчики использования (без названий)
// GET /admin/new?key=...    — создать семейную ссылку (секрет ADMIN_KEY,
//                             запасной путь восстановления)
// GET /admin/check?key=...  — проверить ключ владельца, ничего не создаёт
// Всё остальное             — статика приложения (env.ASSETS)

const TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60; // resume/complete живут 7 дней
// Семейная ссылка живёт 30 дней: семье нужно время собраться и установить
// приложение всем, но вечная ссылка — лишний риск; Robert сгенерирует новую.
const FAMILY_TTL_SECONDS = 30 * 24 * 60 * 60;

function randomToken() {
  const bytes = new Uint8Array(16); // 128 бит -> 32 hex-символа
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}


function parseCookies(request) {
  const out = {};
  for (const part of (request.headers.get("cookie") || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function cookieHeader(name, value, maxAge) {
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; SameSite=Lax; Secure; HttpOnly`;
}
async function readJson(request) {
  try { return await request.json(); } catch { return {}; }
}

// Состояние инвайта в KV (JSON): {s:"new"|"started"|"bound", exp, project_hash?}
// Легаси: "new" строкой и {s:"started",resume} из версии .16; "used" — мёртв.
function parseInviteState(state) {
  if (!state || state === "used") return null;
  if (state === "new") return { s: "new", exp: Date.now() + FAMILY_TTL_SECONDS * 1000, legacy: true };
  try {
    const o = JSON.parse(state);
    if (o && (o.s === "new" || o.s === "started" || o.s === "bound")) {
      if (!o.exp) o.exp = Date.now() + FAMILY_TTL_SECONDS * 1000;
      if (o.exp <= Date.now()) return null;
      return o;
    }
  } catch {}
  return null;
}
function inviteTtl(state) {
  return Math.max(60, Math.floor((state.exp - Date.now()) / 1000));
}
// Keep the record 90 days past link expiry so owner stats can still
// show an expired link; parseInviteState still rejects it for entry.
async function saveInvite(env, token, state) {
  const retain = Math.max(60, Math.floor((state.exp + 90*24*60*60*1000 - Date.now()) / 1000));
  await env.INVITES.put(token, JSON.stringify(state), { expirationTtl: retain });
}
function parseInviteRaw(state) {
  if (!state || state === "used") return null;
  if (state === "new") return { s: "new", exp: Date.now() + FAMILY_TTL_SECONDS * 1000, legacy: true };
  try {
    const o = JSON.parse(state);
    if (o && (o.s === "new" || o.s === "started" || o.s === "bound")) {
      if (!o.exp) o.exp = Date.now() + FAMILY_TTL_SECONDS * 1000;
      return o;
    }
  } catch {}
  return null;
}
async function createInvite(env) {
  const token = randomToken();
  const now = Date.now();
  await saveInvite(env, token, { s: "new", exp: now + FAMILY_TTL_SECONDS * 1000,
    created: now, opens: 0, starts: 0, completedDevices: [], completedAnon: 0 });
  return token;
}
async function deviceHash(deviceId) {
  const data = new TextEncoder().encode("balabos-device:" + String(deviceId));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 24);
}
// Funnel bookkeeping on the invite record itself. Opens include
// messenger previews, so they are reported as link opens, never as
// people or installs. Installed = invite/complete succeeded.
async function recordInviteEvent(env, token, state, event, deviceId) {
  const now = Date.now();
  if (!state.created && !state.legacy) state.created = state.exp - FAMILY_TTL_SECONDS * 1000;
  if (event === "open") {
    state.opens = (state.opens || 0) + 1;
    if (!state.firstOpened) state.firstOpened = now;
    state.lastOpened = now;
  } else if (event === "start") {
    state.starts = (state.starts || 0) + 1;
    if (!state.firstStarted) state.firstStarted = now;
    state.lastStarted = now;
    if (state.s === "new") state.s = "started";
  } else if (event === "complete") {
    if (!state.boundAt) state.boundAt = now;
    state.lastCompleted = now;
    if (deviceId && validDeviceId(deviceId)) {
      const h = await deviceHash(deviceId);
      const list = Array.isArray(state.completedDevices) ? state.completedDevices : [];
      if (!list.includes(h) && list.length < 100) list.push(h);
      state.completedDevices = list;
    } else {
      state.completedAnon = (state.completedAnon || 0) + 1;
    }
  }
  await saveInvite(env, token, state);
  return state;
}
// Только хэш project_id, никогда сырой ID и никогда токены Todoist.
async function projectHash(projectId) {
  const data = new TextEncoder().encode("balabos-project:" + String(projectId));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/* ================= Owner by Todoist account =================
   Robert does not want to store/remember an owner key. Ownership is
   bound to his Todoist user id (only its SHA-256 hash is kept in KV).
   Proof is not the hash (a collaborator could learn the user id):
   the app sends its Todoist access token to this worker over HTTPS
   for the owner check / link creation, the worker asks Todoist who
   the token belongs to, hashes that id and compares. The token is
   used for that one Todoist call only — never stored, never logged,
   never returned. Registration of the owner hash happens once, from
   a device that still holds the old ADMIN_KEY; after that the key
   field disappears from the app and any device signed in to the
   owner's Todoist account can share. Wife/testers sign in with
   their own accounts and get no share button and no link. */
const OWNER_USER_HASH_KV_KEY = "owner:user_hash";
async function userHash(userId) {
  const data = new TextEncoder().encode("balabos-user:" + String(userId));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function validTodoistToken(v) {
  return typeof v === "string" && v.length >= 10 && v.length <= 512 && !/\s/.test(v);
}
// Ask Todoist who this token belongs to. Returns user id string or
// null. The /user response may echo account fields (even a token);
// only `id` is read, nothing is stored or logged.
async function todoistUserId(token) {
  let res;
  try {
    res = await fetch("https://api.todoist.com/api/v1/user", {
      headers: { "authorization": "Bearer " + token },
    });
  } catch { return null; }
  if (!res.ok) return null;
  let data = null;
  try { data = await res.json(); } catch { return null; }
  const id = data && (data.id !== undefined && data.id !== null ? String(data.id) : "");
  return id ? id : null;
}
async function ownerStatus(env, token) {
  const registeredHash = await env.INVITES.get(OWNER_USER_HASH_KV_KEY);
  const userId = await todoistUserId(token);
  if (!userId) return { valid: false, owner: false, registered: !!registeredHash, hash: "" };
  const hash = await userHash(userId);
  return {
    valid: true,
    owner: !!registeredHash && timingSafeEqual(hash, registeredHash),
    registered: !!registeredHash,
    hash,
  };
}
async function handleOwner(request, env, url) {
  const cors = pushCors(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST") {
    return Response.json({ ok: false, error: "method" }, { status: 405, headers: cors });
  }
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const body = await readJson(request);
  const token = body && body.todoist_token;
  if (!validTodoistToken(token)) {
    return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
  }
  if (url.pathname === "/owner/check") {
    if (await pushRateLimited(env, "ownercheck:" + ip, 30)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    const st = await ownerStatus(env, token);
    return Response.json(
      { ok: true, owner: st.owner, registered: st.registered },
      { headers: cors });
  }
  if (url.pathname === "/owner/register") {
    if (await pushRateLimited(env, "ownerreg:" + ip, 10)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    // One-time migration proof: the old owner key. Without it nobody
    // can claim ownership, even with a valid Todoist account.
    if (!env.ADMIN_KEY || !timingSafeEqual(String(body.key || ""), env.ADMIN_KEY)) {
      return new Response("Forbidden", { status: 403, headers: cors });
    }
    const st = await ownerStatus(env, token);
    if (!st.valid) {
      return Response.json({ ok: false, error: "todoist_rejected" }, { status: 401, headers: cors });
    }
    const existing = await env.INVITES.get(OWNER_USER_HASH_KV_KEY);
    if (existing && !timingSafeEqual(existing, st.hash)) {
      // Owner already registered to another account: refuse, so a
      // leaked key alone cannot silently rebind ownership.
      return Response.json({ ok: false, error: "owner_exists" }, { status: 409, headers: cors });
    }
    if (!existing) await env.INVITES.put(OWNER_USER_HASH_KV_KEY, st.hash);
    return Response.json({ ok: true, owner: true, registered: true }, { headers: cors });
  }
  if (url.pathname === "/owner/stats") {
    if (await pushRateLimited(env, "ownerstats:" + ip, 30)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    const st = await ownerStatus(env, token);
    if (!st.owner) return Response.json({ ok: false, error: "not_owner" }, { status: 403, headers: cors });
    return Response.json({ ok: true, links: await ownerStats(env) }, { headers: cors });
  }
  if (url.pathname === "/owner/stats/label") {
    if (await pushRateLimited(env, "ownerlabel:" + ip, 30)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    const st = await ownerStatus(env, token);
    if (!st.owner) return Response.json({ ok: false, error: "not_owner" }, { status: 403, headers: cors });
    const id = String(body.id || "");
    const label = String(body.label || "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 60);
    if (!/^[0-9a-f]{8}$/.test(id)) {
      return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
    }
    const matches = (await listAllKeys(env)).filter((n) => /^[0-9a-f]{32}$/.test(n) && n.startsWith(id));
    if (matches.length !== 1) {
      return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
    }
    const state = parseInviteRaw(await env.INVITES.get(matches[0]));
    if (!state) return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
    state.label = label;
    await saveInvite(env, matches[0], state);
    return Response.json({ ok: true }, { headers: cors });
  }
  if (url.pathname === "/owner/stats/delete" || url.pathname === "/owner/stats/delete-unused") {
    if (await pushRateLimited(env, "ownerdelete:" + ip, 30)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    const st = await ownerStatus(env, token);
    if (!st.owner) return Response.json({ ok: false, error: "not_owner" }, { status: 403, headers: cors });
    const isUnused = (state) => state && !state.project_hash && !state.boundAt &&
      !(Array.isArray(state.completedDevices) && state.completedDevices.length) && !state.completedAnon;
    if (url.pathname === "/owner/stats/delete-unused") {
      let deleted = 0;
      for (const name of await listAllKeys(env)) {
        if (!/^[0-9a-f]{32}$/.test(name)) continue;
        const state = parseInviteRaw(await env.INVITES.get(name));
        // Bulk cleanup only unlabeled unused links: a labeled link may
        // already have been sent to a family that has not installed yet.
        if (isUnused(state) && !String(state.label || "").trim()) {
          await env.INVITES.delete(name); deleted++;
        }
      }
      return Response.json({ ok: true, deleted }, { headers: cors });
    }
    const id = String(body.id || "");
    if (!/^[0-9a-f]{8}$/.test(id)) {
      return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
    }
    const matches = [...new Set(await listAllKeys(env))].filter((n) => /^[0-9a-f]{32}$/.test(n) && n.startsWith(id));
    if (matches.length !== 1) {
      return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
    }
    const state = parseInviteRaw(await env.INVITES.get(matches[0]));
    if (!isUnused(state)) {
      return Response.json({ ok: false, error: "in_use" }, { status: 409, headers: cors });
    }
    await env.INVITES.delete(matches[0]);
    return Response.json({ ok: true, deleted: 1 }, { headers: cors });
  }
  if (url.pathname === "/owner/new") {
    if (await pushRateLimited(env, "ownernew:" + ip, 10)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    const st = await ownerStatus(env, token);
    if (!st.owner) {
      return Response.json({ ok: false, error: "not_owner" }, { status: 403, headers: cors });
    }
    const inviteToken = await createInvite(env);
    return Response.json({ ok: true, link: `${url.origin}/i/${inviteToken}` }, { headers: cors });
  }
  return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
}



/* ================= Owner statistics / anonymous usage =================
   Robert wants to know whether a sent family link led to an install
   and whether the family actually uses Balabos. Opening a link is
   NOT an installation (messenger previews open links too) and an
   installation is NOT a payment. Installed here means the wizard
   finished and Todoist connected (/invite/complete succeeded).
   Usage events carry only project hash + anonymous device id +
   event type; never product names, list content, email, name or a
   Todoist token. Daily aggregates are kept 90 days. */
const USAGE_EVENTS = ["app_open", "voice_add", "manual_add", "item_added"];
function usageDayKey(ts) { return new Date(ts).toISOString().slice(0, 10); }
async function handleUsage(request, env, url) {
  const cors = pushCors(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST" || url.pathname !== "/usage/event") {
    return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
  }
  const body = await readJson(request);
  const projectHashValue = String(body.projectHash || "");
  const deviceId = String(body.deviceId || "");
  const event = String(body.event || "");
  if (!validProjectHash(projectHashValue) || !validDeviceId(deviceId) ||
      !USAGE_EVENTS.includes(event)) {
    return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
  }
  if (await pushRateLimited(env, "usage:" + deviceId, 300)) {
    return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
  }
  const now = Date.now();
  const key = "usage:" + projectHashValue + ":" + usageDayKey(now);
  let rec = null;
  try { rec = JSON.parse((await env.INVITES.get(key)) || "null"); } catch {}
  if (!rec || typeof rec !== "object") rec = { opens: 0, adds: 0, voiceAdds: 0, manualAdds: 0, devices: [], lastActivity: 0 };
  const dh = await deviceHash(deviceId);
  if (Array.isArray(rec.devices) && !rec.devices.includes(dh) && rec.devices.length < 100) rec.devices.push(dh);
  if (event === "app_open") rec.opens = (rec.opens || 0) + 1;
  else {
    rec.adds = (rec.adds || 0) + 1;
    if (event === "voice_add") rec.voiceAdds = (rec.voiceAdds || 0) + 1;
    if (event === "manual_add") rec.manualAdds = (rec.manualAdds || 0) + 1;
  }
  rec.lastActivity = now;
  await env.INVITES.put(key, JSON.stringify(rec), { expirationTtl: 90 * 24 * 60 * 60 });
  return Response.json({ ok: true }, { headers: cors });
}
async function listAllKeys(env, prefix) {
  const names = [];
  let cursor;
  do {
    const page = await env.INVITES.list(prefix ? { prefix, cursor } : { cursor });
    (page.keys || []).forEach((e) => names.push(e.name));
    cursor = page.list_complete ? null : page.cursor;
  } while (cursor && names.length < 5000);
  return names;
}
async function usageForProject(env, projectHashValue) {
  const out = { adds7: 0, adds30: 0, addsTotal: 0, voiceAdds30: 0, manualAdds30: 0,
    activeDays7: 0, activeDays30: 0, activeDevices30: 0, lastActivity: 0 };
  if (!projectHashValue) return out;
  const now = Date.now();
  const devices30 = new Set();
  const keys = await listAllKeys(env, "usage:" + projectHashValue + ":");
  for (const key of keys) {
    const day = key.slice(("usage:" + projectHashValue + ":").length);
    const ts = Date.parse(day + "T00:00:00Z");
    if (!ts) continue;
    let rec = null;
    try { rec = JSON.parse((await env.INVITES.get(key)) || "null"); } catch {}
    if (!rec) continue;
    const adds = rec.adds || 0;
    out.addsTotal += adds;
    if (rec.lastActivity > out.lastActivity) out.lastActivity = rec.lastActivity;
    const ageDays = (now - ts) / 86400000;
    if (ageDays < 30) {
      out.adds30 += adds;
      out.voiceAdds30 += rec.voiceAdds || 0;
      out.manualAdds30 += rec.manualAdds || 0;
      if ((rec.opens || 0) > 0 || adds > 0) out.activeDays30++;
      (rec.devices || []).forEach((d) => devices30.add(d));
    }
    if (ageDays < 7) {
      out.adds7 += adds;
      if ((rec.opens || 0) > 0 || adds > 0) out.activeDays7++;
    }
  }
  out.activeDevices30 = devices30.size;
  return out;
}
async function ownerStats(env) {
  const names = [...new Set(await listAllKeys(env))].filter((n) => /^[0-9a-f]{32}$/.test(n));
  const links = [];
  for (const token of names) {
    const state = parseInviteRaw(await env.INVITES.get(token));
    if (!state) continue;
    const created = state.created || 0; // legacy links: date unknown, never "just now"
    const expired = state.exp <= Date.now();
    const completed = (Array.isArray(state.completedDevices) ? state.completedDevices.length : 0) +
      (state.completedAnon || 0);
    let status = "new";
    if (state.project_hash) status = expired ? "bound_expired" : "bound";
    else if (expired) status = "expired";
    else if ((state.starts || 0) > 0) status = "started";
    else if ((state.opens || 0) > 0) status = "opened";
    let pushDevices = 0;
    if (state.project_hash) {
      pushDevices = (await listAllKeys(env, PUSH_SUB_PREFIX + state.project_hash + ":")).length;
    }
    const usage = await usageForProject(env, state.project_hash || "");
    links.push({
      id: token.slice(0, 8),
      label: String(state.label || "").slice(0, 60),
      status, created, expires: state.exp,
      opens: state.opens || 0, firstOpened: state.firstOpened || 0, lastOpened: state.lastOpened || 0,
      starts: state.starts || 0, firstStarted: state.firstStarted || 0,
      boundAt: state.boundAt || 0, lastCompleted: state.lastCompleted || 0,
      installedDevices: completed, pushDevices, unused: !state.project_hash && !state.boundAt && completed === 0,
      lastActivity: usage.lastActivity || state.lastCompleted || 0,
      adds7: usage.adds7, adds30: usage.adds30, addsTotal: usage.addsTotal,
      voiceAdds30: usage.voiceAdds30, manualAdds30: usage.manualAdds30,
      activeDays7: usage.activeDays7, activeDays30: usage.activeDays30,
      activeDevices30: usage.activeDevices30,
    });
  }
  links.sort((a, b) => (b.created || 0) - (a.created || 0) || (b.expires || 0) - (a.expires || 0));
  return links;
}

/* ================= Web Push (Balabos -> Balabos) =================
   Another family member adds an item from Balabos -> this worker pushes
   to the other subscribed devices of the same Todoist project, so the
   phone sounds even when Balabos is closed / locked. Subscriptions are
   bound only to SHA-256(project_id) + a random device id; push never
   carries a Todoist token. Additions made directly in Todoist
   while Balabos is closed do not push (no server-side Todoist access);
   the open app still catches them by polling.
   VAPID keypair is generated by the worker on first use and stored in
   KV (server-side only). Endpoints return only the public key; the
   private key never leaves the worker. If the stored key ever changes,
   clients re-subscribe on next open (they compare the public key). */
const PUSH_VAPID_KV_KEY = "push:vapid";
const PUSH_SUB_PREFIX = "push:sub:";
const PUSH_TEXT = {
  ru: { added: "Добавлено в список: ", changed: "Список изменился: " },
  en: { added: "Added to the list: ", changed: "The list changed: " },
  he: { added: "נוסף לרשימה: ", changed: "הרשימה השתנתה: " },
};
function b64urlEncode(bytes) {
  let bin = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  const s = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  const bin = atob(s + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function concatBytes(parts) {
  let len = 0;
  parts.forEach((p) => { len += p.length; });
  const out = new Uint8Array(len);
  let off = 0;
  parts.forEach((p) => { out.set(p, off); off += p.length; });
  return out;
}
async function getVapidKeys(env) {
  const stored = await env.INVITES.get(PUSH_VAPID_KV_KEY);
  if (stored) {
    try {
      const parsed = JSON.parse(stored);
      if (parsed && parsed.publicKey && parsed.privateJwk) return parsed;
    } catch {}
  }
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const record = { publicKey: b64urlEncode(publicRaw), privateJwk };
  await env.INVITES.put(PUSH_VAPID_KV_KEY, JSON.stringify(record));
  // Re-read: if a concurrent first use stored another key, prefer stored.
  const reread = await env.INVITES.get(PUSH_VAPID_KV_KEY);
  if (reread) {
    try {
      const parsed = JSON.parse(reread);
      if (parsed && parsed.publicKey && parsed.privateJwk) return parsed;
    } catch {}
  }
  return record;
}
async function vapidAuthorization(env, endpoint) {
  const keys = await getVapidKeys(env);
  const aud = new URL(endpoint).origin;
  const header = b64urlEncode(new TextEncoder().encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = b64urlEncode(new TextEncoder().encode(JSON.stringify({
    aud,
    exp: Math.floor(Date.now() / 1000) + 12 * 60 * 60,
    sub: "https://balabos.drg.co.il/",
  })));
  const unsigned = header + "." + payload;
  const privateKey = await crypto.subtle.importKey(
    "jwk", keys.privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const signature = new Uint8Array(await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode(unsigned)));
  return "vapid t=" + unsigned + "." + b64urlEncode(signature) + ", k=" + keys.publicKey;
}
async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, dataBytes));
}
async function hkdfExpand(prk, info, length) {
  const out = [];
  let prev = new Uint8Array(0), produced = 0, counter = 1;
  while (produced < length) {
    prev = await hmacSha256(prk, concatBytes([prev, info, new Uint8Array([counter])]));
    out.push(prev); produced += prev.length; counter++;
  }
  return concatBytes(out).slice(0, length);
}
// RFC 8291 (aes128gcm) payload encryption, no external dependencies.
async function encryptPushPayload(subscription, plaintext) {
  const uaPublic = b64urlDecode(subscription.keys.p256dh);
  const authSecret = b64urlDecode(subscription.keys.auth);
  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const uaKey = await crypto.subtle.importKey(
    "raw", uaPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "ECDH", public: uaKey }, ephemeral.privateKey, 256));
  const prkKey = await hmacSha256(authSecret, ecdhSecret);
  const keyInfo = concatBytes([
    new TextEncoder().encode("WebPush: info"), new Uint8Array([0]), uaPublic, asPublic]);
  const ikm = await hkdfExpand(prkKey, keyInfo, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmacSha256(salt, ikm);
  const cek = await hkdfExpand(prk,
    concatBytes([new TextEncoder().encode("Content-Encoding: aes128gcm"), new Uint8Array([0])]), 16);
  const nonce = await hkdfExpand(prk,
    concatBytes([new TextEncoder().encode("Content-Encoding: nonce"), new Uint8Array([0])]), 12);
  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const padded = concatBytes([new TextEncoder().encode(plaintext), new Uint8Array([2])]);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128 }, aesKey, padded));
  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096);
  return concatBytes([salt, rs, new Uint8Array([asPublic.length]), asPublic, ciphertext]);
}
async function sendWebPush(env, subscription, payloadText) {
  const body = await encryptPushPayload(subscription, payloadText);
  return fetch(subscription.endpoint, {
    method: "POST",
    headers: {
      "authorization": await vapidAuthorization(env, subscription.endpoint),
      "content-encoding": "aes128gcm",
      "content-type": "application/octet-stream",
      "ttl": "900", // shopping alert: stale after 15 min, do not sound late
      "urgency": "high",
    },
    body,
  });
}
function validProjectHash(v) { return /^[0-9a-f]{64}$/.test(String(v || "")); }
function validDeviceId(v) { return /^[A-Za-z0-9_-]{8,80}$/.test(String(v || "")); }
function validPushEndpoint(endpoint) {
  try {
    const u = new URL(String(endpoint || ""));
    if (u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    return host === "fcm.googleapis.com" ||
      host.endsWith(".push.services.mozilla.com") ||
      host === "web.push.apple.com" ||
      host.endsWith(".notify.windows.com");
  } catch { return false; }
}
function validSubscription(sub) {
  if (!sub || !validPushEndpoint(sub.endpoint) || !sub.keys) return false;
  try {
    return b64urlDecode(sub.keys.p256dh).length === 65 &&
      b64urlDecode(sub.keys.auth).length === 16;
  } catch { return false; }
}
async function pushRateLimited(env, bucket, limit) {
  const key = "push:rate:" + bucket + ":" + Math.floor(Date.now() / 60000);
  const current = parseInt((await env.INVITES.get(key)) || "0", 10) || 0;
  if (current >= limit) return true;
  await env.INVITES.put(key, String(current + 1), { expirationTtl: 180 });
  return false;
}
function pushCors(request) {
  const origin = request.headers.get("origin") || "";
  const allowed = origin === "https://balabos.drg.co.il" ||
    origin === "https://gorsoun.github.io" ||
    origin === "https://balabos.manage-drg.workers.dev";
  return {
    "access-control-allow-origin": allowed ? origin : "https://balabos.drg.co.il",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type, authorization",
    "cache-control": "no-store",
  };
}
async function handlePush(request, env, url) {
  const cors = pushCors(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (url.pathname === "/push/vapid-key" && request.method === "GET") {
    const keys = await getVapidKeys(env);
    return Response.json({ ok: true, publicKey: keys.publicKey }, { headers: cors });
  }
  if (request.method !== "POST") {
    return Response.json({ ok: false, error: "method" }, { status: 405, headers: cors });
  }
  const body = await readJson(request);
  const projectHashValue = String(body.projectHash || "");
  const deviceId = String(body.deviceId || "");
  if (!validProjectHash(projectHashValue) || !validDeviceId(deviceId)) {
    return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
  }
  const subKey = PUSH_SUB_PREFIX + projectHashValue + ":" + deviceId;
  if (url.pathname === "/push/subscribe") {
    if (!validSubscription(body.subscription)) {
      return Response.json({ ok: false, error: "bad_subscription" }, { status: 400, headers: cors });
    }
    if (await pushRateLimited(env, "sub:" + deviceId, 20)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    const lang = ["ru", "en", "he"].includes(body.lang) ? body.lang : "en";
    await env.INVITES.put(subKey, JSON.stringify({
      endpoint: body.subscription.endpoint,
      keys: { p256dh: body.subscription.keys.p256dh, auth: body.subscription.keys.auth },
      lang,
      updated: Date.now(),
    }));
    return Response.json({ ok: true }, { headers: cors });
  }
  if (url.pathname === "/push/unsubscribe") {
    // Key is projectHash:deviceId, so a device can only delete its
    // own subscription record. Rate-limited like subscribe.
    if (await pushRateLimited(env, "unsub:" + deviceId, 20)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    await env.INVITES.delete(subKey);
    return Response.json({ ok: true }, { headers: cors });
  }
  if (url.pathname === "/push/status") {
    // Diagnostic for Settings: how many devices of this list
    // receive push, and how many of them are OTHER devices.
    // Counts only, no endpoints or device ids leave the worker.
    if (await pushRateLimited(env, "status:" + deviceId, 30)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    const listed = await env.INVITES.list({ prefix: PUSH_SUB_PREFIX + projectHashValue + ":" });
    const keys = (listed.keys || []).map((entry) => entry.name);
    return Response.json({
      ok: true,
      total: keys.length,
      others: keys.filter((name) => name !== subKey).length,
      self: keys.includes(subKey),
    }, { headers: cors });
  }
  if (url.pathname === "/push/notify") {
    const kind = body.kind === "changed" ? "changed" : "added";
    const itemName = String(body.itemName || "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 120);
    if (!itemName) {
      return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
    }
    if (await pushRateLimited(env, "notify:" + projectHashValue, 30)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    const listed = await env.INVITES.list({ prefix: PUSH_SUB_PREFIX + projectHashValue + ":" });
    // One event id/timestamp per addition, shared by recipients: the
    // service worker uses it as a unique notification tag, so every
    // addition is a new, sounding notification on Android.
    const eventId = crypto.randomUUID();
    const timestamp = Date.now();
    let sent = 0, failed = 0, removed = 0;
    await Promise.all((listed.keys || []).map(async (entry) => {
      if (entry.name === subKey) return; // never push to the sender device
      let record = null;
      try { record = JSON.parse((await env.INVITES.get(entry.name)) || "null"); } catch {}
      if (!record || !validSubscription(record)) { failed++; return; }
      const text = PUSH_TEXT[record.lang] || PUSH_TEXT.en;
      const payload = JSON.stringify({
        title: "Balabos",
        body: text[kind] + itemName,
        url: "/",
        kind,
        itemName,
        eventId,
        timestamp,
      });
      try {
        const res = await sendWebPush(env, record, payload);
        if (res.status === 404 || res.status === 410) {
          await env.INVITES.delete(entry.name);
          removed++;
        } else if (res.ok || res.status === 201) sent++;
        else failed++;
      } catch { failed++; }
    }));
    return Response.json({ ok: true, sent, failed, removed }, { headers: cors });
  }
  return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
}


// Learned product categories («Овощи-фрукты» sublist): family answer
// for an unknown product, shared by project hash. No Todoist token,
// only normalized product name -> category enum.
const CATEGORY_VALUES = ["produce", "products", "home", "pharmacy"];
async function handleCategory(request, env, url) {
  const cors = pushCors(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST") {
    return Response.json({ ok: false, error: "method" }, { status: 405, headers: cors });
  }
  const body = await readJson(request);
  const projectHashValue = String(body.projectHash || "");
  const deviceId = String(body.deviceId || "");
  if (!validProjectHash(projectHashValue) || !validDeviceId(deviceId)) {
    return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
  }
  const key = "category:" + projectHashValue;
  if (url.pathname === "/category/get") {
    if (await pushRateLimited(env, "catget:" + deviceId, 60)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    let categories = {};
    try { categories = JSON.parse((await env.INVITES.get(key)) || "{}") || {}; } catch {}
    return Response.json({ ok: true, categories }, { headers: cors });
  }
  if (url.pathname === "/category/set") {
    const product = String(body.product || "").replace(/[\u0000-\u001f\u007f]/g, " ")
      .trim().toLowerCase().slice(0, 80);
    const category = String(body.category || "");
    if (!product || !CATEGORY_VALUES.includes(category)) {
      return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
    }
    if (await pushRateLimited(env, "catset:" + deviceId, 60)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    let categories = {};
    try { categories = JSON.parse((await env.INVITES.get(key)) || "{}") || {}; } catch {}
    if (Object.keys(categories).length >= 500 && !(product in categories)) {
      return Response.json({ ok: false, error: "full" }, { status: 400, headers: cors });
    }
    categories[product] = category;
    await env.INVITES.put(key, JSON.stringify(categories));
    return Response.json({ ok: true }, { headers: cors });
  }
  return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
}

// PNG-иконки с закруглёнными углами: бинарные файлы через GitHub
// snapshot не публикуются, поэтому worker отдаёт их из base64.
const ICON_PNG = {"/icon-192.png": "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", "/icon-512.png": "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAAB/lBMVEUDNqz5+/sDLqcJM5YGLJIFQMIEQboJJnICG2kEQMHX5vjJ2PAFPsEvSIeTp84XNHW1x+hyhrSnt9dQZphmeas5VI8kOXZFWZACGFqHmsbk7fktRHtSaaVZdKsDN7SpuuSFlruzxNsCLqp5lMabs9a70+4ZQpN7krlxi8YmPIQKI1vc8vzBzeqatugDQL4DN7U3WqQDN7ShrdEDNbIDN7UDN7QDOLVacpwDLqpkdJkDLqoCLqo8YasCLqmBjbhHXKMCLqoDLqoFP8AFQMGSorySq+MFQMEFQMECHYMFQMEcQXwDQL7EytcFQME7U3oEQMFhbaVBTosDQL0lRqRibJZ7otYDQL4EQL49YZpNVnZXescADlUCQL4vN1xegbd0gpumq7sADmMZMVwFP8ACQb0gL3JCSWoFP8AFPsAkK1BdYnxEbMFoe8BuluWCh5qcxO7S194GP8AEP8EGP8BegsF8oe6Ajca/0d4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADybww/AAAAgHRSTlP+//7//wD+///+///+//////////////////////8F////Bf//////////////BWb/kf9Jss0x/5L/M8//Z///TLIFzf//To3/Mv+V/67/av//Rf///2zS/////zb///////9Suv//MHD//////////5641v////8AAAAAAAAAAF5U+CEAAGS0SURBVHja7b2Hn9tGlqgLEegGBQgASYCZbJLdbHWSrGjJcpDtGYcZT447sznc3Zvfffn9+68yqhCrCgWQbbt2f2O71d0Ccb46dVKdY520vn7+zTfffvurn/70pw+L1ilc6N8eCcuyTk/TP2PfKX6NfXfuN+a/t2jBvwd+R8E30l96qrOKn8QqWuKHJt8JXtavvv32m29+3r50rHZFDwT/sHq1DkAVBIKUjwiA9DEACAyDn/zkJ/cHgJ//5ts60TcGgPvuGgBy8s3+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", "/icon-maskable-512.png": "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAAB/lBMVEUFQMIDNq35+/sDLqcJM5YGLJIEQboJJnICG2kFPsHX5/jI2PAXNHUuSIi1x+iTp85yhrRPZpint9dleatFWZAkOnYCGFk5VI+HmcXk7fpSaqUtRXpZdKuou+WzxNuFlrt6lce70++bs9YZQZLCzel7kromPIXc8vwKI1tzi8SYtemhrdI2WqRkdJtacpqBjblZfMSSorpGXaMCHYM8Y6bDy9uTrOImSqMdQXxAS4VTWXeCjsIADlU2UXtibqVnfsNcgLhXg8lkbowADmJ0gZl8o+SDiZylqLrQ1NwaM1spL1IgL3MrMVY5YJ9DSGhwleR0oN250N6+4foAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADizk5uAAAAgHRSTlP//////////////////////////////////////////////////////////////////////////////////////////////////////////////wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHR1vNEAAEpsSURBVHja7X2HmqNIlm5RgKDwRsihlNKbcr3d09Pjd/auv968/8Pc8AQ+IkCqROL011WVmUqBOH8cbz58mGmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaQL0CVDHj3hSefvFYlF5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"};
function iconPngResponse(b64){const bin=atob(b64);const bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);return new Response(bytes,{headers:{"content-type":"image/png","cache-control":"public, max-age=86400"}});}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (ICON_PNG[url.pathname]) return iconPngResponse(ICON_PNG[url.pathname]);

    // --- Web Push: подписки и оповещения о новых товарах ---
    if (url.pathname.startsWith("/push/")) return handlePush(request, env, url);
    if (url.pathname.startsWith("/owner/")) return handleOwner(request, env, url);
    if (url.pathname.startsWith("/category/")) return handleCategory(request, env, url);
    if (url.pathname.startsWith("/usage/")) return handleUsage(request, env, url);
    // Separate owner dashboard entry: not linked from the Balabos app.
    if (url.pathname === "/dashboard" || url.pathname === "/dashboard/") {
      const asset = await env.ASSETS.fetch(new Request(`${url.origin}/dashboard.html`));
      return new Response(await asset.text(), {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
      });
    }

    // --- Админка владельца (секрет ADMIN_KEY) ---
    // CORS нужен, чтобы кнопка «Поделиться» работала и с github.io-версии;
    // без верного ключа эндпоинты всё равно отвечают 403.
    if (url.pathname === "/admin/check" || url.pathname === "/admin/new") {
      const cors = { "access-control-allow-origin": "*", "cache-control": "no-store" };
      const key =
        url.searchParams.get("key") ||
        (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
      if (!env.ADMIN_KEY || !timingSafeEqual(key, env.ADMIN_KEY)) {
        return new Response("Forbidden", { status: 403, headers: cors });
      }
      if (url.pathname === "/admin/check") {
        return new Response("OK\n", {
          headers: { ...cors, "content-type": "text/plain; charset=utf-8" },
        });
      }
      const token = await createInvite(env);
      const link = `${url.origin}/i/${token}`;
      return new Response(link + "\n", {
        headers: { ...cors, "content-type": "text/plain; charset=utf-8" },
      });
    }

    // --- OAuth-метаданные под текущий домен ---
    // Тот же билд живёт на github.io и balabos.drg.co.il; client_id и
    // redirect_uri должны указывать на домен, с которого человек зашёл,
    // иначе Todoist вернёт его на чужой origin и PKCE не сойдётся.
    if (url.pathname === "/oauth-client.json") {
      return Response.json({
        client_id: `${url.origin}/oauth-client.json`,
        client_name: "Balabos — хозяин, ваш домашний AI-агент",
        redirect_uris: [`${url.origin}/`, `${url.origin}/dashboard`],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        scope: "data:read_write",
        token_endpoint_auth_method: "none",
      }, { headers: { "cache-control": "no-store" } });
    }


    // --- Мост Safari -> приложение по иконке (iPhone) ---
    if (url.pathname === "/resume/exchange" && request.method === "POST") {
      const resume = parseCookies(request).balabos_resume || "";
      const invite = resume ? await env.INVITES.get("resume:" + resume) : null;
      if (!invite) {
        return Response.json({ ok: false }, { status: 410, headers: { "cache-control": "no-store" } });
      }
      const state = parseInviteState(await env.INVITES.get(invite));
      if (!state) {
        await env.INVITES.delete("resume:" + resume);
        return Response.json({ ok: false }, { status: 410, headers: { "cache-control": "no-store" } });
      }
      // Resume одноразовый: повторный обмен не работает.
      await env.INVITES.delete("resume:" + resume);
      const complete = randomToken();
      await env.INVITES.put("complete:" + complete, invite, { expirationTtl: TOKEN_TTL_SECONDS });
      return Response.json({ ok: true, complete_token: complete, bound: state.s === "bound" }, {
        headers: {
          "cache-control": "no-store",
          "set-cookie": cookieHeader("balabos_complete", complete, TOKEN_TTL_SECONDS),
        },
      });
    }
    if (url.pathname === "/invite/complete" && request.method === "POST") {
      const body = await readJson(request);
      const complete = body.token || parseCookies(request).balabos_complete || "";
      const invite = complete ? await env.INVITES.get("complete:" + complete) : null;
      const state = invite ? parseInviteState(await env.INVITES.get(invite)) : null;
      if (!invite || !state) {
        return Response.json({ ok: false }, { status: 410, headers: { "cache-control": "no-store" } });
      }
      if (!body.project_id) {
        return Response.json({ ok: false, error: "project_required" },
          { status: 400, headers: { "cache-control": "no-store" } });
      }
      const hash = await projectHash(body.project_id);
      if (state.s !== "bound") {
        // Первый пользователь семьи: привязываем ссылку к его списку.
        // Ссылка НЕ сгорает — по ней войдут остальные члены семьи.
        state.s = "bound"; state.project_hash = hash;
        await recordInviteEvent(env, invite, state, "complete", body.deviceId);
        await env.INVITES.delete("complete:" + complete);
        return Response.json({ ok: true, bound: true, first: true }, {
          headers: {
            "cache-control": "no-store",
            "set-cookie": cookieHeader("balabos_complete", "", 0),
          },
        });
      }
      // Следующий член семьи: тот же список — проходим, другой — отказ.
      if (!timingSafeEqual(hash, state.project_hash || "")) {
        await env.INVITES.delete("complete:" + complete);
        return Response.json({ ok: false, error: "project_mismatch" }, {
          status: 403,
          headers: {
            "cache-control": "no-store",
            "set-cookie": cookieHeader("balabos_complete", "", 0),
          },
        });
      }
      await recordInviteEvent(env, invite, state, "complete", body.deviceId);
      await env.INVITES.delete("complete:" + complete);
      return Response.json({ ok: true, bound: true, first: false }, {
        headers: {
          "cache-control": "no-store",
          "set-cookie": cookieHeader("balabos_complete", "", 0),
        },
      });
    }

    // --- Семейная ссылка ---
    const match = url.pathname.match(/^\/i\/([0-9a-f]{32})$/);
    if (match) {
      const token = match[1];
      const state = parseInviteState(await env.INVITES.get(token));
      if (!state) {
        // Нет такого токена или срок вышел — нейтральный экран.
        return Response.redirect(`${url.origin}/`, 302);
      }
      if (request.method === "POST") {
        // НЕ сжигаем сразу: на iPhone мастер продолжится в приложении по
        // иконке, куда localStorage из Safari не переносится. Ставим
        // first-party cookie с одноразовым resume-токеном (iOS 17.2+
        // копирует cookies при создании иконки); инвайт сгорит при
        // завершении подключения Todoist через /invite/complete, где
        // первый привяжет ссылку к списку, а остальные сверятся с ним.
        // Каждый член семьи получает свой resume: нажатия не инвалидируют
        // друг друга, семья может устанавливаться параллельно.
        const resume = randomToken();
        await env.INVITES.put("resume:" + resume, token,
          { expirationTtl: Math.min(TOKEN_TTL_SECONDS, inviteTtl(state)) });
        await recordInviteEvent(env, token, state, "start");
        return new Response(null, {
          status: 302,
          headers: {
            location: `${url.origin}/?setup=1&started=1`,
            "set-cookie": cookieHeader("balabos_resume", resume, TOKEN_TTL_SECONDS),
            "cache-control": "no-store",
          },
        });
      }
      // GET: короткая Share-страница — то же приложение с инжектом токена:
      // иконка, карточки, «Установить» и «Подробнее» на языке браузера.
      // Просмотр и превью мессенджеров ссылку НЕ сжигают: resume-cookie
      // ставится только по POST от кнопки «Установить» в приложении.
      await recordInviteEvent(env, token, state, "open");
      const asset = await env.ASSETS.fetch(new Request(`${url.origin}/index.html`));
      const page = await asset.text();
      const html = page.replace("<head>",
        `<head><base href="/" /><meta name="robots" content="noindex" />` +
        `<script>window.__BALABOS_INVITE_TOKEN__="${token}";</script>`);
      return new Response(html, {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
      });
    }

    // --- Статика приложения ---
    return env.ASSETS.fetch(request);
  },
};
