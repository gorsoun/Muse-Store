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
// POST /family/link         — член семьи по своему Todoist получает ту же
//                             привязанную семейную ссылку и её срок
// POST /invite/state        — привязана ли уже ссылка (complete-токен)
// POST /owner/stats         — статистика ссылок/использования (только владелец)
// POST /usage/event         — анонимные счётчики использования (без названий)
// POST /online/request      — фоновый запрос Muse заполнить корзину магазина
// POST /online/status       — статус запроса по id + хэшу проекта
// POST /online/claim        — Muse (владелец) забирает старейший запрос
// POST /online/complete     — Muse (владелец) закрывает запрос с результатом
// POST /online/list         — Muse: список pending/claimed запросов
// Claim/list/complete также принимают подпись Ed25519 Muse
// (X-Balabos-Timestamp + X-Balabos-Signature), без ADMIN_KEY и токена Todoist.
// GET /admin/new?key=...    — создать семейную ссылку (секрет ADMIN_KEY,
//                             запасной путь восстановления)
// GET /admin/check?key=...  — проверить ключ владельца, ничего не создаёт
// Всё остальное             — статика приложения (env.ASSETS)

const TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60; // resume/complete живут 7 дней
// Семейная ссылка живёт 30 дней: семье нужно время собраться и установить
// приложение всем, но вечная ссылка — лишний риск; Robert сгенерирует новую.
const FAMILY_TTL_SECONDS = 30 * 24 * 60 * 60;


// Share-preview language (.89): the link carries the sender's UI
// language (?lang=ru|en|he) so the messenger preview card, the share
// message and the Share page never mix languages. Without ?lang=,
// fall back to Accept-Language, then English.
const SHARE_META = {
  ru: { title: "Balabos — хозяин, ваш домашний AI-агент",
        desc: "Список покупок с управлением в том числе голосом, помощь с рецептами и хозяйством." },
  en: { title: "Balabos — the boss of the house, your home AI agent",
        desc: "A shopping list with control including by voice, help with recipes and household." },
  he: { title: "Balabos — בעל הבית, סוכן ה-AI הביתי שלכם",
        desc: "רשימת קניות עם ניהול גם בקול, עזרה במתכונים ובמשק הבית." },
};
function pickShareLang(url, request) {
  const q = url.searchParams.get("lang");
  if (q && SHARE_META[q]) return q;
  const accept = (request.headers.get("accept-language") || "").toLowerCase();
  for (const part of accept.split(",")) {
    const code = part.trim().slice(0, 2);
    if (SHARE_META[code]) return code;
  }
  return "en";
}
function localizeShareHtml(page, lang) {
  const meta = SHARE_META[lang] || SHARE_META.en;
  return page
    .replace(/<html lang="[^"]*">/, `<html lang="${lang}">`)
    .replace(/<title>[^<]*<\/title>/, `<title>${meta.title}</title>`)
    .replace(/<meta property="og:title" content="[^"]*" \/>/,
             `<meta property="og:title" content="${meta.title}" />`)
    .replace(/<meta property="og:description" content="[^"]*" \/>/,
             `<meta property="og:description" content="${meta.desc}" />`);
}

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
      const raw = Array.isArray(state.completedDevices) ? state.completedDevices : [];
      // Per-device install date. Legacy entries are bare hashes with
      // no date; keep them dateless rather than fabricating one.
      const list = raw.map((e) => (typeof e === "string" ? { h: e, at: 0 } : e))
        .filter((e) => e && typeof e.h === "string");
      const existing = list.find((e) => e.h === h);
      if (!existing && list.length < 100) list.push({ h, at: now });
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




/* ================= Family link for any member (.91) =================
   Every connected family member may invite into the SAME family.
   The app cannot resend the family link if it only lives in an old
   messenger message, so the worker returns the existing bound link
   to a caller who proves, with their own Todoist token, access to
   the project that link is bound to. The token is used for the
   Todoist calls only: never stored, never logged, never returned.
   Creating a link for a NEW family stays owner-only (/owner/new). */
async function todoistProjects(token) {
  const projects = [];
  let cursor = "";
  for (let page = 0; page < 10; page++) {
    const url = "https://api.todoist.com/api/v1/projects" +
      (cursor ? "?cursor=" + encodeURIComponent(cursor) : "");
    let res;
    try {
      res = await fetch(url, { headers: { "authorization": "Bearer " + token } });
    } catch { return null; }
    if (!res.ok) return null;
    let data = null;
    try { data = await res.json(); } catch { return null; }
    const list = Array.isArray(data) ? data : (data && data.results);
    if (!Array.isArray(list)) return null;
    for (const pr of list) {
      if (pr && pr.id !== undefined && pr.id !== null) projects.push(String(pr.id));
    }
    cursor = (!Array.isArray(data) && data && data.next_cursor) ? String(data.next_cursor) : "";
    if (!cursor) break;
  }
  return projects;
}
async function handleFamilyLink(request, env, url) {
  const cors = pushCors(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST") {
    return Response.json({ ok: false, error: "method" }, { status: 405, headers: cors });
  }
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  if (await pushRateLimited(env, "familylink:" + ip, 20)) {
    return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
  }
  const body = await readJson(request);
  const token = body && body.todoist_token;
  if (!validTodoistToken(token)) {
    return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
  }
  const userId = await todoistUserId(token);
  if (!userId) {
    return Response.json({ ok: false, error: "todoist_rejected" }, { status: 401, headers: cors });
  }
  const projectIds = await todoistProjects(token);
  if (!projectIds) {
    return Response.json({ ok: false, error: "todoist_rejected" }, { status: 401, headers: cors });
  }
  const hashToProject = new Map();
  for (const id of projectIds) hashToProject.set(await projectHash(id), id);
  const names = [...new Set(await listAllKeys(env))].filter((n) => /^[0-9a-f]{32}$/.test(n));
  let best = null;
  for (const name of names) {
    const state = parseInviteRaw(await env.INVITES.get(name));
    if (!state || state.s !== "bound" || !state.project_hash) continue;
    const projectId = hashToProject.get(state.project_hash);
    if (!projectId) continue;
    // Prefer a live link; among live (or among expired) the latest expiry.
    const live = state.exp > Date.now();
    if (!best || (live && !best.live) || (live === best.live && state.exp > best.exp)) {
      best = { token: name, exp: state.exp, live, projectId };
    }
  }
  if (!best) {
    return Response.json({ ok: true, link: null, expires: 0, expired: false, project_id: null },
      { headers: cors });
  }
  return Response.json({
    ok: true,
    link: best.live ? `${url.origin}/i/${best.token}` : null,
    expires: best.exp,
    expired: !best.live,
    project_id: best.projectId,
  }, { headers: cors });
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

/* ================= Online order background queue =================
   Balabos sends the fill-cart request in the background instead of
   making the user send a WhatsApp message. No credentials and no
   Todoist token in the request: only project hash, store and items.
   Creation is accepted only for a project hash bound to a family
   invite, so random hashes cannot spam Muse's queue. Claim and
   complete require owner proof (Todoist token verified like the
   dashboard, never stored) or the ADMIN_KEY recovery secret. */
const ONLINE_REQ_PREFIX = "online:req:";
const ONLINE_TTL = 7 * 24 * 60 * 60;
function cleanText(v, max) {
  return String(v || "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max);
}
async function knownProjectHash(env, hash) {
  for (const name of await listAllKeys(env)) {
    if (!/^[0-9a-f]{32}$/.test(name)) continue;
    const state = parseInviteRaw(await env.INVITES.get(name));
    if (state && state.project_hash && timingSafeEqual(state.project_hash, hash)) return true;
  }
  return false;
}
// Public half of Muse's local Ed25519 queue key. The private key
// lives only in ~/workspace/pokupki-app/online-queue-key.json on
// Muse's machine (chmod 600) and is never published. Signed claim
// lets background Muse pick up requests without ADMIN_KEY (which
// Muse does not know) and without a Todoist token.
const ONLINE_QUEUE_PUBLIC_KEY_SPKI_B64 = "MCowBQYDK2VwAyEAQBbI/U+6CxlQicjb1lFo6dx0gzJ7XfqI2CWUXuAMW9w=";
function b64ToBytes(b64) {
  const bin = atob(String(b64 || ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function onlineSignedOk(request, rawBody) {
  const ts = String(request.headers.get("x-balabos-timestamp") || "");
  const sig = String(request.headers.get("x-balabos-signature") || "");
  if (!/^\d{10,16}$/.test(ts) || !sig) return false;
  const tsNum = Number(ts);
  const tsMs = ts.length <= 10 ? tsNum * 1000 : tsNum;
  if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > 5 * 60 * 1000) return false;
  try {
    const key = await crypto.subtle.importKey(
      "spki", b64ToBytes(ONLINE_QUEUE_PUBLIC_KEY_SPKI_B64),
      { name: "Ed25519" }, false, ["verify"]);
    const data = new TextEncoder().encode(ts + "." + rawBody);
    return await crypto.subtle.verify(
      { name: "Ed25519" }, key, b64ToBytes(sig), data);
  } catch { return false; }
}
async function onlineOwnerOk(request, env, body, rawBody) {
  if (await onlineSignedOk(request, rawBody || "")) return true;
  const key = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (env.ADMIN_KEY && key && timingSafeEqual(key, env.ADMIN_KEY)) return true;
  if (body && validTodoistToken(body.todoist_token)) {
    const st = await ownerStatus(env, body.todoist_token);
    return st.owner;
  }
  return false;
}
async function handleOnline(request, env, url) {
  const cors = pushCors(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST") return Response.json({ ok: false, error: "method" }, { status: 405, headers: cors });
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const rawBody = await request.text();
  let body = {};
  try { body = JSON.parse(rawBody || "{}"); } catch { body = {}; }
  if (url.pathname === "/online/request") {
    const projectHashValue = String(body.projectHash || "");
    const deviceId = String(body.deviceId || "");
    const storeName = cleanText(body.store && body.store.name, 80);
    let storeUrl = "";
    try { const u = new URL(String(body.store && body.store.url || "")); if (u.protocol === "https:") storeUrl = u.origin; } catch {}
    const items = Array.isArray(body.items) ? body.items.slice(0, 100).map((x) => ({
      id: cleanText(x && x.id, 40), name: cleanText(x && x.name, 120), qtyText: cleanText(x && x.qtyText, 60),
    })).filter((x) => x.name) : [];
    if (!validProjectHash(projectHashValue) || !validDeviceId(deviceId) || !storeName || !storeUrl || !items.length) {
      return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
    }
    if (await pushRateLimited(env, "online:" + deviceId + ":" + ip, 10)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    if (!(await knownProjectHash(env, projectHashValue))) {
      return Response.json({ ok: false, error: "unknown_project" }, { status: 403, headers: cors });
    }
    const id = randomToken();
    const rec = { id, status: "pending", created: Date.now(), projectHash: projectHashValue,
      deviceHash: await deviceHash(deviceId), store: { name: storeName, url: storeUrl },
      items, lang: cleanText(body.lang, 5) };
    await env.INVITES.put(ONLINE_REQ_PREFIX + id, JSON.stringify(rec), { expirationTtl: ONLINE_TTL });
    return Response.json({ ok: true, requestId: id, status: "pending" }, { headers: cors });
  }
  if (url.pathname === "/online/status") {
    const id = String(body.requestId || ""), hash = String(body.projectHash || "");
    if (!/^[0-9a-f]{32}$/.test(id) || !validProjectHash(hash)) {
      return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
    }
    let rec = null;
    try { rec = JSON.parse((await env.INVITES.get(ONLINE_REQ_PREFIX + id)) || "null"); } catch {}
    if (!rec || !timingSafeEqual(rec.projectHash || "", hash)) {
      return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
    }
    return Response.json({ ok: true, requestId: id, status: rec.status, created: rec.created,
      claimedAt: rec.claimedAt || null, completedAt: rec.completedAt || null, result: rec.result || null },
      { headers: cors });
  }
  if (url.pathname === "/online/claim" || url.pathname === "/online/list" || url.pathname === "/online/complete") {
    if (await pushRateLimited(env, "onlineowner:" + ip, 60)) {
      return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
    }
    if (!(await onlineOwnerOk(request, env, body, rawBody))) {
      return Response.json({ ok: false, error: "not_owner" }, { status: 403, headers: cors });
    }
    if (url.pathname === "/online/complete") {
      const id = String(body.requestId || "");
      if (!/^[0-9a-f]{32}$/.test(id)) return Response.json({ ok: false, error: "bad_request" }, { status: 400, headers: cors });
      let rec = null;
      try { rec = JSON.parse((await env.INVITES.get(ONLINE_REQ_PREFIX + id)) || "null"); } catch {}
      if (!rec) return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
      rec.status = body.status === "failed" ? "failed" : "done";
      rec.completedAt = Date.now();
      const r = body.result && typeof body.result === "object" ? body.result : {};
      rec.result = {
        added: Array.isArray(r.added) ? r.added.slice(0, 100).map((x) => cleanText(x, 120)) : [],
        missing: Array.isArray(r.missing) ? r.missing.slice(0, 100).map((x) => ({
          name: cleanText(x && x.name, 120), reason: cleanText(x && x.reason, 200) })) : [],
        note: cleanText(r.note, 500),
      };
      await env.INVITES.put(ONLINE_REQ_PREFIX + id, JSON.stringify(rec), { expirationTtl: ONLINE_TTL });
      return Response.json({ ok: true, requestId: id, status: rec.status }, { headers: cors });
    }
    const recs = [];
    for (const name of await listAllKeys(env, ONLINE_REQ_PREFIX)) {
      let rec = null;
      try { rec = JSON.parse((await env.INVITES.get(name)) || "null"); } catch {}
      if (rec && (rec.status === "pending" || rec.status === "claimed")) recs.push(rec);
    }
    recs.sort((a, b) => a.created - b.created);
    if (url.pathname === "/online/list") {
      return Response.json({ ok: true, requests: recs }, { headers: cors });
    }
    const next = recs.find((r) => r.status === "pending") || recs[0] || null;
    if (!next) return Response.json({ ok: true, request: null }, { headers: cors });
    if (next.status === "pending") {
      next.status = "claimed"; next.claimedAt = Date.now();
      await env.INVITES.put(ONLINE_REQ_PREFIX + next.id, JSON.stringify(next), { expirationTtl: ONLINE_TTL });
    }
    return Response.json({ ok: true, request: next }, { headers: cors });
  }
  return Response.json({ ok: false, error: "not_found" }, { status: 404, headers: cors });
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
    activeDays7: 0, activeDays30: 0, activeDevices30: 0, lastActivity: 0, firstActivity: 0 };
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
    if (rec.lastActivity && (!out.firstActivity || rec.lastActivity < out.firstActivity)) out.firstActivity = rec.lastActivity;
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
    const deviceDates = (Array.isArray(state.completedDevices) ? state.completedDevices : [])
      .map((e) => (e && typeof e === "object" ? Number(e.at) || 0 : 0)).filter(Boolean);
    const installedAt = state.boundAt || (deviceDates.length ? Math.min(...deviceDates) : 0);
    links.push({
      id: token.slice(0, 8),
      label: String(state.label || "").slice(0, 60),
      status, created, expires: state.exp,
      opens: state.opens || 0, firstOpened: state.firstOpened || 0, lastOpened: state.lastOpened || 0,
      starts: state.starts || 0, firstStarted: state.firstStarted || 0,
      boundAt: state.boundAt || 0, installedAt, lastCompleted: state.lastCompleted || 0,
      firstActivity: usage.firstActivity || 0,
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
    "access-control-allow-headers": "content-type, authorization, x-balabos-timestamp, x-balabos-signature",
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
function validCategoryValue(v) {
  return CATEGORY_VALUES.includes(v) ||
    (/^section:[^\u0000-\u001f\u007f]{1,60}$/.test(v));
}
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
    if (!product || !validCategoryValue(category)) {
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


// Online order catalog matching for Carrefour Israel. The storefront
// has no public search API and sits behind anti-bot protection, so we
// use the official price-transparency feed (prices.carrefour.co.il),
// online hub store 471. Only search terms are sent; no account data.
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function xmlField(block, tag) {
  const m = block.match(new RegExp("<" + tag + ">([\\s\\S]*?)</" + tag + ">"));
  if (!m) return "";
  return m[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").trim();
}
async function carrefourCatalog(env) {
  const cacheKey = "store:carrefour:catalog-url-v2";
  let fileUrl = await env.INVITES.get(cacheKey);
  if (!fileUrl) {
    const indexRes = await fetch("https://prices.carrefour.co.il/", {
      headers: { "user-agent": "Mozilla/5.0 (compatible; Balabos/1.0; +https://balabos.drg.co.il)" },
      signal: AbortSignal.timeout(12000),
    });
    if (!indexRes.ok) return null;
    const html = await indexRes.text();
    // Portal inlines a JS files array plus a yyyyMMdd path; filenames are
    // PriceFull<chain>-<subchain>-<store>-<date>-<time>.gz (5-segment) or
    // PriceFull<chain>-<store>-<datetime>.gz. Download: /<path>/<filename>.
    const pathM = html.match(/path\s*[:=]\s*["'](\d{8})["']/);
    const names = [...html.matchAll(/PriceFull[\w.-]*\.gz/g)].map((m) => m[0]);
    const hrefs = [...html.matchAll(/href="([^"]*Price(?:Full)?[^"]*\.gz)"/g)].map((m) => m[1]);
    let candidates = names.map((n) => (pathM ? pathM[1] + "/" + n : n)).concat(hrefs);
    if (!candidates.length) return null;
    const score = (u) => (/471/.test(u) ? 3 : 0) + (/-010-/.test(u) ? 2 : 0) + (/PriceFull/.test(u) ? 1 : 0);
    candidates.sort((a, b) => score(a) - score(b) || (a < b ? -1 : 1));
    fileUrl = new URL(candidates[candidates.length - 1], "https://prices.carrefour.co.il/").href;
    await env.INVITES.put(cacheKey, fileUrl, { expirationTtl: 6 * 60 * 60 });
  }
  const res = await fetch(fileUrl, {
    headers: { "user-agent": "Mozilla/5.0 (compatible; Balabos/1.0; +https://balabos.drg.co.il)" },
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok || !res.body) return null;
  let stream = res.body;
  if (/\.gz($|\?)/.test(fileUrl) && typeof DecompressionStream !== "undefined") {
    stream = stream.pipeThrough(new DecompressionStream("gzip"));
  }
  const xml = await new Response(stream).text();
  const items = [];
  for (const m of xml.matchAll(/<Item>([\s\S]*?)<\/Item>/g)) {
    const name = xmlField(m[1], "ItemName");
    if (!name) continue;
    items.push({ name, price: xmlField(m[1], "ItemPrice"), code: xmlField(m[1], "ItemCode") });
    if (items.length >= 60000) break;
  }
  return items.length ? items : null;
}
async function handleStoreSearch(request, env, url) {
  const cors = pushCors(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST" || url.pathname !== "/store/search") {
    return Response.json({ ok: false, error: "method" }, { status: 405, headers: cors });
  }
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  if (await pushRateLimited(env, "store:" + ip, 20)) {
    return Response.json({ ok: false, error: "rate_limited" }, { status: 429, headers: cors });
  }
  const body = await readJson(request);
  const queries = Array.isArray(body.queries)
    ? body.queries.slice(0, 40).map((q) => String(q || "").trim().slice(0, 60)) : [];
  if (body.store !== "carrefour" || !queries.length || queries.some((q) => !q)) {
    return Response.json({ ok: true, available: false, results: [] }, { headers: cors });
  }
  const cacheKey = "store:carrefour:q:" + (await sha256Hex(queries.join("\n")));
  const cached = await env.INVITES.get(cacheKey);
  if (cached) {
    try { return Response.json(JSON.parse(cached), { headers: cors }); } catch {}
  }
  let catalog = null;
  try { catalog = await carrefourCatalog(env); } catch { catalog = null; }
  if (!catalog) {
    const unavailable = { ok: true, available: false, results: [] };
    await env.INVITES.put(cacheKey, JSON.stringify(unavailable), { expirationTtl: 600 });
    return Response.json(unavailable, { headers: cors });
  }
  const results = queries.map((query) => {
    const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
    let best = null, bestScore = 0;
    for (const item of catalog) {
      const name = item.name.toLowerCase();
      let score = 0;
      if (name.includes(query.toLowerCase())) score += 10;
      for (const token of tokens) if (name.includes(token)) score += 3;
      if (score < 3) continue;
      score -= Math.min(2, item.name.length / 60);
      if (score > bestScore) { bestScore = score; best = item; }
    }
    if (!best) return { query, found: false };
    return {
      query, found: true, product: best.name, price: best.price || "",
      url: "https://www.carrefour.co.il/search?q=" + encodeURIComponent(query),
    };
  });
  const payload = { ok: true, available: true, results };
  await env.INVITES.put(cacheKey, JSON.stringify(payload), { expirationTtl: 6 * 60 * 60 });
  return Response.json(payload, { headers: cors });
}

// PNG-иконки с закруглёнными углами: бинарные файлы через GitHub
// snapshot не публикуются, поэтому worker отдаёт их из base64.
const ICON_PNG = {"/dashboard-icon-192.png": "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", "/dashboard-icon-512.png": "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", "/icon-192.png": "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", "/icon-512.png": "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAAB/lBMVEUDNqz5+/sDLqcJM5YGLJIFQMIEQboJJnICG2kEQMHX5vjJ2PAFPsEvSIeTp84XNHW1x+hyhrSnt9dQZphmeas5VI8kOXZFWZACGFqHmsbk7fktRHtSaaVZdKsDN7SpuuSFlruzxNsCLqp5lMabs9a70+4ZQpN7krlxi8YmPIQKI1vc8vzBzeqatugDQL4DN7U3WqQDN7ShrdEDNbIDN7UDN7QDOLVacpwDLqpkdJkDLqoCLqo8YasCLqmBjbhHXKMCLqoDLqoFP8AFQMGSorySq+MFQMEFQMECHYMFQMEcQXwDQL7EytcFQME7U3oEQMFhbaVBTosDQL0lRqRibJZ7otYDQL4EQL49YZpNVnZXescADlUCQL4vN1xegbd0gpumq7sADmMZMVwFP8ACQb0gL3JCSWoFP8AFPsAkK1BdYnxEbMFoe8BuluWCh5qcxO7S194GP8AEP8EGP8BegsF8oe6Ajca/0d4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADybww/AAAAgHRSTlP+//7//wD+///+///+//////////////////////8F////Bf//////////////BWb/kf9Jss0x/5L/M8//Z///TLIFzf//To3/Mv+V/67/av//Rf///2zS/////zb///////9Suv//MHD//////////5641v////8AAAAAAAAAAF5U+CEAAGS0SURBVHja7b2Hn9tGlqgLEegGBQgASYCZbJLdbHWSrGjJcpDtGYcZT447sznc3Zvfffn9+68yqhCrCgWQbbt2f2O71d0Ccb46dVKdY520vn7+zTfffvurn/70pw+L1ilc6N8eCcuyTk/TP2PfKX6NfXfuN+a/t2jBvwd+R8E30l96qrOKn8QqWuKHJt8JXtavvv32m29+3r50rHZFDwT/sHq1DkAVBIKUjwiA9DEACAyDn/zkJ/cHgJ//5ts60TcGgPvuGgBy8s3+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", "/icon-maskable-512.png": "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAAB/lBMVEUFQMIDNq35+/sDLqcJM5YGLJIEQboJJnICG2kFPsHX5/jI2PAXNHUuSIi1x+iTp85yhrRPZpint9dleatFWZAkOnYCGFk5VI+HmcXk7fpSaqUtRXpZdKuou+WzxNuFlrt6lce70++bs9YZQZLCzel7kromPIXc8vwKI1tzi8SYtemhrdI2WqRkdJtacpqBjblZfMSSorpGXaMCHYM8Y6bDy9uTrOImSqMdQXxAS4VTWXeCjsIADlU2UXtibqVnfsNcgLhXg8lkbowADmJ0gZl8o+SDiZylqLrQ1NwaM1spL1IgL3MrMVY5YJ9DSGhwleR0oN250N6+4foAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADizk5uAAAAgHRSTlP//////////////////////////////////////////////////////////////////////////////////////////////////////////////wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHR1vNEAAEpsSURBVHja7X2HmqNIlm5RgKDwRsihlNKbcr3d09Pjd/auv968/8Pc8AQ+IkCqROL011WVmUqBOH8cbz58mGmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaaaZZppppplmmmmmmWaaaQL0CVDHj3hSefvFYlF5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"};
function iconPngResponse(b64){const bin=atob(b64);const bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);return new Response(bytes,{headers:{"content-type":"image/png","cache-control":"public, max-age=86400"}});}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (ICON_PNG[url.pathname]) return iconPngResponse(ICON_PNG[url.pathname]);

    // --- Web Push: подписки и оповещения о новых товарах ---
    if (url.pathname.startsWith("/push/")) return handlePush(request, env, url);
    if (url.pathname.startsWith("/owner/")) return handleOwner(request, env, url);
    if (url.pathname === "/family/link") return handleFamilyLink(request, env, url);
    if (url.pathname.startsWith("/category/")) return handleCategory(request, env, url);
    if (url.pathname.startsWith("/store/")) return handleStoreSearch(request, env, url);
    if (url.pathname.startsWith("/usage/")) return handleUsage(request, env, url);
    if (url.pathname.startsWith("/online/")) return handleOnline(request, env, url);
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
    const oauthNames = {
      "/oauth-client.json": "Balabos — the boss of the house, your home AI agent",
      "/oauth-client-en.json": "Balabos — the boss of the house, your home AI agent",
      "/oauth-client-ru.json": "Balabos — хозяин, ваш домашний AI-агент",
      "/oauth-client-he.json": "Balabos — בעל הבית, סוכן ה-AI הביתי שלכם",
    };
    if (oauthNames[url.pathname]) {
      return Response.json({
        client_id: `${url.origin}${url.pathname}`,
        client_name: oauthNames[url.pathname],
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
    if (url.pathname === "/invite/state" && request.method === "POST") {
      const body = await readJson(request);
      const complete = body.token || parseCookies(request).balabos_complete || "";
      const invite = complete ? await env.INVITES.get("complete:" + complete) : null;
      const state = invite ? parseInviteState(await env.INVITES.get(invite)) : null;
      if (!invite || !state) {
        return Response.json({ ok: false }, { status: 410, headers: { "cache-control": "no-store" } });
      }
      return Response.json({ ok: true, bound: state.s === "bound", expires: state.exp },
        { headers: { "cache-control": "no-store" } });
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
      const ip = request.headers.get("cf-connecting-ip") || "unknown";
      if (await pushRateLimited(env, "invitecomplete:" + ip, 30)) {
        return Response.json({ ok: false, error: "rate_limited" },
          { status: 429, headers: { "cache-control": "no-store" } });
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
      // Отказ НЕ сжигает complete-токен (.91): человек примет приглашение
      // Todoist и нажмёт «Повторить» по той же ссылке, а приложение
      // перебирает все проекты-кандидаты, а не первый по имени.
      if (!timingSafeEqual(hash, state.project_hash || "")) {
        return Response.json({ ok: false, error: "project_mismatch" }, {
          status: 403,
          headers: { "cache-control": "no-store" },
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
        const badLang = url.searchParams.get("lang");
        return Response.redirect(
          `${url.origin}/` + (badLang && SHARE_META[badLang] ? `?lang=${badLang}` : ""), 302);
      }
      if (request.method === "POST" && url.searchParams.get("ajax") === "1") {
        // .91 install-first: the Share page starts the invite with fetch
        // (resume cookie set, start recorded) and stays on the page, so
        // the Android install prompt can fire from the same tap. The
        // form POST below remains for iOS, where navigation + the
        // cookie bridge into the home-screen app is the mechanism.
        const resume = randomToken();
        await env.INVITES.put("resume:" + resume, token,
          { expirationTtl: Math.min(TOKEN_TTL_SECONDS, inviteTtl(state)) });
        await recordInviteEvent(env, token, state, "start");
        return Response.json(
          { ok: true, bound: state.s === "bound", expires: state.exp },
          { headers: {
              "cache-control": "no-store",
              "set-cookie": cookieHeader("balabos_resume", resume, TOKEN_TTL_SECONDS),
            } });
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
            location: `${url.origin}/?setup=1&started=1&lang=${pickShareLang(url, request)}`,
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
      const page = localizeShareHtml(await asset.text(), pickShareLang(url, request));
      const html = page.replace("<head>",
        `<head><base href="/" /><meta name="robots" content="noindex" />` +
        `<script>window.__BALABOS_INVITE_TOKEN__="${token}";` +
        `window.__BALABOS_INVITE_BOUND__=${state.s === "bound" ? "true" : "false"};</script>`);
      return new Response(html, {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
      });
    }

    // --- Статика приложения ---
    if (request.method === "GET" &&
        (url.pathname === "/" || url.pathname === "/index.html")) {
      const asset = await env.ASSETS.fetch(new Request(`${url.origin}/index.html`));
      const html = localizeShareHtml(await asset.text(), pickShareLang(url, request));
      return new Response(html, {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
      });
    }
    return env.ASSETS.fetch(request);
  },
};
