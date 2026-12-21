// Balabos — семейные приглашения поверх статики: одна ссылка — один
// список Todoist. Первый пользователь привязывает ссылку к проекту
// «Покупки»; следующие члены семьи по той же ссылке проходят, только
// если у них доступ к тому же проекту. Чужая семья по ссылке не войдёт.
// GET /i/<token>            — экран с кнопкой (НЕ сжигает: превью мессенджеров
//                             сами делают GET и сожгли бы ссылку до человека)
// POST /i/<token>           — нажатие кнопки: НЕ сжигает сразу; ставит cookie
//                             с одноразовым resume-токеном и открывает мастер.
//                             На iPhone cookie копируется в приложение с главного
//                             экрана (iOS 17.2+), localStorage из Safari — нет.
// POST /resume/exchange     — приложение по иконке обменивает resume-cookie
//                             на completion-токен и продолжает мастер (один раз)
// POST /invite/complete     — Todoist подключён: первый привязывает инвайт
//                             к хэшу project_id, следующие проверяются по нему
// GET /admin/new?key=...    — создать семейную ссылку (секрет ADMIN_KEY)
// GET /admin/check?key=...  — проверить ключ владельца, ничего не создаёт
// Всё остальное             — статика приложения (env.ASSETS)

const INVITE_KEY = "balabos-f2eb1a841755"; // ключ мастера в index.html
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
  if (state === "new") return { s: "new", exp: Date.now() + FAMILY_TTL_SECONDS * 1000 };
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
async function saveInvite(env, token, state) {
  await env.INVITES.put(token, JSON.stringify(state), { expirationTtl: inviteTtl(state) });
}
// Только хэш project_id, никогда сырой ID и никогда токены Todoist.
async function projectHash(projectId) {
  const data = new TextEncoder().encode("balabos-project:" + String(projectId));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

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
      const token = randomToken();
      await saveInvite(env, token, { s: "new", exp: Date.now() + FAMILY_TTL_SECONDS * 1000 });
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
        client_name: "Balabos — голосовой список покупок",
        redirect_uris: [`${url.origin}/`],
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
        await saveInvite(env, invite, { s: "bound", exp: state.exp, project_hash: hash });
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
        if (state.s === "new") {
          await saveInvite(env, token, { s: "started", exp: state.exp });
        }
        return new Response(null, {
          status: 302,
          headers: {
            location: `${url.origin}/?invite=${INVITE_KEY}`,
            "set-cookie": cookieHeader("balabos_resume", resume, TOKEN_TTL_SECONDS),
            "cache-control": "no-store",
          },
        });
      }
      // GET: только экран с кнопкой. Мессенджеры подгружают превью ссылки
      // сами — такой GET ссылку не сжигает.
      const lang = (request.headers.get("accept-language") || "").toLowerCase();
      const t = lang.startsWith("he")
        ? { dir: "rtl", title: "Balabos", text: "רשימת קניות קולית לכל המשפחה.", btn: "התחלת התקנה" }
        : lang.startsWith("ru")
        ? { dir: "ltr", title: "Balabos", text: "Голосовой список покупок для всей семьи.", btn: "Начать установку" }
        : { dir: "ltr", title: "Balabos", text: "A voice shopping list for the whole family.", btn: "Start setup" };
      const html = `<!doctype html><html dir="${t.dir}"><head><meta charset="utf-8">` +
        `<meta name="viewport" content="width=device-width,initial-scale=1">` +
        `<meta name="robots" content="noindex"><title>${t.title}</title></head>` +
        `<body style="font-family:system-ui,sans-serif;background:#111;color:#fff;` +
        `display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center">` +
        `<main style="text-align:center;padding:24px"><h1>${t.title}</h1><p>${t.text}</p>` +
        `<form method="POST"><button type="submit" style="font-size:20px;padding:16px 32px;` +
        `border:0;border-radius:999px;background:#2f7cf6;color:#fff;cursor:pointer">${t.btn}</button>` +
        `</form></main></body></html>`;
      return new Response(html, {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
      });
    }

    // --- Статика приложения ---
    return env.ASSETS.fetch(request);
  },
};
