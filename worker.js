// Balabos — одноразовые приглашения поверх статики.
// GET /i/<token>            — экран с кнопкой (НЕ сжигает: превью мессенджеров
//                             сами делают GET и сожгли бы ссылку до человека)
// POST /i/<token>           — нажатие кнопки: сжечь токен, открыть мастер один раз
// GET /admin/new?key=...    — создать одноразовую ссылку (секрет ADMIN_KEY)
// GET /admin/check?key=...  — проверить ключ владельца, ничего не создаёт
// Всё остальное             — статика приложения (env.ASSETS)

const INVITE_KEY = "balabos-f2eb1a841755"; // ключ мастера в index.html
const TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60; // ссылка живёт 7 дней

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
      await env.INVITES.put(token, "new", { expirationTtl: TOKEN_TTL_SECONDS });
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

    // --- Одноразовая ссылка ---
    const match = url.pathname.match(/^\/i\/([0-9a-f]{32})$/);
    if (match) {
      const token = match[1];
      const state = await env.INVITES.get(token);
      if (state !== "new") {
        // Нет такого токена или уже использован — нейтральный экран.
        return Response.redirect(`${url.origin}/`, 302);
      }
      if (request.method === "POST") {
        // Сжигаем только по нажатию кнопки, до редиректа в мастер.
        await env.INVITES.put(token, "used", { expirationTtl: TOKEN_TTL_SECONDS });
        return Response.redirect(`${url.origin}/?invite=${INVITE_KEY}`, 302);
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
