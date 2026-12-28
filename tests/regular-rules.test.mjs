// Balabos «Регулярное» regression suite (Robert's rules, 2026-12-22).
//
// Runs the app's REAL code: the main <script> is extracted from
// ../index.html and executed in a vm with browser stubs. Todoist is
// replaced entirely by an in-memory fake — no network, no token, the
// real family list is never read or written. fetch() throws if the
// app ever tries to reach the network during a test.
//
// Run before publishing every new Balabos version:
//   node tests/regular-rules.test.mjs
// Exit code 0 = all rules pass, 1 = a rule failed (do not publish
// until Robert decides). See tests/README.md.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const indexPath = process.env.BALABOS_INDEX || join(here, "..", "index.html");
const html = readFileSync(indexPath, "utf8");

// The main app script is the largest <script> block in index.html.
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const appScript = scripts.sort((a, b) => b.length - a.length)[0];
if (!appScript || !appScript.includes("APP_VERSION")) {
  console.error("Не нашла главный скрипт приложения в " + indexPath);
  process.exit(2);
}

// ---------- browser stubs (no DOM rendering, no network) ----------
function elementStub() {
  const el = {
    style: {}, dataset: {}, children: [], hidden: false, disabled: false,
    textContent: "", innerHTML: "", value: "", className: "",
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); },
      toggle(c, force) { if (force === undefined ? !this._s.has(c) : force) this._s.add(c); else this._s.delete(c); },
    },
    setAttribute() {}, getAttribute() { return null; }, removeAttribute() {},
    addEventListener() {}, removeEventListener() {},
    appendChild(c) { return c; }, removeChild(c) { return c; }, remove() {},
    querySelector() { return null; }, querySelectorAll() { return []; },
    focus() {}, blur() {}, click() {}, scrollIntoView() {},
    getBoundingClientRect() { return { top: 0, left: 0, width: 0, height: 0 }; },
  };
  return el;
}
function storageStub() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
    clear: () => map.clear(),
  };
}

let networkAttempts = [];
const sandbox = {
  console, setTimeout, clearTimeout, setInterval, clearInterval,
  URL, URLSearchParams, TextEncoder, TextDecoder, atob, btoa,
  crypto: globalThis.crypto,
  navigator: { language: "ru-RU", languages: ["ru-RU"], userAgent: "balabos-tests", vibrate() {} },
  location: {
    origin: "https://balabos.test", pathname: "/", search: "", hash: "",
    href: "https://balabos.test/", protocol: "https:", host: "balabos.test",
  },
  history: { state: null, pushState() {}, replaceState() {}, back() {} },
  localStorage: storageStub(),
  sessionStorage: storageStub(),
  document: {
    documentElement: elementStub(), body: elementStub(), head: elementStub(),
    cookie: "", hidden: false, visibilityState: "visible", title: "",
    getElementById: () => elementStub(),
    createElement: () => elementStub(),
    querySelector: () => null, querySelectorAll: () => [],
    addEventListener() {}, removeEventListener() {},
  },
  matchMedia: () => ({ matches: false, addEventListener() {}, addListener() {} }),
  addEventListener() {}, removeEventListener() {},
  requestAnimationFrame: (fn) => setTimeout(fn, 0),
  getComputedStyle: () => ({}),
  fetch: (url) => {
    networkAttempts.push(String(url));
    return Promise.reject(new Error("network is disabled in tests"));
  },
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

const hook = `
;globalThis.__balabos = {
  state: state, APP_VERSION: APP_VERSION,
  processCommand: processCommand,
  setRegularBought: setRegularBought, toggleRegularTask: toggleRegularTask,
  closeTask: closeTask, removeBoughtTasks: removeBoughtTasks,
  isRegularBought: isRegularBought, regularNextDueDate: regularNextDueDate,
  regularLastPurchased: regularLastPurchased,
  parseRegularContent: parseRegularContent,
  localDateKey: localDateKey, addDaysToDateKey: addDaysToDateKey,
  __setApi: function (f) { api = f; },
  __setStatus: function (f) { setStatus = f; },
  __noopUi: function () {
    render = function () {};
    refresh = function () { return Promise.resolve(); };
    buzz = function () {};
    notifyPushOthers = function () {};
    sendUsage = function () {};
  }
};`;

vm.createContext(sandbox);
vm.runInContext(appScript + hook, sandbox, { filename: "index.html#app-script" });
const B = sandbox.__balabos;
B.__noopUi();
// Loading the script fires one owner-check fetch; the stub above
// rejects it, so nothing leaves the machine. Tests must add none.
const loadNetworkAttempts = networkAttempts.slice();

// ---------- in-memory fake Todoist (the only "server" tests touch) ----------
let store, calls, statuses, nextId;
function fakeApi(path, options = {}) {
  const method = options.method || "GET";
  calls.push({ path, method, body: options.body || null });
  if (method === "POST" && path === "/labels") return Promise.resolve({ name: options.body.name });
  if (method === "POST" && path === "/sections") {
    const sec = { id: "sec" + nextId++, name: options.body.name, project_id: options.body.project_id };
    return Promise.resolve(sec);
  }
  if (method === "POST" && path === "/tasks") {
    const task = {
      id: "task" + nextId++, content: options.body.content,
      project_id: options.body.project_id, section_id: options.body.section_id || null,
      labels: options.body.labels || [], description: options.body.description || "",
    };
    store.set(task.id, task);
    return Promise.resolve(task);
  }
  const m = path.match(/^\/tasks\/([^/]+)(\/close)?$/);
  if (m) {
    const task = store.get(decodeURIComponent(m[1]));
    if (method === "DELETE" || m[2]) { store.delete(decodeURIComponent(m[1])); return Promise.resolve(null); }
    if (method === "POST" && task) { Object.assign(task, options.body); return Promise.resolve(task); }
  }
  return Promise.reject(new Error("unexpected fake Todoist call: " + method + " " + path));
}
B.__setApi(fakeApi);
B.__setStatus((text, type) => statuses.push({ text: String(text), type: type || "" }));

const SECTIONS = [
  { id: "sec-produce", name: "Овощи-фрукты" },
  { id: "sec-products", name: "Продукты" },
  { id: "sec-home", name: "Дом и быт" },
  { id: "sec-pharma", name: "Аптека и уход" },
  { id: "sec-misc", name: "Разное" },
  { id: "sec-regular", name: "Регулярное" },
];

function reset(tasks) {
  store = new Map(); calls = []; statuses = []; nextId = 1;
  for (const t of tasks) store.set(t.id, t);
  B.state.token = "test-only-not-a-real-token";
  B.state.project = { id: "test-project", name: "Покупки" };
  B.state.sections = SECTIONS.map((s) => ({ ...s }));
  B.state.tasks = tasks;
  B.state.loading = false;
}
const tick = () => new Promise((r) => setTimeout(r, 30));
const lastStatus = () => (statuses.length ? statuses[statuses.length - 1].text : "");
const callsTo = (id) => calls.filter((c) => c.path === "/tasks/" + id);

// ---------- tiny test runner, grouped by rule ----------
const results = [];
let currentRule = "";
function rule(name) { currentRule = name; }
function check(example, cond, detail) {
  results.push({ rule: currentRule, example, ok: !!cond, detail: detail || "" });
}
function eq(example, got, want) {
  check(example, got === want, "получено: " + JSON.stringify(got) + ", ожидалось: " + JSON.stringify(want));
}

const milkTemplate = (over = {}) => ({
  id: "tpl-milk", content: "Молоко — 2 л — каждые 7 дней",
  section_id: "sec-regular", labels: [], description: "", ...over,
});
const milkOrdinary = (over = {}) => ({
  id: "ord-milk", content: "Молоко — 2 л",
  section_id: "sec-products", labels: [], description: "", ...over,
});

async function main() {
  // ===== Правило 1: период от последней регулярной покупки =====
  rule("Правило 1. Период отсчитывается от последней регулярной покупки; по истечении чекбокс снова неотмечен");
  {
    const tpl = milkTemplate({
      labels: ["регулярно-куплено"],
      description: "[balabos-regular] lastPurchased=2026-12-25",
    });
    reset([tpl]);
    eq("молоко куплено регулярно 25.12, период 7 дней → следующая дата 01.01",
      B.regularNextDueDate(tpl), "2027-01-01");
    check("31.12 чекбокс ещё отмечен", B.isRegularBought(tpl, "2026-12-31") === true);
    check("01.01 период истёк — чекбокс снова неотмечен", B.isRegularBought(tpl, "2027-01-01") === false);
    check("05.01 чекбокс по-прежнему неотмечен", B.isRegularBought(tpl, "2027-01-05") === false);

    // Marking the template checkbox stores today's date on the template.
    const tpl2 = milkTemplate({ description: "заметка семьи" });
    reset([tpl2]);
    await B.setRegularBought(tpl2, true); await tick();
    const today = B.localDateKey();
    eq("отметка чекбокса шаблона пишет дату покупки в описание с меткой",
      B.regularLastPurchased(tpl2), today);
    check("чужая заметка в описании сохранена", tpl2.description.includes("заметка семьи"));
    check("метка «регулярно-куплено» стоит на шаблоне", tpl2.labels.includes("регулярно-куплено"));
    eq("период считается от этой даты (+7 дней)",
      B.regularNextDueDate(tpl2), B.addDaysToDateKey(today, 7));
    check("сегодня чекбокс отмечен", B.isRegularBought(tpl2, today) === true);

    await B.setRegularBought(tpl2, false); await tick();
    eq("снятие отметки убирает дату", B.regularLastPurchased(tpl2), null);
    check("снятие отметки убирает метку", !tpl2.labels.includes("регулярно-куплено"));
  }

  // ===== Правило 2: обычная и регулярная покупки независимы =====
  rule("Правило 2. Обычная и регулярная покупки одного продукта независимы");
  {
    // Ordinary «молоко куплено» must not touch the template/period.
    const tpl = milkTemplate({
      labels: ["регулярно-куплено"],
      description: "[balabos-regular] lastPurchased=2026-12-25",
    });
    const ord = milkOrdinary();
    reset([ord, tpl]);
    B.processCommand("молоко куплено"); await tick();
    check("«молоко куплено» отмечает обычный пункт", ord.labels.includes("куплено"));
    eq("шаблон: дата регулярной покупки не изменилась", B.regularLastPurchased(tpl), "2026-12-25");
    eq("шаблон: название и период не изменились", tpl.content, "Молоко — 2 л — каждые 7 дней");
    check("шаблон: ни одного обращения к нему в Todoist", callsTo("tpl-milk").length === 0,
      JSON.stringify(callsTo("tpl-milk")));

    // Regular «регулярное молоко куплено» must not touch the ordinary item.
    const tpl2 = milkTemplate();
    const ord2 = milkOrdinary();
    reset([ord2, tpl2]);
    B.processCommand("регулярное молоко куплено"); await tick();
    eq("«регулярное молоко куплено» пишет дату на шаблон", B.regularLastPurchased(tpl2), B.localDateKey());
    check("обычный пункт не отмечен купленным", !ord2.labels.includes("куплено"));
    eq("обычный пункт не изменился", ord2.content, "Молоко — 2 л");
    check("обычный пункт: ни одного обращения к нему в Todoist", callsTo("ord-milk").length === 0,
      JSON.stringify(callsTo("ord-milk")));

    // Clearing bought keeps the template and its date.
    const tpl3 = milkTemplate({
      labels: ["регулярно-куплено"],
      description: "[balabos-regular] lastPurchased=2026-12-25",
    });
    const ord3 = milkOrdinary({ labels: ["куплено"] });
    reset([ord3, tpl3]);
    const removed = await B.removeBoughtTasks(B.state.tasks); await tick();
    eq("«Очистить список» удаляет только купленный обычный пункт", removed, 1);
    check("обычный пункт удалён", !store.has("ord-milk"));
    check("шаблон остался", store.has("tpl-milk"));
    eq("дата на шаблоне сохранена после очистки", B.regularLastPurchased(tpl3), "2026-12-25");
  }

  // ===== Правило 3: период не спрашивается для уже регулярного =====
  rule("Правило 3. «Добавь в регулярное…» для уже регулярного продукта не спрашивает период");
  {
    const tpl = milkTemplate();
    const ord = milkOrdinary();
    reset([ord, tpl]);
    B.processCommand("добавь в регулярное молоко"); await tick();
    check("период не спрашивается", !lastStatus().includes("Укажи период"), lastStatus());
    check("подтверждение называет существующий период (7 дней)",
      /7/.test(lastStatus()), lastStatus());
    eq("шаблон не изменился", tpl.content, "Молоко — 2 л — каждые 7 дней");

    const tpl2 = milkTemplate();
    const ord2 = milkOrdinary();
    reset([ord2, tpl2]);
    B.processCommand("добавь в регулярное молоко 3 литра"); await tick();
    check("с количеством период тоже не спрашивается", !lastStatus().includes("Укажи период"), lastStatus());
    const parsed = B.parseRegularContent(tpl2.content);
    check("названное количество обновило шаблон (3 л)",
      parsed && parsed.qty === 3, tpl2.content);
    check("период сохранён (7 дней)", parsed && parsed.days === 7, tpl2.content);

    // A new product without a period: period IS required.
    reset([milkOrdinary(), milkTemplate()]);
    B.processCommand("добавь в регулярное кефир"); await tick();
    check("новый продукт без периода — период спрашивается",
      lastStatus().includes("Укажи период"), lastStatus());
    check("шаблон кефира не создан",
      ![...store.values()].some((t) => /кефир/i.test(t.content) && t.section_id === "sec-regular"));

    // A new product with a period is added as a template.
    reset([milkOrdinary(), milkTemplate()]);
    B.processCommand("добавь в регулярное кефир 1 литр каждые 5 дней"); await tick();
    const kefir = [...store.values()].find(
      (t) => /кефир/i.test(t.content) && t.section_id === "sec-regular");
    check("новый продукт с периодом добавлен в «Регулярное»", !!kefir,
      JSON.stringify([...store.values()].map((t) => t.content)));
    if (kefir) {
      const p = B.parseRegularContent(kefir.content);
      check("период нового шаблона — 5 дней", p && p.days === 5, kefir.content);
    }
  }

  // ===== Изоляция: настоящий список не тронут =====
  rule("Изоляция. Тесты не обращаются в сеть и не трогают настоящий список");
  // The only fetch the app attempts on load is its owner check; the
  // stub rejects it, so nothing leaves the machine. Anything else
  // during the checks is a failure.
  const unexpected = networkAttempts.filter(
    (u) => !u.endsWith("/owner/check"));
  check("ни одного сетевого запроса во время проверок, кроме заблокированного owner-check при загрузке",
    unexpected.length === 0, "попытки: " + unexpected.join(", "));
  check("ни одного обращения к Todoist API за весь прогон",
    !networkAttempts.some((u) => u.includes("todoist.com")),
    networkAttempts.join(", "));

  // ---------- report ----------
  console.log("Balabos " + B.APP_VERSION + " — проверки правил «Регулярного»");
  console.log("(изолированные тестовые данные, Todoist подменён в памяти, сети нет)\n");
  let failed = 0, lastRule = "";
  for (const r of results) {
    if (r.rule !== lastRule) { console.log(r.rule); lastRule = r.rule; }
    console.log("  " + (r.ok ? "✓" : "✗ ПРОВАЛ") + " " + r.example +
      (!r.ok && r.detail ? "\n      " + r.detail : ""));
    if (!r.ok) failed++;
  }
  console.log("\nИтог: " + (results.length - failed) + " из " + results.length + " проверок пройдено" +
    (failed ? ", провалено: " + failed + " — НЕ публиковать, пока Robert не решит." : "."));
  process.exit(failed ? 1 : 0);
}

main().catch((err) => {
  console.error("Прогон упал: " + (err && err.stack || err));
  process.exit(2);
});
