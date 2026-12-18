"use strict";
// Табло gezprobe: вход по passkey, табло исходов по пробам и входам.

const $ = (id) => document.getElementById(id);
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

const LABEL = {
  ok: "работает", flaky: "с потерями", throttled: "медленно", site_error: "сайт проверки ответил ошибкой",
  no_tcp: "нет соединения со входом", tunnel_fail: "туннель не пропускает трафик", error: "ошибка проверки", skipped: "не успели проверить",
  vpn: "на ПК включён VPN — проверка пропущена", via_us: "ПК выходит в интернет через наш VPN — результат не показателен",
};
const CLS = { ok: "ok", flaky: "warn", throttled: "warn", site_error: "warn", no_tcp: "fail", tunnel_fail: "fail", error: "fail", skipped: "skip", vpn: "vpn", via_us: "vpn" };
const SHORT = { flaky: "потери", throttled: "медленно", site_error: "ошибка сайта", no_tcp: "нет связи", tunnel_fail: "не пропускает", error: "ошибка", skipped: "не успели", vpn: "через VPN", via_us: "через VPN" };
const kb = (v) => v >= 1024 ? `${(v / 1024).toFixed(1).replace(".", ",")} МБ/с` : `${v} КБ/с`;
const RANK = { none: 0, vpn: 1, ok: 2, skip: 3, warn: 4, fail: 5 };
const SILENT_AFTER = 3600;
const HOLD = 15 * 60; // отчёты идут раз в 10 мин; дольше 15 мин без отчёта — пауза

let hours = Number(localStorage.getItem("gp-hours")) || 24;
let timer = null;

async function api(path, body) {
  const r = await fetch(path, body === undefined ? { credentials: "same-origin" } : {
    method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  let data = {};
  try { data = await r.json(); } catch { /* пустой ответ */ }
  if (!r.ok) { const e = new Error(data.error || `HTTP ${r.status}`); e.status = r.status; throw e; }
  return data;
}

// ------------------------------------------------------------ вход

function showGate(mode) {
  $("board").hidden = true; $("range").hidden = true; $("logout").hidden = true; $("fresh").textContent = "";
  $("gate").hidden = false;
  const setup = mode === "setup";
  $("gate-title").textContent = setup ? "Привязать passkey" : "Табло проб";
  $("gate-text").textContent = setup
    ? "Ключ сохранится в этом устройстве или менеджере паролей. Потом входите им с любого устройства, где он есть."
    : "Вход только по passkey, привязанному к этому табло.";
  $("name-field").hidden = !setup;
  $("gate-btn").textContent = setup ? "Привязать passkey" : "Войти по passkey";
  $("gate-btn").onclick = setup ? register : login;
  if (!window.PublicKeyCredential) $("gate-err").textContent = "Этот браузер не умеет passkey. Откройте табло в свежем Chrome, Edge, Safari или Firefox.";
}

function setupCode() {
  const m = location.hash.match(/setup=([A-Za-z0-9_-]+)/);
  return m ? m[1] : null;
}

async function busy(fn) {
  const btn = $("gate-btn");
  btn.disabled = true; $("gate-err").textContent = "";
  try { await fn(); }
  catch (e) {
    $("gate-err").textContent = e.name === "NotAllowedError" ? "Отменено или время ожидания вышло. Нажмите ещё раз." : e.message;
  } finally { btn.disabled = false; }
}

function register() {
  return busy(async () => {
    const setup = setupCode();
    const o = await api("/panel/api/register/begin", { setup });
    const cred = await navigator.credentials.create({ publicKey: {
      ...o, challenge: unb64u(o.challenge), user: { ...o.user, id: unb64u(o.user.id) },
      excludeCredentials: o.excludeCredentials.map((c) => ({ ...c, id: unb64u(c.id) })),
    } });
    await api("/panel/api/register/finish", {
      setup, name: $("key-name").value,
      clientDataJSON: b64u(cred.response.clientDataJSON), attestationObject: b64u(cred.response.attestationObject),
    });
    history.replaceState(null, "", "/panel");
    start();
  });
}

function login() {
  return busy(async () => {
    const o = await api("/panel/api/login/begin", {});
    const cred = await navigator.credentials.get({ publicKey: { ...o, challenge: unb64u(o.challenge) } });
    await api("/panel/api/login/finish", {
      id: b64u(cred.rawId), clientDataJSON: b64u(cred.response.clientDataJSON),
      authenticatorData: b64u(cred.response.authenticatorData), signature: b64u(cred.response.signature),
    });
    start();
  });
}

$("logout").onclick = async () => { await api("/panel/api/logout", {}).catch(() => {}); clearInterval(timer); showGate("login"); };

// ------------------------------------------------------------ табло

const ago = (t, now) => {
  const d = Math.max(0, now - t);
  if (d < 90) return "только что";
  if (d < 5400) return `${Math.round(d / 60)} мин назад`;
  if (d < 172800) return `${Math.round(d / 3600)} ч назад`;
  return `${Math.round(d / 86400)} дн назад`;
};
const clock = (t) => new Date(t * 1000).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
// флаги-эмодзи Windows рисует буквами «DE»/«RU»; страна и так есть в названии
const clean = (s) => s.replace(/[\u{1F1E6}-\u{1F1FF}]{2}\s*/gu, "").trim();
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

function plural(n, one, few, many) {
  const m10 = n % 10, m100 = n % 100;
  return m10 === 1 && m100 !== 11 ? one : m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14) ? few : many;
}

function verdict(d) {
  const v = $("verdict");
  const fresh = (p) => p.last && d.now - p.last < SILENT_AFTER;
  const vpnOn = d.probes.filter((p) => fresh(p) && p.vpn && !p.abroad);
  const live = d.probes.filter((p) => fresh(p) && !p.vpn && !p.abroad);
  const control = d.probes.filter((p) => fresh(p) && !p.vpn && p.abroad);
  const silent = d.probes.filter((p) => !p.last || d.now - p.last >= SILENT_AFTER);
  const broken = new Map(); // вход → пробы, у которых он не работает
  let total = new Set();
  for (const p of live) {
    for (const [name, t] of Object.entries(d.series[p.id] || {})) {
      const last = t.points[t.points.length - 1];
      if (!last || last[0] < p.last - 60) continue; // вход пропал из свежего отчёта
      total.add(name);
      if (CLS[last[1]] === "fail") broken.set(name, [...(broken.get(name) || []), p.id]);
    }
  }
  v.className = "verdict" + (broken.size || !live.length ? " bad" : "");
  v.textContent = "";
  if (!live.length) v.append(vpnOn.length ? "Все пробы в РФ сейчас за VPN — проверять нечем." : "Ни одна проба в РФ не отчитывалась последний час.");
  else if (!broken.size) v.append(`Из России все ${total.size} ${plural(total.size, "вход работает", "входа работают", "входов работают")} у ${live.length} ${plural(live.length, "пробы", "проб", "проб")}.`);
  else {
    const who = (ids) => ids.length === live.length ? (live.length > 1 ? "у всех проб" : `у ${ids[0]}`) : `у ${ids.join(", ")}`;
    const items = [...broken].map(([n, ids]) => `${clean(n)} (${who(ids)})`);
    v.append(`Из России не ${plural(broken.size, "работает", "работают", "работают")} ${broken.size} из ${total.size} ${plural(total.size, "входа", "входов", "входов")}`);
    v.append(el("small", null, items.join(" · ")));
  }
  if (control.length) {
    const down = new Set();
    for (const p of control) for (const [name, t] of Object.entries(d.series[p.id] || {})) {
      const last = t.points[t.points.length - 1];
      if (last && last[0] >= p.last - 60 && CLS[last[1]] === "fail") down.add(clean(name));
    }
    v.append(el("small", null, down.size
      ? `Вне РФ (${control.map((p) => p.id).join(", ")}) тоже не работают: ${[...down].join(", ")} — похоже, сломан сам сервер.`
      : `Вне РФ (${control.map((p) => p.id).join(", ")}) — всё работает: серверы живы.`));
  }
  if (vpnOn.length) v.append(el("small", null, `Не учитываются — на ПК работает VPN: ${vpnOn.map((p) => p.id).join(", ")}.`));
  if (silent.length) v.append(el("small", null, `Молчат: ${silent.map((p) => p.last ? `${p.id} (${ago(p.last, d.now)})` : `${p.id} (ни разу не отчитывалась)`).join(", ")}.`));
}

// ленты: отчёт действует до следующего, но не дольше HOLD
function buckets(points, d, n) {
  const start = d.now - d.hours * 3600, span = (d.hours * 3600) / n;
  const cells = Array.from({ length: n }, () => ({ cls: "none", pts: [] }));
  points.forEach((pt, k) => {
    const next = points[k + 1];
    const until = Math.min(next ? next[0] : d.now, pt[0] + HOLD, d.now);
    const c = CLS[pt[1]] || "fail";
    const i0 = Math.max(0, Math.floor((pt[0] - start) / span));
    const i1 = Math.min(n - 1, Math.max(i0, Math.ceil((until - start) / span) - 1));
    for (let i = i0; i <= i1; i++) {
      if (RANK[c] > RANK[cells[i].cls]) cells[i].cls = c;
      cells[i].pts.push(pt);
    }
  });
  return cells;
}

function strip(points, d, n, name, cls) {
  const s = el("div", cls);
  s.style.gridTemplateColumns = `repeat(${n}, 1fr)`;
  for (const c of buckets(points, d, n)) {
    const cell = el("span", "cell " + c.cls);
    if (c.pts.length) cell.dataset.tip = JSON.stringify({ name, pts: c.pts.slice(-4) });
    s.append(cell);
  }
  return s;
}

const split = (name) => {
  const n = clean(name), i = n.indexOf(" · ");
  return i > 0 ? [n.slice(0, i), n.slice(i + 3)] : ["Прочее", n];
};

const opened = new Set(JSON.parse(localStorage.getItem("gp-open") || "[]"));

function render(d) {
  verdict(d);
  const box = $("probes");
  box.textContent = "";
  // сначала пробы с отчётами, без отчётов — в конце
  const probes = [...d.probes].sort((a, b) => (!a.last - !b.last) || (a.abroad - b.abroad) || a.id.localeCompare(b.id));
  // все входы из всех проб, по группам
  const names = [...new Set(probes.flatMap((p) => Object.keys(d.series[p.id] || {})))];
  const groups = new Map();
  for (const n of names.sort((a, b) => clean(a).localeCompare(clean(b), "ru"))) {
    const [g] = split(n);
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(n);
  }
  const table = el("table", "matrix");
  table.style.setProperty("--cols", probes.length);
  const thead = el("thead"), hr = el("tr");
  hr.append(el("th", "entry-h", ""));
  for (const p of probes) {
    const th = el("th", "probe-h" + (p.abroad ? " abroad" : ""));
    th.scope = "col";
    const live = p.last && d.now - p.last < SILENT_AFTER;
    th.append(el("span", "pid", p.id));
    if (p.abroad) th.append(el("span", "where", "вне РФ, контроль"));
    const st = el("span", "pst " + (live ? "live" : "silent"), p.last ? (live ? ago(p.last, d.now) : `молчит ${ago(p.last, d.now)}`) : "нет отчётов");
    th.append(st);
    const g = p.guard || {};
    const bits = [p.ip, p.version && `версия ${p.version}`, p.platform && (p.platform === "x86_64-windows" ? "Windows" : "Linux"),
      p.last && !p.sub_ok && "подписка не загрузилась", g.pending && `ждёт подтверждения ${g.pending}`, g.bad && g.bad.length && `откатывала ${g.bad.join(", ")}`];
    th.title = bits.filter(Boolean).join("\n");
    if (p.vpn) {
      th.append(el("span", "flag vpnf", "через VPN"));
      th.title += `\n${p.vpn === 1 ? `на ПК включён VPN (${p.vpn_iface})` : "ПК выходит в интернет через наш сервер"} — проверки не показательны`;
    } else if (p.last && (!p.sub_ok || (g.bad && g.bad.length))) th.append(el("span", "flag", !p.sub_ok ? "подписка!" : "откат"));
    hr.append(th);
  }
  thead.append(hr);
  table.append(thead);
  const N = 48;
  for (const [g, list] of groups) {
    const tb = el("tbody");
    const gr = el("tr", "group");
    const gth = el("th", null, g);
    gth.colSpan = probes.length + 1;
    gr.append(gth);
    tb.append(gr);
    for (const name of list) {
      const tr = el("tr", "entry");
      const th = el("th", "ename");
      th.scope = "row";
      const btn = el("button", "toggle", split(name)[1]);
      btn.type = "button";
      btn.setAttribute("aria-expanded", String(opened.has(name)));
      btn.onclick = () => { opened.has(name) ? opened.delete(name) : opened.add(name); localStorage.setItem("gp-open", JSON.stringify([...opened])); render(d); };
      th.append(btn);
      tr.append(th);
      for (const p of probes) {
        const t = (d.series[p.id] || {})[name];
        const td = el("td", "pc" + (p.abroad ? " abroad" : ""));
        if (!t || !t.points.length) { td.append(el("span", "nodata", "—")); tr.append(td); continue; }
        const last = t.points[t.points.length - 1];
        const stale = !p.last || d.now - p.last >= SILENT_AFTER;
        const cls = stale ? "none" : CLS[last[1]] || "fail";
        const val = cls === "none" ? "нет данных" : cls === "vpn" ? "через VPN" : cls !== "ok" ? SHORT[last[1]] || last[1] : t.kind === "tls" ? "отвечает" : kb(last[2]);
        const v = el("span", "val " + cls, val);
        v.title = `${clock(last[0])}: ${LABEL[last[1]] || last[1]}${last[5] ? " — " + last[5] : ""}`;
        td.append(v, strip(t.points, d, N, name, "mini"));
        tr.append(td);
      }
      tb.append(tr);
      if (opened.has(name)) {
        const dr = el("tr", "detail");
        const dtd = el("td");
        dtd.colSpan = probes.length + 1;
        dtd.append(axis(d));
        for (const p of probes) {
          const t = (d.series[p.id] || {})[name];
          const line = el("div", "dline");
          line.append(el("span", "dp", p.id), t ? strip(t.points, d, 144, `${clean(name)} — ${p.id}`, "wide") : el("span", "nodata", "нет отчётов"));
          dtd.append(line);
        }
        dr.append(dtd);
        tb.append(dr);
      }
    }
    table.append(tb);
  }
  box.append(names.length ? table : el("p", "meta", "За этот период отчётов нет."));
  $("fresh").textContent = `обновлено ${new Date(d.now * 1000).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })}`;
}

function axis(d) {
  const line = el("div", "dline axis");
  const s = el("div", "wide ticks");
  const start = d.now - d.hours * 3600;
  const step = d.hours <= 6 ? 3600 : d.hours <= 24 ? 3 * 3600 : 12 * 3600;
  for (let t = Math.ceil(start / step) * step; t < d.now; t += step) {
    const sp = el("span", null, new Date(t * 1000).toLocaleTimeString("ru-RU", d.hours > 24 ? { day: "2-digit", hour: "2-digit" } : { hour: "2-digit", minute: "2-digit" }));
    sp.style.left = `${((t - start) / (d.hours * 3600)) * 100}%`;
    s.append(sp);
  }
  line.append(el("span", "dp", ""), s);
  return line;
}

// подсказка по клетке: мышь и клавиатура
function showTip(cell) {
  const tip = $("tip");
  if (!cell || !cell.dataset.tip) { tip.hidden = true; return; }
  const { name, pts } = JSON.parse(cell.dataset.tip);
  tip.textContent = "";
  tip.append(el("b", null, clean(name)));
  for (const p of pts.slice(-4)) {
    const line = el("div", null, `${clock(p[0])} — ${LABEL[p[1]] || p[1]}${p[1] !== "skipped" && p[2] ? `, ${p[2]} КБ/с` : ""}${p[4] ? `, серия ${p[3]}/${p[4]}` : ""}`);
    tip.append(line);
    if (p[5] && CLS[p[1]] !== "ok") tip.append(el("div", "e", p[5]));
  }
  tip.hidden = false;
  const r = cell.getBoundingClientRect();
  const w = tip.offsetWidth, h = tip.offsetHeight;
  tip.style.left = `${Math.min(window.innerWidth - w - 8, Math.max(8, r.left + r.width / 2 - w / 2))}px`;
  tip.style.top = `${r.top - h - 8 < 8 ? r.bottom + 8 : r.top - h - 8}px`;
}
document.addEventListener("mouseover", (e) => showTip(e.target.closest(".cell")));
document.addEventListener("focusin", (e) => showTip(e.target.closest(".cell")));
document.addEventListener("scroll", () => { $("tip").hidden = true; }, true);

async function refresh() {
  try { render(await api(`/panel/api/data?hours=${hours}`)); }
  catch (e) {
    if (e.status === 401) { clearInterval(timer); showGate("login"); }
    else $("fresh").textContent = `не обновилось: ${e.message}`;
  }
}

function start() {
  $("gate").hidden = true; $("board").hidden = false; $("range").hidden = false; $("logout").hidden = false;
  for (const b of $("range").querySelectorAll("button")) {
    b.setAttribute("aria-pressed", String(Number(b.dataset.h) === hours));
    b.onclick = () => { hours = Number(b.dataset.h); localStorage.setItem("gp-hours", hours); start(); };
  }
  clearInterval(timer);
  refresh();
  timer = setInterval(refresh, 60000);
}

(async () => {
  if (setupCode()) return showGate("setup");
  try { await api("/panel/api/me"); start(); }
  catch { showGate("login"); }
})();
