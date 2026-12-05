"use strict";
// Табло gezprobe: вход по passkey, табло исходов по пробам и входам.

const $ = (id) => document.getElementById(id);
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

const LABEL = {
  ok: "работает", flaky: "с потерями", throttled: "медленно", site_error: "сайт проверки ответил ошибкой",
  no_tcp: "нет соединения со входом", tunnel_fail: "туннель не пропускает трафик", error: "ошибка проверки", skipped: "не успели проверить",
};
const CLS = { ok: "ok", flaky: "warn", throttled: "warn", site_error: "warn", no_tcp: "fail", tunnel_fail: "fail", error: "fail", skipped: "skip" };
const RANK = { none: 0, ok: 1, skip: 2, warn: 3, fail: 4 };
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
  const live = d.probes.filter((p) => p.last && d.now - p.last < SILENT_AFTER);
  const silent = d.probes.filter((p) => !p.last || d.now - p.last >= SILENT_AFTER);
  const broken = [];
  let total = new Set();
  for (const p of live) {
    for (const [name, t] of Object.entries(d.series[p.id] || {})) {
      const last = t.points[t.points.length - 1];
      if (!last || last[0] < p.last - 60) continue; // вход пропал из свежего отчёта
      total.add(name);
      if (CLS[last[1]] === "fail") broken.push(`${clean(name)} — у ${p.id}`);
    }
  }
  v.className = "verdict" + (broken.length || !live.length ? " bad" : "");
  v.textContent = "";
  if (!live.length) v.append("Ни одна проба не отчитывалась последний час.");
  else if (!broken.length) v.append(`Все ${total.size} ${plural(total.size, "вход работает", "входа работают", "входов работают")} у ${live.length} ${plural(live.length, "пробы", "проб", "проб")}.`);
  else v.append(`Не ${plural(broken.length, "работает", "работают", "работают")} ${broken.length} из ${total.size}: ${broken.slice(0, 4).join("; ")}${broken.length > 4 ? "…" : ""}.`);
  if (silent.length) v.append(el("small", null, `Молчат: ${silent.map((p) => p.last ? `${p.id} (${ago(p.last, d.now)})` : `${p.id} (ни разу не отчитывалась)`).join(", ")}.`));
}

function axisRow(d, buckets) {
  const row = el("div", "row axis");
  row.append(el("div", "name", ""));
  const s = el("div", "strip");
  const start = d.now - d.hours * 3600;
  const step = d.hours <= 6 ? 3600 : d.hours <= 24 ? 4 * 3600 : 12 * 3600;
  for (let t = Math.ceil(start / step) * step; t < d.now; t += step) {
    const sp = el("span", null, new Date(t * 1000).toLocaleTimeString("ru-RU", d.hours > 24 ? { day: "2-digit", hour: "2-digit" } : { hour: "2-digit", minute: "2-digit" }));
    sp.style.left = `${((t - start) / (d.hours * 3600)) * 100}%`;
    s.append(sp);
  }
  row.append(s, el("div", "now", "сейчас"));
  return row;
}

function render(d) {
  verdict(d);
  const box = $("probes");
  box.textContent = "";
  const buckets = 144;
  const span = (d.hours * 3600) / buckets;
  const start = d.now - d.hours * 3600;
  for (const p of [...d.probes].sort((a, b) => a.id.localeCompare(b.id))) {
    const sec = el("section", "probe");
    const head = el("div", "probe-head");
    head.append(el("h2", null, p.id));
    const live = p.last && d.now - p.last < SILENT_AFTER;
    head.append(el("span", "state " + (live ? "live" : "silent"), p.last ? (live ? "на связи" : "молчит") : "ни разу не отчитывалась"));
    if (p.last) {
      const g = p.guard || {};
      const bits = [ago(p.last, d.now), p.ip, `версия ${p.version}`, p.platform === "x86_64-windows" ? "Windows" : "Linux"];
      if (!p.sub_ok) bits.push("подписка не загрузилась");
      if (g.pending) bits.push(`ждёт подтверждения ${g.pending}`);
      if (g.bad && g.bad.length) bits.push(`откатывала ${g.bad.join(", ")}`);
      head.append(el("span", "meta", bits.join(", ")));
    }
    sec.append(head);
    const series = d.series[p.id] || {};
    const names = Object.keys(series).sort((a, b) => a.localeCompare(b, "ru"));
    if (!names.length) { sec.append(el("p", "meta", "За этот период отчётов нет.")); box.append(sec); continue; }
    const board = el("div", "board");
    board.append(axisRow(d, buckets));
    for (const name of names) {
      const t = series[name];
      const row = el("div", "row");
      const nm = el("div", "name", clean(name));
      nm.title = `${name}\n${t.entry || ""}`;
      const strip = el("div", "strip");
      strip.style.gridTemplateColumns = `repeat(${buckets}, 1fr)`;
      const cells = Array.from({ length: buckets }, () => ({ cls: "none", pts: [] }));
      // отчёт действует до следующего, но не дольше HOLD: серым остаются только настоящие паузы
      t.points.forEach((pt, k) => {
        const next = t.points[k + 1];
        const until = Math.min(next ? next[0] : d.now, pt[0] + HOLD, d.now);
        const c = CLS[pt[1]] || "fail";
        const i0 = Math.max(0, Math.floor((pt[0] - start) / span));
        const i1 = Math.min(buckets - 1, Math.max(i0, Math.ceil((until - start) / span) - 1));
        for (let i = i0; i <= i1; i++) {
          if (RANK[c] > RANK[cells[i].cls]) cells[i].cls = c;
          cells[i].pts.push(pt);
        }
      });
      cells.forEach((c, i) => {
        const cell = el("span", "cell " + c.cls);
        if (c.pts.length) {
          cell.tabIndex = 0;
          cell.dataset.tip = JSON.stringify({ name, pts: c.pts });
        }
        strip.append(cell);
      });
      const last = t.points[t.points.length - 1];
      const cls = CLS[last[1]] || "fail";
      const nowTxt = cls !== "ok" ? LABEL[last[1]] || last[1] : t.kind === "tls" ? "отвечает" : `${last[2]} КБ/с`;
      const now = el("div", "now " + cls, nowTxt);
      now.title = `${clock(last[0])}: ${LABEL[last[1]] || last[1]}${last[5] ? " — " + last[5] : ""}`;
      row.append(nm, strip, now);
      board.append(row);
    }
    sec.append(board);
    box.append(sec);
  }
  $("fresh").textContent = `обновлено ${new Date(d.now * 1000).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })}`;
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
