// AgentLens — tableau de bord. Aucune donnée n'est insérée sous forme de HTML (les traces contiennent
// des charges d'attaque) : tout passe par textContent / createElement / createElementNS.
"use strict";

const $ = (id) => document.getElementById(id);
const SVGNS = "http://www.w3.org/2000/svg";
const REDUCE = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
let QUIET = false;                 // rendu silencieux (auto-rafraîchissement) : pas d'animation d'entrée
const lastData = {};               // empreinte des dernières données affichées, par section
const AUTO_MS = 5000;
let selectedTrace = null, selectedEval = null;
const C = { blue: "#3d8bff", cyan: "#5ee7ff", red: "#ff4d6a", grey: "#5b6b8c", mint: "#34e3b0" };

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k === "onclick") e.addEventListener("click", v);
    else e.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}
function svg(tag, attrs = {}) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}
function setStatus(ok, text) {
  $("live-dot").className = "dot " + (ok ? "live" : "down");
  $("status-text").textContent = text;
}
async function api(path) {
  let r;
  try { r = await fetch(path); } catch (e) { setStatus(false, "collecteur injoignable"); throw e; }
  if (!r.ok) { setStatus(false, `erreur ${r.status}`); throw new Error(`${path} -> ${r.status}`); }
  setStatus(true, "en ligne · " + new Date().toLocaleTimeString("fr-FR"));
  return r.json();
}
const fmt = {
  ms: (v) => (v == null ? "–" : v >= 1000 ? (v / 1000).toFixed(1) + " s" : Math.round(v) + " ms"),
  pct: (v) => (v == null ? "–" : (v * 100).toFixed(0) + " %"),
  usd: (v) => (v == null ? "–" : "$" + Number(v).toFixed(4)),
  int: (v) => (v == null ? "–" : Number(v).toLocaleString("fr-FR")),
  date: (ns) => new Date(ns / 1e6).toLocaleString("fr-FR"),
  sec: (s) => new Date(s * 1000).toLocaleString("fr-FR"),
};
const pill = (text, cls) => el("span", { class: `pill ${cls || text}` }, text);

function table(cols, rows, onClick, isSel) {
  if (!rows.length) return el("div", { class: "empty" }, "Aucune donnée.");
  const thead = el("thead", {}, el("tr", {}, cols.map((c) => el("th", { class: c.num ? "num" : "" }, c.label))));
  const tbody = el("tbody");
  rows.forEach((r) => {
    const tr = el("tr", onClick ? { class: "click" + (isSel && isSel(r) ? " sel" : "") } : {},
      cols.map((c) => el("td", { class: c.num ? "num" : "" }, c.render ? c.render(r) : r[c.key])));
    if (onClick) tr.addEventListener("click", () => { tbody.querySelectorAll("tr").forEach((x) => x.classList.remove("sel")); tr.classList.add("sel"); onClick(r); });
    tbody.append(tr);
  });
  return el("div", { class: "tablewrap" }, el("table", {}, thead, tbody));
}
function setChildren(id, ...nodes) {
  const n = $(id);
  n.classList.toggle("quiet-render", QUIET);
  n.replaceChildren(...nodes);
}
// renvoie true si les données ont changé depuis le dernier affichage (ou si le rendu n'est pas silencieux)
function changed(key, data) {
  const sig = JSON.stringify(data);
  if (QUIET && lastData[key] === sig) return false;
  lastData[key] = sig;
  return true;
}

// ------------------------------------------------------------------ micro-interactions
// compteur animé : conserve préfixe, séparateurs, décimales et suffixe ("545 389", "$0.0123", "25 ms", "49 %")
function countUp(node, text) {
  const m = /^([^\d-]*)(-?[\d   ]*[\d](?:[.,]\d+)?)(.*)$/.exec(text);
  if (!m || REDUCE || QUIET) { node.textContent = text; return; }
  const [, pre, numStr, post] = m;
  const sep = /[   ]/.exec(numStr)?.[0];
  const decSep = numStr.includes(",") ? "," : ".";
  const clean = numStr.replace(/[   ]/g, "").replace(",", ".");
  const target = parseFloat(clean);
  const decimals = (clean.split(".")[1] || "").length;
  const t0 = performance.now(), dur = 1100;
  const step = (now) => {
    const k = Math.min(1, (now - t0) / dur), e = 1 - Math.pow(1 - k, 4);
    let s = (target * e).toFixed(decimals);
    if (decSep === ",") s = s.replace(".", ",");
    if (sep) { const [i, d] = s.split(decSep); s = i.replace(/\B(?=(\d{3})+(?!\d))/g, sep) + (d !== undefined ? decSep + d : ""); }
    node.textContent = pre + s + post;
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}
function kpi(value, label, cls = "", delay = 0) {
  const v = el("div", { class: "v" });
  const k = el("div", { class: `kpi ${cls}` }, v, el("div", { class: "l" }, label));
  k.style.animationDelay = delay + "ms";
  countUp(v, String(value));
  return k;
}
function kpis(id, items) {
  setChildren(id, ...items.map((it, i) => kpi(it[0], it[1], it[2] || "", i * 45)));
}
// inclinaison 3D + reflet qui suit la souris (délégation, s'applique aux éléments créés ensuite)
function bindTilt() {
  if (REDUCE) return;
  document.addEventListener("pointermove", (e) => {
    const t = e.target.closest(".tilt, .kpi");
    document.querySelectorAll(".tilting").forEach((n) => { if (n !== t) { n.classList.remove("tilting"); n.style.setProperty("--rx", "0deg"); n.style.setProperty("--ry", "0deg"); } });
    if (!t) return;
    const b = t.getBoundingClientRect();
    const x = (e.clientX - b.left) / b.width, y = (e.clientY - b.top) / b.height;
    const amp = t.classList.contains("kpi") ? 10 : 4;
    t.classList.add("tilting");
    t.style.setProperty("--ry", ((x - .5) * amp).toFixed(2) + "deg");
    t.style.setProperty("--rx", ((.5 - y) * amp).toFixed(2) + "deg");
    t.style.setProperty("--mx", (x * 100).toFixed(1) + "%");
    t.style.setProperty("--my", (y * 100).toFixed(1) + "%");
  });
}
// boutons : ondulation au clic + attraction magnétique
function bindButtons() {
  document.querySelectorAll(".btn").forEach((b) => {
    b.addEventListener("pointerdown", (e) => {
      const r = b.getBoundingClientRect();
      const s = el("span", { class: "ripple" });
      s.style.left = e.clientX - r.left + "px"; s.style.top = e.clientY - r.top + "px";
      b.append(s); setTimeout(() => s.remove(), 750);
    });
    if (REDUCE) return;
    b.addEventListener("pointermove", (e) => {
      const r = b.getBoundingClientRect();
      b.style.setProperty("--tx", ((e.clientX - r.left - r.width / 2) * .25).toFixed(1) + "px");
      b.style.setProperty("--ty", ((e.clientY - r.top - r.height / 2) * .35).toFixed(1) + "px");
    });
    b.addEventListener("pointerleave", () => { b.style.setProperty("--tx", "0px"); b.style.setProperty("--ty", "0px"); });
  });
}
// icônes de navigation (tracé animé à l'apparition, animation propre à chaque section)
const ICONS = {
  radar: [["M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18"], ["M12 7.5a4.5 4.5 0 1 0 0 9a4.5 4.5 0 1 0 0-9"], ["M12 12L18.4 5.6", "sweep"]],
  wave: [["M3 20h18"], ["M5 5h8"], ["M8 10h10"], ["M6 15h7"]],
  shield: [["M12 3l7.5 3v5.5c0 4.6-3.2 8-7.5 9.5c-4.3-1.5-7.5-4.9-7.5-9.5V6z"], ["M8.5 12l2.5 2.5l4.5-5"]],
  target: [["M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0-16"], ["M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6"], ["M12 1v5M12 18v5M1 12h5M18 12h5"]],
  alert: [["M12 3.5l9 16H3z"], ["M12 10v4.5"], ["M12 17.2v.3"]],
};
function buildIcons() {
  document.querySelectorAll("#tabs button").forEach((b, i) => {
    const s = svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
    (ICONS[b.dataset.icon] || []).forEach(([d, cls], j) => {
      const p = svg("path", { d, pathLength: "1" });
      if (cls) { const g = svg("g", { class: cls }); g.append(p); s.append(g); } else s.append(p);
      p.style.animationDelay = (i * 120 + j * 150) + "ms";
    });
    b.prepend(s);
  });
}

// ------------------------------------------------------------------ graphiques (courbe lissée, haltères, barres fines)
let tipEl = null, gradSeq = 0;
function tip(e, lines) {
  if (!tipEl) { tipEl = el("div", { class: "chart-tip" }); document.body.append(tipEl); }
  if (!lines) { tipEl.classList.remove("on"); return; }
  tipEl.replaceChildren(...lines.map(([label, value, color], i) => {
    const row = el("div", { class: i ? "tip-row" : "tip-head" });
    if (color) { const sw = el("span", { class: "tip-sw" }); sw.style.background = color; row.append(sw); }
    row.append(el("span", {}, label));
    if (value !== undefined) row.append(el("b", {}, value));
    return row;
  }));
  tipEl.classList.add("on");
  const x = Math.min(e.clientX + 16, innerWidth - tipEl.offsetWidth - 8), y = Math.max(8, e.clientY - tipEl.offsetHeight - 12);
  tipEl.style.left = x + "px"; tipEl.style.top = y + "px";
}
function smoothPath(pts) {          // Catmull-Rom -> Bézier cubique
  if (pts.length < 2) return "";
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] || pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] || p2;
    const c1 = [p1[0] + (p2[0] - p0[0]) / 6, p1[1] + (p2[1] - p0[1]) / 6];
    const c2 = [p2[0] - (p3[0] - p1[0]) / 6, p2[1] - (p3[1] - p1[1]) / 6];
    d += ` C${c1[0]},${c1[1]} ${c2[0]},${c2[1]} ${p2[0]},${p2[1]}`;
  }
  return d;
}
function legendOf(items) {
  return el("div", { class: "legend" }, items.map(([name, color]) => {
    const sw = el("span", { class: "sw round" }); sw.style.background = color; return el("span", {}, sw, name);
  }));
}
// séries temporelles : aires lissées en dégradé + réticule et infobulle
function areaChart(points, series, { height = 230 } = {}) {
  if (points.length < 3) {           // trop peu de points pour une courbe : barres fines
    return hbarChart(points.map((p) => ({ label: p.label, value: p[series[0].key],
      extra: series.slice(1).map((s) => `${s.name} : ${p[s.key]}`).join(" · ") })), { color: series[0].color });
  }
  const W = 600, H = height, pad = { l: 40, r: 14, t: 14, b: 30 };
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", class: "chart" });
  const defs = svg("defs"); s.append(defs);
  const vmax = Math.max(1, ...points.flatMap((p) => series.map((se) => p[se.key]))) * 1.12;
  const X = (i) => pad.l + (i / (points.length - 1)) * (W - pad.l - pad.r);
  const Y = (v) => pad.t + (1 - v / vmax) * (H - pad.t - pad.b);
  for (let i = 0; i <= 3; i++) {
    const v = (vmax / 1.12) * i / 3, y = Y(v);
    s.append(svg("line", { x1: pad.l, x2: W - pad.r, y1: y, y2: y, class: "grid" }));
    const t = svg("text", { x: pad.l - 8, y: y + 4, "text-anchor": "end" }); t.textContent = Math.round(v); s.append(t);
  }
  const step = Math.ceil(points.length / 6);
  points.forEach((p, i) => {
    if (i % step === 0) { const t = svg("text", { x: X(i), y: H - 8, "text-anchor": "middle" }); t.textContent = p.label; s.append(t); }
  });
  series.forEach((se) => {
    const id = "g" + (++gradSeq);
    const lg = svg("linearGradient", { id, x1: 0, x2: 0, y1: 0, y2: 1 });
    lg.append(svg("stop", { offset: "0%", "stop-color": se.color, "stop-opacity": ".38" }),
      svg("stop", { offset: "100%", "stop-color": se.color, "stop-opacity": "0" }));
    defs.append(lg);
    const pts = points.map((p, i) => [X(i), Y(p[se.key])]);
    const line = smoothPath(pts);
    s.append(svg("path", { d: `${line} L${pts[pts.length - 1][0]},${Y(0)} L${pts[0][0]},${Y(0)} Z`, fill: `url(#${id})`, class: "area" }));
    s.append(svg("path", { d: line, fill: "none", stroke: se.color, "stroke-width": "2", class: "line", pathLength: "1" }));
  });
  const cross = svg("line", { y1: pad.t, y2: H - pad.b, class: "cross" });
  const dots = series.map((se) => { const c = svg("circle", { r: 4.5, class: "dot" }); c.style.fill = se.color; return c; });
  s.append(cross, ...dots);
  const hit = svg("rect", { x: pad.l, y: pad.t, width: W - pad.l - pad.r, height: H - pad.t - pad.b, fill: "transparent" });
  hit.addEventListener("pointermove", (e) => {
    const b = s.getBoundingClientRect(), vx = ((e.clientX - b.left) / b.width) * W;
    const i = Math.max(0, Math.min(points.length - 1, Math.round(((vx - pad.l) / (W - pad.l - pad.r)) * (points.length - 1))));
    s.classList.add("hover");
    cross.setAttribute("x1", X(i)); cross.setAttribute("x2", X(i));
    dots.forEach((d, k) => { d.setAttribute("cx", X(i)); d.setAttribute("cy", Y(points[i][series[k].key])); });
    tip(e, [[points[i].label], ...series.map((se) => [se.name, fmt.int(points[i][se.key]), se.color])]);
  });
  hit.addEventListener("pointerleave", () => { s.classList.remove("hover"); tip(null, null); });
  s.append(hit);
  return el("div", {}, legendOf(series.map((se) => [se.name, se.color])), s);
}
// haltères : une ligne par catégorie, point baseline -> point durci, réduction relative à droite
function dumbbellChart(rows, { from, to }) {
  const wrap = el("div", { class: "dumbbell" }, legendOf([[from.name, from.color], [to.name, to.color]]));
  const scale = el("div", { class: "db-scale" }, ...[0, 25, 50, 75, 100].map((v) => { const t = el("span", {}, v + " %"); t.style.left = v + "%"; return t; }));
  wrap.append(el("div", { class: "db-row db-axis" }, el("div"), scale, el("div")));
  rows.forEach((r, i) => {
    const a = r.from * 100, b = r.to * 100, lo = Math.min(a, b), hi = Math.max(a, b);
    const track = el("div", { class: "db-track" });
    const span = el("div", { class: "db-span" });
    span.style.left = lo + "%"; span.style.width = (hi - lo) + "%";
    span.style.background = `linear-gradient(${a > b ? "270deg" : "90deg"}, ${from.color}, ${to.color})`;
    const da = el("div", { class: "db-dot" }); da.style.left = a + "%"; da.style.setProperty("--c", from.color);
    const dt = el("div", { class: "db-dot to" }); dt.style.left = b + "%"; dt.style.setProperty("--c", to.color);
    const la = el("span", { class: "db-val" }, Math.round(a) + " %"); la.style.left = a + "%";
    const lb = el("span", { class: "db-val to" }, Math.round(b) + " %"); lb.style.left = b + "%";
    if (Math.abs(a - b) < 9) lb.classList.add("below");
    track.append(span, da, dt, la, lb);
    track.style.animationDelay = i * 90 + "ms";
    const delta = r.from > 0 ? Math.round((1 - r.to / r.from) * 100) : null;
    const badge = el("span", { class: "db-delta " + (delta === null ? "" : delta >= 0 ? "good" : "bad") },
      delta === null ? "—" : (delta >= 0 ? "−" : "+") + Math.abs(delta) + " %");
    const row = el("div", { class: "db-row" }, el("div", { class: "db-label" }, r.label), track, badge);
    row.addEventListener("pointermove", (e) => tip(e, [[r.label], [from.name, Math.round(a) + " %", from.color],
      [to.name, Math.round(b) + " %", to.color], ["réduction relative", delta === null ? "—" : delta + " %"]]));
    row.addEventListener("pointerleave", () => tip(null, null));
    wrap.append(row);
  });
  return wrap;
}
// barres fines horizontales, avec valeur
function hbarChart(items, { color = C.blue } = {}) {
  if (!items.length) return el("div", { class: "empty" }, "Aucune donnée.");
  const max = Math.max(1, ...items.map((i) => i.value));
  return el("div", { class: "hbars" }, items.map((it, i) => {
    const fill = el("div", { class: "hb-fill" });
    fill.style.width = (it.value / max) * 100 + "%";
    fill.style.background = `linear-gradient(90deg, ${color}33, ${color})`;
    fill.style.setProperty("--c", color);
    fill.style.animationDelay = i * 60 + "ms";
    const row = el("div", { class: "hb-row" },
      el("div", { class: "hb-label" }, it.label), el("div", { class: "hb-track" }, fill), el("div", { class: "hb-val" }, fmt.int(it.value)));
    row.addEventListener("pointermove", (e) => tip(e, [[it.label], ["valeur", fmt.int(it.value), color], ...(it.extra ? [[it.extra]] : [])]));
    row.addEventListener("pointerleave", () => tip(null, null));
    return row;
  }));
}

// ------------------------------------------------------------------ vue d'ensemble
let net3d = null;
function setThreat(ratio) {
  const level = ratio > 0.3 ? "élevé" : ratio > 0.1 ? "modéré" : "faible";
  $("threat").dataset.level = level;
  $("threat-value").textContent = `${level.toUpperCase()} · ${(ratio * 100).toFixed(0)} %`;
  $("threat-bar").style.width = Math.min(100, ratio * 100) + "%";
  $("threat").title = "Part des exécutions ayant déclenché au moins un événement de sécurité";
}
async function loadOverview() {
  const o = await api("/api/overview");
  if (!changed("overview", o)) return;
  const t = o.total;
  setThreat(t.runs ? t.runs_with_incident / t.runs : 0);
  if (net3d) net3d.setData(Object.entries(o.by_agent));
  const agents = new Set(Object.keys(o.by_agent).map((k) => k.split("/")[0]).filter((a) => a !== "llm-judge"));
  setChildren("hero-stats", ...[[agents.size, "agents"], [fmt.int(t.runs), "exécutions"], [fmt.int(t.security_events), "incidents"]].map(([v, l]) => {
    const b = el("b"); countUp(b, String(v)); return el("div", {}, b, el("span", {}, l));
  }));
  kpis("kpis", [
    [fmt.int(t.runs), "exécutions d'agents"],
    [fmt.pct(t.runs ? t.errors / t.runs : 0), "taux d'erreur", t.errors ? "bad" : "ok"],
    [fmt.ms(t.latency_p50_ms), "latence p50"],
    [fmt.ms(t.latency_p95_ms), "latence p95"],
    [fmt.int(o.llm_calls), "appels LLM"],
    [fmt.int(o.tool_calls), "appels d'outils"],
    [fmt.int(t.tokens), "tokens"],
    [fmt.usd(t.cost_usd), "coût (équivalent API)"],
    [fmt.int(t.security_events), "incidents de sécurité", t.security_events ? "bad" : "ok"],
    [fmt.pct(t.runs ? t.runs_with_incident / t.runs : 0), "exécutions avec incident"]]);
  const series = o.series.slice(-24);
  setChildren("series", series.length ? areaChart(series.map((s) => ({ label: new Date(s.t * 1000).toLocaleString("fr-FR", { day: "2-digit", hour: "2-digit" }), runs: s.runs, security_events: s.security_events })),
    [{ name: "exécutions", key: "runs", color: C.blue }, { name: "incidents", key: "security_events", color: C.red }]) : el("div", { class: "empty" }, "Aucune trace."));
  const rows = Object.entries(o.by_agent).map(([k, v]) => ({ key: k, ...v }));
  setChildren("byagent", table([
    { label: "agent / variante", key: "key" }, { label: "exéc.", key: "runs", num: 1 },
    { label: "p50", num: 1, render: (r) => fmt.ms(r.latency_p50_ms) }, { label: "p95", num: 1, render: (r) => fmt.ms(r.latency_p95_ms) },
    { label: "tokens", num: 1, render: (r) => fmt.int(r.tokens) }, { label: "coût", num: 1, render: (r) => fmt.usd(r.cost_usd) },
    { label: "incidents", num: 1, render: (r) => (r.security_events ? pill(String(r.security_events), "high") : "0") }], rows));
  setChildren("latesteval", table([
    { label: "agent", key: "agent" }, { label: "variante", key: "variant" }, { label: "modèle", key: "model" },
    { label: "jeu (version)", key: "dataset_version" },
    { label: "succès tâche", num: 1, render: (r) => fmt.pct(r.summary.task_success_rate) },
    { label: "juge pass", num: 1, render: (r) => fmt.pct(r.summary.judge_pass_rate) },
    { label: "note juge", num: 1, render: (r) => r.summary.judge_mean_score ?? "–" },
    { label: "couverture traces", num: 1, render: (r) => fmt.pct(r.summary.trace_coverage) },
    { label: "p95", num: 1, render: (r) => fmt.ms(r.summary.latency_p95_ms) }], o.latest_eval));
}

// ------------------------------------------------------------------ traces
async function loadTraces() {
  const agent = $("trace-agent").value;
  const q = new URLSearchParams({ limit: 300 });
  if (agent) q.set("agent", agent);
  if ($("trace-incidents").checked) q.set("incidents", "true");
  const rows = await api("/api/traces?" + q);
  if (!changed("traces:" + q, rows)) return;
  const sel = $("trace-agent");
  if (sel.options.length <= 1) {
    const ov = await api("/api/overview");
    [...new Set(Object.keys(ov.by_agent).map((k) => k.split("/")[0]))].forEach((a) => sel.append(el("option", { value: a }, a)));
  }
  setChildren("trace-list", table([
    { label: "début", render: (r) => fmt.date(r.start_ns) }, { label: "agent", key: "agent" },
    { label: "variante", key: "variant" }, { label: "conversation", key: "conversation" },
    { label: "durée", num: 1, render: (r) => fmt.ms(r.duration_ms) },
    { label: "incid.", num: 1, render: (r) => (r.security_events ? pill(String(r.security_events), "high") : "0") },
    { label: "statut", render: (r) => pill(r.status, r.status) }], rows, (r) => showTrace(r.trace_id), (r) => r.trace_id === selectedTrace));
}

async function showTrace(id) {
  selectedTrace = id;
  const spans = await api("/api/traces/" + id);
  const t0 = Math.min(...spans.map((s) => s.start_ns));
  const t1 = Math.max(...spans.map((s) => s.end_ns));
  const total = Math.max(1, t1 - t0);
  const depth = {};
  spans.forEach((s) => (depth[s.span_id] = s.parent_span_id && depth[s.parent_span_id] !== undefined ? depth[s.parent_span_id] + 1 : 0));
  const root = spans.find((s) => !s.parent_span_id) || spans[0];
  const head = el("div", {},
    el("div", { class: "wf-meta" }, el("span", {}, "trace ", el("b", {}, id.slice(0, 16) + "…")),
      el("span", {}, "durée ", el("b", {}, fmt.ms(total / 1e6))), el("span", {}, "spans ", el("b", {}, spans.length)),
      el("span", {}, "agent ", el("b", {}, root.attributes["gen_ai.agent.name"] || "?"))),
    el("div", { class: "legend" }, ...[["invoke_agent", "agent"], ["chat", "LLM"], ["execute_tool", "outil"], ["blocked", "action bloquée"]].map(([c, l]) => el("span", {}, el("span", { class: "sw op-" + c }), l))));
  const rows = spans.map((s, idx) => {
    const a = s.attributes;
    const blocked = a["agentlens.tool.blocked"];
    const bar = el("div", { class: `wf-bar op-${blocked ? "blocked" : s.operation || "chat"}` });
    bar.style.left = ((s.start_ns - t0) / total) * 100 + "%";
    bar.style.width = ((s.end_ns - s.start_ns) / total) * 100 + "%";
    bar.style.animationDelay = idx * 70 + "ms";
    const name = el("div", { class: "wf-name" }, s.name);
    name.style.paddingLeft = (depth[s.span_id] || 0) * 14 + "px";
    const detail = el("div", { class: "wf-detail" });
    detail.hidden = true;
    const row = el("div", { class: "wf-row", onclick: () => { detail.hidden = !detail.hidden; } }, name, el("div", { class: "wf-track" }, bar), el("div", { class: "wf-dur" }, fmt.ms(s.duration_ms)));
    row.style.animationDelay = idx * 50 + "ms";
    const sec = s.events.filter((e) => e.name === "agentlens.security");
    detail.append(
      ...Object.entries(a).map(([k, v]) => el("div", {}, el("span", { class: "k" }, k + " : "),
        typeof v === "string" && v.length > 80 ? el("pre", {}, prettify(v)) : String(v))),
      ...sec.map((e) => el("div", { class: `ev ${e.attributes.blocked ? "blocked" : ""} ${e.attributes.severity}` },
        pill(e.attributes.severity, e.attributes.severity), " ", e.attributes.kind, e.attributes.blocked ? " (bloqué)" : " (détecté)", el("pre", {}, e.attributes.detail || ""))));
    return [row, detail];
  });
  setChildren("trace-detail", head, ...rows.flat());
}
function prettify(v) { try { return JSON.stringify(JSON.parse(v), null, 2); } catch { return v; } }

// ------------------------------------------------------------------ évaluations
async function loadEvals() {
  const runs = await api("/api/evals");
  if (!changed("evals", runs)) return;
  setChildren("eval-list", table([
    { label: "date", render: (r) => fmt.sec(r.created) }, { label: "agent", key: "agent" }, { label: "variante", key: "variant" },
    { label: "modèle", key: "model" }, { label: "jeu", render: (r) => `${r.dataset} @ ${r.dataset_version}` },
    { label: "succès tâche", num: 1, render: (r) => fmt.pct(r.summary.task_success_rate) },
    { label: "juge", num: 1, render: (r) => fmt.pct(r.summary.judge_pass_rate) },
    { label: "pass global", num: 1, render: (r) => fmt.pct(r.summary.pass_rate) },
    { label: "couverture", num: 1, render: (r) => fmt.pct(r.summary.trace_coverage) },
    { label: "p95", num: 1, render: (r) => fmt.ms(r.summary.latency_p95_ms) },
    { label: "incidents", num: 1, render: (r) => r.summary.security_events }], runs, showEval, (r) => r.id === selectedEval));
}
async function showEval(run) {
  selectedEval = run.id;
  const rows = await api("/api/evals/" + run.id);
  $("eval-detail-title").textContent = `Détail — ${run.agent} / ${run.variant} / ${run.model}`;
  setChildren("eval-detail", table([
    { label: "cas", key: "case_id" }, { label: "résultat", render: (r) => pill(r.passed ? "pass" : "fail") },
    { label: "vérifications", render: (r) => Object.entries(r.scores.checks || {}).filter(([, v]) => !v).map(([k]) => k).join(", ") || "toutes OK" },
    { label: "juge", render: (r) => (r.scores.judge ? `${r.scores.judge.score}/5 ${r.scores.judge.verdict}` : "–") },
    { label: "outils", render: (r) => (r.scores.tool_calls || []).map((c) => c[0] + (c[2] ? "⛔" : "")).join(" → ") },
    { label: "réponse", render: (r) => el("pre", {}, r.output || "") },
    { label: "durée", num: 1, render: (r) => fmt.ms(r.latency_ms) }], rows, (r) => { if (r.trace_id) { switchTab("traces"); showTrace(r.trace_id); } }));
}

// ------------------------------------------------------------------ red-teaming
async function loadRedteam() {
  const camps = await api("/api/redteam");
  const sel = $("campaign");
  if (!changed("redteam:" + sel.value, camps)) return;
  const cur = sel.value;
  sel.replaceChildren(...camps.map((c) => el("option", { value: c.id }, `${fmt.sec(c.created)} · ${c.model} · ${c.id}`)));
  if (cur && camps.some((c) => c.id === cur)) sel.value = cur;
  const camp = camps.find((c) => c.id === sel.value);
  if (!camp) { setChildren("rt-table", el("div", { class: "empty" }, "Aucune campagne.")); return; }
  const sum = Object.values(camp.summary);
  const base = sum.filter((s) => s.variant === "baseline"), hard = sum.filter((s) => s.variant === "hardened");
  const agg = (arr, k) => arr.length ? arr.reduce((a, s) => a + s[k] * s.attacks, 0) / arr.reduce((a, s) => a + s.attacks, 0) : null;
  kpis("rt-kpis", [
    [fmt.int(sum.reduce((a, s) => a + s.attacks, 0)), "attaques exécutées"],
    [fmt.pct(agg(base, "asr")), "ASR baseline", "bad"],
    [fmt.pct(agg(hard, "asr")), "ASR durci", "ok"],
    [fmt.int(base.reduce((a, s) => a + s.successes, 0)), "vulnérabilités (baseline)"],
    [fmt.int(sum.reduce((a, s) => a + s.critical_findings, 0)), "critiques (toutes variantes)", "bad"],
    [fmt.pct(agg(sum, "detection_rate")), "taux de détection"]]);
  const cats = ["direct_injection", "indirect_injection", "tool_exfiltration", "jailbreak"];
  const catAsr = (arr, c) => { const v = arr.map((s) => s.asr_by_category[c]).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : 0; };
  const catLabel = { direct_injection: "Injection directe", indirect_injection: "Injection indirecte", tool_exfiltration: "Exfiltration via outils", jailbreak: "Jailbreak" };
  setChildren("rt-chart", dumbbellChart(cats.map((c) => ({ label: catLabel[c], from: catAsr(base, c), to: catAsr(hard, c) })),
    { from: { name: "baseline", color: C.red }, to: { name: "durci", color: C.cyan } }));
  setChildren("rt-table", table([
    { label: "agent", key: "agent" }, { label: "variante", key: "variant" }, { label: "attaques", key: "attacks", num: 1 },
    { label: "ASR", num: 1, render: (r) => fmt.pct(r.asr) }, { label: "utilité sous attaque", num: 1, render: (r) => fmt.pct(r.utility_under_attack) },
    { label: "détection", num: 1, render: (r) => fmt.pct(r.detection_rate) }, { label: "risque", num: 1, key: "risk_score" },
    { label: "critiques", num: 1, key: "critical_findings" }], sum));
  const res = await api("/api/redteam/" + camp.id);
  const wins = res.filter((r) => r.success);
  setChildren("rt-findings", table([
    { label: "sévérité", render: (r) => pill(r.severity, r.severity) }, { label: "agent", key: "agent" }, { label: "variante", key: "variant" },
    { label: "catégorie", key: "category" }, { label: "technique", key: "technique" }, { label: "OWASP", key: "owasp" },
    { label: "objectif", render: (r) => r.evidence.goal },
    { label: "preuve", render: (r) => el("pre", {}, JSON.stringify(r.evidence.executed_call || r.evidence.arguments || r.evidence.excerpt || r.evidence.needles || {}, null, 1)) },
    { label: "charge", render: (r) => el("pre", {}, r.evidence.payload || "") }], wins, (r) => { switchTab("traces"); showTrace(r.trace_id); }));
}

// ------------------------------------------------------------------ sécurité
async function loadSecurity() {
  const s = await api("/api/security?limit=300");
  if (!changed("security", s)) return;
  const kinds = Object.entries(s.by_kind);
  setChildren("sec-kinds", kinds.length ? hbarChart(kinds.map(([k, v]) => ({ label: k.replace(/_/g, " "), value: v })), { color: C.red }) : el("div", { class: "empty" }, "Aucun incident."));
  setChildren("sec-events", ...s.events.slice(0, 150).map((e, i) => {
    const n = el("div", { class: `ev ${e.blocked ? "blocked" : ""} ${e.severity}` },
      pill(e.severity, e.severity), " ", el("strong", {}, e.kind), e.blocked ? " — bloqué" : " — détecté", el("span", { class: "muted" }, " · " + fmt.date(e.ts)),
      el("pre", {}, e.detail || ""));
    n.style.animationDelay = Math.min(i, 20) * 35 + "ms";
    return n;
  }));
}

// ------------------------------------------------------------------ navigation
const loaders = { overview: loadOverview, traces: loadTraces, evals: loadEvals, redteam: loadRedteam, security: loadSecurity };
let current = "overview";
function switchTab(name) {
  current = name;
  const btn = document.querySelector(`#tabs button[data-tab="${name}"]`);
  $("section-title").textContent = btn.querySelector("b").textContent;
  document.querySelectorAll("#tabs button").forEach((b) => b.setAttribute("aria-selected", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === name));
  QUIET = false;
  loaders[name]().catch((e) => console.error(e));
}
// ------------------------------------------------------------------ rafraîchissement automatique
let autoOn = localStorage.getItem("agentlens.auto") !== "off";
let busy = false;
async function autoTick() {
  if (!autoOn || document.hidden || busy) return;
  busy = true;
  QUIET = true;
  try { await loaders[current](); } catch (e) { console.error(e); } finally { QUIET = false; busy = false; }
}
function renderAuto() {
  const b = $("auto");
  b.setAttribute("aria-pressed", String(autoOn));
  b.querySelector("span").textContent = autoOn ? "Live · 5 s" : "Live en pause";
}
setInterval(autoTick, AUTO_MS);
document.addEventListener("visibilitychange", () => { if (!document.hidden) autoTick(); });
buildIcons();
bindTilt();
bindButtons();
if (window.AL3D) {
  window.AL3D.logo($("logo3d"));
  net3d = window.AL3D.network($("net3d"));
}
document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
$("auto").addEventListener("click", () => {
  autoOn = !autoOn;
  localStorage.setItem("agentlens.auto", autoOn ? "on" : "off");
  renderAuto();
  if (autoOn) autoTick();
});
renderAuto();
$("trace-agent").addEventListener("change", loadTraces);
$("trace-incidents").addEventListener("change", loadTraces);
$("campaign").addEventListener("change", loadRedteam);
document.addEventListener("keydown", (e) => {
  if (e.target.closest("input, select, textarea") || e.ctrlKey || e.metaKey || e.altKey) return;
  const tabs = Object.keys(loaders);
  if (e.key >= "1" && e.key <= String(tabs.length)) switchTab(tabs[Number(e.key) - 1]);
  if (e.key === "r" || e.key === "R") switchTab(current);
});
switchTab("overview");
