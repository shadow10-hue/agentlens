// AgentLens — mini moteur 3D sur <canvas> (aucune dépendance, compatible CSP stricte).
// window.AL3D.logo(canvas)      : icosaèdre filaire en rotation (logo)
// window.AL3D.network(canvas)   : réseau 3D agents/outils autour d'un noyau, paquets animés, alertes
"use strict";
(function () {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const PHI = (1 + Math.sqrt(5)) / 2;

  function icosahedron(r) {
    const v = [[-1, PHI, 0], [1, PHI, 0], [-1, -PHI, 0], [1, -PHI, 0], [0, -1, PHI], [0, 1, PHI],
      [0, -1, -PHI], [0, 1, -PHI], [PHI, 0, -1], [PHI, 0, 1], [-PHI, 0, -1], [-PHI, 0, 1]];
    const n = Math.hypot(1, PHI);
    const verts = v.map(([x, y, z]) => [(x / n) * r, (y / n) * r, (z / n) * r]);
    const edges = [];
    for (let i = 0; i < 12; i++) for (let j = i + 1; j < 12; j++) {
      const d = Math.hypot(v[i][0] - v[j][0], v[i][1] - v[j][1], v[i][2] - v[j][2]);
      if (Math.abs(d - 2) < 1e-6) edges.push([i, j]);
    }
    return { verts, edges };
  }

  function rot([x, y, z], ax, ay) {
    const cy = Math.cos(ay), sy = Math.sin(ay);
    let x1 = x * cy + z * sy, z1 = -x * sy + z * cy;
    const cx = Math.cos(ax), sx = Math.sin(ax);
    return [x1, y * cx - z1 * sx, y * sx + z1 * cx];
  }

  class Stage {
    constructor(canvas) {
      this.c = canvas; this.g = canvas.getContext("2d");
      this.mx = 0; this.my = 0; this.t = 0; this.running = true;
      this.resize = this.resize.bind(this);
      new ResizeObserver(this.resize).observe(canvas);
      this.resize();
      canvas.addEventListener("pointermove", (e) => {
        const b = canvas.getBoundingClientRect();
        this.mx = ((e.clientX - b.left) / b.width - 0.5) * 2;
        this.my = ((e.clientY - b.top) / b.height - 0.5) * 2;
      });
      canvas.addEventListener("pointerleave", () => { this.mx = 0; this.my = 0; });
      document.addEventListener("visibilitychange", () => { this.running = !document.hidden; if (this.running) this.loop(); });
      this.loop = this.loop.bind(this);
      requestAnimationFrame(this.loop);
    }
    resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const b = this.c.getBoundingClientRect();
      this.w = Math.max(1, b.width); this.h = Math.max(1, b.height);
      this.c.width = this.w * dpr; this.c.height = this.h * dpr;
      this.g.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (reduce) this.frame();
    }
    project(p, fov, cx, cy) {
      const s = fov / (fov + p[2]);
      return [cx + p[0] * s, cy + p[1] * s, s, p[2]];
    }
    loop(ts) {
      if (!this.running) return;
      this.t = (ts || 0) / 1000;
      this.frame();
      if (!reduce) requestAnimationFrame(this.loop);
    }
  }

  // ---------------------------------------------------------------- logo
  class Logo extends Stage {
    constructor(c) { super(c); this.geo = icosahedron(1); }
    frame() {
      const { g, w, h, t } = this; const r = Math.min(w, h) * 0.42;
      g.clearRect(0, 0, w, h);
      const ay = t * 0.6, ax = 0.5 + Math.sin(t * 0.4) * 0.25;
      const pts = this.geo.verts.map((v) => this.project(rot(v.map((k) => k * r), ax, ay), r * 4, w / 2, h / 2));
      for (const [i, j] of this.geo.edges) {
        const a = pts[i], b = pts[j];
        const depth = (a[3] + b[3]) / (2 * r);
        g.strokeStyle = `rgba(94, 231, 255, ${0.35 + (1 - depth) * 0.35})`;
        g.lineWidth = 1;
        g.beginPath(); g.moveTo(a[0], a[1]); g.lineTo(b[0], b[1]); g.stroke();
      }
      for (const p of pts) {
        g.fillStyle = "#9fd0ff";
        g.beginPath(); g.arc(p[0], p[1], 1.3 * p[2], 0, Math.PI * 2); g.fill();
      }
    }
  }

  // ---------------------------------------------------------------- réseau
  class Network extends Stage {
    constructor(c) {
      super(c);
      this.core = icosahedron(1);
      this.agents = [];
      this.packets = [];
      this.stars = Array.from({ length: 140 }, () => [(Math.random() - .5) * 2, (Math.random() - .5) * 2, Math.random()]);
    }
    setData(entries) {
      // entries : [[clé "agent/variante", {runs, security_events}], ...] -> regroupement par agent
      const by = {};
      for (const [k, v] of entries) {
        const a = k.split("/")[0];
        if (a === "llm-judge") continue;
        by[a] = by[a] || { name: a, runs: 0, sec: 0 };
        by[a].runs += v.runs; by[a].sec += v.security_events;
      }
      const list = Object.values(by).sort((x, y) => y.runs - x.runs).slice(0, 8);
      const n = Math.max(1, list.length);
      this.agents = list.map((a, i) => ({
        ...a, ang: (i / n) * Math.PI * 2, tools: 3 + (a.name.length % 3),
        alert: a.runs ? a.sec / a.runs : 0,
      }));
    }
    frame() {
      const { g, w, h, t } = this;
      g.clearRect(0, 0, w, h);
      const R = Math.min(w * 0.29, h * 0.5);
      const cx = w * 0.5, cy = h * 0.52, fov = R * 3.2;
      const ay = t * 0.18 + this.mx * 0.35, ax = -0.42 + this.my * 0.18;

      // champ d'étoiles en parallaxe
      for (const [sx, sy, sz] of this.stars) {
        const px = cx + (sx * w * 0.6) + this.mx * 12 * sz, py = cy + (sy * h * 0.6) + this.my * 8 * sz;
        g.fillStyle = `rgba(150, 190, 255, ${0.08 + sz * 0.25})`;
        g.fillRect(px, py, 1 + sz, 1 + sz);
      }

      // orbite (ellipse 3D)
      g.strokeStyle = "rgba(61, 139, 255, .18)"; g.lineWidth = 1; g.beginPath();
      for (let k = 0; k <= 96; k++) {
        const a = (k / 96) * Math.PI * 2;
        const p = this.project(rot([Math.cos(a) * R, 0, Math.sin(a) * R], ax, ay), fov, cx, cy);
        k ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1]);
      }
      g.stroke();

      // noyau
      const cr = R * 0.26;
      const core = this.core.verts.map((v) => this.project(rot(v.map((k) => k * cr), ax + t * 0.3, ay * 2.2), fov, cx, cy));
      const glow = g.createRadialGradient(cx, cy, 0, cx, cy, cr * 1.8);
      glow.addColorStop(0, "rgba(61, 139, 255, .35)"); glow.addColorStop(1, "rgba(61, 139, 255, 0)");
      g.fillStyle = glow; g.beginPath(); g.arc(cx, cy, cr * 1.8, 0, Math.PI * 2); g.fill();
      for (const [i, j] of this.core.edges) {
        g.strokeStyle = "rgba(140, 200, 255, .55)";
        g.beginPath(); g.moveTo(core[i][0], core[i][1]); g.lineTo(core[j][0], core[j][1]); g.stroke();
      }

      // agents + outils
      const nodes = [];
      for (const a of this.agents) {
        const pos = [Math.cos(a.ang) * R, Math.sin(a.ang * 2 + t * 0.6) * R * 0.08, Math.sin(a.ang) * R];
        const P = this.project(rot(pos, ax, ay), fov, cx, cy);
        nodes.push({ a, P, pos });
        for (let k = 0; k < a.tools; k++) {
          const ta = (k / a.tools) * Math.PI * 2 + t * (0.8 + k * 0.1);
          const tp = [pos[0] + Math.cos(ta) * R * 0.16, pos[1] + Math.sin(ta) * R * 0.16, pos[2] + Math.sin(ta + 1) * R * 0.08];
          const T = this.project(rot(tp, ax, ay), fov, cx, cy);
          g.strokeStyle = "rgba(94, 231, 255, .12)";
          g.beginPath(); g.moveTo(P[0], P[1]); g.lineTo(T[0], T[1]); g.stroke();
          g.fillStyle = "rgba(94, 231, 255, .7)";
          g.beginPath(); g.arc(T[0], T[1], 1.6 * T[2], 0, Math.PI * 2); g.fill();
        }
      }
      // liens noyau -> agents + paquets
      for (const { a, P } of nodes) {
        const lg = g.createLinearGradient(cx, cy, P[0], P[1]);
        lg.addColorStop(0, "rgba(61, 139, 255, .05)");
        lg.addColorStop(1, a.alert > 0.15 ? "rgba(255, 77, 106, .5)" : "rgba(94, 231, 255, .45)");
        g.strokeStyle = lg; g.lineWidth = 1.2 * P[2];
        g.beginPath(); g.moveTo(cx, cy); g.lineTo(P[0], P[1]); g.stroke();
        for (let k = 0; k < 3; k++) {
          const f = (t * 0.45 + k / 3 + a.ang) % 1;
          const x = cx + (P[0] - cx) * f, y = cy + (P[1] - cy) * f;
          g.fillStyle = a.alert > 0.15 && k === 0 ? "#ff4d6a" : "#bfe6ff";
          g.beginPath(); g.arc(x, y, 1.8, 0, Math.PI * 2); g.fill();
        }
      }
      // nœuds triés par profondeur
      nodes.sort((p, q) => q.P[3] - p.P[3]);
      g.font = "500 11px 'Cascadia Mono', Consolas, monospace";
      for (const { a, P } of nodes) {
        const s = P[2], hot = a.alert > 0.15;
        const base = hot ? "255, 77, 106" : "94, 231, 255";
        if (hot) {
          const pr = 10 + ((t * 30) % 22);
          g.strokeStyle = `rgba(${base}, ${1 - ((t * 30) % 22) / 22})`;
          g.beginPath(); g.arc(P[0], P[1], pr * s, 0, Math.PI * 2); g.stroke();
        }
        const rg = g.createRadialGradient(P[0], P[1], 0, P[0], P[1], 16 * s);
        rg.addColorStop(0, `rgba(${base}, .9)`); rg.addColorStop(1, `rgba(${base}, 0)`);
        g.fillStyle = rg; g.beginPath(); g.arc(P[0], P[1], 16 * s, 0, Math.PI * 2); g.fill();
        g.fillStyle = "#ffffff"; g.beginPath(); g.arc(P[0], P[1], 3.2 * s, 0, Math.PI * 2); g.fill();
        const stat = `${a.runs} exéc · ${a.sec} incid.`;
        const tw = Math.max(g.measureText(a.name).width, g.measureText(stat).width) + 12;
        let left = P[0] < cx;                         // étiquette vers l'extérieur de l'orbite...
        if (left && P[0] - 14 * s - tw < 4) left = false;          // ...sauf si elle sortirait du cadre
        if (!left && P[0] + 14 * s + tw > w - 4) left = true;
        g.textAlign = left ? "right" : "left";
        const lx = P[0] + (left ? -14 : 14) * s;
        g.fillStyle = "rgba(5, 9, 22, .72)";
        g.beginPath();
        g.roundRect(left ? lx - tw + 6 : lx - 6, P[1] - 10 * s - 13, tw, 32, 6);
        g.fill();
        g.fillStyle = `rgba(226, 236, 255, ${0.55 + s * 0.4})`;
        g.fillText(a.name, lx, P[1] - 10 * s);
        g.fillStyle = `rgba(${base}, .85)`;
        g.fillText(stat, lx, P[1] - 10 * s + 14);
        g.textAlign = "left";
      }
    }
  }

  window.AL3D = {
    logo: (c) => new Logo(c),
    network: (c) => new Network(c),
  };
})();
