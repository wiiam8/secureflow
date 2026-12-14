/* SecureFlow FX — the "alive" layer. Dependency-free, CSP-safe (no inline code; canvas + CSSOM only).
   Everything here is decorative or a visual encoding of real data passed through <script type="application/json">.
   Honors prefers-reduced-motion (draws one still frame) and pauses when off-screen or when the tab is hidden. */
(function () {
  "use strict";
  var doc = document;
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var TAU = Math.PI * 2;

  /* ---------- palette (re-read on theme change) ---------- */
  function cssv(n) { return getComputedStyle(doc.documentElement).getPropertyValue(n).trim(); }
  function toRgb(c) {
    var m;
    c = (c || "").trim();
    if ((m = /^#([0-9a-f]{6})$/i.exec(c))) return [parseInt(m[1].slice(0, 2), 16), parseInt(m[1].slice(2, 4), 16), parseInt(m[1].slice(4), 16)];
    if ((m = /^#([0-9a-f]{3})$/i.exec(c))) return [17 * parseInt(m[1][0], 16), 17 * parseInt(m[1][1], 16), 17 * parseInt(m[1][2], 16)];
    if ((m = /rgba?\(([^)]+)\)/.exec(c))) { var p = m[1].split(","); return [+p[0], +p[1], +p[2]]; }
    return [217, 178, 76];
  }
  var P = {};
  function readPalette() {
    P.light = doc.documentElement.getAttribute("data-bs-theme") === "light";
    P.gold = toRgb(cssv("--sf-gold")); P.goldHi = toRgb(cssv("--sf-gold-hi"));
    P.burg = toRgb(cssv("--sf-burg")); P.burgHi = toRgb(cssv("--sf-burg-hi"));
    P.ink = toRgb(cssv("--sf-ink")); P.block = toRgb(cssv("--sf-block")); P.pass = toRgb(cssv("--sf-pass"));
    P.warn = toRgb(cssv("--sf-warn")); P.err = toRgb(cssv("--sf-error"));
    P.line = P.light ? P.burg : P.gold;           // structural strokes: burgundy on cream, gold on wine
    P.glow = P.light ? P.burgHi : P.goldHi;
  }
  function rgba(c, a) { return "rgba(" + (c[0] | 0) + "," + (c[1] | 0) + "," + (c[2] | 0) + "," + a + ")"; }
  var SEV = { Critical: [179, 18, 46], High: [224, 80, 58], Medium: [232, 160, 32], Low: [90, 143, 208], Info: [138, 138, 149] };
  readPalette();
  window.addEventListener("sf-theme", readPalette);

  /* ---------- seeded PRNG so a given dataset always draws the same radar ---------- */
  function rng(seed) { var s = seed >>> 0 || 1; return function () { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; }; }

  /* ---------- canvas plumbing ---------- */
  function stage(canvas) {
    var st = { canvas: canvas, ctx: canvas.getContext("2d"), w: 0, h: 0, dpr: 1 };
    function size() {
      var r = canvas.getBoundingClientRect();
      st.dpr = Math.min(window.devicePixelRatio || 1, 2);
      st.w = Math.max(1, r.width); st.h = Math.max(1, r.height);
      canvas.width = Math.round(st.w * st.dpr); canvas.height = Math.round(st.h * st.dpr);
      st.ctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
      if (st.onresize) st.onresize(st.w, st.h);
    }
    if ("ResizeObserver" in window) new ResizeObserver(size).observe(canvas); else window.addEventListener("resize", size);
    size();
    return st;
  }
  function run(st, draw, opts) {
    opts = opts || {};
    var visible = opts.always ? true : false, raf = 0, last = 0, t = 0;
    function frame(now) {
      raf = 0;
      if (!visible || doc.hidden) return;
      var dt = Math.min(0.05, (now - (last || now)) / 1000); last = now; t += dt;
      draw(st.ctx, st.w, st.h, t, dt);
      raf = requestAnimationFrame(frame);
    }
    function kick() { if (!raf && visible && !doc.hidden) { last = 0; raf = requestAnimationFrame(frame); } }
    if (reduce) { draw(st.ctx, st.w, st.h, opts.still || 4, 0); window.addEventListener("sf-theme", function () { draw(st.ctx, st.w, st.h, opts.still || 4, 0); }); return; }
    if (opts.always || !("IntersectionObserver" in window)) visible = true;
    else new IntersectionObserver(function (es) { visible = es[0].isIntersecting; kick(); }, { threshold: 0 }).observe(st.canvas);
    doc.addEventListener("visibilitychange", kick);
    kick();
  }

  /* pointer shared by all effects */
  var ptr = { x: -9999, y: -9999, on: false };
  window.addEventListener("pointermove", function (e) { ptr.x = e.clientX; ptr.y = e.clientY; ptr.on = true; }, { passive: true });
  doc.addEventListener("pointerleave", function () { ptr.on = false; });

  /* =====================================================================================
     1. THREAT NETWORK — the page background. Nodes = assets, gold packets = scan data,
        red flashes = threats detected, which are then neutralised (gold ripple).
     ===================================================================================== */
  function network(canvas, opts) {
    opts = opts || {};
    var boost = opts.boost || 1, st = stage(canvas), nodes = [], packets = [], rings = [], sweepY = -200;
    function seed() {
      var n = Math.round(Math.min(90, Math.max(26, (st.w * st.h) / 20000)) * (opts.density || 1)), r = rng(7);
      nodes = [];
      for (var i = 0; i < n; i++) nodes.push({ x: r() * st.w, y: r() * st.h, z: 0.25 + r() * 0.75, vx: (r() - 0.5) * 9, vy: (r() - 0.5) * 9, threat: 0, ok: 0, hub: r() < 0.12 });
    }
    st.onresize = seed;
    seed();
    var spawnT = 0, threatT = 2;
    function link(a, b) { return Math.hypot(a.x - b.x, a.y - b.y); }
    function draw(ctx, w, h, t, dt) {
      ctx.clearRect(0, 0, w, h);
      var L = P.line, reach = 150 + (w > 1100 ? 30 : 0), a0 = (P.light ? 0.2 : 0.16) * boost, i, j, n, m;
      for (i = 0; i < nodes.length; i++) {
        n = nodes[i];
        n.x += n.vx * dt * n.z; n.y += n.vy * dt * n.z;
        if (n.x < -20) n.x = w + 20; if (n.x > w + 20) n.x = -20; if (n.y < -20) n.y = h + 20; if (n.y > h + 20) n.y = -20;
        if (ptr.on) { var dx = n.x - ptr.x, dy = n.y - ptr.y, d = Math.hypot(dx, dy); if (d < 130 && d > 1) { n.x += (dx / d) * (130 - d) * 0.9 * dt; n.y += (dy / d) * (130 - d) * 0.9 * dt; } }
        n.threat = Math.max(0, n.threat - dt * 0.55); n.ok = Math.max(0, n.ok - dt * 0.9);
      }
      /* edges */
      ctx.lineWidth = 1;
      var edges = [];
      for (i = 0; i < nodes.length; i++) for (j = i + 1; j < nodes.length; j++) {
        var d2 = link(nodes[i], nodes[j]);
        if (d2 < reach) { var k = 1 - d2 / reach; ctx.strokeStyle = rgba(L, a0 * k * (0.5 + nodes[i].z * 0.5)); ctx.beginPath(); ctx.moveTo(nodes[i].x, nodes[i].y); ctx.lineTo(nodes[j].x, nodes[j].y); ctx.stroke(); if (d2 < reach * 0.7) edges.push([i, j]); }
      }
      /* cursor "scanner": links to the nearest nodes */
      if (ptr.on) {
        var near = [];
        for (i = 0; i < nodes.length; i++) { var dd = Math.hypot(nodes[i].x - ptr.x, nodes[i].y - ptr.y); if (dd < 230) near.push([dd, i]); }
        near.sort(function (a, b) { return a[0] - b[0]; });
        for (i = 0; i < Math.min(5, near.length); i++) {
          m = nodes[near[i][1]]; ctx.strokeStyle = rgba(P.glow, (P.light ? 0.5 : 0.42) * (1 - near[i][0] / 230)); ctx.beginPath(); ctx.moveTo(ptr.x, ptr.y); ctx.lineTo(m.x, m.y); ctx.stroke();
        }
      }
      /* packets travelling along edges */
      spawnT -= dt;
      if (spawnT <= 0 && edges.length) { var e = edges[(Math.random() * edges.length) | 0]; packets.push({ a: nodes[e[0]], b: nodes[e[1]], p: 0, s: 0.35 + Math.random() * 0.5 }); spawnT = (0.16 + Math.random() * 0.3) / boost; if (packets.length > 60) packets.shift(); }
      for (i = packets.length - 1; i >= 0; i--) {
        var pk = packets[i]; pk.p += pk.s * dt * 1.4;
        if (pk.p >= 1) { pk.b.ok = Math.max(pk.b.ok, 0.5); packets.splice(i, 1); continue; }
        var x = pk.a.x + (pk.b.x - pk.a.x) * pk.p, y = pk.a.y + (pk.b.y - pk.a.y) * pk.p;
        var tx = pk.a.x + (pk.b.x - pk.a.x) * Math.max(0, pk.p - 0.14), ty = pk.a.y + (pk.b.y - pk.a.y) * Math.max(0, pk.p - 0.14);
        var g = ctx.createLinearGradient(tx, ty, x, y); g.addColorStop(0, rgba(P.gold, 0)); g.addColorStop(1, rgba(P.goldHi, 0.9 * boost > 1 ? 1 : 0.9 * boost));
        ctx.strokeStyle = g; ctx.lineWidth = 1.6; ctx.beginPath(); ctx.moveTo(tx, ty); ctx.lineTo(x, y); ctx.stroke();
        ctx.fillStyle = rgba(P.light ? P.gold : P.goldHi, 0.95); ctx.beginPath(); ctx.arc(x, y, 1.9, 0, TAU); ctx.fill();
      }
      /* threat events: a node turns red, is contained, ripples gold */
      threatT -= dt;
      if (threatT <= 0 && nodes.length) { var tn = nodes[(Math.random() * nodes.length) | 0]; tn.threat = 1; rings.push({ n: tn, r: 0, c: "block" }); threatT = 2.4 + Math.random() * 3.2; setTimeout(function () { tn.ok = 1; rings.push({ n: tn, r: 0, c: "ok" }); }, 1500); }
      /* nodes */
      for (i = 0; i < nodes.length; i++) {
        n = nodes[i];
        var base = (n.hub ? 2.6 : 1.6) * (0.6 + n.z * 0.7), col = L, al = (0.3 + n.z * 0.4) * boost;
        if (n.threat > 0.02) { col = P.block; al = 0.9; base *= 1.4 + n.threat * 0.6; }
        else if (n.ok > 0.02) { col = P.glow; al = 0.95; base *= 1 + n.ok * 0.8; }
        ctx.fillStyle = rgba(col, Math.min(1, al)); ctx.beginPath(); ctx.arc(n.x, n.y, base, 0, TAU); ctx.fill();
        if (n.hub) { ctx.strokeStyle = rgba(L, 0.22 * boost); ctx.beginPath(); ctx.arc(n.x, n.y, base + 4, 0, TAU); ctx.stroke(); }
      }
      for (i = rings.length - 1; i >= 0; i--) {
        var rg = rings[i]; rg.r += dt * 55; var life = 1 - rg.r / 46;
        if (life <= 0) { rings.splice(i, 1); continue; }
        ctx.strokeStyle = rgba(rg.c === "block" ? P.block : P.glow, life * 0.8); ctx.lineWidth = 1.4; ctx.beginPath(); ctx.arc(rg.n.x, rg.n.y, 4 + rg.r, 0, TAU); ctx.stroke();
      }
      /* slow scanline */
      sweepY += dt * 70; if (sweepY > h + 220) sweepY = -220;
      var sg = ctx.createLinearGradient(0, sweepY - 110, 0, sweepY + 110);
      sg.addColorStop(0, rgba(P.glow, 0)); sg.addColorStop(0.5, rgba(P.glow, (P.light ? 0.07 : 0.065) * boost)); sg.addColorStop(1, rgba(P.glow, 0));
      ctx.fillStyle = sg; ctx.fillRect(0, sweepY - 110, w, 220);
    }
    run(st, draw, { always: true, still: 6 });
  }

  /* =====================================================================================
     2. THREAT RADAR — each blip is a REAL open finding (counts come from the database).
        Distance from the centre = severity (hotter, closer); angle = category sector.
     ===================================================================================== */
  var SECTORS = [["code", "CODE"], ["dependency", "DEPS"], ["secret", "SECRETS"], ["container", "CONTAINER"], ["config", "CONFIG"]];
  var SEV_R = { Critical: 0.24, High: 0.42, Medium: 0.6, Low: 0.77, Info: 0.9 };
  function radar(canvas, data, opts) {
    opts = opts || {};
    data = data || {};
    var st = stage(canvas), blips = [], r = rng(31), total = 0, speed = opts.speed || 0.9;
    var cats = data.categories || {}, sevs = data.severity || {};
    function build() {
      blips = []; total = 0;
      var catTotal = 0, k; SECTORS.forEach(function (s) { catTotal += cats[s[0]] || 0; });
      /* if only severity totals exist, spread over sectors evenly */
      SECTORS.forEach(function (s, si) {
        var share = catTotal ? (cats[s[0]] || 0) / catTotal : 1 / SECTORS.length;
        Object.keys(SEV_R).forEach(function (sev) {
          var n = Math.round((sevs[sev] || 0) * share), cap = Math.min(n, 28);
          for (k = 0; k < cap; k++) {
            var a0 = (si / SECTORS.length) * TAU - Math.PI / 2, span = TAU / SECTORS.length;
            blips.push({ a: a0 + span * (0.1 + r() * 0.8), d: SEV_R[sev] + (r() - 0.5) * 0.13, sev: sev, lit: 0, phase: r() * 6 });
          }
          total += n;
        });
      });
    }
    build();
    var sweep = -Math.PI / 2;
    function draw(ctx, w, h, t, dt) {
      ctx.clearRect(0, 0, w, h);
      var cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 22, i, L = P.line;
      /* rings + spokes */
      for (i = 1; i <= 4; i++) { ctx.strokeStyle = rgba(L, i === 4 ? 0.4 : 0.17); ctx.lineWidth = 1; ctx.setLineDash(i === 4 ? [] : [3, 5]); ctx.beginPath(); ctx.arc(cx, cy, (R * i) / 4, 0, TAU); ctx.stroke(); }
      ctx.setLineDash([]);
      ctx.font = "600 9px ui-monospace, Menlo, Consolas, monospace"; ctx.textAlign = "center"; ctx.textBaseline = "middle";
      SECTORS.forEach(function (s, si) {
        var a = (si / SECTORS.length) * TAU - Math.PI / 2;
        ctx.strokeStyle = rgba(L, 0.2); ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R); ctx.stroke();
        var am = a + TAU / SECTORS.length / 2; ctx.fillStyle = rgba(P.light ? P.burg : P.goldHi, 0.85);
        ctx.fillText(s[1], cx + Math.cos(am) * (R + 13), cy + Math.sin(am) * (R + 13));
      });
      /* sweep wedge */
      sweep += dt * speed; if (sweep > Math.PI * 1.5) sweep -= TAU;
      var steps = 46;
      for (i = 0; i < steps; i++) {
        var a1 = sweep - (i / steps) * 1.15, a2 = sweep - ((i + 1) / steps) * 1.15;
        ctx.fillStyle = rgba(P.glow, (1 - i / steps) * (P.light ? 0.2 : 0.24)); ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, a2, a1); ctx.closePath(); ctx.fill();
      }
      ctx.strokeStyle = rgba(P.glow, 0.95); ctx.lineWidth = 1.6; ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(sweep) * R, cy + Math.sin(sweep) * R); ctx.stroke();
      /* blips */
      for (i = 0; i < blips.length; i++) {
        var b = blips[i], da = ((sweep - b.a) % TAU + TAU) % TAU;
        if (da < 0.09) b.lit = 1; else b.lit = Math.max(0, b.lit - dt * 0.42);
        var x = cx + Math.cos(b.a) * b.d * R, y = cy + Math.sin(b.a) * b.d * R, c = SEV[b.sev];
        var al = 0.32 + b.lit * 0.68, rad = (b.sev === "Critical" ? 3.6 : b.sev === "High" ? 3 : 2.4) + b.lit * 1.6;
        if (b.lit > 0.05) { var gl = ctx.createRadialGradient(x, y, 0, x, y, rad * 4.2); gl.addColorStop(0, rgba(c, 0.55 * b.lit)); gl.addColorStop(1, rgba(c, 0)); ctx.fillStyle = gl; ctx.beginPath(); ctx.arc(x, y, rad * 4.2, 0, TAU); ctx.fill(); }
        ctx.fillStyle = rgba(c, al); ctx.beginPath(); ctx.arc(x, y, rad, 0, TAU); ctx.fill();
        if (b.sev === "Critical") { var pr = (t * 0.9 + b.phase) % 1; ctx.strokeStyle = rgba(c, (1 - pr) * 0.6); ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(x, y, rad + pr * 11, 0, TAU); ctx.stroke(); }
      }
      /* core */
      var pulse = 0.5 + 0.5 * Math.sin(t * 2.2), core = data.decision === "BLOCK" || data.decision === "ERROR" ? P.block : data.decision === "WARN" ? P.warn : P.glow;
      var cg = ctx.createRadialGradient(cx, cy, 0, cx, cy, R * 0.2); cg.addColorStop(0, rgba(core, 0.5 + pulse * 0.25)); cg.addColorStop(1, rgba(core, 0));
      ctx.fillStyle = cg; ctx.beginPath(); ctx.arc(cx, cy, R * 0.2, 0, TAU); ctx.fill();
      ctx.fillStyle = rgba(core, 1); ctx.beginPath(); ctx.arc(cx, cy, 4.2, 0, TAU); ctx.fill();
      if (!blips.length) { ctx.fillStyle = rgba(P.light ? P.burg : P.goldHi, 0.7); ctx.font = "600 10px ui-monospace, Menlo, monospace"; ctx.fillText("NO OPEN FINDINGS", cx, cy + R * 0.5); }
    }
    run(st, draw, { still: 2.2 });
  }

  /* =====================================================================================
     3. PIPELINE — a live model of the decision chain:
        commit → 5 scanners → normalise → score → policy → PASS / WARN / BLOCK
        The share of outcomes follows the platform's real decision history.
     ===================================================================================== */
  function pipeline(canvas, data) {
    data = data || {};
    var st = stage(canvas), stages = ["COMMIT", "SCANNERS", "NORMALIZE", "R = S×C×E", "POLICY", "DECISION"], flows = [], outcomes = data.decisions || {};
    var wts = [["PASS", outcomes.PASS || 0], ["WARN", outcomes.WARN || 0], ["BLOCK", outcomes.BLOCK || 0], ["ERROR", outcomes.ERROR || 0]], sum = wts.reduce(function (a, b) { return a + b[1]; }, 0);
    if (!sum) wts = [["PASS", 4], ["WARN", 2], ["BLOCK", 3], ["ERROR", 1]];
    function pick() { var tot = wts.reduce(function (a, b) { return a + b[1]; }, 0), x = Math.random() * tot; for (var i = 0; i < wts.length; i++) { x -= wts[i][1]; if (x <= 0) return wts[i][0]; } return "PASS"; }
    var tally = { PASS: 0, WARN: 0, BLOCK: 0, ERROR: 0 }, spawnT = 0.2, flash = {}, shake = 0, lastRes = "", resT = 0;
    var tallyEl = canvas.parentNode && canvas.parentNode.querySelector("[data-pipe-tally]");
    function colorOf(res) { return res === "PASS" ? P.pass : res === "WARN" ? P.warn : res === "BLOCK" ? P.block : P.err; }
    function px(w, i) { var m = Math.min(70, w * 0.07); return m + ((w - 2 * m) * i) / (stages.length - 1); }
    function draw(ctx, w, h, t, dt) {
      ctx.clearRect(0, 0, w, h);
      var cy = h * 0.46, L = P.line, small = w < 620, i, j;
      /* rail */
      ctx.strokeStyle = rgba(L, 0.22); ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(px(w, 0), cy); ctx.lineTo(px(w, 5), cy); ctx.stroke();
      /* scanner fan: 5 lanes between stage 1 and 2 */
      var sx = px(w, 1), nx = px(w, 2), lanes = [];
      for (i = 0; i < 5; i++) { var ly = cy + (i - 2) * Math.min(14, h * 0.085); lanes.push(ly); ctx.strokeStyle = rgba(L, 0.16); ctx.beginPath(); ctx.moveTo(px(w, 0), cy); ctx.lineTo(sx, ly); ctx.lineTo(nx, ly); ctx.lineTo(nx, cy); ctx.stroke(); }
      /* stages */
      var rect = flash;
      for (i = 0; i < stages.length; i++) {
        var x = px(w, i), act = (rect[i] || 0); rect[i] = Math.max(0, act - dt * 1.6);
        var isDec = i === 5, c = isDec && lastRes ? colorOf(lastRes) : P.glow;
        if (i === 1) {
          for (j = 0; j < 5; j++) { ctx.fillStyle = rgba(P.glow, 0.35 + act * 0.6); ctx.beginPath(); ctx.arc(x, lanes[j], 3.2 + act * 1.2, 0, TAU); ctx.fill(); }
        } else {
          var r0 = isDec ? 15 : 11;
          if (act > 0.02) { var gl = ctx.createRadialGradient(x, cy, 0, x, cy, r0 * 3.4); gl.addColorStop(0, rgba(c, 0.5 * act)); gl.addColorStop(1, rgba(c, 0)); ctx.fillStyle = gl; ctx.beginPath(); ctx.arc(x, cy, r0 * 3.4, 0, TAU); ctx.fill(); }
          ctx.fillStyle = rgba(P.light ? [255, 250, 238] : [30, 10, 18], 0.92); ctx.strokeStyle = rgba(c, 0.55 + act * 0.45); ctx.lineWidth = 1.6;
          ctx.beginPath();
          if (i === 4) { ctx.moveTo(x, cy - r0 - 2); ctx.lineTo(x + r0 + 2, cy); ctx.lineTo(x, cy + r0 + 2); ctx.lineTo(x - r0 - 2, cy); ctx.closePath(); } else ctx.arc(x, cy, r0, 0, TAU);
          ctx.fill(); ctx.stroke();
          if (isDec && lastRes) { ctx.fillStyle = rgba(c, 1); ctx.font = "700 8px ui-monospace, Menlo, monospace"; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText(lastRes === "ERROR" ? "ERR" : lastRes, x, cy + 0.5); }
        }
        if (!small || i === 0 || i === 4 || i === 5) { ctx.fillStyle = rgba(P.light ? P.burg : P.goldHi, 0.8); ctx.font = "600 9px ui-monospace, Menlo, Consolas, monospace"; ctx.textAlign = "center"; ctx.textBaseline = "alphabetic"; ctx.fillText(stages[i], x, h - 10); }
      }
      /* spawn runs */
      spawnT -= dt;
      if (spawnT <= 0) { flows.push({ p: 0, res: pick(), jit: [0, 1, 2, 3, 4].map(function () { return Math.random() * 0.12; }) }); spawnT = 1.5 + Math.random() * 0.9; }
      /* packets */
      for (i = flows.length - 1; i >= 0; i--) {
        var f = flows[i]; f.p += dt * 0.19;
        if (f.p >= 1) { flows.splice(i, 1); continue; }
        var u = f.p * 5, seg = Math.min(4, u | 0), v = u - seg, col = seg >= 4 ? colorOf(f.res) : P.goldHi;
        /* mark stage activations once */
        for (j = 0; j <= seg + (v > 0.85 ? 1 : 0); j++) if (!f["m" + j] && j <= 5) { f["m" + j] = 1; flash[j] = 1; if (j === 5) { lastRes = f.res; tally[f.res]++; if (f.res === "BLOCK" || f.res === "ERROR") shake = 1; renderTally(); } }
        if (seg === 0) { /* fan out to 5 scanners */
          for (j = 0; j < 5; j++) { var q = Math.min(1, v * 1.3), xx = px(w, 0) + (sx - px(w, 0)) * q, yy = cy + (lanes[j] - cy) * q; dot(ctx, xx, yy, 2.2, col, 0.95); }
        } else if (seg === 1) { /* scanners run, then converge */
          for (j = 0; j < 5; j++) { var xx2 = sx + (nx - sx) * Math.min(1, Math.max(0, v - f.jit[j])), yy2 = lanes[j] + (cy - lanes[j]) * Math.max(0, v - 0.8) * 5; dot(ctx, xx2, yy2, 2.2, col, 0.95); }
        } else {
          var xa = px(w, seg), xb = px(w, seg + 1), xx3 = xa + (xb - xa) * v; dot(ctx, xx3, cy, seg === 3 ? 3.6 : 3, col, 1);
          if (seg === 4 && v > 0.5) { ctx.strokeStyle = rgba(colorOf(f.res), 0.5); ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(xa + (xb - xa) * (v - 0.5), cy); ctx.lineTo(xx3, cy); ctx.stroke(); }
        }
      }
      if (shake > 0) { shake = Math.max(0, shake - dt * 2); }
    }
    function dot(ctx, x, y, r, c, a) {
      var g = ctx.createRadialGradient(x, y, 0, x, y, r * 3.2); g.addColorStop(0, rgba(c, 0.55 * a)); g.addColorStop(1, rgba(c, 0)); ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, r * 3.2, 0, TAU); ctx.fill();
      ctx.fillStyle = rgba(c, a); ctx.beginPath(); ctx.arc(x, y, r, 0, TAU); ctx.fill();
    }
    function renderTally() { if (!tallyEl) return; tallyEl.setAttribute("data-last", lastRes); Object.keys(tally).forEach(function (k) { var e = tallyEl.querySelector('[data-k="' + k + '"]'); if (e) e.textContent = tally[k]; }); }
    run(st, draw, { still: 1.6 });
  }

  /* =====================================================================================
     4. Micro-interactions
     ===================================================================================== */
  function spotlight() {
    if (reduce || !window.matchMedia("(hover: hover)").matches) return;
    var sel = ".card, .sf-kpi, .sf-project, .sf-panel, .finding-row, .hero";
    doc.addEventListener("pointermove", function (e) {
      var el = e.target.closest && e.target.closest(sel);
      if (!el) return;
      var r = el.getBoundingClientRect();
      el.style.setProperty("--sx", (e.clientX - r.left).toFixed(0) + "px"); el.style.setProperty("--sy", (e.clientY - r.top).toFixed(0) + "px");
    }, { passive: true });
    var aur = doc.getElementById("aurora");
    if (aur) window.addEventListener("pointermove", function (e) { aur.style.setProperty("--ax", e.clientX + "px"); aur.style.setProperty("--ay", e.clientY + "px"); }, { passive: true });
  }

  /* hex-decode text effect: "SECUREFLOW" resolves out of noise */
  function scramble(el) {
    var final = el.getAttribute("data-scramble") || el.textContent, glyphs = "0123456789ABCDEF<>/#$%&*", t0 = performance.now(), dur = 900;
    if (reduce) { el.textContent = final; return; }
    (function step(now) {
      var p = Math.min(1, (now - t0) / dur), out = "";
      for (var i = 0; i < final.length; i++) out += final[i] === " " || final[i] === "\n" ? final[i] : (i / final.length < p ? final[i] : glyphs[(Math.random() * glyphs.length) | 0]);
      el.textContent = out; if (p < 1) requestAnimationFrame(step);
    })(t0);
  }

  /* typewriter lines (login terminal) */
  function typeLines(box) {
    var lines = JSON.parse(box.getAttribute("data-lines") || "[]"), li = 0, ci = 0, cur = doc.createElement("span");
    cur.className = "caret"; box.textContent = "";
    if (reduce) { box.textContent = lines.join("\n"); return; }
    var line = doc.createElement("div"); box.appendChild(line);
    (function tick() {
      if (li >= lines.length) { line.appendChild(cur); setTimeout(function () { box.textContent = ""; li = 0; ci = 0; line = doc.createElement("div"); box.appendChild(line); tick(); }, 5200); return; }
      var s = lines[li];
      if (ci <= s.length) { line.textContent = s.slice(0, ci); line.appendChild(cur); ci++; setTimeout(tick, 22 + Math.random() * 30); }
      else { li++; ci = 0; line = doc.createElement("div"); box.appendChild(line); setTimeout(tick, 420); }
    })();
  }

  /* ticker: duplicate the track so the CSS marquee loops seamlessly */
  function ticker(el) { var tr = el.querySelector(".sf-ticker-track"); if (tr && !tr.getAttribute("data-dup")) { tr.setAttribute("data-dup", "1"); tr.innerHTML += tr.innerHTML; } }

  /* tabular numbers on live clocks */
  function clock(el) { function f() { var d = new Date(); el.textContent = d.toISOString().slice(11, 19) + " UTC"; } f(); setInterval(f, 1000); }

  function json(id) { var n = doc.getElementById(id); try { return n ? JSON.parse(n.textContent) : null; } catch (e) { return null; } }

  window.SFFx = { network: network, radar: radar, pipeline: pipeline, spotlight: spotlight, scramble: scramble, typeLines: typeLines, ticker: ticker, clock: clock, json: json, palette: P };
})();
