/* CSP-friendly: no inline scripts. Data comes from <script type="application/json"> blocks. */
(function () {
  "use strict";
  var doc = document, reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function $(s, r) { return (r || doc).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || doc).querySelectorAll(s)); }
  function css(n) { return getComputedStyle(doc.documentElement).getPropertyValue(n).trim(); }
  function json(id) { var n = doc.getElementById(id); try { return n ? JSON.parse(n.textContent) : null; } catch (e) { return null; } }

  /* theme toggle */
  $$("[data-theme-toggle]").forEach(function (b) {
    b.addEventListener("click", function () { window.SFTheme.set(window.SFTheme.get() === "dark" ? "light" : "dark"); });
  });

  /* scenes: FX layer (network, radar, pipeline) + gems for login */
  var FX = window.SFFx;
  if (FX) { FX.spotlight(); }
  var amb = doc.getElementById("ambient");
  if (amb && FX) FX.network(amb, { boost: parseFloat(amb.getAttribute("data-boost") || "1") });
  var live = json("live-data");
  var hr = doc.getElementById("hero-radar");
  if (hr && FX && live) FX.radar(hr, live);
  var fl = doc.getElementById("flow-canvas");
  if (fl && FX && live) FX.pipeline(fl, live);
  var sr = doc.getElementById("scan-radar");
  if (sr && FX) FX.radar(sr, live || { severity: { Critical: 1, High: 2, Medium: 3, Low: 2, Info: 1 }, categories: { code: 2, dependency: 3, secret: 1, container: 1, config: 1 }, total: 9 }, { scanning: true });
  $$("[data-scramble]").forEach(function (e) { if (FX) FX.scramble(e); });
  $$("[data-lines]").forEach(function (e) { if (FX) FX.typeLines(e); });
  $$(".sf-ticker").forEach(function (e) { if (FX) FX.ticker(e); });
  $$("[data-clock]").forEach(function (e) { function t() { e.textContent = new Date().toISOString().substr(11, 8) + " UTC"; } t(); setInterval(t, 1000); });
  var ls = doc.getElementById("login-scene");
  if (ls && window.SFScene) window.SFScene.gem(ls, { scale: 0.16, cx: window.innerWidth > 900 ? 0.76 : 0.5, cy: window.innerWidth > 900 ? 0.5 : 0.16 });
  var hg = doc.getElementById("hero-gem");
  if (hg && window.SFScene) window.SFScene.gem(hg, { scale: 0.3, tint: hg.getAttribute("data-tint") || null, cx: 0.5 });
  var orb = doc.getElementById("orbit-canvas"), sd = json("scene-data");
  if (orb && sd && window.SFScene) window.SFScene.orbit(orb, sd, doc.getElementById("orbit-tip"));

  /* 3D tilt cards */
  if (!reduce && window.matchMedia("(hover: hover)").matches) {
    $$(".tilt").forEach(function (el) {
      el.addEventListener("mousemove", function (e) {
        var r = el.getBoundingClientRect(), x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
        el.style.transform = "perspective(900px) rotateX(" + ((0.5 - y) * 7).toFixed(2) + "deg) rotateY(" + ((x - 0.5) * 9).toFixed(2) + "deg) translateZ(0)";
        el.style.setProperty("--mx", (x * 100).toFixed(1) + "%"); el.style.setProperty("--my", (y * 100).toFixed(1) + "%");
      });
      el.addEventListener("mouseleave", function () { el.style.transform = ""; });
    });
  }

  $$(".progress-bar[data-w]").forEach(function (b) { b.style.width = b.getAttribute("data-w") + "%"; });

  /* reveal on scroll + count-up + bars */
  function countUp(el) {
    var end = parseFloat(el.getAttribute("data-count")), dec = parseInt(el.getAttribute("data-decimals") || "0", 10);
    if (isNaN(end) || reduce) { el.textContent = isNaN(end) ? el.textContent : end.toFixed(dec); return; }
    var t0 = performance.now();
    (function step(now) {
      var p = Math.min(1, (now - t0) / 900), e = 1 - Math.pow(1 - p, 3);
      el.textContent = (end * e).toFixed(dec);
      if (p < 1) requestAnimationFrame(step);
    })(t0);
  }
  function enter(el) {
    el.classList.add("in");
    $$("[data-count]", el).forEach(countUp);
    if (el.hasAttribute("data-count")) countUp(el);
    $$(".bar-fill", el).forEach(function (b) { b.style.width = b.getAttribute("data-w") + "%"; });
  }
  var targets = $$(".reveal");
  $$(".reveal").forEach(function (el, i) { el.style.transitionDelay = Math.min(i % 8, 7) * 60 + "ms"; });
  if ("IntersectionObserver" in window && !reduce) {
    var io = new IntersectionObserver(function (es) { es.forEach(function (e) { if (e.isIntersecting) { enter(e.target); io.unobserve(e.target); } }); }, { threshold: 0.08 });
    targets.forEach(function (t) { io.observe(t); });
  } else { targets.forEach(enter); }
  $$("[data-count]").forEach(function (el) { if (!el.closest(".reveal")) countUp(el); });
  $$(".bar-fill").forEach(function (b) { if (!b.closest(".reveal")) b.style.width = b.getAttribute("data-w") + "%"; });

  /* charts (Chart.js, themed) */
  var charts = [];
  function draw() {
    charts.forEach(function (c) { c.destroy(); }); charts = [];
    var d = json("chart-data");
    if (!d || !window.Chart) return;
    var SEV = { Critical: "#b3122e", High: "#e0503a", Medium: "#e8a020", Low: "#5a8fd0", Info: "#8a8a95" };
    var grid = css("--sf-line-soft"), tick = css("--sf-muted"), ink = css("--sf-ink2"), gold = css("--sf-gold");
    Chart.defaults.font.family = css("--sf-sans"); Chart.defaults.color = tick;
    Chart.defaults.animation.duration = reduce ? 0 : 900;
    var scaleBase = { grid: { color: grid }, ticks: { color: tick, precision: 0 }, border: { color: grid } };
    var el = doc.getElementById("chart-trend");
    if (el && d.stacked && d.stacked.length) {
      charts.push(new Chart(el, { type: "bar", data: { labels: d.stacked.map(function (x) { return x.label; }),
        datasets: ["Critical", "High", "Medium", "Low", "Info"].map(function (s) {
          return { label: s, data: d.stacked.map(function (x) { return x[s]; }), backgroundColor: SEV[s], borderRadius: 3, borderSkipped: false };
        }) },
        options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom", labels: { color: ink, boxWidth: 10, usePointStyle: true } },
          tooltip: { callbacks: { afterTitle: function (c) { return "Decision: " + (d.trend[c[0].dataIndex] || {}).decision; } } } },
          scales: { x: Object.assign({ stacked: true }, scaleBase, { grid: { display: false } }), y: Object.assign({ stacked: true, beginAtZero: true }, scaleBase) } } }));
    }
    el = doc.getElementById("chart-severity");
    if (el && d.severity) {
      var labels = Object.keys(d.severity);
      charts.push(new Chart(el, { type: "doughnut", data: { labels: labels, datasets: [{ data: labels.map(function (k) { return d.severity[k]; }),
        backgroundColor: labels.map(function (k) { return SEV[k]; }), borderColor: css("--sf-surface-solid"), borderWidth: 3, hoverOffset: 8 }] },
        options: { maintainAspectRatio: false, cutout: "66%", plugins: { legend: { position: "right", labels: { color: ink, usePointStyle: true, boxWidth: 8 } } } } }));
    }
    el = doc.getElementById("chart-flow");
    if (el && d.flow && d.flow.length) {
      charts.push(new Chart(el, { type: "line", data: { labels: d.flow.map(function (x) { return x.label; }), datasets: [
        { label: "Introduced", data: d.flow.map(function (x) { return x.new; }), borderColor: "#e0364f", backgroundColor: "rgba(224,54,79,.15)", fill: true, tension: .35, pointRadius: 3 },
        { label: "Resolved", data: d.flow.map(function (x) { return x.resolved; }), borderColor: gold, backgroundColor: "rgba(217,178,76,.15)", fill: true, tension: .35, pointRadius: 3 } ] },
        options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom", labels: { color: ink, usePointStyle: true, boxWidth: 8 } } },
          scales: { x: Object.assign({}, scaleBase, { grid: { display: false } }), y: Object.assign({ beginAtZero: true }, scaleBase) } } }));
    }
  }
  draw();
  window.addEventListener("sf-theme", draw);

  /* tiny tabs + accordion (Bootstrap's JS is not shipped: no extra dependency) */
  doc.addEventListener("click", function (e) {
    var t = e.target.closest("[data-bs-toggle]"); if (!t) return;
    var kind = t.getAttribute("data-bs-toggle"), target = doc.querySelector(t.getAttribute("data-bs-target") || "");
    if (!target) return;
    if (kind === "pill" || kind === "tab") {
      var nav = t.closest(".nav"); if (nav) $$(".nav-link", nav).forEach(function (b) { b.classList.remove("active"); }); t.classList.add("active");
      var content = target.parentNode; $$(":scope > .tab-pane", content).forEach(function (p) { p.classList.remove("show", "active"); }); target.classList.add("active"); void target.offsetWidth; target.classList.add("show");
    } else if (kind === "collapse") {
      var open = target.classList.contains("show"), par = t.getAttribute("data-bs-parent");
      if (par && !open) { $$(par + " .accordion-collapse.show").forEach(function (c) { c.classList.remove("show"); var b = doc.querySelector('[data-bs-target="#' + c.id + '"]'); if (b) b.classList.add("collapsed"); }); }
      target.classList.toggle("show", !open); t.classList.toggle("collapsed", open);
    }
  });

  /* advisor: poll the background generation */
  var poll = doc.querySelector("[data-poll-advisor]");
  if (poll) {
    var el = poll.querySelector("[data-elapsed]"), url = poll.getAttribute("data-poll-advisor");
    var tick = function () {
      fetch(url, { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        if (j.state === "running") { if (el) el.textContent = j.seconds; var pr = poll.querySelector("[data-progress]"); if (pr && j.total) pr.textContent = "step " + j.step + " of " + j.total + (j.label ? " · " + j.label : ""); setTimeout(tick, 3000); } else { location.reload(); }
      }).catch(function () { setTimeout(tick, 5000); });
    };
    setTimeout(tick, 3000);
  }

  /* misc */
  doc.addEventListener("click", function (e) {
    var t = e.target.closest("[data-copy]");
    if (t) { if (navigator.clipboard) navigator.clipboard.writeText(t.getAttribute("data-copy")); t.textContent = "Copied"; }
    var c = e.target.closest("[data-confirm]");
    if (c && !window.confirm(c.getAttribute("data-confirm"))) e.preventDefault();
    var p = e.target.closest("[data-print]");
    if (p) window.print();
  });
  var sel = doc.getElementById("status-select"), box = doc.getElementById("accept-fields");
  if (sel && box) { var sync = function () { box.classList.toggle("d-none", sel.value !== "Accepted"); }; sel.addEventListener("change", sync); sync(); }
})();
