/* Charts for the advisor / resilience pages and dashboard sparklines. CSP-safe: reads <script type="application/json">. */
(function () {
  "use strict";
  var doc = document, reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function css(n) { return getComputedStyle(doc.documentElement).getPropertyValue(n).trim(); }
  function data() { var n = doc.getElementById("chart-data"); try { return n ? JSON.parse(n.textContent) : null; } catch (e) { return null; } }
  var charts = [];
  function sparklines() {
    Array.prototype.slice.call(doc.querySelectorAll("canvas.spark")).forEach(function (cv) {
      var vals = []; try { vals = JSON.parse(cv.getAttribute("data-values") || "[]"); } catch (e) { vals = []; }
      var dpr = window.devicePixelRatio || 1, w = cv.clientWidth || 160, h = cv.clientHeight || 46;
      cv.width = w * dpr; cv.height = h * dpr; var c = cv.getContext("2d"); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
      if (vals.length < 2) { c.strokeStyle = css("--sf-line"); c.beginPath(); c.moveTo(0, h - 6); c.lineTo(w, h - 6); c.stroke(); return; }
      var mx = Math.max.apply(null, vals) || 1, mn = Math.min.apply(null, vals), rg = (mx - mn) || 1, red = css("--sf-red") || "#e0364f";
      var pts = vals.map(function (v, i) { return [i * (w - 4) / (vals.length - 1) + 2, h - 6 - ((v - mn) / rg) * (h - 14)]; });
      var g = c.createLinearGradient(0, 0, 0, h); g.addColorStop(0, "rgba(224,54,79,.45)"); g.addColorStop(1, "rgba(224,54,79,0)");
      c.beginPath(); pts.forEach(function (p, i) { i ? c.lineTo(p[0], p[1]) : c.moveTo(p[0], p[1]); });
      c.strokeStyle = red; c.lineWidth = 2; c.lineJoin = "round"; c.stroke();
      c.lineTo(pts[pts.length - 1][0], h); c.lineTo(pts[0][0], h); c.closePath(); c.fillStyle = g; c.fill();
    });
  }
  function draw() {
    charts.forEach(function (c) { c.destroy(); }); charts = [];
    sparklines();
    var d = data(); if (!d || !window.Chart) return;
    var grid = css("--sf-line-soft"), tick = css("--sf-muted"), red = css("--sf-red") || "#e0364f", gold = css("--sf-gold") || "#d9b24c";
    Chart.defaults.font.family = css("--sf-sans"); Chart.defaults.color = tick; Chart.defaults.animation.duration = reduce ? 0 : 900;
    var el = doc.getElementById("chart-forecast");
    if (el && d.series && d.series.length) {
      var labels = d.series.map(function (s) { return s.label; }).concat(["+7d", "+14d", "+30d"]);
      var real = d.series.map(function (s) { return s.exposure; });
      var proj = real.map(function () { return null; }); proj[real.length - 1] = real[real.length - 1];
      (d.projection || []).forEach(function (p) { proj.push(p.exposure); });
      charts.push(new Chart(el, { type: "line", data: { labels: labels, datasets: [
        { label: "Exposure", data: real, borderColor: red, backgroundColor: "rgba(224,54,79,.18)", fill: true, tension: .35, pointRadius: 3 },
        { label: "Projection", data: proj, borderColor: gold, borderDash: [6, 5], pointRadius: 3, fill: false, tension: .2 }] },
        options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom", labels: { usePointStyle: true, boxWidth: 8 } } },
          scales: { x: { grid: { display: false }, ticks: { color: tick } }, y: { beginAtZero: true, grid: { color: grid }, ticks: { color: tick } } } } }));
    }
    el = doc.getElementById("chart-pulse");
    if (el && d.pulse && d.pulse.length) {
      charts.push(new Chart(el, { type: "line", data: { labels: d.pulse.map(function (_, i) { return i + 1; }), datasets: [{ label: "Open findings", data: d.pulse, borderColor: red, backgroundColor: "rgba(224,54,79,.2)", fill: true, tension: .4, pointRadius: 0 }] },
        options: { maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { display: false }, y: { display: false, beginAtZero: true } } } }));
    }
    el = doc.getElementById("chart-decisions");
    if (el && d.decisions) {
      var ks = ["PASS", "WARN", "BLOCK", "ERROR"], col = { PASS: "#2fae7e", WARN: "#f0a62b", BLOCK: "#e0364f", ERROR: "#9a6bff" };
      charts.push(new Chart(el, { type: "bar", data: { labels: ks, datasets: [{ data: ks.map(function (k) { return d.decisions[k] || 0; }), backgroundColor: ks.map(function (k) { return col[k]; }), borderRadius: 8 }] },
        options: { maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { grid: { display: false } }, y: { beginAtZero: true, grid: { color: grid }, ticks: { precision: 0 } } } } }));
    }
    el = doc.getElementById("chart-donut");
    if (el && d.severity) {
      var sk = Object.keys(d.severity), sc = { Critical: "#b3122e", High: "#e0503a", Medium: "#e8a020", Low: "#5a8fd0", Info: "#8a8a95" };
      charts.push(new Chart(el, { type: "doughnut", data: { labels: sk, datasets: [{ data: sk.map(function (k) { return d.severity[k]; }), backgroundColor: sk.map(function (k) { return sc[k]; }), borderColor: css("--sf-surface-solid"), borderWidth: 3 }] },
        options: { maintainAspectRatio: false, cutout: "68%", plugins: { legend: { position: "right", labels: { usePointStyle: true, boxWidth: 8, color: css("--sf-ink2") } } } } }));
    }
  }
  if (doc.readyState !== "loading") draw(); else doc.addEventListener("DOMContentLoaded", draw);
  window.addEventListener("sf-theme", draw);
  window.addEventListener("resize", function () { sparklines(); });
})();
