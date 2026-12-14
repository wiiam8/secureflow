/* SecureFlow 3D: dependency-free software 3D on <canvas> (CSP-safe, no WebGL needed).
   - Scene.gem(canvas, opts)      a faceted gold/burgundy gem with a halo ring
   - Scene.orbit(canvas, data)    "risk orbit": every finding of a run is a satellite around the gem
   - Scene.ambient(canvas)        drifting gold dust with mouse parallax
   Honours prefers-reduced-motion (renders one still frame) and pauses when the tab is hidden. */
(function () {
  "use strict";
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var pal = {};
  var SEV = { Critical: "#b3122e", High: "#e0503a", Medium: "#e8a020", Low: "#5a8fd0", Info: "#8a8a95" };
  var SEV_SIZE = { Critical: 7.5, High: 6, Medium: 4.8, Low: 3.8, Info: 3 };
  var TINT = { PASS: [47, 174, 126], WARN: [240, 166, 43], BLOCK: [224, 54, 79], ERROR: [154, 107, 255] };
  var CAT_TILT = { code: 0, dependency: 0.45, secret: -0.45, container: 0.9, config: -0.9 };

  function css(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }
  function rgb(c) {
    c = c.trim();
    var m = /^#([0-9a-f]{3})$/i.exec(c);
    if (m) { var h = m[1]; return [parseInt(h[0] + h[0], 16), parseInt(h[1] + h[1], 16), parseInt(h[2] + h[2], 16)]; }
    m = /^#([0-9a-f]{6})/i.exec(c);
    if (m) return [parseInt(m[1].slice(0, 2), 16), parseInt(m[1].slice(2, 4), 16), parseInt(m[1].slice(4, 6), 16)];
    m = /rgba?\((\d+)[ ,]+(\d+)[ ,]+(\d+)/.exec(c);
    return m ? [+m[1], +m[2], +m[3]] : [217, 178, 76];
  }
  function readPalette() {
    pal = { gold: rgb(css("--sf-gold")), goldHi: rgb(css("--sf-gold-hi")), goldLo: rgb(css("--sf-gold-lo")),
      burg: rgb(css("--sf-burg")), burgHi: rgb(css("--sf-burg-hi")), burgLo: rgb(css("--sf-burg-lo")),
      light: document.documentElement.getAttribute("data-bs-theme") === "light" };
  }
  readPalette();
  window.addEventListener("sf-theme", readPalette);

  function mix(a, b, t) { return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]; }
  function col(c, a) { return "rgba(" + (c[0] | 0) + "," + (c[1] | 0) + "," + (c[2] | 0) + "," + (a == null ? 1 : a) + ")"; }
  function norm(v) { var l = Math.hypot(v[0], v[1], v[2]) || 1; return [v[0] / l, v[1] / l, v[2] / l]; }
  function cross(a, b) { return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]; }
  function dot(a, b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
  function rot(p, rx, ry, rz) {
    var x = p[0], y = p[1], z = p[2], c, s, t;
    c = Math.cos(ry); s = Math.sin(ry); t = x * c + z * s; z = -x * s + z * c; x = t;
    c = Math.cos(rx); s = Math.sin(rx); t = y * c - z * s; z = y * s + z * c; y = t;
    if (rz) { c = Math.cos(rz); s = Math.sin(rz); t = x * c - y * s; y = x * s + y * c; x = t; }
    return [x, y, z];
  }

  /* ---- gem geometry: table(8) + crown + pavilion ---- */
  var T = [], G = [], APEX = [0, -1.2, 0], FACES = [];
  for (var k = 0; k < 8; k++) {
    var a = k * Math.PI / 4, b = a + Math.PI / 8;
    T.push([Math.cos(a) * 0.52, 0.62, Math.sin(a) * 0.52]);
    G.push([Math.cos(b) * 1.0, 0.14, Math.sin(b) * 1.0]);
  }
  FACES.push({ v: T.slice().reverse(), kind: "table" });
  for (k = 0; k < 8; k++) {
    var k1 = (k + 1) % 8;
    FACES.push({ v: [T[k], G[k], T[k1]].reverse(), kind: "crown" });
    FACES.push({ v: [T[k1], G[k], G[k1]].reverse(), kind: "crown" });
    FACES.push({ v: [G[k], APEX, G[k1]].reverse(), kind: "pav" });
  }

  function setup(canvas) {
    var ctx = canvas.getContext("2d");
    var st = { w: 0, h: 0, dpr: 1 };
    function size() {
      var r = canvas.getBoundingClientRect();
      st.dpr = Math.min(window.devicePixelRatio || 1, 2);
      st.w = Math.max(1, r.width); st.h = Math.max(1, r.height);
      canvas.width = Math.round(st.w * st.dpr); canvas.height = Math.round(st.h * st.dpr);
      ctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
    }
    size();
    window.addEventListener("resize", size);
    return { ctx: ctx, st: st, size: size };
  }

  var mouse = { x: 0, y: 0 };  // normalised -1..1 over the window
  window.addEventListener("mousemove", function (e) {
    mouse.x = (e.clientX / window.innerWidth) * 2 - 1;
    mouse.y = (e.clientY / window.innerHeight) * 2 - 1;
  }, { passive: true });

  function loop(canvas, draw) {
    var visible = true, raf = 0, t0 = performance.now();
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (es) { visible = es[0].isIntersecting; }).observe(canvas);
    }
    function frame(now) {
      raf = requestAnimationFrame(frame);
      if (!visible || document.hidden) return;
      draw((now - t0) / 1000);
    }
    if (reduce) { draw(1.2); return; }
    raf = requestAnimationFrame(frame);
  }

  /* ---- sculpted security crest: layered shield, etched circuitry, metallic edge ---- */
  function drawGem(ctx, cx, cy, s, rx, ry, t, tint, alpha) {
    ctx.save(); ctx.translate(cx, cy); ctx.rotate(Math.sin(ry) * 0.045 + mouse.x * 0.025);
    var scale = s * 0.78, pulse = 0.5 + 0.5 * Math.sin(t * 1.4);
    var glow = ctx.createRadialGradient(0, 0, scale * .12, 0, 0, scale * 2.1);
    var tc = tint || pal.gold; glow.addColorStop(0, col(tc, .28 * alpha)); glow.addColorStop(1, col(tc, 0));
    ctx.fillStyle = glow; ctx.fillRect(-scale*2.2,-scale*2.2,scale*4.4,scale*4.4);
    function shield(w, h, yoff) { ctx.beginPath(); ctx.moveTo(0,-h*.62+yoff); ctx.bezierCurveTo(w*.34,-h*.61+yoff,w*.53,-h*.49+yoff,w*.54,-h*.27+yoff); ctx.lineTo(w*.49,h*.12+yoff); ctx.quadraticCurveTo(w*.42,h*.43+yoff,0,h*.68+yoff); ctx.quadraticCurveTo(-w*.42,h*.43+yoff,-w*.49,h*.12+yoff); ctx.lineTo(-w*.54,-h*.27+yoff); ctx.bezierCurveTo(-w*.53,-h*.49+yoff,-w*.34,-h*.61+yoff,0,-h*.62+yoff); ctx.closePath(); }
    shield(scale*1.55,scale*1.65,scale*.035);
    var metal=ctx.createLinearGradient(-scale,-scale,scale,scale); metal.addColorStop(0,'#4a1729'); metal.addColorStop(.35,'#d5a84a'); metal.addColorStop(.52,'#6c2038'); metal.addColorStop(.78,'#f4d98b'); metal.addColorStop(1,'#4a1729');
    ctx.fillStyle='rgba(12,4,9,.92)'; ctx.shadowColor=col(tc,.65); ctx.shadowBlur=scale*.3; ctx.fill(); ctx.shadowBlur=0;
    ctx.lineWidth=Math.max(1,scale*.035); ctx.strokeStyle=metal; ctx.stroke();
    shield(scale*1.34,scale*1.45,0); ctx.fillStyle='rgba(91,24,48,.78)'; ctx.fill(); ctx.strokeStyle=col(pal.goldHi,.75); ctx.lineWidth=1.2; ctx.stroke();
    shield(scale*1.12,scale*1.23,-scale*.015); ctx.strokeStyle=col(pal.gold,.65); ctx.lineWidth=1; ctx.stroke();
    // engraved circuit branches inside the crest
    ctx.save(); ctx.strokeStyle=col(pal.goldHi,.72); ctx.lineWidth=Math.max(1,scale*.012); ctx.lineCap='round';
    for(var i=0;i<5;i++){ var yy=-scale*.36+i*scale*.16, side=i%2?1:-1; ctx.beginPath(); ctx.moveTo(0,yy); ctx.lineTo(side*scale*(.12+i*.035),yy); ctx.lineTo(side*scale*(.22+i*.035),yy+scale*.09); ctx.stroke(); ctx.beginPath(); ctx.arc(side*scale*(.22+i*.035),yy+scale*.09,scale*.018,0,Math.PI*2); ctx.fillStyle=col(pal.goldHi,.9); ctx.fill(); }
    ctx.restore();
    // central illuminated keyhole / trust core
    var core=ctx.createRadialGradient(0,-scale*.08,scale*.01,0,0,scale*.28); core.addColorStop(0,'#fff0b5'); core.addColorStop(.3,col(pal.goldHi,.95)); core.addColorStop(1,col(pal.gold,.05));
    ctx.fillStyle=core; ctx.beginPath(); ctx.arc(0,0,scale*(.18+.025*pulse),0,Math.PI*2); ctx.fill();
    ctx.strokeStyle=col(pal.goldHi,.95); ctx.lineWidth=1.5; ctx.beginPath(); ctx.arc(0,0,scale*.105,Math.PI,0); ctx.lineTo(scale*.105,scale*.13); ctx.quadraticCurveTo(0,scale*.23,-scale*.105,scale*.13); ctx.closePath(); ctx.stroke();
    ctx.restore();
  }

  function drawRing(ctx, cx, cy, s, rx, ry, t, radius, tilt, front, tint, alpha, dashed) {
    var f = 4.2, N = 90, prev = null;
    for (var i = 0; i <= N; i++) {
      var a = (i / N) * Math.PI * 2;
      var p = rot(rot([Math.cos(a) * radius, 0, Math.sin(a) * radius], tilt, 0, 0.25), rx, ry + t * 0.12, 0);
      var k = f / (f + p[2]), pt = [cx + p[0] * s * k, cy - p[1] * s * k, p[2]];
      if (prev && ((p[2] > 0) !== front) && !(dashed && i % 4 === 0)) {
        ctx.strokeStyle = col(tint || pal.gold, (front ? 0.55 : 0.25) * alpha * (0.6 + 0.4 * k));
        ctx.lineWidth = front ? 1.4 : 1;
        ctx.beginPath(); ctx.moveTo(prev[0], prev[1]); ctx.lineTo(pt[0], pt[1]); ctx.stroke();
      }
      prev = pt;
    }
  }

  /* ---------------------------- Scene.cinematic / crest ---------------------------- */
  function cinematic(canvas, opts) {
    opts = opts || {}; var S = setup(canvas), particles = [], traces = [];
    var count = window.innerWidth < 700 ? 34 : 68;
    for (var i=0;i<count;i++) particles.push({a:Math.random()*Math.PI*2,r:.72+Math.random()*.7,s:.7+Math.random()*1.7,v:.08+Math.random()*.18,ph:Math.random()*6.28});
    for (var j=0;j<18;j++) traces.push({side:j%2?1:-1,row:j,phase:Math.random(),speed:.12+Math.random()*.2});
    loop(canvas,function(t){
      var ctx=S.ctx,w=S.st.w,h=S.st.h; ctx.clearRect(0,0,w,h);
      var cx=w*(opts.cx==null?.70:opts.cx), cy=h*(opts.cy==null?.49:opts.cy), unit=Math.min(w,h), sc=unit*(opts.scale||.34);
      // cinematic perspective circuit floor
      ctx.save(); ctx.translate(cx,cy+sc*.78); ctx.strokeStyle=col(pal.gold,.19); ctx.lineWidth=1;
      for(var g=0;g<13;g++){var yy=g*g*unit*.0018;ctx.beginPath();ctx.moveTo(-w,yy);ctx.lineTo(w,yy);ctx.stroke();}
      for(var v=-12;v<=12;v++){ctx.beginPath();ctx.moveTo(v*unit*.055,0);ctx.lineTo(v*unit*.17,unit*.9);ctx.stroke();}
      ctx.restore();
      // branching printed-circuit traces with travelling energy packets
      traces.forEach(function(tr,i){var side=tr.side, y=cy+((i%9)-4)*sc*.22, x0=cx+side*sc*.56, x1=cx+side*(sc*1.05+(i%4)*sc*.11), bend=y+(i%2?1:-1)*sc*.22;
        ctx.beginPath();ctx.moveTo(x0,y);ctx.lineTo(x0+side*sc*.18,y);ctx.lineTo(x0+side*sc*.34,bend);ctx.lineTo(x1,bend);ctx.strokeStyle=col(pal.gold,.26);ctx.lineWidth=1.1;ctx.stroke();
        var q=(tr.phase+t*tr.speed)%1, px=x0+side*(sc*.18+sc*.34*q), py=y+(bend-y)*q;
        var gr=ctx.createRadialGradient(px,py,0,px,py,sc*.11);gr.addColorStop(0,col(pal.goldHi,.9));gr.addColorStop(1,col(pal.gold,0));ctx.fillStyle=gr;ctx.beginPath();ctx.arc(px,py,sc*.11,0,6.283);ctx.fill();
        ctx.beginPath();ctx.arc(x1,bend,2.2,0,6.283);ctx.fillStyle=col(pal.goldHi,.8);ctx.fill();
      });
      // orbiting scan arcs, not a satellite orbit: measured interface rings
      ctx.save();ctx.translate(cx,cy);ctx.rotate(t*.09+mouse.x*.035);[1.15,1.29].forEach(function(r,i){ctx.beginPath();ctx.ellipse(0,0,sc*r,sc*r*(.72+i*.06),-.18,Math.PI*.12+i*.8,Math.PI*1.72+i*.8);ctx.strokeStyle=col(pal.goldHi,i?.22:.42);ctx.lineWidth=i?1:1.4;ctx.setLineDash(i?[3,9]:[]);ctx.stroke();});ctx.setLineDash([]);ctx.restore();
      // shield crest with soft hover parallax
      drawGem(ctx,cx+mouse.x*sc*.035,cy+mouse.y*sc*.025,sc,.25+mouse.y*.08,t*.25,t,opts.tint?TINT[opts.tint]:null,1);
      // luminous signal nodes along circuit paths
      particles.forEach(function(p){var a=p.a+t*p.v, rr=p.r*sc, x=cx+Math.cos(a)*rr*1.48, y=cy+Math.sin(a)*rr*.92;var pulse=.45+.55*Math.sin(t*2+p.ph);ctx.beginPath();ctx.arc(x,y,p.s*(.7+pulse*.5),0,6.283);ctx.fillStyle=col(pal.goldHi,.35+pulse*.55);ctx.fill();});
      // scanning beam sweeps across the central crest
      var beam=(Math.sin(t*.72)*.5+.5), bx=cx+(beam-.5)*sc*1.2;var bg=ctx.createLinearGradient(bx-sc*.12,0,bx+sc*.12,0);bg.addColorStop(0,col(pal.gold,0));bg.addColorStop(.5,col(pal.goldHi,.13));bg.addColorStop(1,col(pal.gold,0));ctx.fillStyle=bg;ctx.fillRect(bx-sc*.12,cy-sc*.9,sc*.24,sc*1.8);
    });
  }
  function gem(canvas, opts) { cinematic(canvas, opts); }

  /* ---------------------------- Scene.orbit ---------------------------- */
  function orbit(canvas, data, tip) {
    var S = setup(canvas), tint = TINT[data.decision] || null;
    var nodes = (data.nodes || []).slice(0, 240), maxR = Math.max(1, Math.max.apply(null, nodes.map(function (n) { return n.r; }).concat([1])));
    nodes.forEach(function (n, i) {
      n.ang = i * 2.399963;  // golden angle spreads satellites evenly
      n.rad = 2.9 - 1.45 * (n.r / maxR) + (i % 5) * 0.09;
      n.tilt = (CAT_TILT[n.c] || 0) + ((i % 7) - 3) * 0.03;
      n.sp = 0.42 / Math.pow(n.rad, 1.5);
      n.size = SEV_SIZE[n.s] || 3.5;
      n.col = rgb(SEV[n.s] || "#888");
    });
    var hover = null, pos = { x: -999, y: -999 };
    canvas.addEventListener("mousemove", function (e) {
      var r = canvas.getBoundingClientRect(); pos.x = e.clientX - r.left; pos.y = e.clientY - r.top;
      if (tip) { tip.style.left = (e.clientX + 14) + "px"; tip.style.top = (e.clientY + 14) + "px"; }
    });
    canvas.addEventListener("mouseleave", function () { pos.x = pos.y = -999; hover = null; if (tip) tip.style.opacity = "0"; canvas.style.cursor = ""; });
    canvas.addEventListener("click", function () { if (hover) window.location.href = "/findings/" + hover.id; });

    loop(canvas, function (t) {
      var ctx = S.ctx, w = S.st.w, h = S.st.h;
      ctx.clearRect(0, 0, w, h);
      var cx = w * 0.5, cy = h * 0.52, s = Math.min(w, h) * 0.13 * (nodes.length ? 1 : 1.5);
      var scale = Math.min(w, h) * 0.15;
      var rx = 0.5 + mouse.y * 0.18, ry = t * 0.12 + mouse.x * 0.35, f = 4.2;
      var pts = nodes.map(function (n) {
        var a = n.ang + t * n.sp;
        var p = rot(rot([Math.cos(a) * n.rad, 0, Math.sin(a) * n.rad], n.tilt, 0, 0.2), rx, ry, 0);
        var k = f / (f + p[2]);
        return { n: n, x: cx + p[0] * scale * k, y: cy - p[1] * scale * k, z: p[2], k: k };
      });
      pts.sort(function (a, b) { return b.z - a.z; });
      function sat(p) {
        var n = p.n, r = n.size * p.k * (w < 600 ? 0.8 : 1.15), isH = hover === n;
        var a = 0.45 + 0.55 * p.k * p.k;
        if (n.s === "Critical" || isH) {
          var g = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, r * 4);
          g.addColorStop(0, col(n.col, 0.55)); g.addColorStop(1, col(n.col, 0));
          ctx.fillStyle = g; ctx.fillRect(p.x - r * 4, p.y - r * 4, r * 8, r * 8);
        }
        ctx.beginPath(); ctx.arc(p.x, p.y, r * (isH ? 1.5 : 1), 0, 6.2832);
        if (n.x) { ctx.strokeStyle = col(n.col, a); ctx.lineWidth = 1.6; ctx.stroke(); }
        else { ctx.fillStyle = col(mix(n.col, [255, 255, 255], isH ? 0.4 : 0.12), a); ctx.fill();
               ctx.strokeStyle = col(pal.goldHi, 0.5 * a); ctx.lineWidth = 0.8; ctx.stroke(); }
      }
      drawRing(ctx, cx, cy, scale, rx, ry, t, 2.9, 0.0, false, tint, 0.7, true);
      pts.filter(function (p) { return p.z > 0; }).forEach(sat);
      drawGem(ctx, cx, cy, s * 1.55, rx - 0.1, t * 0.5, t, tint, 1);
      drawRing(ctx, cx, cy, scale, rx, ry, t, 2.9, 0.0, true, tint, 0.7, true);
      pts.filter(function (p) { return p.z <= 0; }).forEach(sat);
      // hit test (front-most first)
      hover = null;
      for (var i = pts.length - 1; i >= 0; i--) {
        var p = pts[i], d = Math.hypot(p.x - pos.x, p.y - pos.y);
        if (d < p.n.size * p.k * 1.15 + 5) { hover = p.n; break; }
      }
      if (tip) {
        if (hover) { tip.textContent = hover.s + " · risk " + hover.r + " · " + hover.t; tip.style.opacity = "1"; canvas.style.cursor = "pointer"; }
        else { tip.style.opacity = "0"; canvas.style.cursor = ""; }
      }
    });
  }

  /* ---------------------------- Scene.ambient ---------------------------- */
  function ambient(canvas) {
    var S = setup(canvas), P = [], N = window.innerWidth < 700 ? 38 : 80;
    for (var i = 0; i < N; i++) P.push({ x: Math.random() * 2 - 1, y: Math.random() * 2 - 1, z: Math.random(), v: 0.0015 + Math.random() * 0.004, ph: Math.random() * 6 });
    loop(canvas, function (t) {
      var ctx = S.ctx, w = S.st.w, h = S.st.h;
      ctx.clearRect(0, 0, w, h);
      var c = pal.light ? pal.burg : pal.goldHi;
      P.forEach(function (p) {
        p.y -= p.v * (0.4 + p.z); if (p.y < -1.1) { p.y = 1.1; p.x = Math.random() * 2 - 1; }
        var k = 0.35 + p.z, x = (p.x + mouse.x * 0.04 * p.z) * w * 0.5 + w / 2, y = (p.y + mouse.y * 0.03 * p.z) * h * 0.5 + h / 2;
        var a = (0.12 + 0.5 * p.z) * (0.6 + 0.4 * Math.sin(t * 1.3 + p.ph)) * (pal.light ? 0.55 : 1);
        var r = 0.8 + 2.2 * p.z * k;
        var g = ctx.createRadialGradient(x, y, 0, x, y, r * 4);
        g.addColorStop(0, col(c, a)); g.addColorStop(1, col(c, 0));
        ctx.fillStyle = g; ctx.fillRect(x - r * 4, y - r * 4, r * 8, r * 8);
      });
    });
  }

  window.SFScene = { gem: gem, cinematic: cinematic, orbit: orbit, ambient: ambient };
})();
