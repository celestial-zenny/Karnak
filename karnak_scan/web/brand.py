"""Karnak's visual identity: "Fault line". One source for every page that wears it.

The idea: every system has a flaw, and Karnak finds it first. The mark is a solid
diamond split by a jagged fracture; the palette is obsidian and bone with a jade accent
(the glow of the crack) and violet (the edges of shards). The landing page's background
is a slowly turning crystal, fractured along a plane, with shards drifting around it.

Original artwork throughout. The concept (finding the one weak point) is the brief; no
existing character's likeness, costume, emblem or art is used.

Everything is inline CSS, SVG and canvas script: no web fonts, no images, no WebGL
library, so pages load nothing from another origin and render on an air-gapped machine.
The background honours prefers-reduced-motion (one still frame) and pauses in hidden tabs.
"""

from __future__ import annotations

import base64

OBSIDIAN = "#0B0D10"
JADE = "#3DDC97"

# WCAG contrast on obsidian / on card (#11151A), measured; every text colour is AA or better:
# bone 16.5/15.6, bone-dim 9.2/8.6, bone-faint 5.6/5.3, jade 11.0/10.4, jade-bright 13.7/12.9,
# violet-bright 7.1/6.7, danger 6.4/6.0; obsidian text on a jade button 11.0.
TOKENS = """
:root {
  --obsidian: #0B0D10; --obsidian-2: #11151A; --obsidian-3: #161B22; --line: #29313B; --line-soft: #1C222A;
  --bone: #E8EDF2; --bone-dim: #A9B3BF; --bone-faint: #808B98;
  --jade: #3DDC97; --jade-bright: #6FF0B5; --jade-deep: #1E9E68; --jade-glow: rgba(61,220,151,.14);
  --violet: #8B5CF6; --violet-bright: #A78BFA; --violet-glow: rgba(139,92,246,.16);
  --danger: #F06A5E; --warn: #FFA24A;
  --display: "SF Pro Display", "Segoe UI Variable Display", "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  --radius: 12px;
}
"""

BASE_CSS = TOKENS + """
* { box-sizing: border-box; }
html { color-scheme: dark; }
body { margin: 0; background: var(--obsidian); color: var(--bone); font: 16px/1.6 var(--sans);
  -webkit-font-smoothing: antialiased; }
#bg3d { position: fixed; inset: 0; width: 100%; height: 100%; z-index: 0; pointer-events: none; }
/* Keeps text at full contrast over the moving background: dark where the copy sits. */
.scrim { position: fixed; inset: 0; z-index: 0; pointer-events: none;
  background: linear-gradient(90deg, rgba(11,13,16,.94) 0%, rgba(11,13,16,.82) 40%, rgba(11,13,16,0) 64%); }
.scrim.full { background: rgba(11,13,16,.72); }
@media (max-width: 820px) {
  .scrim { background: linear-gradient(180deg, rgba(11,13,16,0) 0%, rgba(11,13,16,.1) 24%, rgba(11,13,16,.92) 40%); }
}
.wrap { position: relative; z-index: 1; max-width: 1100px; margin: 0 auto; padding: 0 20px; }
a { color: var(--jade-bright); text-decoration-color: rgba(111,240,181,.4); text-underline-offset: 3px; }
a:hover { color: var(--bone); }
h1, h2, h3 { font-family: var(--display); font-weight: 700; letter-spacing: -.02em; line-height: 1.08; margin: 0; }
code, pre, kbd { font-family: var(--mono); font-size: .9em; }
.nav { display: flex; align-items: center; justify-content: space-between; padding: 22px 0; gap: 16px; }
.brand { display: inline-flex; align-items: center; gap: 12px; color: var(--bone); text-decoration: none; }
.brand svg { width: 30px; height: 30px; }
.wordmark { font: 700 16px var(--display); letter-spacing: .34em; }
.nav-links { display: flex; gap: 22px; font-size: 15px; }
.nav-links a { color: var(--bone-dim); text-decoration: none; }
.nav-links a:hover { color: var(--jade-bright); }
.fault { position: relative; height: 18px; margin: 30px 0; }
.fault svg { width: 100%; height: 18px; display: block; }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 8px; padding: 12px 20px;
  border-radius: 10px; border: 1px solid var(--line); background: rgba(22,27,34,.8); color: var(--bone);
  font: 600 15px var(--sans); text-decoration: none; cursor: pointer; transition: border-color .15s, background .15s, box-shadow .15s; }
.btn:hover { border-color: var(--violet); color: var(--bone); }
.btn.jade { background: var(--jade); border-color: var(--jade); color: var(--obsidian); }
.btn.jade:hover { background: var(--jade-bright); border-color: var(--jade-bright); box-shadow: 0 0 28px var(--jade-glow); }
.btn:disabled { opacity: .5; cursor: default; }
.btn:focus-visible, input:focus-visible { outline: 2px solid var(--jade-bright); outline-offset: 2px; }
input[type=text] { width: 100%; padding: 14px 16px; border-radius: 10px; border: 1px solid var(--line);
  background: rgba(17,21,26,.85); color: var(--bone); font: 16px var(--mono); }
input[type=text]::placeholder { color: var(--bone-faint); }
.card { background: rgba(17,21,26,.78); border: 1px solid var(--line-soft); border-radius: var(--radius); padding: 22px;
  -webkit-backdrop-filter: blur(10px); backdrop-filter: blur(10px); }
.eyebrow { font: 600 12px var(--mono); letter-spacing: .16em; text-transform: uppercase; color: var(--jade); }
.muted { color: var(--bone-dim); }
.faint { color: var(--bone-faint); }
.notice { padding: 12px 16px; border-radius: 10px; background: rgba(240,106,94,.12); color: #FFB3AB;
  border: 1px solid rgba(240,106,94,.35); }
footer.site { border-top: 1px solid var(--line-soft); margin-top: 72px; padding: 28px 0 40px; color: var(--bone-faint);
  font-size: 14px; }
[hidden] { display: none !important; }
"""

# The crack: the diamond's two halves share these points, top to bottom.
_CRACK = "20,2 16.6,12.5 22.4,19.6 17.4,27.6 20,38"


def logo_svg(*, title: str = "Karnak") -> str:
    """The mark: a solid diamond split by a jagged fracture, the gap lit from inside."""
    return (
        f'<svg viewBox="0 0 40 40" role="img" aria-label="{title}" xmlns="http://www.w3.org/2000/svg">'
        f'<polyline points="{_CRACK}" fill="none" stroke="#6FF0B5" stroke-width="2.4" '
        'stroke-linejoin="round" opacity=".9"/>'
        f'<polygon points="{_CRACK} 2,20" transform="translate(-1.6 0)" fill="#3DDC97"/>'
        f'<polygon points="{_CRACK} 38,20" transform="translate(1.6 0)" fill="#1E9E68"/>'
        "</svg>"
    )


def fault_rule_svg() -> str:
    """A section divider: a hairline that cracks once, glowing at the break."""
    return (
        '<svg viewBox="0 0 1000 18" preserveAspectRatio="none" aria-hidden="true" xmlns="http://www.w3.org/2000/svg">'
        '<defs><linearGradient id="fr" x1="0" x2="1"><stop offset="0" stop-color="#29313B" stop-opacity="0"/>'
        '<stop offset=".2" stop-color="#29313B"/><stop offset=".8" stop-color="#29313B"/>'
        '<stop offset="1" stop-color="#29313B" stop-opacity="0"/></linearGradient></defs>'
        '<polyline points="0,9 470,9 486,3 497,15 509,5 520,13 530,9 1000,9" fill="none" stroke="url(#fr)" stroke-width="1.5"/>'
        '<polyline points="470,9 486,3 497,15 509,5 520,13 530,9" fill="none" stroke="#3DDC97" stroke-width="1.6" opacity=".85"/>'
        "</svg>"
    )


def favicon_data_uri() -> str:
    """The mark on obsidian, as a data: URI favicon (no extra request)."""
    inner = logo_svg().split(">", 1)[1].rsplit("</svg>", 1)[0]
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">'
        f'<rect width="48" height="48" rx="11" fill="{OBSIDIAN}"/>'
        f'<g transform="translate(4 4)">{inner}</g></svg>'
    )
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


# The moving background: a jittered, subdivided icosahedron (the crystal) split by a
# plane into two halves that drift apart and back, the fracture ring drawn where the
# plane cuts the mesh and lit in jade; violet-edged shards orbit it. Canvas 2D with a
# hand-rolled projection and painter's sort: about 200 faces, no library. The canvas's
# data-intensity attribute dims it on pages where content should dominate.
BACKGROUND_JS = r"""
(function () {
  "use strict";
  var c = document.getElementById("bg3d");
  if (!c || !c.getContext) return;
  var ctx = c.getContext("2d");
  var still = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  var W = 0, H = 0, DPR = 1, mx = 0, my = 0, tx = 0, ty = 0;
  var intensity = parseFloat(c.getAttribute("data-intensity") || "1");

  function norm(v) { var l = Math.hypot(v[0], v[1], v[2]); return [v[0] / l, v[1] / l, v[2] / l]; }
  function seeded(s) { return function () { s = (s * 16807) % 2147483647; return (s - 1) / 2147483646; }; }
  var rnd = seeded(1729);

  // icosahedron, subdivided once, vertices pushed in and out for a cut-crystal look
  var t = (1 + Math.sqrt(5)) / 2;
  var V = [[-1,t,0],[1,t,0],[-1,-t,0],[1,-t,0],[0,-1,t],[0,1,t],[0,-1,-t],[0,1,-t],[t,0,-1],[t,0,1],[-t,0,-1],[-t,0,1]].map(norm);
  var F = [[0,11,5],[0,5,1],[0,1,7],[0,7,10],[0,10,11],[1,5,9],[5,11,4],[11,10,2],[10,7,6],[7,1,8],
           [3,9,4],[3,4,2],[3,2,6],[3,6,8],[3,8,9],[4,9,5],[2,4,11],[6,2,10],[8,6,7],[9,8,1]];
  var mid = {};
  function midpoint(a, b) {
    var k = a < b ? a + "_" + b : b + "_" + a;
    if (mid[k] === undefined) { var p = V[a], q = V[b]; V.push(norm([(p[0]+q[0])/2, (p[1]+q[1])/2, (p[2]+q[2])/2])); mid[k] = V.length - 1; }
    return mid[k];
  }
  var F2 = [];
  F.forEach(function (f) {
    var a = midpoint(f[0], f[1]), b = midpoint(f[1], f[2]), d = midpoint(f[2], f[0]);
    F2.push([f[0], a, d], [f[1], b, a], [f[2], d, b], [a, b, d]);
  });
  F = F2;
  V = V.map(function (v) { var r = 0.86 + rnd() * 0.24; return [v[0] * r, v[1] * r, v[2] * r]; });

  var P = norm([0.35, 1, 0.18]);                      // the fault plane's normal
  function side(v) { return v[0]*P[0] + v[1]*P[1] + v[2]*P[2]; }
  var faceSide = F.map(function (f) { return side(V[f[0]]) + side(V[f[1]]) + side(V[f[2]]) > 0 ? 1 : -1; });
  var ring = [], seen = {};                            // where the plane cuts the mesh's edges
  F.forEach(function (f) {
    for (var i = 0; i < 3; i++) {
      var a = f[i], b = f[(i + 1) % 3], k = a < b ? a + "_" + b : b + "_" + a;
      if (seen[k]) continue; seen[k] = 1;
      var sa = side(V[a]), sb = side(V[b]);
      if ((sa > 0) !== (sb > 0)) {
        var u = sa / (sa - sb), p = V[a], q = V[b];
        ring.push([p[0] + (q[0]-p[0])*u, p[1] + (q[1]-p[1])*u, p[2] + (q[2]-p[2])*u]);
      }
    }
  });

  var shards = [];
  for (var i = 0; i < 34; i++) {
    var th = rnd() * Math.PI * 2, ph = Math.acos(2 * rnd() - 1), r = 1.8 + rnd() * 1.7;
    shards.push({ c: [r*Math.sin(ph)*Math.cos(th), r*Math.cos(ph)*0.7, r*Math.sin(ph)*Math.sin(th)],
                  s: 0.08 + rnd() * 0.16, ax: norm([rnd()-.5, rnd()-.5, rnd()-.5]), sp: 0.2 + rnd() * 0.6, ph: rnd() * 6 });
  }
  var TET = [[1,1,1],[-1,-1,1],[-1,1,-1],[1,-1,-1]].map(norm), TF = [[0,1,2],[0,3,1],[0,2,3],[1,3,2]];

  function rotAxis(v, ax, a) {
    var c0 = Math.cos(a), s0 = Math.sin(a), d = v[0]*ax[0] + v[1]*ax[1] + v[2]*ax[2];
    return [v[0]*c0 + (ax[1]*v[2] - ax[2]*v[1])*s0 + ax[0]*d*(1-c0),
            v[1]*c0 + (ax[2]*v[0] - ax[0]*v[2])*s0 + ax[1]*d*(1-c0),
            v[2]*c0 + (ax[0]*v[1] - ax[1]*v[0])*s0 + ax[2]*d*(1-c0)];
  }
  function rot(v, ry, rx) {
    var cy = Math.cos(ry), sy = Math.sin(ry), cx = Math.cos(rx), sx = Math.sin(rx);
    var x = v[0]*cy + v[2]*sy, z = -v[0]*sy + v[2]*cy, y = v[1]*cx - z*sx;
    return [x, y, v[1]*sx + z*cx];
  }

  function resize() {
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    W = c.clientWidth; H = c.clientHeight;
    c.width = Math.round(W * DPR); c.height = Math.round(H * DPR);
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
  }

  var L = norm([-0.5, -0.7, -0.6]);
  function draw(time) {
    var s = time * 0.001;
    tx += (mx - tx) * 0.04; ty += (my - ty) * 0.04;
    var ry = s * 0.11 + tx * 0.35, rx = 0.42 + ty * 0.22, gap = 0.07 + 0.05 * Math.sin(s * 0.7);
    var wide = W > 820, cx = wide ? W * 0.72 : W * 0.5, cy = wide ? H * 0.47 : H * 0.17;
    var scale = Math.min(W, H) * (wide ? 0.26 : 0.27), cam = 5.2;
    ctx.clearRect(0, 0, W, H);

    function proj(v) { var z = v[2] + cam; return [cx + v[0] * scale * cam / z, cy + v[1] * scale * cam / z, z]; }
    var polys = [];
    F.forEach(function (f, i) {
      var o = faceSide[i] * gap, pts = f.map(function (k) { var v = V[k]; return rot([v[0]+P[0]*o, v[1]+P[1]*o, v[2]+P[2]*o], ry, rx); });
      var e1 = [pts[1][0]-pts[0][0], pts[1][1]-pts[0][1], pts[1][2]-pts[0][2]], e2 = [pts[2][0]-pts[0][0], pts[2][1]-pts[0][1], pts[2][2]-pts[0][2]];
      var n = norm([e1[1]*e2[2]-e1[2]*e2[1], e1[2]*e2[0]-e1[0]*e2[2], e1[0]*e2[1]-e1[1]*e2[0]]);
      if (n[2] > 0.05) return;                         // facing away
      var light = Math.max(0, -(n[0]*L[0] + n[1]*L[1] + n[2]*L[2]));
      polys.push({ p: pts.map(proj), z: (pts[0][2]+pts[1][2]+pts[2][2]) / 3, l: light, k: 0 });
    });
    shards.forEach(function (sh) {
      var a = s * sh.sp + sh.ph, bob = Math.sin(s * 0.5 + sh.ph) * 0.12;
      var pts = TET.map(function (v) { var w = rotAxis(v, sh.ax, a); return rot([sh.c[0] + w[0]*sh.s, sh.c[1] + bob + w[1]*sh.s, sh.c[2] + w[2]*sh.s], ry * 0.6, rx); });
      TF.forEach(function (f) {
        var q = [pts[f[0]], pts[f[1]], pts[f[2]]];
        polys.push({ p: q.map(proj), z: (q[0][2]+q[1][2]+q[2][2]) / 3, l: 0.35, k: 1 });
      });
    });
    polys.sort(function (a, b) { return b.z - a.z; });
    polys.forEach(function (q) {
      ctx.beginPath(); ctx.moveTo(q.p[0][0], q.p[0][1]); ctx.lineTo(q.p[1][0], q.p[1][1]); ctx.lineTo(q.p[2][0], q.p[2][1]); ctx.closePath();
      if (q.k === 0) {
        ctx.fillStyle = "rgba(" + Math.round(18 + q.l * 44) + "," + Math.round(22 + q.l * 62) + "," + Math.round(30 + q.l * 78) + "," + (0.94 * intensity) + ")";
        ctx.fill(); ctx.strokeStyle = "rgba(232,237,242," + (0.08 + q.l * 0.14) * intensity + ")"; ctx.lineWidth = 1; ctx.stroke();
      } else {
        var fade = Math.max(0.15, Math.min(1, 1.6 - (q.z / 4)));
        ctx.fillStyle = "rgba(139,92,246," + 0.06 * fade * intensity + ")"; ctx.fill();
        ctx.strokeStyle = "rgba(167,139,250," + 0.5 * fade * intensity + ")"; ctx.lineWidth = 1; ctx.stroke();
      }
    });
    // the fracture: the ring where the plane cuts the crystal, lit from inside
    var pr = ring.map(function (v) { return proj(rot(v, ry, rx)); });
    var ox = 0, oy = 0; pr.forEach(function (p) { ox += p[0]; oy += p[1]; }); ox /= pr.length; oy /= pr.length;
    pr.sort(function (a, b) { return Math.atan2(a[1]-oy, a[0]-ox) - Math.atan2(b[1]-oy, b[0]-ox); });
    var pulse = 0.75 + 0.25 * Math.sin(s * 1.3);
    [[14, 0.22, "61,220,151"], [5, 0.5, "61,220,151"], [1.6, 1, "111,240,181"]].forEach(function (w) {
      ctx.beginPath(); pr.forEach(function (p, i) { if (i) ctx.lineTo(p[0], p[1]); else ctx.moveTo(p[0], p[1]); }); ctx.closePath();
      ctx.strokeStyle = "rgba(" + w[2] + "," + w[1] * intensity * pulse + ")";
      ctx.lineWidth = w[0]; ctx.lineJoin = "round"; ctx.stroke();
    });
  }

  var raf = 0;
  function loop(time) { draw(time); raf = still ? 0 : requestAnimationFrame(loop); }
  function start() { if (!raf) raf = requestAnimationFrame(loop); }
  window.addEventListener("resize", function () { resize(); if (still) draw(4000); });
  window.addEventListener("pointermove", function (e) { mx = (e.clientX / (W || 1)) - 0.5; my = (e.clientY / (H || 1)) - 0.5; }, { passive: true });
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) { cancelAnimationFrame(raf); raf = 0; } else if (!still) { start(); }
  });
  resize();
  if (still) { draw(4000); } else { start(); }
})();
"""
