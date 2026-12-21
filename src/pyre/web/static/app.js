// PYRE web: live job view (SSE) with the detonation and verdict reveal effects, busy buttons,
// confirmations, meters, clickable rows, PoC picking. No libraries; CSP allows only this file (no inline script or style).
"use strict";

const STAGES = ["target", "collect_poc", "detonate", "exploit_check", "threat_check", "verdict"];

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

function summary(e) {
  if (e.detail) return e.detail;
  return [e.binary, ...(e.args || []), e.path, e.dst].filter(Boolean).join(" ");
}

// ---------------------------------------------------------------------------------------------
// Pixel effects for a run followed live. detonate() plays the blast, the same for every run.
// reveal() shows the verdict with one short act per verdict. Each canvas is low-res and scaled
// up by a whole number of device pixels, so the art stays sharp on any screen.
// ---------------------------------------------------------------------------------------------

const calm = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

// Pixel font: 5x7 capitals and digits, narrow punctuation, lowercase with two descender rows.
const GLYPHS = {
  A: ".###./#...#/#...#/#####/#...#/#...#/#...#", B: "####./#...#/#...#/####./#...#/#...#/####.",
  C: ".###./#...#/#..../#..../#..../#...#/.###.", D: "####./#...#/#...#/#...#/#...#/#...#/####.",
  E: "#####/#..../#..../####./#..../#..../#####", F: "#####/#..../#..../####./#..../#..../#....",
  G: ".###./#...#/#..../#.###/#...#/#...#/.####", H: "#...#/#...#/#...#/#####/#...#/#...#/#...#",
  I: "###/.#./.#./.#./.#./.#./###", J: "..###/...#./...#./...#./...#./#..#./.##..",
  K: "#...#/#..#./#.#../##.../#.#../#..#./#...#", L: "#..../#..../#..../#..../#..../#..../#####",
  M: "#...#/##.##/#.#.#/#.#.#/#...#/#...#/#...#", N: "#...#/##..#/#.#.#/#..##/#...#/#...#/#...#",
  O: ".###./#...#/#...#/#...#/#...#/#...#/.###.", P: "####./#...#/#...#/####./#..../#..../#....",
  Q: ".###./#...#/#...#/#...#/#.#.#/#..#./.##.#", R: "####./#...#/#...#/####./#.#../#..#./#...#",
  S: ".####/#..../#..../.###./....#/....#/####.", T: "#####/..#../..#../..#../..#../..#../..#..",
  U: "#...#/#...#/#...#/#...#/#...#/#...#/.###.", V: "#...#/#...#/#...#/#...#/#...#/.#.#./..#..",
  W: "#...#/#...#/#...#/#.#.#/#.#.#/##.##/#...#", X: "#...#/#...#/.#.#./..#../.#.#./#...#/#...#",
  Y: "#...#/#...#/.#.#./..#../..#../..#../..#..", Z: "#####/....#/...#./..#../.#.../#..../#####",
  a: "...../...../.###./....#/.####/#...#/.####", b: "#..../#..../####./#...#/#...#/#...#/####.",
  c: "...../...../.####/#..../#..../#..../.####", d: "....#/....#/.####/#...#/#...#/#...#/.####",
  e: "...../...../.###./#...#/#####/#..../.####", f: "..##/.#../####/.#../.#../.#../.#..",
  g: "...../...../.####/#...#/#...#/#...#/.####/....#/.###.", h: "#..../#..../####./#...#/#...#/#...#/#...#",
  i: ".#./.../##./.#./.#./.#./###", j: "...#/..../..##/...#/...#/...#/...#/#..#/.##.",
  k: "#.../#.../#..#/#.#./##../#.#./#..#", l: "##./.#./.#./.#./.#./.#./###",
  m: "...../...../##.#./#.#.#/#.#.#/#.#.#/#.#.#", n: "...../...../####./#...#/#...#/#...#/#...#",
  o: "...../...../.###./#...#/#...#/#...#/.###.", p: "...../...../####./#...#/#...#/#...#/####./#..../#....",
  q: "...../...../.####/#...#/#...#/#...#/.####/....#/....#", r: "..../..../#.##/##../#.../#.../#...",
  s: "...../...../.####/#..../.###./....#/####.", t: ".#../.#../####/.#../.#../.#../..##",
  u: "...../...../#...#/#...#/#...#/#...#/.####", v: "...../...../#...#/#...#/#...#/.#.#./..#..",
  w: "...../...../#...#/#...#/#.#.#/#.#.#/.#.#.", x: "...../...../#...#/.#.#./..#../.#.#./#...#",
  y: "...../...../#...#/#...#/#...#/#...#/.####/....#/.###.", z: "...../...../#####/...#./..#../.#.../#####",
  0: ".###./#...#/#..##/#.#.#/##..#/#...#/.###.", 1: "..#../.##../..#../..#../..#../..#../.###.",
  2: ".###./#...#/....#/...#./..#../.#.../#####", 3: "#####/...#./..#../...#./....#/#...#/.###.",
  4: "...#./..##./.#.#./#..#./#####/...#./...#.", 5: "#####/#..../####./....#/....#/#...#/.###.",
  6: "..##./.#.../#..../####./#...#/#...#/.###.", 7: "#####/....#/...#./..#../.#.../.#.../.#...",
  8: ".###./#...#/#...#/.###./#...#/#...#/.###.", 9: ".###./#...#/#...#/.####/....#/...#./.##..",
  " ": ".../.../.../.../.../.../...", ".": "../../../../../##/##", ",": "../../../../../##/.#/#.",
  ":": "../../##/##/../##/##", "·": "../../../##/##/../..", "'": "#/#", "-": "..../..../..../####",
  "?": ".###./#...#/....#/...#./..#../...../..#..", "!": "#/#/#/#/#/./#",
  "/": "....#/...#./...#./..#../.#.../.#.../#....",
};
const FONT = {};
Object.keys(GLYPHS).forEach((ch) => {
  const rows = GLYPHS[ch].split("/");
  FONT[ch] = { w: rows[0].length, rows };
});
const glyph = (ch) => FONT[ch] || FONT[ch.toUpperCase()] || FONT["?"];

function textWidth(str, track = 0) {
  let w = 0;
  for (const ch of str) w += glyph(ch).w + 1 + track;
  return Math.max(0, w - 1 - track);
}

// Calls dot(x, y, i) for each lit pixel of the first `count` letters, in font pixels.
function eachPixel(str, count, track, dot) {
  let left = 0;
  let i = 0;
  for (const ch of str) {
    if (i >= count) return;
    const g = glyph(ch);
    g.rows.forEach((row, y) => {
      for (let x = 0; x < g.w; x += 1) if (row[x] === "#") dot(left + x, y, i);
    });
    left += g.w + 1 + track;
    i += 1;
  }
}

// Draws str with its top-left corner at (x, y), s canvas pixels per font pixel. Options: color
// (a string or (i, row) => string), count (letters shown), track (extra spacing), outline,
// shadow, shade + depth (an extruded underside), offset ((i, row) => [dx, dy]).
const NO_OFFSET = () => [0, 0];
function drawText(ctx, str, x, y, s, o) {
  const count = o.count === undefined ? Infinity : o.count;
  const offset = o.offset || NO_OFFSET;
  const pass = (style, pad, sx, sy) => {
    let last = "";
    eachPixel(str, count, o.track || 0, (px, py, i) => {
      const color = typeof style === "function" ? style(i, py) : style;
      if (!color) return;
      if (color !== last) { ctx.fillStyle = color; last = color; }
      const [dx, dy] = offset(i, py);
      ctx.fillRect(x + px * s + dx + sx - pad, y + py * s + dy + sy - pad, s + 2 * pad, s + 2 * pad);
    });
  };
  const depth = o.depth || 0;
  if (o.outline) { pass(o.outline, 1, 0, 0); if (depth) pass(o.outline, 1, 0, depth); }
  if (o.shadow) pass(o.shadow, 0, 1, 1);
  if (o.shade && depth) pass(o.shade, 0, 0, depth);
  pass(o.color, 0, 0, 0);
}

// Draws a sprite (rows of palette keys, "." is empty) with its top-left at (x, y).
function drawSprite(ctx, rows, pal, x, y, s, tint) {
  let last = "";
  rows.forEach((row, ry) => {
    for (let rx = 0; rx < row.length; rx += 1) {
      const color = row[rx] === "." ? "" : tint || pal[row[rx]];
      if (!color) continue;
      if (color !== last) { ctx.fillStyle = color; last = color; }
      ctx.fillRect(x + rx * s, y + ry * s, s, s);
    }
  });
}

const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
const bayer = (x, y) => (BAYER[(y & 3) * 4 + (x & 3)] + 0.5) / 16;
const easeOut = (p) => 1 - (1 - p) ** 3;
const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
const typed = (t, at, per, n) => (t < at ? 0 : Math.min(n, Math.floor((t - at) / per) + 1));

function hash3(x, y, z) {
  let h = (Math.imul(x, 374761393) + Math.imul(y, 668265263) + Math.imul(z, 1442695041)) | 0;
  h = Math.imul(h ^ (h >>> 13), 1274126177);
  return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
}

function mix(a, b, k) {
  const ch = (hex, i) => parseInt(hex.slice(1 + 2 * i, 3 + 2 * i), 16);
  const out = [0, 1, 2].map((i) => Math.round(ch(a, i) + (ch(b, i) - ch(a, i)) * k));
  return "#" + out.map((n) => n.toString(16).padStart(2, "0")).join("");
}
const tones = (hex) => ({ base: hex, light: mix(hex, "#ffffff", 0.5), shade: mix(hex, "#000000", 0.5), deep: mix(hex, "#000000", 0.78) });

// A full-viewport canvas of whole pixels. One canvas pixel = `unit` CSS pixels, rounded so it
// covers a whole number of device pixels (crisp with image-rendering: pixelated).
function pixelCanvas(cssUnit) {
  const dpr = window.devicePixelRatio || 1;
  const unit = Math.max(1, Math.round(cssUnit * dpr)) / dpr;
  const cols = Math.ceil(window.innerWidth / unit);
  const rows = Math.ceil(window.innerHeight / unit);
  const canvas = el("canvas");
  canvas.width = cols;
  canvas.height = rows;
  canvas.style.width = cols * unit + "px";
  canvas.style.height = rows * unit + "px";
  canvas.setAttribute("aria-hidden", "true");
  return { canvas, ctx: canvas.getContext("2d"), cols, rows, unit };
}

// The page content that shakes. Never <body>: a transformed body pulls fixed overlays off-center.
const pageNodes = () => Array.from(document.querySelectorAll("body > .topbar, body > .jobsbar, body > main, body > .footer"));

// Shakes nodes in whole-pixel jumps (multiples of `unit`) that shrink to nothing. Returns stop().
function stepShake(nodes, amp, unit, ms) {
  const t0 = performance.now();
  let sign = 1;
  let timer = 0;
  const stop = () => {
    clearInterval(timer);
    nodes.forEach((node) => { node.style.transform = ""; });
  };
  const jump = () => {
    const p = (performance.now() - t0) / ms;
    if (p >= 1) { stop(); return; }
    const a = Math.max(1, Math.round(amp * (1 - p)));
    sign = -sign;
    const dx = sign * (1 + Math.floor(Math.random() * a)) * unit;
    const dy = (Math.floor(Math.random() * (2 * a + 1)) - a) * unit;
    nodes.forEach((node) => { node.style.transform = `translate(${dx}px, ${dy}px)`; });
  };
  timer = setInterval(jump, 50);
  jump();
  return stop;
}

// ---------------------------------------------------------------------- the detonation (1.3 s)

const BLAST_MS = 1300;
const HEAT = ["#ffffff", "#fff6d0", "#ffe27a", "#ffc23d", "#ff9a26", "#ff6a1a", "#e8441c", "#b52a1b", "#721d18", "#43292a", "#2c2426"];
const EMBERS = ["#fff6d0", "#ffd23c", "#ff9a26", "#ff6a1a", "#e8441c", "#b6bcc8"];
let blastEnds = 0;
let stopBlast = null;

function detonate() {
  if (stopBlast) stopBlast();
  if (calm()) return Promise.resolve();
  const layer = el("div", "fx-layer");
  const st = pixelCanvas(6);
  layer.appendChild(st.canvas);
  document.body.appendChild(layer);
  const scene = blastScene(st);
  const stopShake = stepShake(pageNodes(), 3, st.unit, 720);
  blastEnds = Date.now() + BLAST_MS;
  return new Promise((resolve) => {
    let raf = 0;
    const t0 = performance.now();
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      cancelAnimationFrame(raf);
      stopShake();
      layer.remove();
      if (stopBlast === finish) { stopBlast = null; blastEnds = 0; }
      resolve();
    };
    stopBlast = finish;
    const frame = (now) => {
      const t = now - t0;
      if (done) return;
      if (t >= BLAST_MS) { finish(); return; }
      paintBlast(st.ctx, scene, t);
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
  });
}

// The blast starts at the Detonate stage when it is on screen, else in the middle of the view.
function blastCenter(st) {
  let x = window.innerWidth / 2;
  let y = window.innerHeight / 2;
  const node = document.querySelector('[data-stage="detonate"] .num, [data-stage="detonate"]');
  const box = node && node.getBoundingClientRect();
  if (box && box.width && box.bottom > 0 && box.top < window.innerHeight) {
    x = box.left + box.width / 2;
    y = box.top + box.height / 2;
  }
  return { x: Math.round(x / st.unit), y: Math.round(y / st.unit) };
}

function blastScene(st) {
  const { x, y } = blastCenter(st);
  const R = clamp(Math.floor(Math.min(st.cols, st.rows) / 3.4), 10, 32);
  const label = "POC DETONATED";
  const lw = textWidth(label);
  const lx = clamp(x - (lw >> 1), 2, st.cols - lw - 2);
  const below = y + R + 8;
  const ly = below + 9 < st.rows ? below : Math.max(2, y - R - 16);
  return { x, y, R, cols: st.cols, rows: st.rows, label, lx, ly, debris: makeDebris(R), puffs: makePuffs(R), rays: makeRays() };
}

function makeDebris(R) {
  const list = [];
  for (let i = 0; i < 84; i += 1) {
    const a = Math.random() * Math.PI * 2;
    const speed = R * (0.9 + Math.random() * 2.1);
    const r0 = Math.random() * R * 0.25;
    list.push({
      x: Math.cos(a) * r0, y: Math.sin(a) * r0,
      vx: Math.cos(a) * speed, vy: Math.sin(a) * speed - R * 1.1,
      size: Math.random() < 0.28 ? 2 : 1, life: 0.55 + Math.random() * 0.6,
      c: Math.floor(Math.random() * EMBERS.length),
    });
  }
  return list;
}

function makePuffs(R) {
  const list = [];
  for (let i = 0; i < 7; i += 1) {
    const a = (i / 7) * Math.PI * 2 + Math.random() * 0.6;
    list.push({ x: Math.cos(a) * R * 0.45, y: Math.sin(a) * R * 0.3, r: R * (0.16 + Math.random() * 0.1), at: 380 + i * 40 });
  }
  return list;
}

function makeRays() {
  const list = [];
  for (let i = 0; i < 16; i += 1) list.push({ a: (i / 16) * Math.PI * 2 + (Math.random() - 0.5) * 0.25, len: 0.6 + (i % 2) * 0.5 });
  return list;
}

function paintBlast(ctx, S, t) {
  ctx.clearRect(0, 0, S.cols, S.rows);
  blastSmoke(ctx, S, t);
  fireball(ctx, S, t);
  shockRing(ctx, S, t, 10, 520, S.R * 2.9, "#fff6d0", 2);
  shockRing(ctx, S, t, 110, 700, S.R * 2.2, "#ff9a26", 1);
  speedRays(ctx, S, t);
  blastDebris(ctx, S, t);
  blastLabel(ctx, S, t);
  blastFlash(ctx, S, t);
}

// One full-screen flash: a dense dither for 50 ms, then a sparse one, then nothing.
function blastFlash(ctx, S, t) {
  if (t > 110) return;
  const keep = t < 50 ? 0.5 : 0.2;
  ctx.fillStyle = "#fff4dc";
  for (let y = 0; y < S.rows; y += 1) {
    for (let x = 0; x < S.cols; x += 1) if (bayer(x, y) < keep) ctx.fillRect(x, y, 1, 1);
  }
}

// The fireball: a billowing outline (a few sine lobes) filled with heat bands that are dithered
// where they meet, stepped at 25 frames a second. It rises, cools from white to smoke and hollows
// out into a ring.
const lobes = (a, f) => 0.07 * Math.sin(a * 4 + f * 0.8) + 0.06 * Math.sin(a * 7 - f * 1.3) + 0.04 * Math.sin(a * 11 + f * 2.2);

function fireball(ctx, S, t) {
  if (t > 1200) return;
  const step = Math.floor(t / 40) * 40;
  const u = step / 1200;
  const r = S.R * (0.2 + 0.8 * easeOut(Math.min(1, u / 0.32))) * (1 + 0.12 * u);
  const cy = S.y - Math.round(u * u * S.R * 0.5);
  const hollow = u < 0.4 ? -1 : (u - 0.4) * 1.45;
  const f = step / 70;
  const span = Math.ceil(r * 1.3);
  let last = "";
  for (let dy = -span; dy <= span; dy += 1) {
    for (let dx = -span; dx <= span; dx += 1) {
      const x = S.x + dx;
      const y = cy + dy;
      const a = Math.atan2(dy, dx);
      const d = Math.hypot(dx, dy * (dy < 0 ? 0.88 : 1.12)) / (r * (1 + lobes(a, f))) + (hash3(x, y, step) - 0.5) * 0.06;
      if (d >= 1 || d + bayer(x, y) * 0.16 < hollow) continue;
      const heat = d * 0.55 + u * 1.2 + 0.05 * Math.sin(a * 7 + d * 6 - f);
      const band = Math.floor(heat * 7 + bayer(x, y));
      if (band >= HEAT.length) continue;
      if (HEAT[band] !== last) { last = HEAT[band]; ctx.fillStyle = last; }
      ctx.fillRect(x, y, 1, 1);
    }
  }
}

function shockRing(ctx, S, t, from, to, reach, color, thick) {
  if (t < from || t > to) return;
  const p = (t - from) / (to - from);
  const r = Math.round(reach * easeOut(p));
  const w = p < 0.45 ? thick : 1;
  const steps = Math.ceil(r * 6.3) + 8;
  ctx.fillStyle = color;
  for (let q = 0; q < steps; q += 1) {
    if (p > 0.5 && hash3(q >> 1, r, 3) < (p - 0.5) * 2.2) continue;
    const a = (q / steps) * Math.PI * 2;
    ctx.fillRect(Math.round(S.x + Math.cos(a) * r), Math.round(S.y + Math.sin(a) * r), w, w);
  }
}

// Speed lines that shoot out of the blast in the first quarter second.
function speedRays(ctx, S, t) {
  if (t > 260) return;
  const p = t / 260;
  ctx.fillStyle = t < 110 ? "#ffffff" : "#ffd23c";
  S.rays.forEach((ray) => {
    const r0 = S.R * (0.35 + 2.3 * easeOut(p));
    const r1 = r0 + S.R * ray.len * (1 - p);
    const steps = Math.ceil(r1 - r0);
    for (let k = 0; k <= steps; k += 1) {
      const r = r0 + k;
      ctx.fillRect(Math.round(S.x + Math.cos(ray.a) * r), Math.round(S.y + Math.sin(ray.a) * r), 1, 1);
    }
  });
}

function blastDebris(ctx, S, t) {
  const s = t / 1000;
  const g = S.R * 5;
  const flicker = Math.floor(t / 60);
  S.debris.forEach((d, i) => {
    if (s > d.life || (s > d.life * 0.7 && flicker % 2)) return;
    const at = (k) => [Math.round(S.x + d.x + d.vx * k), Math.round(S.y + d.y + d.vy * k + 0.5 * g * k * k)];
    const [x, y] = at(s);
    if (d.size === 1 && s > 0.04) {
      const [px, py] = at(s - 0.03);
      ctx.fillStyle = "#7a2a18";
      ctx.fillRect(px, py, 1, 1);
    }
    ctx.fillStyle = EMBERS[(d.c + (i + flicker) % 2) % EMBERS.length];
    ctx.fillRect(x, y, d.size, d.size);
  });
}

function blastSmoke(ctx, S, t) {
  S.puffs.forEach((puff) => {
    const age = (t - puff.at) / (BLAST_MS - puff.at);
    if (age < 0 || age >= 1) return;
    const r = puff.r * (1 + age * 0.9);
    const cx = S.x + puff.x;
    const cy = S.y + puff.y - age * S.R * 0.7;
    const span = Math.ceil(r);
    for (let dy = -span; dy <= span; dy += 1) {
      for (let dx = -span; dx <= span; dx += 1) {
        const x = Math.round(cx + dx);
        const y = Math.round(cy + dy);
        if (dx * dx + dy * dy > r * r || bayer(x, y) > 0.8 * (1 - age)) continue;
        ctx.fillStyle = dy < 0 ? "#4a4345" : "#302a2c";
        ctx.fillRect(x, y, 1, 1);
      }
    }
  });
}

function blastLabel(ctx, S, t) {
  if (t < 140 || (t > 1040 && Math.floor(t / 70) % 2)) return;
  const shown = typed(t, 140, 22, S.label.length);
  drawText(ctx, S.label, S.lx, S.ly, 1, {
    count: shown, outline: "#140805",
    color: (i, row) => (row === 0 ? "#fff6d0" : "#ffd23c"),
  });
}

// ------------------------------------------------------------------ the verdict reveal (one act each)

const VERDICT_COLORS = { LEGIT: "#34d399", INERT: "#8d97a8", MALICIOUS: "#ff4d5e", TROJANIZED: "#ff2d6f", INCONCLUSIVE: "#f5b942" };
const CALM_HOLD = 3500;
const WHITE = "#ffffff";
const INK = "#050608";
let openReveal = null;

// Shows the verdict over the page. Returns { el, ms, close }: ms is how long the reveal wants to
// stay up. A click or Escape calls `go` (or closes it). `what` is the one-line meaning; when it
// is missing it comes from the page's <template data-verdict-text>.
function reveal(v, what, go) {
  if (openReveal) openReveal.close();
  const info = revealInfo(v, what);
  const S = {
    info, act: REVEAL_ACTS[info.word] || REVEAL_ACTS.INCONCLUSIVE, box: revealBox(info),
    quiet: calm(), closed: false, raf: 0, timer: 0, stops: [], shards: [], fired: 0, st: null, L: null, glows: {},
  };
  S.T = revealTimes(S.act, info);
  const wait = S.quiet ? 0 : Math.max(0, blastEnds - Date.now());
  const leave = () => (go ? go() : handle.close());
  const onKey = (ev) => { if (ev.key === "Escape") leave(); };
  const onResize = () => { if (S.st) layoutReveal(S); };
  const handle = {
    el: S.box,
    ms: wait + (S.quiet ? CALM_HOLD : S.act.total),
    close() {
      S.closed = true;
      clearTimeout(S.timer);
      cancelAnimationFrame(S.raf);
      S.stops.forEach((stop) => stop());
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("resize", onResize);
      S.box.remove();
      if (openReveal === handle) openReveal = null;
    },
  };
  S.box.addEventListener("click", leave);
  document.addEventListener("keydown", onKey);
  window.addEventListener("resize", onResize);
  S.timer = setTimeout(() => startReveal(S), wait);
  openReveal = handle;
  return handle;
}

function pageMeaning(word) {
  const tpl = document.querySelector("template[data-verdict-text]");
  const node = tpl && tpl.content.querySelector(`[data-v="${word}"]`);
  return node ? node.textContent.trim() : "";
}

function revealInfo(v, what) {
  const word = String(v.verdict);
  const works = String(v.exploit_result.outcome).toUpperCase().replace("_", " ");
  const threat = String(v.threat_result.outcome).toUpperCase();
  return {
    word, works, threat, meaning: what == null ? pageMeaning(word) : String(what),
    axes: `Works ${works} · Threat ${threat}`, tone: tones(VERDICT_COLORS[word] || VERDICT_COLORS.INCONCLUSIVE),
  };
}

function revealBox(info) {
  const box = el("div", "fx-reveal");
  box.dataset.v = info.word;
  box.setAttribute("role", "status");
  const said = [`Verdict: ${info.word}.`, info.meaning ? info.meaning + "." : "", `Works ${info.works}, Threat ${info.threat}.`];
  box.appendChild(el("p", "fx-sr", said.filter(Boolean).join(" ")));
  box.appendChild(el("div", "fx-hint", "Click to open the verdict"));
  return box;
}

// When each line starts and ends, from the act's own timing.
function revealTimes(act, info) {
  const T = { wordAt: act.wordAt, wordEnd: act.wordAt + info.word.length * act.letterMs };
  T.meaningAt = T.wordEnd + 140;
  T.meaningEnd = T.meaningAt + info.meaning.length * 15;
  T.axesAt = T.meaningEnd + 70;
  T.axesEnd = T.axesAt + info.axes.length * 15;
  return T;
}

function startReveal(S) {
  document.body.appendChild(S.box);
  layoutReveal(S);
  if (S.quiet) return;
  const t0 = performance.now();
  const frame = (now) => {
    if (S.closed) return;
    const t = now - t0;
    runBeats(S, t);
    paintReveal(S, t);
    S.raf = requestAnimationFrame(frame);
  };
  S.raf = requestAnimationFrame(frame);
}

// Builds the canvas for the current viewport. The settled last frame is painted at once when
// motion is reduced.
function layoutReveal(S) {
  const st = pixelCanvas(revealUnit(S.info));
  if (S.st) S.st.canvas.replaceWith(st.canvas);
  else S.box.prepend(st.canvas);
  S.st = st;
  S.L = revealLayout(st, S.info);
  S.glows = {};
  if (S.quiet) paintReveal(S, S.act.total);
}

// The biggest pixel (3, 2 or 1 CSS px) that still fits the meaning line across the screen.
function revealUnit(info) {
  const need = Math.max(textWidth(info.meaning), textWidth(info.axes), textWidth(info.word) * 2) + 10;
  return [3, 2].find((u) => window.innerWidth / u >= need) || 1;
}

function revealLayout(st, info) {
  const wordW = textWidth(info.word);
  let k = clamp(Math.floor((st.cols * 0.66) / wordW), 2, 5);
  let L = stackLayout(st, wordW, k);
  while (L.height > st.rows - 6 && k > 2) {
    k -= 1;
    L = stackLayout(st, wordW, k);
  }
  return L;
}

// Emblem, eyebrow, bar, word, bar, meaning and axes, stacked and centered in the viewport.
function stackLayout(st, wordW, k) {
  const sp = k >= 5 ? 3 : k >= 3 ? 2 : 1;
  const bar = Math.max(2, k - 1);
  const depth = Math.max(1, Math.ceil(k / 2));
  const L = { k, sp, bar, depth, cols: st.cols, rows: st.rows, cx: st.cols >> 1 };
  let y = 0;
  const put = (key, h) => { L[key] = y; y += h; };
  put("emblemY", 18 * sp + 6);
  put("eyebrowY", 7 + 6);
  put("bar1Y", bar + 2 * k);
  put("wordY", 7 * k + depth + 2 * k);
  put("bar2Y", bar + 10);
  put("meaningY", 9 + 5);
  put("axesY", 7);
  L.height = y;
  const top = Math.max(2, Math.round((st.rows - y) * 0.45));
  ["emblemY", "eyebrowY", "bar1Y", "wordY", "bar2Y", "meaningY", "axesY"].forEach((key) => { L[key] += top; });
  L.wordW = wordW * k;
  L.wordX = L.cx - (L.wordW >> 1);
  L.barW = L.wordW + 8 * k;
  L.ox = L.cx - 9 * sp;
  L.oy = L.emblemY;
  return L;
}

function runBeats(S, t) {
  const beats = S.act.beats || [];
  while (S.fired < beats.length && t >= beats[S.fired][0]) {
    beats[S.fired][1](S);
    S.fired += 1;
  }
}

function quake(S, amp, ms) {
  const unit = S.L.sp * S.st.unit;
  S.stops.push(stepShake([S.st.canvas, ...pageNodes()], amp, unit, ms));
}

function paintReveal(S, t) {
  const { ctx } = S.st;
  const act = S.act;
  ctx.clearRect(0, 0, S.L.cols, S.L.rows);
  ctx.drawImage(glowFor(S, act.glow ? act.glow(t) : S.info.tone.base), 0, 0);
  if (act.backdrop) act.backdrop(ctx, t, S);
  act.emblem(ctx, t, S);
  drawEyebrow(ctx, t, S);
  drawBars(ctx, t, S);
  if (act.before) act.before(ctx, t, S);
  drawWord(ctx, t, S);
  drawLines(ctx, t, S);
  if (act.front) act.front(ctx, t, S);
}

// A soft halo in banded pixel steps behind the emblem and the word, built once per color.
function glowFor(S, color) {
  if (S.glows[color]) return S.glows[color];
  const L = S.L;
  const c = document.createElement("canvas");
  c.width = L.cols;
  c.height = L.rows;
  const g = c.getContext("2d");
  const cy = (L.emblemY + L.bar2Y) / 2;
  const rx = Math.max(L.barW * 0.68, 70);
  const ry = (L.axesY - L.emblemY) * 0.78;
  g.fillStyle = color;
  [0.035, 0.035, 0.04, 0.045].forEach((alpha, band) => {
    const k = 1 - band * 0.22;
    g.globalAlpha = alpha;
    for (let y = Math.floor(cy - ry * k); y <= cy + ry * k; y += 1) {
      const q = 1 - ((y - cy) / (ry * k)) ** 2;
      if (q <= 0) continue;
      const half = Math.round(rx * k * Math.sqrt(q));
      g.fillRect(L.cx - half, y, half * 2, 1);
    }
  });
  S.glows[color] = c;
  return c;
}

function drawEyebrow(ctx, t, S) {
  const text = "VERDICT";
  const w = textWidth(text, 2);
  drawText(ctx, text, S.L.cx - (w >> 1), S.L.eyebrowY, 1, { color: "#7f8794", track: 2, count: typed(t, 60, 28, text.length) });
}

// The two bars around the word open from the middle; the act picks their pattern.
function drawBars(ctx, t, S) {
  const L = S.L;
  const p = S.quiet ? 1 : easeOut(clamp(Math.floor(t / 40) * 40 / 240, 0, 1));
  const scale = S.act.barScale ? S.act.barScale(t) : 1;
  const w = Math.round((L.barW * p * scale) / 2) * 2;
  if (w <= 0) return;
  const x = L.cx - w / 2;
  const pattern = S.act.bars || solidBars;
  [L.bar1Y, L.bar2Y].forEach((y) => pattern(ctx, x, y, w, L.bar, t, S));
}

function solidBars(ctx, x, y, w, h, t, S) {
  ctx.fillStyle = S.info.tone.base;
  ctx.fillRect(x, y, w, h);
  ctx.fillStyle = S.info.tone.light;
  ctx.fillRect(x, y, w, 1);
}

function dashedBars(ctx, x, y, w, h, t, S) {
  ctx.fillStyle = S.info.tone.base;
  const dash = 3 * S.L.sp;
  for (let i = 0; i < w; i += dash * 2) ctx.fillRect(x + i, y, Math.min(dash, w - i), h);
}

function drawWord(ctx, t, S) {
  const { L, T, act, info } = S;
  const shown = typed(t, T.wordAt, act.letterMs, info.word.length);
  if (!shown) return;
  const tone = info.tone;
  const flashAll = act.flash && t >= T.wordEnd && t < T.wordEnd + 90;
  const color = (i, row) => {
    if (flashAll || (act.flash && t - (T.wordAt + i * act.letterMs) < 70)) return WHITE;
    return row === 0 ? tone.light : tone.base;
  };
  drawText(ctx, info.word, L.wordX, L.wordY, L.k, {
    color, count: shown, outline: INK, shade: tone.shade, depth: L.depth,
    offset: act.drop ? dropOffset(t, S) : undefined,
  });
  if (shown < info.word.length && !act.drop) {
    const x = L.wordX + (textWidth(info.word.slice(0, shown)) + 1) * L.k;
    ctx.fillStyle = tone.base;
    ctx.fillRect(x, L.wordY, 5 * L.k, 7 * L.k);
  }
}

// A letter that drops in from above and lands with one small bounce (stepped every 30 ms).
function dropOffset(t, S) {
  const { k } = S.L;
  return (i) => {
    const dt = Math.floor((t - (S.T.wordAt + i * S.act.letterMs)) / 30) * 30;
    if (dt < 180) return [0, -Math.round(6 * k * (1 - (dt / 180) ** 2))];
    if (dt < 300) return [0, -Math.round(k * 0.8 * Math.sin((Math.PI * (dt - 180)) / 120))];
    return [0, 0];
  };
}

// The meaning and the axes lines, typed, with a block cursor that blinks once they are done.
function drawLines(ctx, t, S) {
  const { L, T, info } = S;
  const mw = textWidth(info.meaning);
  const aw = textWidth(info.axes);
  const mx = L.cx - (mw >> 1);
  const ax = L.cx - (aw >> 1);
  const mc = typed(t, T.meaningAt, 15, info.meaning.length);
  const ac = typed(t, T.axesAt, 15, info.axes.length);
  drawText(ctx, info.meaning, mx, L.meaningY, 1, { color: "#eef0f4", shadow: INK, count: mc });
  const valueAt = (i) => (i >= 6 && i < 6 + info.works.length) || i >= info.axes.length - info.threat.length;
  drawText(ctx, info.axes, ax, L.axesY, 1, {
    color: (i) => (valueAt(i) ? info.tone.light : "#8d97a8"), shadow: INK, count: ac,
  });
  if (t < T.meaningAt - 60) return;
  const done = t >= T.axesEnd;
  if (done && Math.floor((t - T.axesEnd) / 420) % 2) return;
  const line = mc < info.meaning.length ? [mx, L.meaningY, info.meaning.slice(0, mc)] : [ax, L.axesY, info.axes.slice(0, ac)];
  ctx.fillStyle = done ? info.tone.base : "#eef0f4";
  ctx.fillRect(line[0] + textWidth(line[2]) + (line[2] ? 2 : 0), line[1], 5, 7);
}

// ---------------------------------------------------------------------------------- sprites

// A thick check mark, as the order its pixels are drawn in (sprite pixels of an 18x18 box).
function checkPath() {
  const pts = [];
  const seg = (x0, y0, x1, y1) => {
    const n = Math.max(Math.abs(x1 - x0), Math.abs(y1 - y0));
    for (let i = 0; i <= n; i += 1) pts.push([Math.round(x0 + ((x1 - x0) * i) / n), Math.round(y0 + ((y1 - y0) * i) / n)]);
  };
  seg(2, 9, 6, 13);
  seg(7, 12, 16, 3);
  return pts;
}
const CHECK = checkPath();

// Draws the first `n` steps of the check (3x3 blocks), with a dark underside and a white tip.
function drawCheck(ctx, S, n, tone, shift) {
  const { ox, oy, sp } = S.L;
  const pts = CHECK.slice(0, n);
  const at = (p, i) => [ox + (p[0] - 1 + (shift ? shift(p[1], i) : 0)) * sp, oy + (p[1] - 1) * sp];
  ctx.fillStyle = INK;
  pts.forEach((p, i) => { const [x, y] = at(p, i); ctx.fillRect(x - S.L.sp, y - S.L.sp, 5 * sp, 6 * sp); });
  ctx.fillStyle = tone.shade;
  pts.forEach((p, i) => { const [x, y] = at(p, i); ctx.fillRect(x, y + sp, 3 * sp, 3 * sp); });
  ctx.fillStyle = tone.base;
  pts.forEach((p, i) => { const [x, y] = at(p, i); ctx.fillRect(x, y, 3 * sp, 3 * sp); });
  ctx.fillStyle = tone.light;
  pts.forEach((p, i) => { const [x, y] = at(p, i); ctx.fillRect(x, y, 3 * sp, sp); });
  if (n > 0 && n < CHECK.length) {
    const [x, y] = at(pts[n - 1], n - 1);
    ctx.fillStyle = WHITE;
    ctx.fillRect(x, y, 3 * sp, 3 * sp);
  }
}

// A four-point twinkle: size 0 is a dot, 1 a small plus, 2 a big star.
function drawTwinkle(ctx, x, y, s, size, color) {
  ctx.fillStyle = color;
  if (size >= 1) { ctx.fillRect(x - s * size, y, s * (2 * size + 1), s); ctx.fillRect(x, y - s * size, s, s * (2 * size + 1)); }
  ctx.fillStyle = size >= 2 ? WHITE : color;
  ctx.fillRect(x, y, s, s);
}

// The Trojan horse: a wooden knight on a wheeled cart, facing left.
const HORSE = [
  "......KK.KK........",
  ".....KLKKLK........",
  ".....KLPPPPK.......",
  "....KPPPPPPLK......",
  "...KPPPWKPPPLK.....",
  "..KPPPPKKPPPPLK....",
  ".KPPPPPPPPPPPPLK...",
  "KPPPPPPPPPPPPPLK...",
  "KPKPPPPPDPPPPPPLK..",
  "KDDPPPDKKPPPPPPLK..",
  ".KKDDDK.KPPPPPPPLK.",
  "..KKKK..KPPPPPPPLK.",
  "........KPPPPPPPPLK",
  ".....KKKKKKKKKKKKKK",
  ".....KBBBBBBBBBBBBK",
  ".....KKKKKKKKKKKKKK",
  "......KHHK....KHHK.",
  ".......KK......KK..",
];

// Snapping jaws: a red upper and lower jaw whose triangular fangs interlock when shut.
const JAW_TOP = [
  "...KKKKKKKKKKKKKKKK...",
  ".KKRRLLLLLLLLLLLLRRKK.",
  "KRRRKKRRRRRRRRRRKKRRRK",
  "KRRRRYYKRRRRRRKYYRRRRK",
  "KDDDDDDDDDDDDDDDDDDDDK",
];
const JAW_BOTTOM = [
  "KDDDDDDDDDDDDDDDDDDDDK",
  "KRRRRRRRRRRRRRRRRRRRRK",
  "KRRRRRRRRRRRRRRRRRRRRK",
  ".KKRRRRRRRRRRRRRRRRKK.",
  "...KKKKKKKKKKKKKKKK...",
];
const JAW_PAL = { K: "#0d0f13", R: "#d8323f", L: "#ff8a94", D: "#5a0f18", Y: "#ffd23c" };
const FANG_DOWN = ["WWWWG", ".WWG.", "..W.."];
const FANG_UP = ["..W..", ".WWG.", "WWWWG"];
const FANG_PAL = { W: "#f4f5f7", G: "#aab1bd" };

// The jaws `gap` sprite pixels apart (0 = snapped shut), centered in the 18x18 emblem box.
function drawJaws(ctx, S, gap) {
  const { ox, oy, sp } = S.L;
  const x0 = ox - 2 * sp;
  const mid = 9;
  const top = oy + (mid - 6 - gap) * sp;
  const low = oy + (mid + 2 + gap) * sp;
  if (gap > 0) {
    ctx.fillStyle = "#1a0507";
    ctx.fillRect(x0 + sp, top + 5 * sp, 20 * sp, (2 * gap + 3) * sp);
  }
  [1, 7, 13].forEach((x) => drawSprite(ctx, FANG_DOWN, FANG_PAL, x0 + x * sp, top + 5 * sp, sp));
  [4, 10, 16].forEach((x) => drawSprite(ctx, FANG_UP, FANG_PAL, x0 + x * sp, low - 3 * sp, sp));
  drawSprite(ctx, JAW_TOP, JAW_PAL, x0, top, sp);
  drawSprite(ctx, JAW_BOTTOM, JAW_PAL, x0, low, sp);
}

// A round bomb with a fuse curling up to the right; `burnt` fuse pixels are already black.
const FUSE = [[16, 0], [15, 0], [15, 1], [14, 1], [13, 2], [13, 3], [12, 3]];
function drawBomb(ctx, S, burnt) {
  const { ox, oy, sp } = S.L;
  const cx = 8;
  const cy = 10;
  for (let y = 3; y < 18; y += 1) {
    for (let x = 1; x < 16; x += 1) {
      const d = Math.hypot(x - cx, y - cy);
      if (d > 7) continue;
      let c = d > 6 ? INK : "#3a3f4b";
      if (d <= 6 && d > 4 && x - cx + y - cy >= 3) c = "#23262e";
      else if (d <= 6 && Math.hypot(x - cx + 2.5, y - cy + 2.5) < 1.6) c = "#c9ced7";
      else if (d <= 6 && Math.hypot(x - cx + 2, y - cy + 2) < 2.8) c = "#5d6472";
      ctx.fillStyle = c;
      ctx.fillRect(ox + x * sp, oy + y * sp, sp, sp);
    }
  }
  ctx.fillStyle = INK;
  ctx.fillRect(ox + 10 * sp, oy + 2 * sp, 4 * sp, 3 * sp);
  ctx.fillStyle = "#545b67";
  ctx.fillRect(ox + 11 * sp, oy + 3 * sp, 2 * sp, sp);
  FUSE.forEach(([x, y], i) => {
    ctx.fillStyle = i < burnt ? "#3a3434" : "#b08a5a";
    ctx.fillRect(ox + x * sp, oy + y * sp, sp, sp);
  });
}

// Pixel shards that fly out and fall (positions are a pure function of time).
function drawShards(ctx, S, t) {
  S.shards.forEach((d) => {
    const age = (t - d.at) / 1000;
    if (age < 0 || age > d.life || (age > d.life - 0.25 && Math.floor(t / 60) % 2)) return;
    const size = age > d.life / 2 ? Math.max(1, d.size >> 1) : d.size;
    ctx.fillStyle = d.c;
    ctx.fillRect(Math.round(d.x + d.vx * age), Math.round(d.y + d.vy * age + 190 * age * age), size, size);
  });
}

function addShard(S, x, y, size, c, at) {
  const L = S.L;
  const cy = (L.emblemY + L.bar2Y) / 2;
  S.shards.push({
    x, y, size, c, at, life: 0.7 + Math.random() * 0.4,
    vx: (x - L.cx) * 1.5 + (Math.random() - 0.5) * 90, vy: (y - cy) * 1.2 - 40 - Math.random() * 110,
  });
}

// ------------------------------------------------------------------------------------- acts

// LEGIT: a check mark draws in, sparkles twinkle around it. Calm, no shake.
const SPARKLES = [[-13, 2], [14, 1], [-9, 15], [13, 15], [-3, -2], [20, 9], [-17, 10]];
const legitAct = {
  total: 3600, wordAt: 420, letterMs: 70, flash: true,
  emblem(ctx, t, S) {
    const n = S.quiet ? CHECK.length : Math.ceil(CHECK.length * clamp(Math.floor(t / 30) * 30 / 380, 0, 1));
    const ding = t >= 380 && t < 450;
    drawCheck(ctx, S, n, ding ? tones("#d9fff0") : S.info.tone);
    if (t < 380 && !S.quiet) return;
    const { ox, oy, sp } = S.L;
    SPARKLES.forEach(([x, y], i) => {
      const phase = Math.floor((t - 380 - i * 170) / 80) % 14;
      if (phase < 0 || phase > 4) return;
      drawTwinkle(ctx, ox + x * sp, oy + y * sp, sp, [0, 1, 2, 1, 0][phase], "#b7f7da");
    });
  },
};

// TROJANIZED: it first passes for a success (green check, WORKS), glitches, then the check and
// the word shatter and a pink Trojan horse breaks out. The strongest act, with one extra shake.
const TROJAN_BREAK = 900;
const GREEN = tones("#34d399");
const trojanAct = {
  total: 4400, wordAt: 980, letterMs: 55, flash: true,
  glow: (t) => (t < TROJAN_BREAK ? GREEN.base : VERDICT_COLORS.TROJANIZED),
  beats: [[TROJAN_BREAK, (S) => { shatter(S); quake(S, 3, 460); }]],
  bars(ctx, x, y, w, h, t, S) {
    const pink = t < TROJAN_BREAK ? 0 : Math.round(w * clamp(Math.floor((t - TROJAN_BREAK) / 35) * 35 / 150, 0, 1) / 2) * 2;
    ctx.fillStyle = GREEN.base;
    ctx.fillRect(x, y, w, h);
    ctx.fillStyle = S.info.tone.base;
    ctx.fillRect(x + (w - pink) / 2, y, pink, h);
    ctx.fillStyle = pink >= w ? S.info.tone.light : GREEN.light;
    ctx.fillRect(x, y, w, 1);
  },
  emblem(ctx, t, S) {
    if (t >= TROJAN_BREAK || S.quiet) { drawHorse(ctx, t, S); return; }
    const n = Math.ceil(CHECK.length * clamp(Math.floor(t / 30) * 30 / 260, 0, 1));
    const g = glitchAt(t);
    drawCheck(ctx, S, n, GREEN, g ? (y) => Math.round((hash3(y >> 2, Math.floor(t / 40), 5) - 0.5) * 4 * g) : null);
    if (t >= 760) drawCrack(ctx, S, clamp((t - 760) / 140, 0, 1));
  },
  before(ctx, t, S) {
    if (t >= TROJAN_BREAK || S.quiet) return;
    const L = S.L;
    const word = "WORKS";
    const x = L.cx - ((textWidth(word) * L.k) >> 1);
    const shown = typed(t, 120, 55, word.length);
    const g = glitchAt(t);
    const slice = (i, row) => {
      const h = g ? hash3(row >> 1, Math.floor(t / 40), 9) : 0.5;
      return [h < 0.3 ? -L.k : h > 0.75 ? L.k : 0, 0];
    };
    if (g) {
      drawText(ctx, word, x - L.k, L.wordY, L.k, { color: "#2de2ff", count: shown, offset: slice });
      drawText(ctx, word, x + L.k, L.wordY, L.k, { color: S.info.tone.base, count: shown, offset: slice });
    }
    const flash = (i) => t - (120 + i * 55) < 70 || (t >= 395 && t < 470);
    drawText(ctx, word, x, L.wordY, L.k, {
      count: shown, outline: INK, shade: GREEN.shade, depth: L.depth, offset: slice,
      color: (i, row) => (flash(i) ? WHITE : row === 0 ? GREEN.light : GREEN.base),
    });
  },
  front(ctx, t, S) {
    drawShards(ctx, S, t);
    if (glitchAt(t) >= 2) glitchNoise(ctx, t, S);
    if (t >= TROJAN_BREAK && t < TROJAN_BREAK + 50) {
      ctx.fillStyle = "rgba(255, 45, 111, 0.38)";
      ctx.fillRect(0, 0, S.L.cols, S.L.rows);
    }
  },
};

// How hard the fake success glitches: a short tease, then a storm right before it breaks.
function glitchAt(t) {
  if (t >= 640 && t < 680) return 1;
  if (t >= 770 && t < TROJAN_BREAK) return 2;
  return 0;
}

function glitchNoise(ctx, t, S) {
  const L = S.L;
  const f = Math.floor(t / 40);
  const colors = ["#2de2ff", "#ff2d6f", WHITE, "#34d399"];
  for (let i = 0; i < 12; i += 1) {
    const x = L.cx - L.barW / 2 + Math.floor(hash3(i, f, 1) * L.barW);
    const y = L.emblemY + Math.floor(hash3(i, f, 2) * (L.bar2Y - L.emblemY));
    ctx.fillStyle = colors[i % colors.length];
    ctx.fillRect(x, y, 2 + Math.floor(hash3(i, f, 3) * 5 * L.sp), L.sp);
  }
}

const CRACK = [[15, 1], [13, 4], [14, 5], [11, 8], [12, 9], [9, 11], [10, 12], [7, 14], [6, 17]];
function drawCrack(ctx, S, p) {
  const { ox, oy, sp } = S.L;
  const n = Math.ceil(CRACK.length * p);
  for (let i = 1; i < n; i += 1) {
    const [x0, y0] = CRACK[i - 1];
    const [x1, y1] = CRACK[i];
    const steps = Math.max(Math.abs(x1 - x0), Math.abs(y1 - y0));
    for (let s = 0; s <= steps; s += 1) {
      const x = Math.round(x0 + ((x1 - x0) * s) / steps);
      const y = Math.round(y0 + ((y1 - y0) * s) / steps);
      ctx.fillStyle = INK;
      ctx.fillRect(ox + x * sp, oy + y * sp, sp, sp);
      ctx.fillStyle = "#ff8fb3";
      ctx.fillRect(ox + (x + 1) * sp, oy + y * sp, sp, sp);
    }
  }
}

// The fake check and WORKS burst into pixel shards.
function shatter(S) {
  const L = S.L;
  CHECK.forEach((p, i) => {
    if (i % 2) return;
    addShard(S, L.ox + p[0] * L.sp, L.oy + p[1] * L.sp, 2 * L.sp, i % 4 ? GREEN.base : GREEN.light, TROJAN_BREAK);
  });
  const word = "WORKS";
  const x = L.cx - ((textWidth(word) * L.k) >> 1);
  eachPixel(word, Infinity, 0, (px, py) => {
    addShard(S, x + px * L.k, L.wordY + py * L.k, L.k, py === 0 ? GREEN.light : GREEN.base, TROJAN_BREAK);
  });
}

function drawHorse(ctx, t, S) {
  const { ox, oy, sp } = S.L;
  const tone = S.info.tone;
  const since = S.quiet ? 9999 : t - TROJAN_BREAK;
  const rise = since < 40 ? 4 : since < 80 ? 2 : 0;
  const bob = since > 600 && Math.floor(since / 520) % 2 ? -1 : 0;
  const blink = Math.floor(since / 900) % 3 === 2 && since % 900 < 110;
  const pal = { K: INK, L: tone.light, P: tone.base, D: tone.shade, W: blink ? tone.base : WHITE, B: tone.deep, H: "#545b67", C: "#8d97a8" };
  drawSprite(ctx, HORSE, pal, ox, oy + (rise + bob) * sp, sp, since < 60 ? WHITE : null);
}

// MALICIOUS: the jaws wait, twitch and snap shut; red alarm bars and an alarm border. Extra shake.
const TRAP_SNAP = 300;
const maliciousAct = {
  total: 3900, wordAt: 380, letterMs: 55, flash: true,
  beats: [[TRAP_SNAP, (S) => { trapDust(S); quake(S, 2, 380); }]],
  bars(ctx, x, y, w, h, t, S) {
    const shift = t < TRAP_SNAP ? 0 : Math.floor(t / 90);
    const dark = "#2a0a10";
    for (let i = 0; i < w; i += 1) {
      for (let j = 0; j < h; j += 1) {
        ctx.fillStyle = Math.floor((i + j + shift) / 3) % 2 ? dark : S.info.tone.base;
        ctx.fillRect(x + i, y + j, 1, 1);
      }
    }
  },
  backdrop(ctx, t, S) {
    if (t < TRAP_SNAP && !S.quiet) return;
    const blink = !S.quiet && t < TRAP_SNAP + 900 && Math.floor((t - TRAP_SNAP) / 180) % 2 === 0;
    ctx.fillStyle = blink ? S.info.tone.base : "#4a121a";
    const b = 2 * S.L.sp;
    const { cols, rows } = S.L;
    ctx.fillRect(0, 0, cols, b);
    ctx.fillRect(0, rows - b, cols, b);
    ctx.fillRect(0, 0, b, rows);
    ctx.fillRect(cols - b, 0, b, rows);
  },
  emblem(ctx, t, S) {
    let gap = 0;
    if (!S.quiet && t < TRAP_SNAP) gap = t >= 160 && Math.floor(t / 50) % 2 ? 2 : 3;
    else if (!S.quiet && t < TRAP_SNAP + 40) gap = 1;
    drawJaws(ctx, S, gap);
    if (!S.quiet && t >= TRAP_SNAP && t < TRAP_SNAP + 120) {
      const { ox, oy, sp } = S.L;
      drawTwinkle(ctx, ox - 4 * sp, oy + 9 * sp, sp, t < TRAP_SNAP + 60 ? 2 : 1, "#ffd0d5");
      drawTwinkle(ctx, ox + 21 * sp, oy + 9 * sp, sp, t < TRAP_SNAP + 60 ? 2 : 1, "#ffd0d5");
    }
  },
  front(ctx, t, S) { drawShards(ctx, S, t); },
};

function trapDust(S) {
  const L = S.L;
  for (let i = 0; i < 18; i += 1) {
    const side = i % 2 ? 1 : -1;
    const x = L.cx + side * (10 + Math.random() * 3) * L.sp;
    addShard(S, x, L.oy + (8 + Math.random() * 3) * L.sp, L.sp, i % 3 ? "#8d97a8" : "#c9ced7", TRAP_SNAP);
  }
}

// INERT: the fuse burns a little, sputters and goes out; a gray puff, three dots, and the word
// drops in, deflated. No shake, no flash.
const FIZZLE = 620;
const inertAct = {
  total: 3800, wordAt: 1180, letterMs: 90, flash: false, drop: true, bars: dashedBars,
  barScale: (t) => (t < 1200 ? 1 : 1 - 0.3 * clamp(Math.floor((t - 1200) / 60) * 60 / 360, 0, 1)),
  emblem(ctx, t, S) {
    const settled = S.quiet || t >= FIZZLE;
    const burn = settled ? 3 : Math.min(3, Math.floor(t / 170));
    drawBomb(ctx, S, burn);
    const { ox, oy, sp } = S.L;
    const [fx, fy] = FUSE[Math.min(burn, FUSE.length - 1)];
    if (!settled) {
      const f = Math.floor(t / 50);
      const big = t < 340 ? (f % 3 === 0 ? 2 : 1) : f % 2;
      if (t < 340 || f % 3 !== 2) drawTwinkle(ctx, ox + fx * sp, oy + fy * sp, sp, big, t < 340 ? "#ffd23c" : "#ff6a1a");
      return;
    }
    if (!S.quiet) fizzleSmoke(ctx, t, S, ox + fx * sp, oy + fy * sp);
  },
  before(ctx, t, S) {
    if (S.quiet || t < 700 || t >= S.T.wordAt) return;
    const L = S.L;
    const shown = typed(t, 700, 160, 3);
    const w = (3 * 2 + 2 * 3) * L.k;
    for (let i = 0; i < shown; i += 1) {
      ctx.fillStyle = INK;
      ctx.fillRect(L.cx - w / 2 + i * 5 * L.k - 1, L.wordY + 5 * L.k - 1, 2 * L.k + 2, 2 * L.k + 2);
      ctx.fillStyle = S.info.tone.base;
      ctx.fillRect(L.cx - w / 2 + i * 5 * L.k, L.wordY + 5 * L.k, 2 * L.k, 2 * L.k);
    }
  },
};

function fizzleSmoke(ctx, t, S, x0, y0) {
  const sp = S.L.sp;
  [0, 170, 340].forEach((delay, i) => {
    const age = (t - FIZZLE - delay) / 950;
    if (age < 0 || age >= 1) return;
    const r = (1 + age * 2.4) * sp;
    const cx = x0 + (i - 1) * 2 * sp * age;
    const cy = y0 - age * 11 * sp;
    for (let dy = -Math.ceil(r); dy <= r; dy += 1) {
      for (let dx = -Math.ceil(r); dx <= r; dx += 1) {
        const x = Math.round(cx + dx);
        const y = Math.round(cy + dy);
        if (dx * dx + dy * dy > r * r || bayer(x, y) > 0.85 * (1 - age)) continue;
        ctx.fillStyle = dy < 0 ? "#b6bcc8" : "#7f8794";
        ctx.fillRect(x, y, 1, 1);
      }
    }
  });
}

// INCONCLUSIVE: a scanner sweeps the emblem, then a question mark blinks in and wobbles. No shake.
const inconclusiveAct = {
  total: 3600, wordAt: 460, letterMs: 45, flash: true, bars: dashedBars,
  emblem(ctx, t, S) {
    const { ox, oy, sp, k } = S.L;
    const tone = S.info.tone;
    if (!S.quiet && t < 380) {
      const p = t / 380;
      const row = Math.round((p < 0.5 ? p * 2 : 2 - p * 2) * 17);
      ctx.fillStyle = tone.deep;
      ctx.fillRect(ox - 3 * sp, oy + (row - (p < 0.5 ? 1 : -1)) * sp, 24 * sp, sp);
      ctx.fillStyle = tone.base;
      ctx.fillRect(ox - 3 * sp, oy + row * sp, 24 * sp, sp);
      return;
    }
    const on = S.quiet || t >= 740 || (t >= 380 && t < 480) || (t >= 560 && t < 660);
    if (!on) return;
    const wobble = !S.quiet && t > 900 ? [0, 1, 0, -1][Math.floor(t / 380) % 4] * sp : 0;
    const s = 2 * sp;
    drawText(ctx, "?", ox + 4 * sp + wobble, oy + 2 * sp, s, {
      outline: INK, shade: tone.shade, depth: Math.max(1, k >> 1),
      color: (i, row) => (row === 0 ? tone.light : tone.base),
    });
  },
};

const REVEAL_ACTS = { LEGIT: legitAct, TROJANIZED: trojanAct, MALICIOUS: maliciousAct, INERT: inertAct, INCONCLUSIVE: inconclusiveAct };

// For the preview page and manual checks; the live job page calls these itself.
window.PyreFx = { detonate, reveal };

function followJob(box) {
  const log = box.querySelector("[data-log]");
  const feed = box.querySelector("[data-feed]");
  const finishedAtLoad = box.dataset.finished === "1";
  const started = Number(box.dataset.started) * 1000;
  const status = document.querySelector("[data-status]");
  const elapsed = document.querySelector("[data-elapsed]");
  const resultLink = document.querySelector("[data-result-link]");
  const errorBox = box.querySelector("[data-error]");
  const errorText = box.querySelector("[data-error-text]");
  let stageIndex = -1;
  // Effects only for a run followed live: events replayed right after the page loads are history.
  const loadedAt = Date.now();
  const live = () => !finishedAtLoad && Date.now() - loadedAt > 800;
  let detonated = false;
  let revealUntil = 0;
  let revealBox = null;

  const tick = finishedAtLoad ? null : setInterval(() => {
    if (elapsed) elapsed.textContent = Math.round((Date.now() - started) / 1000) + " s";
  }, 1000);

  function logLine(text, cls) {
    if (!log) return;
    const stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 8;
    log.appendChild(el("span", "ln" + (cls ? " " + cls : ""), text + "\n"));
    if (stick) log.scrollTop = log.scrollHeight;
  }

  // A job can run several PoCs in a row: each run starts with clean stages.
  function nextRun() {
    if (stageIndex < 0) return;
    stageIndex = -1;
    detonated = false;
    box.querySelectorAll("[data-stage]").forEach((n) => n.classList.remove("done", "active"));
    const vb = box.querySelector("[data-verdict-box]");
    if (vb) vb.classList.add("hide");
    if (feed) feed.replaceChildren();
    if (revealBox) setTimeout(revealBox.close, Math.max(0, revealUntil - Date.now()));
    revealBox = null;
  }

  function setStage(name) {
    const idx = STAGES.indexOf(name);
    if (idx < 0) return;
    stageIndex = Math.max(stageIndex, idx);
    if (name === "detonate" && !detonated && !finishedAtLoad) {
      const blast = () => {
        detonated = true;
        detonate();
      };
      if (live()) blast();
      else {
        // A cached target can reach this stage right as the page loads. Play the blast if the run
        // is still detonating once the replayed history has settled (finished stages arrive together).
        const at = STAGES.indexOf("detonate");
        setTimeout(() => {
          if (!detonated && stageIndex === at) blast();
        }, Math.max(0, 850 - (Date.now() - loadedAt)));
      }
    }
    box.querySelectorAll("[data-stage]").forEach((node) => {
      const i = STAGES.indexOf(node.dataset.stage);
      node.classList.toggle("done", i < stageIndex || (i === stageIndex && name === "verdict"));
      node.classList.toggle("active", i === stageIndex && name !== "verdict");
    });
  }

  function telemetry(e) {
    if (!feed) return;
    const li = el("li");
    li.appendChild(el("span", "role role-" + e.role, e.role === "target" ? "target" : "researcher"));
    const k = el("span", "k");
    k.appendChild(el("span", "kind", e.kind));
    li.appendChild(k);
    li.appendChild(el("span", "summary", summary(e)));
    feed.appendChild(li);
    feed.scrollTop = feed.scrollHeight;
  }

  function handle(obj) {
    switch (obj.type) {
      case "run_started": {
        nextRun();
        const rid = box.querySelector("[data-run-id]");
        if (rid) rid.textContent = obj.run_id;
        logLine(`run ${obj.run_id} started (${obj.mode})`, "sys");
        return true;
      }
      case "stage_changed":
        setStage(obj.stage);
        logLine(`› ${obj.stage.replace("_", " ")}`, "sys");
        return true;
      case "note":
        logLine(obj.text, "sys");
        return true;
      case "telemetry":
        telemetry(obj.event);
        return true;
      case "poc_exited":
        logLine(`PoC exited with code ${obj.exit_code}` + (obj.claim_tail ? `. It said: ${obj.claim_tail}` : ""));
        return true;
      case "verdict_ready": {
        setStage("verdict");
        const vb = box.querySelector("[data-verdict-box]");
        const v = obj.verdict_report;
        if (vb && v) {
          const badge = el("span", "badge v-" + v.verdict, v.verdict);
          const slot = vb.querySelector("[data-verdict]");
          slot.replaceChildren(badge);
          vb.querySelector("[data-verdict-axes]").textContent =
            `Works ${String(v.exploit_result.outcome).replace("_", " ")} · Threat ${v.threat_result.outcome}`;
          vb.classList.remove("hide");
        }
        logLine(`verdict: ${v ? v.verdict : "?"}`, "sys");
        if (v && live() && !revealBox) {
          // The meaning line comes from the page's <template data-verdict-text>.
          revealBox = reveal(v, null, () => {
            if (resultLink && !resultLink.classList.contains("hide")) window.location.href = resultLink.href;
            else revealBox.close();
          });
          revealUntil = Date.now() + revealBox.ms;
        }
        return true;
      }
      case "run_failed":
        logLine(`run failed: ${obj.error}`, "err");
        return true;
      default:
        return false;
    }
  }

  const source = new EventSource(box.dataset.stream);
  source.onmessage = (ev) => {
    const line = JSON.parse(ev.data);
    if (typeof line === "string" && line.startsWith("{")) {
      try {
        const obj = JSON.parse(line);
        if (obj && typeof obj === "object" && obj.type && handle(obj)) return;
      } catch (_) { /* plain text */ }
    }
    logLine(String(line));
  };
  source.addEventListener("done", (ev) => {
    source.close();
    if (tick) clearInterval(tick);
    const data = JSON.parse(ev.data);
    if (status) {
      status.className = "status " + data.status;
      status.textContent = data.status === "done" ? "✓ done" : "✕ failed";
    }
    if (data.error && errorBox) {
      errorText.textContent = data.error;
      errorBox.classList.remove("hide");
    }
    if (data.link && resultLink) {
      resultLink.href = data.link;
      resultLink.classList.remove("hide");
      if (data.status === "done") resultLink.classList.add("btn-primary");
    }
    if (finishedAtLoad) return;
    if (data.status === "done" && data.link) {
      // Let the verdict reveal finish before opening the verdict page.
      setTimeout(() => { window.location.href = data.link; }, Math.max(1200, revealUntil - Date.now()));
    } else if (!["detonate", "play"].includes(box.dataset.kind)) {
      // Results (lab check grid, target details) are rendered by the server.
      setTimeout(() => window.location.reload(), 600);
    }
  });
  source.onerror = () => {
    if (source.readyState === EventSource.CLOSED && tick) clearInterval(tick);
  };
}

function setBusy(form) {
  const btn = form.querySelector("button[type=submit], button:not([type])");
  if (!btn || btn.disabled) return;
  btn.disabled = true;
  btn.replaceChildren(el("span", "spinner"), document.createTextNode(" " + (form.dataset.busy || "Working…")));
}

function initPick(form) {
  const rows = Array.from(form.querySelectorAll("tr[data-row]"));
  const count = form.querySelector("[data-pick-count]");
  const all = form.querySelector("[data-pick-all]");
  const filter = document.querySelector("[data-filter]");
  function refresh() {
    let n = 0;
    rows.forEach((r) => {
      const cb = r.querySelector("input[type=checkbox]");
      r.classList.toggle("picked", cb.checked);
      if (cb.checked) n += 1;
    });
    if (count) count.textContent = String(n);
  }
  form.addEventListener("change", (ev) => {
    if (ev.target === all) {
      rows.forEach((r) => {
        if (!r.classList.contains("hide")) r.querySelector("input[type=checkbox]").checked = all.checked;
      });
    }
    refresh();
  });
  rows.forEach((r) => r.addEventListener("click", (ev) => {
    if (ev.target.closest("a, input, button")) return;
    const cb = r.querySelector("input[type=checkbox]");
    cb.checked = !cb.checked;
    refresh();
  }));
  // A row is shown when it matches the text and comes from the pressed source chip, if any.
  const chips = Array.from(document.querySelectorAll("button[data-source]"));
  function narrow() {
    const q = filter ? filter.value.trim().toLowerCase() : "";
    const on = chips.find((c) => c.getAttribute("aria-pressed") === "true");
    rows.forEach((r) => {
      const text = q === "" || r.textContent.toLowerCase().includes(q);
      const source = !on || r.dataset.sources.split(" ").includes(on.dataset.source);
      r.classList.toggle("hide", !(text && source));
    });
  }
  chips.forEach((chip) => chip.addEventListener("click", () => {
    const next = chip.getAttribute("aria-pressed") !== "true";
    chips.forEach((c) => c.setAttribute("aria-pressed", String(c === chip && next)));
    narrow();
  }));
  if (filter) {
    filter.addEventListener("input", narrow);
    filter.addEventListener("keydown", (ev) => { if (ev.key === "Enter") ev.preventDefault(); });
  }
  refresh();
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-job]").forEach(followJob);

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (ev) => {
      if (!window.confirm(form.dataset.confirm)) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
      }
    });
  });

  document.querySelectorAll("form[data-busy]").forEach((form) => {
    form.addEventListener("submit", () => setTimeout(() => setBusy(form), 0));
  });

  document.querySelectorAll("a[data-busy-link]").forEach((a) => {
    a.addEventListener("click", () => {
      a.replaceChildren(el("span", "spinner"), document.createTextNode(" " + a.dataset.busyLink));
    });
  });

  document.querySelectorAll("[data-pct]").forEach((bar) => {
    const pct = Math.max(0, Math.min(100, Number(bar.dataset.pct) || 0));
    bar.style.width = pct + "%";
  });

  document.querySelectorAll("tr[data-href]").forEach((row) => {
    row.addEventListener("click", (ev) => {
      if (ev.target.closest("a, button, input, form")) return;
      window.location.href = row.dataset.href;
    });
  });

  document.querySelectorAll("form[data-pick]").forEach(initPick);
});
