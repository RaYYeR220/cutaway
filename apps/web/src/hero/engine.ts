/**
 * The Nets scene. Money (600 discs) rests on a lattice net (ML-DSA-87, ink) pinned at both ends,
 * above two hash nets (SLH-DSA, lime) whose knots sit where SHA-256 puts them.
 *
 * Replay, step by step:
 *   1. silent break: a stolen lattice key peels one day's limit off toward an attacker mark,
 *      and is refused for more;
 *   2. proof: a forged ML-DSA-87 signature strikes the public canary;
 *   3. every pin releases in one frame, the lattice net falls away and fades;
 *   4. the discs drop, damped, into the hash nets, none lost;
 *   5. "Lattice net cut away · balance held"; the attacker gets nothing more.
 * Clicking the lattice net (or "Prove a break") replays from step 2.
 */

const INK = "236,235,226";
const ACC = "198,240,58";
const TINT = "226,255,138";
const GROUND = "14,15,12";
const LOSS = "255,106,85";
const TAU = Math.PI * 2;

const clamp = (v: number, a = 0, b = 1) => Math.max(a, Math.min(b, v));
const lerp = (a: number, b: number, t: number) => a + (b - a) * t;
const eOut = (t: number) => 1 - Math.pow(1 - t, 4);
const eIO = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);

// ------------------------------------------------------------------ SHA-256 (sync, for knot positions)
const sha256 = (() => {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const r = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  return (str: string) => {
    const bytes = new TextEncoder().encode(str);
    const l = bytes.length;
    const nb = ((l + 9 + 63) >> 6) << 6;
    const m = new Uint8Array(nb);
    m.set(bytes);
    m[l] = 0x80;
    const dv = new DataView(m.buffer);
    dv.setUint32(nb - 4, l * 8);
    const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const w = new Uint32Array(64);
    for (let o = 0; o < nb; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (let i = 0; i < 64; i++) {
        const t1 = (hh + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        const t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i]);
    return out;
  };
})();

const makeRng = (seed: number) => () => {
  seed |= 0;
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};

// ------------------------------------------------------------------ static geometry (deterministic)
interface HashNet {
  kn: { X: number; z: number }[];
  /** edges grouped by depth bin, for depth fog */
  bins: [number, number][][];
}
const FOG_BINS = 5;

function hashNet(alg: string, nx: number, nz: number, jit: number): HashNet {
  const kn: HashNet["kn"] = [];
  const bins: HashNet["bins"] = Array.from({ length: FOG_BINS }, () => []);
  for (let k = 0; k <= nz; k++)
    for (let i = 0; i <= nx; i++) {
      const idx = k * (nx + 1) + i;
      const h = sha256(`${alg}|${idx}`);
      const jx = (((h[0] << 8) | h[1]) / 65535 - 0.5) * 2 * jit;
      const jz = (((h[2] << 8) | h[3]) / 65535 - 0.5) * 2 * jit;
      const edge = i === 0 || i === nx;
      kn.push({ X: -1 + (2 * (i + (edge ? 0 : jx))) / nx, z: clamp((k + (k === 0 || k === nz ? 0 : jz)) / nz) });
    }
  const add = (a: number, b: number) => {
    const z = (kn[a].z + kn[b].z) / 2;
    bins[Math.min(FOG_BINS - 1, Math.floor(z * FOG_BINS))].push([a, b]);
  };
  for (let k = 0; k <= nz; k++)
    for (let i = 0; i <= nx; i++) {
      const idx = k * (nx + 1) + i;
      if (i < nx) add(idx, idx + 1);
      if (k < nz) add(idx, idx + nx + 1);
    }
  return { kn, bins };
}

const HN = [hashNet("SLH-DSA-SHA2-128s", 30, 4, 0.42), hashNet("SLH-DSA-SHA2-256s", 38, 5, 0.42)];

interface Coin {
  X: number;
  z: number;
  d: number;
  a: number;
  h: number;
  /** part of the daily-limit sliver the silent break takes */
  sliver: number; // -1 = no, else index in the sliver
}

const N_COINS = 600;
const SLIVER = 60; // the drill's daily limit is a tenth of the vault
const COINS: Coin[] = (() => {
  const rng = makeRng(20261130);
  const gauss = () => {
    let u = 0, v = 0;
    while (!u) u = rng();
    while (!v) v = rng();
    return Math.sqrt(-2 * Math.log(u)) * Math.cos(TAU * v);
  };
  const list: Coin[] = [];
  for (let i = 0; i < N_COINS; i++) {
    let X: number;
    do X = gauss() * 0.2;
    while (Math.abs(X) > 0.7);
    list.push({ X, z: 0.08 + rng() * 0.84, d: rng() * 0.09, a: 0.7 + rng() * 0.3, h: 0, sliver: -1 });
  }
  const bins = new Map<string, number>();
  for (const c of list) {
    const k = `${Math.round(c.X * 40)}:${Math.round(c.z * 7)}`;
    const n = bins.get(k) ?? 0;
    c.h = n;
    bins.set(k, n + 1);
  }
  // the sliver: coins on top of the heap on the attacker's side
  const ranked = list
    .map((c, i) => ({ i, s: c.X * 1.4 + c.h * 0.05 - c.z * 0.35 + rng() * 0.32 }))
    .sort((a, b) => b.s - a.s)
    .slice(0, SLIVER);
  ranked.forEach((r, j) => (list[r.i].sliver = j));
  list.sort((a, b) => b.z - a.z);
  return list;
})();

// pile slots at the attacker mark: a small mound, 14 + 12 + … + 1 = 60
const PILE: { dx: number; dy: number }[] = (() => {
  const rows = [14, 12, 10, 8, 6, 4, 3, 2, 1];
  const out: { dx: number; dy: number }[] = [];
  rows.forEach((n, r) => {
    for (let i = 0; i < n; i++) out.push({ dx: i - (n - 1) / 2, dy: r });
  });
  return out;
})();

// ------------------------------------------------------------------ timeline (seconds)
const T = {
  thief: 0, // attacker mark appears
  peel0: 0.45, // first coin leaves
  peelSpread: 1.15,
  peelDur: 0.95,
  refuse: 2.55, // attempt above the limit is refused
  prove0: 3.25, // forged signature leaves the edge
  hit: 4.05, // canary struck, pins release
  cap: 5.5, // caption
  hold: 14.2, // run ends, reset fades
};
const GRAV = 2300; // px/s²

export interface LabelEls {
  canary: HTMLElement;
  hash: HTMLElement;
  cap: HTMLElement;
  forge: HTMLElement;
  thief: HTMLElement;
  tip: HTMLElement;
}

export interface CanaryText {
  idle: [string, string];
  dead: [string, string];
}

export interface NetsOptions {
  hero: HTMLElement;
  canvas: HTMLCanvasElement;
  copy: HTMLElement;
  labels: LabelEls;
  reduce: boolean;
  canaryText: CanaryText;
}

export interface NetsScene {
  prove(): void;
  setCanaryText(t: CanaryText): void;
  destroy(): void;
}

interface Geo {
  W: number;
  H: number;
  mobile: boolean;
  cx: number;
  half: number;
  hHalf: number;
  pinY: number;
  sag: number;
  rise: number;
  shrink: number;
  gap1: number;
  gap2: number;
  nx: number;
  nz: number;
  coinR: number;
}

export function createNets(o: NetsOptions): NetsScene {
  const { hero, canvas: cv, copy, labels: L } = o;
  const ctx = cv.getContext("2d", { alpha: true })!;
  const reduce = o.reduce;
  let canaryText = o.canaryText;

  let G: Geo | null = null;
  let dpr = 1;

  // lime glow sprite for hash knots
  const glow = document.createElement("canvas");
  {
    const s = 64;
    glow.width = glow.height = s;
    const g = glow.getContext("2d")!;
    const grd = g.createRadialGradient(s / 2, s / 2, 0, s / 2, s / 2, s / 2);
    grd.addColorStop(0, `rgba(${TINT},0.55)`);
    grd.addColorStop(0.25, `rgba(${ACC},0.22)`);
    grd.addColorStop(1, `rgba(${ACC},0)`);
    g.fillStyle = grd;
    g.fillRect(0, 0, s, s);
  }

  // state
  const S = {
    clock: 0,
    mode: "idle" as "idle" | "run" | "reset",
    t0: 0,
    idle0: 0,
    r0: 0,
    first: true,
    silent: true,
    hover: false,
    dead: undefined as boolean | undefined,
    thiefCut: undefined as boolean | undefined,
    refused: undefined as boolean | undefined,
    capSilent: undefined as boolean | undefined,
    par: { x: 0, y: 0, tx: 0, ty: 0 },
    visible: true,
    raf: 0,
    last: 0,
    canary: { x: 0, y: 0 },
  };

  function layout() {
    const hr = hero.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2.5);
    const W = hr.width, H = hr.height, mobile = W < 700;
    cv.width = Math.round(W * dpr);
    cv.height = Math.round(H * dpr);
    cv.style.width = `${W}px`;
    cv.style.height = `${H}px`;
    const copyBottom = copy.offsetTop + copy.offsetHeight;
    const zTop = mobile ? copyBottom + 86 : Math.max(H * 0.4, copyBottom - 150);
    const zh = Math.max(160, H - (mobile ? 70 : 52) - zTop);
    const half = W * (mobile ? 0.45 : 0.47);
    G = {
      W, H, mobile,
      cx: W / 2,
      half,
      hHalf: half * 0.93,
      pinY: zTop + zh * (mobile ? 0.12 : 0.2),
      sag: zh * (mobile ? 0.34 : 0.42),
      rise: zh * (mobile ? 0.1 : 0.11),
      shrink: 0.13,
      gap1: mobile ? zh * 0.2 : Math.min(96, zh * 0.19),
      gap2: mobile ? zh * 0.27 : Math.min(128, zh * 0.25),
      nx: Math.round((W * 0.94) / (mobile ? 12 : 17)),
      nz: mobile ? 6 : 8,
      coinR: mobile ? 2.4 : 3.6,
    };
    fixLabels();
  }

  // projection: X in [-1,1] across a span, z in [0,1] depth (0 = front); `layer` scales parallax
  function P(X: number, z: number, half: number, y0: number, sag: number, extra = 0, layer = 1) {
    const g = G!;
    const s = 1 - g.shrink * z;
    const prof = 1 - X * X;
    const pf = layer * (1 - 0.45 * z);
    return {
      x: g.cx + X * half * s + S.par.x * 14 * pf,
      y: y0 + (sag + extra) * prof * s - g.rise * z + S.par.y * 6 * pf,
      s,
    };
  }

  function timeline() {
    const t = S.clock;
    if (reduce) return { tau: 99, A: 1, silent: true };
    if (S.mode === "idle") return { tau: -1, A: 1, silent: S.silent };
    if (S.mode === "run") return { tau: t - S.t0, A: 1, silent: S.silent };
    const r = t - S.r0;
    if (r < 0.5) return { tau: 99, A: 1 - eIO(r / 0.5), silent: S.silent };
    return { tau: -1, A: eIO(clamp((r - 0.5) / 0.6)), silent: S.silent };
  }

  const fog = (z: number) => 1 - 0.55 * z;

  function setText(el: HTMLElement, b: string, span: string) {
    const kids = el.children;
    if (kids[0] && kids[0].textContent !== b) kids[0].textContent = b;
    if (kids[1] && kids[1].textContent !== span) kids[1].textContent = span;
  }

  function fixLabels() {
    for (const el of [L.canary, L.hash, L.cap, L.forge, L.thief]) {
      const w = el.offsetWidth;
      el.style.marginLeft = el.classList.contains("c") ? `${-w / 2}px` : el.classList.contains("r") ? `${-w}px` : "0";
    }
  }

  const place = (el: HTMLElement, x: number, y: number, a: number) => {
    el.style.transform = `translate3d(${Math.round(x)}px,${Math.round(y)}px,0)`;
    el.style.opacity = a <= 0.001 ? "0" : a.toFixed(3);
  };

  function draw() {
    const g = G;
    if (!g) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, g.W, g.H);
    const { tau, A: A0, silent } = timeline();
    const t = S.clock;
    const intro = reduce ? 1 : eOut(clamp((t - 0.15) / 0.95));
    const A = A0 * intro;
    const br = reduce ? 0 : Math.sin((TAU * t) / 10); // nets breathe 1px every 10 s
    const dead = tau >= T.hit;
    const tf = dead ? tau - T.hit : 0; // time since the pins released
    const latY = g.pinY + br + (1 - intro) * 12;
    const h1Y = g.pinY + g.gap1 - br * 0.6;
    const h2Y = g.pinY + g.gap2 + br * 0.4;
    const L1 = 1, LH1 = 0.72, LH2 = 0.5; // parallax layers

    // landed fraction → hash-net deflection (damped follow, no bounce)
    const landT = dead ? clamp((tf - 0.18) / 0.9) : 0;
    const defl = eOut(landT);
    const def1 = 22 * defl * (g.mobile ? 0.6 : 1);
    const def2 = 9 * defl * (g.mobile ? 0.6 : 1);

    // ---------------------------------------------------------------- hash nets (reserve), lime
    const nets: [HashNet, number, number, string, number, number, number, number][] = [
      [HN[1], h2Y, def2, TINT, 0.2, 0.5, g.hHalf * 0.94, LH2],
      [HN[0], h1Y, def1, ACC, 0.4, 0.92, g.hHalf, LH1],
    ];
    for (const [net, y0, ex, col, la, ka, hh, layer] of nets) {
      const pts = net.kn.map((k) => P(k.X, k.z, hh, y0, g.sag, ex, layer));
      const lift = dead ? 0.2 * defl : 0;
      ctx.strokeStyle = `rgb(${col})`;
      ctx.lineWidth = 0.8;
      net.bins.forEach((edges, b) => {
        ctx.globalAlpha = A * (la + lift) * fog((b + 0.5) / FOG_BINS);
        ctx.beginPath();
        for (const [i, j] of edges) {
          ctx.moveTo(pts[i].x, pts[i].y);
          ctx.lineTo(pts[j].x, pts[j].y);
        }
        ctx.stroke();
      });
      // soft glow on the knots, brighter once the net carries the money
      const gs = (g.mobile ? 9 : 13) * (layer === LH1 ? 1 : 0.8);
      const ga = (layer === LH1 ? 0.3 : 0.16) + 0.35 * (dead ? defl : 0);
      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];
        ctx.globalAlpha = A * ga * fog(net.kn[i].z);
        const s = gs * p.s;
        ctx.drawImage(glow, p.x - s, p.y - s, s * 2, s * 2);
      }
      // knots, one fill per depth band
      ctx.fillStyle = `rgb(${col})`;
      for (let b = 0; b < FOG_BINS; b++) {
        ctx.globalAlpha = A * ka * fog((b + 0.5) / FOG_BINS);
        ctx.beginPath();
        for (let i = 0; i < pts.length; i++) {
          if (Math.min(FOG_BINS - 1, Math.floor(net.kn[i].z * FOG_BINS)) !== b) continue;
          const p = pts[i];
          ctx.moveTo(p.x + 1.15 * p.s, p.y);
          ctx.arc(p.x, p.y, 1.15 * p.s, 0, TAU);
        }
        ctx.fill();
      }
      // end rails
      ctx.lineWidth = 1;
      for (const sd of [-1, 1]) {
        const a = P(sd, 0, hh, y0, g.sag, 0, layer), b = P(sd, 1, hh, y0, g.sag, 0, layer);
        ctx.globalAlpha = A * ka * 0.8;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(a.x, a.y, 2, 0, TAU);
        ctx.arc(b.x, b.y, 1.7, 0, TAU);
        ctx.fill();
      }
    }

    // ---------------------------------------------------------------- lattice net (main), ink, pinned at both ends
    const fallY = dead ? 0.5 * GRAV * tf * tf : 0;
    const latA = dead ? 1 - clamp(tf / 0.62) : 1;
    const slackX = dead ? 1 - 0.06 * eOut(clamp(tf / 0.6)) : 1;
    const hov = S.hover && !dead && tau < 0 ? 1 : 0;
    if (latA > 0) {
      const { nx, nz } = g;
      const grid: { x: number; y: number; s: number }[][] = [];
      for (let k = 0; k <= nz; k++) {
        const row = [];
        for (let i = 0; i <= nx; i++) {
          const X = (-1 + (2 * i) / nx) * slackX;
          const p = P(X, k / nz, g.half, latY, g.sag, 0, L1);
          p.y += fallY * (1 + 0.25 * (1 - X * X));
          row.push(p);
        }
        grid.push(row);
      }
      ctx.strokeStyle = `rgb(${INK})`;
      ctx.lineWidth = 0.8;
      const base = A * latA * (0.22 + 0.12 * hov);
      // rows, fogged by depth
      for (let k = 0; k <= nz; k++) {
        const row = grid[k];
        ctx.globalAlpha = base * fog(k / nz);
        ctx.beginPath();
        ctx.moveTo(row[0].x, row[0].y);
        for (const p of row) ctx.lineTo(p.x, p.y);
        ctx.stroke();
      }
      // columns, one segment band per depth step
      for (let k = 0; k < nz; k++) {
        ctx.globalAlpha = base * fog((k + 0.5) / nz);
        ctx.beginPath();
        for (let i = 0; i <= nx; i++) {
          ctx.moveTo(grid[k][i].x, grid[k][i].y);
          ctx.lineTo(grid[k + 1][i].x, grid[k + 1][i].y);
        }
        ctx.stroke();
      }
      // front and back ropes
      ctx.lineWidth = 1;
      [grid[0], grid[nz]].forEach((row, r) => {
        ctx.globalAlpha = A * latA * (0.58 + 0.2 * hov) * (r ? fog(1) : 1);
        ctx.beginPath();
        ctx.moveTo(row[0].x, row[0].y);
        for (const p of row) ctx.lineTo(p.x, p.y);
        ctx.stroke();
      });
      ctx.fillStyle = `rgb(${INK})`;
      for (let k = 0; k <= nz; k++) {
        ctx.globalAlpha = A * latA * (0.5 + 0.2 * hov) * fog(k / nz);
        ctx.beginPath();
        for (const p of grid[k]) {
          ctx.moveTo(p.x + 0.95 * p.s, p.y);
          ctx.arc(p.x, p.y, 0.95 * p.s, 0, TAU);
        }
        ctx.fill();
      }
    }
    // pins and rails at both ends: filled while pinned, hollow (30%) once released
    for (const sd of [-1, 1]) {
      const a = P(sd, 0, g.half, latY, g.sag, 0, L1), b = P(sd, 1, g.half, latY, g.sag, 0, L1);
      ctx.lineWidth = 1;
      ctx.strokeStyle = dead ? `rgba(${INK},.3)` : `rgba(${INK},.8)`;
      ctx.globalAlpha = A;
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.stroke();
      for (let k = 0; k <= g.nz; k++) {
        const p = P(sd, k / g.nz, g.half, latY, g.sag, 0, L1);
        ctx.beginPath();
        ctx.arc(p.x, p.y, 2.1, 0, TAU);
        if (dead) {
          ctx.strokeStyle = `rgba(${INK},.3)`;
          ctx.stroke();
        } else {
          ctx.fillStyle = `rgb(${INK})`;
          ctx.fill();
        }
      }
    }

    // ---------------------------------------------------------------- canary on a stalk above the left rail
    const railMid = P(-1, 0.5, g.half, latY, g.sag, 0, L1);
    const cnx = railMid.x;
    const cny = railMid.y - (g.mobile ? 30 : 64);
    ctx.globalAlpha = A * (dead ? 0.3 : 0.6);
    ctx.strokeStyle = `rgb(${INK})`;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(railMid.x, railMid.y);
    ctx.lineTo(cnx, cny + 5);
    ctx.stroke();
    ctx.globalAlpha = A;
    if (dead) {
      ctx.strokeStyle = `rgba(${INK},.3)`;
      ctx.beginPath();
      ctx.arc(cnx, cny, 5, 0, TAU);
      ctx.stroke();
    } else {
      ctx.fillStyle = `rgb(${INK})`;
      ctx.beginPath();
      ctx.arc(cnx, cny, 5, 0, TAU);
      ctx.fill();
    }
    if (!dead && !reduce) {
      // the canary is checked every block
      const ph = (t % 2) / 2;
      ctx.globalAlpha = A * 0.35 * (1 - ph);
      ctx.strokeStyle = `rgb(${INK})`;
      ctx.beginPath();
      ctx.arc(cnx, cny, 5 + 12 * eOut(ph), 0, TAU);
      ctx.stroke();
    }
    if (dead && tf < 0.7 && !reduce) {
      const f = tf / 0.7;
      ctx.globalAlpha = A * 0.65 * (1 - f);
      ctx.strokeStyle = `rgb(${INK})`;
      ctx.beginPath();
      ctx.arc(cnx, cny, 5 + 32 * eOut(f), 0, TAU);
      ctx.stroke();
    }
    // forged signature streak from the left edge
    if (tau >= T.prove0 && tau < T.hit) {
      const p = Math.pow((tau - T.prove0) / (T.hit - T.prove0), 2.2);
      const px = lerp(0, cnx - 6, p);
      const grd = ctx.createLinearGradient(px - 140, 0, px, 0);
      grd.addColorStop(0, `rgba(${INK},0)`);
      grd.addColorStop(1, `rgba(${INK},.95)`);
      ctx.globalAlpha = A;
      ctx.strokeStyle = grd;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.moveTo(Math.max(0, px - 140), cny);
      ctx.lineTo(px, cny);
      ctx.stroke();
      ctx.fillStyle = `rgb(${INK})`;
      ctx.fillRect(px - 3, cny - 3, 6, 6);
    }

    // ---------------------------------------------------------------- attacker mark (silent break)
    const railTopR = P(1, 0.35, g.half, latY, g.sag, 0, L1);
    const thx = railTopR.x - (g.mobile ? 26 : 34);
    const thy = railTopR.y - (g.mobile ? 68 : 92);
    const thiefOn = silent && tau >= T.thief;
    const thiefA = thiefOn ? A * clamp((tau - T.thief) / 0.35) : 0;
    const pr = g.coinR * 0.92;
    const pileBase = thy + (g.mobile ? 30 : 42);
    if (thiefA > 0) {
      const cut = dead;
      // tray hairline under the pile
      ctx.globalAlpha = thiefA * (cut ? 0.28 : 0.45);
      ctx.strokeStyle = `rgb(${LOSS})`;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(thx - pr * 9, pileBase + pr * 0.9);
      ctx.lineTo(thx + pr * 9, pileBase + pr * 0.9);
      ctx.stroke();
      // the mark: ring with a slash; hollow once the stolen key stops counting
      ctx.globalAlpha = thiefA * (cut ? 0.45 : 1);
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.arc(thx, thy, 6, 0, TAU);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(thx - 3.4, thy + 3.4);
      ctx.lineTo(thx + 3.4, thy - 3.4);
      ctx.stroke();
      if (!cut && !reduce) {
        const ph = (t % 1.6) / 1.6;
        ctx.globalAlpha = thiefA * 0.3 * (1 - ph);
        ctx.beginPath();
        ctx.arc(thx, thy, 6 + 9 * eOut(ph), 0, TAU);
        ctx.stroke();
      }
      // refused: a reach above the limit stops at a lime bar (every group must sign)
      if (tau >= T.refuse && tau < T.refuse + 0.75 && !reduce) {
        const f = (tau - T.refuse) / 0.75;
        const reach = eOut(clamp(f / 0.45)) * (1 - eIO(clamp((f - 0.55) / 0.45)));
        const target = P(0.32, 0.4, g.half, latY, g.sag, 0, L1);
        const ex = lerp(thx, target.x, 0.42 * reach);
        const ey = lerp(thy, target.y - 30, 0.42 * reach);
        ctx.globalAlpha = A * 0.8;
        ctx.setLineDash([3, 4]);
        ctx.strokeStyle = `rgb(${LOSS})`;
        ctx.beginPath();
        ctx.moveTo(thx, thy);
        ctx.lineTo(ex, ey);
        ctx.stroke();
        ctx.setLineDash([]);
        const bx = lerp(thx, target.x, 0.45), by = lerp(thy, target.y - 30, 0.45);
        const ang = Math.atan2(target.y - 30 - thy, target.x - thx) + Math.PI / 2;
        ctx.globalAlpha = A * clamp(f / 0.3) * (1 - clamp((f - 0.7) / 0.3));
        ctx.strokeStyle = `rgb(${ACC})`;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.moveTo(bx - Math.cos(ang) * 8, by - Math.sin(ang) * 8);
        ctx.lineTo(bx + Math.cos(ang) * 8, by + Math.sin(ang) * 8);
        ctx.stroke();
      }
    }

    // ---------------------------------------------------------------- coins
    const r0 = g.coinR;
    const trailsLong: number[] = [];
    const trailsShort: number[] = [];
    const flying: { x: number; y: number; px: number; py: number; s: number; a: number }[] = [];
    for (const c of COINS) {
      const pile = c.h * (g.mobile ? 1.6 : 2.2) + r0 * 0.5;
      const top = P(c.X, c.z, g.half, latY, g.sag, 0, L1);
      let x = top.x, y = top.y - pile, stretch = 1;
      const s = top.s;
      const fogA = 1 - 0.35 * c.z;

      // the sliver: peels toward the attacker during a silent run, and stays there
      if (silent && c.sliver >= 0 && tau >= T.peel0 + (c.sliver / SLIVER) * T.peelSpread) {
        const start = T.peel0 + (c.sliver / SLIVER) * T.peelSpread;
        const u = reduce ? 1 : eIO(clamp((tau - start) / T.peelDur));
        const slot = PILE[c.sliver];
        const ex = thx + slot.dx * pr * 1.9;
        const ey = pileBase - slot.dy * pr * 1.05;
        const mx = (x + ex) / 2, my = Math.min(y, ey) - (g.mobile ? 30 : 56);
        const bez = (v: number) => ({
          x: (1 - v) * (1 - v) * x + 2 * (1 - v) * v * mx + v * v * ex,
          y: (1 - v) * (1 - v) * y + 2 * (1 - v) * v * my + v * v * ey,
        });
        const p = bez(u);
        if (u < 1) {
          const q = bez(Math.max(0, u - 0.07));
          flying.push({ x: p.x, y: p.y, px: q.x, py: q.y, s: lerp(s, 0.92, u), a: A * c.a });
          continue;
        }
        ctx.globalAlpha = A * c.a * (dead ? 0.55 : 0.92);
        ctx.fillStyle = `rgb(${INK})`;
        ctx.beginPath();
        ctx.ellipse(p.x, p.y, pr, pr * 0.52, 0, 0, TAU);
        ctx.fill();
        ctx.globalAlpha = A * 0.9;
        ctx.strokeStyle = `rgb(${GROUND})`;
        ctx.lineWidth = 0.7;
        ctx.stroke();
        continue;
      }

      if (dead) {
        const land = P(c.X, c.z, g.hHalf, h1Y, g.sag, def1, LH1);
        const ly = land.y - pile;
        const y0 = top.y - pile;
        const tt = Math.max(0, tf - c.d);
        const fy = y0 + 0.5 * GRAV * tt * tt;
        if (fy < ly) {
          y = fy;
          x = lerp(top.x, land.x, clamp((fy - y0) / Math.max(1, ly - y0)));
          const v = GRAV * tt;
          const len = Math.min(v * 0.03, 46);
          if (len > 2 && !reduce) {
            trailsLong.push(x, y - len, x, y - r0);
            trailsShort.push(x, y - len * 0.45, x, y);
          }
          stretch = 1 + Math.min(v / 2600, 0.55);
        } else {
          y = ly;
          x = land.x;
        }
      }
      ctx.globalAlpha = A * c.a * fogA;
      ctx.fillStyle = `rgb(${INK})`;
      ctx.beginPath();
      ctx.ellipse(x, y, r0 * s, r0 * 0.52 * s * stretch, 0, 0, TAU);
      ctx.fill();
      ctx.globalAlpha = A * 0.9;
      ctx.strokeStyle = `rgb(${GROUND})`;
      ctx.lineWidth = 0.7;
      ctx.stroke();
    }
    // motion trails for the falling discs, batched
    if (trailsLong.length) {
      ctx.lineCap = "round";
      ctx.strokeStyle = `rgb(${INK})`;
      ctx.lineWidth = r0 * 1.15;
      ctx.globalAlpha = A * 0.07;
      ctx.beginPath();
      for (let i = 0; i < trailsLong.length; i += 4) {
        ctx.moveTo(trailsLong[i], trailsLong[i + 1]);
        ctx.lineTo(trailsLong[i + 2], trailsLong[i + 3]);
      }
      ctx.stroke();
      ctx.lineWidth = r0 * 1.4;
      ctx.globalAlpha = A * 0.12;
      ctx.beginPath();
      for (let i = 0; i < trailsShort.length; i += 4) {
        ctx.moveTo(trailsShort[i], trailsShort[i + 1]);
        ctx.lineTo(trailsShort[i + 2], trailsShort[i + 3]);
      }
      ctx.stroke();
      ctx.lineCap = "butt";
    }
    // discs in flight to the attacker, with a short trail
    if (flying.length) {
      ctx.lineCap = "round";
      ctx.strokeStyle = `rgb(${INK})`;
      ctx.lineWidth = r0 * 0.8;
      ctx.globalAlpha = A * 0.1;
      ctx.beginPath();
      for (const f of flying) {
        ctx.moveTo(f.px, f.py);
        ctx.lineTo(f.x, f.y);
      }
      ctx.stroke();
      ctx.lineCap = "butt";
      for (const f of flying) {
        ctx.globalAlpha = f.a;
        ctx.fillStyle = `rgb(${INK})`;
        ctx.beginPath();
        ctx.ellipse(f.x, f.y, r0 * f.s, r0 * 0.6 * f.s, 0, 0, TAU);
        ctx.fill();
      }
    }
    ctx.globalAlpha = 1;

    // ---------------------------------------------------------------- labels
    if (S.dead !== dead) {
      S.dead = dead;
      const [b, s] = dead ? canaryText.dead : canaryText.idle;
      setText(L.canary, b, s);
      fixLabels();
    }
    place(L.canary, cnx + 12, cny - 9, A);

    // hash label: right-aligned at the right pins, just under the 256s front rope
    const hx = P(1, 0, g.hHalf * 0.94, h2Y, g.sag, 0, LH2).x;
    const lw = L.hash.offsetWidth;
    const Xl = clamp((hx - lw - 10 - g.cx) / (g.hHalf * 0.94), -1, 1);
    const ry = P(Xl, 0, g.hHalf * 0.94, h2Y, g.sag, def2, LH2).y;
    const capA = clamp((tau - T.cap) / 0.5);
    place(L.hash, hx, ry + 14, A * (g.mobile ? 1 - capA : 1));

    const capSilent = silent;
    if (S.capSilent !== capSilent) {
      S.capSilent = capSilent;
      setText(
        L.cap,
        "Lattice net cut away · balance held",
        capSilent ? "the attacker kept one day's limit, then nothing" : "every coin now rests on hash keys",
      );
      fixLabels();
    }
    const bottom = P(0, 0, g.hHalf, h2Y, g.sag, def2, LH2);
    place(L.cap, g.cx, Math.min(bottom.y + 16, g.H - (g.mobile ? 96 : 100)), A * capA);

    const fa = tau >= T.prove0 ? clamp((tau - T.prove0) / 0.2) * (1 - clamp((tau - T.hit) / 0.4)) : 0;
    place(L.forge, g.mobile ? 8 : Math.max(16, cnx - 230), cny - 30, A * fa);

    // attacker label, left of the mark
    const refused = tau >= T.refuse + 0.15;
    if (S.thiefCut !== dead || S.refused !== refused) {
      S.thiefCut = dead;
      S.refused = refused;
      if (dead) setText(L.thief, "Stolen lattice key: cut away", "takes nothing from this block on");
      else if (refused) setText(L.thief, "Daily limit taken", "more needs the reserve too: refused");
      else setText(L.thief, "Stolen lattice key", "takes at most the daily limit");
      fixLabels();
    }
    // left of the mark, raised clear of the pile below it
    place(L.thief, thx - (g.mobile ? 13 : 16), thy - (g.mobile ? 18 : 24), thiefA);

    S.canary = { x: cnx, y: cny };
  }

  // ------------------------------------------------------------------ loop
  function step(dt: number) {
    S.clock += dt;
    const t = S.clock;
    const p = S.par;
    const k = 1 - Math.exp(-dt * 3.2);
    p.x += (p.tx - p.x) * k;
    p.y += (p.ty - p.y) * k;
    if (S.mode === "idle" && t - S.idle0 > (S.first ? 2.1 : 5.5)) {
      S.mode = "run";
      S.t0 = t;
      S.silent = true;
      S.hover = false;
      L.tip.classList.remove("on");
    } else if (S.mode === "run" && t - S.t0 > T.hold) {
      S.mode = "reset";
      S.r0 = t;
    } else if (S.mode === "reset" && t - S.r0 > 1.1) {
      S.mode = "idle";
      S.idle0 = t;
      S.first = false;
      S.silent = true;
    }
  }

  function frame(now: number) {
    S.raf = 0;
    if (!running()) return;
    const dt = S.last ? Math.min(0.05, (now - S.last) / 1000) : 1 / 60;
    S.last = now;
    step(dt);
    draw();
    S.raf = requestAnimationFrame(frame);
  }
  const running = () => !reduce && S.visible && !document.hidden;
  function kick() {
    if (running() && !S.raf) {
      S.last = 0;
      S.raf = requestAnimationFrame(frame);
    }
  }

  function prove() {
    if (reduce) return;
    const t = S.clock;
    if (S.mode === "run" && t - S.t0 < T.cap + 0.4) return;
    S.mode = "run";
    S.silent = false;
    S.t0 = t - T.prove0;
    S.hover = false;
    L.tip.classList.remove("on");
    cv.style.cursor = "";
    kick();
  }

  // hit-test the lattice net (intact only)
  function onNet(mx: number, my: number) {
    const g = G;
    if (!g) return false;
    const X = (mx - g.cx) / g.half;
    if (Math.abs(X) > 1) return false;
    const front = P(X, 0, g.half, g.pinY, g.sag), back = P(X, 1, g.half, g.pinY, g.sag);
    return my > back.y - 34 && my < front.y + 14;
  }

  const onMove = (e: PointerEvent) => {
    const r = cv.getBoundingClientRect();
    const mx = e.clientX - r.left, my = e.clientY - r.top;
    if (e.pointerType === "mouse" && G) {
      S.par.tx = clamp((mx - G.W / 2) / (G.W / 2), -1, 1);
      S.par.ty = clamp((my - G.H / 2) / (G.H / 2), -1, 1);
    }
    const intact = S.mode === "idle";
    S.hover = intact && onNet(mx, my);
    cv.style.cursor = S.hover ? "pointer" : "";
    L.tip.classList.toggle("on", S.hover);
    if (S.hover) L.tip.style.transform = `translate3d(${Math.round(mx + 14)}px,${Math.round(my - 38)}px,0)`;
  };
  const onLeave = () => {
    S.hover = false;
    S.par.tx = 0;
    S.par.ty = 0;
    L.tip.classList.remove("on");
  };
  const onClick = (e: MouseEvent) => {
    const r = cv.getBoundingClientRect();
    if (onNet(e.clientX - r.left, e.clientY - r.top)) prove();
  };
  cv.addEventListener("pointermove", onMove);
  cv.addEventListener("pointerleave", onLeave);
  cv.addEventListener("click", onClick);

  const ro = new ResizeObserver(() => {
    layout();
    draw();
  });
  ro.observe(hero);
  const io = new IntersectionObserver(
    (entries) => {
      S.visible = entries.some((e) => e.isIntersecting);
      kick();
    },
    { threshold: 0 },
  );
  io.observe(hero);
  const onVis = () => kick();
  document.addEventListener("visibilitychange", onVis);
  const onFonts = () => {
    layout();
    draw();
  };
  document.fonts?.ready.then(onFonts).catch(() => undefined);

  layout();
  setText(L.canary, ...canaryText.idle);
  fixLabels();
  draw();
  kick();

  return {
    prove,
    setCanaryText(tx) {
      canaryText = tx;
      S.dead = undefined; // re-apply on next frame
      if (reduce || !running()) draw();
    },
    destroy() {
      if (S.raf) cancelAnimationFrame(S.raf);
      S.raf = 0;
      ro.disconnect();
      io.disconnect();
      document.removeEventListener("visibilitychange", onVis);
      cv.removeEventListener("pointermove", onMove);
      cv.removeEventListener("pointerleave", onLeave);
      cv.removeEventListener("click", onClick);
    },
  };
}
