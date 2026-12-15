import { useEffect, useRef, useState } from 'react';
import { Button, Menu, MenuItemRadio, MenuList, MenuPopover, MenuTrigger } from '@fluentui/react-components';
import { ChevronDownRegular } from '@fluentui/react-icons';
import { cname } from '../../lib/series';

// Hits per country, one hue (log scale); click = filter the tab. world.json is plate carrée
// (x = (lon + 180)·1000/360, y = (83 − lat)·460/141, Natural Earth 110m, no Antarctica). Every view is drawn from the same
// lon/lat rings (cut at the antimeridian, a point every 2° or less so edges bend), so any two views morph frame by frame.
type LL = [number, number];
type Flat = { f: (lon: number, lat: number) => LL; h: number; xy: Record<string, Float32Array[]> };
type View = 'flat' | 'equalearth' | 'naturalearth' | 'mercator' | 'globe';
const PROJ: Record<Exclude<View, 'globe'>, (l: number, p: number) => LL> = {
  flat: (l, p) => [l, p * 1.1745],
  equalearth: (l, p) => {
    const M = Math.sqrt(3) / 2, t = Math.asin(M * Math.sin(p)), t2 = t * t, t6 = t2 * t2 * t2;
    return [l * Math.cos(t) / (M * (1.340264 + 3 * -0.081106 * t2 + t6 * (7 * 0.000893 + 9 * 0.003796 * t2))), t * (1.340264 + -0.081106 * t2 + t6 * (0.000893 + 0.003796 * t2))];
  },
  naturalearth: (l, p) => {
    const p2 = p * p, p4 = p2 * p2;
    return [l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4))), p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)))];
  },
  mercator: (l, p) => [l, Math.log(Math.tan(Math.PI / 4 + p / 2))],
};
const VIEWS: [View, string, string][] = [['flat', 'Flat', 'Plate carrée'], ['equalearth', 'Equal Earth', 'True areas'], ['naturalearth', 'Natural Earth', 'Rounded, balanced'],
  ['mercator', 'Mercator', 'Web-map shapes'], ['globe', 'Globe', 'Drag to spin']];
const VKEY = 'logwatch.mapview';
const vname = (v: unknown): View => (VIEWS.some(([k]) => k === v) ? v as View : 'flat');
const GW = 1000, GH = 600, GR = 285, D2R = Math.PI / 180;
const r1 = (n: number) => Math.round(n * 10) / 10;
const still = () => document.documentElement.classList.contains('nomotion') || matchMedia('(prefers-reduced-motion: reduce)').matches;
const inOut = (u: number) => (u < 0.5 ? 4 * u * u * u : 1 - (-2 * u + 2) ** 3 / 2), outE = (u: number) => 1 - (1 - u) ** 3;
const rotLerp = (a: LL, b: LL, e: number): LL => [a[0] + ((((b[0] - a[0]) % 360) + 540) % 360 - 180) * e, a[1] + (b[1] - a[1]) * e];
const wrapLon = (l: number) => (((l % 360) + 540) % 360) - 180;

let world: { paths: Record<string, string> } | null = null, worldP: Promise<void> | null = null;
let llCache: Record<string, LL[][]> | null = null;
function llRings() {
  if (llCache) return llCache;
  const ll = (x: number, y: number): LL => [x * 0.36 - 180, 83 - (y * 141) / 460];
  const clip = (ring: LL[], lo: boolean) => {
    const ins = (q: LL) => (lo ? q[0] >= -180 : q[0] <= 180), e = lo ? -180 : 180, out: LL[] = [];
    ring.forEach((q, i) => {
      const pr = ring[(i + ring.length - 1) % ring.length];
      if (ins(q) !== ins(pr)) out.push([e, pr[1] + ((q[1] - pr[1]) * (e - pr[0])) / (q[0] - pr[0])]);
      if (ins(q)) out.push(q);
    });
    return out;
  };
  const dense = (ring: LL[]) => ring.flatMap((q, i) => {
    const n = ring[(i + 1) % ring.length], k = Math.ceil(Math.max(Math.abs(n[0] - q[0]), Math.abs(n[1] - q[1])) / 2) || 1;
    return Array.from({ length: k }, (_, j): LL => [q[0] + ((n[0] - q[0]) * j) / k, q[1] + ((n[1] - q[1]) * j) / k]);
  });
  return (llCache = Object.fromEntries(Object.entries(world!.paths).map(([cc, d]) => [cc, (d.match(/M[^M]*/g) || [])
    .map((r) => clip(clip((r.match(/-?[\d.]+,-?[\d.]+/g) || []).map((p) => { const [x, y] = p.split(',').map(Number); return ll(x, y); }), true), false))
    .filter((r) => r.length > 2).map(dense)])));
}
function frameLL(g: number) {
  const n = 83 + 7 * g, s = -58 - 32 * g, out: LL[] = [], A = 140, O = 180;
  for (let i = 0; i < A; i++) out.push([180, n + ((s - n) * i) / A]);
  for (let i = 0; i < O; i++) out.push([180 - (360 * i) / O, s]);
  for (let i = 0; i < A; i++) out.push([-180, s + ((n - s) * i) / A]);
  for (let i = 0; i < O; i++) out.push([-180 + (360 * i) / O, n]);
  return out;
}
const projCache: Record<string, Flat> = {};
function flatProj(name: Exclude<View, 'globe'>): Flat {
  if (projCache[name]) return projCache[name];
  const raw = PROJ[name], lim = name === 'mercator' ? 85 : 90;
  const P = (lon: number, lat: number): LL => { const q = raw(lon * D2R, Math.max(-lim, Math.min(lim, lat)) * D2R); return [q[0], -q[1]]; };
  let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
  const add = ([x, y]: LL) => { x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y); };
  Object.values(llRings()).forEach((rs) => rs.forEach((r) => r.forEach((p) => add(P(...p))))); frameLL(0).forEach((p) => add(P(...p)));
  const pad = 4, s = (GW - 2 * pad) / (x1 - x0), h = (y1 - y0) * s + 2 * pad;
  const f = (lon: number, lat: number): LL => { const q = P(lon, lat); return [(q[0] - x0) * s + pad, (q[1] - y0) * s + pad]; };
  return (projCache[name] = { f, h, xy: Object.fromEntries(Object.entries(llRings()).map(([cc, rs]) => [cc, rs.map((r) => {
    const a = new Float32Array(r.length * 2); r.forEach((p, i) => { const q = f(...p); a[2 * i] = q[0]; a[2 * i + 1] = q[1]; }); return a;
  })])) });
}
function mixProj(A: Flat, B: Flat, k: number): Flat {
  if (k <= 0) return A; if (k >= 1) return B;
  const m = (a: number, b: number) => a + (b - a) * k;
  return { h: m(A.h, B.h), f: (lon, lat) => { const a = A.f(lon, lat), b = B.f(lon, lat); return [m(a[0], b[0]), m(a[1], b[1])]; },
    xy: Object.fromEntries(Object.keys(A.xy).map((cc) => [cc, A.xy[cc].map((a, i) => a.map((v, j) => m(v, B.xy[cc][i][j])))])) };
}
function ccCenter(cc: string): LL | null {
  const rs = llRings()[cc], big = rs && rs.slice().sort((a, b) => b.length - a.length)[0];
  return big ? [big.reduce((a, p) => a + p[0], 0) / big.length, Math.max(-60, Math.min(60, big.reduce((a, p) => a + p[1], 0) / big.length))] : null;
}

/** The drawing engine: one per mounted map. What's on screen = flat A→B by k, then g toward the globe. */
class Engine {
  A!: Flat; B!: Flat; k = 0; g = 0; rot: LL = [0, 0]; view: View = 'flat'; aim: LL | null = null;
  tok = 0; raf = 0; drag = false; counts: Record<string, number> = {};
  constructor(public svg: SVGSVGElement) {}
  render() {
    const { A, B, k, g, svg } = this, H = (A.h + (B.h - A.h) * k) * (1 - g) + GH * g;
    svg.setAttribute('viewBox', `0 0 ${GW} ${r1(H)}`);
    const flatAt = (cc: string, ri: number, i: number): LL => {
      const a = A.xy[cc][ri]; if (!k) return [a[2 * i], a[2 * i + 1]]; const b = B.xy[cc][ri];
      return [a[2 * i] + (b[2 * i] - a[2 * i]) * k, a[2 * i + 1] + (b[2 * i + 1] - a[2 * i + 1]) * k];
    };
    const F = k ? (lon: number, lat: number): LL => { const a = A.f(lon, lat), b = B.f(lon, lat); return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k]; } : A.f;
    const sph = svg.querySelector('.sph')!, gr = svg.querySelector<SVGPathElement>('.grat')!, sh = svg.querySelector<SVGElement>('.shade')!;
    const rings = llRings(), paths = svg.querySelectorAll<SVGPathElement>('path[data-cc]');
    if (!g) {
      paths.forEach((p) => { const cc = p.dataset.cc!;
        p.setAttribute('d', (rings[cc] || []).map((r, ri) => { let d = ''; for (let i = 0; i < r.length; i++) { const q = flatAt(cc, ri, i); d += `${i ? 'L' : 'M'}${r1(q[0])},${r1(q[1])}`; } return `${d}Z`; }).join('')); });
      sph.setAttribute('d', `M${frameLL(0).map((p) => F(...p).map(r1).join(',')).join('L')}Z`);
      gr.setAttribute('d', ''); gr.style.opacity = '0'; sh.style.opacity = '0'; svg.classList.remove('globe'); return;
    }
    const l0 = this.rot[0] * D2R, s0 = Math.sin(this.rot[1] * D2R), c0 = Math.cos(this.rot[1] * D2R), c = g >= 1 ? 0 : Math.cos((180 - 90 * g) * D2R), rr = Math.sqrt(1 - c * c);
    type V3 = [number, number, number];
    const v3 = (lon: number, lat: number): V3 => { const l = lon * D2R - l0, f = lat * D2R, cf = Math.cos(f);
      return [cf * Math.sin(l), c0 * Math.sin(f) - s0 * cf * Math.cos(l), s0 * Math.sin(f) + c0 * cf * Math.cos(l)]; };
    const O = (v: V3): LL => [GW / 2 + GR * v[0], GH / 2 - GR * v[1]];
    const at = (v: V3, fl?: LL | null): LL => { const o = O(v); if (g >= 1) return o;
      fl = fl || F(Math.atan2(v[0], v[2]) / D2R, Math.asin(Math.max(-1, Math.min(1, v[1]))) / D2R);
      return [fl[0] + (o[0] - fl[0]) * g, fl[1] + (o[1] - fl[1]) * g]; };
    const cut = (a: V3, b: V3): V3 => { const t = (a[2] - c) / (a[2] - b[2]), x = a[0] + (b[0] - a[0]) * t, y = a[1] + (b[1] - a[1]) * t, n = Math.hypot(x, y) || 1; return [(x / n) * rr, (y / n) * rr, c]; };
    type P = { v: V3; i?: number };
    const arc = (a: V3, b: V3, out: P[]) => { const t0 = Math.atan2(a[1], a[0]); let d = Math.atan2(b[1], b[0]) - t0;
      d -= 2 * Math.PI * Math.round(d / (2 * Math.PI));
      if (g < 1 && Math.sign(a[0]) === Math.sign(b[0]) && Math.sign(Math.cos(t0 + d / 2)) !== Math.sign(a[0])) d -= Math.sign(d) * 2 * Math.PI;
      const n = Math.ceil((Math.abs(d) * rr) / 0.04);
      for (let j = 1; j < n; j++) out.push({ v: [rr * Math.cos(t0 + (d * j) / n), rr * Math.sin(t0 + (d * j) / n), c] }); };
    const ring = (r: LL[], fl: ((i: number) => LL) | null) => {
      const v = r.map((p) => v3(...p)), xy = (q: V3, i: number) => { const p = at(q, fl && i >= 0 && g < 1 ? fl(i) : null); return `${r1(p[0])},${r1(p[1])}`; };
      if (v.every((q) => q[2] >= c)) return `M${v.map(xy).join('L')}Z`;
      const out: P[] = []; let exit = -1, first = -1;
      v.forEach((q, i) => { const pr = v[(i + v.length - 1) % v.length];
        if (q[2] >= c) { if (pr[2] < c) { const e = cut(pr, q); if (exit >= 0) arc(out[exit].v, e, out); else first = out.length; out.push({ v: e }); } out.push({ v: q, i }); }
        else if (pr[2] >= c) { out.push({ v: cut(pr, q) }); exit = out.length - 1; } });
      if (!out.length) return '';
      if (exit >= 0 && first >= 0) { const tail: P[] = []; arc(out[exit].v, out[first].v, tail); out.splice(exit + 1, 0, ...tail); }
      return `M${out.map((o) => xy(o.v, o.i === undefined ? -1 : o.i)).join('L')}Z`;
    };
    paths.forEach((p) => { const cc = p.dataset.cc!; p.setAttribute('d', (rings[cc] || []).map((r, ri) => ring(r, (i) => flatAt(cc, ri, i))).join('')); });
    sph.setAttribute('d', g >= 1 ? `M${GW / 2 - GR},${GH / 2}a${GR},${GR} 0 1,0 ${2 * GR},0a${GR},${GR} 0 1,0 ${-2 * GR},0Z` : ring(frameLL(g), null));
    const line = (pts: LL[]) => { let d = '', on = false; pts.forEach((p) => { const q = v3(...p); if (q[2] >= c) { const o = at(q); d += `${on ? 'L' : 'M'}${r1(o[0])},${r1(o[1])}`; on = true; } else on = false; }); return d; };
    const grat: string[] = [];
    for (let lon = -180; lon < 180; lon += 30) grat.push(line(Array.from({ length: 61 }, (_, i): LL => [lon, -90 + i * 3])));
    for (let lat = -60; lat <= 60; lat += 30) grat.push(line(Array.from({ length: 121 }, (_, i): LL => [-180 + i * 3, lat])));
    gr.setAttribute('d', grat.join('')); gr.style.opacity = String(0.6 * g); sh.style.opacity = String(Math.max(0, (g - 0.6) / 0.4));
    svg.classList.toggle('globe', g >= 1);
  }
  tween(ms: number, step: (e: number) => void, ease = inOut) {
    const tok = this.tok;
    if (still()) { step(1); this.render(); return Promise.resolve(true); }
    return new Promise<boolean>((res) => { const t0 = performance.now();
      const f = (now: number) => { if (tok !== this.tok || !this.svg.isConnected) return res(false);
        const u = Math.min(1, (now - t0) / ms); step(ease(u)); this.render();
        if (u < 1) this.raf = requestAnimationFrame(f); else res(true); };
      this.raf = requestAnimationFrame(f); });
  }
  stop() { this.tok++; cancelAnimationFrame(this.raf); }
  globeAim(): LL {
    if (this.aim) return this.aim;
    const top = Object.entries(this.counts).sort((a, b) => b[1] - a[1])[0];
    return (this.aim = (top && ccCenter(top[0])) || [10, 20]);
  }
  async go(view: View) {
    this.stop(); this.view = view;
    if (view === 'globe') {
      this.A = this.B = mixProj(this.A, this.B, this.k); this.k = 0;
      if (this.g < 1) { const g0 = this.g; if (!(await this.tween(900 - 300 * g0, (e) => { this.g = g0 + (1 - g0) * e; }))) return; }
      const a = this.rot.slice() as LL, b = this.globeAim();
      if (await this.tween(750, (e) => { this.rot = rotLerp(a, b, e); }, outE)) this.rot = [wrapLon(this.rot[0]), this.rot[1]];
      return;
    }
    const X = flatProj(view);
    if (this.g >= 1 && (this.rot[0] || this.rot[1])) { const a = this.rot.slice() as LL; if (!(await this.tween(550, (e) => { this.rot = rotLerp(a, [0, 0], e); }))) return; this.rot = [0, 0]; }
    const from = this.g >= 1 ? X : mixProj(this.A, this.B, this.k), g0 = this.g;
    this.A = from; this.B = X; this.k = 0;
    if (from === X && !g0) return;
    if (await this.tween(g0 ? 900 : 700, (e) => { this.g = g0 * (1 - e); this.k = from === X ? 0 : e; })) { this.A = this.B = X; this.k = 0; this.g = 0; }
  }
  turn(to: LL) {
    if (this.g < 1) return; this.stop();
    const a = this.rot.slice() as LL;
    void this.tween(800, (e) => { this.rot = rotLerp(a, to, e); }, outE).then((ok) => { if (ok) this.aim = this.rot = [wrapLon(this.rot[0]), this.rot[1]]; });
  }
  /** Drag (mouse, pen, sideways on touch) to spin; let go while moving and it keeps turning, slowing down. */
  bindDrag(onTipHide: () => void) {
    const svg = this.svg;
    let st: { x: number; y: number; r: LL; id: number; moved: boolean; hist: [number, number, number][] } | null = null, raf = 0;
    const draw = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; this.render(); }); };
    const down = (ev: PointerEvent) => { if (ev.button || this.g < 1) return; this.stop();
      st = { x: ev.clientX, y: ev.clientY, r: this.rot.slice() as LL, id: ev.pointerId, moved: false, hist: [] }; };
    const move = (ev: PointerEvent) => { if (!st || ev.pointerId !== st.id) return;
      const dx = ev.clientX - st.x, dy = ev.clientY - st.y;
      if (!st.moved && Math.hypot(dx, dy) < 4) return;
      if (!st.moved) { st.moved = true; this.drag = true; svg.setPointerCapture(st.id); svg.classList.add('drag'); onTipHide(); }
      const k = 180 / Math.PI / ((GR * svg.getBoundingClientRect().width) / GW);
      this.rot = [wrapLon(st.r[0] - dx * k), Math.max(-80, Math.min(80, st.r[1] + dy * k))];
      const now = performance.now(); st.hist.push([now, this.rot[0], this.rot[1]]); while (st.hist.length > 2 && now - st.hist[0][0] > 80) st.hist.shift();
      draw(); };
    const end = (ev: PointerEvent) => { if (!st) return; const s = st; st = null; svg.classList.remove('drag');
      if (!s.moved) return; setTimeout(() => { this.drag = false; }, 0); this.aim = this.rot.slice() as LL;
      const h = s.hist, a = h[0], b = h[h.length - 1], dt = b && b[0] - a[0];
      if (ev.type === 'pointercancel' || !dt || performance.now() - b[0] > 60 || still()) return;
      let vx = ((((b[1] - a[1]) % 360) + 540) % 360 - 180) / dt, vy = (b[2] - a[2]) / dt, t = performance.now(); const tok = this.tok;
      const spin = (now: number) => { if (tok !== this.tok || !svg.isConnected) return; const d = Math.min(40, now - t); t = now;
        this.rot = [wrapLon(this.rot[0] + vx * d), Math.max(-80, Math.min(80, this.rot[1] + vy * d))]; this.aim = this.rot.slice() as LL;
        const f = Math.exp(-d / 380); vx *= f; vy *= f; this.render();
        if (Math.hypot(vx, vy) > 0.004) this.raf = requestAnimationFrame(spin); };
      if (Math.hypot(vx, vy) > 0.02) this.raf = requestAnimationFrame(spin); };
    svg.addEventListener('pointerdown', down); svg.addEventListener('pointermove', move);
    svg.addEventListener('pointerup', end); svg.addEventListener('pointercancel', end);
    return () => { svg.removeEventListener('pointerdown', down); svg.removeEventListener('pointermove', move); svg.removeEventListener('pointerup', end); svg.removeEventListener('pointercancel', end); };
  }
}

const Glyph = ({ v }: { v: View }) => (
  <svg className="vg" viewBox="0 0 18 18" aria-hidden="true">
    {v === 'flat' && <><rect x="2" y="4" width="14" height="10" rx="1.5" /><path d="M2 9h14M9 4v10" /></>}
    {v === 'equalearth' && <><path d="M5 4h8c3.2 2.8 3.2 7.2 0 10H5C1.8 11.2 1.8 6.8 5 4z" /><path d="M1.9 9h14.2M9 4v10" /></>}
    {v === 'naturalearth' && <><path d="M4.6 4.2h8.8c3.5 1.6 3.5 8 0 9.6H4.6C1.1 12.2 1.1 5.8 4.6 4.2z" /><path d="M1.9 9h14.2" /></>}
    {v === 'mercator' && <><rect x="3.5" y="1.5" width="11" height="15" rx="1.5" /><path d="M3.5 9h11M3.5 5.6h11M3.5 12.4h11" /></>}
    {v === 'globe' && <><circle cx="9" cy="9" r="7" /><ellipse cx="9" cy="9" rx="3" ry="7" /><path d="M2 9h14" /></>}
  </svg>
);

export function WorldMap({ counts, unit, selected, onPick }: { counts: Record<string, number>; unit: string; selected: Set<string>; onPick: (cc: string) => void }) {
  const svgRef = useRef<SVGSVGElement>(null);
  const eng = useRef<Engine | null>(null);
  const [ready, setReady] = useState(!!world);
  const [err, setErr] = useState(false);
  const [view, setView] = useState<View>(() => vname(localStorage.getItem(VKEY)));
  const [tip, setTip] = useState<{ x: number; y: number; cc: string } | null>(null);
  const pick = useRef(onPick); pick.current = onPick;

  useEffect(() => {
    if (world) return;
    worldP ??= fetch('/static/world.json?v=3').then((r) => r.json()).then((w) => { world = w; });
    worldP.then(() => setReady(true), () => setErr(true));
  }, []);
  // first draw: the saved view, no morph; the globe swings round to the busiest country
  useEffect(() => {
    const svg = svgRef.current; if (!ready || !svg) return;
    const e = new Engine(svg); eng.current = e; e.counts = counts;
    const v = view, base = flatProj(v === 'globe' ? 'flat' : v);
    Object.assign(e, { A: base, B: base, k: 0, g: v === 'globe' ? 1 : 0, view: v, rot: [0, 0] });
    if (v === 'globe') { const to = e.globeAim(); e.rot = still() ? (to.slice() as LL) : [wrapLon(to[0] + 70), to[1] * 0.3]; e.render(); e.turn(to); }
    else e.render();
    const off = e.bindDrag(() => setTip(null));
    return () => { e.stop(); off(); eng.current = null; };
  }, [ready]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (eng.current) eng.current.counts = counts; }, [counts]);

  const choose = (v: View) => { setView(v); if (v === 'flat') localStorage.removeItem(VKEY); else localStorage.setItem(VKEY, v); if (eng.current && v !== eng.current.view) void eng.current.go(v); };
  const max = Math.max(1, ...Object.values(counts)), L = Math.log(max + 1);
  const top = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
  const fill = (cc: string) => { const n = counts[cc] || 0; return n ? `color-mix(in oklab, var(--s1) ${Math.round(30 + (70 * Math.log(n + 1)) / L)}%, var(--mapland))` : undefined; };

  if (err) return <div className="wmap"><span className="muted small">Map failed to load.</span></div>;
  return (
    <div className="wmap-wrap">
      <div className="wmap" onMouseLeave={() => setTip(null)}>
        {!ready ? <span className="muted small">Loading map…</span> : (
          <svg ref={svgRef} viewBox={`0 0 ${GW} 500`} role="img" aria-label={`${unit} per country`}
            onMouseMove={(ev) => { if (eng.current?.drag) return; const p = (ev.target as Element).closest('path[data-cc]') as SVGPathElement | null;
              const r = ev.currentTarget.parentElement!.getBoundingClientRect();
              setTip(p ? { x: ev.clientX - r.left, y: ev.clientY - r.top, cc: p.dataset.cc! } : null); }}
            onClickCapture={(ev) => { if (eng.current?.drag) ev.stopPropagation(); }}
            onClick={(ev) => { const p = (ev.target as Element).closest('path[data-cc]') as SVGPathElement | null; if (!p) return; const cc = p.dataset.cc!; pick.current(cc);
              const e = eng.current; if (e && e.view === 'globe' && e.g >= 1) { const to = ccCenter(cc); if (to) e.turn(to); } }}>
            <defs><radialGradient id="wglobe-shade" cx="42%" cy="38%" r="62%"><stop offset="55%" stopColor="#000" stopOpacity="0" /><stop offset="100%" stopColor="#000" stopOpacity=".28" /></radialGradient></defs>
            <path className="sph" /><path className="grat" />
            {Object.keys(world!.paths).map((cc) => <path key={cc} id={`wm-${cc}`} data-cc={cc} style={{ fill: fill(cc) }} className={selected.has(cc) ? 'sel' : undefined} />)}
            {[...selected].filter((cc) => world!.paths[cc]).map((cc) => <use key={`s${cc}`} href={`#wm-${cc}`} className="selline" />)}
            {tip && <use href={`#wm-${tip.cc}`} className="hovline" />}
            <circle className="shade" cx={GW / 2} cy={GH / 2} r={GR} fill="url(#wglobe-shade)" />
          </svg>
        )}
        {tip && <div className="ctip" style={{ left: tip.x + 14, top: tip.y + 8 }}><b>{cname(tip.cc)} ({tip.cc})</b><div><i style={{ background: 'var(--s1)' }} />{unit}<span>{(counts[tip.cc] || 0).toLocaleString()}</span></div></div>}
      </div>
      <div className="wmap-foot">
        <Menu checkedValues={{ view: [view] }} onCheckedValueChange={(_, d) => choose(vname(d.checkedItems[0]))}>
          <MenuTrigger disableButtonEnhancement>
            <Button size="small" appearance="subtle" icon={<Glyph v={view} />} iconPosition="before" title="Map view (saved in this browser)">
              {VIEWS.find(([k]) => k === view)![1]} <ChevronDownRegular fontSize={12} />
            </Button>
          </MenuTrigger>
          <MenuPopover><MenuList>
            {VIEWS.map(([k, n, d]) => <MenuItemRadio key={k} name="view" value={k} icon={<Glyph v={k} />} secondaryContent={d}>{n}</MenuItemRadio>)}
          </MenuList></MenuPopover>
        </Menu>
        <span className="spacer" />
        {Object.keys(counts).length > 0 && (
          <span className="map-leg" title={`Country colour by ${unit} in the range (log scale) · busiest: ${top ? `${cname(top[0])}, ${top[1].toLocaleString()}` : 'none'}`}>
            <span>Fewer</span><i aria-hidden="true" /><span>More</span><b>{max.toLocaleString()} {unit} max</b>
          </span>
        )}
      </div>
    </div>
  );
}
