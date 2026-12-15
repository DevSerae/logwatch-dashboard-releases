import { useEffect, useState } from 'react';
import { api } from '../api';

// Time series from /api/series: volume (log lines), edge (CrowdSec bans + WAF blocks), traffic (every request /
// connection) and events. Slots are aligned to the viewer's clock; the server caches each answer ~30 s.
export type RangeId = '1h' | '24h' | '7d' | '30d';
export const RANGES: [RangeId, string][] = [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days']];
export const RTXT: Record<RangeId, string> = { '1h': 'last hour', '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days' };
export type SeriesKind = 'volume' | 'edge' | 'traffic' | 'events';
export type Series = { t0: number; step: number; n: number; [k: string]: any };

const RKEY = 'logwatch.range';
const RDEF: Record<string, RangeId> = { volume: '24h', edge: '24h', events: '7d', logs: '24h' };
export function savedRange(scope: string): RangeId {
  try { const r = JSON.parse(localStorage.getItem(RKEY) ?? '{}')[scope]; if (RANGES.some(([k]) => k === r)) return r; } catch { /* default */ }
  return RDEF[scope] ?? '24h';
}
export function saveRange(scope: string, r: RangeId) {
  let all: Record<string, string> = {};
  try { all = JSON.parse(localStorage.getItem(RKEY) ?? '{}'); } catch { /* reset */ }
  all[scope] = r; localStorage.setItem(RKEY, JSON.stringify(all));
}
export function useRange(scope: string) {
  const [r, setR] = useState<RangeId>(() => savedRange(scope));
  return [r, (v: RangeId) => { setR(v); saveRange(scope, v); }] as const;
}

const cache = new Map<string, { at: number; d: Series }>();
const tz = () => -new Date().getTimezoneOffset();

/** Fetch a series and keep it fresh (every 60 s while shown). Keeps the last answer on screen while a new one loads. */
export function useSeries(k: SeriesKind, r: RangeId, f = '', on = true) {
  const key = `${k}|${r}|${f.trim()}`;
  const [st, setSt] = useState<{ key: string; d: Series | null; err: string; busy: boolean }>(() => ({ key, d: cache.get(key)?.d ?? null, err: '', busy: false }));
  useEffect(() => {
    if (!on) return;
    let live = true;
    const load = async (force = false) => {
      const c = cache.get(key);
      if (c && !force && Date.now() - c.at < 55e3) { setSt({ key, d: c.d, err: '', busy: false }); return; }
      setSt((s) => ({ ...s, key, busy: true, d: s.key.split('|')[0] === k ? s.d : null }));
      try {
        const d = await api.get<Series>(`/api/series?k=${k}&r=${r}&tz=${tz()}${f.trim() ? `&f=${encodeURIComponent(f.trim())}` : ''}`);
        cache.set(key, { at: Date.now(), d });
        if (cache.size > 40) cache.delete(cache.keys().next().value!);
        if (live) setSt({ key, d, err: '', busy: false });
      } catch (e) { if (live) setSt((s) => ({ ...s, err: String((e as Error).message || e), busy: false })); }
    };
    void load();
    const t = setInterval(() => void load(true), 60e3);
    return () => { live = false; clearInterval(t); };
  }, [key, on]); // eslint-disable-line react-hooks/exhaustive-deps
  // Never hand back another kind's data (edge vs traffic have different shapes: switching All traffic → Threats
  // rendered the old traffic payload with the threats layout and crashed). Range/filter changes keep the old data.
  const sameKind = st.key.split('|')[0] === k;
  return { d: sameKind ? st.d : null, err: sameKind ? st.err : '', busy: st.busy || st.key !== key };
}

const hh = (a: number) => new Date(a * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
/** Axis / tooltip label for slot i. */
export function tlab(d: Series, i: number, long = false) {
  const a = d.t0 + i * d.step, t = new Date(a * 1000);
  if (d.step >= 86400) return t.toLocaleDateString([], long ? { weekday: 'long', month: 'short', day: 'numeric' } : { month: 'short', day: 'numeric' });
  if (d.step > 3600) return long ? `${t.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })} ${hh(a)}–${hh(a + d.step)}` : `${t.toLocaleDateString([], { weekday: 'short' })} ${hh(a)}`;
  return long ? `${d.step === 3600 ? `${t.toLocaleDateString([], { weekday: 'short' })} ` : ''}${hh(a)}–${hh(a + d.step)}` : hh(a);
}
/** Filter token for slot i (time:a-b). */
export const tslot = (d: Series, i: number) => `time:${d.t0 + i * d.step}-${d.t0 + (i + 1) * d.step}`;
/** Readable text for a time:a-b token. */
export function tspan(v: string) {
  const [a, b] = v.split('-').map(Number), o: Intl.DateTimeFormatOptions = { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' };
  if (!a || !b) return v;
  const same = new Date(a * 1000).toDateString() === new Date(b * 1000 - 1).toDateString();
  return `${new Date(a * 1000).toLocaleString([], o)} – ${new Date(b * 1000).toLocaleString([], same ? { hour: '2-digit', minute: '2-digit' } : o)}`;
}
export const sum = (a: number[] | undefined) => (a ?? []).reduce((x, y) => x + (y || 0), 0);

let names: Intl.DisplayNames | null = null;
/** Country name for an ISO code (falls back to the code). */
export function cname(cc: string) {
  if (!cc || cc === '?' || cc.length !== 2) return cc === 'LAN' ? 'Local network' : cc;
  try { names ??= new Intl.DisplayNames([], { type: 'region' }); return names.of(cc.toUpperCase()) ?? cc; } catch { return cc; }
}
/** Short number: 1.2k, 3.4M. */
export const fmt = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)}M` : n >= 1e4 ? `${Math.round(n / 1e3)}k` : n >= 1e3 ? `${(n / 1e3).toFixed(1)}k` : String(n));
