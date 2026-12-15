import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { fmt, tlab, type Series } from '../lib/series';
import { copy, ctxAdd, logs, type CItem } from '../lib/ctx';
import { CopyRegular, DocumentSearchRegular, FilterRegular, HistoryRegular } from '@fluentui/react-icons';

export type Line = { name: string; data: number[]; color: string; pick?: string };
const OFF = 'logwatch.off';
const offGet = (): Record<string, string[]> => { try { return JSON.parse(localStorage.getItem(OFF) ?? '{}'); } catch { return {}; } };

function nice(v: number) {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v)), m = v / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
}

/**
 * Stacked bar / area chart over a series' time slots. Hover shows the slot's numbers; clicking a coloured part picks
 * that series (onPick(name, i)), clicking elsewhere in a column picks the time slot (onPick(null, i)).
 * The legend hides / shows series; hidden ones are remembered per chart id.
 */
export function StackedChart({ id, d, lines, kind = 'bar', height = 170, unit = '', onPick, picked, xl, logq = '*' }: {
  id: string; d: Series; lines: Line[]; kind?: 'bar' | 'area'; height?: number; unit?: string; xl?: (i: number, long: boolean) => string; logq?: string;
  onPick?: (name: string | null, i: number) => void; picked?: (name: string | null, i: number) => boolean;
}) {
  const wrap = useRef<HTMLDivElement>(null);
  const lab = (i: number, long = false) => (xl ? xl(i, long) : tlab(d, i, long));
  const [w, setW] = useState(600);
  const [hov, setHov] = useState<{ i: number; x: number; y: number } | null>(null);
  const [off, setOff] = useState<string[]>(() => offGet()[id] ?? []);
  useLayoutEffect(() => {
    const el = wrap.current; if (!el) return;
    const ro = new ResizeObserver(() => setW(Math.max(240, el.clientWidth)));
    ro.observe(el); setW(Math.max(240, el.clientWidth));
    return () => ro.disconnect();
  }, []);
  const toggle = (n: string) => {
    const next = off.includes(n) ? off.filter((x) => x !== n) : [...off, n];
    setOff(next); const all = offGet(); all[id] = next; localStorage.setItem(OFF, JSON.stringify(all));
  };
  const on = lines.filter((l) => !off.includes(l.name));
  const tot = useMemo(() => Array.from({ length: d.n }, (_, i) => on.reduce((a, l) => a + (l.data[i] || 0), 0)), [d, on]);
  const L = 40, R = 6, T = 6, B = 18, H = height, iw = w - L - R, ih = H - T - B;
  const max = nice(Math.max(4, ...tot)), bw = iw / d.n, y = (v: number) => T + ih - (v / max) * ih;
  const every = Math.max(1, Math.ceil(d.n / Math.max(2, Math.floor(iw / 62))));
  const avg = tot.reduce((a, b) => a + b, 0) / (d.n || 1);
  const peak = tot.indexOf(Math.max(...tot));

  const move = (e: React.MouseEvent) => {
    const r = wrap.current!.getBoundingClientRect(), x = e.clientX - r.left - L;
    const i = Math.max(0, Math.min(d.n - 1, Math.floor(x / bw)));
    setHov({ i, x: e.clientX - r.left, y: e.clientY - r.top });
  };
  const click = (e: React.MouseEvent) => {
    if (!onPick || !hov) return;
    const nm = (e.target as Element).getAttribute?.('data-s');
    onPick(nm, hov.i);
  };

  // right-click: this slot's logs / filter / values
  const ctx = (e: React.MouseEvent) => {
    const r = wrap.current!.getBoundingClientRect(), i = Math.max(0, Math.min(d.n - 1, Math.floor((e.clientX - r.left - L) / bw)));
    const nm = (e.target as Element).getAttribute?.('data-s'), t = d.t0 + i * d.step, onLogs = location.pathname === '/logs';
    const lq = (onLogs && sessionStorage.getItem('lw-lq')) || logq;
    const items: CItem[] = [
      ...(onLogs ? [
        { icon: <DocumentSearchRegular />, label: 'Zoom to this slot', run: () => (onPick ? onPick(null, i) : logs(lq, [t, t + d.step])) },
        { icon: <HistoryRegular />, label: 'Zoom to this slot ±1', run: () => logs(lq, [t - d.step, t + 2 * d.step]) },
      ] : [
        ...(onPick ? [{ icon: <FilterRegular />, label: 'Filter the tab to this slot', run: () => onPick(null, i) },
          ...(nm ? [{ icon: <FilterRegular />, label: `Filter to ${nm} in this slot`, run: () => onPick(nm, i) }] : [])] : []),
        ...(d.step ? [{ icon: <DocumentSearchRegular />, label: 'Logs in this slot', run: () => logs(lq, [t, t + d.step]) },
          { icon: <HistoryRegular />, label: 'Logs in this slot ±1', run: () => logs(lq, [t - d.step, t + 2 * d.step]) }] : []),
      ]),
      '-',
      { icon: <CopyRegular />, label: 'Copy values', run: () => copy([lab(i, true), ...on.map((l) => `${l.name}: ${(l.data[i] || 0).toLocaleString()}`), `Total: ${tot[i].toLocaleString()}${unit ? ` ${unit}` : ''}`].join('\n')) },
    ];
    ctxAdd(e, `${lab(i, true)} · ${tot[i].toLocaleString()}${unit ? ` ${unit}` : ''}`, items);
  };

  let shapes: React.ReactNode;
  if (kind === 'bar') {
    const gap = bw > 8 ? Math.min(4, bw * 0.22) : bw > 3 ? 1 : 0;
    shapes = Array.from({ length: d.n }, (_, i) => {
      let base = 0; const segs = on.map((l) => ({ l, v: l.data[i] || 0 })).filter((s) => s.v > 0);
      return segs.map((s, j) => {
        const y0 = y(base), y1 = y(base + s.v); base += s.v;
        const x = L + i * bw + gap / 2, ww = Math.max(1, bw - gap), hh = Math.max(1, y0 - y1), top = j === segs.length - 1;
        const r = top ? Math.min(4, ww / 2, hh) : 0;
        const dd = r ? `M${x},${y0}V${y1 + r}q0,${-r} ${r},${-r}h${ww - 2 * r}q${r},0 ${r},${r}V${y0}Z` : `M${x},${y0}V${y1}h${ww}V${y0}Z`;
        const sel = picked?.(s.l.pick ?? s.l.name, i);
        return <path key={`${i}-${s.l.name}`} d={dd} fill={s.l.color} data-s={s.l.pick ?? s.l.name} className={sel ? 'sel' : undefined} opacity={hov && hov.i !== i ? 0.72 : 1} />;
      });
    });
  } else {
    const xs = (i: number) => L + i * bw + bw / 2;
    let below = new Array(d.n).fill(0);
    shapes = on.map((l) => {
      const top = below.map((b, i) => b + (l.data[i] || 0));
      const up = top.map((v, i) => `${i ? 'L' : 'M'}${xs(i).toFixed(1)},${y(v).toFixed(1)}`).join('');
      const down = below.map((v, i) => `L${xs(i).toFixed(1)},${y(v).toFixed(1)}`).reverse().join('');
      below = top;
      return <g key={l.name}><path d={`${up}${down}Z`} fill={l.color} opacity={0.28} data-s={l.pick ?? l.name} /><path d={up} fill="none" stroke={l.color} strokeWidth={1.6} /></g>;
    });
  }
  const hi = hov?.i ?? -1, prev = hi > 0 ? tot[hi - 1] : null;
  const vs = hi > 0 && prev ? Math.round(((tot[hi] - prev) / prev) * 100) : null;

  return (
    <div className="chart">
      <div className="chart-plot" ref={wrap} onContextMenu={ctx} onMouseMove={move} onMouseLeave={() => setHov(null)} onClick={click} style={{ cursor: onPick ? 'pointer' : undefined }}>
        <svg width={w} height={H} role="img" aria-label={`${lines.map((l) => l.name).join(', ')} over time`}>
          {[0, 0.25, 0.5, 0.75, 1].map((f) => (
            <g key={f}><line x1={L} x2={w - R} y1={y(max * f)} y2={y(max * f)} className="grid-l" />
              <text x={L - 6} y={y(max * f) + 3.5} textAnchor="end" className="ax">{fmt(Math.round(max * f * 10) / 10)}</text></g>
          ))}
          {Array.from({ length: d.n }, (_, i) => (i % every === 0 ? <text key={i} x={L + i * bw + bw / 2} y={H - 4} textAnchor="middle" className="ax">{lab(i)}</text> : null))}
          {hov && <rect x={L + hi * bw} y={T} width={bw} height={ih} className="hovcol" />}
          {shapes}
        </svg>
        {hov && (
          <div className="ctip" style={{ left: Math.min(hov.x + 14, w - 200), top: Math.max(0, hov.y - 10) }}>
            <b>{lab(hi, true)}</b>
            {on.map((l) => <div key={l.name}><i style={{ background: l.color }} />{l.name}<span>{(l.data[hi] || 0).toLocaleString()}</span></div>)}
            {on.length > 1 && <div className="tot">Total<span>{tot[hi].toLocaleString()}{unit ? ` ${unit}` : ''}</span></div>}
            <div className="muted small">
              {avg ? `${(tot[hi] / avg).toFixed(1)}× average` : ''}{vs != null ? ` · ${vs > 0 ? '+' : ''}${vs}% vs previous` : ''}{hi === peak && tot[hi] ? ' · peak' : ''}
            </div>
          </div>
        )}
      </div>
      {lines.length > 1 && (
        <div className="cleg">
          {lines.map((l) => (
            <button key={l.name} type="button" className={off.includes(l.name) ? 'off' : ''} aria-pressed={!off.includes(l.name)} onClick={() => toggle(l.name)} title={`Show or hide ${l.name}`}>
              <i style={{ background: l.color }} />{l.name}<span className="num">{l.data.reduce((a, b) => a + (b || 0), 0).toLocaleString()}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Segmented 1h / 24h / 7d / 30d picker. */
export function RangeSeg<R extends string>({ value, onChange, opts }: { value: R; onChange: (r: R) => void; opts: [R, string][] }) {
  return (
    <span className="rseg" role="radiogroup" aria-label="Time range">
      {opts.map(([k, t]) => <button key={k} type="button" role="radio" aria-checked={value === k} className={value === k ? 'on' : ''} title={t} onClick={() => onChange(k)}>{k}</button>)}
    </span>
  );
}

/** Ranked list card: label, count, a bar. Clicking a row calls onPick(value). */
export function RankCard({ title, rows, unit, onPick, active, ent }: {
  title: string; rows: { v: string; n: number; label?: React.ReactNode }[]; unit: string; onPick?: (v: string) => void; active?: (v: string) => boolean; ent?: 'ip' | 'host';
}) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    <div className="box rank">
      <div className="rank-h">{title}</div>
      {rows.length ? rows.map((r) => (
        <button key={r.v} type="button" className={`rr${active?.(r.v) ? ' on' : ''}`} onClick={() => onPick?.(r.v)} data-ent={ent} data-ev={ent ? r.v : undefined}
          onContextMenu={(e) => ctxAdd(e, `${r.v} · ${r.n.toLocaleString()} ${unit}${r.n === 1 ? '' : 's'}`, [
            ...(onPick ? [{ icon: <FilterRegular />, label: active?.(r.v) ? 'Remove this filter' : 'Filter the tab to this', run: () => onPick(r.v) }] : []),
            ...(ent ? [] : [{ icon: <CopyRegular />, label: 'Copy', hint: r.v.slice(0, 32), run: () => copy(r.v) }]),
          ], undefined, !!ent)} title={`${r.v}: ${r.n.toLocaleString()} ${unit}${r.n === 1 ? '' : 's'}. Click to filter the tab.`}>
          <span className="l">{r.label ?? r.v}</span><b className="num">{fmt(r.n)}</b>
          <span className="bar"><i style={{ width: `${((r.n / max) * 100).toFixed(1)}%` }} /></span>
        </button>
      )) : <div className="muted small" style={{ padding: '4px 6px' }}>None in this range.</div>}
    </div>
  );
}
