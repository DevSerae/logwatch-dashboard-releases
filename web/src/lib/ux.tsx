// Hover cards and the selection bar (3.3.4 parity). Hovering an IP or host ([data-ent][data-ev]) for a moment opens a
// small card with what the logs say about it (24 h); selecting text anywhere shows a bar to search / add / exclude / copy.
import { useEffect, useRef, useState } from 'react';
import { useLocation } from 'react-router';
import { ago } from '../api';
import { addLogs, copy, excludeLogs, logs, q } from './ctx';
import { hostKind, ipKind, KIND_LABEL, lmsg, vlQuery, type LogLine } from './logsql';

type Ent = { type: 'ip' | 'host'; v: string; el: HTMLElement };
type Info = { total: number; label: string; bars: [string, number][]; errs?: number; last?: LogLine; none: string };

const cache = new Map<string, { t: number; v: Info }>();
const now = () => Math.floor(Date.now() / 1000);

async function enrich({ type, v }: Ent): Promise<Info> {
  const key = `${type}:${v}`, c = cache.get(key);
  if (c && Date.now() - c.t < 60000) return c.v;
  const e = now();
  let info: Info;
  if (type === 'ip') {
    const [by, last] = await Promise.all([
      vlQuery(`${q(v)} | stats by (type, app_name) count() c | sort by (c desc) | limit 5`, e - 86400, e),
      vlQuery(`${q(v)} | sort by (_time desc) | limit 1`, e - 86400, e),
    ]);
    const bars = by.map((r) => [r.type || r.app_name || '—', +r.c] as [string, number]);
    info = { total: bars.reduce((a, b) => a + b[1], 0), label: 'log lines in 24h', bars, last: last[0], none: 'not seen in the logs in 24h' };
  } else {
    const f = `(hostname:${q(v)} OR host:${q(v)} OR node:${q(v)} OR target:${q(v)})`;
    const [apps, errs, last] = await Promise.all([
      vlQuery(`${f} | stats by (type, app_name) count() c | sort by (c desc) | limit 4`, e - 3600, e),
      vlQuery(`${f} (error OR fail* OR denied OR critical) | stats count() c`, e - 86400, e),
      vlQuery(`${f} | sort by (_time desc) | limit 1`, e - 86400, e),
    ]);
    const bars = apps.map((r) => [r.app_name || r.type || '—', +r.c] as [string, number]);
    info = { total: bars.reduce((a, b) => a + b[1], 0), label: 'lines in the last hour', bars, errs: +(errs[0]?.c ?? 0) || 0, last: last[0], none: 'no lines in the last hour' };
  }
  cache.set(key, { t: Date.now(), v: info });
  return info;
}

const SKIP = 'input, select, textarea, [role="menu"], .fui-DialogSurface, .uxcard, .uxsel';

/** Mount once in the shell, next to CtxMenuHost. */
export function UxHost() {
  const loc = useLocation();
  const [card, setCard] = useState<{ ent: Ent; x: number; y: number; info?: Info | null } | null>(null);
  const [sel, setSel] = useState<{ t: string; x: number; y: number } | null>(null);
  const on = useRef<HTMLElement | null>(null);
  const tm = useRef(0), out = useRef(0);
  const box = useRef<HTMLDivElement>(null), bar = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const hide = () => { clearTimeout(tm.current); on.current = null; setCard(null); };
    const place = (el: HTMLElement) => {
      const r = el.getBoundingClientRect(), w = Math.min(320, innerWidth - 16);
      return { x: Math.min(Math.max(8, r.left), innerWidth - w - 8), y: r.bottom + 6 };
    };
    const over = (ev: MouseEvent) => {
      const t = ev.target;
      if (!(t instanceof Element)) return;
      if (t.closest('.uxcard')) { clearTimeout(out.current); return; }
      const el = t.closest<HTMLElement>('[data-ent][data-ev]');
      const type = el?.dataset.ent;
      if (el && el === on.current) { clearTimeout(out.current); return; }
      clearTimeout(tm.current);
      if (!el || !el.dataset.ev || (type !== 'ip' && type !== 'host') || t.closest(SKIP) || document.querySelector('[role="menu"]')) {
        if (on.current) out.current = window.setTimeout(hide, 150);
        return;
      }
      tm.current = window.setTimeout(() => {
        const ent: Ent = { type, v: el.dataset.ev!, el };
        on.current = el;
        setCard({ ent, ...place(el) });
        enrich(ent).then((info) => { if (on.current === el) setCard((c) => (c && c.ent.el === el ? { ...c, info } : c)); },
          () => { if (on.current === el) setCard((c) => (c && c.ent.el === el ? { ...c, info: null } : c)); });
      }, on.current ? 120 : 480);
    };
    const down = (ev: MouseEvent) => {
      const t = ev.target as Element;
      if (!t.closest?.('.uxcard')) hide();
      if (!t.closest?.('.uxsel')) setSel(null);
    };
    const up = (ev: MouseEvent) => {
      const t = ev.target as Element;
      if (ev.button !== 0 || t.closest?.(`${SKIP}, button`)) return;
      setTimeout(() => {
        const s = getSelection(), txt = String(s ?? '').trim();
        if (!s || !txt || txt.length > 300 || !s.rangeCount) { setSel(null); return; }
        const r = s.getRangeAt(0).getBoundingClientRect();
        setSel({ t: txt, x: r.left + r.width / 2, y: r.top });
      }, 0);
    };
    const key = (ev: KeyboardEvent) => { if (ev.key === 'Escape') { hide(); setSel(null); } };
    document.addEventListener('mouseover', over);
    document.addEventListener('mousedown', down, true);
    document.addEventListener('mouseup', up);
    document.addEventListener('keydown', key);
    document.addEventListener('scroll', hide, true);
    return () => {
      document.removeEventListener('mouseover', over); document.removeEventListener('mousedown', down, true);
      document.removeEventListener('mouseup', up); document.removeEventListener('keydown', key); document.removeEventListener('scroll', hide, true);
    };
  }, []);
  useEffect(() => { setCard(null); setSel(null); on.current = null; }, [loc.pathname]);
  // flip above the element when there's no room below; keep the bar inside the window
  useEffect(() => {
    const b = box.current;
    if (!b || !card) return;
    const r = card.ent.el.getBoundingClientRect();
    if (card.y + b.offsetHeight > innerHeight - 8) b.style.top = `${Math.max(8, r.top - b.offsetHeight - 6)}px`;
  });
  useEffect(() => {
    const b = bar.current;
    if (!b || !sel) return;
    b.style.left = `${Math.max(6, Math.min(sel.x - b.offsetWidth / 2, innerWidth - b.offsetWidth - 6))}px`;
    b.style.top = `${Math.max(6, sel.y - b.offsetHeight - 6)}px`;
  }, [sel]);

  const inLogs = loc.pathname === '/logs';
  const sq = (s: string) => (/^[\w.-]+$/.test(s) && !/^\d+$/.test(s) ? q(s) : `~${q(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))}`);
  const selDo = (f: (t: string) => void) => () => { const t = sel!.t; setSel(null); getSelection()?.removeAllRanges(); f(t); };

  let body = null;
  if (card) {
    const { ent, info } = card;
    const k = ent.type === 'ip' ? ipKind(ent.v) : hostKind(ent.v);
    const mx = Math.max(1, ...(info?.bars ?? []).map((b) => b[1]));
    body = (
      <div ref={box} className="uxcard" style={{ left: card.x, top: card.y }} onMouseLeave={() => { out.current = window.setTimeout(() => { on.current = null; setCard(null); }, 150); }}>
        <div className="uh"><span className="t">{ent.v}</span><span className="uk">{ent.type === 'ip' ? 'IP' : 'Host'}</span></div>
        <div className="us">{KIND_LABEL[k]}</div>
        {info === undefined && <div className="ux"><span className="ld">looking in the logs…</span></div>}
        {info && (
          <div className="ux">
            <div className="ld">
              {info.total ? `${info.total.toLocaleString()} ${info.label}` : info.none}
              {info.errs !== undefined && <> · <span className={info.errs ? 'bad' : ''}>{info.errs.toLocaleString()} errors in 24h</span></>}
            </div>
            {info.bars.map(([n, c]) => <div key={n} className="ub"><span title={n}>{n}</span><i style={{ width: Math.round(c / mx * 110) }} /><b>{c.toLocaleString()}</b></div>)}
            {info.last && <div className="ul">{ago(Date.parse(info.last._time) / 1000)} · {lmsg(info.last).slice(0, 220)}</div>}
          </div>
        )}
        <div className="uf">click to filter · right-click for actions</div>
      </div>
    );
  }
  return (
    <>
      {body}
      {sel && (
        <div ref={bar} className="uxsel" style={{ left: -999, top: -999 }}>
          <button type="button" onClick={selDo((t) => logs(sq(t)))}>Search logs</button>
          {inLogs && <button type="button" onClick={selDo((t) => addLogs(sq(t)))}>Add</button>}
          {inLogs && <button type="button" onClick={selDo((t) => excludeLogs(sq(t)))}>Exclude</button>}
          <button type="button" onClick={selDo(copy)}>Copy</button>
        </div>
      )}
    </>
  );
}
