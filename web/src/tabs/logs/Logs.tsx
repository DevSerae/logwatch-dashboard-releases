import { memo, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { Button, Spinner, Tooltip } from '@fluentui/react-components';
import { ArrowDownloadRegular, DismissRegular, OpenRegular, PauseRegular, PlayRegular, SearchRegular } from '@fluentui/react-icons';
import { TabPage } from '../../components/Page';
import { useBrief } from '../../components/Brief';
import { StackedChart } from '../../components/Chart';
import { downloadCsv } from '../../lib/csv';
import { fmt, type Series } from '../../lib/series';
import { toast } from '../../addons/host';
import { can, useStore } from '../../store';
import { openBuilder } from '../edge/waf/Builder';
import { loadWaf, wafNow } from '../edge/waf/store';
import { presets, type Ctx } from '../edge/waf/lib';
import { Detail } from './Detail';
import { logObj, useApplied } from '../../lib/knowns';
import { knownFromLog } from '../../components/KnownDialog';
import { ctxAdd } from '../../lib/ctx';
import { logItems } from '../../lib/ctxItems';
import {
  hlPieces, hostField, hostKind, hostOf, ipKind, isNet, KIND_LABEL, lends, lexpand, lineCtx, lineKey, lmsg, lnm, lqAnd, lqTerm, lqTerms, LVD, LVK, NETQ,
  ncol, sevWhy, vlFields, vlHits, vlQuery, vlTop, type End, type Kind, type LogLine,
} from '../../lib/logsql';

const RANGES: [number, string, string][] = [[900, '15m', 'Last 15 minutes'], [3600, '1h', 'Last hour'], [21600, '6h', 'Last 6 hours'], [86400, '24h', 'Last 24 hours'], [604800, '7d', 'Last 7 days']];
const RPARAM: Record<string, number> = Object.fromEntries(RANGES.map(([s, k]) => [k, s]));
const RTXT: Record<number, string> = { 900: '15 min', 3600: 'hour', 21600: '6 hours' };
const SLOWS = [10, 30, 60, 300];
const SELF = ['type:traffic ua:"logwatch-uptime/1"', 'type:heartbeat']; // uptime probes + shipper heartbeats (+ board.clean_view in config.yaml)
type KindSel = 'all' | 'logs' | 'net';
const KINDS: [KindSel, string, string][] = [['all', 'All', 'Every line'], ['logs', 'Endpoint', 'Host and app logs'], ['net', 'Network', 'Edge requests, port-proxy connections, UniFi flows']];
const LEX: [string, string][] = [
  ['error OR fail*', 'errors and failures anywhere'],
  ['app_name:crowdsec-event', 'CrowdSec bans and decisions'],
  ['app_name:sshd "Failed password"', 'failed SSH logins'],
  ['app_name:sudo', 'sudo commands'],
  ['hostname:"web-1" -type:traffic', 'one host, without request lines'],
  ['type:traffic', 'every request/connection at the edge'],
  ['source:"192.0.2.10"', 'everything one address sent (Source column)'],
  ['destination:"web-1"', 'everything that went to one host (Destination column)'],
  ['type:winevt', 'Windows event log'],
  ['type:unifi_event', 'UniFi events'],
  ['app_name:kernel (error OR warn*)', 'kernel warnings'],
  ['-type:dns -type:traffic', 'everything except DNS and edge requests'],
];
const LHIDE = ['_stream', 'format', 'msg_id', 'facility_keyword', 'proc_id', 'priority', 'Qualifiers', 'Opcode', 'Version', 'Keywords', 'EventRecordID', 'ThreadID', 'ProcessID', 'ActivityID', 'ProviderGuid', 'StringInserts'];
const LOPS: [string, string][] = [['AND', 'both must match (default between words)'], ['OR', 'either matches'], ['NOT', 'exclude (or put - in front)'], ['_time:5m', 'only the last 5 minutes']];

const UXI: Record<string, string> = {
  lan: '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/>', nb: '<circle cx="6" cy="12" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M8.6 10.7l6.8-3.4M8.6 13.3l6.8 3.4"/>',
  pub: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18"/>', flag: '<path d="M5 21V4h11l-2 4 2 4H5"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>', linux: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M12 15h5"/>',
  win: '<path d="M3 5.5l7.5-1v7H3zM12.5 4.2L21 3v8.5h-8.5zM3 12.5h7.5v7L3 18.5zM12.5 12.5H21V21l-8.5-1.2z"/>', unifi: '<path d="M5 12.5a10 10 0 0114 0M8 15.5a5.5 5.5 0 018 0"/><circle cx="12" cy="19" r="1.2"/>',
  cisco: '<path d="M4 10v4M8 7v10M12 4v16M16 7v10M20 10v4"/>', pve: '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  cloud: '<path d="M7 18a4.5 4.5 0 01-.6-9 6 6 0 0111.4 1.6A3.8 3.8 0 0117.5 18z"/>', site: '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>',
  host: '<rect x="4" y="3" width="18" height="18" rx="2"/><path d="M8 7h8M8 11h8"/>',
};
export const KIcon = ({ k }: { k: Kind }) => <span className={`lg-ic k-${k}`} title={KIND_LABEL[k]}><svg viewBox="0 0 24 24" dangerouslySetInnerHTML={{ __html: UXI[k] ?? UXI.host }} /></span>;
const ST: Partial<Record<Kind, string>> = { flag: 'flagged', ban: 'banned', nb: 'overlay' };

const lsGet = (k: string, d: string) => localStorage.getItem(k) ?? d;
const hist = (): string[] => { try { return JSON.parse(localStorage.getItem('lw-lqh') ?? '[]'); } catch { return []; } };
const parseWin = (w: string | null): [number, number] | null => { const m = /^(\d+)-(\d+)$/.exec(w ?? ''); return m && +m[2] > +m[1] ? [+m[1], +m[2]] : null; };
const stepTxt = (s: number) => (s >= 3600 ? `${s / 3600} h` : s >= 60 ? `${s / 60} min` : `${s} s`);
const reEsc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const winTxt = (w: [number, number]) => {
  const f = (t: number) => new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  return `${f(w[0])} → ${f(w[1]).replace(/^.*, /, '')}`;
};
const quoteV = (v: string) => JSON.stringify(String(v));

/** Search terms in a piece of text, wrapped in <mark>. */
function mark(t: string, re: RegExp | null): ReactNode {
  if (!re || !t) return t;
  const out: ReactNode[] = [];
  let i = 0, m: RegExpExecArray | null;
  re.lastIndex = 0;
  while ((m = re.exec(t))) {
    if (!m[0]) { re.lastIndex++; continue; }
    if (m.index > i) out.push(t.slice(i, m.index));
    out.push(<mark key={m.index} className="lqm">{m[0]}</mark>);
    i = m.index + m[0].length;
  }
  if (!out.length) return t;
  if (i < t.length) out.push(t.slice(i));
  return out;
}

type Cfg = { text: string; range: number; win: [number, number] | null; kind: KindSel; clean: boolean };
type Cur = { q: string; qb: string; W: number; rows: LogLine[]; newest: string; total: number };
type Res = { d: Series; ve: number[]; vn: number[]; tk: { logs: number; net: number }; total: number; rows: LogLine[] };
type Opt = { k: string; t: string; s?: string; c?: number; run: () => void };
type Fns = { add: (f: string, v: string) => void; toggle: (k: string) => void; around: (q: string, w: [number, number] | null) => void; exclude: (t: string) => void };

export function LogsTab() {
  const b = useStore((s) => s.board)!;
  const admin = can.act();
  const [params, setParams] = useSearchParams();
  const [text, setText] = useState(() => params.get('q') ?? sessionStorage.getItem('lw-lq') ?? '');
  const [range, setRange] = useState(() => RPARAM[params.get('r') ?? ''] ?? (+lsGet('lw-lr', '3600') || 3600));
  const [win, setWin] = useState<[number, number] | null>(() => parseWin(params.get('w')));
  const [kind, setKind] = useState<KindSel>(() => lsGet('lw-lk', 'all') as KindSel);
  const [clean, setClean] = useState(() => lsGet('lw-lc', '1') !== '0');
  const [mode, setMode] = useState<'live' | 'slow'>(() => (lsGet('lw-lm', 'live') === 'slow' ? 'slow' : 'live'));
  const [paused, setPaused] = useState(false);
  const [slow, setSlow] = useState(() => +lsGet('lw-ls', '30') || 30);
  const [res, setRes] = useState<Res | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [done, setDone] = useState('');
  const [hiddenN, setHiddenN] = useState<number | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [names, setNames] = useState<Record<string, string>>({});
  const [sort, setSort] = useState<[string, 1 | -1] | null>(null);
  const tableRef = useRef<HTMLTableSectionElement>(null);
  const seq = useRef(0), cur = useRef<Cur | null>(null), tailBusy = useRef(false), idle = useRef(0), asked = useRef(new Set<string>());
  const scrollFix = useRef<{ st: number; h0: number } | null>(null);
  const started = useRef(false);

  const cleanView = useMemo(() => [...SELF, ...((b.clean_view as string[] | undefined) ?? [])], [b.clean_view]);
  const banned = useMemo(() => new Set<string>(((b.crowdsec?.status ?? []) as { bans?: unknown[] }[]).flatMap((s) => (s.bans ?? []).map((x: any) => String(x?.ip ?? x?.value ?? x)))), [b.crowdsec]);
  const S = useRef({ text, range, win, kind, clean, mode, paused, slow, cleanView, open });
  S.current = { text, range, win, kind, clean, mode, paused, slow, cleanView, open };

  async function run(over: Partial<Cfg> = {}, quiet = false, ro = false) {
    const c = { ...S.current, ...over };
    window.clearTimeout(idle.current);
    const raw = c.text.trim(), q0 = lexpand(raw) || '*';
    const selfQ = `(${c.cleanView.map((x) => `(${x})`).join(' or ')})`;
    const keep = quiet && cur.current;
    // old UniFi NetFlow lines (collection stopped) stay hidden unless asked for
    const qb = keep ? keep.qb : (/netflow/i.test(q0) ? q0 : `(${q0}) -type:netflow`) + (c.clean ? ` -${selfQ}` : '');
    const q = keep ? keep.q : qb + (c.kind === 'all' ? '' : ` ${c.kind === 'net' ? '' : '-'}${NETQ}`);
    const me = ++seq.current;
    if (!quiet) {
      setDone(raw);
      sessionStorage.setItem('lw-lq', c.text);
      localStorage.setItem('lw-lr', String(c.range));
      if (raw) localStorage.setItem('lw-lqh', JSON.stringify([raw, ...hist().filter((x) => x !== raw)].slice(0, 8)));
    }
    const W = c.win ? c.win[1] - c.win[0] : c.range, sq = c.win ? 5 : 60, end = c.win ? c.win[1] : Math.floor(Date.now() / 1000), start = end - W;
    const step = Math.max(sq, Math.ceil(W / 60 / sq) * sq), n = Math.ceil(W / step);
    const prev = cur.current;
    if (ro && (!prev || prev.q !== q)) ro = false;
    const needRows = !ro || (prev!.rows.length < 200 && W > prev!.W); // widening a short list may add older lines
    if (!quiet && !ro) { setBusy(true); setErr(''); }
    try {
      const [h, rows] = await Promise.all([vlHits(qb, start, end, step, 'type'), needRows ? vlQuery(`${q} | sort by (_time desc) | limit 200`, start, end) : null]);
      if (me !== seq.current) return;
      if (!quiet) {
        setHiddenN(null);
        if (c.clean) vlQuery(`(${q0}) ${selfQ} | stats count() c`, start, end).then((j) => { if (me === seq.current) setHiddenN(+(j[0]?.c ?? 0) || 0); }, () => {});
      }
      // one hits query on the kind-less search, split by type: endpoint (host/app logs) vs network (edge requests, port proxy, UniFi flows)
      const ve = Array(n).fill(0), vn = Array(n).fill(0), tk = { logs: 0, net: 0 };
      for (const s of h.hits ?? []) {
        const net = isNet(s.fields ?? {}), v = net ? vn : ve;
        s.timestamps.forEach((t, i) => { const k = Math.floor((Date.parse(t) / 1000 - start) / step); if (k >= 0 && k < n) v[k] += s.values[i]; tk[net ? 'net' : 'logs'] += s.values[i]; });
      }
      const total = c.kind === 'all' ? tk.logs + tk.net : tk[c.kind];
      let list: LogLine[];
      const nw = new Set<string>();
      if (!rows) list = prev!.rows.filter((x) => Date.parse(x._time) / 1000 >= start); // range change: drop lines older than the new start
      else {
        list = rows;
        if (quiet && prev) { const old = new Set(prev.rows.map(lineKey)); for (const x of list) if (!old.has(lineKey(x))) nw.add(lineKey(x)); }
      }
      cur.current = { q, qb, W, rows: list, newest: list[0]?._time ?? new Date(start * 1000).toISOString(), total };
      setErr('');
      setRes({ d: { t0: start, step, n }, ve, vn, tk, total, rows: list });
      setFresh(nw);
      if (!quiet && rows) setOpen(new Set());
    } catch (e) {
      if (me !== seq.current) return;
      if (!quiet) { setErr(String((e as Error).message ?? e).slice(0, 300)); setRes((r) => (r ? { ...r, rows: [] } : r)); cur.current = null; }
    } finally {
      if (me === seq.current) setBusy(false);
    }
  }

  // Live: new lines every 2 s (only what came after the newest one shown)
  async function tail() {
    const cc = cur.current;
    if (!cc || tailBusy.current || S.current.win) return;
    tailBusy.current = true;
    const me = seq.current;
    try {
      const rows = await vlQuery(`${cc.q} | sort by (_time desc) | limit 200`, cc.newest, Math.floor(Date.now() / 1000) + 5);
      if (me !== seq.current || cur.current !== cc) return;
      const seen = new Set(cc.rows.map(lineKey)), add = rows.filter((x) => !seen.has(lineKey(x)));
      if (!add.length) return;
      const sc = document.querySelector('.page') as HTMLElement | null;
      if (sc && tableRef.current && sc.scrollTop > 0) scrollFix.current = { st: sc.scrollTop, h0: tableRef.current.offsetHeight };
      cc.rows = add.concat(cc.rows).slice(0, 200);
      cc.newest = add[0]._time;
      cc.total += add.length;
      setRes((r) => (r ? { ...r, rows: cc.rows, total: cc.total } : r));
      setFresh(new Set(add.map(lineKey)));
    } catch { /* the next tick tries again */ } finally { tailBusy.current = false; }
  }
  const fns = useRef({ run, tail });
  fns.current = { run, tail };

  // reading further down while new lines come in on top: keep the same lines in view
  useLayoutEffect(() => {
    const f = scrollFix.current, sc = document.querySelector('.page') as HTMLElement | null;
    scrollFix.current = null;
    if (f && sc && tableRef.current) sc.scrollTop = f.st + tableRef.current.offsetHeight - f.h0;
  }, [res]);

  // ?q= &r= &w=start-end from other tabs (Hosts, items, Edge): apply, search, and clear them from the address bar
  useEffect(() => {
    const q = params.get('q'), r = params.get('r'), w = params.get('w');
    if (q == null && r == null && w == null) {
      if (!started.current) { started.current = true; void fns.current.run(); }
      return;
    }
    started.current = true;
    const over: Partial<Cfg> = { win: parseWin(w) };
    if (q != null) { over.text = q; setText(q); }
    if (r && RPARAM[r]) { over.range = RPARAM[r]; setRange(RPARAM[r]); }
    setWin(over.win!);
    setParams({}, { replace: true });
    void fns.current.run(over);
  }, [params]); // eslint-disable-line react-hooks/exhaustive-deps

  // Live: tail every 2 s, full quiet re-run every 10 s · Slow: quiet re-run every 10 s–5 min · paused while text is selected
  useEffect(() => {
    let tick = 0;
    const id = window.setInterval(() => {
      const s = S.current;
      if (document.hidden || s.paused || !cur.current || String(getSelection() ?? '').length) return;
      tick++;
      const held = s.open.size > 0; // an expanded line holds still: no full re-runs under it
      if (s.mode === 'live') { if (tick % 10 === 0 && !held) void fns.current.run({}, true); else if (tick % 2 === 0) void fns.current.tail(); }
      else if (tick >= s.slow && !held) { tick = 0; void fns.current.run({}, true); }
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  // names for IPs UniFi / reverse DNS know, asked once per IP
  useEffect(() => {
    const ips = new Set<string>();
    for (const x of res?.rows ?? []) for (const e of lends(x)) if (e?.ip) ips.add(e.ip);
    const want = [...ips].filter((ip) => !names[ip] && !asked.current.has(ip)).slice(0, 60);
    if (!want.length) return;
    want.forEach((ip) => asked.current.add(ip));
    fetch(`/api/ipnames?ips=${encodeURIComponent(want.join(','))}`, { credentials: 'same-origin' })
      .then((r) => (r.ok ? r.json() : {})).then((m: Record<string, string>) => { if (Object.keys(m).length) setNames((o) => ({ ...o, ...m })); }, () => {});
  }, [res]); // eslint-disable-line react-hooks/exhaustive-deps

  const terms = useMemo(() => { const t = lqTerms(done); return t.length ? new RegExp(t.map(reEsc).join('|'), 'gi') : null; }, [done]);
  const [showHidden, setShowHidden] = useState(false);
  const kn = useApplied(res?.rows ?? EMPTY, logObj, 'logs');
  lastRows = res?.rows ?? EMPTY;
  const rows = useMemo(() => {
    const list = showHidden ? res?.rows ?? [] : kn.shown;
    if (!sort) return list;
    const [k, dir] = sort;
    const val = (x: LogLine) => {
      if (k === 'time') return x._time;
      if (k === 'app') return x.app_name || x.type || '';
      const e = lends(x)[k === 'src' ? 0 : 1];
      return e ? (e.ip ? names[e.ip] || e.n || e.v : e.n || e.v) : '';
    };
    return [...list].sort((a, c) => String(val(a)).localeCompare(String(val(c))) * dir);
  }, [res, sort, names, kn, showHidden]);

  const setText2 = (v: string) => {
    setText(v);
    window.clearTimeout(idle.current);
    const t = v.trim();
    if (t === done) return;
    if (!t) { void run({ text: v }); return; }
    idle.current = window.setTimeout(() => { if (S.current.text.trim() !== done) void fns.current.run(); }, 2000); // typing searches by itself after 2 s
  };
  const search = (over: Partial<Cfg> = {}) => void run(over);
  const add = (f: string, v: string) => { const t = lqAnd(S.current.text, lqTerm(f, v)); setText(t); void run({ text: t }); };
  const fn: Fns = {
    add,
    toggle: (k) => setOpen((o) => { const n = new Set(o); if (!n.delete(k)) n.add(k); return n; }),
    around: (q, w) => { setText(q); setWin(w); void run({ text: q, win: w }); },
    exclude: (t) => { const q = lqAnd(S.current.text, `-${t}`); setText(q); setWin(null); void run({ text: q, win: null }); },
  };
  const pickRange = (r: number) => { const ro = !win; setRange(r); setWin(null); void run({ range: r, win: null }, false, ro); };
  const pickKind = (k: KindSel) => { setKind(k); localStorage.setItem('lw-lk', k); void run({ kind: k }); };
  const toggleClean = () => { const c = !clean; setClean(c); localStorage.setItem('lw-lc', c ? '1' : '0'); void run({ clean: c }); };
  const pickMode = (m: 'live' | 'slow') => {
    if (m === mode) { setPaused((p) => !p); return; } // clicking the active mode pauses / resumes
    setMode(m); setPaused(false); localStorage.setItem('lw-lm', m);
  };

  const { button: briefBtn, box: briefBox } = useBrief(() => ({
    k: 'section', title: 'Log lines', what: `log lines matching the LogsQL search "${done || '*'}" (newest first, up to 200)`, filter: done, from: tableRef,
  }));
  const csv = () => downloadCsv('logs', ['time', 'host', 'app', 'source', 'destination', 'message'], rows.map((x) => {
    const [s, d] = lends(x), nm = (e: End) => (e ? (e.ip ? `${names[e.ip] || lnm(e.n)} ${e.ip}` : e.n || e.v) : '');
    return [x._time, hostOf(x), x.app_name || x.type || '', nm(s), nm(d), lmsg(x)];
  }));

  const W = win ? win[1] - win[0] : range, end = win ? win[1] : Math.floor(Date.now() / 1000);
  const vmuiQ = cur.current?.q ?? '*';
  const vmui = `${b.vmui || '/select/vmui/'}#/?query=${encodeURIComponent(vmuiQ)}&g0.relative_time=none&g0.start_input=${end - W}&g0.end_input=${end}`;
  const counts = res ? { all: res.tk.logs + res.tk.net, logs: res.tk.logs, net: res.tk.net } : null;

  return (
    <TabPage tab="logs" actions={<div className="page-acts">
      <Button size="small" icon={<ArrowDownloadRegular />} disabled={!rows.length} onClick={csv}>CSV</Button>
      <Button size="small" as="a" href={vmui} target="_blank" rel="noopener" icon={<OpenRegular />}>VMUI</Button>
    </div>}>
      <div className="lg-bar">
        <LqInput value={text} onChange={setText2} onRun={(v) => { setText(v); search({ text: v }); }} range={range} />
        <Button appearance="primary" icon={<SearchRegular />} onClick={() => search()}>Search</Button>
      </div>
      <div className="lg-opts">
        <span className="rseg" role="radiogroup" aria-label="Time range">
          {RANGES.map(([s, k, t]) => <button key={k} type="button" role="radio" aria-checked={!win && range === s} className={!win && range === s ? 'on' : ''} title={t} onClick={() => pickRange(s)}>{k}</button>)}
        </span>
        {win && <span className="lg-win" title="Fixed time window: live updates are off until you clear it">{winTxt(win)}
          <button type="button" aria-label="Clear the time window" onClick={() => { setWin(null); search({ win: null }); }}><DismissRegular /></button></span>}
        <span className="rseg" role="radiogroup" aria-label="Kind of lines">
          {KINDS.map(([k, l, t]) => <button key={k} type="button" role="radio" aria-checked={kind === k} className={kind === k ? 'on' : ''} title={t} onClick={() => pickKind(k)}>
            {k !== 'all' && <i className={`lg-kd ${k}`} />}{l}{counts && <span className="lg-kn">{fmt(counts[k])}</span>}</button>)}
        </span>
        <Tooltip relationship="description" content={clean
          ? `Hides only lines the log board causes itself: its own web requests, AI runner polls, collector SSH pulls and timers, uptime probes, shipper heartbeats. Nothing is deleted. Click to show everything.`
          : `Showing every line, including the board's own polling, pulls, timers and heartbeats. Click to hide them again.`}>
          <button type="button" className={`lg-pill${clean ? ' on' : ''}`} aria-pressed={clean} onClick={toggleClean}>
            Clean view{clean && hiddenN ? <span className="lg-kn">{fmt(hiddenN)} hidden</span> : null}</button>
        </Tooltip>
        <span className="spacer" />
        <span className={`rseg${paused ? ' paused' : ''}`} role="radiogroup" aria-label="Updates">
          <button type="button" role="radio" aria-checked={mode === 'live'} className={mode === 'live' ? 'on' : ''} disabled={!!win}
            title={win ? 'Clear the time window to get live lines' : mode === 'live' ? (paused ? 'Resume' : 'New lines every 2 s · click to pause') : 'New lines every 2 s'} onClick={() => pickMode('live')}>
            {mode === 'live' && !win ? (paused ? <PauseRegular /> : <span className="lg-live" />) : null}{mode === 'live' && paused ? 'Paused' : 'Live'}</button>
          <button type="button" role="radio" aria-checked={mode === 'slow'} className={mode === 'slow' ? 'on' : ''}
            title={mode === 'slow' ? (paused ? 'Resume' : 'Click to pause') : 'Re-run the search every few seconds to minutes'} onClick={() => pickMode('slow')}>
            {mode === 'slow' && paused ? <><PlayRegular /> Paused</> : 'Slow'}</button>
        </span>
        {mode === 'slow' && <select className="lg-sel" value={slow} aria-label="Re-run every" onChange={(e) => { const v = +e.target.value; setSlow(v); localStorage.setItem('lw-ls', String(v)); }}>
          {SLOWS.map((s) => <option key={s} value={s}>every {s < 60 ? `${s} s` : `${s / 60} min`}</option>)}</select>}
      </div>

      <section className="hsec">
        <div className="sec-h"><h2>Matching lines</h2><span className="muted">{res ? `${res.total.toLocaleString()} line${res.total === 1 ? '' : 's'} · per ${stepTxt(res.d.step)}` : busy ? 'searching…' : ''}</span></div>
        {res ? <StackedChart id="logs" d={res.d} height={130} lines={[
          { name: 'Endpoint', data: res.ve, color: kind === 'net' ? 'color-mix(in srgb, var(--s1) 22%, transparent)' : 'var(--s1)' },
          { name: 'Network', data: res.vn, color: kind === 'logs' ? 'color-mix(in srgb, var(--s3) 22%, transparent)' : 'var(--s3)' },
        ]} onPick={(_, i) => { const w: [number, number] = [res.d.t0 + i * res.d.step, res.d.t0 + (i + 1) * res.d.step]; setWin(w); search({ win: w }); }} />
          : <div className="lg-chart0">{busy ? <Spinner size="tiny" /> : null}</div>}
      </section>

      <section className="hsec">
        <div className="sec-h"><h2>Lines<span className="count">{rows.length}</span></h2>
          <span className="muted">{res && res.total > rows.length ? `newest of ${res.total.toLocaleString()} · ` : ''}click source, destination, app or a field to add it to the query</span>
          {kn.hidden.length > 0 && <span className="muted small">· {kn.hidden.length} hidden by knowns <button type="button" className="lnk" onClick={() => setShowHidden((v) => !v)}>{showHidden ? 'hide' : 'show'}</button></span>}
          <span className="spacer" />{busy && <Spinner size="tiny" />}{briefBtn}</div>
        {briefBox}
        <div className="lg-wrap">
          <table className="lg-t">
            <thead><tr>
              {([['time', 'Time'], ['src', 'Source'], ['dst', 'Destination'], ['app', 'App'], ['', 'Message']] as const).map(([k, l]) => (
                <th key={l} className={k ? 'sortable' : ''} aria-sort={sort?.[0] === k ? (sort[1] > 0 ? 'ascending' : 'descending') : undefined}
                  onClick={k ? () => setSort((s) => (s?.[0] !== k ? [k, 1] : s[1] > 0 ? [k, -1] : null)) : undefined}>
                  {l}{sort?.[0] === k ? (sort[1] > 0 ? ' ↑' : ' ↓') : ''}</th>))}
            </tr></thead>
            <tbody ref={tableRef}>
              {err ? <tr><td colSpan={5} className="lg-none bad">{err}</td></tr>
                : !res ? <tr><td colSpan={5} className="lg-none">{busy ? 'Searching…' : ''}</td></tr>
                : !rows.length ? <tr><td colSpan={5} className="lg-none">No lines match.</td></tr>
                : rows.map((x) => { const k = lineKey(x); return <LRow key={k} k={k} x={x} isOpen={open.has(k)} isNew={fresh.has(k)} names={names} terms={terms} banned={banned} fn={fn} admin={admin} waf={!!b.mods?.waf} />; })}
            </tbody>
          </table>
        </div>
      </section>
    </TabPage>
  );
}

// ---- one line (+ its expanded details) ----
const LRow = memo(function LRow({ k, x, isOpen, isNew, names, terms, banned, fn, admin, waf }: {
  k: string; x: LogLine; isOpen: boolean; isNew: boolean; names: Record<string, string>; terms: RegExp | null; banned: Set<string>; fn: Fns; admin: boolean; waf: boolean;
}) {
  const [src, dst] = lends(x), app = x.app_name || x.type || '', net = isNet(x), [sv, why, cz] = sevWhy(x), dt = new Date(x._time);
  const cls = [isNew ? 'lg-new' : '', sv ? `sv-${sv}` : '', net ? 'lg-net' : '', isOpen ? 'open' : ''].filter(Boolean).join(' ');
  const cell = (e: End) => {
    if (!e || !e.v) return <td className="meta">—</td>;
    const nm = e.ip ? (lnm(e.n) !== 'unknown host' && e.n !== e.ip ? e.n! : names[e.ip] || 'unknown host') : e.n || e.v;
    const sub = e.ip ? e.ip + (e.port ? `:${e.port}` : '') : e.sub || '', kd = e.ip ? ipKind(e.ip, banned) : hostKind(e.v, x, banned), unk = nm === 'unknown host';
    return (
      <td className="lg-f lg-end" data-ent={e.ip ? 'ip' : 'host'} data-ev={e.ip || e.v} title={`Add ${e.f || 'this value'} to the search`} onClick={() => fn.add(e.f, e.v)}>
        <span className={`lg-ln${unk ? ' unk' : ''}`}><KIcon k={kd} /><span className="t" style={unk ? undefined : { color: ncol(nm) }}>{mark(nm, terms)}</span></span>
        {(sub || ST[kd]) && <span className="lg-ip mono">{mark(sub, terms)}{e.ip && ST[kd] && <span className={`lg-st k-${kd}`}>{ST[kd]}</span>}</span>}
      </td>
    );
  };
  return (
    <>
      <tr className={cls} onContextMenu={(ev) => { const m = logItems(x, { toggle: () => fn.toggle(k), open: isOpen, exclude: fn.exclude, around: fn.around }); ctxAdd(ev, `${app || 'Log line'} · ${dt.toLocaleTimeString()}`, m.full, m.short); }}>
        <td className="lg-time" title={x._time}>
          {sv && <span className={`lg-sv ${sv}`} title={`${sv === 'err' ? 'Error' : 'Warning'} · ${why}${cz ? ` — ${cz}` : ''}`} />}
          <i className={`lg-kd ${net ? 'net' : 'logs'}`} title={net ? 'Network traffic' : 'Endpoint log'} />
          <span className="d">{dt.toLocaleDateString([], { month: 'short', day: 'numeric' })}</span>
          <span className="t">{dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
        </td>
        {cell(src)}{cell(dst)}
        <td className="lg-f lg-app" title={`Add ${x.app_name ? 'app_name' : 'type'} to the search`} onClick={() => fn.add(x.app_name ? 'app_name' : 'type', app)}>
          <i className="ad" style={{ background: ncol(app) }} />{mark(app, terms)}{net && <span className="lg-nt" title="Network traffic, not an endpoint log line">NETWORK</span>}
        </td>
        <td className="lg-m" title="Click to show all fields" onClick={(e) => { if (!(e.target as Element).closest('[data-ent]') && !String(getSelection() ?? '')) fn.toggle(k); }}>
          <Msg s={lmsg(x).slice(0, 2000)} terms={terms} banned={banned} add={fn.add} />
        </td>
      </tr>
      {isOpen && <tr className="lg-x"><td colSpan={5}><Expanded x={x} fn={fn} admin={admin} waf={waf} /></td></tr>}
    </>
  );
});

function Msg({ s, terms, banned, add }: { s: string; terms: RegExp | null; banned: Set<string>; add: (f: string, v: string) => void }) {
  return <>{hlPieces(s).map((p, i) => {
    if (p.ip) { const kd = ipKind(p.ip, banned); return <span key={i} className={`x-ip k-${kd}`} data-ent="ip" data-ev={p.ip} title={`Add ${p.ip} to the search`} onClick={() => add('', p.ip!)}><KIcon k={kd} />{mark(p.t, terms)}</span>; }
    if (p.host) return <span key={i} className="x-hd" data-ent="host" data-ev={p.host} title={`Add ${p.host} to the search`} onClick={() => add('', p.host!)}>{mark(p.t, terms)}</span>;
    return p.c ? <span key={i} className={`x-${p.c}`}>{mark(p.t, terms)}</span> : <span key={i}>{mark(p.t, terms)}</span>;
  })}</>;
}

const EMPTY: LogLine[] = [];
let lastRows: LogLine[] = [];   // the lines on screen, for the known dialog's "N of the lines on screen" count
const linesNow = () => lastRows;

const copy = (t: string, what: string) => void navigator.clipboard.writeText(t).then(() => toast(`Copied ${what}`), () => toast("Couldn't copy", 'error'));

function Expanded({ x, fn, admin, waf }: { x: LogLine; fn: Fns; admin: boolean; waf: boolean }) {
  const ts = Math.floor(Date.parse(x._time) / 1000), host = hostOf(x), app = x.app_name || '';
  const hf = host ? `${hostField(x)}:${quoteV(host)}` : '';
  const like = x._msg ? [app ? `app_name:${quoteV(app)}` : '', ...String(x._msg).split(/[^\w]+/).filter((w) => /^[A-Za-z_]{3,}$/.test(w)).filter((w, i, a) => a.indexOf(w) === i).slice(0, 5).map(quoteV)].filter(Boolean).join(' ') || '*' : '';
  const ctx = lineCtx(x);
  const rule = async () => {
    await loadWaf();
    const c = ctx as Ctx;
    openBuilder({ ctx: c, presets: presets(wafNow(), c), title: 'Rule from this log line' });
  };
  const fields = Object.entries(x).filter(([k]) => !['_msg', '_time', '_stream_id'].includes(k));
  return (
    <div className="lg-xd">
      <div className="lg-acts">
        <Button size="small" onClick={() => copy(`${x._time} ${host} ${app} ${x._msg || ''}`.replace(/\s+/g, ' ').trim(), 'the line')}>Copy line</Button>
        <Button size="small" onClick={() => copy(JSON.stringify(x, null, 2), 'the line as JSON')}>Copy as JSON</Button>
        {hf && <Button size="small" onClick={() => fn.around(hf, [ts - 300, ts + 300])}>Lines around it on {host} <span className="meta">±5 min</span></Button>}
        <Button size="small" onClick={() => fn.around('*', [ts - 60, ts + 60])}>Everything around it <span className="meta">±1 min</span></Button>
        {like && <Button size="small" onClick={() => fn.around(like, null)}>Lines like this one</Button>}
        {app && <Button size="small" onClick={() => fn.exclude(`app_name:${quoteV(app)}`)}>Hide app {app}</Button>}
        {waf && admin && Object.keys(ctx).length > 0 && <Button size="small" onClick={() => void rule()}>Rule from this line…</Button>}
        {admin && <Button size="small" onClick={() => knownFromLog(x, linesNow())}>Mark as known…</Button>}
      </div>
      <div className="lg-fl">
        {fields.map(([k, v]) => <button key={k} type="button" title={`Add ${k} to the search`} onClick={() => fn.add(k, String(v))}><b>{k}</b>={String(v).slice(0, 60)}</button>)}
      </div>
      <Detail x={x} add={fn.add} />
    </div>
  );
}

// ---- LogsQL box: examples when empty, field names and live top values as you type, × to clear ----
function LqInput({ value, onChange, onRun, range }: { value: string; onChange: (v: string) => void; onRun: (v: string) => void; range: number }) {
  const inp = useRef<HTMLInputElement>(null);
  const [dd, setDd] = useState<{ opts: Opt[]; head: string; empty: string; i: number } | null>(null);
  const ask = useRef(0);
  const close = () => { ask.current++; setDd(null); };

  async function suggest(s = inp.current?.value ?? '') {
    const el = inp.current;
    if (!el || document.activeElement !== el) return;
    const me = ++ask.current, pos = el.selectionStart ?? s.length;
    let st = 0, q = false;
    for (let i = 0; i < pos; i++) { if (s[i] === '"') q = !q; else if (s[i] === ' ' && !q) st = i + 1; }
    const cur = s.slice(st, pos);
    const put = (ins: string, go?: boolean) => {
      const v = s.slice(0, st) + ins + s.slice(pos), p = st + ins.length;
      if (go) { close(); onRun(v); return; }
      onChange(v);
      requestAnimationFrame(() => { el.setSelectionRange(p, p); void suggest(v); });
    };
    const show = (opts: Opt[], head = '', empty = '') => { if (me === ask.current) setDd(opts.length || empty ? { opts, head, empty, i: -1 } : null); };
    if (!s.trim()) {
      const go = (v: string) => () => { close(); onRun(v); };
      return show([...hist().slice(0, 5).map((v) => ({ k: 'Recent', t: v, run: go(v) })), ...LEX.map(([v, d]) => ({ k: 'Example', t: v, s: d, run: go(v) }))]);
    }
    const m = cur.match(/^([-!]?)([\w.]+):(.*)$/);
    try {
      if (m) { // field:value → top values of that field
        const [, neg, f, raw] = m, part = raw.replace(/^"|"$/g, '').toLowerCase();
        if (f === '_time') return show(['5m', '15m', '1h', '6h'].map((v) => ({ k: 'Time', t: `_time:${v}`, run: () => put(`${neg}_time:${v} `) })));
        const vk = LVK[f.toLowerCase() === 'dest' ? 'destination' : f.toLowerCase()], mg: Record<string, number> = {};
        if (vk) (await Promise.all(vk.map((x) => vlTop(x, range)))).flat().forEach(([v, n]) => { mg[v] = (mg[v] || 0) + n; });
        const vals = (vk ? Object.entries(mg).sort((a, c) => c[1] - a[1]) : await vlTop(f, range)).filter(([v]) => String(v).toLowerCase().includes(part)).slice(0, 12);
        return show(vals.map(([v, n]) => ({ k: f, t: String(v), c: n, run: () => put(`${neg}${f}:${quoteV(v)} `) })),
          vals.length ? `Top values · last ${RTXT[range] || '24 hours'}` : '', vals.length ? '' : `No ${f} values in this range`);
      }
      const c = cur.replace(/^[-!]/, '').toLowerCase(), neg = cur[0] === '-' || cur[0] === '!' ? cur[0] : '';
      const vf = Object.keys(LVK).filter((f) => !c || f.startsWith(c)).map((f) => ({ k: 'Field', t: `${f}:`, s: LVD[f], run: () => put(`${neg}${f}:`) }));
      const flds = (await vlFields()).filter(([f]) => !LHIDE.includes(f) && (!c || f.toLowerCase().startsWith(c))).slice(0, c ? 10 : 8);
      const ops = neg ? [] : LOPS.filter(([o]) => c && o.toLowerCase().startsWith(c) && o.toLowerCase() !== c);
      show([...vf, ...flds.map(([f, n]) => ({ k: 'Field', t: `${f}:`, c: n, run: () => put(`${neg}${f}:`) })), ...ops.map(([o, d]) => ({ k: 'Operator', t: o, s: d, run: () => put(`${o} `) }))], c ? '' : 'Add a filter');
    } catch { close(); }
  }

  const key = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!dd) { void suggest(); return; }
      const n = dd.opts.length, d = e.key === 'ArrowDown' ? 1 : -1;
      if (n) setDd({ ...dd, i: dd.i < 0 ? (d > 0 ? 0 : n - 1) : (dd.i + d + n) % n });
    } else if ((e.key === 'Enter' || e.key === 'Tab') && dd && dd.i >= 0 && dd.opts[dd.i]) { e.preventDefault(); dd.opts[dd.i].run(); }
    else if (e.key === 'Enter') { close(); onRun(e.currentTarget.value); }
    else if (e.key === 'Escape' && dd) { e.stopPropagation(); close(); }
  };
  useEffect(() => {
    if (!dd || dd.i < 0) return;
    document.querySelector(`#lg-dd [data-i="${dd.i}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [dd]);

  const hl = (t: string) => { const c = (inp.current?.value ?? '').split(/\s+/).pop()?.replace(/^[-!]?([\w.]+:)?"?/, '').toLowerCase() ?? ''; return c ? mark(t, new RegExp(reEsc(c), 'gi')) : t; };
  return (
    <div className="lg-q">
      <SearchRegular className="lg-qi" />
      <input ref={inp} className="mono" value={value} spellCheck={false} autoComplete="off" aria-label="LogsQL query" placeholder='LogsQL: error · app_name:sshd "Failed password" · source:"192.0.2.10" · -type:dns'
        role="combobox" aria-expanded={!!dd} aria-controls="lg-dd"
        onChange={(e) => { onChange(e.target.value); void suggest(e.target.value); }} onKeyDown={key}
        onClick={() => { if (!dd) void suggest(); }} onKeyUp={(e) => { if (/Arrow(Left|Right)|Home|End/.test(e.key)) void suggest(); }}
        onBlur={() => window.setTimeout(close, 120)} />
      {value && <button type="button" className="lg-qx" aria-label="Clear the search" onClick={() => { onRun(''); inp.current?.focus(); window.setTimeout(() => void suggest(''), 0); }}><DismissRegular /></button>}
      {dd && (
        <div className="lg-dd" id="lg-dd" role="listbox" onMouseDown={(e) => e.preventDefault()}>
          {dd.head && <div className="lg-ddh">{dd.head}</div>}
          {dd.opts.map((o, i) => (
            <div key={`${o.k}${o.t}`} data-i={i} role="option" aria-selected={i === dd.i} className={`lg-ddo${i === dd.i ? ' on' : ''}`} onClick={o.run} onMouseEnter={() => setDd({ ...dd, i })}>
              <span className="k">{o.k}</span><span className="t mono">{hl(o.t)}</span>{o.s && <span className="s">{o.s}</span>}{o.c != null && <span className="c">{o.c.toLocaleString()}</span>}
            </div>))}
          {dd.empty && <div className="lg-ddh">{dd.empty}</div>}
          {!value.trim() && <div className="lg-ddf"><kbd>↑</kbd><kbd>↓</kbd> pick · <kbd>Enter</kbd> search · <kbd>Esc</kbd> close</div>}
        </div>
      )}
    </div>
  );
}
