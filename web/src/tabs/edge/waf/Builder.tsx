// The WAF builder drawer: a rule (Simple goals or Advanced fields by layer), a ban, or a CRS exclusion.
// Opened from the Rules tab, a hit, a suggestion or an old rule; nothing applies before Save (which dry-runs first).
import { useState, useSyncExternalStore, type ReactNode } from 'react';
import { useNavigate } from 'react-router';
import { Button, Checkbox, DrawerBody, DrawerFooter, DrawerHeader, DrawerHeaderTitle, Input, OverlayDrawer, Select, Spinner, Tooltip } from '@fluentui/react-components';
import { AddRegular, DismissRegular } from '@fluentui/react-icons';
import { api } from '../../../api';
import { toast } from '../../../addons/host';
import { cname } from '../../../lib/series';
import {
  advOnly, blank, CFL, CFOP, CFOPB, CFOPN, condTxt, edgeon, cfon, gname, l4on, layerNa, webKind, listById, lists, LKIND, netOf, portGroups, portsOf, RATE0, RLD, RLK, rulesOf, runAt,
  sentence, specAdv, specNa, tabNa, toAdv, toSimple, WBIG, WCN, WDAY, WDUR, WEXP, WEXT, WGOAL, WHARD, WMEAS, WMETH, WMISS, WNUM, WOP, WOS, WPATHS, WRATE, WRP, WUAS, WVAR, WZL,
  wlist, type Ban, type BState, type Cond, type Ctx, type Made, type Preset, type Rule, type Spec, type Waf,
} from './lib';
import { loadWaf, useWaf, wafNow, wchange, type Ask } from './store';
import { Chips, showWafView, unbanEverywhere } from '../Waf';

type Tab = 'rule' | 'ban' | 'excl';
const WBT: Record<Tab, string> = { rule: 'Rule', ban: 'Ban', excl: 'CRS exclusion' };
type Out = { msg?: string; bad?: boolean; node?: ReactNode } | null;
type St = { title: string; ctx: Ctx; presets: Preset[]; pick: number; tab: Tab; id: number | null; legacy: number | null; s: BState; out: Out; px: ReactNode; busy: boolean };

let st: St | null = null;
const ls = new Set<() => void>();
const set = (n: St | null) => { st = n; for (const l of ls) l(); };
/** Change the open builder: fn gets a deep copy to mutate. */
const mut = (fn: (x: St) => void) => { if (!st) return; const n = { ...st, s: structuredClone(st.s) }; fn(n); set(n); };
const R = () => st!.s.rule;

export type BuilderOpen = { title?: string; tab?: Tab; ctx?: Ctx; presets?: Preset[]; id?: number; legacy?: number; rule?: Rule; ban?: Partial<Ban> };

/** Open the builder (loads the WAF payload first when it isn't cached yet). */
export async function openBuilder(o: BuilderOpen = {}) {
  if (!wafNow()) await loadWaf();
  const w = wafNow(), ctx = o.ctx ?? {}, P = o.presets ?? [], edit = !!(o.id || o.legacy);
  const first = P.find((p) => !p.na)?.kind;
  let tab: Tab = o.tab ?? first ?? 'rule';
  if (tabNa(w, tab) && !edit) tab = first ?? (Object.keys(WBT) as Tab[]).find((k) => !tabNa(w, k)) ?? tab;
  const s = blank(w, ctx);
  if (o.rule) s.rule = structuredClone(o.rule);
  if (o.ban) Object.assign(s.ban, o.ban);
  set({ title: o.title || (P.length ? 'Rule suggestions' : 'New rule'), ctx, presets: P, pick: -1, tab, id: o.id ?? null, legacy: o.legacy ?? null, s, out: null, px: null, busy: false });
  if (P.length === 1 && !P[0].na && !edit && !o.rule && !o.ban) pick(0);
}
function pick(i: number) {
  const p = st!.presets[i], w = wafNow();
  mut((x) => {
    x.s = blank(w, x.ctx); x.tab = p.kind; x.id = null; x.legacy = null; x.pick = i; x.out = null; x.px = null;
    if (p.kind === 'rule') Object.assign(x.s.rule, { simple: true, mode: 'log' }, structuredClone(p.spec));
    else Object.assign(x.s[p.kind], p.spec);
  });
}
const close = () => set(null);

// ---- small controls
function Seg({ v, opts, on, dis }: { v: string; opts: Record<string, string>; on: (v: string) => void; dis?: Record<string, string> }) {
  return (
    <span className="rseg">{Object.entries(opts).map(([k, l]) => {
      const d = dis?.[k];
      return <button key={k} type="button" className={String(v) === k ? 'on' : ''} disabled={!!d} title={d || undefined} onClick={() => on(k)}>{l}</button>;
    })}</span>
  );
}
/** Toggle chips: [value, label, tooltip?]. */
function Pk({ opts, sel, on, extra }: { opts: [string, string, string?][]; sel: string[]; on: (v: string) => void; extra?: ReactNode }) {
  return (
    <div className="wpks">
      {opts.map(([v, l, tt]) => <button key={v} type="button" className={`wpk${sel.includes(v) ? ' on' : ''}`} title={tt || undefined} onClick={() => on(v)}>{l}</button>)}
      {extra}
    </div>
  );
}
function F({ label, meta, tip, children }: { label: ReactNode; meta?: ReactNode; tip?: string; children: ReactNode }) {
  return <div className="wf"><span className="wfl" title={tip}>{label}{meta && <span className="muted"> · {meta}</span>}</span>{children}</div>;
}
function Sec({ title, lyr, open, sum, children }: { title: string; lyr: string; open: boolean; sum?: string; children: ReactNode }) {
  return <details className="wsec" open={open || undefined}><summary>{title} <span className="lyr">{lyr}</span><span className="muted small">{sum}</span></summary><div className="wsb">{children}</div></details>;
}
const flip = (a: string[], v: string) => (a.includes(v) ? a.filter((x) => x !== v) : a.concat([v]));
/** A text/number input bound to a rule field ("lim.n" = nested). */
function T({ k, ph, tip, num, w: width, cls = 'mono', min, max }: { k: string; ph?: string; tip?: string; num?: boolean; w?: number; cls?: string; min?: number; max?: number }) {
  const [a, b] = k.split('.'), s = R() as any, v = b ? s[a][b] : s[a];
  const inp = <Input size="small" className={cls} type={num ? 'number' : 'text'} min={min} max={max} value={String(v ?? '')} placeholder={ph} style={width ? { width } : undefined}
    onChange={(_, d) => mut((x) => { const r = x.s.rule as any; if (b) r[a][b] = d.value; else r[a] = d.value; })} />;
  return tip ? <Tooltip content={tip} relationship="description">{inp}</Tooltip> : inp;
}
function Sel({ k, opts }: { k: string; opts: Record<string, string> }) {
  const [a, b] = k.split('.'), s = R() as any, v = b ? s[a][b] : s[a];
  return <Select size="small" value={String(v ?? '')} onChange={(_, d) => mut((x) => { const r = x.s.rule as any; if (b) r[a][b] = d.value; else r[a] = d.value; })}>
    {Object.entries(opts).map(([o, l]) => <option key={o} value={o}>{l}</option>)}</Select>;
}
function Ck({ k, label, tip }: { k: string; label: string; tip?: string }) {
  const [a, b] = k.split('.'), s = R() as any, v = b ? s[a][b] : s[a];
  return <Tooltip content={tip ?? label} relationship="description"><Checkbox checked={!!v} label={label} onChange={(_, d) => mut((x) => { const r = x.s.rule as any; if (b) r[a][b] = !!d.checked; else r[a] = !!d.checked; })} /></Tooltip>;
}
const setR = (p: Partial<Rule> | ((s: Rule) => void)) => mut((x) => { if (typeof p === 'function') p(x.s.rule); else Object.assign(x.s.rule, p); });
const seen = (w: Waf, k: string): [string, number][] => w.seen?.[k] ?? [];

// ---- rule pieces
function Who({ w, ports }: { w: Waf; ports: boolean }) {
  const s = R(), gk = s.gk, [q, setQ] = useState(''), [qe, setQe] = useState('');
  const GK = { cn: 'Countries', as: 'Networks (AS)', ip: 'IPs / ranges', list: 'Lists' };
  const seg = <Seg v={gk} opts={GK} on={(v) => setR({ gk: v })} />;
  const picked = s.src.length > 0 && <div className="muted small">Picked: {s.src.map((x) => gname(w, x)).join(', ')}</div>;
  const tog = (v: string) => setR((r) => { r.src = flip(r.src, v); });
  if (gk === 'list') {
    const L = lists(w).filter((l) => ['addr', 'feed'].includes(l.kind) || (l.kind === 'dynamic' && ports));
    return <F label="Who" meta="any of">{seg}
      <Pk opts={L.map((l) => [`list:${l.id}`, l.name, `${LKIND[l.kind]}${l.kind === 'feed' ? ` · ${w.feeds?.[l.feed]?.name ?? l.feed}` : ''}`])} sel={s.src} on={tog}
        extra={!L.length && <span className="muted small">No address lists, feeds{ports ? ' or dynamic lists' : ''} yet: make them under Lists.</span>} />{picked}</F>;
  }
  const sk = ports ? ({ cn: 'pcn', as: 'pas' } as Record<string, string>)[gk] : gk;
  const raw = gk === 'ip' ? [] : seen(w, sk).concat(ports ? [] : seen(w, ({ cn: 'pcn', as: 'pas' } as Record<string, string>)[gk]));
  const S: [string, string, string][] = raw.map(([v, n]) => { const id = gk === 'cn' ? String(v).toUpperCase() : String(parseInt(v));
    return [`${gk}:${id}`, gk === 'cn' ? cname(id) : `AS${id} ${String(v).replace(/^\d+\s*/, '').slice(0, 22)}`, `${n.toLocaleString()} ${ports ? 'connections' : 'requests'} in 24 h`] as [string, string, string]; })
    .filter(([v], i, a) => !/:(NaN|)$/.test(v) && a.findIndex((x) => x[0] === v) === i);
  const mine = s.src.filter((x) => (gk === 'ip' ? !/^(cn|as|list):/.test(x) : x.startsWith(`${gk}:`))).filter((x) => !S.some(([v]) => v === x)).map((x) => [x, gname(w, x)] as [string, string]);
  const add = (v: string) => {
    v = v.trim(); if (!v) return;
    const cc = (/\(([A-Z]{2})\)$/.exec(v) ?? [])[1] || (/^[a-z]{2}$/i.test(v) ? v.toUpperCase() : WCN.find(([, n]) => n.toLowerCase() === v.toLowerCase())?.[0]);
    const as = (/^(?:AS)?\s*([1-9]\d{0,9})$/i.exec(v) ?? [])[1], ip = /^[0-9a-f:.]+(\/\d{1,3})?$/i.test(v) && /[.:]/.test(v) ? v.toLowerCase() : '';
    const it = gk === 'cn' ? (cc ? `cn:${cc}` : '') : gk === 'as' ? (as ? `as:${as}` : '') : ip;
    if (!it) { setQe(({ cn: 'Pick a country from the list', as: 'AS number, e.g. 14061', ip: 'IP or range, e.g. 203.0.113.0/24' } as Record<string, string>)[gk]); return; }
    setR((r) => { if (!r.src.includes(it)) r.src.push(it); }); setQ(''); setQe('');
  };
  return (
    <F label="Who" meta="any of">{seg}
      <Pk opts={[...mine, ...S.slice(0, 24)]} sel={s.src} on={tog} extra={<>
        <Input size="small" className={`wpkq${gk === 'ip' ? ' mono' : ''}`} value={q} list={gk === 'cn' ? 'wf-gl' : undefined} autoComplete="off"
          placeholder={({ cn: '+ any country', as: '+ AS number', ip: '+ 203.0.113.0/24' } as Record<string, string>)[gk]}
          onChange={(_, d) => { setQ(d.value); setQe(''); if (gk === 'cn' && /\(([A-Z]{2})\)$/.test(d.value)) add(d.value); }}
          onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); add(q); } }} />
        {gk === 'cn' && <datalist id="wf-gl">{WCN.map(([c, n]) => <option key={c} value={`${n} (${c})`} />)}</datalist>}
      </>} />
      {qe && <div className="small warnc">{qe}</div>}{picked}
    </F>
  );
}
function Ports({ w, label, meta }: { w: Waf; label?: string; meta?: string }) {
  const s = R(), G = portGroups(w);
  return <F label={label ?? 'Ports'} meta={meta}><Pk opts={G.map((x) => [x.ports, x.name, x.title])} sel={s.groups} on={(v) => setR((r) => { r.groups = flip(r.groups, v); })}
    extra={<T k="ports" ph={G.length ? '+ other ports' : '443, 8000-8100'} tip="Ports or ranges, comma separated" cls="mono wpkq" />} /></F>;
}
function Where({ w, sp }: { w: Waf; sp: Spec }) {
  const s = R();
  const tog = (x: string) => setR((r) => {
    r.where = r.where.includes(x) ? (r.where.length > 1 ? r.where.filter((y) => y !== x) : r.where) : ['web', 'ports'].filter((y) => y === x || r.where.includes(y));
    if (r.where.includes('ports') && r.action === 'challenge') r.action = 'block';
    if (r.where.includes('web') && r.action === 'reject') r.action = 'block';
  });
  return (
    <F label="Where"><div className="wpks">{([['web', 'Websites', 'HTTP through the Cloudflare tunnels'], ['ports', 'Port traffic', 'Raw TCP/UDP through the port proxies (any forwarded service)']] as const).map(([k, l, tt]) => {
      const na = layerNa(w, k, sp);
      return <button key={k} type="button" className={`wpk${s.where.includes(k) ? ' on' : ''}`} title={na || tt} disabled={!!na} onClick={() => tog(k)}>{l}{na ? (k === 'web' && webKind(w, sp) === 'cf' ? ' · needs Cloudflare' : k === 'web' ? ' · needs an edge node' : ' · no port proxy') : ''}</button>;
    })}</div></F>
  );
}
function Mode() {
  const s = R();
  return <div className="wrow2">
    <F label="Mode" tip="Start in log only, watch the hits, then enforce"><Seg v={s.mode} opts={{ log: 'Log only', enforce: 'Enforce' }} on={(v) => setR({ mode: v })} /></F>
    <F label="Expires" tip="An expired rule is switched off by the board and stays in the list">
      <Sel k="exp" opts={{ ...(s.expires ? { keep: `keep: ${new Date(s.expires * 1000).toLocaleString()}` } : {}), ...WEXP }} /></F>
  </div>;
}
function RunAt({ w, sp }: { w: Waf; sp: Spec }) {
  return <div className="wrun">{runAt(w, sp).map(([a, b, bad]) => <div key={a} className={bad ? 'warnc' : ''}><b>{a}</b> {b}</div>)}</div>;
}
const siteOpts = (w: Waf, hosts: string[]): [string, string][] => [['', 'Every site'] as [string, string]].concat([...new Set(hosts.concat(seen(w, 'hosts').map((x) => String(x[0]).toLowerCase())))].map((x) => [x, x]));
const siteTog = (v: string) => setR((r) => { r.hosts = v ? flip(r.hosts, v) : []; });

function Simple({ w }: { w: Waf }) {
  const s = R(), g = s.goal, x = advOnly(s);
  const goalNa = (k: string) => (k === 'web' ? layerNa(w, 'web', { match: [1] }) : k === 'rate' ? layerNa(w, 'web', { rate: RATE0 })
    : k === 'src' ? (layerNa(w, 'web', {}) && layerNa(w, 'ports', {}) ? 'Needs Cloudflare or a port proxy' : '') : layerNa(w, 'ports', {}));
  const setGoal = (k: string) => setR((r) => {
    r.goal = k;
    if (k === 'web' || k === 'rate') r.where = ['web']; else if (k !== 'src') r.where = ['ports'];
    if (k === 'syn') r.proto = 'tcp';
    if (k === 'rate') r.groups = [];
    else if (k !== 'syn') { r.where = r.where.filter((y) => !layerNa(w, y, {})); if (!r.where.length) r.where = ['web', 'ports'].filter((y) => !layerNa(w, y, {})); }
  });
  const r = s.rate;
  return (
    <>
      <div className="wgoals">{Object.entries(WGOAL).map(([k, [t, d]]) => {
        const na = goalNa(k);
        return <button key={k} type="button" className={`wgoal${g === k ? ' on' : ''}`} disabled={!!na} title={na || undefined} onClick={() => setGoal(k)}><b>{t}</b><span>{d}</span></button>;
      })}</div>
      {g === 'src' && <>
        <Who w={w} ports={s.where.length === 1 && s.where[0] === 'ports'} />
        <Where w={w} sp={{}} />
        <F label="Action" tip="Challenge: Cloudflare's managed challenge, humans pass, most bots don't · Always allow: these sources skip the other rules">
          <Seg v={s.action} opts={{ block: 'Block', challenge: 'Challenge', allow: 'Always allow' }} on={(v) => setR({ action: v })}
            dis={{ challenge: s.where.includes('ports') ? "Port traffic can't show a challenge (no browser): websites only" : '' }} /></F>
        {s.where.includes('ports') && <Ports w={w} meta="blank = every forwarded port" />}
        <F label="Except" meta="optional, IPs/ranges/countries/AS never affected"><T k="srcNot" ph="198.51.100.7, cn:CA, as:13335" /></F>
      </>}
      {g === 'web' && <>
        <F label="Sites"><Pk opts={siteOpts(w, s.hosts)} sel={s.hosts.length ? s.hosts : ['']} on={siteTog} /></F>
        <F label="Path">
          <Seg v={s.pop} opts={{ '': 'Any', startsWith: 'Starts with', equals: 'Is exactly', contains: 'Contains' }} on={(v) => setR({ pop: v })} />
          {s.pop && <><T k="pv" ph="/wp-admin/" /><Pk opts={WPATHS.map((p) => [p, p])} sel={[s.pv]} on={(v) => setR({ pv: v })} /></>}
        </F>
        <F label="File type" meta="any of"><Pk opts={WEXT.map((e) => [e, e])} sel={s.exts} on={(v) => setR((q) => { q.exts = flip(q.exts, v); })} /></F>
        <F label="Client (user agent)" meta="any of"><Pk opts={[...new Set(s.uas.concat(Object.keys(WUAS)))].map((u) => [u, WUAS[u] ?? u, `user agent contains ${u}`])} sel={s.uas} on={(v) => setR((q) => { q.uas = flip(q.uas, v); })} /></F>
        <F label="Method" meta="any of"><Pk opts={WMETH.map((m) => [m, m])} sel={s.methods} on={(v) => setR((q) => { q.methods = flip(q.methods, v); })} /></F>
        <F label="Attack in parameters" tip="libinjection on every query/form parameter (edge only, not simulated)"><Seg v={s.attack} opts={{ '': 'Not checked', sqli: 'SQL injection', xss: 'XSS' }} on={(v) => setR({ attack: v })} /></F>
        <F label="Missing headers" meta="all of · real browsers always send these"><Pk opts={Object.entries(WMISS).map(([k, [, l]]) => [k, l])} sel={s.miss} on={(v) => setR((q) => { q.miss = flip(q.miss, v); })} /></F>
        <F label="Too big" tip="Size and count checks on the edge nodes (not simulated)"><Seg v={s.big} opts={{ '': 'Not checked', ...Object.fromEntries(Object.entries(WBIG).map(([k, [l]]) => [k, l])) }} on={(v) => setR({ big: v })} /></F>
        {s.extra.length > 0 && <F label="Plus (from Advanced)">{s.extra.map((c, i) => <div key={i} className="mono small">{condTxt(c)}</div>)}</F>}
      </>}
      {g === 'rate' && <>
        <div className="wpks">{Object.entries(WRP).map(([k, [l, tt, p]]) => <button key={k} type="button" className="wpk" title={tt} onClick={() => setR((q) => { Object.assign(q.rate, p); })}>{l}</button>)}</div>
        <F label="Sites"><Pk opts={siteOpts(w, s.hosts)} sel={s.hosts.length ? s.hosts : ['']} on={siteTog} /></F>
        <F label="Count" tip="Answers: e.g. 404 bursts are scanners, 401/403 bursts are password guessing"><Seg v={r.kind} opts={{ rate: 'Requests', resp: 'Answers (status codes)' }} on={(v) => setR((q) => { q.rate.kind = v; })} /></F>
        {r.kind === 'resp' && <F label="Status codes"><T k="rate.statuses" ph="404 or 401, 403" /></F>}
        <div className="wrow3"><F label="More than"><T k="rate.n" num min={1} /></F><F label="Within (seconds)"><T k="rate.secs" num min={1} max={3600} /></F><F label="Per"><Sel k="rate.key" opts={RLK} /></F></div>
        <div className="wrow3"><F label="Only paths" meta="prefixes"><T k="rate.paths" ph="/login, /wp-login.php" /></F><F label="Methods"><T k="rate.methods" ph="POST" /></F><F label="Then ban for"><Sel k="rate.ban" opts={RLD} /></F></div>
      </>}
      {g === 'syn' && <>
        <Ports w={w} meta="blank = every forwarded port" />
        <div className="wrow2"><F label="New TCP connections per second, per IP"><T k="synN" num min={1} /></F><F label="…and in total" meta="0 = no cap"><T k="synAll" num min={0} /></F></div>
        <div className="muted small">A SYN proxy (SYN cookies in front of the service) can't be tested reliably on the port proxies, so it isn't offered. These caps drop SYN floods from few sources at once; the total cap keeps a spoofed flood from many sources off the backends. Burst = twice the rate.</div>
      </>}
      {g === 'flood' && <>
        <Ports w={w} />
        <F label="Protocol"><Seg v={s.proto} opts={{ any: 'TCP + UDP', tcp: 'TCP', udp: 'UDP' }} on={(v) => setR({ proto: v })} /></F>
        <F label="Limit" meta="new connections per minute per IP">
          <Seg v={s.preset} opts={Object.fromEntries(Object.entries(WRATE).map(([k, v]) => [k, v[2]]))} on={(v) => setR({ preset: v })} />
          {s.preset === 'custom' ? <span className="row-g"><T k="lim.n" num min={1} w={110} tip="per minute" /><T k="lim.burst" num min={0} w={100} tip="burst" /></span>
            : <span className="muted small">burst {WRATE[s.preset][1]}: a client may open that many at once before the rate counts</span>}
        </F>
        <span className="row-g"><Ck k="conc" label="Also cap open connections per IP" tip="A second rule: more open connections than this are refused" />{s.conc && <T k="concN" num min={1} w={110} />}</span>
      </>}
      {g === 'harden' && <>
        <Ports w={w} label="Open ports" meta="required: checks on the first packet only run on ports nothing on the proxy itself listens on" />
        <F label="Drop"><Pk opts={WHARD.map(([k, l, tt]) => [k, l, tt])} sel={s.hard} on={(v) => setR((q) => { q.hard = flip(q.hard, v); })} /></F>
        {s.hard.includes('conc') && <F label="Open connections per IP"><T k="concN" num min={1} w={110} /></F>}
        <div className="muted small">Each check becomes its own rule, so you see its hits and can turn it off alone.</div>
      </>}
      {g && <><Mode />{!['harden', 'flood', 'syn'].includes(g) && <F label="Name" meta="optional"><T k="name" cls="" /></F>}</>}
      {x.length > 0 && <div className="wnote">This rule also has {x.join(', ')}: switch to Advanced to see and keep them.</div>}
    </>
  );
}

function CondRow({ c, i }: { c: Cond; i: number }) {
  const z = c.zone || 'URI', o = c.op || 'contains';
  const up = (p: Partial<Cond>) => setR((r) => {
    const n: Cond = { ...r.match[i], ...p };
    if (!WVAR.has(n.zone ?? '')) delete n.var;
    if (!WNUM.has(n.op ?? '')) delete n.measure; else if (n.measure === '') delete n.measure;
    if (String(n.op).startsWith('libinjection')) delete n.value;
    else if (WNUM.has(n.op ?? '') && /^\d+$/.test(String(n.value ?? ''))) n.value = +n.value;
    if (!n.case) delete n.case;
    r.match[i] = n;
  });
  return (
    <div className="wcond">
      <Select size="small" value={z} title="Where to look" onChange={(_, d) => up({ zone: d.value })}>{Object.entries(WZL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
      <Select size="small" value={o} title="How to match" onChange={(_, d) => up({ op: d.value })}>{Object.entries(WOP).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
      {WVAR.has(z) && <Input size="small" value={c.var ?? ''} placeholder={z === 'HEADERS' ? 'Header name' : 'Name (blank = any)'} onChange={(_, d) => up({ var: d.value })} />}
      {WNUM.has(o) && <Select size="small" value={c.measure ?? ''} title="Numbers compare the value's length, or how many there are" onChange={(_, d) => up({ measure: d.value })}>
        {Object.entries(WMEAS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>}
      {!o.startsWith('libinjection') && <Input size="small" className="mono grow" value={String(c.value ?? '')} placeholder="value" maxLength={512} onChange={(_, d) => up({ value: d.value })} />}
      <Tooltip content="Off: matching ignores upper/lower case" relationship="description"><Checkbox checked={!!c.case} label="case" onChange={(_, d) => up({ case: !!d.checked })} /></Tooltip>
      <Button size="small" appearance="subtle" icon={<DismissRegular />} aria-label="Remove condition" onClick={() => setR((r) => { r.match.splice(i, 1); })} />
    </div>
  );
}
function CfRow({ w, c, i }: { w: Waf; c: { f: string; op: string; v?: string }; i: number }) {
  const f = c.f || 'continent', ty = w.kinds?.cf?.[f] ?? 'str', ops = ty === 'bool' ? CFOPB : ty === 'names' ? CFOPN : CFOP, op = c.op in ops ? c.op : Object.keys(ops)[0];
  const up = (p: Partial<typeof c>) => setR((r) => {
    const n = { ...r.cf[i], ...p }, t2 = w.kinds?.cf?.[n.f] ?? 'str', o2 = t2 === 'bool' ? CFOPB : t2 === 'names' ? CFOPN : CFOP;
    if (!(n.op in o2)) n.op = Object.keys(o2)[0];
    if (t2 === 'bool') delete n.v;
    r.cf[i] = n;
  });
  return (
    <div className="wcond">
      <Select size="small" value={f} onChange={(_, d) => up({ f: d.value })}>{Object.entries(CFL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
      <Select size="small" value={op} onChange={(_, d) => up({ op: d.value })}>{Object.entries(ops).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
      {ty !== 'bool' && <Input size="small" className="mono grow" value={c.v ?? ''} placeholder={ty === 'names' ? 'header name' : f === 'continent' ? 'AS, EU, AF…' : 'value; one of: a, b'} onChange={(_, d) => up({ v: d.value })} />}
      <Button size="small" appearance="subtle" icon={<DismissRegular />} aria-label="Remove" onClick={() => setR((r) => { r.cf.splice(i, 1); })} />
    </div>
  );
}
const FLAGS0 = ['fin', 'syn', 'rst', 'psh', 'ack', 'urg', 'ecn', 'cwr'];

function Advanced({ w }: { w: Waf }) {
  const s = R(), sp = specAdv(s), wh = s.where, ports = wh.includes('ports'), web = wh.includes('web'), both = ports && web, only = ports && !both;
  const n = (k: string) => { const v = sp[k]; return Array.isArray(v) ? v.length > 0 : !!v && v !== 'any'; };
  const L = lists(w), dyn = L.filter((l) => l.kind === 'dynamic'), hl = L.filter((l) => l.kind === 'hosts');
  const pk = ['tcp_bad', 'nosyn', 'frag', 'bogon', 'spoof', 'mss', 'ttl', 'len', 'invalid', 'flags', 'icmp', 'dscp', 'osf'].filter(n);
  const flag = (f: string) => setR((r) => {   // not checked → must be clear → must be set → not checked
    if (r.fset.includes(f)) { r.fset = r.fset.filter((x) => x !== f); r.fmask = r.fmask.filter((x) => x !== f); }
    else if (r.fmask.includes(f)) r.fset.push(f); else r.fmask.push(f);
    r.proto = 'tcp';
  });
  const hostTxt = s.hosts.filter((h) => !h.startsWith('list:')).join(', ');
  return (
    <>
      <Where w={w} sp={sp} />
      <F label="Action" tip="Drop: silently discarded · Reject: the client is told at once (fails fast, no retries) · Challenge: Cloudflare managed challenge · Always allow: skips the other rules">
        <Seg v={s.action} opts={{ block: ports && !web ? 'Drop' : 'Block', reject: 'Reject', challenge: 'Challenge', allow: 'Always allow' }} on={(v) => setR({ action: v })}
          dis={{ reject: web ? 'Reject (TCP reset / ICMP unreachable) is for port traffic' : '', challenge: ports ? "Port traffic can't show a challenge: websites only" : s.match.length ? 'Request checks can only block or log' : '',
            allow: s.match.length ? 'Request checks can only block or log' : '' }} /></F>
      <Mode />
      <F label="Name" meta="optional"><Input size="small" value={s.name} placeholder={sentence(w, sp).slice(0, 80)} maxLength={120} onChange={(_, d) => setR({ name: d.value })} /></F>
      <Sec title="Who" lyr="L3" open sum={s.src.length ? s.src.map((x) => gname(w, x)).slice(0, 4).join(', ') : 'anyone'}>
        <Who w={w} ports={only} />
        <F label="Except" tip="Never affected: IPs, ranges, cn:XX, as:N"><T k="srcNot" ph="198.51.100.7, cn:CA, as:13335" /></F>
      </Sec>
      {web && <Sec title="Websites" lyr="L7 · HTTP" open={!!(s.hosts.length || s.match.length || s.cf.length)}
        sum={[s.hosts.length ? `${s.hosts.length} site(s)` : '', s.match.length ? `${s.match.length} check(s)` : '', s.cf.length ? `${s.cf.length} field(s)` : ''].filter(Boolean).join(' · ') || 'every site'}>
        <F label="Sites" meta="comma separated, blank = every site, *.domain ok">
          <Input size="small" className="mono" defaultValue={hostTxt} key={hostTxt} onBlur={(e) => setR((r) => { r.hosts = r.hosts.filter((h) => h.startsWith('list:')).concat(wlist(e.target.value)); })} /></F>
        {both ? <div className="muted small">Request checks need a rule for websites only.</div> : <>
          <F label="Request checks" meta={'all must match · edge nodes (CrowdSec AppSec), can\'t be combined with "Who" or Cloudflare fields'}>
            {s.match.map((c, i) => <CondRow key={i} c={c} i={i} />)}
            {s.match.length < 8 && <div><Button size="small" appearance="subtle" icon={<AddRegular />} onClick={() => setR((r) => { r.match.push({ zone: 'URI', op: 'contains', value: '' }); })}>Condition</Button></div>}
          </F>
          <F label="Cloudflare fields" meta={'all must match · Cloudflare, with "Who" or alone'}>
            {s.cf.map((c, i) => <CfRow key={i} w={w} c={c} i={i} />)}
            {s.cf.length < 8 && <div><Button size="small" appearance="subtle" icon={<AddRegular />} onClick={() => setR((r) => { r.cf.push({ f: 'continent', op: 'eq', v: '' }); })}>Field</Button></div>}
          </F>
        </>}
        {hl.length > 0 && <F label="Site lists"><Pk opts={hl.map((l) => [`list:${l.id}`, l.name, (l.entries ?? []).join(', ')])} sel={s.hosts} on={(v) => setR((r) => { r.hosts = flip(r.hosts, v); })} /></F>}
      </Sec>}
      {web && !both && <Sec title="Rate limit" lyr="L7 · edge nodes" open={s.rate.on} sum={s.rate.on ? `${s.rate.n}/${s.rate.secs}s` : ''}>
        <Ck k="rate.on" label="Count requests per client and ban over the limit" tip="CrowdSec on the edge nodes reads the access log; replaces the rule's other checks" />
        {s.rate.on && <>
          <div className="wrow3"><F label="Count"><Sel k="rate.kind" opts={{ rate: 'requests', resp: 'answers' }} /></F><F label="More than"><T k="rate.n" num min={1} /></F><F label="Within (s)"><T k="rate.secs" num min={1} max={3600} /></F></div>
          <div className="wrow3"><F label="Per"><Sel k="rate.key" opts={RLK} /></F><F label="Ban for"><Sel k="rate.ban" opts={RLD} /></F><F label="Status codes"><T k="rate.statuses" ph="404" tip="Answers only (and to narrow requests): comma separated" /></F></div>
          <div className="wrow2"><F label="Paths" meta="prefixes"><T k="rate.paths" ph="/login" /></F><F label="Methods"><T k="rate.methods" ph="POST" /></F></div>
        </>}
      </Sec>}
      {ports && <Sec title="Ports & protocol" lyr="L4" open sum={`${s.proto === 'any' ? '' : `${s.proto.toUpperCase()} `}${portsOf(s) || 'every port'}`}>
        <Ports w={w} label="Destination ports" meta="blank = every forwarded port" />
        <F label="Protocol"><Seg v={s.proto} opts={{ any: 'Any', tcp: 'TCP', udp: 'UDP', icmp: 'ICMP' }} on={(v) => setR({ proto: v })} /></F>
        {!both && <>
          <div className="wrow2"><F label="Source ports"><T k="sports" ph="53, 123, 1900" tip="Drop reflection floods by the port they come from (DNS 53, NTP 123, SSDP 1900, memcached 11211…)" /></F>
            <F label="Backends"><T k="dst" ph="10.0.0.5" tip="Only connections forwarded to these internal addresses" /></F></div>
          <div className="wrow2"><F label="Connection state"><Sel k="state" opts={{ '': 'Auto (new; every packet for payload/packet limits)', new: 'New connections', est: 'Established', any: 'Every packet' }} /></F>
            <F label="IP version"><Seg v={s.family} opts={{ any: 'Both', ip4: 'IPv4', ip6: 'IPv6' }} on={(v) => setR({ family: v })} /></F></div>
        </>}
        {(w.l4nodes ?? []).length > 1 && <F label="Port proxies" meta="none picked = all"><Pk opts={w.l4nodes.map((x: string) => [x, x])} sel={s.nodes} on={(v) => setR((r) => { r.nodes = flip(r.nodes, v); })} /></F>}
      </Sec>}
      {only && <Sec title="Packet checks" lyr="L3 / L4 · first packet" open={pk.length > 0} sum={pk.length ? `${pk.length} on` : ''}>
        <div className="wcks">
          <Ck k="tcp_bad" label="Bad TCP flags" tip="Null, Xmas, SYN+FIN, SYN+RST… (needs TCP)" />
          <Ck k="nosyn" label="New TCP without SYN" tip="ACK/RST floods; needs connection tracking (TCP)" />
          <Ck k="frag" label="Fragments" tip="With ports: fragmented first packets; without: any fragment" />
          <Ck k="bogon" label="Bogon sources" tip="Private, reserved and documentation ranges arriving from the internet" />
          <Ck k="spoof" label="Spoofed sources" tip="Reverse-path check (needs connection tracking)" />
          <Ck k="invalid" label="Invalid packets" tip="Connection tracking can't place them (out-of-window, broken state)" />
        </div>
        <div className="wrow3"><F label="TCP MSS"><T k="mss" ph="0-535" tip="On SYNs, e.g. 0-535 = tiny MSS" /></F><F label="TTL / hop limit"><T k="ttl" ph="0-5" tip="e.g. 0-5 = nearly expired" /></F>
          <F label="Packet size (bytes)"><T k="len" ph="1200-65535" tip="Whole IP packet" /></F></div>
        <F label="TCP flags" meta="click = must be off, again = must be on" tip="e.g. +SYN −ACK = a new connection attempt; needs TCP">
          <div className="wpks">{(w.kinds?.flags ?? FLAGS0).map((f: string) => {
            const on = s.fset.includes(f), off = !on && s.fmask.includes(f);
            return <button key={f} type="button" className={`wpk${on || off ? ' on' : ''}`} title={on ? 'must be set' : off ? 'must be clear' : 'not checked'} onClick={() => flag(f)}>{off ? '−' : on ? '+' : ''}{f.toUpperCase()}</button>;
          })}</div></F>
        {s.proto === 'icmp' && <F label="ICMP types"><Pk opts={(w.kinds?.icmp ?? []).map((t: string) => [t, t])} sel={s.icmp} on={(v) => setR((r) => { r.icmp = flip(r.icmp, v); })} /></F>}
        <div className="wrow2"><F label="DSCP"><T k="dscp" ph="46, 0" tip="Traffic class marks 0-63" /></F>
          <F label="OS fingerprint" meta={Object.values(w.agents ?? {}).some((a: any) => a.osf) ? undefined : 'not on the agents yet'} tip="Passive OS detection of the SYN (nftables osf, TCP only); 'unknown' = tools like masscan">
            <Pk opts={WOS.map((o) => [o, o])} sel={s.osf} on={(v) => setR((r) => { r.osf = flip(r.osf, v); })} /></F></div>
      </Sec>}
      {only && <Sec title="Schedule" lyr="time" open={!!(s.hours || s.days.length)} sum={[s.hours, s.days.join('/')].filter(Boolean).join(' ')}>
        <div className="wrow2"><F label="Hours" meta="board time"><T k="hours" ph="22:00-06:00" tip="Blank = all day; wraps over midnight" /></F>
          <F label="Days" meta="none = every day"><Pk opts={WDAY.map((d) => [d, d])} sel={s.days} on={(v) => setR((r) => { r.days = flip(r.days, v); })} /></F></div>
      </Sec>}
      {only && <Sec title="Then" lyr="dynamic list" open={!!s.banL} sum={s.banL ? `list ${listById(w, s.banL)?.name ?? ''}` : ''}>
        <F label="Put the source on" tip="A dynamic list (Lists) that drops its members when it enforces; entries leave after the time">
          <span className="row-g"><Sel k="banL" opts={{ '': 'nothing more', ...Object.fromEntries(dyn.map((l) => [String(l.id), l.name])) }} />
            {s.banL && <T k="banS" num min={60} max={2592000} w={130} tip="seconds on the list" />}</span></F>
        {!dyn.length && <div className="muted small">No dynamic list yet: make one under Lists.</div>}
      </Sec>}
      {only && <Sec title="Limits" lyr="L4 · per source" open={s.lim.on} sum={s.lim.on ? `${s.lim.n} ${s.lim.what}` : ''}>
        <Ck k="lim.on" label="Limit" tip="Matches only what goes over the limit" />
        {s.lim.on && <>
          <div className="wrow2"><F label="What"><Sel k="lim.what" opts={{ conn: 'New connections', pkt: 'Packets', bytes: 'Kilobytes', concurrent: 'Open connections' }} /></F><F label="Over"><T k="lim.n" num min={1} /></F></div>
          <div className="wrow3">{s.lim.what !== 'concurrent' && <><F label="Per"><Sel k="lim.per" opts={{ second: 'second', minute: 'minute' }} /></F><F label="Burst"><T k="lim.burst" num min={0} /></F></>}
            <F label="Counted"><Sel k="lim.by" opts={{ ip: 'per IP', net: 'per /24 (IPv6 /64)', all: 'in total' }} /></F></div>
        </>}
      </Sec>}
      {only && <Sec title="Link layer" lyr="L2 · first packet" open={n('mac') || n('vlan')} sum={[s.mac, s.vlan].filter(Boolean).join(' · ')}>
        <div className="wrow2"><F label="Source MAC"><T k="mac" ph="02:00:00:aa:bb:cc" tip="The previous hop (router), not the client" /></F><F label="VLAN ids"><T k="vlan" ph="10, 20" tip="802.1Q tags on the WAN" /></F></div>
      </Sec>}
      {only && <Sec title="Payload bytes" lyr="L7 · raw" open={s.payload.length > 0} sum={s.payload.length ? `${s.payload.length} match(es)` : ''}>
        <div className="muted small">Fixed bytes at an offset of the TCP/UDP payload, e.g. a protocol's fixed header (16030100 = TLS handshake at 0, ffffffff = many UDP query protocols). Up to 4, 16 bytes each.</div>
        {s.payload.map((p, i) => (
          <div key={i} className="wcond">
            <Input size="small" type="number" min={0} max={1400} value={String(p.at)} style={{ width: 90 }} title="Offset (bytes)" onChange={(_, d) => setR((r) => { r.payload[i].at = +d.value || 0; })} />
            <Input size="small" className="mono grow" value={p.hex} placeholder="hex bytes, e.g. ffffffff54" onChange={(_, d) => setR((r) => { r.payload[i].hex = d.value.trim(); })} />
            <Button size="small" appearance="subtle" icon={<DismissRegular />} aria-label="Remove" onClick={() => setR((r) => { r.payload.splice(i, 1); })} />
          </div>
        ))}
        {s.payload.length < 4 && <div><Button size="small" appearance="subtle" icon={<AddRegular />} onClick={() => setR((r) => { r.payload.push({ at: 0, hex: '' }); })}>Bytes</Button></div>}
      </Sec>}
      <RunAt w={w} sp={sp} />
      <div><Button size="small" appearance="subtle" title="What each layer would run: nftables, AppSec, Cloudflare expression" onClick={() => void preview()}>Show what it runs</Button></div>
      {st?.px}
    </>
  );
}

function RuleForm({ w }: { w: Waf }) {
  const s = R(), adv = !s.simple, ao = adv ? advOnly(s) : [];
  return (
    <>
      {st?.legacy && <div className="wnote">Recreating an old rule: check the fields, then save. The old one is marked fixed.</div>}
      <div className="row-g">
        <Seg v={s.simple ? 's' : 'a'} opts={{ s: 'Simple', a: 'Advanced' }} dis={{ s: ao.length ? `Simple can't show: ${ao.join(', ')}` : '' }}
          on={(v) => mut((x) => { const r = x.s.rule; if (v === 's' && !r.simple) toSimple(r); else if (v === 'a' && r.simple) toAdv(w, r); x.px = null; })} />
        <span className="muted small">{adv ? 'Every field, grouped by layer' : 'Pick what you want to achieve'}</span>
      </div>
      {adv ? <Advanced w={w} /> : <Simple w={w} />}
    </>
  );
}
function BanForm({ w }: { w: Waf }) {
  const s = st!.s.ban, ip = st!.ctx.ip ?? '', up = (p: Partial<Ban>) => mut((x) => { Object.assign(x.s.ban, p); });
  return (
    <>
      <div className="wwhere"><b>Applies at</b>{[edgeon(w) && 'Edge nodes (CrowdSec)', cfon(w) && 'Cloudflare IP list', l4on(w) && 'Port proxies'].filter(Boolean).map((x) => <span key={String(x)} className="wchip web">{x}</span>)}</div>
      <F label="IP or range">
        <Input size="small" className="mono" value={s.value} placeholder="203.0.113.7 or 203.0.113.0/24" onChange={(_, d) => up({ value: d.value })} />
        {ip && /^[0-9a-f:.]+$/i.test(ip) && <Pk opts={[[ip, `Just ${ip}`], [netOf(ip), `Range ${netOf(ip)}`]]} sel={[s.value]} on={(v) => up({ value: v })} />}
      </F>
      <F label="For"><Seg v={s.dur} opts={WDUR} on={(v) => up({ dur: v })} /></F>
      <F label="Note" meta="optional"><Input size="small" value={s.note} maxLength={200} onChange={(_, d) => up({ note: d.value })} /></F>
    </>
  );
}
function ExclForm({ w }: { w: Waf }) {
  const s = st!.s.excl, up = (p: Partial<typeof s>) => mut((x) => { Object.assign(x.s.excl, p); });
  const H = [...new Set([s.host].concat(seen(w, 'hosts').map((x) => String(x[0]).toLowerCase())))].filter(Boolean);
  return (
    <>
      <div className="wwhere"><b>Applies at</b><span className="wchip web">Edge nodes · OWASP CRS</span></div>
      <F label="Site"><Pk opts={H.map((x) => [x, x])} sel={[s.host]} on={(v) => up({ host: v })}
        extra={<Input size="small" className="mono wpkq" value={s.host} placeholder="+ host" onChange={(_, d) => up({ host: d.value })} />} /></F>
      <F label="Path prefixes" meta="comma separated">
        <Input size="small" className="mono" value={s.paths} onChange={(_, d) => up({ paths: d.value })} />
        <Pk opts={['/', '/admin/', '/api/', '/api/client/'].map((p) => [p, p])} sel={wlist(s.paths)} on={(v) => up({ paths: flip(wlist(s.paths), v).join(', ') })} />
      </F>
      <F label="Only for logged-in requests" meta="optional">
        <span className="row-g"><Checkbox checked={s.bearer} label="API token (Bearer)" onChange={(_, d) => up({ bearer: !!d.checked })} />
          <Input size="small" value={s.cookie} placeholder="session cookie name" style={{ width: 200 }} onChange={(_, d) => up({ cookie: d.value })} /></span>
      </F>
      {!w.state?.crs && <div className="wnote">CRS is on the hub default now; saving this switches CRS to board-managed in log mode at level 1 (same blocking as today) with this exclusion.</div>}
    </>
  );
}

// ---- preview, simulate, save
function SimTxt({ lbl, r, unit, hrs }: { lbl: string; r: any; unit: string; hrs: number }) {
  return (
    <div className="wsimx">
      <div className="rank-h">{lbl}</div>
      <div><b>{r.matched.toLocaleString()}</b> of {r.scanned.toLocaleString()} {unit} in the last {hrs} h would match, from <b>{r.ips}</b> IP{r.ips === 1 ? '' : 's'}{r.already_blocked ? ` (${r.already_blocked} already blocked)` : ''}.</div>
      {r.estimate && <div className="muted small">{r.estimate}</div>}
      {(r.unsupported ?? []).length > 0 && <div className="muted small">Not in the logs, so not counted: {r.unsupported.join(', ')}. The layer checks them for real; start in log mode.</div>}
      {(r.top ?? []).length > 0 && <table className="wtbl"><tbody>{r.top.map(([k, n]: [string, number]) => <tr key={k}><td className="mono">{k}</td><td className="num">{n}</td></tr>)}</tbody></table>}
      {(r.sample ?? []).length > 0 && <><div className="muted small">Latest</div><table className="wtbl"><tbody>{r.sample.map((x: any, i: number) => (
        <tr key={i}><td className="mono">{x.ip} <span className="muted">{x.cn}</span></td><td className="mono ell">{x.line}</td><td className="muted">{x.status}</td></tr>))}</tbody></table></>}
    </div>
  );
}
const out = (msg: string, bad = false) => mut((x) => { x.out = { msg, bad }; });
const sim = (kind: string, spec: Spec, hours: number) => api.post<any>('/api/waf/simulate', { kind, spec, hours });

async function simulate(hrs: number) {
  const x = st!; mut((y) => { y.busy = true; y.out = { msg: 'Checking the logs…' }; });
  try {
    let node: ReactNode;
    if (x.tab === 'ban') {
      const v = x.s.ban.value.trim(); if (!v) { out('Which IP or range?', true); return; }
      const r = await sim('ban', { value: v }, hrs);
      node = <>{r.web && <SimTxt lbl="Websites" r={r.web} unit="requests" hrs={hrs} />}{r.ports && <SimTxt lbl="Port traffic" r={r.ports} unit="connections" hrs={hrs} />}</>;
    } else {
      const M = rulesOf(x.s.rule), w = wafNow(), parts: ReactNode[] = [];
      for (const [i, m] of M.entries()) {
        const r = await sim('rule', m.spec, hrs);
        parts.push(<div key={i}>{M.length > 1 && <b>{m.name || sentence(w, m.spec)}</b>}{r.web && <SimTxt lbl="Websites" r={r.web} unit="requests" hrs={hrs} />}{r.ports && <SimTxt lbl="Port traffic" r={r.ports} unit="logged connections" hrs={hrs} />}</div>);
      }
      node = <>{parts}</>;
    }
    mut((y) => { y.out = { node }; });
  } catch (e) { out((e as Error).message, true); }
  finally { mut((y) => { y.busy = false; }); }
}
async function preview() {
  const [m] = rulesOf(R()); if (!m) return;
  mut((x) => { x.px = <div className="muted small">…</div>; });
  try {
    const p = await api.post<any>('/api/waf/preview', m);
    mut((x) => { x.px = (
      <div className="wsimx wprevx">
        {p.cf && <><div className="rank-h">Cloudflare · {p.cf.action}{p.cf.pushed ? '' : ' (log mode: not pushed)'}</div><pre className="pre mono">{p.cf.expression}</pre></>}
        {p.appsec && <><div className="rank-h">Edge nodes · CrowdSec AppSec rule</div><pre className="pre mono">{p.appsec}</pre></>}
        {p.nft && (p.nft.error ? <div className="wnote bad">Port proxy: {p.nft.error}</div> : <>
          <div className="rank-h">Port proxy · nftables ({p.nft.stage === 'early' ? 'first packet, netdev ingress' : 'forward hook, conntrack'})</div>
          <pre className="pre mono">{[...(p.nft.sets ?? []), p.nft.rule, p.nft.chain].filter(Boolean).join('\n')}</pre>{p.nft.note && <div className="muted small">{p.nft.note}</div>}</>)}
      </div>); });
  } catch (e) { mut((x) => { x.px = <div className="wnote bad">{(e as Error).message}</div>; }); }
}

async function save(nav: (to: string) => void) {
  const x = st!, t = x.tab, w = wafNow();
  const na = tabNa(w, t); if (na) { out(na, true); return; }
  let calls: Record<string, unknown>[] = [], q: Ask, M: Made[] = [];
  if (t === 'rule') {
    const s = x.s.rule; M = rulesOf(s);
    if (!M.length) return out('Pick what the rule should do first.', true);
    if (s.simple && s.goal === 'src' && !s.src.length) return out("Pick who it's about first.", true);
    if (s.simple && s.goal === 'web' && !M[0].spec.match.length) return out('Pick at least one thing to match: a path, file type, client, method, attack, missing header or size.', true);
    if (s.rate.on && s.rate.kind === 'resp' && !wlist(s.rate.statuses).length) return out('Which answers does it count? e.g. 404 or 401, 403', true);
    if (s.simple && ['flood', 'harden'].includes(s.goal) && !portsOf(s)) return out('Pick the ports.', true);
    if (!s.where.length) return out('Pick where it acts: websites, port traffic or both.', true);
    const enf = s.mode === 'enforce', W = new Set(M.flatMap((r) => r.spec.where as string[]));
    calls = M.map((r, i) => (i === 0 && x.legacy ? { op: 'legacy_fix', legacy: x.legacy, rule: r } : { op: 'pol_save', id: M.length === 1 ? x.id : null, rule: r }));
    let body: ReactNode = (enf ? [W.has('web') ? 'Websites: matching requests are blocked (or challenged) now.' : '', W.has('ports') ? "Port traffic: matching packets are dropped on the port proxies now; the change reverts itself if the board can't confirm it." : ''].filter(Boolean).join(' ')
      : 'Log only: matches are recorded and counted, nothing is blocked.') + (M.length > 1 ? ` ${M.map((r) => r.name).join(' · ')}` : '');
    mut((y) => { y.busy = true; y.out = { msg: 'Checking the last 24 h…' }; });
    const dry: string[] = [];   // dry run: what each rule would have matched, shown in the confirm
    for (const m of M) {
      try {
        const r = await sim('rule', m.spec, 24);
        for (const [lbl, v] of [['websites', r.web], ['port traffic', r.ports]] as [string, any][]) if (v) dry.push(`${M.length > 1 ? `${m.name || 'rule'}, ` : ''}${lbl}: ${v.matched.toLocaleString()} would have matched in 24 h from ${v.ips} IP${v.ips === 1 ? '' : 's'}${(v.top ?? []).length ? ` (top ${v.top.slice(0, 3).map(([k, n]: [string, number]) => `${k} ${n}`).join(', ')})` : ''}${(v.unsupported ?? []).length ? `; not counted: ${v.unsupported.join(', ')}` : ''}.`);
      } catch (e) { dry.push(`Dry run failed: ${(e as Error).message}`); }
    }
    mut((y) => { y.busy = false; y.out = null; });
    if (dry.length) body = <>{body}<ul className="wdry">{dry.map((d, i) => <li key={i}>{d}</li>)}</ul></>;
    q = { title: M.length > 1 ? `Add ${M.length} rules?` : `${x.id ? 'Save' : 'Add'} “${M[0].name || sentence(w, M[0].spec).slice(0, 70)}”?`, body,
      warn: enf ? 'Simulate first; a broad rule can lock out real users.' : '', ok: enf ? 'Save & enforce' : 'Save (log only)', danger: enf };
  } else if (t === 'ban') {
    const s = x.s.ban, v = s.value.trim(); if (!v) return out('Which IP or range?', true);
    calls = [{ op: 'ban_add', value: v, dur: s.dur, note: s.note }];
    q = { title: `Ban ${v} for ${WDUR[s.dur]}?`, body: 'Edge nodes (CrowdSec), the Cloudflare IP list and the port proxies.', ok: 'Ban everywhere', danger: true };
  } else {
    const s = x.s.excl, e = { host: String(s.host).trim().toLowerCase(), paths: wlist(s.paths), auth: [s.bearer ? 'bearer' : '', s.cookie.trim() ? `cookie:${s.cookie.trim()}` : ''].filter(Boolean) };
    if (!e.host || !e.paths.length) return out('Pick a site and at least one path.', true);
    const c = w?.state?.crs ? structuredClone(w.state.crs) : { mode: 'log', pl: 1, exclusions: w?.crs_default_excl };
    c.exclusions = (c.exclusions ?? []).concat([e]);
    calls = [{ op: 'crs_set', crs: c }];
    q = { title: `Exclude CRS on ${e.host} ${e.paths.join(' ')}?`, body: `OWASP CRS stops checking those paths${e.auth.length ? ' for logged-in requests' : ''}. Virtual patches still apply.`, ok: 'Save exclusion' };
  }
  let r = null, ok = true; const msgs: string[] = [];
  for (const [i, b] of calls.entries()) {
    r = await wchange(b, i ? null : q);
    if (!r) { if (i) out(`Stopped after ${i} of ${calls.length}: ${msgs.join(' · ')}`, true); return; }
    msgs.push(r.result ?? ''); ok = ok && r.ok;
  }
  showWafView(({ rule: 'rules', ban: 'bans', excl: 'crs' } as const)[t]);
  nav('/edge?sub=rules');
  if (ok) { toast(`Applied: ${msgs.filter(Boolean).join(' · ') || 'saved'}`, 'success'); close(); return; }
  mut((y) => { if (t === 'rule' && calls.length === 1 && r?.id) { y.id = r.id; y.legacy = null; } y.out = { msg: `Saved, but a layer failed: ${msgs.join(' · ')}`, bad: true }; });
}

/** Live "this is what it'll do", under the form. */
function Prev({ w }: { w: Waf }) {
  const s = R(), M = rulesOf(s);
  return (
    <div className="wsimx wprev">
      {M.map((r, i) => { const na = specNa(w, r.spec); return (
        <div key={i}><b>{r.mode === 'enforce' ? 'Will' : 'Logs what it would'}</b>: {sentence(w, r.spec)} <Chips w={w} sp={r.spec} />{na && <div className="small warnc">{na}</div>}</div>); })}
      {s.simple && M.length > 0 && s.goal !== 'web' && <RunAt w={w} sp={M[0].spec} />}
    </div>
  );
}

export function Builder() {
  const x = useSyncExternalStore((l) => { ls.add(l); return () => { ls.delete(l); }; }, () => st);
  const { waf: w } = useWaf();
  const nav = useNavigate();
  const [hrs, setHrs] = useState(24);
  if (!x) return null;
  const t = x.tab, edit = !!(x.id || x.legacy), na = w ? tabNa(w, t) : '';
  const ready = t !== 'rule' || !x.s.rule.simple || !!x.s.rule.goal, canSim = t === 'ban' || (t === 'rule' && ready);
  const keys = Object.entries(x.ctx).filter(([, v]) => v !== '' && v != null && v !== '?');
  return (
    <OverlayDrawer open position="end" size="large" className="wbuild" onOpenChange={(_, d) => { if (!d.open) close(); }}>
      <DrawerHeader>
        <DrawerHeaderTitle action={<Button appearance="subtle" icon={<DismissRegular />} aria-label="Close" onClick={close} />}>{x.title}</DrawerHeaderTitle>
      </DrawerHeader>
      <DrawerBody>
        {!w ? <div className="empty-state"><Spinner size="small" /></div> : (
          <div className="wform">
            {keys.length > 0 && <div className="ctx">{keys.map(([k, v]) => <span key={k} title={String(v)}><b>{k}</b>{String(v)}</span>)}</div>}
            {x.presets.length > 0 && <div className="wpres">
              <div className="rank-h">Suggestions</div>
              {x.presets.map((p, i) => (
                <button key={i} type="button" className={`preset${x.pick === i ? ' on' : ''}`} disabled={!!p.na} title={p.na || undefined} onClick={() => pick(i)}>
                  <span className="lay">{p.lay}</span><span className="pt">{p.t}</span><span className="muted small">{p.na || p.sub}</span>
                </button>
              ))}
            </div>}
            <div className="rseg wbt" role="group" aria-label="What to make">
              {(Object.keys(WBT) as Tab[]).map((k) => { const kn = tabNa(w, k); return (
                <button key={k} type="button" className={t === k ? 'on' : ''} disabled={!!kn || (edit && k !== t)} title={kn || undefined}
                  onClick={() => mut((y) => { y.tab = k; y.out = null; y.px = null; })}>{WBT[k]}</button>); })}
            </div>
            {na && <div className="wnote bad">{na}</div>}
            {t === 'rule' ? <RuleForm w={w} /> : t === 'ban' ? <BanForm w={w} /> : <ExclForm w={w} />}
            {t === 'rule' && ready && <Prev w={w} />}
            {x.out && (x.out.node ?? <div className={`wnote${x.out.bad ? ' bad' : ''}`}>{x.out.msg}</div>)}
          </div>
        )}
      </DrawerBody>
      <DrawerFooter className="wfoot-b">
        {canSim && <>
          <Select size="small" value={String(hrs)} title="How far back to test" onChange={(_, d) => setHrs(+d.value)}><option value="24">last 24 h</option><option value="168">last 7 days</option></Select>
          <Button disabled={x.busy} onClick={() => void simulate(hrs)}>Simulate</Button>
        </>}
        {x.busy && <Spinner size="tiny" />}
        <span className="spacer" />
        {t === 'ban' && <Tooltip content="Every ban for this IP: the WAF list and any other CrowdSec decision" relationship="description">
          <Button disabled={!x.s.ban.value.trim()} onClick={() => void unbanEverywhere(x.s.ban.value)}>Unban everywhere</Button></Tooltip>}
        <Button appearance="primary" className={t === 'ban' ? 'danger' : ''} disabled={!!na || !ready || x.busy} onClick={() => void save(nav)}>
          {t === 'ban' ? 'Ban everywhere' : x.id ? 'Save changes' : 'Save'}</Button>
      </DrawerFooter>
    </OverlayDrawer>
  );
}
