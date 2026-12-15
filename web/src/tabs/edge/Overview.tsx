import { useMemo, useRef, useState } from 'react';
import { Button, Checkbox, Spinner, Tooltip } from '@fluentui/react-components';
import { ArrowDownloadRegular, CheckmarkCircleRegular, ShieldErrorRegular, ShieldRegular } from '@fluentui/react-icons';
import { ago, bytes, isoEpoch, leftIso, plural } from '../../api';
import { useBrief } from '../../components/Brief';
import { RankCard, StackedChart } from '../../components/Chart';
import { act } from '../../lib/act';
import { confirm } from '../../lib/confirm';
import { downloadCsv } from '../../lib/csv';
import { eq } from '../../lib/query';
import { cname, RTXT, sum, tlab, tslot, type RangeId, type Series } from '../../lib/series';
import type { Query } from '../../lib/useQuery';
import { can, useStore } from '../../store';
import type { Mode } from './common';
import { WorldMap } from './WorldMap';

const COL = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)'];
type Ban = { ip: string; why: string; until: string; nodes: string[] };

function Hero({ b }: { b: any }) {
  const st: any[] = b.crowdsec?.status ?? [], ok = st.filter((s) => s.ok).length, bad = st.length - ok;
  const tone = !st.length ? 'none' : bad ? 'bad' : 'ok';
  return (
    <div className={`hero t-${tone}`}>
      <span className="hero-ico">{bad ? <ShieldErrorRegular /> : <ShieldRegular />}</span>
      <div className="hero-main">
        <b>{!st.length ? 'No edge nodes reporting' : bad ? `${bad} of ${st.length} edge node${st.length === 1 ? '' : 's'} need${bad === 1 ? 's' : ''} attention` : `All ${st.length} edge node${st.length === 1 ? '' : 's'} healthy`}</b>
        <span className="muted">{bad ? st.filter((s) => !s.ok).map((s) => `${s.name}: ${(s.problems ?? [])[0] ?? 'not OK'}`).join(' · ') : 'CrowdSec, the bouncers and the WAF report in every few minutes.'}</span>
      </div>
      <div className="hero-stats">
        <div><span>Nodes OK</span><b className={bad ? 'bad' : 'good'}>{ok}<small className="muted">/{st.length}</small></b></div>
        <div><span>Banned now</span><b>{(b.bans_now ?? 0).toLocaleString()}</b></div>
        <div><span>Bans 24h</span><b>{(b.crowdsec?.bans_24h ?? 0).toLocaleString()}</b></div>
        <div><span>WAF blocks 24h</span><b>{(b.crowdsec?.blocks_24h ?? 0).toLocaleString()}</b></div>
      </div>
    </div>
  );
}

function Tiles({ d, mode, query }: { d: Series; mode: Mode; query: Query }) {
  const all = mode === 'all';
  const tot = all ? Array.from({ length: d.n }, (_, i) => Object.values(d.acts as Record<string, number[]>).reduce((a, v) => a + (v[i] || 0), 0)) : d.ban.map((x: number, i: number) => x + d.blocked[i]);
  const pk = tot.indexOf(Math.max(...tot)), busiest = Object.entries(d.nodes as Record<string, number[]>).map(([n, v]) => [n, sum(v)] as const).sort((a, b) => b[1] - a[1])[0];
  const tiles: [string | number, string, string, string?][] = all
    ? [[d.total, 'Requests', '', 'HTTP requests + L4 connections'], [d.blocked, 'Blocked', 'action:blocked'], [d.dropped, 'Dropped', 'action:dropped'], [d.ips, 'Unique IPs', ''],
       [d.countries, 'Countries', ''], [bytes(d.bytes || 0), 'Sent to clients', '']]
    : [[d.total, 'Hits', ''], [d.bans, 'Bans', 'action:ban'], [d.blocks, 'WAF blocks', 'action:blocked'], [d.ips, 'Unique IPs', ''], [d.countries, 'Countries', '']];
  if (busiest?.[1]) tiles.push([busiest[0], 'Busiest node', eq('node', busiest[0]), `Edge node with the most ${all ? 'traffic' : 'hits'}`]);
  tiles.push([tot[pk] ? tot[pk].toLocaleString() : '—', `Peak${tot[pk] ? ` · ${tlab(d, pk)}` : ''}`, tot[pk] ? tslot(d, pk) : '', `Busiest ${d.step >= 86400 ? 'day' : 'slot'}`]);
  return (
    <div className="kpis etiles">
      {tiles.map(([v, l, q, tip]) => (
        <button key={l} type="button" className={`kpi${q && query.has(q) ? ' on' : ''}`} disabled={!q} title={tip ?? (q ? 'Filter the tab to these' : undefined)} onClick={() => q && query.toggle(q)}>
          <span className="kl">{l}</span><span className={`kv${typeof v === 'string' && l === 'Busiest node' ? ' mono s' : ''}`}>{typeof v === 'number' ? v.toLocaleString() : v}</span>
        </button>
      ))}
    </div>
  );
}

function Decisions({ b }: { b: any }) {
  const admin = can.act(), canBan = admin && ((b.csctl_hosts ?? []).length > 0 || b.mods?.waf);
  const bans = useMemo(() => {
    const m = new Map<string, Ban>();
    for (const s of (b.crowdsec?.status ?? []) as any[]) for (const x of (s.bans ?? []) as any[]) {
      const o: Ban = m.get(x.ip) ?? { ip: x.ip, why: x.why, until: x.until, nodes: [] };
      if (isoEpoch(x.until) > isoEpoch(o.until)) o.until = x.until;
      o.nodes.push(String(s.name)); m.set(x.ip, o);
    }
    return [...m.values()].sort((a, c) => isoEpoch(c.until) - isoEpoch(a.until));
  }, [b.crowdsec]);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const unban = async (ips: string[]) => {
    if (!(await confirm({ title: ips.length === 1 ? `Unban ${ips[0]}?` : `Unban ${ips.length} IPs?`, body: 'Removes the ban on every edge node, Cloudflare and the port proxies.', ok: 'Unban', danger: true }))) return;
    if (ips.length === 1) await act('/unban', { host: 'all', ip: ips[0] }); else await act('/unban/bulk', { ips });
    setSel(new Set());
  };
  return (
    <div className="box edec">
      <div className="rank-h">Active decisions <span className="count">{bans.length}</span><span className="spacer" />
        {canBan && sel.size > 0 && <Button size="small" appearance="subtle" onClick={() => void unban([...sel])}>Unban {sel.size}</Button>}</div>
      {!bans.length ? <div className="muted small">Nobody is banned right now.</div> : (
        <div className="edec-list">
          {bans.slice(0, 200).map((x) => (
            <div key={x.ip} className="edec-row">
              {canBan && <Checkbox size="medium" checked={sel.has(x.ip)} aria-label={`Select ${x.ip}`} onChange={(_, d) => setSel((s) => { const n = new Set(s); if (d.checked) n.add(x.ip); else n.delete(x.ip); return n; })} />}
              <span className="mono">{x.ip}</span>
              <span className="muted small grow" title={`On ${x.nodes.join(', ')}`}>{x.why}</span>
              <span className="muted small num" title={x.until}>{leftIso(x.until)}</span>
              {canBan && <Button size="small" appearance="subtle" onClick={() => void unban([x.ip])}>Unban</Button>}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function NodeCard({ s }: { s: any }) {
  const admin = can.act();
  const [open, setOpen] = useState(false);
  const chk = Object.entries(s.checks ?? {}) as [string, boolean][];
  const unban = async (ip: string) => {
    if (await confirm({ title: `Unban ${ip} on ${s.name}?`, body: 'Only this node. Use Active decisions to unban everywhere.', ok: 'Unban' })) await act('/unban', { host: s.name, ip });
  };
  return (
    <div className={`box enode${s.ok ? '' : ' down'}`}>
      <div className="enode-h"><span className={`dot ${s.ok ? 'ok' : 'critical'}`} /><b>{s.name}</b><span className="muted small">{s.version ?? ''}</span><span className="spacer" />
        <span className="muted small" title="Last heartbeat">{ago(s.seen)}</span></div>
      <div className="chips">{chk.map(([k, v]) => <span key={k} className={`chk${v ? "" : " t-bad"}`}>{v ? <CheckmarkCircleRegular /> : <ShieldErrorRegular />}{k === 'lapi' ? 'LAPI' : k === 'waf' ? 'WAF' : k === 'npm' ? 'NPM' : k === 'crowdsec' ? 'CrowdSec' : k}</span>)}</div>
      <div className="enode-n">
        <div><span>Community list</span><b className="num">{(s.capi ?? 0).toLocaleString()}</b></div>
        <div><span>Local bans</span><b className="num">{(s.local ?? 0).toLocaleString()}</b></div>
        <div><span>Bouncer pull</span><b className="num">{s.bouncer_pull ? ago(isoEpoch(s.bouncer_pull)) : '—'}</b></div>
      </div>
      {(s.problems ?? []).map((p: string) => <div key={p} className="warnc small">{p}</div>)}
      {(s.bans ?? []).length > 0 && (
        <>
          <button type="button" className="lnk small" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Show'} {plural(s.bans.length, 'ban')}</button>
          {open && <div className="edec-list">{s.bans.map((x: any) => (
            <div key={x.ip} className="edec-row"><span className="mono">{x.ip}</span><span className="muted small grow">{x.why}</span><span className="muted small">{leftIso(x.until)}</span>
              {admin && <Button size="small" appearance="subtle" onClick={() => void unban(x.ip)}>Unban</Button>}</div>
          ))}</div>}
        </>
      )}
    </div>
  );
}

export function Overview({ d, busy, mode, r, query }: { d: Series | null; busy: boolean; mode: Mode; r: RangeId; query: Query }) {
  const b = useStore((s) => s.board)!;
  const all = mode === 'all', unit = all ? 'request' : 'hit';
  const ref = useRef<HTMLDivElement>(null);
  const brief = useBrief(() => ({ k: all ? 'traffic' : 'edge', r, filter: query.q, label: `${all ? 'Edge traffic' : 'Edge threats'} · ${RTXT[r]}${query.q ? ` · ${query.q}` : ''}` }));
  const sel = useMemo(() => new Set(query.toks.filter((t) => t.k === 'cn' && !t.neg).flatMap((t) => t.v.toUpperCase().split('|'))), [query.toks]);
  const pickAct = (name: string | null, i: number) => query.toggle(name ? `action:${name}` : tslot(d!, i));
  if (!d) return <><Hero b={b} /><div className="empty-state">{busy ? <Spinner size="small" /> : 'No data.'}</div></>;
  const main = all
    ? Object.entries(d.acts as Record<string, number[]>).map(([k, v], i) => ({ name: k, data: v, color: COL[i % 4] }))
    : [{ name: 'WAF blocks', data: d.blocked, color: COL[0], pick: 'blocked' }, { name: 'bans', data: d.ban, color: COL[1], pick: 'ban' }];
  const nodes = Object.entries(d.nodes as Record<string, number[]>).sort((a, c) => sum(c[1]) - sum(a[1])).slice(0, 4).map(([k, v], i) => ({ name: k, data: v, color: COL[i] }));
  const hod: Series = { t0: 0, step: 3600, n: 24 };
  const counts = Object.fromEntries((d.top.cn_all ?? d.top.cn ?? []) as [string, number][]);
  const tok = (k: string) => (v: string) => query.toggle(eq(k, v.toLowerCase()));
  const has = (k: string) => (v: string) => query.has(eq(k, v.toLowerCase()));
  const csv = () => downloadCsv(`logwatch-edge-${mode}-${r}`, ['slot', ...main.map((l) => l.name)], Array.from({ length: d.n }, (_, i) => [new Date((d.t0 + i * d.step) * 1000).toISOString(), ...main.map((l) => l.data[i] ?? 0)]));

  return (
    <div ref={ref} className={busy ? 'busy' : ''}>
      <Hero b={b} />
      <Tiles d={d} mode={mode} query={query} />
      <div className="sec-h">
        <h2>{all ? 'Requests & connections' : 'Bans & WAF blocks'}</h2><span className="muted">{RTXT[r]} · click a bar to filter</span><span className="spacer" />
        <Tooltip content="Download the chart as CSV" relationship="description"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv}>CSV</Button></Tooltip>
        {brief.button}
      </div>
      {brief.box}
      <div className="box"><StackedChart id={`edge-${mode}`} d={d} lines={main} logq={all ? 'type:traffic' : 'app_name:crowdsec-event'} unit={`${unit}s`} onPick={pickAct}
        picked={(n, i) => (n ? query.has(`action:${n}`) : false) || query.has(tslot(d, i))} /></div>
      <div className="egrid">
        <div className="box emap"><div className="rank-h">{all ? 'Requests' : 'Hits'} by country<span className="muted small"> · click a country to filter</span></div>
          <WorldMap counts={counts} unit={`${unit}s`} selected={sel} onPick={(cc) => query.toggle(eq('cn', cc.toLowerCase()))} /></div>
        <Decisions b={b} />
      </div>
      <div className="egrid2">
        <div className="box"><div className="rank-h">By edge node</div>
          {nodes.length ? <StackedChart id="edge-nodes" d={d} lines={nodes} logq={all ? 'type:traffic' : 'app_name:crowdsec-event'} height={140} unit={`${unit}s`} onPick={(n, i) => query.toggle(n ? eq('node', n) : tslot(d, i))} /> : <div className="muted small">None in this range.</div>}</div>
        <div className="box"><div className="rank-h">Time of day <span className="muted small">(your clock)</span></div>
          <StackedChart id="edge-hod" d={hod} lines={[{ name: `${unit}s`, data: d.hod, color: COL[0] }]} height={140} xl={(i, long) => (long ? `${String(i).padStart(2, '0')}:00–${String(i + 1).padStart(2, '0')}:00` : String(i).padStart(2, '0'))} /></div>
      </div>
      <div className="grid etops">
        <RankCard title="Countries" unit={unit} rows={((d.top.cn ?? []) as [string, number][]).map(([v, n]) => ({ v, n, label: <>{cname(v)} <span className="muted">{v}</span></> }))} onPick={tok('cn')} active={has('cn')} />
        <RankCard title="Networks" unit={unit} rows={((d.top.as ?? []) as [string, number][]).map(([v, n]) => ({ v, n }))} onPick={tok('as')} active={has('as')} />
        {all ? <RankCard title="Status & protocol" unit={unit} rows={((d.top.status ?? []) as [string, number][]).map(([v, n]) => ({ v: String(v), n }))} onPick={tok('status')} active={has('status')} />
          : <RankCard title="Scenarios & rules" unit={unit} rows={((d.top.what ?? []) as [string, number][]).map(([v, n]) => ({ v, n }))} onPick={tok('what')} active={has('what')} />}
        <RankCard title="Targets" unit={unit} rows={((d.top.target ?? []) as [string, number][]).map(([v, n]) => ({ v, n }))} onPick={tok('target')} active={has('target')} />
        <RankCard title="Top IPs" ent="ip" unit={unit} rows={(d.top_ip as any[]).map((x) => ({ v: x.ip, n: x.n, label: <><span className="mono">{x.ip}</span> <span className="muted">{x.cn} · {x.as}</span></> }))} onPick={tok('ip')} active={has('ip')} />
      </div>
      {(b.crowdsec?.status ?? []).length > 0 && (
        <>
          <div className="sec-h"><h2>Edge nodes</h2></div>
          <div className="grid">{b.crowdsec.status.map((s: any) => <NodeCard key={s.name} s={s} />)}</div>
        </>
      )}
      {b.geoip && <p className="muted small foot">{b.geoip === 'maxmind' ? 'GeoLite2 data created by MaxMind.' : 'IP geolocation by DB-IP (CC BY 4.0).'}</p>}
    </div>
  );
}
