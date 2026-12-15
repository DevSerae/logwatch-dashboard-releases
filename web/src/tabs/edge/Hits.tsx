import { useRef, useState, type ReactNode } from 'react';
import { useNavigate } from 'react-router';
import { Button, Tooltip } from '@fluentui/react-components';
import { ArrowDownloadRegular, ChevronDownRegular, ChevronRightRegular } from '@fluentui/react-icons';
import { ago, bytes } from '../../api';
import { toast } from '../../addons/host';
import { useBrief } from '../../components/Brief';
import { act } from '../../lib/act';
import { confirm } from '../../lib/confirm';
import { downloadCsv } from '../../lib/csv';
import { eq } from '../../lib/query';
import { cname, RTXT, tslot, type RangeId, type Series } from '../../lib/series';
import type { Query } from '../../lib/useQuery';
import { can, useStore } from '../../store';
import { Fv, type Mode } from './common';
import { openBuilder } from './waf/Builder';
import { presets, type Ctx } from './waf/lib';
import { loadWaf, wafNow } from './waf/store';
import { ctxAdd } from '../../lib/ctx';
import { hitItems } from '../../lib/ctxItems';

export const hitCtx = (x: any): Ctx => Object.fromEntries(Object.entries({ ip: x.ip, cn: x.cn, as: x.asn || parseInt(x.as) || '', target: x.target, method: x.method, path: x.uri || x.path, ua: x.ua, ref: x.ref,
  what: x.what || x.scenario, rule: x.rule, node: x.host, proto: x.proto, dport: x.dport }).filter(([, v]) => v !== '' && v != null && v !== '?' && v !== '-').map(([k, v]) => [k, String(v)]));
const hkey = (x: any) => [x.ts, x.ip, x.host, x.target, x.path, x.what || x.status].join('|');
const ACT: Record<string, string> = { allowed: 'allowed', blocked: 'blocked', dropped: 'dropped' };

function Detail({ x, d, mode, q }: { x: any; d: Series; mode: Mode; q: Query }) {
  const b = useStore((s) => s.board)!;
  const nav = useNavigate();
  const all = mode === 'all', admin = can.act() && ((b.csctl_hosts ?? []).length > 0 || b.mods?.waf), ext = x.cn !== 'LAN';
  // [label, shown value, mono, filter key, filter value]
  const kv: [string, ReactNode, boolean?, string?, string?][] = [
    ['When', new Date(x.ts * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' }), false, 'time', x.ts >= d.t0 ? tslot(d, Math.floor((x.ts - d.t0) / d.step)).slice(5) : ''],
    ['Edge node', x.host, true, 'node'], ['Source', x.ip, true, 'ip'],
    ['Country', x.cn && x.cn !== '?' ? `${cname(x.cn)} (${x.cn})` : '', false, 'cn', x.cn],
    ['Network', `${x.asn && !String(x.as).startsWith(x.asn) ? `AS${x.asn} ` : ''}${x.as && x.as !== '?' ? x.as : ''}`, false, 'as', x.as], ['Source range', x.range, true],
  ];
  if (all) kv.push(['Result', x.action, false, 'action'], ['Protocol', (x.proto || '').toUpperCase(), false, 'proto', x.proto], ['Method', x.method, false, 'method'], ['Target', x.target, true, 'target'],
    ['Path', x.path, true], ['Status', x.status, false, 'status'], ['Upstream', x.upstream && x.upstream !== '-' ? x.upstream : '', true, 'upstream'], ['Port', x.dport, true, 'port'],
    ['Size', x.bytes !== '' && x.bytes != null ? bytes(+x.bytes || 0) : '', false, 'bytes', +x.bytes ? `>=${x.bytes}` : ''], ['User agent', x.ua, false, 'ua'], ['Referrer', x.ref, true, 'ref']);
  else kv.push(['Result', x.ban ? `banned ${x.dur || ''}` : 'blocked by the WAF', false, 'action', x.ban ? 'ban' : 'blocked'], ['Simulated', x.sim ? 'yes (not enforced)' : ''],
    ['Scenario', x.scenario || x.what, true, 'what', x.what], ['Rule', x.rule, true], ['Rule says', x.rule_msg], ['Matched', x.data, true], ['Zones', x.zones, true],
    ['Target', x.target, true, 'target'], ['Method', x.method, false, 'method'], ['URI', x.uri || x.path, true], ['Status', x.status, false, 'status'], ['User agent', x.ua, false, 'ua'],
    ['Events', x.events], ['CrowdSec says', x.msg]);
  const lq = all ? `type:traffic src:${x.ip}` : `app_name:crowdsec-event "${x.ip}"`;
  const ban = async () => { if (await confirm({ title: `Ban ${x.ip} for 24 hours?`, body: 'Everywhere: edge nodes, Cloudflare and the port proxies.', ok: 'Ban 24h', danger: true })) await act('/ban', { host: 'all', ip: x.ip, duration: '24h' }); };
  const unban = async () => { if (await confirm({ title: `Unban ${x.ip} everywhere?`, ok: 'Unban' })) await act('/unban', { host: 'all', ip: x.ip }); };
  const rule = async () => {
    await loadWaf();
    const c = hitCtx(x);
    openBuilder({ ctx: c, presets: presets(wafNow(), c), title: 'Rule suggestions' });
  };
  return (
    <div className="hdetail">
      <dl className="kv">
        {kv.filter((r) => r[1] !== '' && r[1] != null && r[1] !== '?').map(([k, v, m, fk, fx]) => (
          <div key={k}><dt>{k}</dt><dd className={m ? 'mono' : ''}>{fk && (fx ?? v) ? (fk === 'time' ? <Fv q={q} k="time" v={fx}>{v}</Fv> : <Fv q={q} k={fk} v={fx ?? v}>{v}</Fv>) : v}</dd></div>
        ))}
      </dl>
      <div className="drow">
        <Button size="small" onClick={() => q.toggle(eq('ip', x.ip))}>Only this IP</Button>
        <Button size="small" onClick={() => nav(`/logs?q=${encodeURIComponent(lq)}`)}>Logs ↗</Button>
        <Button size="small" onClick={() => void navigator.clipboard.writeText(x.ip).then(() => toast(`Copied ${x.ip}`))}>Copy IP</Button>
        {ext && admin && b.mods?.waf && <Button size="small" onClick={() => void rule()}>WAF rule…</Button>}
        {ext && admin && <><Button size="small" className="danger" onClick={() => void ban()}>Ban 24h</Button><Button size="small" onClick={() => void unban()}>Unban</Button></>}
      </div>
    </div>
  );
}

export function Hits({ d, mode, r, query }: { d: Series | null; mode: Mode; r: RangeId; query: Query }) {
  const [open, setOpen] = useState<Set<string>>(new Set());
  const ref = useRef<HTMLDivElement>(null);
  const all = mode === 'all';
  const brief = useBrief(() => ({ k: 'section', title: all ? 'Edge requests' : 'Edge hits', what: all ? 'Newest requests and connections through the edge' : 'Newest CrowdSec bans and WAF blocks', filter: query.q, from: ref }));
  if (!d) return null;
  const rows: any[] = d.recent ?? [];
  const csv = () => downloadCsv(`logwatch-edge-hits-${mode}`, all ? ['time', 'ip', 'country', 'network', 'node', 'action', 'target', 'method', 'path', 'status', 'port', 'ua']
    : ['time', 'ip', 'country', 'network', 'node', 'action', 'scenario', 'target', 'path', 'rule'],
  rows.map((x) => all ? [new Date(x.ts * 1000).toISOString(), x.ip, x.cn, x.as, x.host, x.action, x.target, x.method, x.path, x.status, x.dport, x.ua]
    : [new Date(x.ts * 1000).toISOString(), x.ip, x.cn, x.as, x.host, x.ban ? `ban ${x.dur}` : 'blocked', x.what, x.target, x.path, x.rule]));
  return (
    <>
      <div className="sec-h">
        <h2>{all ? 'Requests' : 'Hits'} <span className="count">{rows.length.toLocaleString()}</span></h2>
        <span className="muted">{d.total > rows.length ? `newest of ${d.total.toLocaleString()} · ` : ''}{RTXT[r]} · click a row for details</span><span className="spacer" />
        {rows.length > 0 && <Tooltip content="Download the rows shown as CSV" relationship="description"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv}>CSV</Button></Tooltip>}
        {rows.length > 0 && brief.button}
      </div>
      {brief.box}
      {!rows.length ? <div className="empty-state small">No {all ? 'traffic' : 'bans or WAF blocks'} in the {RTXT[r]}{query.q ? ' matching the filter' : ''}.</div> : (
        <div className="hlist" ref={ref}>
          <div className="hrow head"><span /><span>When</span><span>Source</span><span>What</span><span>Action</span></div>
          {rows.map((x) => {
            const k = hkey(x), op = open.has(k), act = all ? (x.action || 'allowed') : x.ban ? 'ban' : 'blocked';
            const tog = () => setOpen((s) => { const n = new Set(s); if (op) n.delete(k); else n.add(k); return n; });
            return (
              <div key={k} className={`hit${op ? ' open' : ''}`} onContextMenu={(e) => ctxAdd(e, `${x.ip} · ${ago(x.ts)}`, hitItems(x, hitCtx(x), { mode, toggle: tog, open: op, onlyIp: () => query.set(`ip:${x.ip}`) }))}>
                <div className="hrow" role="button" tabIndex={0} aria-expanded={op} onClick={tog} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); tog(); } }}>
                  <span className="chev">{op ? <ChevronDownRegular /> : <ChevronRightRegular />}</span>
                  <span className="muted num" title={new Date(x.ts * 1000).toLocaleString()}>{ago(x.ts)}</span>
                  <span className="hsrc"><span><Fv q={query} k="ip" v={x.ip} cls="mono" /> <span className="muted"><Fv q={query} k="cn" v={x.cn} tip={cname(x.cn)} /></span></span>
                    <span className="muted small ell"><Fv q={query} k="as" v={x.as} /></span></span>
                  <span className="hwhat">
                    {all ? (x.method ? <span><Fv q={query} k="method" v={x.method} /> <Fv q={query} k="target" v={x.target} /></span>
                      : <span><Fv q={query} k="proto" v={x.proto}>{(x.proto || '').toUpperCase()}</Fv> → <Fv q={query} k="target" v={x.target} /></span>)
                      : <span><Fv q={query} k="what" v={x.what} /></span>}
                    <span className="muted small ell">{all ? (x.method ? <>{x.path}{x.status ? <> · <Fv q={query} k="status" v={x.status} /></> : null}</> : x.dport ? <>port {x.dport}{x.server ? ` · ${x.server}` : ''}</> : null)
                      : <><Fv q={query} k="target" v={x.target} />{x.path}</>}</span>
                  </span>
                  <span className={`hact a-${act}`}><Fv q={query} k="action" v={act}>{all ? ACT[act] ?? act : x.ban ? `ban ${x.dur}` : 'blocked'}</Fv>
                    <span className="muted small mono"><Fv q={query} k="node" v={x.host} /></span></span>
                </div>
                {op && <Detail x={x} d={d} mode={mode} q={query} />}
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
