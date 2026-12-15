import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router';
import { Button, Spinner, Tooltip } from '@fluentui/react-components';
import { ArrowDownloadRegular, ChevronDownRegular, ChevronRightRegular, ServerRegular, WarningRegular } from '@fluentui/react-icons';
import { ago, plural } from '../../api';
import { TabPage } from '../../components/Page';
import { QueryBar } from '../../components/QueryBar';
import { useBrief } from '../../components/Brief';
import { RangeSeg, StackedChart } from '../../components/Chart';
import { Spark } from '../../components/Spark';
import { act } from '../../lib/act';
import { confirm } from '../../lib/confirm';
import { downloadCsv } from '../../lib/csv';
import { eq, matches, type Row, type Tok } from '../../lib/query';
import { RANGES, RTXT, sum, useRange, useSeries, type Series } from '../../lib/series';
import { useQuery, type Query } from '../../lib/useQuery';
import { can, useStore } from '../../store';

const COL = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)'];
const KINDS: [string, string][] = [['linux', 'Linux syslog'], ['windows', 'Windows events'], ['unifi', 'UniFi'], ['dns', 'DNS server']];
const STATUS: Record<string, string> = { ok: 'reporting', stale: 'quiet', down: 'silent' };
const DOT: Record<string, string> = { ok: 'ok', stale: 'warning', down: 'critical' };
const short = (n: string) => n.split('.')[0].toLowerCase();
const n0 = (v: number) => v.toLocaleString();
const logsTo = (host: string, r: string) => `/logs?q=${encodeURIComponent(eq('hostname', host))}&r=${r}`;

function Go({ to, subtle, children }: { to: string; subtle?: boolean; children: string }) {
  const nav = useNavigate();
  return <Button size="small" appearance={subtle ? 'subtle' : 'secondary'} onClick={() => nav(to)}>{children}</Button>;
}

type Host = { name: string; last_seen: number | null; first_seen?: number; ignored?: number; status: string; pulled: boolean; never?: boolean };
type Upd = { name: string; kb: string; lvl: string; sev: string; type: string; cve: string; ncve: number; reboot: boolean; sla: string; ver: string };
type Ep = { name: string; online: boolean; os: string; reboot: boolean; missing: number; last_seen: string; critical: number; important: number; security: number; other: number; overdue: number; updates: Upd[] };
type Agent = {
  id: string; name: string; ip: string; status: string; os: string; platform: string; version: string; seen: string; groups: string[]; score: number | null;
  sca: { name: string; score: number; pass: number; fail: number; total: number }[]; critical: number; high: number; medium: number; low: number;
  alerts: number; alerts_hi: number; cves: { id: string; sev: string; score: number; pkg: string; ver: string }[]; rules: { d: string; n: number; l: number }[];
};

/** One query box covers hosts, patches and Wazuh. Each list applies the keys its rows have (plus bare words); a list
 *  none of whose keys are in the query is emptied, so clicking "critical patches" leaves just the patch list. */
function rowPasses(r: Row, toks: Tok[]) {
  const keyed = toks.filter((t) => t.k);
  if (keyed.length && !keyed.some((t) => t.k in r.q)) return false;
  return matches(r, toks.filter((t) => !t.k || t.k in r.q));
}
function sectFilter<T>(list: T[], row: (x: T) => Row, toks: Tok[]) {
  return toks.length ? list.filter((x) => rowPasses(row(x), toks)) : list;
}

function useMaps(b: any) {
  return useMemo(() => {
    const pve: Record<string, { what: string; node?: string }> = {};
    for (const n of b.infra?.proxmox?.nodes ?? []) pve[String(n.name).toLowerCase()] = { what: 'Proxmox node' };
    for (const g of b.infra?.proxmox?.guests ?? []) pve[String(g.name).toLowerCase()] = { what: `${g.type} ${g.vmid} on ${g.node}`, node: g.node };
    const eps: Record<string, Ep> = {}, wz: Record<string, Agent> = {};
    for (const e of b.infra?.action1?.endpoints ?? []) eps[short(e.name)] = e;
    for (const a of b.infra?.wazuh?.agents ?? []) if (a.id !== '000') wz[short(a.name)] = a;
    return { pve, eps, wz };
  }, [b.infra]);
}

function Hero({ hosts, missing, lines24, query }: { hosts: Host[]; missing: number; lines24: number | null; query: Query }) {
  const c = { ok: 0, stale: 0, down: 0 } as Record<string, number>;
  for (const h of hosts) c[h.status] = (c[h.status] ?? 0) + 1;
  const n = hosts.length, pull = hosts.filter((h) => h.pulled).length;
  const tone = !n ? 'none' : c.down ? 'bad' : c.stale ? 'warn' : 'ok';
  const stat = (l: string, v: number, q: string | null, cls = '') => (
    <button type="button" className={q && query.has(q) ? 'on' : ''} title={q ? `Show only ${l.toLowerCase()} hosts` : undefined}
      onClick={() => (q ? query.toggle(q) : document.getElementById('hmissing')?.scrollIntoView({ block: 'center', behavior: 'smooth' }))}>
      <span>{l}</span><b className={v ? cls : ''}>{n0(v)}</b>
    </button>
  );
  return (
    <div className={`hero t-${tone}`}>
      <span className="hero-ico">{c.down || c.stale ? <WarningRegular /> : <ServerRegular />}</span>
      <div className="hero-main">
        <b>{!n ? 'No hosts yet' : c.ok === n ? `All ${n} hosts reporting` : `${c.ok} of ${n} hosts reporting`}</b>
        <span className="muted">{lines24 == null ? 'Hosts send their logs by syslog, or Logwatch pulls them over SSH.' : `${n0(lines24)} log lines in the last 24 h`}</span>
        {n > 0 && <div className="sevbar" role="img" aria-label="Hosts by status">
          {c.ok > 0 && <i className="ok" style={{ flex: c.ok }} title={`${c.ok} reporting`} />}
          {c.stale > 0 && <i className="warning" style={{ flex: c.stale }} title={`${c.stale} quiet`} />}
          {c.down > 0 && <i className="critical" style={{ flex: c.down }} title={`${c.down} silent`} />}
          {missing > 0 && <i className="info" style={{ flex: missing }} title={`${missing} never seen`} />}
        </div>}
      </div>
      <div className="hero-stats">
        {stat('Reporting', c.ok, 'status:reporting', 'good')}
        {stat('Quiet', c.stale, 'status:quiet', 'warnc')}
        {stat('Silent', c.down, 'status:silent', 'bad')}
        {missing > 0 && stat('Never seen', missing, null, 'warnc')}
        {pull > 0 && stat('Over SSH', pull, 'via:pull')}
      </div>
    </div>
  );
}

function Ingest({ d, busy, r, setR }: { d: Series | null; busy: boolean; r: any; setR: (r: any) => void }) {
  const csv = () => d && downloadCsv(`logwatch-ingest-${r}`, ['slot', ...KINDS.map(([, l]) => l), 'NetFlow', 'Edge traffic'],
    Array.from({ length: d.n }, (_, i) => [new Date((d.t0 + i * d.step) * 1000).toISOString(), ...KINDS.map(([k]) => d.kinds?.[k]?.[i] ?? 0), d.kinds?.netflow?.[i] ?? 0, d.kinds?.traffic?.[i] ?? 0]));
  const extra = d ? ([['NetFlow', sum(d.kinds?.netflow ?? [])], ['Edge traffic', sum(d.kinds?.traffic ?? [])]] as const).filter(([, v]) => v) : [];
  return (
    <>
      <div className="sec-h">
        <h2>Log ingest</h2><span className="muted">{RTXT[r as keyof typeof RTXT]}{extra.map(([l, v]) => ` · ${l} ${n0(v)}`).join('')}</span><span className="spacer" />
        <RangeSeg value={r} onChange={setR} opts={RANGES} />
        {d && <Tooltip content="Download the chart as CSV" relationship="description"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv}>CSV</Button></Tooltip>}
      </div>
      <div className={`box${busy ? ' busy' : ''}`}>
        {d ? <StackedChart id="hosts-ingest" kind="area" d={d} height={150} unit="lines"
          lines={KINDS.map(([k, l], i) => ({ name: l, data: d.kinds?.[k] ?? [], color: COL[i] })).filter((x) => sum(x.data) > 0)} />
          : <div className="empty-state small">{busy ? <Spinner size="small" /> : 'No data.'}</div>}
      </div>
    </>
  );
}

function HostDetail({ h, m, d24, admin }: { h: Host; m: ReturnType<typeof useMaps>; d24: Series | null; admin: boolean }) {
  const k = short(h.name), g = m.pve[k], e = m.eps[k], w = m.wz[k];
  const s = d24?.hosts?.[h.name] as number[] | undefined;
  const perHour = d24 && s ? Math.max(...s) * (3600 / d24.step) : null;
  const forget = async () => {
    if (await confirm({ title: `Stop watching ${h.name}?`, body: 'It comes back if it sends logs again.', ok: 'Stop watching', danger: true }))
      await act('/host', { name: h.name, action: 'forget' });
  };
  return (
    <div className="hdet">
      {s && <div className="hstats">
        <div><span>Lines 24h</span><b>{n0(sum(s))}</b></div>
        <div><span>Peak / hour</span><b>{n0(Math.round(perHour ?? 0))}</b></div>
        <div><span>Last hour</span><b>{n0(sum(s.slice(-Math.max(1, Math.round(3600 / d24!.step)))))}</b></div>
      </div>}
      <dl className="kv">
        <div><dt>status</dt><dd>{h.never ? 'pulled, but no log line yet' : `${STATUS[h.status] ?? h.status} · last log ${h.last_seen ? ago(h.last_seen) : 'never'}`}</dd></div>
        <div><dt>via</dt><dd>{h.pulled ? 'pulled over SSH' : 'syslog'}</dd></div>
        {h.first_seen ? <div><dt>first seen</dt><dd>{ago(h.first_seen)}</dd></div> : null}
        {g && <div><dt>proxmox</dt><dd>{g.what}</dd></div>}
        {e && <div><dt>patches</dt><dd>{e.missing ? `${plural(e.missing, 'update')} pending` : 'up to date'}{e.reboot ? ' · reboot needed' : ''}{e.online ? '' : ' · offline'}</dd></div>}
        {w && <div><dt>wazuh</dt><dd>{w.status.replace(/_/g, ' ')}{w.score != null ? ` · SCA ${w.score}%` : ''}
          {(w.critical || w.high) ? <> · <span className={w.critical ? 'bad' : 'warnc'}>{w.critical} crit / {w.high} high CVEs</span></> : null}{w.alerts ? ` · ${n0(w.alerts)} alerts 24h` : ''}</dd></div>}
      </dl>
      <div className="hacts">
        <Go to={logsTo(h.name, '1h')}>Logs 1h</Go>
        <Go to={logsTo(h.name, '24h')}>Logs 24h</Go>
        {admin && h.status === 'down' && !h.never && <Button size="small" appearance="subtle" onClick={() => void forget()}>Stop watching</Button>}
      </div>
    </div>
  );
}

function HostList({ hosts, d, d24, m, open, toggle }: { hosts: Host[]; d: Series | null; d24: Series | null; m: ReturnType<typeof useMaps>; open: Set<string>; toggle: (n: string) => void }) {
  const admin = can.act();
  return (
    <div className="hlist">
      <div className="hostrow head"><span /><span>Host</span><span>Log lines</span><span className="r">Total</span><span className="r">Last log</span><span /></div>
      {hosts.map((h) => {
        const s = (d?.hosts?.[h.name] ?? []) as number[], on = open.has(h.name), node = m.pve[short(h.name)]?.node;
        return (
          <Fragment key={h.name}>
            <button type="button" id={`host-${h.name}`} data-ent="host" data-ev={h.name} className={`hostrow${on ? ' open' : ''}${h.status === 'down' ? ' down' : ''}`} aria-expanded={on} onClick={() => toggle(h.name)}>
              <span className={`dot ${DOT[h.status] ?? ''}`} title={STATUS[h.status]} />
              <span className="hn"><b>{h.name}</b>{h.pulled && <span className="tag">PULL</span>}{node && <span className="muted small"> · {node}</span>}</span>
              <span className="hs">{s.length ? <Spark values={s} /> : <span className="muted small">—</span>}</span>
              <span className="r num">{s.length ? n0(sum(s)) : '—'}</span>
              <span className={`r small${h.status === 'ok' ? ' muted' : h.status === 'stale' ? ' warnc' : ' bad'}`}>{h.never ? 'never' : h.last_seen ? ago(h.last_seen) : '—'}</span>
              <span className="r chev">{on ? <ChevronDownRegular /> : <ChevronRightRegular />}</span>
            </button>
            {on && <HostDetail h={h} m={m} d24={d24} admin={admin} />}
          </Fragment>
        );
      })}
    </div>
  );
}

const LVL: [keyof Ep & string, string][] = [['critical', 'critical'], ['important', 'important'], ['security', 'security'], ['other', 'regular']];
const epRow = (e: Ep): Row => {
  const top = LVL.find(([k]) => (e[k] as number) > 0)?.[0] ?? 'none';
  return { q: { host: short(e.name), os: /windows/i.test(e.os) ? 'windows' : 'linux', sev: top === 'other' ? 'other' : top, updates: e.missing, critical: e.critical, important: e.important,
    overdue: e.overdue ? 'yes' : 'no', reboot: e.reboot ? 'yes' : 'no', online: e.online ? 'yes' : 'no' }, text: `${e.name} ${e.os}` };
};

function Tiles({ tiles, query }: { tiles: [number | string, string, string, string?][]; query: Query }) {
  return (
    <div className="kpis etiles">
      {tiles.map(([v, l, q, cls]) => (
        <button key={l} type="button" className={`kpi${q && query.has(q) ? ' on' : ''}`} disabled={!q} title={q ? 'Filter the list to these' : undefined} onClick={() => q && query.toggle(q)}>
          <span className="kl">{l}</span><span className={`kv${v && cls ? ` ${cls}` : ''}`}>{typeof v === 'number' ? n0(v) : v}</span>
        </button>
      ))}
    </div>
  );
}

function Patches({ b, query }: { b: any; query: Query }) {
  const a = b.infra?.action1 ?? {}, eps: Ep[] = a.endpoints ?? [];
  const shown = useMemo(() => sectFilter(eps, epRow, query.toks), [eps, query.toks]);
  const [open, setOpen] = useState<string | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const brief = useBrief(() => ({ k: 'section', title: 'Patches (Action1)', what: 'Missing updates per endpoint by rating (critical, important, security, regular), overdue updates and pending reboots', filter: query.q, from: ref }));
  const cnt = (f: (e: Ep) => number | boolean) => eps.reduce((t, e) => t + (typeof f(e) === 'number' ? (f(e) as number) : f(e) ? 1 : 0), 0);
  const pmax = Math.max(1, ...eps.map((e) => e.missing));
  const csv = () => downloadCsv('logwatch-patches', ['endpoint', 'os', 'online', 'missing', 'critical', 'important', 'security', 'other', 'overdue', 'reboot', 'last_seen'],
    shown.map((e) => [e.name, e.os, e.online ? 'yes' : 'no', e.missing, e.critical, e.important, e.security, e.other, e.overdue, e.reboot ? 'yes' : 'no', e.last_seen]));
  return (
    <section className="hsec" ref={ref}>
      <div className="sec-h">
        <h2>Patches <span className="count">{shown.length}/{eps.length}</span></h2>
        <span className="muted">Action1{a.at ? ` · checked ${ago(a.at)}` : ''}</span><span className="spacer" />
        {eps.length > 0 && <Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv}>CSV</Button>}
        {eps.length > 0 && brief.button}
      </div>
      {brief.box}
      {!eps.length ? <div className="empty-state small">Not connected yet: waiting on a read-only Action1 API client.</div> : <>
        <Tiles query={query} tiles={[
          [cnt((e) => e.critical), 'Critical', 'sev:critical', 'bad'], [cnt((e) => e.important), 'Important', 'sev:important', 'warnc'], [cnt((e) => e.security), 'Security', 'sev:security'],
          [cnt((e) => e.other), 'Regular', 'sev:other'], [cnt((e) => e.overdue), 'Overdue', 'overdue:yes', 'bad'], [cnt((e) => e.reboot), 'Need reboot', 'reboot:yes', 'warnc'],
          [cnt((e) => !e.online), 'Offline', 'online:no'], [`${cnt((e) => !e.missing)}/${eps.length}`, 'Fully patched', 'updates:0']]} />
        <div className="hlist">
          <div className="prow head"><span /><span>Endpoint</span><span>Missing</span><span className="r">Crit</span><span className="r">Imp</span><span className="r">Sec</span><span className="r">Other</span><span /></div>
          {shown.map((e) => {
            const on = open === e.name, top = epRow(e).q.sev as string;
            return (
              <Fragment key={e.name}>
                <button type="button" className={`prow${on ? ' open' : ''}`} aria-expanded={on} onClick={() => setOpen(on ? null : e.name)}>
                  <span className={`dot ${!e.online ? '' : top === 'critical' ? 'critical' : top === 'important' ? 'warning' : top === 'none' ? 'ok' : 'info'}`} />
                  <span className="hn"><b>{e.name}</b><span className="muted small"> {e.os}</span>
                    {e.reboot && <span className="pill warn">reboot</span>}{!e.online && <span className="pill">offline</span>}{e.overdue > 0 && <span className="pill bad">{e.overdue} overdue</span>}</span>
                  <span className="pbar" title={`${e.missing} missing`}>{e.missing ? <>{LVL.map(([k]) => (e[k] as number) ? <i key={k} className={k} style={{ width: `${((e[k] as number) / pmax) * 100}%` }} /> : null)}<b className="num">{e.missing}</b></> : <span className="ok small">✓ up to date</span>}</span>
                  {LVL.map(([k]) => <span key={k} className={`r num${(e[k] as number) ? '' : ' muted'}`}>{e[k] as number}</span>)}
                  <span className="r chev">{on ? <ChevronDownRegular /> : <ChevronRightRegular />}</span>
                </button>
                {on && <div className="hdet">
                  {!e.updates?.length ? <div className="muted small">No updates missing. Last seen {e.last_seen || 'unknown'}.</div> : (
                    <div className="ulist2">{e.updates.map((u, i) => (
                      <div key={i} className="urow2">
                        <span className={`sb ${u.lvl}`}>{u.lvl === 'other' ? 'regular' : u.lvl}</span>
                        <span className="grow"><span>{u.name}</span>
                          <span className="muted small"> {[u.sev !== 'Unspecified' ? u.sev : '', u.type, u.ver, u.kb, u.cve ? `${u.cve}${u.ncve > 1 ? ` +${u.ncve - 1}` : ''}` : ''].filter(Boolean).join(' · ')}</span></span>
                        {u.reboot && <span className="pill" title="Needs a reboot after install">↻</span>}
                        {u.sla === 'Overdue' ? <span className="pill bad">overdue</span> : u.sla === 'Due soon' ? <span className="pill warn">due soon</span> : null}
                      </div>
                    ))}</div>
                  )}
                </div>}
              </Fragment>
            );
          })}
          {!shown.length && <div className="empty-state small">No endpoint matches the filter.</div>}
        </div>
        <div className="small muted wnote">Ratings come from Action1: critical and important are Microsoft / vendor severities, security covers other security fixes, regular is everything else.</div>
      </>}
    </section>
  );
}

const agRow = (a: Agent): Row => {
  const tv = a.critical + a.high + a.medium + a.low;
  return { q: { host: a.name, os: a.platform === 'windows' || /windows/i.test(a.os) ? 'windows' : 'linux', wstatus: a.status, wsev: a.critical ? 'critical' : a.high ? 'high' : 'none',
    vulns: tv, critical: a.critical, high: a.high, sca: a.score ?? -1, alerts: a.alerts, walerts: a.alerts_hi ? 'high' : 'low' }, text: `${a.name} ${a.ip} ${a.os}` };
};

function Wazuh({ b, query }: { b: any; query: Query }) {
  const wz = b.infra?.wazuh ?? {}, ags: Agent[] = (wz.agents ?? []).filter((a: Agent) => a.id !== '000');
  const shown = useMemo(() => sectFilter(ags, agRow, query.toks), [ags, query.toks]);
  const [open, setOpen] = useState<string | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const brief = useBrief(() => ({ k: 'section', title: 'Wazuh', what: 'Wazuh agents: connection status, vulnerabilities by severity, SCA score and alerts in the last 24 h', filter: query.q, from: ref }));
  const vmax = Math.max(1, ...ags.map((a) => a.critical + a.high + a.medium + a.low));
  const scs = ags.filter((a) => a.score != null), avg = scs.length ? Math.round(scs.reduce((t, a) => t + (a.score ?? 0), 0) / scs.length) : null;
  const c = (f: (a: Agent) => number | boolean) => ags.reduce((t, a) => t + Number(f(a)), 0);
  const csv = () => downloadCsv('logwatch-wazuh', ['agent', 'ip', 'os', 'status', 'critical', 'high', 'medium', 'low', 'sca', 'alerts_24h'],
    shown.map((a) => [a.name, a.ip, a.os, a.status, a.critical, a.high, a.medium, a.low, a.score ?? '', a.alerts]));
  return (
    <section className="hsec" ref={ref}>
      <div className="sec-h">
        <h2>Wazuh <span className="count">{shown.length}/{ags.length}</span></h2>
        <span className="muted">{wz.manager?.host ? `${wz.manager.host}${wz.manager.version ? ` v${String(wz.manager.version).replace(/^v/, '')}` : ''} · ` : ''}{wz.at ? `checked ${ago(wz.at)}` : ''}</span><span className="spacer" />
        {ags.length > 0 && <Go subtle to={`/logs?q=${encodeURIComponent('type:wazuh')}&r=1h`}>Alerts</Go>}
        {ags.length > 0 && <Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv}>CSV</Button>}
        {ags.length > 0 && brief.button}
      </div>
      {brief.box}
      {!ags.length ? <div className="empty-state small">Not connected yet: waiting on the first Wazuh pull (read-only API user).</div> : <>
        <Tiles query={query} tiles={[
          [c((a) => a.status === 'active'), 'Active', 'wstatus:active'], [c((a) => a.status === 'disconnected'), 'Disconnected', 'wstatus:disconnected', 'warnc'],
          [c((a) => a.critical), 'Critical CVEs', 'wsev:critical', 'bad'], [c((a) => a.high), 'High CVEs', 'wsev:high', 'warnc'],
          [c((a) => a.medium + a.low), 'Medium / low', ''], [avg == null ? '—' : `${avg}%`, 'Average SCA', ''], [c((a) => a.alerts), 'Alerts 24h', 'walerts:high']]} />
        {!wz.indexer && <div className="small muted wnote">No indexer configured: vulnerabilities and alerts need <span className="mono">wazuh.indexer_url</span>.</div>}
        <div className="hlist">
          <div className="wzrow head"><span /><span>Agent</span><span>Vulnerabilities</span><span className="r">Crit</span><span className="r">High</span><span className="r">SCA</span><span className="r">Alerts</span><span /></div>
          {shown.map((a) => {
            const on = open === a.id, tv = a.critical + a.high + a.medium + a.low;
            return (
              <Fragment key={a.id}>
                <button type="button" className={`wzrow${on ? ' open' : ''}`} aria-expanded={on} onClick={() => setOpen(on ? null : a.id)}>
                  <span className={`dot ${a.status !== 'active' ? '' : a.critical ? 'critical' : a.high ? 'warning' : 'ok'}`} title={a.status.replace(/_/g, ' ')} />
                  <span className="hn"><b>{a.name}</b><span className="muted small"> {a.os}</span>{a.status !== 'active' && <span className="pill">{a.status.replace(/_/g, ' ')}</span>}</span>
                  <span className="pbar" title={`${tv} vulnerabilities`}>{tv ? <>{([['critical', 'critical'], ['high', 'important'], ['medium', 'security'], ['low', 'other']] as const).map(([k, cl]) => a[k] ? <i key={k} className={cl} style={{ width: `${(a[k] / vmax) * 100}%` }} /> : null)}<b className="num">{tv}</b></> : <b className="num muted">{wz.indexer ? '·' : '–'}</b>}</span>
                  <span className={`r num${a.critical ? ' bad' : ' muted'}`}>{a.critical}</span>
                  <span className={`r num${a.high ? ' warnc' : ' muted'}`}>{a.high}</span>
                  <span className={`r num${a.score != null && a.score < 60 ? ' warnc' : ''}`}>{a.score == null ? '—' : `${a.score}%`}</span>
                  <span className={`r num${a.alerts_hi ? ' bad' : ''}`} title={a.alerts_hi ? `${a.alerts_hi} level 12+` : undefined}>{n0(a.alerts)}</span>
                  <span className="r chev">{on ? <ChevronDownRegular /> : <ChevronRightRegular />}</span>
                </button>
                {on && <div className="hdet">
                  <dl className="kv">
                    <div><dt>agent</dt><dd>{a.id} · {a.version} · {a.ip}</dd></div>
                    <div><dt>os</dt><dd>{a.os}</dd></div>
                    <div><dt>last seen</dt><dd>{a.seen ? new Date(a.seen).toLocaleString() : '—'}</dd></div>
                    {a.groups?.length > 0 && <div><dt>groups</dt><dd>{a.groups.join(', ')}</dd></div>}
                    {a.sca?.map((p) => <div key={p.name}><dt>SCA</dt><dd>{p.name}: {p.score}% ({p.pass} pass / {p.fail} fail of {p.total})</dd></div>)}
                  </dl>
                  {a.cves?.length > 0 && <><div className="hsub">Top vulnerabilities</div><div className="ulist2">{a.cves.map((v) => (
                    <div key={v.id + v.pkg} className="urow2"><span className={`sb ${v.sev === 'high' ? 'important' : v.sev === 'medium' ? 'security' : v.sev === 'low' ? 'other' : v.sev}`}>{v.sev}</span>
                      <span className="grow"><span className="mono">{v.id}</span><span className="muted small"> {v.pkg} {v.ver}{v.score ? ` · CVSS ${v.score}` : ''}</span></span></div>
                  ))}</div></>}
                  {a.rules?.length > 0 && <><div className="hsub">Top alert rules (24 h)</div><div className="ulist2">{a.rules.map((x, i) => (
                    <div key={i} className="urow2"><span className={`sb ${x.l >= 12 ? 'critical' : x.l >= 7 ? 'important' : 'other'}`}>lvl {x.l}</span><span className="grow">{x.d}</span><span className="num muted">{n0(x.n)}×</span></div>
                  ))}</div></>}
                  <div className="hacts"><Go to={`/logs?q=${encodeURIComponent(`type:wazuh ${eq('hostname', a.name)}`)}&r=24h`}>Alerts 24h</Go></div>
                </div>}
              </Fragment>
            );
          })}
          {!shown.length && <div className="empty-state small">No agent matches the filter.</div>}
        </div>
      </>}
    </section>
  );
}

export function HostsTab() {
  const b = useStore((s) => s.board)!;
  const m = useMaps(b);
  const query = useQuery('hosts');
  const [r, setR] = useRange('volume');
  const ser = useSeries('volume', r);
  const s24 = useSeries('volume', '24h', '', r !== '24h');
  const d24 = r === '24h' ? ser.d : s24.d;
  const [sp, setSp] = useSearchParams();
  const [open, setOpen] = useState<Set<string>>(() => new Set(sp.get('host') ? [sp.get('host')!] : []));
  const listRef = useRef<HTMLDivElement>(null);

  const hosts: Host[] = useMemo(() => {
    const hs: Host[] = (b.hosts ?? []).filter((h: Host) => !h.ignored);
    const seen = new Set(hs.map((h) => h.name.toLowerCase()));
    const never = Object.keys(b.pulled ?? {}).filter((n) => !seen.has(n.toLowerCase())).map((n) => ({ name: n, last_seen: null, status: 'down', pulled: true, never: true }));
    return [...hs, ...never];
  }, [b.hosts, b.pulled]);
  const missing: { name: string; what: string }[] = b.hosts_missing ?? [];
  const hostRow = (h: Host): Row => ({ q: { host: h.name, status: STATUS[h.status] ?? h.status, via: h.pulled ? 'pull' : 'syslog', node: m.pve[short(h.name)]?.node ?? '' }, text: h.name });
  const shown = useMemo(() => sectFilter(hosts, hostRow, query.toks), [hosts, query.toks, m]); // eslint-disable-line react-hooks/exhaustive-deps
  const lines24 = d24 ? KINDS.reduce((t, [k]) => t + sum(d24.kinds?.[k] ?? []), 0) : null;

  // ?host=name (from the palette / glance): open it and bring it into view once
  const want = sp.get('host');
  useEffect(() => {
    if (!want) return;
    setOpen((o) => new Set(o).add(want));
    if (query.q) query.set('');
    const t = setTimeout(() => {
      document.getElementById(`host-${want}`)?.scrollIntoView({ block: 'center', behavior: 'smooth' });
      setSp((p) => { const n = new URLSearchParams(p); n.delete('host'); return n; }, { replace: true });
    }, 120);
    return () => clearTimeout(t);
  }, [want]); // eslint-disable-line react-hooks/exhaustive-deps

  const toggle = (n: string) => setOpen((o) => { const x = new Set(o); if (x.has(n)) x.delete(n); else x.add(n); return x; });
  const brief = useBrief(() => ({ k: 'section', title: 'Hosts', what: 'Hosts that forward logs and their check-in status (quiet = later than usual, silent = no logs), plus hosts that never reported', filter: query.q, from: listRef }));
  const csv = () => downloadCsv('logwatch-hosts', ['host', 'status', 'via', 'node', 'last_log', `lines_${r}`],
    shown.map((h) => [h.name, STATUS[h.status] ?? h.status, h.pulled ? 'pull' : 'syslog', m.pve[short(h.name)]?.node ?? '', h.last_seen ? new Date(h.last_seen * 1000).toISOString() : '', sum(ser.d?.hosts?.[h.name] ?? [])]));
  const c = { ok: 0, stale: 0, down: 0 } as Record<string, number>;
  for (const h of hosts) c[h.status] = (c[h.status] ?? 0) + 1;

  const rows = useMemo(() => [...hosts.map(hostRow), ...(b.mods?.action1 ? (b.infra?.action1?.endpoints ?? []).map(epRow) : []),
    ...(b.mods?.wazuh ? (b.infra?.wazuh?.agents ?? []).filter((a: Agent) => a.id !== '000').map(agRow) : [])], [hosts, b.infra, b.mods, m]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <TabPage tab="hosts">
      <Hero hosts={hosts} missing={missing.length} lines24={lines24} query={query} />
      <div className="qrow"><QueryBar query={query} rows={rows} shown={query.toks.length ? rows.filter((x) => rowPasses(x, query.toks)).length : rows.length} placeholder="Filter: status:quiet sev:critical os:windows reboot:yes media" /></div>
      <Ingest d={ser.d} busy={ser.busy} r={r} setR={setR} />
      {ser.err && <div className="msg-err">Couldn't load the series: {ser.err}</div>}
      <section className="hsec" ref={listRef}>
        <div className="sec-h">
          <h2>Hosts <span className="count">{shown.length}/{hosts.length}</span></h2>
          <span className="muted">{[`${c.ok} reporting`, c.stale && `${c.stale} quiet`, c.down && `${c.down} silent`, missing.length && `${missing.length} never sent`].filter(Boolean).join(' · ')}</span>
          <span className="spacer" />
          {hosts.length > 0 && <Tooltip content="Download the rows shown as CSV" relationship="description"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv}>CSV</Button></Tooltip>}
          {hosts.length > 0 && brief.button}
        </div>
        {brief.box}
        {missing.length > 0 && (
          <div className="box hmiss" id="hmissing">
            <div className="rank-h">Running in Proxmox but never sent a log line</div>
            <div className="hmiss-l">{missing.map((x) => <span key={x.name}><b>{x.name}</b> <span className="muted small">{x.what}</span></span>)}</div>
          </div>
        )}
        {!hosts.length ? <div className="empty-state"><ServerRegular /><b>No hosts yet</b><span className="muted">Point a host's syslog at Logwatch, or add it under pulled hosts in the config.</span></div>
          : <HostList hosts={shown} d={ser.d} d24={d24} m={m} open={open} toggle={toggle} />}
        {hosts.length > 0 && !shown.length && <div className="empty-state small">No host matches the filter. <Button size="small" appearance="subtle" onClick={() => query.set('')}>Clear filter</Button></div>}
      </section>
      {b.mods?.action1 && <Patches b={b} query={query} />}
      {b.mods?.wazuh && <Wazuh b={b} query={query} />}
    </TabPage>
  );
}
