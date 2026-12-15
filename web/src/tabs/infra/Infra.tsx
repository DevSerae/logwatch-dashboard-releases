import { Fragment, useMemo, useRef, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { Button, Input, Tab, TabList, Tooltip } from '@fluentui/react-components';
import { AddRegular, ArrowDownloadRegular, ChevronDownRegular, ChevronRightRegular, DeleteRegular, DeveloperBoardRegular, WarningRegular } from '@fluentui/react-icons';
import { ago, bytes, isoTs, plural } from '../../api';
import { TabPage } from '../../components/Page';
import { QueryBar } from '../../components/QueryBar';
import { useBrief } from '../../components/Brief';
import { Spark } from '../../components/Spark';
import { act } from '../../lib/act';
import { confirm } from '../../lib/confirm';
import { downloadCsv } from '../../lib/csv';
import { matches, type Row, type Tok } from '../../lib/query';
import { useQuery, type Query } from '../../lib/useQuery';
import { can, useStore } from '../../store';

type Node = { name: string; online: boolean; cpu: number; mem: number; maxmem: number; uptime: number; vm_up: number; vm_down: number; ct_up: number; ct_down: number; storage: { storage: string; used: number; max: number }[] };
type Guest = { name: string; vmid: number; type: string; node: string; running: boolean };
type BGuest = Guest & { last: number | null; size: number | null; count: number; covered: boolean; stale_h?: number; where?: string; src?: string; jobs?: string[] };
type Job = { id: string; enabled: boolean; schedule: string; storage: string; all: boolean; vmid: string; exclude: string; node: string | null; comment: string; next?: number };
type Disk = { node: string; dev: string; model: string; serial: string; type: string; size: number; health: string; wear: number | null; used: string };
type Pool = { node: string; name: string; health: string; size: number; alloc: number; frag: number | null; kind: string };
type Trend = { key: string; pct: number; days: number | null; pts: [number, number][] };
type Bw = { key: string; name: string; vmid?: number; type?: string; node?: string; in24: number; out24: number; in30?: number | null; out30?: number | null; rate_in: number; rate_out: number; pts?: number[] };
type Exp = { key: string; name: string; kind: string; expires: number | null; days: number | null; note: string };

/** A filter key a row doesn't have empties that list instead of being ignored (disks vs storage trend share one box). */
function rowPasses(r: Row, toks: Tok[]) {
  const keyed = toks.filter((t) => t.k);
  if (keyed.length && !keyed.some((t) => t.k in r.q)) return false;
  return matches(r, toks.filter((t) => !t.k || t.k in r.q));
}
const pct = (u: number, m: number) => (m ? Math.round((u / m) * 100) : 0);
const tone = (v: number, w: number, b: number) => (v > b ? 'crit' : v > w ? 'warn' : '');
const now = () => Date.now() / 1000;
const days = (s: number) => (s >= 86400 ? `${Math.floor(s / 86400)}d` : `${Math.floor(s / 3600)}h`);
const gb = (n: number) => n / 2 ** 30;

function Meter({ label, v, w, b, title }: { label?: string; v: number; w: number; b: number; title?: string }) {
  return (
    <span className="mtr" title={title}>
      {label && <span className="muted small">{label}</span>}
      <span className={`bar ${tone(v, w, b)}`}><div style={{ transform: `scaleX(${Math.min(100, Math.max(0, v)) / 100})` }} /></span>
      <span className={`num small ${tone(v, w, b) === 'crit' ? 'bad' : tone(v, w, b) ? 'warnc' : ''}`}>{v}%</span>
    </span>
  );
}

function Sec({ title, count, meta, actions, children, sref }: { title: string; count?: string; meta?: ReactNode; actions?: ReactNode; children: ReactNode; sref?: React.Ref<HTMLElement> }) {
  return (
    <section className="hsec" ref={sref}>
      <div className="sec-h"><h2>{title}{count && <span className="count">{count}</span>}</h2>{meta && <span className="muted">{meta}</span>}<span className="spacer" />{actions}</div>
      {children}
    </section>
  );
}

const csvBtn = (fn: () => void) => <Tooltip content="Download the rows shown as CSV" relationship="description"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={fn}>CSV</Button></Tooltip>;
const none = (q: Query) => <div className="empty-state small">Nothing matches the filter. <Button size="small" appearance="subtle" onClick={() => q.set('')}>Clear filter</Button></div>;

// ---------------- Proxmox ----------------
const nodeRow = (n: Node): Row => {
  const st = [...(n.storage ?? [])].sort((a, b) => b.used / (b.max || 1) - a.used / (a.max || 1))[0];
  return { q: { node: n.name, status: n.online ? 'up' : 'down', cpu: Math.round(n.cpu * 100), ram: pct(n.mem, n.maxmem), disk: st ? pct(st.used, st.max) : 0 }, text: n.name };
};

function Proxmox({ b, query }: { b: any; query: Query }) {
  const p = b.infra?.proxmox ?? {}, nodes: Node[] = p.nodes ?? [], guests: Guest[] = p.guests ?? [], failed: { node: string; id: string; status: string; ts: number }[] = p.backups_failed ?? [];
  const shown = useMemo(() => nodes.filter((n) => matches(nodeRow(n), query.toks)), [nodes, query.toks]);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const ref = useRef<HTMLElement>(null);
  const brief = useBrief(() => ({ k: 'section', title: 'Proxmox nodes', what: 'Proxmox nodes with CPU, RAM and fullest storage, guests per node and failed backups in the last 24 h', filter: query.q, from: ref }));
  const up = nodes.filter((n) => n.online).length, gr = guests.filter((g) => g.running).length;
  const csv = () => downloadCsv('logwatch-proxmox', ['node', 'status', 'cpu_pct', 'ram_pct', 'fullest_disk_pct', 'vms_up', 'cts_up', 'uptime_s'],
    shown.map((n) => { const q = nodeRow(n).q as Record<string, string | number>; return [n.name, q.status, q.cpu, q.ram, q.disk, n.vm_up, n.ct_up, n.uptime]; }));
  if (!nodes.length) return <div className="empty-state"><DeveloperBoardRegular /><b>No Proxmox data yet</b><span className="muted">The collector reads the cluster with a read-only API token (proxmox in the config).</span></div>;
  return (
    <Sec title="Nodes" count={`${shown.length}/${nodes.length}`} sref={ref}
      meta={`${up}/${nodes.length} up · ${gr}/${guests.length} guests running · ${failed.length ? plural(failed.length, 'failed backup') : 'backups OK'}`}
      actions={<>{csvBtn(csv)}{brief.button}</>}>
      {brief.box}
      {failed.length > 0 && <div className="msg-err">Failed backups in the last 24 h: {failed.map((f) => `${f.node}/${f.id}${f.status ? ` (${f.status})` : ''}`).join(', ')}</div>}
      <div className="hlist">
        <div className="inf-row i-node head"><span /><span>Node</span><span>CPU</span><span>RAM</span><span>Fullest disk</span><span>Guests</span><span className="r">Up</span><span /></div>
        {shown.map((n) => {
          const q = nodeRow(n).q, on = open.has(n.name), off = (n.vm_down ?? 0) + (n.ct_down ?? 0);
          const st = [...(n.storage ?? [])].sort((a, b) => b.used / (b.max || 1) - a.used / (a.max || 1))[0];
          const mine = guests.filter((g) => g.node === n.name).sort((a, b) => a.vmid - b.vmid);
          return (
            <Fragment key={n.name}>
              <button type="button" className={`inf-row i-node${on ? ' open' : ''}${n.online ? '' : ' down'}`} aria-expanded={on} data-ent="host" data-ev={n.name}
                onClick={() => setOpen((o) => { const x = new Set(o); if (x.has(n.name)) x.delete(n.name); else x.add(n.name); return x; })}>
                <span className={`dot ${n.online ? 'ok' : 'critical'}`} title={n.online ? 'online' : 'offline'} />
                <span className="hn"><b>{n.name}</b>{!n.online && <span className="pill bad">offline</span>}</span>
                {n.online ? <>
                  <Meter v={q.cpu as number} w={80} b={92} />
                  <Meter v={q.ram as number} w={80} b={92} title={`${bytes(n.mem)} of ${bytes(n.maxmem)}`} />
                  {st ? <Meter v={q.disk as number} w={85} b={92} title={`${st.storage}: ${bytes(st.used)} of ${bytes(st.max)}`} /> : <span className="muted">—</span>}
                </> : <><span className="muted">—</span><span className="muted">—</span><span className="muted">—</span></>}
                <span className="small">{n.vm_up} VM · {n.ct_up} CT{off > 0 && <span className="muted"> +{off} off</span>}</span>
                <span className="r small muted">{n.online && n.uptime ? days(n.uptime) : '—'}</span>
                <span className="r chev">{on ? <ChevronDownRegular /> : <ChevronRightRegular />}</span>
              </button>
              {on && <div className="hdet">
                {(n.storage ?? []).length > 0 && <><div className="hsub">Storage</div>
                  <div className="igauges">{n.storage.map((s) => <div key={s.storage}><Meter label={s.storage} v={pct(s.used, s.max)} w={85} b={92} /><span className="muted small">{bytes(s.used)} of {bytes(s.max)}</span></div>)}</div></>}
                <div className="hsub">Guests ({mine.length})</div>
                {mine.length ? <div className="iguests">{mine.map((g) => <span key={g.vmid}><span className={`dot ${g.running ? 'ok' : ''}`} /> <b>{g.name}</b> <span className="muted small">{g.type} {g.vmid}</span></span>)}</div>
                  : <span className="muted small">No guests on this node.</span>}
              </div>}
            </Fragment>
          );
        })}
        {!shown.length && none(query)}
      </div>
    </Sec>
  );
}

// ---------------- Backups ----------------
const isStale = (g: BGuest) => g.covered && (!g.last || g.last < now() - (g.stale_h || 48) * 3600);
const bkRow = (g: BGuest): Row => ({ q: { guest: g.name, node: g.node, covered: g.covered ? 'yes' : 'no', age: g.last ? Math.round((now() - g.last) / 3600) : -1, id: g.vmid, stale: isStale(g) ? 'yes' : 'no' }, text: `${g.name} ${g.vmid}` });

function Backups({ b, query }: { b: any; query: Query }) {
  const bk = b.infra?.backups ?? {}, jobs: Job[] = bk.jobs ?? [], gs: BGuest[] = bk.guests ?? [];
  const shown = useMemo(() => gs.filter((g) => matches(bkRow(g), query.toks)).sort((a, c) => Number(isStale(c)) - Number(isStale(a)) || (a.last ?? 0) - (c.last ?? 0)), [gs, query.toks]);
  const ref = useRef<HTMLElement>(null);
  const brief = useBrief(() => ({ k: 'section', title: 'Proxmox backups', what: 'Backup jobs, which guests no job covers, and the newest backup per guest (stale = older than its limit)', filter: query.q, from: ref }));
  const cov = gs.filter((g) => g.covered).length, any = gs.filter((g) => g.last).length, out = gs.filter((g) => !g.covered), stale = gs.filter(isStale).length;
  const csv = () => downloadCsv('logwatch-backups', ['guest', 'vmid', 'type', 'node', 'in_job', 'newest', 'where', 'size', 'copies', 'stale'],
    shown.map((g) => [g.name, g.vmid, g.type, g.node, g.covered ? 'yes' : 'no', g.last ? new Date(g.last * 1000).toISOString() : '', g.where ?? '', g.size ?? '', g.count, isStale(g) ? 'yes' : 'no']));
  if (!bk.at) return <div className="empty-state small">No backup data yet: it's read from Proxmox on the next collector run.</div>;
  return <>
    <Sec title="Backup jobs" count={String(jobs.length)} meta={`checked ${ago(bk.at)}`}>
      {!jobs.length ? <div className="empty-state small">No backup jobs. Proxmox → Datacenter → Backup → Add.</div> : (
        <div className="hlist">{jobs.map((j) => (
          <div key={j.id} className="inf-row i-job">
            <span className={`dot ${j.enabled ? 'ok' : ''}`} title={j.enabled ? 'enabled' : 'disabled'} />
            <span className="hn"><b>{j.id}</b><span className="muted small"> → {j.storage}{j.node ? ` · ${j.node}` : ''}</span>{!j.enabled && <span className="pill">disabled</span>}</span>
            <span className="small ell" title={j.vmid}>{j.all ? `all guests${j.exclude ? ` except ${j.exclude}` : ''}` : j.vmid}</span>
            <span className="small">{j.schedule}</span>
            <span className="r small muted">{j.next ? `next ${isoTs(j.next).slice(5)}` : ''}</span>
          </div>
        ))}</div>
      )}
      <div className="igauges cov"><div><Meter label={`${cov} of ${gs.length} guests in a backup job`} v={pct(cov, gs.length)} w={101} b={101} /><span className="muted small">{any} have any backup{stale ? ` · ${stale} stale` : ''}</span></div></div>
      {out.length > 0 && <div className="box hmiss"><div className="rank-h">Not in any job</div><div className="hmiss-l">{out.map((g) => <span key={g.vmid}><b>{g.name}</b> <span className="muted small">{g.type} {g.vmid} · {g.node}{g.running ? '' : ' · off'}</span></span>)}</div></div>}
    </Sec>
    <Sec title="Newest backup per guest" count={`${shown.length}/${gs.length}`} sref={ref} actions={<>{csvBtn(csv)}{brief.button}</>}>
      {brief.box}
      <div className="hlist">
        <div className="inf-row i-bk head"><span /><span>Guest</span><span>Node</span><span>Job</span><span>Newest</span><span className="r">Size</span><span className="r">Copies</span></div>
        {shown.map((g) => {
          const st = isStale(g);
          return (
            <div key={g.vmid} className="inf-row i-bk">
              <span className={`dot ${st ? 'critical' : !g.covered ? 'warning' : 'ok'}`} />
              <span className="hn"><b>{g.name}</b><span className="muted small"> {g.type} {g.vmid}</span></span>
              <span className="small">{g.node}</span>
              <span className="small">{g.covered ? (g.jobs?.join(', ') || 'yes') : <span className="muted">—</span>}</span>
              <span className={`small${st ? ' bad' : ''}`}>{g.last ? <>{isoTs(g.last)} <span className="muted">· {ago(g.last)}{g.where ? ` · ${g.where}` : ''}</span></> : 'never'}</span>
              <span className="r small num">{g.size ? bytes(g.size) : '—'}</span>
              <span className="r small num">{g.count || '—'}</span>
            </div>
          );
        })}
        {!shown.length && none(query)}
      </div>
    </Sec>
  </>;
}

// ---------------- Disks ----------------
const diskRow = (d: Disk): Row => ({ q: { node: d.node, disk: d.dev, model: d.model, health: /^(PASSED|OK)$/i.test(d.health) ? 'ok' : d.health.toLowerCase(), wear: d.wear == null ? -1 : 100 - d.wear, type: d.type }, text: `${d.node} ${d.dev} ${d.model} ${d.serial}` });
const trRow = (t: Trend): Row => ({ q: { storage: t.key, used: Math.round(t.pct), full: t.days == null ? -1 : Math.round(t.days) }, text: t.key });

function Disks({ b, query }: { b: any; query: Query }) {
  const dk = b.infra?.disks ?? {}, disks: Disk[] = dk.disks ?? [], pools: Pool[] = dk.pools ?? [], trend: Trend[] = dk.trend ?? [];
  const keyed = query.toks.some((t) => t.k);
  const sd = useMemo(() => disks.filter((d) => rowPasses(diskRow(d), query.toks)), [disks, query.toks]);
  const st = useMemo(() => trend.filter((t) => rowPasses(trRow(t), query.toks)), [trend, query.toks]);
  const csv = () => downloadCsv('logwatch-disks', ['node', 'dev', 'model', 'serial', 'type', 'size', 'health', 'wear_pct', 'used_by'],
    sd.map((d) => [d.node, d.dev, d.model, d.serial, d.type, d.size, d.health, d.wear == null ? '' : 100 - d.wear, d.used]));
  if (!dk.at) return <div className="empty-state small">No disk data yet: SMART and ZFS are read from Proxmox on the next collector run.</div>;
  return <>
    <Sec title="Disks" count={`${sd.length}/${disks.length}`} meta={`SMART · checked ${ago(dk.at)}`} actions={disks.length > 0 && csvBtn(csv)}>
      <div className="hlist">
        <div className="inf-row i-disk head"><span /><span>Disk</span><span>Model</span><span>Health</span><span>Wear</span><span className="r">Size</span></div>
        {sd.map((d) => {
          const ok = /^(PASSED|OK)$/i.test(d.health), unk = /unknown/i.test(d.health);
          return (
            <div key={`${d.node}${d.dev}`} className="inf-row i-disk">
              <span className={`dot ${ok ? 'ok' : unk ? '' : 'critical'}`} />
              <span className="hn"><b>{d.node}</b><span className="muted small"> {d.dev}</span>{d.used && <span className="tag">{d.used}</span>}</span>
              <span className="small ell" title={d.serial}>{d.model} <span className="muted">{d.type}</span></span>
              <span><span className={`pill ${ok ? 'ok' : unk ? '' : 'bad'}`}>{ok ? 'OK' : d.health || 'unknown'}</span></span>
              {d.wear == null ? <span className="muted">—</span> : <Meter v={100 - d.wear} w={50} b={89} title="Rated endurance used" />}
              <span className="r small num">{bytes(d.size)}</span>
            </div>
          );
        })}
        {!sd.length && (disks.length ? none(query) : <div className="empty-state small">No disks reported.</div>)}
      </div>
    </Sec>
    {pools.length > 0 && !keyed && (
      <Sec title="ZFS pools" count={String(pools.length)}>
        <div className="hlist">{pools.map((p) => (
          <div key={`${p.node}${p.name}`} className="inf-row i-pool">
            <span className={`dot ${p.health === 'ONLINE' ? 'ok' : 'critical'}`} />
            <span className="hn"><b>{p.node}/{p.name}</b></span>
            <span className={`small${p.health === 'ONLINE' ? '' : ' bad'}`}>{p.health}</span>
            <span className="small muted">{p.frag != null ? `${p.frag}% frag` : ''}</span>
            <Meter v={pct(p.alloc, p.size)} w={80} b={90} title={`${bytes(p.alloc)} of ${bytes(p.size)}`} />
          </div>
        ))}</div>
      </Sec>
    )}
    {trend.length > 0 && (
      <Sec title="Storage trend" count={`${st.length}/${trend.length}`} meta="last 7 days">
        <div className="hlist">
          <div className="inf-row i-trend head"><span>Storage</span><span>7 days</span><span className="r">Now</span><span className="r">Full in</span></div>
          {st.map((t) => (
            <div key={t.key} className="inf-row i-trend">
              <span className="hn"><b>{t.key}</b></span>
              <span className="hs"><Spark values={t.pts.map((x) => x[1])} /></span>
              <span className={`r num small ${t.pct > 92 ? 'bad' : t.pct > 85 ? 'warnc' : ''}`}>{Math.round(t.pct)}%</span>
              <span className={`r small ${t.days != null && t.days < 14 ? 'bad' : t.days != null && t.days < 45 ? 'warnc' : 'muted'}`}>{t.days != null ? `~${Math.round(t.days)} d` : t.pts.length >= 24 ? 'steady' : '—'}</span>
            </div>
          ))}
          {!st.length && none(query)}
        </div>
        <div className="small muted wnote">Full in = straight line through the last 7 days of hourly samples. — = still collecting.</div>
      </Sec>
    )}
  </>;
}

// ---------------- Bandwidth ----------------
const bwRow = (g: Bw): Row => ({ q: { guest: g.name, vmid: g.vmid ?? '', node: g.node ?? '', type: (g.type ?? '').toLowerCase(), gb24: Math.round(gb(g.in24 + g.out24)) }, text: `${g.name} ${g.vmid ?? ''}` });
const rate = (n: number) => `${bytes(n)}/s`;

function Bandwidth({ b, query }: { b: any; query: Query }) {
  const bw = b.infra?.bandwidth ?? {}, nodes: Bw[] = bw.nodes ?? [], gs: Bw[] = bw.guests ?? [], lim: number = bw.limit || 0;
  const shown = useMemo(() => gs.filter((g) => matches(bwRow(g), query.toks)), [gs, query.toks]);
  const csv = () => downloadCsv('logwatch-bandwidth', ['guest', 'vmid', 'type', 'node', 'in_24h', 'out_24h', 'in_30d', 'out_30d', 'rate_in', 'rate_out'],
    shown.map((g) => [g.name, g.vmid ?? '', g.type ?? '', g.node ?? '', g.in24, g.out24, g.in30 ?? '', g.out30 ?? '', g.rate_in, g.rate_out]));
  if (!bw.at) return <div className="empty-state small">No bandwidth data yet: it's read from the Proxmox RRD graphs on the next collector run.</div>;
  return <>
    <div className="bwnodes">{nodes.map((n) => (
      <div key={n.key} className="box bwn">
        <div className="bwn-h"><b>{n.name}</b><span className="muted small">↓ {rate(n.rate_in)} · ↑ {rate(n.rate_out)}</span></div>
        {n.pts?.length ? <Spark values={n.pts} /> : null}
        <div className="small muted">24 h: ↓ {bytes(n.in24)} · ↑ {bytes(n.out24)}{n.in30 != null && <> · 30 d: {bytes((n.in30 ?? 0) + (n.out30 ?? 0))}</>}</div>
      </div>
    ))}</div>
    <Sec title="Guests" count={`${shown.length}/${gs.length}`} meta={`checked ${ago(bw.at)}${lim ? ` · warn at ${lim} GiB/day` : ''}`} actions={gs.length > 0 && csvBtn(csv)}>
      <div className="hlist">
        <div className="inf-row i-bw head"><span>Guest</span><span>24 h</span><span className="r">In 24 h</span><span className="r">Out 24 h</span><span className="r">30 d</span><span className="r">Now</span></div>
        {shown.map((g) => {
          const heavy = lim && gb(g.in24 + g.out24) >= lim;
          return (
            <div key={g.key} className="inf-row i-bw">
              <span className="hn"><b className={heavy ? 'warnc' : ''}>{g.name}</b><span className="muted small"> {g.type} {g.vmid} · {g.node}</span>{heavy ? <span className="pill warn">heavy</span> : null}</span>
              <span className="hs">{g.pts?.length ? <Spark values={g.pts} /> : <span className="muted small">—</span>}</span>
              <span className="r small num">{bytes(g.in24)}</span>
              <span className="r small num">{bytes(g.out24)}</span>
              <span className="r small num muted">{g.in30 != null ? bytes((g.in30 ?? 0) + (g.out30 ?? 0)) : '—'}</span>
              <span className="r small num">{rate(g.rate_in + g.rate_out)}</span>
            </div>
          );
        })}
        {!shown.length && (gs.length ? none(query) : <div className="empty-state small">No running guests.</div>)}
      </div>
      <div className="small muted wnote">From each node's and guest's Proxmox RRD network counters (5-minute averages). The 30-day totals refresh once a day.{lim ? ' Guests over the daily limit raise a warning item.' : ' Set proxmox.bandwidth_warn_gib_day to get a warning when a guest moves more than that in a day.'}</div>
    </Sec>
  </>;
}

// ---------------- Network (UniFi WAN) ----------------
function Network({ b }: { b: any }) {
  const w = b.infra?.wan;
  if (!w) return <div className="empty-state small">No UniFi data yet: it's read from the gateway on the next collector run.</div>;
  const top: { sig: string; n: number }[] = w.ips_top ?? [], tmax = Math.max(1, ...top.map((x) => x.n));
  const st = w.speedtest ?? {};
  return <>
    <div className={`hero t-${w.up ? 'ok' : 'bad'}`}>
      <span className="hero-ico">{w.up ? <DeveloperBoardRegular /> : <WarningRegular />}</span>
      <div className="hero-main">
        <b>{w.up ? 'Internet is up' : 'Internet is DOWN'}</b>
        <span className="muted">{[w.isp, w.wan_ip, w.at && `checked ${ago(w.at)}`].filter(Boolean).join(' · ')}</span>
      </div>
      <div className="hero-stats">
        <div><span>Latency</span><b>{w.latency ?? '—'}<small> ms</small></b></div>
        <div><span>Available</span><b className={w.availability != null && w.availability < 99 ? 'warnc' : ''}>{w.availability ?? '—'}<small>%</small></b></div>
        <div><span>Clients</span><b>{w.clients ?? '—'}</b></div>
        <div><span>IPS hits 24 h</span><b className={w.ips_24h ? 'warnc' : ''}>{w.ips_24h ?? 0}</b></div>
      </div>
    </div>
    <div className="netgrid">
      <div className="box">
        <div className="rank-h">Gateway</div>
        <div className="igauges">
          <div><Meter label="CPU" v={Number(w.gw_cpu) || 0} w={80} b={92} /></div>
          <div><Meter label="RAM" v={Number(w.gw_mem) || 0} w={80} b={92} /></div>
        </div>
        <dl className="ikv">
          {w.gw_version && <><dt>Version</dt><dd>{w.gw_version}</dd></>}
          {w.gw_uptime ? <><dt>Uptime</dt><dd>{days(w.gw_uptime)}</dd></> : null}
          <dt>WAN drops</dt><dd className={w.drops ? 'warnc' : ''}>{w.drops ?? 0}</dd>
        </dl>
      </div>
      <div className="box">
        <div className="rank-h">Speed test</div>
        {st.down != null ? <dl className="ikv">
          <dt>Download</dt><dd>{Math.round(st.down)} Mbps</dd><dt>Upload</dt><dd>{Math.round(st.up)} Mbps</dd><dt>Ping</dt><dd>{st.ping} ms</dd>
          {st.at && <><dt>Run</dt><dd>{ago(st.at)}</dd></>}
        </dl> : <span className="muted small">The gateway hasn't run a speed test yet.</span>}
      </div>
      <div className="box">
        <div className="rank-h">Top IPS signatures (24 h)</div>
        {top.length ? <div className="ibars">{top.map((x) => <div key={x.sig}><span className="ell small" title={x.sig}>{x.sig}</span><span className="bar"><div style={{ transform: `scaleX(${x.n / tmax})` }} /></span><b className="num small">{x.n}</b></div>)}</div>
          : <span className="muted small">No IPS hits in the last 24 h.</span>}
      </div>
    </div>
  </>;
}

// ---------------- Expiries ----------------
const expRow = (e: Exp): Row => ({ q: { kind: e.kind, days: e.days == null ? -1 : Math.floor(e.days), name: e.name }, text: `${e.name} ${e.note}` });

function Expiries({ b, query }: { b: any; query: Query }) {
  const list: Exp[] = b.expiries ?? [], manual = new Set<string>(b.manual_names ?? []), tls: { host: string; port: number; sni: string; id: number }[] = b.tls_targets ?? [];
  const admin = can.act();
  const shown = useMemo(() => list.filter((e) => matches(expRow(e), query.toks)), [list, query.toks]);
  const [f, setF] = useState({ name: '', expires: '', note: '' });
  const [t, setT] = useState({ host: '', port: '', sni: '' });
  const ref = useRef<HTMLElement>(null);
  const brief = useBrief(() => ({ k: 'section', title: 'Expiries', what: 'TLS certificates, domains and manually tracked dates with days left', filter: query.q, from: ref }));
  const rm = async (e: Exp) => { if (await confirm({ title: `Stop tracking ${e.name}?`, ok: 'Remove', danger: true })) await act('/expiry', { action: 'remove', name: e.name }); };
  const add = async () => { if (await act('/expiry', { action: 'add', ...f })) setF({ name: '', expires: '', note: '' }); };
  const addT = async () => { if (await act('/target', { action: 'add', kind: 'tls', ...t })) setT({ host: '', port: '', sni: '' }); };
  const rmT = async (x: { host: string; port: number; id: number }) => {
    if (await confirm({ title: `Stop checking ${x.host}:${x.port}?`, body: 'Its expiry card goes away after the next collector run.', ok: 'Remove', danger: true })) await act('/target', { action: 'remove', kind: 'tls', id: x.id });
  };
  return <>
    <Sec title="Expiries" count={`${shown.length}/${list.length}`} sref={ref} actions={list.length > 0 && brief.button}>
      {brief.box}
      <div className="hlist">
        {shown.map((e) => {
          const cls = e.days == null || e.days < 7 ? 'bad' : e.days < 30 ? 'warnc' : 'ok';
          return (
            <div key={e.key} className="inf-row i-exp">
              <span className={`dot ${cls === 'bad' ? 'critical' : cls === 'warnc' ? 'warning' : 'ok'}`} />
              <span className="hn"><b>{e.name}</b><span className="tag">{e.kind}</span>{e.note && <span className="muted small"> {e.note}</span>}</span>
              <span className="small muted">{e.expires ? new Date(e.expires * 1000).toLocaleDateString() : ''}</span>
              <span className={`r num ${cls}`}><b>{e.days == null ? '?' : e.days < 0 ? 'expired' : `${Math.floor(e.days)} d`}</b></span>
              <span className="r">{admin && e.kind === 'manual' && manual.has(e.name) && <Button size="small" appearance="subtle" icon={<DeleteRegular />} aria-label={`Remove ${e.name}`} onClick={() => rm(e)} />}</span>
            </div>
          );
        })}
        {!shown.length && (list.length ? none(query) : <div className="empty-state small">Nothing tracked yet.</div>)}
      </div>
    </Sec>
    {admin && <div className="netgrid two">
      <div className="box">
        <div className="rank-h">Track another expiry date</div>
        <div className="iform">
          <Input size="small" placeholder="Name, e.g. Domain renewal" value={f.name} onChange={(_, d) => setF({ ...f, name: d.value })} />
          <Input size="small" type="date" value={f.expires} onChange={(_, d) => setF({ ...f, expires: d.value })} />
          <Input size="small" placeholder="Note (optional)" value={f.note} onChange={(_, d) => setF({ ...f, note: d.value })} />
          <Button size="small" appearance="primary" icon={<AddRegular />} disabled={!f.name.trim() || !f.expires} onClick={add}>Add</Button>
        </div>
      </div>
      <div className="box">
        <div className="rank-h">Certificate checks</div>
        {tls.length ? <div className="i-chk">{tls.map((x) => (
          <div key={x.id}><span className="grow"><b>{x.host}</b><span className="muted small">:{x.port}{x.sni !== x.host ? ` · SNI ${x.sni}` : ''}</span></span>
            <Button size="small" appearance="subtle" icon={<DeleteRegular />} aria-label={`Remove ${x.host}`} onClick={() => rmT(x)} /></div>
        ))}</div> : <span className="muted small">No certificate checks yet.</span>}
        <div className="iform">
          <Input size="small" placeholder="host or IP" value={t.host} onChange={(_, d) => setT({ ...t, host: d.value })} />
          <Input size="small" placeholder="443" value={t.port} style={{ width: 72 }} onChange={(_, d) => setT({ ...t, port: d.value.replace(/\D/g, '') })} />
          <Input size="small" placeholder="SNI (optional)" value={t.sni} onChange={(_, d) => setT({ ...t, sni: d.value })} />
          <Button size="small" icon={<AddRegular />} disabled={!t.host.trim()} onClick={addT}>Add</Button>
        </div>
      </div>
    </div>}
  </>;
}

// ---------------- tab ----------------
const PH: Record<string, string> = {
  proxmox: 'Filter: status:down cpu:>80 disk:>85 pve-1', backups: 'Filter: covered:no stale:yes age:>48 node:pve-2',
  disks: 'Filter: health:ok wear:>50 node:pve-1 used:>85', bandwidth: 'Filter: gb24:>50 type:ct node:pve-1', expiries: 'Filter: days:<30 kind:tls',
};

function Hero({ b, go }: { b: any; go: (k: string) => void }) {
  const p = b.infra?.proxmox ?? {}, nodes: Node[] = p.nodes ?? [], gs: Guest[] = p.guests ?? [];
  const down = nodes.filter((n) => !n.online).length, failed = (p.backups_failed ?? []).length;
  const stale = (b.infra?.backups?.guests ?? []).filter(isStale).length;
  const exp: Exp[] = b.expiries ?? [], soon = exp.filter((e) => e.days == null || e.days < 30).length, bad = exp.filter((e) => e.days == null || e.days < 7).length;
  const sick = (b.infra?.disks?.disks ?? []).filter((d: Disk) => !/^(PASSED|OK|UNKNOWN)$/i.test(d.health)).length + (b.infra?.disks?.pools ?? []).filter((x: Pool) => x.health !== 'ONLINE').length;
  const wan = b.infra?.wan, m = b.mods ?? {};
  const t = down || failed || bad || sick || (wan && !wan.up) ? 'bad' : stale || soon ? 'warn' : nodes.length || exp.length ? 'ok' : 'none';
  const head = down ? `${plural(down, 'node')} offline` : wan && !wan.up ? 'Internet is down' : failed ? plural(failed, 'failed backup') : sick ? `${plural(sick, 'disk or pool', 'disks or pools')} unhealthy`
    : bad ? `${plural(bad, 'certificate or date')} expiring this week` : stale || soon ? 'Needs a look soon' : 'Infrastructure is healthy';
  const stat = (l: string, v: ReactNode, sub: string, cls = '') => <button type="button" onClick={() => go(sub)}><span>{l}</span><b className={cls}>{v}</b></button>;
  return (
    <div className={`hero t-${t}`}>
      <span className="hero-ico">{t === 'bad' || t === 'warn' ? <WarningRegular /> : <DeveloperBoardRegular />}</span>
      <div className="hero-main">
        <b>{head}</b>
        <span className="muted">{[m.proxmox && nodes.length && `${nodes.length - down}/${nodes.length} nodes up · ${gs.filter((g) => g.running).length} guests running`,
          wan && `${wan.isp || 'WAN'} ${wan.up ? 'up' : 'down'}`].filter(Boolean).join(' · ') || 'Proxmox, backups, disks, network and expiry dates.'}</span>
      </div>
      <div className="hero-stats">
        {m.proxmox && stat('Nodes', `${nodes.length - down}/${nodes.length}`, 'proxmox', down ? 'bad' : '')}
        {m.proxmox && stat('Backups', failed ? `${failed} failed` : stale ? `${stale} stale` : 'OK', 'backups', failed ? 'bad' : stale ? 'warnc' : 'good')}
        {m.proxmox && stat('Disks', sick ? `${sick} bad` : 'OK', 'disks', sick ? 'bad' : 'good')}
        {m.expiry && stat('Expiring', soon, 'expiries', bad ? 'bad' : soon ? 'warnc' : '')}
      </div>
    </div>
  );
}

function SubView({ b, sub }: { b: any; sub: string }) {
  const query = useQuery(`infra-${sub}`);
  const rows = useMemo<Row[]>(() => {
    const i = b.infra ?? {};
    switch (sub) {
      case 'proxmox': return (i.proxmox?.nodes ?? []).map(nodeRow);
      case 'backups': return (i.backups?.guests ?? []).map(bkRow);
      case 'disks': return [...(i.disks?.disks ?? []).map(diskRow), ...(i.disks?.trend ?? []).map(trRow)];
      case 'bandwidth': return (i.bandwidth?.guests ?? []).map(bwRow);
      case 'expiries': return (b.expiries ?? []).map(expRow);
      default: return [];
    }
  }, [b, sub]);
  return <>
    {PH[sub] && (rows.length > 0 || query.q) && <div className="qrow"><QueryBar query={query} rows={rows} shown={query.toks.length ? rows.filter((r) => rowPasses(r, query.toks)).length : rows.length} placeholder={PH[sub]} /></div>}
    {sub === 'proxmox' && <Proxmox b={b} query={query} />}
    {sub === 'backups' && <Backups b={b} query={query} />}
    {sub === 'disks' && <Disks b={b} query={query} />}
    {sub === 'bandwidth' && <Bandwidth b={b} query={query} />}
    {sub === 'network' && <Network b={b} />}
    {sub === 'expiries' && <Expiries b={b} query={query} />}
  </>;
}

export function InfraTab() {
  const b = useStore((s) => s.board)!;
  const m = b.mods ?? {};
  const subs = ([['proxmox', 'Proxmox', m.proxmox], ['backups', 'Backups', m.proxmox], ['disks', 'Disks', m.proxmox], ['bandwidth', 'Bandwidth', m.proxmox && b.bw_on],
    ['network', 'Network', m.unifi], ['expiries', 'Expiries', m.expiry]] as [string, string, boolean][]).filter((x) => x[2]);
  const [sp, setSp] = useSearchParams();
  const sub = subs.some(([k]) => k === sp.get('sub')) ? sp.get('sub')! : subs[0]?.[0] ?? 'proxmox';
  const go = (k: string) => setSp((p) => { const n = new URLSearchParams(p); if (k === subs[0]?.[0]) n.delete('sub'); else n.set('sub', k); return n; }, { replace: true });
  return (
    <TabPage tab="infra">
      <Hero b={b} go={go} />
      <TabList className="subtabs" selectedValue={sub} onTabSelect={(_, d) => go(String(d.value))}>
        {subs.map(([k, t]) => <Tab key={k} value={k}>{t}</Tab>)}
      </TabList>
      {!subs.length ? <div className="empty-state"><DeveloperBoardRegular /><b>Nothing to show</b><span className="muted">Turn on Proxmox, UniFi or expiry checks under Features.</span></div>
        : <SubView key={sub} b={b} sub={sub} />}
    </TabPage>
  );
}
