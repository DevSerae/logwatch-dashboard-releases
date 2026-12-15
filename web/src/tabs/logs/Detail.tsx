import { useEffect, useState, type ReactNode } from 'react';
import { Spinner } from '@fluentui/react-components';
import { fmt } from '../../lib/series';
import { b64url, type LogLine } from '../../lib/logsql';

// Expanded log line: parsed details, usernames, its SSH connection and what its source IP did (±24 h), from /api/logdetail.
type User = { user: string; outcome?: 'ok' | 'fail' | 'seen'; how?: string | string[]; ok?: number; fail?: number; seen?: number; hosts?: string[]; first?: number; last?: number };
type Fact = { k: string; f?: string; v: unknown; h?: string };
type D = {
  facts?: Fact[]; users?: User[];
  session?: { host?: string; pid?: string; ip?: string; lines: number; start?: string; end?: string; users?: User[]; events?: string[] };
  ip?: {
    ip: string; name?: string; cn?: string; asn?: string; lines?: number; first?: string; last?: string; error?: string; capped?: boolean; users?: User[];
    seen?: { type?: string; app?: string; host?: string; n: number }[]; web?: { target?: string; status?: string; action?: string; n: number }[];
    paths?: { method?: string; path?: string; n: number }[]; conns?: { node?: string; proto?: string; action?: string; n: number; ports: number }[];
    dports?: { port: string | number; name?: string; n: number }[];
  };
};

const when = (v?: string) => { const d = new Date(v ?? ''); return v && !Number.isNaN(+d) ? d.toLocaleString() : v || '—'; };
const OUT: Record<string, [string, string]> = { ok: ['ok', 'succeeded'], fail: ['bad', 'failed'], seen: ['', 'named'] };

function Users({ us }: { us?: User[] }) {
  if (!us?.length) return <div className="lg-dn">No usernames.</div>;
  return (
    <div className="lg-du">{us.map((u, i) => {
      if (u.outcome) {
        const o = OUT[u.outcome] ?? OUT.seen;
        return <span key={i} className={`lg-dc ${o[0]}`} title={String(u.how ?? '')}>{u.user} <i>{o[1]}</i>{u.how && <small> {String(u.how)}</small>}</span>;
      }
      const c = u.fail ? 'bad' : u.ok ? 'ok' : '', n = [u.ok ? `${u.ok} ok` : '', u.fail ? `${u.fail} failed` : '', u.seen ? `${u.seen} named` : ''].filter(Boolean).join(' · ');
      const tip = [(Array.isArray(u.how) ? u.how : []).join('\n'), u.hosts?.length ? `On: ${u.hosts.join(', ')}` : '',
        u.first ? `${new Date(u.first * 1000).toLocaleString()} → ${new Date((u.last ?? u.first) * 1000).toLocaleString()}` : ''].filter(Boolean).join('\n');
      return <span key={i} className={`lg-dc ${c}`} title={tip}>{u.user} <i>{n}</i>{u.hosts?.length ? <small> on {u.hosts.slice(0, 3).join(', ')}{u.hosts.length > 3 ? '…' : ''}</small> : null}</span>;
    })}</div>
  );
}

function Chips<T>({ title, rows, render }: { title: string; rows?: T[]; render: (r: T) => ReactNode }) {
  if (!rows?.length) return null;
  return <><div className="lg-dh">{title}</div><div className="lg-du">{rows.map((r, i) => <span key={i} className="lg-dc">{render(r)}</span>)}</div></>;
}

export function Detail({ x, add }: { x: LogLine; add: (f: string, v: string) => void }) {
  const [d, setD] = useState<D | null>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    let live = true;
    fetch('/api/logdetail', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `lw=${b64url(JSON.stringify(x))}` })
      .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then((j) => { if (live) setD(j); }, (e) => { if (live) setErr(String(e.message ?? e)); });
    return () => { live = false; };
  }, [x]);
  if (err) return <div className="lg-dn">Couldn't load details: {err}</div>;
  if (!d) return <div className="lg-dn"><Spinner size="extra-tiny" /> Loading details…</div>;
  const val = (f: string | undefined, v: unknown, tip?: string) => f
    ? <button type="button" className="lg-dv" title={`${tip ? `${tip} · ` : ''}click to filter`} onClick={() => add(f, String(v))}>{String(v)}</button>
    : <span title={tip}>{String(v)}</span>;
  const se = d.session, ip = d.ip;
  return (
    <div className="lg-det">
      <div className="lg-ds"><b>Details</b>
        <div className="lg-dg">{(d.facts ?? []).map((f, i) => <span key={i} className="r"><span className="k">{f.k}</span><span>{val(f.f, f.v, f.h)}</span></span>)}</div>
      </div>
      <div className="lg-ds"><b>Usernames in this line</b><Users us={d.users} /></div>
      {se && <div className="lg-ds"><b>This SSH connection</b>
        <div className="lg-dg">
          <span className="r"><span className="k">Host / process</span><span>{se.host || '?'} pid {se.pid || '?'}</span></span>
          <span className="r"><span className="k">From</span><span>{se.ip || '—'}</span></span>
          <span className="r"><span className="k">Lines</span><span>{se.lines} · {when(se.start)} → {when(se.end)}</span></span>
        </div>
        <Users us={se.users} />
        <details><summary>Show the connection's lines</summary><pre className="lg-dp">{(se.events ?? []).join('\n')}</pre></details>
      </div>}
      {ip && <div className="lg-ds"><b>Source IP <span className="mono">{ip.ip}</span>{ip.name && <small> {ip.name}</small>}</b>
        <div className="lg-dg">
          <span className="r"><span className="k">Country / network</span><span>{ip.cn || '?'} · {ip.asn || '?'}</span></span>
          <span className="r"><span className="k">Lines ±24 h</span><span>{ip.lines != null ? fmt(ip.lines) : '—'}{ip.first ? ` · first ${when(ip.first)} · last ${when(ip.last)}` : ''}</span></span>
        </div>
        {ip.error && <div className="lg-dn">Lookup failed: {ip.error}</div>}
        <div className="lg-dh">Usernames used from this IP (±24 h)</div>
        {ip.capped && <div className="lg-dn">Busy IP: only the newest 3000 login-related lines were checked.</div>}
        <Users us={ip.users} />
        <Chips title="Seen in" rows={ip.seen} render={(r) => <>{[r.type, r.app].filter(Boolean).join(' · ') || '?'} <i>on {r.host || '?'}</i> <small>{fmt(r.n)}</small></>} />
        <Chips title="Web requests" rows={ip.web} render={(r) => <>{r.target || '?'} <i>{r.status || ''}{r.action ? ` ${r.action}` : ''}</i> <small>{fmt(r.n)}</small></>} />
        <Chips title="Top paths" rows={ip.paths} render={(r) => <>{r.method || ''} {String(r.path || '').slice(0, 80)} <small>{fmt(r.n)}</small></>} />
        <Chips title="Connections" rows={ip.conns} render={(r) => <>{r.node || '?'} {r.proto || ''} <i>{r.action || ''}</i> <small>{fmt(r.n)} to {fmt(r.ports)} port{r.ports === 1 ? '' : 's'}</small></>} />
        <Chips title="Top ports" rows={ip.dports} render={(r) => <>{r.port}{r.name ? ` ${r.name}` : ''} <small>{fmt(r.n)}</small></>} />
        <div className="lg-du"><button type="button" className="lg-dv" onClick={() => add('', ip.ip)}>Show every line with this IP</button></div>
      </div>}
    </div>
  );
}
