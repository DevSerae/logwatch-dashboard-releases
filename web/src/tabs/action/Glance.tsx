import { Link } from 'react-router';
import { ago, plural } from '../../api';
import { useStore } from '../../store';

type A1 = { name: string; missing: number; reboot: boolean; critical: number; important: number; security: number; online: boolean };
type Wz = { id: string; status: string; critical: number; high: number; alerts_hi: number };

const short = (n: string) => n.split('.')[0];
const pct = (a: number, b: number) => `${Math.round((a / Math.max(b, 1)) * 100)}%`;

/** Right-hand column: this week, what expires soon, patch and Wazuh state at a glance. */
export function Glance() {
  const b = useStore((s) => s.board)!;
  const soon = ((b.expiries ?? []) as { name: string; days: number | null }[]).filter((e) => e.days != null && e.days < 60).sort((x, y) => x.days! - y.days!);
  const eps: A1[] = b.infra?.action1?.endpoints ?? [];
  const pend = eps.filter((e) => e.critical || e.important || e.security)
    .sort((x, y) => (y.critical - x.critical) || (y.important - x.important) || (y.security - x.security));
  const missing = eps.filter((e) => e.missing).length, reboot = eps.filter((e) => e.reboot).length;
  const agents: Wz[] = (b.infra?.wazuh?.agents ?? []).filter((a: Wz) => a.id !== '000');
  const active = agents.filter((a) => a.status === 'active').length;
  const wsum = (k: keyof Wz) => agents.reduce((n, a) => n + (Number(a[k]) || 0), 0);
  return (
    <aside className="glance">
      <div className="gsec">
        <div className="gh"><h3>This week</h3><span className="muted">{plural(b.week_total ?? 0, 'event')} · <Link to="/events">all</Link></span></div>
        <div className="box glist">
          {(b.week ?? []).slice(0, 6).map((e: { source: string; severity: string; title: string; n: number; last: number }, i: number) => (
            <div key={i} className="gl"><span className={`dot ${e.severity}`} /><span className="gt" title={e.title}>{e.title}<span className="muted"> · {ago(e.last)}</span></span><b className="num">{e.n}×</b></div>
          ))}
          {!(b.week ?? []).length && <div className="gl muted">Nothing logged yet.</div>}
        </div>
      </div>
      {b.mods?.expiry && <div className="gsec">
        <div className="gh"><h3>Coming up</h3><span className="muted">next 60 days · <Link to="/infra">all</Link></span></div>
        <div className="box glist">
          {soon.map((c, i) => <div key={i} className="gl"><span className={`dot ${c.days! < 7 ? 'critical' : c.days! < 30 ? 'warning' : 'ok'}`} /><span className="gt" title={c.name}>{c.name}</span><b className="num">{Math.floor(c.days!)} d</b></div>)}
          {!soon.length && <div className="gl muted">Nothing expires in the next 60 days.</div>}
        </div>
      </div>}
      {eps.length > 0 && <div className="gsec">
        <div className="gh"><h3>Patches</h3><span className="muted">Action1 · <Link to="/hosts">all</Link></span></div>
        <div className="box gbox">
          <div className="ml"><span><b>{eps.length - missing}</b> of {eps.length} fully patched</span><span><b>{reboot}</b> need a reboot</span></div>
          <div className={`meter${missing ? ' warn' : ''}`}><i style={{ width: pct(eps.length - missing, eps.length) }} /></div>
          {pend.length ? <>
            <div className="psub">{plural(pend.length, 'host')} with security updates pending</div>
            <div className="gplist">{pend.map((e) => (
              <Link key={e.name} to={`/hosts?host=${encodeURIComponent(short(e.name))}`} className="gpl" title={`${e.name} · ${e.missing} updates missing${e.online ? '' : ' · offline'}${e.reboot ? ' · reboot pending' : ''}`}>
                <span className={`pn${e.online ? '' : ' off'}`}>{short(e.name)}</span>
                {e.critical > 0 && <span className="pc critical">{e.critical} critical</span>}
                {e.important > 0 && <span className="pc important">{e.important} important</span>}
                {e.security > 0 && <span className="pc security">{e.security} security</span>}
              </Link>))}</div>
          </> : <div className="psub good">No critical, important or security updates pending.</div>}
        </div>
      </div>}
      {agents.length > 0 && <div className="gsec">
        <div className="gh"><h3>Wazuh</h3><span className="muted"><Link to="/hosts">all</Link></span></div>
        <div className="box gbox">
          <div className="ml"><span><b>{active}</b> of {agents.length} agents active</span><span><b>{wsum('alerts_hi')}</b> high alerts 24h</span></div>
          <div className={`meter${active < agents.length ? ' warn' : ''}`}><i style={{ width: pct(active, agents.length) }} /></div>
          <div className="ml"><span><b className={wsum('critical') ? 'bad' : ''}>{wsum('critical')}</b> critical CVEs</span><span><b className={wsum('high') ? 'warnc' : ''}>{wsum('high')}</b> high</span></div>
        </div>
      </div>}
    </aside>
  );
}
