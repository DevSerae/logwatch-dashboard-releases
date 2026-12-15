import { useEffect, useMemo, useRef, useState } from 'react';
import { Button, Spinner, Tooltip } from '@fluentui/react-components';
import { ArrowDownloadRegular } from '@fluentui/react-icons';
import { ago, api } from '../../api';
import { useBrief } from '../../components/Brief';
import { QueryBar } from '../../components/QueryBar';
import { act } from '../../lib/act';
import { confirm } from '../../lib/confirm';
import { downloadCsv } from '../../lib/csv';
import { cname } from '../../lib/series';
import { useQuery } from '../../lib/useQuery';
import { can, useStore } from '../../store';

type Off = { ip: string; cn: string; as: string; n: number; bans: number; days: number; first: number; last: number; what: string };
type Data = { at: number; rows: Off[]; total: number; as: [string, number][] };
let cache: { at: number; d: Data } | null = null;
type SortK = 'days' | 'n' | 'bans' | 'last';

/** IPs that came back on 2+ days in the last 30 (the server caches 10 min). */
export function Offenders() {
  const b = useStore((s) => s.board)!;
  const admin = can.act() && ((b.csctl_hosts ?? []).length > 0 || b.mods?.waf);
  const [d, setD] = useState<Data | null>(cache?.d ?? null);
  const [err, setErr] = useState('');
  const [sort, setSort] = useState<SortK>('days');
  const query = useQuery('offenders');
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (cache && Date.now() - cache.at < 300e3) return;
    api.get<Data>('/api/offenders').then((x) => { cache = { at: Date.now(), d: x }; setD(x); }, (e) => setErr(String(e.message || e)));
  }, []);
  const row = (x: Off) => ({ q: { ip: x.ip, cn: x.cn, as: x.as, days: x.days, hits: x.n, what: x.what }, text: `${x.ip} ${x.as} ${x.what}` });
  const shown = useMemo(() => (d ? query.filter(d.rows, row).slice().sort((a, c) => (c[sort] as number) - (a[sort] as number)) : []), [d, query, sort]);
  const brief = useBrief(() => ({ k: 'section', title: 'Repeat offenders', what: 'IPs that came back on 2 or more days in the last 30 days (CrowdSec bans + WAF blocks)', filter: query.q, from: ref }));
  const ban = async (x: Off) => { if (await confirm({ title: `Ban ${x.ip} for 7 days?`, body: 'Everywhere: edge nodes, Cloudflare and the port proxies.', ok: 'Ban 7 days', danger: true })) await act('/ban', { ip: x.ip, host: 'all', duration: '168h' }); };
  if (err) return <div className="msg-err">Failed to load: {err}</div>;
  if (!d) return <div className="empty-state"><Spinner size="small" /></div>;
  const H = ({ k, t }: { k: SortK; t: string }) => <button type="button" className={`r sortb${sort === k ? ' on' : ''}`} onClick={() => setSort(k)}>{t}</button>;
  return (
    <>
      <div className="qrow"><QueryBar query={query} rows={d.rows.map(row)} shown={shown.length} placeholder="Filter: cn:nl days:>5 what:probing" /></div>
      <div className="sec-h">
        <h2>Repeat offenders <span className="count">{d.total}</span></h2>
        <span className="muted">back on 2+ days in the last 30{d.as.length ? ` · top network ${d.as[0][0]} (${d.as[0][1]})` : ''}</span><span className="spacer" />
        <Tooltip content="Download the rows shown as CSV" relationship="description"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />}
          onClick={() => downloadCsv('logwatch-offenders', ['ip', 'country', 'network', 'days', 'hits', 'bans', 'mostly', 'last'], shown.map((x) => [x.ip, x.cn, x.as, x.days, x.n, x.bans, x.what, new Date(x.last * 1000).toISOString()]))}>CSV</Button></Tooltip>
        {brief.button}
      </div>
      {brief.box}
      {!shown.length ? <div className="empty-state small">{d.rows.length ? 'No offender matches the filter.' : 'No repeat offenders.'}</div> : (
        <div className="olist" ref={ref}>
          <div className="orow head"><span>IP</span><span>Country</span><span className="c-as">Network</span><H k="days" t="Days" /><H k="n" t="Hits" /><H k="bans" t="Bans" /><span className="c-what">Mostly</span><H k="last" t="Last" /><span /></div>
          {shown.map((x) => (
            <div key={x.ip} className="orow">
              <span className="mono">{x.ip}</span><span title={cname(x.cn)}>{x.cn}</span><span className="muted ell c-as" title={x.as}>{x.as}</span>
              <span className="r num">{x.days}</span><span className="r num">{x.n}</span><span className="r num">{x.bans}</span>
              <span className="muted ell c-what" title={x.what}>{x.what}</span><span className="r muted num">{ago(x.last)}</span>
              <span className="r">{admin && <Button size="small" appearance="subtle" className="qdanger" onClick={() => void ban(x)}>Ban 7 d</Button>}</span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
