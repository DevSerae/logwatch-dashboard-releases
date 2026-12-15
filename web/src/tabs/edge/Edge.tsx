import { useMemo } from 'react';
import { useSearchParams } from 'react-router';
import { Tab, TabList } from '@fluentui/react-components';
import { TabPage } from '../../components/Page';
import { QueryBar } from '../../components/QueryBar';
import { RangeSeg } from '../../components/Chart';
import { RANGES, useRange, useSeries } from '../../lib/series';
import { useQuery } from '../../lib/useQuery';
import { useStore } from '../../store';
import { useState } from 'react';
import { hitQ, type Mode } from './common';
import { Overview } from './Overview';
import { Hits } from './Hits';
import { Offenders } from './Offenders';
import { WafRules } from './Waf';
import { ListDialog, WafLists } from './Lists';
import { Builder } from './waf/Builder';
import { WafSugg } from './Sugg';

const MKEY = 'logwatch.emode';

export function EdgeTab() {
  const b = useStore((s) => s.board)!;
  const m = b.mods ?? {};
  const subs = ([['overview', 'Overview', m.crowdsec || m.traffic], ['hits', 'Hits', m.crowdsec || m.traffic], ['rules', 'WAF rules', m.waf], ['lists', 'Lists', m.waf],
    ['offenders', 'Repeat offenders', m.crowdsec], ['sugg', 'Suggestions', m.waf]] as [string, string, boolean][]).filter((x) => x[2]);
  const [sp, setSp] = useSearchParams();
  const sub = subs.some(([k]) => k === sp.get('sub')) ? sp.get('sub')! : subs[0]?.[0] ?? 'overview';
  const go = (k: string) => setSp((p) => { const n = new URLSearchParams(p); if (k === subs[0]?.[0]) n.delete('sub'); else n.set('sub', k); return n; }, { replace: true });
  const modes: Mode[] = [...(m.traffic ? ['all' as Mode] : []), ...(m.crowdsec ? ['threats' as Mode] : [])];
  const [mode, setModeS] = useState<Mode>(() => (modes.includes(localStorage.getItem(MKEY) as Mode) ? localStorage.getItem(MKEY) as Mode : modes[0] ?? 'threats'));
  const setMode = (v: Mode) => { setModeS(v); localStorage.setItem(MKEY, v); };
  const [r, setR] = useRange('edge');
  const query = useQuery('edge');
  const live = sub === 'overview' || sub === 'hits';
  const ser = useSeries(mode === 'all' ? 'traffic' : 'edge', r, query.q, live && modes.length > 0);
  const rows = useMemo(() => (ser.d?.recent ?? []).map((x: any) => ({ q: hitQ(x, mode), text: `${x.ip} ${x.target ?? ''} ${x.path ?? ''}` })), [ser.d, mode]);

  return (
    <TabPage tab="edge">
      <TabList className="subtabs" selectedValue={sub} onTabSelect={(_, d) => go(String(d.value))}>
        {subs.map(([k, t]) => <Tab key={k} value={k}>{t}</Tab>)}
      </TabList>
      {live && (
        <div className="qrow etools">
          {modes.length > 1 && (
            <span className="rseg" role="radiogroup" aria-label="What to show">
              <button type="button" role="radio" aria-checked={mode === 'all'} className={mode === 'all' ? 'on' : ''} title="Every request and connection" onClick={() => setMode('all')}>All traffic</button>
              <button type="button" role="radio" aria-checked={mode === 'threats'} className={mode === 'threats' ? 'on' : ''} title="CrowdSec bans and WAF blocks" onClick={() => setMode('threats')}>Threats</button>
            </span>
          )}
          <RangeSeg value={r} onChange={setR} opts={RANGES} />
          <QueryBar query={query} rows={rows} shown={ser.d?.total ?? 0} placeholder={mode === 'all' ? 'Filter: action:blocked cn:us target:shop path:/wp-' : 'Filter: action:ban what:probing cn:nl'} />
        </div>
      )}
      {ser.err && live && <div className="msg-err">Couldn't load the series: {ser.err}</div>}
      {sub === 'overview' && <Overview d={ser.d} busy={ser.busy} mode={mode} r={r} query={query} />}
      {sub === 'hits' && <Hits d={ser.d} mode={mode} r={r} query={query} />}
      {sub === 'offenders' && <Offenders />}
      {sub === 'rules' && <WafRules />}
      {sub === 'lists' && <WafLists />}
      {sub === 'sugg' && <WafSugg />}
      {m.waf && <><Builder /><ListDialog /></>}
    </TabPage>
  );
}
