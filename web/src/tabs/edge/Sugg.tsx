import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { Button, Spinner } from '@fluentui/react-components';
import { ArrowClockwiseRegular } from '@fluentui/react-icons';
import { ago, api, plural } from '../../api';
import { notice } from '../../lib/confirm';
import { can } from '../../store';
import { fromSpec, sentence } from './waf/lib';
import { patchWaf, useWaf, wchange } from './waf/store';
import { openBuilder } from './waf/Builder';
import { openListForm } from './Lists';
import { Chips } from './Waf';

/** Heuristics over the last 24 h; each one opens the builder (or the list form / trap settings) filled in. Nothing applies by itself. */
export function WafSugg() {
  const { waf: w, err } = useWaf();
  const [busy, setBusy] = useState(false);
  const [, setSp] = useSearchParams();
  if (err && !w) return <div className="msg-err">Couldn't load the WAF: {err}</div>;
  if (!w) return <div className="empty-state"><Spinner size="small" /></div>;
  const admin = can.act(), S = w.sugg ?? {}, I: any[] = S.items ?? [];
  const refresh = async () => {
    setBusy(true);
    try { const r = await api.post<{ sugg?: unknown }>('/api/waf/change', { op: 'sugg_refresh' }); if (r.sugg) patchWaf({ sugg: r.sugg }); }
    catch (e) { await notice("Couldn't check", (e as Error).message); }
    finally { setBusy(false); }
  };
  const use = (x: any) => {
    if (x.ban) openBuilder({ title: 'Suggested ban', tab: 'ban', ctx: { ip: x.ban.value }, ban: { value: x.ban.value, dur: x.ban.dur || '24h', note: String(x.title).slice(0, 200) } });
    else if (x.rule) openBuilder({ title: 'Suggested rule', tab: 'rule', rule: fromSpec(w, x.rule) });
    else if (x.feed) openListForm({ kind: 'feed', feed: x.feed, name: w.feeds?.[x.feed]?.name ?? x.feed });
    else if (x.trap) { setSp((p) => { const n = new URLSearchParams(p); n.set('sub', 'rules'); return n; }); setTimeout(() => document.getElementById('wauto')?.scrollIntoView({ block: 'start', behavior: 'smooth' }), 150); }
  };
  return (
    <>
      <div className="sec-h">
        <h2>Suggestions {I.length > 0 && <span className="count">{I.length}</span>}</h2>
        <span className="muted">{S.ts ? `from the last 24 h · checked ${ago(S.ts)} · nothing is applied by itself` : 'from the last 24 h of traffic · not checked yet'}</span>
        <span className="spacer" />
        {admin && <Button size="small" appearance="subtle" icon={busy ? <Spinner size="extra-tiny" /> : <ArrowClockwiseRegular />} disabled={busy} onClick={() => void refresh()}>Refresh</Button>}
      </div>
      {!I.length ? <div className="empty-state small">{S.ts ? 'Nothing stands out in the last 24 h.' : 'Suggestions are made with the next collector run, or press Refresh.'}</div> : (
        <div className="list">
          {I.map((x) => (
            <div key={x.key} className="list-row wsugg">
              <div className="main-col">
                <div className="t wrap"><b>{x.title}</b></div>
                <div className="s wrap">{x.why}</div>
                {x.rule && <div className="wsent">{sentence(w, { ...x.rule.spec, mode: x.rule.mode })} <Chips w={w} sp={x.rule.spec} /></div>}
              </div>
              {admin && <div className="wacts">
                <Button size="small" appearance="primary" onClick={() => use(x)}>{x.ban ? 'Ban…' : x.trap ? 'Set up the trap…' : x.feed ? 'Add the feed…' : 'Open in the builder…'}</Button>
                <Button size="small" appearance="subtle" onClick={() => void wchange({ op: 'sugg_dismiss', key: x.key })}>Dismiss</Button>
              </div>}
            </div>
          ))}
        </div>
      )}
      {(S.errs ?? []).length > 0 && <div className="small warnc wnote">{plural(S.errs.length, 'check')} failed: {S.errs.join(' · ')}</div>}
    </>
  );
}
