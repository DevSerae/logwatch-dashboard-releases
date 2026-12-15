import { useMemo, useRef, useState } from 'react';
import { Link } from 'react-router';
import { Button, Spinner, Tooltip } from '@fluentui/react-components';
import { ArrowDownloadRegular, DataBarVerticalRegular, WarningRegular } from '@fluentui/react-icons';
import { ago } from '../../api';
import { TabPage } from '../../components/Page';
import { QueryBar } from '../../components/QueryBar';
import { useBrief } from '../../components/Brief';
import { RangeSeg, StackedChart } from '../../components/Chart';
import { downloadCsv } from '../../lib/csv';
import { eq, matches, type Row, type Tok } from '../../lib/query';
import { RANGES, RTXT, useRange, useSeries } from '../../lib/series';
import { useQuery, type Query } from '../../lib/useQuery';
import { can, useStore } from '../../store';
import { evObj, lowered, useApplied } from '../../lib/knowns';
import { knownFromEvent } from '../../components/KnownDialog';
import { ctxAdd } from '../../lib/ctx';
import { eventItems } from '../../lib/ctxItems';

// Events: what the collectors logged (grouped by title), the activity chart, how long each check takes and
// (with Windows DNS) the top domains per device. Same data as 3.x's Events tab.
type Ev = { source: string; severity: string; title: string; n: number; last: number };
type Coll = { ok: boolean; secs: number };
type Pull = { at?: number; records?: number };

const SEVS = ['critical', 'error', 'warning', 'info'] as const;
const SCOL: Record<string, string> = { critical: 'var(--crit)', error: 'var(--error)', warning: 'var(--warn)', info: 'var(--info)' };
const SCLS: Record<string, string> = { critical: 'bad', error: 'bad', warning: 'warnc' };
const n0 = (v: number) => v.toLocaleString();
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);

/** Each list applies the keys its rows have (plus bare words); a list none of whose keys are in the query is emptied. */
function rowPasses(r: Row, toks: Tok[]) {
  const keyed = toks.filter((t) => t.k);
  if (keyed.length && !keyed.some((t) => t.k in r.q)) return false;
  return matches(r, toks.filter((t) => !t.k || t.k in r.q));
}

const evRow = (e: Ev): Row => ({ q: { sev: e.severity, source: e.source, type: 'event' }, text: e.title });
const ckRow = ([name, c]: [string, Coll]): Row => ({ q: { check: name, status: c.ok ? 'ok' : 'failing' }, text: name });
const dmRow = ([dev, doms]: [string, string[]]): Row => ({ q: { device: dev }, text: `${dev} ${doms.join(' ')}` });

function Hero({ week, total, query }: { week: Ev[]; total: number; query: Query }) {
  const s: Record<string, number> = {};
  for (const e of week) s[e.severity] = (s[e.severity] ?? 0) + e.n;
  const tone = s.critical ? 'bad' : s.error ? 'warn' : total ? 'ok' : 'none';
  return (
    <div className={`hero t-${tone}`}>
      <span className="hero-ico">{s.critical || s.error ? <WarningRegular /> : <DataBarVerticalRegular />}</span>
      <div className="hero-main">
        <b>{n0(total)} event{total === 1 ? '' : 's'} this week</b>
        <span className="muted ev-top">{week.length ? <>Most frequent: <b>{week[0].title}</b> · {week[0].n}×</> : 'Nothing logged in the last 7 days.'}</span>
        {total > 0 && <div className="sevbar" role="img" aria-label="Top events by severity">
          {SEVS.map((k) => (s[k] ? <i key={k} className={k} style={{ flex: s[k] }} title={`${s[k]} ${k}`} /> : null))}
        </div>}
      </div>
      <div className="hero-stats">
        {SEVS.map((k) => (
          <button key={k} type="button" className={query.has(`sev:${k}`) ? 'on' : ''} title={`Show only ${k}`} onClick={() => query.toggle(`sev:${k}`)}>
            <span>{cap(k)}</span><b className={s[k] ? SCLS[k] ?? '' : ''}>{n0(s[k] ?? 0)}</b>
          </button>
        ))}
      </div>
    </div>
  );
}

export function EventsTab() {
  const b = useStore((st) => st.board)!;
  const query = useQuery('week');
  const [r, setR] = useRange('events');
  const ser = useSeries('events', r);
  const listRef = useRef<HTMLElement>(null);
  const d = ser.d;
  const top: Ev[] = d?.top ?? [];
  const colls = Object.entries((b.collectors ?? {}) as Record<string, Coll>);
  const doms = Object.entries((b.top_domains ?? {}) as Record<string, string[]>);
  const pulled = Object.entries((b.pulled ?? {}) as Record<string, Pull>);

  const admin = useStore((st) => can.act(st.me?.role));
  const [showHidden, setShowHidden] = useState(false);
  const kn = useApplied(top, evObj, 'events');
  const visible = showHidden ? top : kn.shown;
  const shownEv = useMemo(() => (query.toks.length ? visible.filter((e) => rowPasses(evRow(e), query.toks)) : visible), [visible, query.toks]);
  const shownCk = useMemo(() => (query.toks.length ? colls.filter((c) => rowPasses(ckRow(c), query.toks)) : colls), [colls, query.toks]);
  const shownDm = useMemo(() => (query.toks.length ? doms.filter((x) => rowPasses(dmRow(x), query.toks)) : doms), [doms, query.toks]);
  const rows = useMemo(() => [...top.map(evRow), ...colls.map(ckRow), ...doms.map(dmRow)], [top, colls, doms]);
  const shown = shownEv.length + shownCk.length + shownDm.length;

  const max = Math.max(1, ...top.map((e) => e.n));
  const smax = Math.max(0.001, ...colls.map(([, c]) => c.secs));
  const runSecs = colls.reduce((t, [, c]) => t + c.secs, 0);
  const per = d ? (d.step >= 86400 ? 'day' : d.step > 3600 ? `${d.step / 3600} hours` : d.step === 3600 ? 'hour' : `${d.step / 60} minutes`) : '';
  const brief = useBrief(() => ({ k: 'section', title: 'Events', what: 'Events logged over the selected range, grouped by title with counts, severity, source and when last seen', filter: query.q, from: listRef }));
  const csv = () => downloadCsv(`logwatch-events-${r}`, ['severity', 'title', 'source', 'count', 'last_seen'],
    shownEv.map((e) => [e.severity, e.title, e.source, e.n, new Date(e.last * 1000).toISOString()]));
  const sevPick = (name: string | null) => { const k = SEVS.find((s) => cap(s) === name); if (k) query.toggle(`sev:${k}`); };

  return (
    <TabPage tab="week">
      <Hero week={b.week ?? []} total={b.week_total ?? 0} query={query} />
      <div className="qrow"><QueryBar query={query} rows={rows} shown={shown} placeholder="Filter: sev:warning source:crowdsec" /></div>

      <div className="sec-h">
        <h2>Activity</h2><span className="muted">{d ? `${n0(d.total)} events · ${RTXT[r]}` : RTXT[r]}</span><span className="spacer" />
        <RangeSeg value={r} onChange={setR} opts={RANGES} />
      </div>
      <div className={`box${ser.busy ? ' busy' : ''}`}>
        {d ? <>
          <div className="muted small">Events per {per} · click a bar to filter by its severity</div>
          <StackedChart id="events" d={d} height={130} unit="events" onPick={sevPick}
            picked={(name) => !!name && query.has(`sev:${name.toLowerCase()}`)}
            lines={SEVS.map((k) => ({ name: cap(k), data: d.sev?.[k] ?? [], color: SCOL[k] })).filter((x) => x.data.some((v: number) => v > 0))} />
        </> : <div className="empty-state small">{ser.busy ? <Spinner size="small" /> : 'No data.'}</div>}
      </div>
      {ser.err && <div className="msg-err">Couldn't load the series: {ser.err}</div>}

      <div className="ev-cols">
        <section className="hsec" ref={listRef}>
          <div className="sec-h">
            <h2>What happened <span className="count">{shownEv.length}{shownEv.length !== top.length ? `/${top.length}` : ''}</span></h2>
            <span className="muted">top titles · {RTXT[r]}</span><span className="spacer" />
            {top.length > 0 && <Tooltip content="Download the rows shown as CSV" relationship="description"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv}>CSV</Button></Tooltip>}
            {top.length > 0 && brief.button}
          </div>
          {brief.box}
          <div className="box ev-list">
            {shownEv.map((e) => { const k = kn.by.get(e), sev = lowered(k, e.severity); return (
              <div key={`${e.source}\0${e.title}`} className={`ev-row${k?.action === 'suppress' ? ' khid' : ''}`} onContextMenu={(ev) => ctxAdd(ev, e.title, eventItems(e, { only: query.toggle, tok: eq }))}>
                <span className={`ev-fill ${sev}`} style={{ width: `${Math.round((e.n / max) * 100)}%` }} />
                <button type="button" className={`dot ${sev}`} title={`Show only ${e.severity}`} onClick={() => query.toggle(`sev:${e.severity}`)} />
                <span className="ev-t">{e.title}{k && <span className="ktag-s" title={`Known: ${k.text}`}>{k.action === 'suppress' ? 'suppressed' : k.action === 'lower' ? `was ${e.severity}` : 'known'}</span>}</span>
                {admin && !k && <button type="button" className="lnk ev-k" title="Mark as known…" onClick={() => knownFromEvent(e)}>known…</button>}
                <span className="muted small ev-m">
                  <button type="button" className="lnk" title={`Show only ${e.source}`} onClick={() => query.toggle(eq('source', e.source))}>{e.source}</button> · {ago(e.last)}
                </span>
                <b className="ev-n">{n0(e.n)}×</b>
              </div>); })}
            {kn.hidden.length > 0 && <div className="khid-note muted small">{kn.hidden.length} hidden by knowns · <button type="button" className="lnk" onClick={() => setShowHidden((v) => !v)}>{showHidden ? 'hide them' : 'show them'}</button></div>}
            {!top.length && !ser.busy && <div className="empty-state small">Nothing logged in the {RTXT[r]}.</div>}
            {top.length > 0 && !shownEv.length && <div className="empty-state small">No event matches the filter. <Button size="small" appearance="subtle" onClick={() => query.set('')}>Clear filter</Button></div>}
          </div>
        </section>

        <section className="hsec">
          <div className="sec-h"><h2>Checks <span className="count">{colls.length}</span></h2><span className="muted">every 10 min · {runSecs.toFixed(1)} s per run</span></div>
          <div className="box ev-list">
            {shownCk.map(([name, c]) => (
              <div key={name} className="ev-row">
                <span className={`ev-fill ${c.ok ? 'ok' : 'error'}`} style={{ width: `${Math.round((c.secs / smax) * 100)}%` }} />
                <span className={`dot ${c.ok ? 'ok' : 'critical'}`} title={c.ok ? 'OK' : 'Failing'} />
                <span className="ev-t">{name}{!c.ok && <span className="ev-bad"> failing</span>}
                  {name === 'pull' && pulled.map(([h, st]) => <span key={h} className="muted small ev-sub">{h}: {st.at ? `${n0(st.records ?? 0)} records, ${ago(st.at)}` : 'never pulled'}</span>)}
                </span>
                <b className="ev-n">{c.secs}s</b>
              </div>
            ))}
            {!colls.length && <div className="empty-state small">No run recorded yet.</div>}
          </div>
          {doms.length > 0 && (
            <details className="ev-doms" open={query.toks.some((t) => t.k === 'device') || undefined}>
              <summary>Top domains per device <span className="muted small">7 days, Windows DNS</span></summary>
              <div className="box ev-list">
                {shownDm.map(([dev, ds]) => (
                  <div key={dev} className="ev-row ev-dm"><span className="mono">{dev}</span><span className="muted small">{ds.join(', ')}</span></div>
                ))}
              </div>
            </details>
          )}
        </section>
      </div>

      <div className="foot muted small ev-foot">
        <span>Updated {b.last_run ? ago(b.last_run) : 'never'}</span>
        <Link to="/logs">Search logs</Link>
        <Link to="/?x=closed">Recently closed</Link>
      </div>
    </TabPage>
  );
}
