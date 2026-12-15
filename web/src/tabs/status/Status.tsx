import { Fragment, useMemo, useRef, useState } from 'react';
import { Button, Tooltip } from '@fluentui/react-components';
import { AddRegular, ArrowDownloadRegular, EditRegular, PulseRegular, WarningRegular } from '@fluentui/react-icons';
import { TabPage } from '../../components/Page';
import { QueryBar } from '../../components/QueryBar';
import { useBrief } from '../../components/Brief';
import { downloadCsv } from '../../lib/csv';
import { useQuery } from '../../lib/useQuery';
import { can, useStore } from '../../store';
import { CheckBuilder, type Spec } from './Builder';
import { SlotBox } from './Slot';
import { ctxAdd } from '../../lib/ctx';
import { checkItems } from '../../lib/ctxItems';

export type Probe = { ts: number; ok: number; ms: number | null; code: number | null; err: string };
export type Target = {
  id: number; name: string; group: string; kind: string; url?: string; host?: string; port?: number; method?: string;
  last?: Probe; bars?: (number | null)[]; day?: number | null; week?: number | null; p50?: number | null; spec: Spec;
};
const STEP = 1800;
const pct = (v: number | null | undefined) => (typeof v === 'number' ? `${v.toFixed(2)}%` : '—');
const ms = (v: number | null | undefined) => (v ? `${Math.round(v)} ms` : '—');
const where = (t: Target) => t.url || (t.kind === 'icmp' ? t.host : `${t.host}:${t.port}`) || '';
const status = (t: Target) => (t.last ? (t.last.ok ? 'up' : 'down') : 'unknown');
const hm = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
const row = (t: Target) => ({
  q: { name: t.name, group: t.group, type: t.kind, status: status(t), ms: t.last?.ms ? Math.round(t.last.ms) : -1, up24h: typeof t.day === 'number' ? +t.day.toFixed(1) : -1 },
  text: `${t.name} ${where(t)}`,
});

/** 48 half-hour bars for the last 24 h. Partial / down bars open what happened inside that half hour. */
function Bars({ t, now, open, onOpen }: { t: Target; now: number; open: number | null; onOpen: (t0: number) => void }) {
  const t0 = Math.floor(now / STEP) * STEP - 47 * STEP;
  return (
    <span className="ubars" role="group" aria-label="Last 24 hours, half-hour bars">
      {(t.bars ?? []).map((b, i) => {
        const s = t0 + i * STEP, c = b == null ? 'nd' : b >= 1 ? 'u' : b === 0 ? 'd' : 'p', click = c === 'p' || c === 'd';
        const tip = `${hm(s)}–${hm(s + STEP)} · ${b == null ? 'no data' : `${Math.round(b * 1000) / 10}% up`}${click ? ' · click for details' : ''}`;
        return click
          ? <button key={i} type="button" className={`${c}${open === s ? ' sel' : ''}`} title={tip} aria-label={tip} onClick={() => onOpen(s)} />
          : <i key={i} className={c} title={tip} />;
      })}
    </span>
  );
}

function Hero({ targets, bad, stats, onNew }: { targets: Target[]; bad: number; stats: any; onNew?: () => void }) {
  const n = targets.length, tone = !n ? '' : bad ? 'bad' : 'ok';
  return (
    <div className={`hero t-${tone || "none"}`}>
      <span className="hero-ico">{bad ? <WarningRegular /> : <PulseRegular />}</span>
      <div className="hero-main">
        <b>{!n ? 'No checks yet' : bad ? `${bad} of ${n} check${n === 1 ? '' : 's'} down` : `All ${n} check${n === 1 ? '' : 's'} up`}</b>
        <span className="muted">Every check runs once a minute. Two failures in a row raise an item.</span>
      </div>
      <div className="hero-stats">
        <div><span>Up now</span><b className={bad ? 'bad' : 'good'}>{n - bad}<small className="muted">/{n}</small></b></div>
        <div><span>Uptime 24h</span><b className={stats?.avg != null && stats.avg < 99.5 ? 'warnc' : ''}>{pct(stats?.avg)}</b></div>
        <div><span>Median</span><b>{ms(stats?.p50)}</b></div>
        <div className="slowest"><span>Slowest</span><b title={stats?.slow?.name}>{stats?.slow?.name ?? '—'}</b></div>
      </div>
      {onNew && <Button appearance="primary" icon={<AddRegular />} onClick={onNew}>New check</Button>}
    </div>
  );
}

export function StatusTab() {
  const b = useStore((s) => s.board)!;
  const admin = can.act();
  const targets = (b.targets ?? []) as Target[];
  const query = useQuery('up');
  const shown = useMemo(() => query.filter(targets, row), [targets, query]);
  const groups = useMemo(() => [...new Set(targets.map((t) => t.group))], [targets]);
  const [edit, setEdit] = useState<Spec | 'new' | null>(null);
  const [slot, setSlot] = useState<{ name: string; t0: number } | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const brief = useBrief(() => ({ k: 'section', title: 'Status checks', what: 'Uptime checks (HTTP, TCP, UDP, ping) with status now, 24 h and 7 day uptime and median response time', filter: query.q, from: listRef }));
  const csv = () => downloadCsv('logwatch-status', ['name', 'group', 'type', 'target', 'status', 'code', 'uptime_24h', 'uptime_7d', 'median_ms', 'error'],
    shown.map((t) => [t.name, t.group, t.kind, where(t), status(t), t.last?.code ?? '', t.day?.toFixed(2) ?? '', t.week?.toFixed(2) ?? '', t.p50 ? Math.round(t.p50) : '', t.last?.err ?? '']));
  const up = targets.length - (b.up_bad ?? 0);

  return (
    <TabPage tab="up">
      <Hero targets={targets} bad={b.up_bad ?? 0} stats={b.up_stats} onNew={admin ? () => setEdit('new') : undefined} />
      {targets.length > 0 && <div className="qrow"><QueryBar query={query} rows={targets.map(row)} shown={shown.length} placeholder="Filter: status:down group:internal type:tcp" /></div>}
      <div className="sec-h">
        <h2>Checks <span className={`count${up === targets.length ? '' : ' zero'}`}>{up}/{targets.length}</span></h2>
        <span className="ukey" aria-hidden="true"><i className="u" />up<i className="p" />partial<i className="d" />down<i className="nd" />no data</span>
        <span className="spacer" />
        {targets.length > 0 && <Tooltip content="Download the rows shown as CSV" relationship="description"><Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv}>CSV</Button></Tooltip>}
        {targets.length > 0 && brief.button}
      </div>
      {brief.box}
      {!targets.length ? (
        <div className="empty-state"><PulseRegular /><b>No checks yet</b><span className="muted">Watch a website, an API, a port or a host.{admin ? ' Use New check above.' : ''}</span></div>
      ) : (
        <div className="ulist" ref={listRef}>
          <div className="urow head"><span /><span>Check</span><span className="ub">Last 24 hours</span><span className="r">24h</span><span className="r c7">7 days</span><span className="r cms">Median</span><span className="r">Now</span><span /></div>
          {groups.map((g) => {
            const ts = shown.filter((t) => t.group === g);
            if (!ts.length) return null;
            return (
              <Fragment key={g}>
                <div className="ugrp">{g}</div>
                {ts.map((t) => {
                  const l = t.last, open = slot?.name === t.name ? slot.t0 : null;
                  return (
                    <Fragment key={t.name}>
                      <div className={`urow${l && !l.ok ? ' down' : ''}`} onContextMenu={(e) => ctxAdd(e, `${t.name} · ${!l ? 'no result yet' : l.ok ? 'up' : 'down'}`,
                        checkItems(t, { where: where(t), edit: admin && t.spec ? () => setEdit({ ...t.spec!, id: t.id }) : undefined }))}>
                        <span className={`dot ${l ? (l.ok ? 'ok' : 'critical') : ''}`} />
                        <span className="un">
                          <b>{t.name} <span className="ktag-s">{t.method ? `${t.method} ` : ''}{t.kind === 'icmp' ? 'ping' : t.kind}</span></b>
                          {t.url ? <a className="muted mono" href={t.url} target="_blank" rel="noopener noreferrer" title={t.url}>{t.url.replace(/^https?:\/\//, '')}</a> : <span className="muted mono">{where(t)}</span>}
                        </span>
                        <span className="ub"><Bars t={t} now={b.now} open={open} onOpen={(t0) => setSlot(open === t0 ? null : { name: t.name, t0 })} /></span>
                        <span className={`r num${typeof t.day === 'number' && t.day < 99.5 ? ' warnc' : ''}`}>{pct(t.day)}</span>
                        <span className="r num c7">{pct(t.week)}</span>
                        <span className="r num cms">{ms(t.p50)}</span>
                        <span className="r num" title={l?.err || ''}>{!l ? '—' : l.ok ? (l.code || 'up') : <span className="bad">{l.code || 'fail'}</span>}</span>
                        <span className="r">{admin && <Tooltip content={`Edit or delete ${t.name}`} relationship="label"><Button size="small" appearance="subtle" icon={<EditRegular />} onClick={() => setEdit(t.spec ? { ...t.spec, id: t.id } : null)} /></Tooltip>}</span>
                      </div>
                      {open != null && <SlotBox target={t.name} t0={open} onClose={() => setSlot(null)} />}
                    </Fragment>
                  );
                })}
              </Fragment>
            );
          })}
          {!shown.length && <div className="empty-state small">No check matches the filter. <Button size="small" appearance="subtle" onClick={() => query.set('')}>Clear filter</Button></div>}
        </div>
      )}
      {edit && <CheckBuilder spec={edit === 'new' ? null : edit} groups={groups} onClose={() => setEdit(null)} />}
    </TabPage>
  );
}
