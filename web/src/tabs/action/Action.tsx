import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { Button, Checkbox, Field, Input, Textarea } from '@fluentui/react-components';
import {
  AddRegular, ArrowDownloadRegular, CheckmarkCircleRegular, ChevronRightRegular, DataBarVerticalRegular, DocumentTextRegular, PulseRegular,
  ServerRegular, ShieldRegular, ProhibitedRegular, WarningRegular,
} from '@fluentui/react-icons';
import { SEVS, num, type Sev } from '../../api';
import { TabPage } from '../../components/Page';
import { QueryBar } from '../../components/QueryBar';
import { Spark } from '../../components/Spark';
import { useBrief } from '../../components/Brief';
import { isLive } from '../../components/Ai';
import { act } from '../../lib/act';
import { downloadCsv } from '../../lib/csv';
import { useQuery } from '../../lib/useQuery';
import { SEV_LABEL } from '../../lib/tabs';
import { can, useStore, type Board, type Item } from '../../store';
import { BulkBar, ItemRow, OtherRow, hostOf, itemRow } from './Items';
import { Glance } from './Glance';
import { Knowns, Maintenance } from './Manage';

const fmtLines = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e3 ? `${Math.round(n / 1e3)}k` : String(n));

function Hero({ b, onSev }: { b: Board; onSev: (s: Sev) => void }) {
  const n = b.items.length, tone = !n ? 'ok' : b.worst === 'critical' || b.worst === 'error' ? 'bad' : 'warn';
  return (
    <div className={`hero t-${tone || "none"}`}>
      <span className="hero-ico">{n ? <WarningRegular /> : <CheckmarkCircleRegular />}</span>
      <div className="hero-main">
        <b>{n ? `${n} item${n === 1 ? ' needs' : 's need'} a person` : 'All clear'}</b>
        <span className="muted">{n ? <>Worst is <b className={`sevw ${b.worst}`}>{b.worst}</b>. Resolve, snooze or mute each one below.</> : 'Nothing open. New problems show up here first.'}</span>
        {n > 0 && <div className="sevbar" role="img" aria-label="Open items by severity">{SEVS.map((s) => b.sev[s] ? <i key={s} className={s} style={{ flex: b.sev[s] }} title={`${b.sev[s]} ${s}`} /> : null)}</div>}
      </div>
      <div className="hero-stats">
        {(['critical', 'error', 'warning'] as Sev[]).map((s) => (
          <button key={s} type="button" title={`Show only ${s}`} onClick={() => onSev(s)}><span>{SEV_LABEL[s]}</span><b className={b.sev[s] ? (s === 'warning' ? 'warnc' : 'bad') : ''}>{b.sev[s] || 0}</b></button>
        ))}
        <div><span>Closed 7d</span><b className="good">{b.resolved_7d ?? 0}</b></div>
      </div>
    </div>
  );
}

function K({ to, icon, label, tone, children, spark }: { to: string; icon: ReactNode; label: string; tone?: string; children: ReactNode; spark?: number[] }) {
  const nav = useNavigate();
  return (
    <button type="button" className={`kpi${tone ? ` t-${tone}` : ''}`} onClick={() => nav(to)}>
      <span className="kl">{icon}{label}</span><span className="kv">{children}</span>{spark && <Spark values={spark} />}
    </button>
  );
}

function Kpis({ b }: { b: Board }) {
  const cd = b.chart_data ?? {}, vol = cd.volume, edge = cd.edge;
  const volSeries: number[] = vol ? Array.from({ length: vol.n }, (_, i) => Object.values(vol.kinds as Record<string, number[]>).reduce((a, x) => a + (x[i] ?? 0), 0)) : [];
  const lines24 = volSeries.reduce((a, x) => a + x, 0);
  const st = (b.crowdsec?.status ?? []) as { ok: boolean }[], edgeOk = st.filter((x) => x.ok).length;
  const coll = Object.values(b.collectors ?? {}) as { ok: boolean }[], collBad = coll.filter((c) => !c.ok).length;
  const hostsTot = (b.hosts?.length ?? 0) + (b.hosts_missing?.length ?? 0);
  return (
    <div className="kpis">
      <K to="/hosts" icon={<ServerRegular />} label="Hosts up" tone={b.hosts_ok === b.hosts?.length && !b.hosts_missing?.length ? 'ok' : 'warn'}>{b.hosts_ok ?? 0}<small>/{hostsTot}</small></K>
      {b.mods?.crowdsec && <>
        <K to="/edge" icon={<ShieldRegular />} label="Edge OK" tone={st.length && edgeOk === st.length ? 'ok' : 'bad'}>{edgeOk}<small>/{st.length}</small></K>
        <K to="/edge" icon={<ProhibitedRegular />} label="Banned now">{num(b.bans_now ?? 0)}</K>
        <K to="/edge" icon={<PulseRegular />} label="Bans/WAF 24h" spark={edge ? (edge.ban as number[]).map((x, i) => x + (edge.blocked?.[i] ?? 0)) : undefined}>{b.crowdsec?.bans_24h ?? 0}<small> / {b.crowdsec?.blocks_24h ?? 0}</small></K>
      </>}
      <K to="/hosts" icon={<DocumentTextRegular />} label="Log lines 24h" spark={volSeries}><span title={`${num(lines24)} lines${b.mods?.netflow ? ' incl. NetFlow' : ''}`}>{fmtLines(lines24)}</span></K>
      <K to="/events" icon={<DataBarVerticalRegular />} label="Events 7d" spark={b.days}>{b.week_total ?? 0}</K>
      <K to="/events" icon={<CheckmarkCircleRegular />} label="Checks OK" tone={collBad ? 'bad' : 'ok'}>{coll.length - collBad}<small>/{coll.length}</small></K>
    </div>
  );
}

function AddTodo() {
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState(''), [dueD, setDue] = useState(''), [note, setNote] = useState('');
  if (!open) return <Button appearance="subtle" icon={<AddRegular />} onClick={() => setOpen(true)}>Add a to-do</Button>;
  const save = async () => { if (await act('/todo', { title, due: dueD, note })) { setTitle(''); setDue(''); setNote(''); setOpen(false); } };
  return (
    <div className="box todo-add">
      <div className="todo-grid">
        <Field label="To-do"><Input autoFocus value={title} maxLength={200} onChange={(_, d) => setTitle(d.value)} placeholder="e.g. Renew the firewall support contract" onKeyDown={(e) => e.key === 'Enter' && title.trim() && void save()} /></Field>
        <Field label="Due (optional)"><Input type="date" value={dueD} onChange={(_, d) => setDue(d.value)} /></Field>
      </div>
      <Field label="Note (optional)"><Textarea value={note} maxLength={1000} onChange={(_, d) => setNote(d.value)} resize="vertical" /></Field>
      <div className="drow"><Button appearance="primary" disabled={!title.trim()} onClick={() => void save()}>Add to-do</Button><Button appearance="subtle" onClick={() => setOpen(false)}>Cancel</Button></div>
    </div>
  );
}

type Scope = 'open' | 'snoozed' | 'muted' | 'closed';
const XS: { id: Exclude<Scope, 'open'>; label: string; hint: string }[] = [
  { id: 'snoozed', label: 'Snoozed', hint: 'back on the list when the snooze ends' },
  { id: 'muted', label: 'Muted', hint: "won't come back until you reopen them" },
  { id: 'closed', label: 'Recently closed', hint: 'resolved, done or cleared by themselves' },
];

export function ActionTab() {
  const b = useStore((s) => s.board)!;
  const admin = useStore((s) => can.act(s.me?.role));
  const query = useQuery('action');
  const [sel, setSel] = useState<{ scope: Scope; keys: string[] }>({ scope: 'open', keys: [] });
  const [xopen, setXopen] = useState<Record<string, boolean>>({});
  const [watch, setWatch] = useState<Record<string, string>>({});
  const gone = useRef(new Set<string>());
  const listRef = useRef<HTMLDivElement>(null);

  const items = b.items ?? [];
  const rows = useMemo(() => items.map(itemRow), [items]);
  const shown = useMemo(() => query.filter(items, itemRow), [items, query]);

  // follow every AI run that's going (also ones started elsewhere), until its box is closed
  useEffect(() => {
    const add: Record<string, string> = {};
    for (const [k, runs] of Object.entries((b.ai ?? {}) as Record<string, { id: string; state: string }[]>))
      if (isLive(runs[0]) && !gone.current.has(runs[0].id) && watch[k] !== runs[0].id) add[k] = runs[0].id;
    if (Object.keys(add).length) setWatch((w) => ({ ...w, ...add }));
  }, [b.ai]); // eslint-disable-line react-hooks/exhaustive-deps
  const onWatch = (key: string) => (rid: string | null) => setWatch((w) => {
    const n = { ...w };
    if (rid) n[key] = rid; else { if (n[key]) gone.current.add(n[key]); delete n[key]; }
    return n;
  });

  // drop selected keys that left the list
  const scopeItems: Item[] = sel.scope === 'open' ? items : (b.xs?.[sel.scope] ?? []);
  const keys = sel.keys.filter((k) => scopeItems.some((i) => i.key === k));
  const pick = (scope: Scope, key: string, on: boolean) => setSel((s) => {
    const base = s.scope === scope ? s.keys : [];
    return { scope, keys: on ? [...base, key] : base.filter((k) => k !== key) };
  });
  const allOn = sel.scope === 'open' && shown.length > 0 && shown.every((i) => keys.includes(i.key));

  const brief = useBrief(() => ({ k: 'section', title: 'Open items', what: 'Open action items: incidents raised by the collectors and to-dos, with severity, source, counts, notes and AI run tags', filter: query.q, from: listRef }));
  const csv = () => downloadCsv('logwatch-open-items', ['severity', 'title', 'source', 'host', 'kind', 'first_seen', 'last_seen', 'count', 'note', 'detail'],
    shown.map((i) => [i.kind === 'todo' ? 'to-do' : i.severity, i.title, i.source, hostOf(i), i.kind, new Date(i.first_seen * 1000).toISOString(), new Date(i.last_seen * 1000).toISOString(), i.count, i.note ?? '', i.detail]));
  const goX = (id: string) => { setXopen((o) => ({ ...o, [id]: true })); setTimeout(() => document.getElementById(`x-${id}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50); };
  // ?x=closed|snoozed|muted (links from other tabs): open that list once
  const [sp, setSp] = useSearchParams();
  const wantX = sp.get('x');
  useEffect(() => {
    if (!wantX || !['snoozed', 'muted', 'closed'].includes(wantX)) return;
    goX(wantX);
    setSp((p) => { const n = new URLSearchParams(p); n.delete('x'); return n; }, { replace: true });
  }, [wantX]); // eslint-disable-line react-hooks/exhaustive-deps

  const inMaint = (b.in_maint ?? []) as Item[], expected = (b.expected ?? []) as (Item & { known: { text: string } })[];
  const suppressed = (b.suppressed ?? []) as (Item & { known: { text: string } })[];
  return (
    <TabPage tab="action">
      <Hero b={b} onSev={(s) => query.toggle(`sev:${s}`)} />
      <Kpis b={b} />
      <div className="split">
        <div className="split-main">
          {items.length > 0 && <div className="qrow">
            <QueryBar query={query} rows={rows} shown={shown.length} placeholder="Filter: sev:error host:proxmox disk" />
            <div className="sevchips">{SEVS.map((s) => b.sev[s] ? (
              <button key={s} type="button" className={`sevchip ${s}${query.has(`sev:${s}`) ? ' on' : ''}`} title={`Show only ${s}`} onClick={() => query.toggle(`sev:${s}`)}><b>{b.sev[s]}</b>{s}</button>) : null)}</div>
          </div>}
          <div className="sec-h">
            <h2>Open items <span className={`count${items.length ? '' : ' zero'}`}>{items.length}</span></h2>
            <span className="muted xlinks">
              {b.xs?.snoozed?.length > 0 && <><button type="button" className="lnk" onClick={() => goX('snoozed')}>{b.xs.snoozed.length} snoozed</button> · </>}
              {b.xs?.muted?.length > 0 && <><button type="button" className="lnk" onClick={() => goX('muted')}>{b.xs.muted.length} muted</button> · </>}
              <button type="button" className="lnk" onClick={() => goX('closed')}>recently closed</button>
            </span>
            <span className="spacer" />
            {items.length > 0 && <>
              {admin && <Checkbox label="Select all" checked={allOn ? true : keys.length && sel.scope === 'open' ? 'mixed' : false} title="Select every item shown (filters apply)"
                onChange={(_, d) => setSel({ scope: 'open', keys: d.checked ? shown.map((i) => i.key) : [] })} />}
              <Button size="small" appearance="subtle" icon={<ArrowDownloadRegular />} onClick={csv} title="Download the rows shown as CSV">CSV</Button>
              {brief.button}
            </>}
          </div>
          {brief.box}
          <div className="ilist" ref={listRef}>
            {shown.map((i) => <ItemRow key={i.key} i={i} query={query} sel={sel.scope === 'open' && keys.includes(i.key)} onSel={(on) => pick('open', i.key, on)} watch={watch[i.key]} onWatch={onWatch(i.key)} />)}
            {!items.length && <div className="empty-state"><CheckmarkCircleRegular /><b>Nothing needs you right now</b><span className="muted">New problems and to-dos land here first.</span></div>}
            {items.length > 0 && !shown.length && <div className="empty-state small">No open item matches the filter. <Button size="small" appearance="subtle" onClick={() => query.set('')}>Clear filter</Button></div>}
          </div>
          {admin && <AddTodo />}

          {XS.map((x) => {
            const list: Item[] = b.xs?.[x.id] ?? [];
            const on = sel.scope === x.id && list.length > 0 && list.every((i) => keys.includes(i.key));
            return (
              <details key={x.id} id={`x-${x.id}`} className="xsec" open={!!xopen[x.id]} onToggle={(e) => { const o = (e.currentTarget as HTMLDetailsElement).open; setXopen((s) => (s[x.id] === o ? s : { ...s, [x.id]: o })); }}>
                <summary><ChevronRightRegular className="chev" /><b>{x.label}</b> <span className="count">{list.length}</span><span className="muted">{x.hint}</span>
                  <span className="spacer" />
                  {admin && list.length > 0 && xopen[x.id] && <span onClick={(e) => e.stopPropagation()}><Checkbox label="Select all" checked={on} onChange={(_, d) => setSel({ scope: x.id, keys: d.checked ? list.map((i) => i.key) : [] })} /></span>}
                </summary>
                <div className="ilist">
                  {list.map((i) => <OtherRow key={i.key} i={i} sel={sel.scope === x.id && keys.includes(i.key)} onSel={(o) => pick(x.id, i.key, o)} />)}
                  {!list.length && <div className="empty-state small">Nothing here.</div>}
                </div>
              </details>
            );
          })}

          {inMaint.length > 0 && <>
            <div className="sec-h"><h2>In maintenance <span className="count">{inMaint.length}</span></h2><span className="muted">hidden while a window runs</span></div>
            <div className="ilist">{inMaint.map((i) => <OtherRow key={i.key} i={i} sel={false} />)}</div>
          </>}
          {expected.length > 0 && <>
            <div className="sec-h"><h2>Expected <span className="count">{expected.length}</span></h2><span className="muted">open, but a known covers them</span></div>
            <div className="list">{expected.map((i) => (
              <div key={i.key} className="list-row">
                <span className={`dot ${i.severity}`} />
                <div className="main-col"><Link className="t" to={`/?item=${encodeURIComponent(i.key)}`}>{i.title}</Link><div className="s">Known: {i.known?.text}</div></div>
                {admin && <Button size="small" onClick={() => void act('/item', { key: i.key, action: 'resolve' })}>Resolve</Button>}
              </div>))}</div>
          </>}
          {suppressed.length > 0 && <details className="xsec">
            <summary><ChevronRightRegular className="chev" /><b>Suppressed</b> <span className="count">{suppressed.length}</span><span className="muted">open, hidden as noise by a known</span></summary>
            <div className="list">{suppressed.map((i) => (
              <div key={i.key} className="list-row">
                <span className={`dot ${i.severity}`} />
                <div className="main-col"><Link className="t" to={`/?item=${encodeURIComponent(i.key)}`}>{i.title}</Link><div className="s">Known: {i.known?.text}</div></div>
                {admin && <Button size="small" onClick={() => void act('/item', { key: i.key, action: 'resolve' })}>Resolve</Button>}
              </div>))}</div>
          </details>}
        </div>
        <Glance />
      </div>
      <div className="manage">
        <Knowns />
        <Maintenance />
      </div>
      <BulkBar keys={keys} scope={sel.scope} items={scopeItems} onClear={() => setSel({ scope: sel.scope, keys: [] })} />
    </TabPage>
  );
}
