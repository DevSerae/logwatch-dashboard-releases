import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { Badge, Button, Checkbox, Input, Menu, MenuItem, MenuList, MenuPopover, MenuTrigger, Tooltip } from '@fluentui/react-components';
import {
  ArrowUndoRegular, CheckmarkRegular, DocumentSearchRegular, InfoRegular, MoreHorizontalRegular, SnoozeRegular, SparkleRegular, SpeakerMuteRegular,
} from '@fluentui/react-icons';
import { ago, left, plural } from '../../api';
import { act } from '../../lib/act';
import { eq } from '../../lib/query';
import type { Query } from '../../lib/useQuery';
import { can, useStore, type Item } from '../../store';
import { AiLive, RunApproval, aiTag, startAi, startAiBulk, type RunRow } from '../../components/Ai';
import { Slot } from '../../addons/Slot';
import { ctxAdd } from '../../lib/ctx';
import { itemItems, otherItems } from '../../lib/ctxItems';

export const hostOf = (i: Item) => (i.key.includes(':') ? i.key.slice(i.key.indexOf(':') + 1) : '');
export const itemRow = (i: Item) => ({ q: { sev: i.severity, source: i.source, type: i.kind === 'todo' ? 'to-do' : i.kind, host: hostOf(i), state: i.state }, text: `${i.title} ${i.detail ?? ''} ${i.note ?? ''}` });

/** Due date of a to-do ("overdue 2 days" / "due in 3 days"). */
function due(d: string | null | undefined) {
  if (!d) return null;
  const t = new Date(`${d}T23:59:59`).getTime() / 1000, now = Date.now() / 1000;
  return t < now ? <Badge appearance="tint" color="danger">overdue {ago(t, now).replace(' ago', '')}</Badge> : <Badge appearance="tint" color="informative">due in {left(t, now)}</Badge>;
}

const SnoozeMenu = ({ onPick, label = 'Snooze', size = 'small' as const }: { onPick: (d: number) => void; label?: string; size?: 'small' | 'medium' }) => (
  <Menu><MenuTrigger disableButtonEnhancement><Button size={size} icon={<SnoozeRegular />}>{label}</Button></MenuTrigger>
    <MenuPopover><MenuList>{[1, 7, 30].map((n) => <MenuItem key={n} onClick={() => onPick(n)}>{n === 1 ? '1 day' : `${n} days`}</MenuItem>)}</MenuList></MenuPopover></Menu>
);

type RowProps = { i: Item; sel: boolean; onSel: (on: boolean) => void; query: Query; watch?: string; onWatch: (rid: string | null) => void };

/** One open item: severity, title, AI tag, clamped detail, meta, note & history, actions. */
export function ItemRow({ i, sel, onSel, query, watch, onWatch }: RowProps) {
  const [, setSp] = useSearchParams();
  const b = useStore((s) => s.board);
  const admin = useStore((s) => can.act(s.me?.role));
  const [wide, setWide] = useState(false);
  const [note, setNote] = useState('');
  const todo = i.kind === 'todo', host = hostOf(i);
  const tag = aiTag(b, i.key), last: RunRow | undefined = b?.ai?.[i.key]?.[0];
  const hist = (b?.hist?.[i.key] ?? []) as { ts: number; action: string; note: string; who: string }[];
  const hasLogs = host && (b?.hosts ?? []).some((h: { name: string }) => h.name === host);
  const agent = b?.ai_agent || 'The AI agent';
  const go = (action: string, extra: Record<string, string | number> = {}) => act('/item', { key: i.key, action, ...extra });
  const open = () => setSp((p) => { const n = new URLSearchParams(p); n.set('item', i.key); return n; });
  return (
    <div className={`irow sev-${todo ? 'todo' : i.severity}${sel ? ' sel' : ''}`} onContextMenu={(e) => ctxAdd(e, i.title, itemItems(i, { selected: sel, onSel, onWatch: watch ? undefined : onWatch }))}>
      {admin && <Checkbox className="icheck" checked={sel} onChange={(_, d) => onSel(!!d.checked)} aria-label={`Select ${i.title}`} />}
      <div className="ibody">
        <div className="ihead">
          {todo ? <span className="itag todo">to-do</span> : <button type="button" className={`itag ${i.severity}`} title={`Show only ${i.severity}`} onClick={() => query.toggle(`sev:${i.severity}`)}>{i.severity}</button>}
          <button type="button" className="ititle" onClick={open}>{i.title}</button>
          {i.lowered && <span className="itag lowered" title={`Lowered from ${i.lowered} by the known: ${i.known?.text ?? ''}`}>was {i.lowered}</span>}
          {tag && <span className={`aitag ${tag.tone}`}><SparkleRegular />{tag.text}</span>}
          {todo && due(i.due)}
        </div>
        {i.detail && <div className={`idetail${wide ? ' wide' : ''}`} onClick={() => setWide((w) => !w)} title={wide ? '' : 'Click to show all'}>{i.detail}</div>}
        {i.note && <div className="inote">✎ {i.note}</div>}
        <div className="imeta">
          <button type="button" className="lnk" onClick={() => query.toggle(eq('source', i.source))}>{i.source}</button>
          {host && <> · <button type="button" className="lnk" onClick={() => query.toggle(eq('host', host))}>{host}</button></>}
          {' · '}{todo ? 'added' : 'first'} {ago(i.first_seen)}{!todo && <> · seen {i.count}× · last {ago(i.last_seen)}</>}
        </div>
        {!watch && last && <RunApproval r={last} onRun={onWatch} />}
        {watch && <AiLive rid={watch} onClose={() => onWatch(null)} />}
        {admin && <details className="inotes">
          <summary>Note &amp; history{hist.length > 0 && <span className="muted"> ({hist.length})</span>}</summary>
          <div className="drow">
            <Input size="small" className="grow" value={note} onChange={(_, d) => setNote(d.value)} placeholder="Note (what you did, why it's OK…)" />
            <Button size="small" disabled={!note.trim()} onClick={() => void go('note', { note }).then((r) => r && setNote(''))}>Save note</Button>
            <Button size="small" disabled={!note.trim()} onClick={() => void go('resolve', { note })}>{todo ? 'Done' : 'Resolve'} with note</Button>
            {!todo && <Button size="small" disabled={!note.trim()} onClick={() => void go('mute', { note })}>Mute with note</Button>}
          </div>
          <div className="ihist">{hist.length ? hist.map((h, k) => <div key={k}>{new Date(h.ts * 1000).toLocaleString()} · <b>{h.action}</b>{h.who && h.who !== 'board' && ` · ${h.who}`}{h.note && ` · “${h.note}”`}</div>) : <span className="muted">No history yet.</span>}</div>
        </details>}
      </div>
      <div className="iacts">
        <Tooltip content="Details, AI runs, timeline and related logs" relationship="label"><Button size="small" appearance="subtle" icon={<InfoRegular />} onClick={open} /></Tooltip>
        {hasLogs && <Tooltip content={`This host's logs, last hour`} relationship="label">
          <Button size="small" appearance="subtle" icon={<DocumentSearchRegular />} as="a" href={`/logs?q=${encodeURIComponent(`hostname:"${host}"`)}&r=1h`} /></Tooltip>}
        {admin && <>
          {!todo && b?.mods?.ai && <Tooltip content={`${agent} investigates and tries to fix it`} relationship="label">
            <Button size="small" appearance="subtle" icon={<SparkleRegular />} disabled={!!watch} onClick={() => void startAi(i.key, i.title, agent).then((rid) => rid && onWatch(rid))} /></Tooltip>}
          <Button size="small" appearance="primary" icon={<CheckmarkRegular />} onClick={() => void go('resolve')}>{todo ? 'Done' : 'Resolve'}</Button>
          <Menu><MenuTrigger disableButtonEnhancement><Button size="small" appearance="subtle" icon={<MoreHorizontalRegular />} aria-label="More" /></MenuTrigger>
            <MenuPopover><MenuList>
              {[1, 7, 30].map((n) => <MenuItem key={n} icon={<SnoozeRegular />} onClick={() => void go('snooze', { days: n })}>Snooze {n === 1 ? '1 day' : `${n} days`}</MenuItem>)}
              {!todo && <MenuItem icon={<SpeakerMuteRegular />} onClick={() => void go('mute')}>Mute</MenuItem>}
            </MenuList></MenuPopover></Menu>
        </>}
        <Slot name="item.actions" ctx={{ item: i }} />
      </div>
    </div>
  );
}

/** Snoozed / muted / recently closed: a short row with Reopen. */
export function OtherRow({ i, sel, onSel }: { i: Item; sel: boolean; onSel?: (on: boolean) => void }) {
  const [, setSp] = useSearchParams();
  const b = useStore((s) => s.board);
  const admin = useStore((s) => can.act(s.me?.role));
  const last: RunRow | undefined = b?.ai?.[i.key]?.[0];
  const when = i.state === 'snoozed' && i.snooze_until ? `until ${new Date(i.snooze_until * 1000).toLocaleDateString()} (${left(i.snooze_until)})`
    : i.closed_at ? `closed ${ago(i.closed_at)}` : `last ${ago(i.last_seen)}`;
  return (
    <div className={`irow small sev-${i.kind === 'todo' ? 'todo' : i.severity}${sel ? ' sel' : ''}`} onContextMenu={(e) => ctxAdd(e, i.title, otherItems(i, { selected: sel, onSel }))}>
      {admin && onSel && <Checkbox className="icheck" checked={sel} onChange={(_, d) => onSel(!!d.checked)} aria-label={`Select ${i.title}`} />}
      <div className="ibody">
        <div className="ihead">
          <span className={`itag ${i.kind === 'todo' ? 'todo' : i.severity}`}>{i.kind === 'todo' ? 'to-do' : i.severity}</span>
          <button type="button" className="ititle" onClick={() => setSp((p) => { const n = new URLSearchParams(p); n.set('item', i.key); return n; })}>{i.title}</button>
        </div>
        <div className="imeta">{i.source} · {when}{i.note && <> · ✎ {i.note}</>}</div>
        {last?.summary && <div className="imeta"><SparkleRegular /> {last.summary.split('\n')[0].slice(0, 200)}</div>}
      </div>
      {admin && <div className="iacts"><Button size="small" icon={<ArrowUndoRegular />} onClick={() => void act('/item', { key: i.key, action: 'reopen' })}>Reopen</Button></div>}
    </div>
  );
}

/** Floating bar while items are selected. */
export function BulkBar({ keys, scope, items, onClear }: { keys: string[]; scope: string; items: Item[]; onClear: () => void }) {
  const b = useStore((s) => s.board);
  if (!keys.length) return null;
  const todos = items.filter((i) => keys.includes(i.key) && i.kind === 'todo').length;
  const run = async (action: string, days?: number) => { const r = await act('/items/bulk', { keys, action, days }); if (r) onClear(); };
  return (
    <div className="bulkbar" role="toolbar" aria-label="Selected items">
      <b>{plural(keys.length, 'item')} selected</b>
      {scope === 'open' ? <>
        <Button size="small" appearance="primary" icon={<CheckmarkRegular />} onClick={() => void run('resolve')}>{todos === keys.length ? 'Done' : 'Resolve'}</Button>
        <SnoozeMenu onPick={(d) => void run('snooze', d)} />
        {todos < keys.length && <Button size="small" icon={<SpeakerMuteRegular />} onClick={() => void run('mute')}>Mute</Button>}
        {b?.mods?.ai && todos < keys.length && <Button size="small" icon={<SparkleRegular />} onClick={() => void startAiBulk(keys.slice(0, 20), b.ai_agent || 'The AI agent').then(onClear)}>Resolve with AI{keys.length > 20 ? ' (first 20)' : ''}</Button>}
      </> : <>
        <Button size="small" icon={<ArrowUndoRegular />} onClick={() => void run('reopen')}>Reopen</Button>
        {scope !== 'closed' && <Button size="small" icon={<CheckmarkRegular />} onClick={() => void run('resolve')}>Resolve</Button>}
      </>}
      <span className="spacer" />
      <Button size="small" appearance="subtle" onClick={onClear}>Clear</Button>
    </div>
  );
}
