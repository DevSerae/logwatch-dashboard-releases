import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router';
import { Badge, Button, DrawerBody, DrawerHeader, DrawerHeaderTitle, Input, Menu, MenuItem, MenuList, MenuPopover, MenuTrigger, OverlayDrawer, Spinner } from '@fluentui/react-components';
import { CheckmarkRegular, DismissRegular, OpenRegular, SnoozeRegular, SparkleRegular, SpeakerMuteRegular, ArrowUndoRegular, BookmarkRegular } from '@fluentui/react-icons';
import { ago, api, events, isoTs } from '../api';
import { act } from '../lib/act';
import { knownFromItem } from './KnownDialog';
import { can, useStore, type Item } from '../store';
import { AiLive, RunCard, isLive, startAi, type RunRow } from './Ai';

type Detail = {
  item: Item & { state: string; due?: string | null; closed_at?: number | null }; hist: { ts: number; action: string; note: string; who: string }[];
  tokens: string[]; query: string; logs: { ts: string; host: string; msg: string }[]; ai: RunRow[]; ai_on: boolean;
};
const STATE_TONE: Record<string, 'brand' | 'warning' | 'subtle' | 'success'> = { open: 'brand', snoozed: 'warning', muted: 'subtle', resolved: 'success', closed: 'success' };

/** Everything about one item: opened by ?item=<key> from anywhere (rows, palette, links). */
export function ItemDrawer() {
  const [sp, setSp] = useSearchParams();
  const key = sp.get('item');
  const admin = useStore((s) => can.act(s.me?.role));
  const agent = useStore((s) => s.board?.ai_agent) || 'The AI agent';
  const boardAt = useStore((s) => s.boardAt);
  const [d, setD] = useState<Detail | null>(null);
  const [err, setErr] = useState('');
  const [note, setNote] = useState('');
  const [liveRid, setLiveRid] = useState<string | null>(null);

  useEffect(() => { setD(null); setErr(''); setNote(''); setLiveRid(null); }, [key]);
  useEffect(() => {
    if (!key) return;
    let stop = false;
    api.get<Detail>(`/api/item?key=${encodeURIComponent(key)}`).then((r) => {
      if (stop) return;
      setD(r); setErr('');
      const top = r.ai[0];
      if (isLive(top)) setLiveRid(top.id);
    }, (e: Error) => { if (!stop) setErr(e.message); });
    return () => { stop = true; };
  }, [key, boardAt]);
  useEffect(() => events.on((ev) => { if (ev.t === 'ai' && key) void api.get<Detail>(`/api/item?key=${encodeURIComponent(key)}`).then(setD, () => {}); }), [key]);

  const close = () => { const n = new URLSearchParams(sp); n.delete('item'); setSp(n, { replace: true }); };
  const it = d?.item, todo = it?.kind === 'todo', open = it?.state === 'open';
  const go = (action: string, extra: Record<string, string | number> = {}) => act('/item', { key: key!, action, ...extra });

  return (
    <OverlayDrawer open={!!key} position="end" size="medium" onOpenChange={(_, s) => { if (!s.open) close(); }} className="idrawer">
      <DrawerHeader>
        <DrawerHeaderTitle action={<Button appearance="subtle" aria-label="Close" icon={<DismissRegular />} onClick={close} />}>
          {it ? <span className="dtitle"><span className={`dot ${it.severity}`} />{it.title}</span> : err ? "Can't load this item" : 'Loading…'}
        </DrawerHeaderTitle>
        {it && <div className="dmeta">
          {todo ? <Badge appearance="tint" color="brand">to-do</Badge> : <Badge appearance="tint" className={`sevb ${it.severity}`}>{it.severity}</Badge>}
          <Badge appearance="outline">{it.source}</Badge>
          <Badge appearance="tint" color={STATE_TONE[it.state] ?? 'subtle'}>{it.state}</Badge>
          <span className="muted">{todo ? 'added' : 'first'} {ago(it.first_seen)}{!todo && ` · seen ${it.count}× · last ${ago(it.last_seen)}`}</span>
        </div>}
      </DrawerHeader>
      <DrawerBody>
        {!d ? (err ? <p className="msg-err">{err}</p> : <Spinner size="small" />) : <div className="dbody">
          {it!.detail && <p className="pre ddetail">{it!.detail}</p>}
          {it!.due && <p className="muted">Due {it!.due}</p>}
          {it!.note && <p className="dnote">✎ {it!.note}</p>}
          {admin && <>
            <div className="drow">
              <Input value={note} onChange={(_, v) => setNote(v.value)} placeholder="Add a note…" className="grow" />
              <Button disabled={!note.trim()} onClick={() => void go('note', { note }).then((r) => { if (r) setNote(''); })}>Save note</Button>
            </div>
            <div className="drow">
              {open ? <>
                <Button appearance="primary" icon={<CheckmarkRegular />} onClick={() => void go('resolve', { note }).then((r) => { if (r) close(); })}>{todo ? 'Done' : 'Resolve'}</Button>
                <Menu><MenuTrigger disableButtonEnhancement><Button icon={<SnoozeRegular />}>Snooze</Button></MenuTrigger>
                  <MenuPopover><MenuList>{[1, 7, 30].map((n) => <MenuItem key={n} onClick={() => void go('snooze', { days: n, note })}>{n === 1 ? '1 day' : `${n} days`}</MenuItem>)}</MenuList></MenuPopover></Menu>
                {!todo && <Button icon={<SpeakerMuteRegular />} onClick={() => void go('mute', { note })}>Mute</Button>}
                {!todo && d.ai_on && <Button icon={<SparkleRegular />} disabled={!!liveRid} onClick={() => void startAi(key!, it!.title, agent).then((rid) => rid && setLiveRid(rid))}>Resolve with AI</Button>}
              </> : <Button icon={<ArrowUndoRegular />} onClick={() => void go('reopen')}>Reopen</Button>}
              {!todo && it && <Button icon={<BookmarkRegular />} onClick={() => { knownFromItem(it); close(); }}>Mark as known…</Button>}
            </div>
          </>}
          {liveRid && <AiLive rid={liveRid} onClose={() => setLiveRid(null)} />}
          {d.ai.filter((r) => r.id !== liveRid).length > 0 && <section>
            <h3>AI runs</h3>
            {d.ai.filter((r) => r.id !== liveRid).map((r) => <RunCard key={r.id} r={r} onRun={setLiveRid} />)}
          </section>}
          <section>
            <h3>Timeline</h3>
            <ul className="tline">{d.hist.map((h, i) => (
              <li key={i} className={h.action}><b>{h.action}</b> <span className="muted" title={isoTs(h.ts)}>{new Date(h.ts * 1000).toLocaleString()}{h.who && h.who !== 'board' && ` · ${h.who}`}</span>{h.note && <div className="muted">“{h.note}”</div>}</li>
            ))}{!d.hist.length && <li className="muted">No history.</li>}</ul>
          </section>
          <section>
            <div className="sec-h"><h3>Related log lines</h3>{d.tokens.length > 0 && <span className="muted">mentioning {d.tokens.join(', ')}</span>}
              <span className="spacer" />{d.query && <Button size="small" as="a" href={`/logs?q=${encodeURIComponent(d.query)}`} icon={<OpenRegular />}>Open in Log explorer</Button>}</div>
            {!d.tokens.length ? <p className="muted">Nothing to search for: no IP or host name in this item.</p>
              : !d.logs.length ? <p className="muted">No log lines in that window.</p>
              : <div className="dlogs">{d.logs.map((l, i) => <div key={i}><span className="mono muted">{String(l.ts).slice(11, 19)}</span><b>{l.host}</b><span className="mono">{l.msg}</span></div>)}</div>}
          </section>
        </div>}
      </DrawerBody>
    </OverlayDrawer>
  );
}

