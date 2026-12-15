import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import { Button, Input, Spinner } from '@fluentui/react-components';
import { DismissRegular, OpenRegular, SparkleRegular } from '@fluentui/react-icons';
import { api, events, plural } from '../api';
import { act } from '../lib/act';
import { confirm } from '../lib/confirm';
import { toast } from '../addons/host';
import { can, store, useStore, type Board } from '../store';

export type Step = { t: 'text'; text: string } | { t: 'tool'; name: string; desc?: string; input?: unknown; out?: unknown; err?: boolean };
export type LiveAsk = { id: string; kind: 'ask' | 'tool'; tool: string; action: string; why: string; state: string; note?: string; timeout: number; decided_by?: string };
export type RunRow = {
  id: string; key: string; state: 'queued' | 'running' | 'done' | 'failed'; outcome: string; summary: string; err: string; who?: string;
  created: number; started?: number | null; finished?: number | null; ask?: string | null; decision?: string | null; decided_by?: string | null;
  approved?: string | null; chat?: string; log?: Step[];
};
export type RunLive = RunRow & {
  log: Step[]; asks: LiveAsk[]; runner_ok: boolean; runner_old: boolean; lead?: string;
  group?: { id: string; key: string; title: string; state: string; outcome: string }[];
};

export const AIO: Record<string, string> = { fixed: 'Fixed by AI: check it', not_fixed: "AI couldn't fix", needs_approval: 'AI asks for your OK', unknown: 'AI finished' };
const ANSWER: Record<string, string> = { approved: 'approved', denied: 'denied', expired: 'no answer in time' };
export const isLive = (r?: { state: string } | null) => !!r && (r.state === 'queued' || r.state === 'running');
const big = (s: unknown) => (typeof s === 'string' ? s : JSON.stringify(s, null, 2));
const useAgent = () => useStore((s) => s.board?.ai_agent) || 'The AI agent';

/** The item's AI tag: what its latest run is doing or ended with. */
export function aiTag(b: Board | null, key: string): { text: string; tone: string } | null {
  const r: RunRow | undefined = b?.ai?.[key]?.[0];
  if (!r) return null;
  if (b?.ai_live?.some((a: { key: string }) => a.key === key)) return { text: 'AI waiting for OK', tone: 'ask' };
  if (isLive(r)) return { text: r.state === 'queued' ? 'AI queued' : 'AI working', tone: 'busy' };
  if (r.state === 'failed') return { text: 'AI failed', tone: 'failed' };
  return { text: { fixed: 'AI fixed', not_fixed: "AI couldn't fix", needs_approval: 'AI asks OK' }[r.outcome] ?? 'AI done', tone: r.outcome || 'unknown' };
}

/** Resolve with AI for one item (asks first). */
export async function startAi(key: string, title: string, agent: string): Promise<string | null> {
  if (!(await confirm({ title: `Resolve with AI: ${title}?`, body: `${agent} investigates on your servers and tries to fix it. The run streams in under the item.\n\nThis uses ${agent}'s usage.`, ok: 'Start' }))) return null;
  if ('Notification' in window && Notification.permission === 'default') void Notification.requestPermission().catch(() => {});
  const r = await act('/ai/start', { key }, { quiet: true });
  return (r?.id as string) ?? null;
}

/** Bulk: one combined run for several items. */
export async function startAiBulk(keys: string[], agent: string) {
  if (!(await confirm({ title: `Resolve ${plural(keys.length, 'item')} with AI?`, body: `${agent} looks at them together in one run (shared causes get fixed once).\n\nThis uses ${agent}'s usage.`, ok: 'Start' }))) return;
  const r = await act('/ai/start/bulk', { keys }, { quiet: true });
  if (!r) return;
  const sk = (r.skipped as string[] | undefined)?.length ?? 0;
  toast(`AI run started for ${plural(Object.keys((r.runs as object) ?? {}).length, 'item')}${sk ? ` · ${sk} skipped (already running or a to-do)` : ''}`, 'success');
}

function Countdown({ to }: { to: number }) {
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick((n) => n + 1), 1000); return () => clearInterval(t); }, []);
  const s = Math.max(0, Math.round(to - Date.now() / 1000));
  return <>{s >= 60 ? `${Math.floor(s / 60)} min${s % 60 ? ` ${s % 60} s` : ''}` : `${s} s`}</>;
}

/** Live approvals: the run is waiting on a person right now. Answered ones shrink to one line. */
export function LiveAsks({ asks }: { asks: LiveAsk[] }) {
  const agent = useAgent();
  const admin = useStore((s) => can.act(s.me?.role));
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState('');
  const decide = async (a: LiveAsk, decision: 'approve' | 'deny') => {
    if (decision === 'approve' && !(await confirm({ title: 'Approve this now?', body: `${a.action || a.tool}\n\n${agent} goes on and does exactly this, on your servers.`, ok: 'Approve' }))) return;
    setBusy(a.id);
    const r = await act('/ai/ask/decide', { aid: a.id, decision, note: notes[a.id] ?? '' }, { quiet: true });
    if (r) toast(decision === 'approve' ? 'Approved: the run goes on' : 'Denied: the agent skips it', decision === 'approve' ? 'success' : 'info');
    setBusy('');
  };
  return <>{asks.map((a) => a.state !== 'pending'
    ? <div key={a.id} className="ai-done">{a.kind === 'tool' ? 'Tool call' : 'Asked'}: <b>{(a.action || a.tool).split('\n')[0].slice(0, 200)}</b> · {ANSWER[a.state] ?? a.state}{a.decided_by && ` by ${a.decided_by}`}{a.note && ` (“${a.note}”)`}</div>
    : <div key={a.id} className="ai-ask live">
        <div className="aqh"><span className="lv">LIVE</span><b>{agent} is waiting for your OK</b>
          <span className="muted">{a.kind === 'tool' ? `tool call ${a.tool}` : 'asked'} · auto-deny in <Countdown to={a.timeout} /></span></div>
        <pre>{a.action || a.tool}</pre>
        {a.why && <p>{a.why}</p>}
        {admin ? <div className="ai-ask-r">
          <Button size="small" appearance="primary" disabled={busy === a.id} onClick={() => void decide(a, 'approve')}>Approve</Button>
          <Button size="small" disabled={busy === a.id} onClick={() => void decide(a, 'deny')}>Deny</Button>
          <Input size="small" value={notes[a.id] ?? ''} onChange={(_, d) => setNotes((n) => ({ ...n, [a.id]: d.value }))} placeholder="Note for the agent (optional)" />
        </div> : <p className="muted">Only admins can answer.</p>}
      </div>)}</>;
}

/** Old-style runs that ended asking for an OK: Approve starts a new run that does exactly that. */
export function RunApproval({ r, onRun }: { r: RunRow; onRun?: (rid: string) => void }) {
  const agent = useAgent();
  const admin = useStore((s) => can.act(s.me?.role));
  const [busy, setBusy] = useState(false);
  if (r.outcome !== 'needs_approval' || !r.ask || r.state !== 'done') return null;
  if (r.decision) return <div className="ai-done">Asked to: <b>{r.ask}</b> · {r.decision === 'approved' ? 'approved' : 'denied'}{r.decided_by && ` by ${r.decided_by}`}</div>;
  const decide = async (yes: boolean) => {
    if (!(await confirm(yes ? { title: 'Approve this action?', body: `${r.ask}\n\n${agent} starts a new run that does exactly this, on your servers. It uses ${agent}'s usage.`, ok: 'Approve' }
      : { title: 'Deny this action?', body: r.ask ?? '', ok: 'Deny' }))) return;
    setBusy(true);
    const res = await act('/ai/decide', { rid: r.id, decision: yes ? 'approve' : 'deny' }, { quiet: true });
    setBusy(false);
    if (res?.id) onRun?.(res.id as string);
  };
  return (
    <div className="ai-ask">
      <div className="aqh"><SparkleRegular /><b>{agent} asks for your OK</b></div>
      <pre>{r.ask}</pre>
      {admin && <div className="ai-ask-r">
        <Button size="small" appearance="primary" disabled={busy} onClick={() => void decide(true)}>Approve</Button>
        <Button size="small" disabled={busy} onClick={() => void decide(false)}>Deny</Button>
        <span className="muted">Approve starts a new run that does exactly this.</span>
      </div>}
    </div>
  );
}

export function Steps({ log }: { log: Step[] }) {
  if (!log.length) return <div className="muted">No steps recorded.</div>;
  return <div className="ai-steps">{log.map((s, i) => s.t === 'text'
    ? <div key={i} className="ai-step text">{s.text}</div>
    : <details key={i} className={`ai-step tool${s.err ? ' er' : ''}`}>
        <summary><b>{s.name}</b> <span className="muted">{s.desc || big(s.input ?? '').split('\n')[0].slice(0, 160)}</span></summary>
        {s.input != null && <pre>{big(s.input)}</pre>}
        {s.out != null && <pre className="out">{big(s.out)}</pre>}
      </details>)}</div>;
}

/** Poll a run while it's going (plus on every 'ai' server event). */
export function useRun(rid: string | null) {
  const [run, setRun] = useState<RunLive | null>(null);
  useEffect(() => {
    if (!rid) { setRun(null); return; }
    let stop = false, timer: ReturnType<typeof setTimeout> | undefined, gone = 0;
    const load = async () => {
      clearTimeout(timer);
      try {
        const d = await api.get<RunLive>(`/api/ai/${encodeURIComponent(rid)}`);
        if (stop) return;
        setRun(d);
        if (!isLive(d)) { void store.loadBoard(); return; }
      } catch { if (++gone > 20) return; }
      if (!stop) timer = setTimeout(load, 1500);
    };
    void load();
    const off = events.on((ev) => { if (ev.t === 'ai') void load(); });
    return () => { stop = true; clearTimeout(timer); off(); };
  }, [rid]);
  return run;
}

/** The live box under an item while its AI run goes (and its result once done). */
export function AiLive({ rid, onClose }: { rid: string; onClose: () => void }) {
  const agent = useAgent();
  const run = useRun(rid);
  const nav = useNavigate();
  if (!run) return <div className="ailive"><div className="hd"><Spinner size="extra-tiny" /><b>{agent}</b><span>Loading the run…</span></div></div>;
  const live = isLive(run), grp = run.group && run.group.length > 1 ? run.group : null;
  const tools = run.log.filter((x) => x.t === 'tool').length;
  const lead = grp?.find((g) => g.id === run.lead);
  const state = live
    ? run.state === 'queued'
      ? run.runner_old ? 'Waiting: the AI runner is too old for combined runs. Update it (Features › AI).' : run.runner_ok ? 'Waiting for the runner…' : "The AI runner is offline; the run starts when it's back."
      : `working · ${plural(tools, 'step')}`
    : run.state === 'failed' ? 'run failed' : AIO[run.outcome] ?? 'finished';
  const go = (k: string) => nav(`/?item=${encodeURIComponent(k)}`);
  const head = (
    <div className="hd">{live ? <Spinner size="extra-tiny" /> : <SparkleRegular />}<b>{agent}</b>
      <span>{state}{grp && ` · one combined run for ${grp.length} items`}{live && ` · uses ${agent}'s usage`}</span>
      <Link className="lnk" to={`/ai/${encodeURIComponent(run.lead || rid)}`}>Transcript</Link>
      <Button size="small" appearance="subtle" icon={<DismissRegular />} aria-label="Hide" title="Hide (the run keeps going)" onClick={onClose} />
    </div>
  );
  if (grp && run.lead && run.lead !== rid) {   // combined run: the transcript streams under the lead item
    return <div className="ailive">{head}
      {live ? <p className="muted">This item is in a combined run with {plural(grp.length - 1, 'other')}. The transcript streams in under <button type="button" className="aigo" onClick={() => lead && go(lead.key)}>{lead?.title}</button>.</p>
        : <><RunApproval r={{ ...run, id: rid }} />{(run.summary || run.err) && <p className={run.err && !run.summary ? 'msg-err' : 'pre'}>{run.summary || run.err}</p>}</>}
    </div>;
  }
  return (
    <div className="ailive">{head}
      {grp && <div className="aigrp">{grp.map((g) => <button key={g.id} type="button" className={`aigo ${g.state === 'failed' ? 'failed' : g.outcome}`} onClick={() => go(g.key)}>{g.title}</button>)}</div>}
      {run.approved && <div className="ai-done">Carrying out what was approved: <b>{run.approved}</b></div>}
      <LiveAsks asks={run.asks} />
      {live ? <>{run.log.length ? <Steps log={run.log.slice(-6)} /> : <p className="think">Getting the incident context…</p>}<span className="car" /></>
        : <><RunApproval r={{ ...run, id: rid }} />
            {(run.summary || run.err) && <p className={run.err && !run.summary ? 'msg-err' : 'pre'}>{run.summary || run.err}</p>}
            <details><summary>Full log: {plural(tools, 'step')}</summary><Steps log={run.log} /></details></>}
    </div>
  );
}

/** A finished (or older) run in the item drawer's history. */
export function RunCard({ r, onRun }: { r: RunRow; onRun?: (rid: string) => void }) {
  const live = isLive(r), o = r.state === 'failed' ? 'failed' : r.outcome;
  const head = live ? (r.state === 'queued' ? 'Waiting for the runner…' : 'AI is working on it') : r.state === 'failed' ? 'AI run failed' : AIO[r.outcome] ?? 'AI finished';
  const t0 = r.started || r.created, dur = r.finished && r.started ? ` · ${((r.finished - r.started) / 60).toFixed(1)} min` : '';
  const steps = (r.log ?? []).filter((x) => x.t === 'tool').length;
  return (
    <div className={`airun ${o}`}>
      <div className="ah"><SparkleRegular /><b>{head}</b><span className="muted">{new Date(t0 * 1000).toLocaleString()}{dur}{r.who && ` · started by ${r.who}`}</span>
        <span className="spacer" />
        <Button size="small" as="a" href={`/ai/${encodeURIComponent(r.id)}`} target="_blank" icon={<OpenRegular />}>Transcript</Button>
        {r.chat && <Button size="small" as="a" href={r.chat} target="_blank" rel="noopener" icon={<OpenRegular />}>Chat</Button>}
      </div>
      {r.approved && <div className="ai-done">Carrying out what was approved: <b>{r.approved}</b></div>}
      <RunApproval r={r} onRun={onRun} />
      {(r.summary || r.err) && <p className="pre">{r.summary || r.err}</p>}
      {r.log && !live && <details><summary>Full log: {plural(steps, 'step')}</summary><Steps log={r.log} /></details>}
    </div>
  );
}

/** App-wide: a new live question from the agent → toast, desktop notification when hidden, title flash. */
export function AskWatcher() {
  const asks = useStore((s) => s.board?.ai_live) as { id: string; key: string; title: string; action: string; tool: string }[] | undefined;
  const agent = useAgent();
  const nav = useNavigate();
  const seen = useRef<Set<string> | null>(null);
  useEffect(() => {
    if (!asks) return;
    if (!seen.current) { seen.current = new Set(asks.map((a) => a.id)); return; }   // the ones already waiting at load aren't news
    for (const a of asks) {
      if (seen.current.has(a.id)) continue;
      seen.current.add(a.id);
      toast(`✦ ${agent} asks for your OK: ${a.title}`, 'warning');
      if (document.hidden && 'Notification' in window && Notification.permission === 'granted') {
        try { const n = new Notification(`${agent} asks for your OK`, { body: (a.action || a.tool).slice(0, 180), tag: `lw-ask-${a.id}` }); n.onclick = () => { window.focus(); nav(`/?item=${encodeURIComponent(a.key)}`); n.close(); }; } catch { /* no notifications */ }
      }
      if (document.hidden) {
        const t0 = document.title; let n = 0;
        const t = setInterval(() => { document.title = n++ % 2 ? t0 : '✦ AI asks for your OK'; if (!document.hidden) { clearInterval(t); document.title = t0; } }, 1000);
      }
    }
  }, [asks, agent, nav]);
  return null;
}

