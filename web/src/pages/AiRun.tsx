import { useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router';
import { Badge, Button, Input, MessageBar, MessageBarBody, Spinner } from '@fluentui/react-components';
import { ArrowLeftRegular, OpenRegular, SparkleRegular } from '@fluentui/react-icons';
import { api, events } from '../api';
import { act } from '../lib/act';
import { confirm } from '../lib/confirm';
import { useStore, can } from '../store';
import { TopBar } from '../components/TopBar';

type Step = { t: 'text'; text: string } | { t: 'tool'; name: string; desc?: string; input?: unknown; out?: unknown; err?: boolean };
type Ask = { id: string; kind: 'ask' | 'tool'; tool: string; action: string; why: string; state: string; decided_by: string };
type Run = {
  key: string; state: 'queued' | 'running' | 'done' | 'failed'; outcome: string; summary: string; err: string; log: Step[];
  group?: { id: string; key: string; title: string; state: string; outcome: string }[]; asks: Ask[];
  runner_ok: boolean; runner_old: boolean; chat: string;
};

const OUT: Record<string, [string, 'success' | 'danger' | 'informative']> = {
  fixed: ['Fixed, check it', 'success'], not_fixed: ["Couldn't fix it", 'danger'], unknown: ['Finished', 'informative'],
};
const big = (s: unknown) => (typeof s === 'string' ? s : JSON.stringify(s, null, 2));
const ANSWER: Record<string, string> = { approved: 'approved', denied: 'denied', expired: 'no answer in time' };

/** One AI run (or combined bulk run): live transcript, the agent's questions waiting for an OK, and the result. */
export function AiRunPage() {
  const { rid = '' } = useParams();
  const agent = useStore((s) => s.board?.ai_agent) || 'The AI';
  const admin = useStore((s) => can.act(s.me?.role));
  const [run, setRun] = useState<Run | null>(null);
  const [err, setErr] = useState('');
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState('');
  const end = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let stop = false, timer: ReturnType<typeof setTimeout> | undefined, n = 0;
    const load = async () => {
      clearTimeout(timer);
      try {
        const d = await api.get<Run>(`/api/ai/${encodeURIComponent(rid)}`);
        if (stop) return;
        setRun(d); setErr('');
        if (d.state === 'done' || d.state === 'failed') return;
      } catch (e) {
        if (stop) return;
        setErr((e as Error).message);
      }
      n++; timer = setTimeout(load, n < 40 ? 1500 : 4000);   // the transcript grows without a board event: follow it
    };
    void load();
    const off = events.on((ev) => { if (ev.t === 'ai') void load(); });
    return () => { stop = true; clearTimeout(timer); off(); };
  }, [rid]);

  const steps = run?.log.length ?? 0;
  useEffect(() => { if (run?.state === 'running') end.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }, [steps, run?.state]);

  const decide = async (a: Ask, decision: 'approve' | 'deny') => {
    if (decision === 'approve' && !(await confirm({ title: 'Approve this?', body: `${agent} goes on and does exactly this:\n\n${(a.action || a.tool).slice(0, 600)}`, ok: 'Approve' }))) return;
    setBusy(a.id);
    await act('/ai/ask/decide', { aid: a.id, decision, note: notes[a.id] ?? '' }, { reload: true });
    setBusy('');
  };

  const pending = run?.asks.some((a) => a.state === 'pending');
  let head: string, note = '', warn = false;
  if (!run) { head = err ? "Can't load this run" : 'Loading…'; note = err; }
  else if (run.state === 'queued') {
    head = `Waiting for ${agent}…`;
    if (!run.runner_ok) { head = "The AI runner isn't running"; warn = true; note = 'The run is queued and starts as soon as a runner checks in. See ai-runner/README.md to start it.'; }
    else if (run.runner_old) { head = 'The AI runner needs an update'; warn = true; note = "This is a combined bulk run, and the runner is too old for those. Replace its runner.py with the board's ai-runner/runner.py and restart it; the run starts then."; }
  } else if (run.state === 'running') { head = `${agent} is working on it…`; note = 'Live transcript below.'; }
  else { head = run.state === 'failed' ? 'Run failed' : (OUT[run.outcome] ?? OUT.unknown)[0]; note = 'The item stays on the board until you press Resolve.'; }
  if (pending) head = `${agent} is waiting for your OK`;
  const active = run && (run.state === 'queued' || run.state === 'running');
  const tone = run?.state === 'failed' ? 'danger' : run && !active ? (OUT[run.outcome] ?? OUT.unknown)[1] : 'informative';

  return (
    <>
      <TopBar><Link className="crumb" to={run ? `/?item=${encodeURIComponent(run.key)}` : '/'}><ArrowLeftRegular /> Needs action</Link></TopBar>
      <div className="page">
        <div className="page-inner">
          <div className="page-head">
            <h1 className="ai-h">{active ? <Spinner size="tiny" /> : <SparkleRegular />}{head}</h1>
            {run?.chat && <Button as="a" href={run.chat} target="_blank" rel="noopener" icon={<OpenRegular />}>Open chat</Button>}
          </div>
          {warn ? <MessageBar intent="warning"><MessageBarBody>{note}</MessageBarBody></MessageBar> : note && <p className="lede">{note}</p>}
          {run && !active && <div className="ai-result">
            <Badge appearance="tint" color={tone}>{run.state === 'failed' ? 'failed' : run.outcome || 'finished'}</Badge>
            {run.summary && <p>{run.summary}</p>}
            {run.err && <p className="msg-err">{run.err}</p>}
          </div>}
          {run?.group && run.group.length > 1 && <div className="panel ai-group">
            <b>Combined run, {run.group.length} items</b>
            {run.group.map((g) => <Link key={g.id} to={`/?item=${encodeURIComponent(g.key)}`}>{g.title}<span className="muted"> · {g.state}{g.outcome ? `, ${g.outcome}` : ''}</span></Link>)}
          </div>}
          {run?.asks.map((a) => a.state !== 'pending'
            ? <div key={a.id} className="ai-done">{a.kind === 'tool' ? 'Tool call' : 'Asked'}: <b>{(a.action || a.tool).split('\n')[0].slice(0, 200)}</b> · {ANSWER[a.state] ?? a.state}{a.decided_by && ` by ${a.decided_by}`}</div>
            : <div key={a.id} className="ai-ask">
                <b><SparkleRegular /> {agent} is waiting for your OK{a.kind === 'tool' && <span className="muted"> (tool call {a.tool})</span>}</b>
                <pre>{a.action || a.tool}</pre>
                {a.why && <p>{a.why}</p>}
                {admin ? <div className="ai-ask-r">
                  <Button appearance="primary" disabled={busy === a.id} onClick={() => void decide(a, 'approve')}>Approve</Button>
                  <Button disabled={busy === a.id} onClick={() => void decide(a, 'deny')}>Deny</Button>
                  <Input value={notes[a.id] ?? ''} onChange={(_, d) => setNotes((n) => ({ ...n, [a.id]: d.value }))} placeholder="Note for the agent (optional)" />
                </div> : <p className="muted">Only admins can answer.</p>}
              </div>)}
          <div className="ai-log">
            {run?.log.map((s, i) => s.t === 'tool'
              ? <div key={i} className="ai-step tool">
                  <div><b>{s.name}</b> <span className="muted">{s.desc}</span></div>
                  {s.input != null && <details><summary>input</summary><pre>{big(s.input)}</pre></details>}
                  {s.out != null && <details className={s.err ? 'er' : ''}><summary>{s.err ? 'error' : 'output'}</summary><pre>{big(s.out)}</pre></details>}
                </div>
              : <div key={i} className="ai-step text">{s.text}</div>)}
            <div ref={end} />
          </div>
        </div>
      </div>
    </>
  );
}
