import { useEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { Button, Tooltip } from '@fluentui/react-components';
import { DismissRegular, SparkleRegular } from '@fluentui/react-icons';
import { api, ApiError } from '../api';
import { useStore } from '../store';

type St = { label: string; text: string; shown: number; done: boolean; err: string };
const flat = (t: string) => t.replace(/[ \t]+/g, ' ').replace(/\s*\n\s*/g, '\n').trim();

/** Light markdown from the model: bullet lists and **bold**. */
function Md({ text, caret }: { text: string; caret: boolean }) {
  const ls = text.split('\n').map((l) => l.trim()).filter(Boolean);
  if (!ls.length) return caret ? <p className="think">Reading<span className="car" /></p> : null;
  const out: ReactNode[] = []; let ul: ReactNode[] = [];
  const inline = (s: string) => s.split(/\*\*(.+?)\*\*/g).map((p, i) => (i % 2 ? <b key={i}>{p}</b> : p));
  ls.forEach((l, i) => {
    const li = /^[-*•]\s/.test(l), c = <>{inline(li ? l.replace(/^[-*•]\s+/, '') : l)}{caret && i === ls.length - 1 && <span className="car" />}</>;
    if (li) ul.push(<li key={i}>{c}</li>);
    else { if (ul.length) { out.push(<ul key={`u${i}`}>{ul}</ul>); ul = []; } out.push(<p key={i}>{c}</p>); }
  });
  if (ul.length) out.push(<ul key="u">{ul}</ul>);
  return <>{out}</>;
}

export type BriefReq =
  | { k: 'section'; title: string; what: string; filter?: string; from: RefObject<HTMLElement | null> | (() => string) }
  | { k: 'edge' | 'traffic'; r: string; filter?: string; label: string };

/** "✦ AI brief" for a section: the button plus the answer box (place `box` under the section header). */
export function useBrief(req: () => BriefReq) {
  const [st, setSt] = useState<St | null>(null);
  const run = useRef(0);
  const agent = useStore((s) => s.board?.ai_agent) || 'the AI';
  const on = useStore((s) => !!s.board?.mods?.ai);
  useEffect(() => () => { run.current++; }, []);

  const start = async () => {
    const me = ++run.current, q = req(), f = (q.filter ?? '').trim();
    const body: Record<string, string> = { k: q.k, f };
    let label: string;
    if (q.k === 'section') {
      const raw = typeof q.from === 'function' ? q.from() : (q.from.current?.innerText ?? '');
      label = [q.title, f].filter(Boolean).join(' · ');
      Object.assign(body, { title: q.title, what: q.what, text: flat(raw).slice(0, 15000) || q.title });
    } else {
      label = q.label;
      Object.assign(body, { r: q.r, tz: String(-new Date().getTimezoneOffset()) });
    }
    const s: St = { label, text: '', shown: 0, done: false, err: '' };
    const paint = () => { if (me === run.current) setSt({ ...s }); };
    paint();
    let bid: string;
    try { bid = (await api.form<{ id: string }>('/api/brief', body)).id; }
    catch (e) { s.err = `Couldn't start the brief: ${e instanceof ApiError ? e.message : String(e)}`; s.done = true; paint(); return; }
    void (async () => {
      while (me === run.current && !s.done) {
        await new Promise((r) => setTimeout(r, 450));
        try {
          const r = await api.get<{ state: string; text: string; err: string }>(`/api/brief/${bid}`);
          if (r.text) s.text = r.text;
          if (r.state === 'failed') s.err = r.err || 'The brief failed.';
          if (r.state === 'done' || r.state === 'failed') s.done = true;
        } catch { /* keep trying */ }
      }
    })();
    // type the answer out as it streams in
    const step = () => {
      if (me !== run.current) return;
      if (s.shown < s.text.length) s.shown = Math.min(s.text.length, s.shown + Math.max(1, Math.ceil((s.text.length - s.shown) / 25)));
      paint();
      if (!(s.done && s.shown >= s.text.length)) setTimeout(step, 28);
    };
    step();
  };

  const busy = !!st && !(st.done && st.shown >= st.text.length);
  const button = on ? (
    <Tooltip content={`A short AI summary of what this section shows (filters apply). Uses ${agent}'s usage.`} relationship="description">
      <Button size="small" appearance="subtle" className="aib" icon={<SparkleRegular />} disabled={busy} onClick={() => void start()}>AI brief</Button>
    </Tooltip>
  ) : null;
  const box = st ? (
    <div className="aibrief" aria-live="polite">
      <div className="hd"><SparkleRegular /><b>AI brief</b><span>{st.label}</span>
        <Button size="small" appearance="subtle" icon={<DismissRegular />} aria-label="Close" onClick={() => { run.current++; setSt(null); }} /></div>
      <div className="tx"><Md text={st.text.slice(0, st.shown)} caret={busy} />{st.err && !busy && <p className="msg-err">{st.err}</p>}</div>
    </div>
  ) : null;
  return { button, box };
}
