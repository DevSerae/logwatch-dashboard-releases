import { useEffect, useState } from 'react';
import { Button, Spinner } from '@fluentui/react-components';
import { DismissRegular } from '@fluentui/react-icons';
import { api } from '../../api';

type Run = { from: number; to: number; n: number; code: number | null; err: string; why: string; back?: number };
type Slot = {
  target: string; t0: number; t1: number; n: number; fails: number; probes: [number, number][]; runs: Run[]; p50: number | null; base: number | null;
  others: { target: string; n: number }[]; maint: { target: string; start: number; end: number; note: string }[];
  events: { ts: number; source: string; severity: string; title: string }[]; cause: string; hints: string[];
};
const hms = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const hm = (ts: number) => hms(ts).slice(0, 5);

/** What happened inside one half-hour bar: every probe, failure runs, a guessed cause, and what else broke then. */
export function SlotBox({ target, t0, onClose }: { target: string; t0: number; onClose: () => void }) {
  const [d, setD] = useState<Slot | null>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    let on = true; setD(null); setErr('');
    api.get<Slot>(`/api/uptime/slot?target=${encodeURIComponent(target)}&t0=${t0}`).then((x) => on && setD(x)).catch((e) => on && setErr(String(e.message || e)));
    return () => { on = false; };
  }, [target, t0]);
  const down = d && d.n > 0 && d.fails === d.n;
  const many = d ? new Set(d.runs.map((r) => r.why)).size > 1 : false;
  return (
    <div className={`uslot${down ? ' d' : ''}`}>
      <Button className="x" size="small" appearance="subtle" icon={<DismissRegular />} aria-label="Close" onClick={onClose} />
      {err ? <span className="muted">Couldn't load the probes ({err}).</span> : !d ? <Spinner size="tiny" label="Loading probes…" labelPosition="after" /> : (
        <>
          <div className="hd"><b>{down ? 'Down' : 'Partial'} · {hm(d.t0)}–{hm(d.t1)}</b>
            <span className="muted">{d.target} · {d.fails} of {d.n} probes failed · {d.p50 ? `median ${Math.round(d.p50)} ms${d.base ? ` (usually ${Math.round(d.base)} ms)` : ''}` : 'no successful answers'}</span></div>
          <div className="cause"><span>Possible cause:</span> {d.cause || 'Unknown.'}</div>
          {d.hints.length > 0 && <ul>{d.hints.map((h, i) => <li key={i}>{h}</li>)}</ul>}
          <div className="tl" title="Every probe in this half hour">
            {d.probes.map(([ts, ok], i) => <i key={i} className={ok ? '' : 'f'} style={{ left: `${Math.min((ts - d.t0) / 18, 100 - 100 / 30).toFixed(2)}%` }} title={`${hms(ts)} · ${ok ? 'ok' : 'failed'}`} />)}
          </div>
          <div className="tle"><span>{hm(d.t0)}</span><span>{hm(d.t1)}</span></div>
          {d.runs.length > 0 && <><div className="sub2">Failures</div>{d.runs.map((r, i) => (
            <div className="run" key={i}>
              <div><span className="mono">{hms(r.from)}{r.n > 1 ? `–${hms(r.to)}` : ''}</span> · <b>{r.n}× {r.code ? `HTTP ${r.code}` : (r.err || 'fail').split(':')[0]}</b>{r.back ? <span className="muted"> · back {hms(r.back)}</span> : null}</div>
              {many && <div className="e">{r.why}</div>}
              {r.err && !r.code && <div className="mono muted e">{r.err}</div>}
            </div>))}</>}
          {d.maint.length > 0 && <><div className="sub2">Maintenance</div><ul>{d.maint.map((m, i) => <li key={i}>{hm(m.start)}–{hm(m.end)} · {m.target}{m.note ? ` · ${m.note}` : ''}</li>)}</ul></>}
          {d.others.length > 0 && <><div className="sub2">Failing at the same time</div><ul>{d.others.map((o) => <li key={o.target}>{o.target} <span className="muted">· {o.n}×</span></li>)}</ul></>}
          {d.events.length > 0 && <><div className="sub2">Events around it</div><ul>{d.events.map((e, i) => <li key={i}><span className="mono">{hm(e.ts)}</span> <span className={`dot ${e.severity}`} /> {e.title} <span className="muted">· {e.source}</span></li>)}</ul></>}
        </>
      )}
    </div>
  );
}
