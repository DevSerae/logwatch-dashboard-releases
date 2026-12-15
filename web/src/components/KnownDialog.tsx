import { useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import { Button, Checkbox, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle, Dropdown, Field, Input, Option, Radio, RadioGroup, Spinner, Switch, Textarea, ToggleButton } from '@fluentui/react-components';
import { ago, api } from '../api';
import { actJson } from '../lib/act';
import { ACTION_HINT, ACTION_TXT, DAYS, SEVS, hasRule, logObj, matches, type Action, type Known, type Rule, type Scope, type Sev, type Timing } from '../lib/knowns';
import type { LogLine } from '../lib/logsql';

// "Mark as known…": one dialog for adding and editing knowns, opened from the Knowns list, an item, an event or a log
// line. It previews what the rule covers as you type.

type Draft = { id?: number; text: string; rule: Rule; action: Action; lower_to: Sev; scope: Scope[]; timing: Timing; enabled: boolean };
type Open = { draft: Draft; logs?: LogLine[]; title: string };
type Preview = { items: { key: string; title: string; severity: string; source: string; state: string }[]; items_n: number; events: { title: string; source: string; n: number; last: number }[]; events_n: number };

let cur: Open | null = null;
const ls = new Set<() => void>();
const set = (o: Open | null) => { cur = o; for (const l of ls) l(); };

const blank = (): Draft => ({ text: '', rule: {}, action: 'expected', lower_to: 'info', scope: ['items'], timing: { kind: 'always' }, enabled: true });

/** Open the dialog: a new known prefilled from what it was opened on, or an existing one to edit. logs: the log lines
 *  on screen, to count what a logs rule would hide. */
export function markKnown(pre: Partial<Draft> = {}, opts: { logs?: LogLine[]; title?: string } = {}) {
  const d = { ...blank(), ...pre, rule: { ...(pre.rule ?? {}) } };
  set({ draft: d, logs: opts.logs, title: opts.title ?? (d.id ? 'Edit known' : 'Mark as known') });
}
export const editKnown = (k: Known) => markKnown({ id: k.id, text: k.text, rule: k.rule, action: k.action, lower_to: k.lower_to, scope: k.scope, timing: k.timing, enabled: k.enabled });

/** Prefills for "Mark as known…" on an item, an event row or a log line. */
export const knownFromItem = (i: { key: string; source: string; title: string }) => markKnown({ text: `${i.title}: expected`, rule: { source: i.source, key: i.key }, scope: ['items'] });
export const knownFromEvent = (e: { source: string; title: string }) => markKnown({ text: `${e.title}: expected, not a problem`, rule: { source: e.source, text: e.title }, scope: ['events', 'items'] });
export const knownFromLog = (x: LogLine, logs?: LogLine[]) => {
  const msg = String(x._msg ?? '').replace(/\s+/g, ' ').trim();
  // the stable start of the message (numbers, IPs and ids vary between lines)
  const text = msg.split(/[0-9]/)[0].trim().slice(0, 80) || msg.slice(0, 80);
  markKnown({ text: `${x.app_name || 'This'} log noise: expected`, rule: { source: x.app_name || x.type || undefined, host: x.hostname || x.host || x.node || undefined, text }, scope: ['logs'], action: 'suppress' }, { logs });
};

const localInput = (t: number) => { const d = new Date(t * 1000); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };

export function KnownHost() {
  const o = useSyncExternalStore((l) => { ls.add(l); return () => { ls.delete(l); }; }, () => cur);
  if (!o) return null;
  return <KnownForm key={`${o.draft.id ?? 'new'}-${o.title}`} o={o} close={() => set(null)} />;
}

function KnownForm({ o, close }: { o: Open; close: () => void }) {
  const [d, setD] = useState<Draft>(o.draft);
  const [pv, setPv] = useState<Preview | null>(null), [pvErr, setPvErr] = useState(''), [busy, setBusy] = useState(false), [saving, setSaving] = useState(false);
  const up = (p: Partial<Draft>) => setD((x) => ({ ...x, ...p }));
  const rule = (p: Partial<Rule>) => setD((x) => ({ ...x, rule: { ...x.rule, ...p } }));
  const scope = (s: Scope, on: boolean) => setD((x) => ({ ...x, scope: on ? [...new Set([...x.scope, s])] : x.scope.filter((y) => y !== s) }));
  const ruled = hasRule(d.rule);

  // live preview (debounced): what it covers on the board now
  const sig = JSON.stringify([d.rule, d.scope]);
  useEffect(() => {
    if (!ruled) { setPv(null); setPvErr(''); return; }
    setBusy(true);
    const t = setTimeout(() => {
      api.post<Preview>('/api/knowns/preview', { ...d, text: d.text || 'preview' })
        .then((r) => { setPv(r); setPvErr(''); }, (e) => { setPv(null); setPvErr((e as Error).message); })
        .finally(() => setBusy(false));
    }, 350);
    return () => clearTimeout(t);
  }, [sig]); // eslint-disable-line react-hooks/exhaustive-deps
  const logsN = useMemo(() => (o.logs && ruled && d.scope.includes('logs') ? o.logs.filter((x) => matches(d.rule, logObj(x))).length : null), [o.logs, sig]); // eslint-disable-line react-hooks/exhaustive-deps

  const save = async () => {
    setSaving(true);
    const r = await actJson('post', '/api/knowns', d);
    setSaving(false);
    if (r) close();
  };
  const t = d.timing;
  const reason = !d.text.trim() ? 'Write the fact first' : !ruled && d.action !== 'expected' ? 'Say what it covers' : !d.scope.length ? 'Pick where it applies' : '';

  return (
    <Dialog open onOpenChange={(_, x) => { if (!x.open) close(); }}>
      <DialogSurface className="kdlg">
        <DialogBody>
          <DialogTitle>{o.title}</DialogTitle>
          <DialogContent className="kdlg-c">
            <Field label="The fact" hint="In your words. AI runs and briefs are told it and treat it as true.">
              <Textarea value={d.text} maxLength={500} resize="vertical" onChange={(_, x) => up({ text: x.value })} placeholder="Brimstone is on hold and down on purpose" />
            </Field>

            <div className="kdlg-h">Covers <span className="muted">every field you fill must match; leave all empty to only tell the AI</span></div>
            <div className="kdlg-grid">
              <Field label="Source"><Input value={d.rule.source ?? ''} onChange={(_, x) => rule({ source: x.value })} placeholder="proxmox, backups" /></Field>
              <Field label="Host"><Input value={d.rule.host ?? ''} onChange={(_, x) => rule({ host: x.value })} placeholder="brimstone" /></Field>
              <Field label="Item key" hint="glob, items only"><Input className="mono" value={d.rule.key ?? ''} onChange={(_, x) => rule({ key: x.value })} placeholder="disk:*:/var" /></Field>
              <Field label="Text" hint={d.rule.text_re ? 'regex on the title / message' : 'contained in the title / message'}>
                <div className="kdlg-row"><Input className="grow" value={d.rule.text ?? ''} onChange={(_, x) => rule({ text: x.value })} placeholder="backup job" />
                  <Switch label="regex" checked={!!d.rule.text_re} onChange={(_, x) => rule({ text_re: x.checked })} /></div>
              </Field>
            </div>
            <Field label="Severity">
              <div className="kdlg-row">{SEVS.map((s) => (
                <ToggleButton key={s} size="small" checked={!!d.rule.severity?.includes(s)} onClick={() => rule({ severity: d.rule.severity?.includes(s) ? d.rule.severity.filter((x) => x !== s) : [...(d.rule.severity ?? []), s] })}>
                  <span className={`dot ${s}`} /> {s}</ToggleButton>))}
                {d.rule.any && <span className="muted small">and 3.x covers: <code>{d.rule.any}</code> <button type="button" className="lnk" onClick={() => rule({ any: undefined })}>remove</button></span>}
              </div>
            </Field>
            <Field label="Applies to">
              <div className="kdlg-row">
                {(['items', 'events', 'logs'] as Scope[]).map((s) => <Checkbox key={s} label={s === 'items' ? 'Needs action items' : s === 'events' ? 'Events tab' : 'Logs tab'} checked={d.scope.includes(s)} onChange={(_, x) => scope(s, !!x.checked)} />)}
              </div>
            </Field>

            <Field label="What the board does">
              <RadioGroup value={d.action} onChange={(_, x) => up({ action: x.value as Action })}>
                {(Object.keys(ACTION_TXT) as Action[]).map((a) => <Radio key={a} value={a} label={<><b>{ACTION_TXT[a]}</b> <span className="muted">{ACTION_HINT[a]}{a === 'resolve' ? ' Items only.' : ''}</span></>} />)}
              </RadioGroup>
            </Field>
            {d.action === 'lower' && <Field label="Lower to">
              <Dropdown value={d.lower_to} selectedOptions={[d.lower_to]} onOptionSelect={(_, x) => up({ lower_to: x.optionValue as Sev })}>
                {SEVS.slice(1).map((s) => <Option key={s} value={s}>{s}</Option>)}
              </Dropdown>
            </Field>}

            <Field label="When">
              <RadioGroup layout="horizontal" value={t.kind} onChange={(_, x) => up({ timing: x.value === 'expires' ? { kind: 'expires', until: Math.floor(Date.now() / 1000) + 86400 } : x.value === 'recurring' ? { kind: 'recurring', days: [0, 1, 2, 3, 4, 5, 6], from: '02:00', to: '04:00' } : { kind: 'always' } })}>
                <Radio value="always" label="Always" /><Radio value="expires" label="Until a date" /><Radio value="recurring" label="Recurring window" />
              </RadioGroup>
            </Field>
            {t.kind === 'expires' && <Input type="datetime-local" value={localInput(t.until)} onChange={(_, x) => x.value && up({ timing: { kind: 'expires', until: new Date(x.value).getTime() / 1000 } })} />}
            {t.kind === 'recurring' && <div className="kdlg-row">
              {DAYS.map((n, i) => <ToggleButton key={n} size="small" checked={t.days.includes(i)} onClick={() => up({ timing: { ...t, days: t.days.includes(i) ? t.days.filter((x) => x !== i) : [...t.days, i].sort() } })}>{n}</ToggleButton>)}
              <Input type="time" value={t.from} onChange={(_, x) => up({ timing: { ...t, from: x.value } })} /> to
              <Input type="time" value={t.to} onChange={(_, x) => up({ timing: { ...t, to: x.value } })} />
              <span className="muted small">board time; may cross midnight</span>
            </div>}

            <div className="kdlg-pv">
              <div className="kdlg-h">Covers right now {busy && <Spinner size="extra-tiny" />}</div>
              {!ruled ? <div className="muted small">Nothing: without a rule the known only informs the AI.</div>
                : pvErr ? <div className="msg-err">{pvErr}</div>
                : pv && <>
                  <div className="small">
                    {d.scope.includes('items') && <><b>{pv.items_n}</b> open item{pv.items_n === 1 ? '' : 's'}</>}
                    {d.scope.includes('events') && <>{d.scope.includes('items') ? ' · ' : ''}<b>{pv.events_n.toLocaleString()}</b> event{pv.events_n === 1 ? '' : 's'} in 7 days</>}
                    {logsN !== null && <> · <b>{logsN}</b> of the {o.logs!.length} log lines on screen</>}
                  </div>
                  <ul className="kdlg-list">
                    {pv.items.slice(0, 6).map((i) => <li key={i.key}><span className={`dot ${i.severity}`} /> {i.title} <span className="muted">{i.source}{i.state !== 'open' ? ` · ${i.state}` : ''}</span></li>)}
                    {pv.events.slice(0, 4).map((e) => <li key={e.source + e.title}><span className="muted">event</span> {e.title} <span className="muted">{e.n}× · {ago(e.last)}</span></li>)}
                  </ul>
                </>}
            </div>
          </DialogContent>
          <DialogActions>
            {d.id && <Switch label="On" checked={d.enabled} onChange={(_, x) => up({ enabled: x.checked })} />}
            <span className="spacer" />
            <Button appearance="secondary" onClick={close}>Cancel</Button>
            <Button appearance="primary" disabled={!!reason || saving} title={reason} onClick={() => void save()}>{saving ? <Spinner size="tiny" /> : d.id ? 'Save' : 'Add known'}</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
