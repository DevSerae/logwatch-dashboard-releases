import { useEffect, useState } from 'react';
import { Badge, Button, Checkbox, Field, Input, Spinner, Switch, ToggleButton } from '@fluentui/react-components';
import { AddRegular, DismissRegular, WrenchRegular } from '@fluentui/react-icons';
import { ago, api, left, plural } from '../../api';
import { act, actJson } from '../../lib/act';
import { ACTION_TXT, ruleText, timingText, type Known } from '../../lib/knowns';
import { editKnown, markKnown } from '../../components/KnownDialog';
import { confirm } from '../../lib/confirm';
import { ctxAdd } from '../../lib/ctx';
import { knownItems } from '../../lib/ctxItems';
import { can, useStore } from '../../store';

type Maint = { id: number; target: string; start: number; end: number; note: string; who: string; instatus_id: string | null };

/** Facts from the operator (AI runs and briefs treat them as true), and what the board does with what each covers. */
export function Knowns() {
  const ks = (useStore((s) => s.board?.knowns) ?? []) as Known[];
  const admin = useStore((s) => can.act(s.me?.role));
  const ST: Record<string, [string, string]> = { active: ['ok', 'in force'], waiting: ['', 'outside its window'], expired: ['', 'expired'], off: ['', 'off'] };
  return (
    <section>
      <div className="sec-h"><h2>Knowns</h2><span className="muted">facts you tell the board: AI runs and briefs treat them as true{ks.length > 0 && ` · ${ks.length}`}</span>
        <span className="spacer" />{admin && <Button size="small" icon={<AddRegular />} onClick={() => markKnown()}>Add known</Button>}</div>
      <div className="list">
        {ks.map((k) => {
          const [cls, st] = ST[k.status ?? 'active'] ?? ST.active;
          return (
            <div key={k.id} className={`list-row known${k.status && k.status !== 'active' ? ' dim' : ''}`} onContextMenu={(e) => ctxAdd(e, k.text, knownItems(k, admin ? {
              edit: () => editKnown(k), enabled: k.enabled, toggle: () => void actJson('post', `/api/knowns/${k.id}/toggle`, { on: !k.enabled }),
              remove: () => void confirm({ title: 'Remove this known?', body: k.text, ok: 'Remove', danger: true }).then((y) => { if (y) void actJson('del', `/api/knowns/${k.id}`); }),
            } : {}))}>
              <div className="main-col">
                <div className="t">{k.text}</div>
                <div className="s">
                  {k.has_rule ? <><Badge appearance="tint" className="ktag" color={k.action === 'suppress' ? 'subtle' : k.action === 'resolve' ? 'success' : k.action === 'lower' ? 'warning' : 'brand'}>{ACTION_TXT[k.action]}{k.action === 'lower' ? ` → ${k.lower_to}` : ''}</Badge>
                    {' '}<span className="mono">{ruleText(k.rule)}</span> · {k.scope.join(', ')} · {timingText(k.timing)}</> : 'informs the AI only'}
                  {' · '}<span className={`pill ${cls}`}>{st}</span>
                  {k.has_rule && <> · {plural(k.hits, 'hit')}{k.last_hit ? `, last ${ago(k.last_hit)}` : ''}</>}
                  {' · '}{k.who || '?'} · {ago(k.created)}
                </div>
              </div>
              {admin && <>
                <Switch checked={k.enabled} title={k.enabled ? 'Turn off' : 'Turn on'} onChange={(_, d) => void actJson('post', `/api/knowns/${k.id}/toggle`, { on: d.checked })} />
                <Button size="small" appearance="subtle" onClick={() => editKnown(k)}>Edit</Button>
                <Button size="small" appearance="subtle" onClick={() => void confirm({ title: 'Remove this known?', body: k.text, ok: 'Remove', danger: true }).then((y) => { if (y) void actJson('del', `/api/knowns/${k.id}`); })}>Remove</Button>
              </>}
            </div>);
        })}
        {!ks.length && <div className="empty-state small">No knowns yet. Example: “Brimstone is on hold and down on purpose”, covering host <code>brimstone</code>. Use <b>Mark as known…</b> on any item, event or log line.</div>}
      </div>
    </section>
  );
}

const LENS: [number, string][] = [[0.5, '30 min'], [1, '1 h'], [2, '2 h'], [4, '4 h'], [8, '8 h'], [24, '1 day'], [72, '3 days']];
const SOURCES = ['uptime', 'proxmox', 'backups', 'disks', 'crowdsec', 'unifi', 'windows', 'linux', 'action1', 'wazuh'];
const lenText = (h: number) => (h < 1 ? `${h * 60} minutes` : h < 24 ? plural(h, 'hour') : plural(h / 24, 'day'));
const hm = (t: number) => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const dtime = (t: number) => new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });

function Planner({ onClose }: { onClose: () => void }) {
  const b = useStore((s) => s.board)!;
  const [target, setTarget] = useState(''), [at, setAt] = useState(''), [later, setLater] = useState(false);
  const [hours, setHours] = useState(1), [note, setNote] = useState(''), [inst, setInst] = useState(false);
  const [comps, setComps] = useState<{ id: string; name: string }[] | null>(null), [pick, setPick] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (inst && !comps) void api.get<{ id: string; name: string }[]>('/api/instatus/components').then(setComps, () => setComps([])); }, [inst, comps]);
  const chips = ['all', ...(b.mods?.uptime ? ['uptime'] : []), ...(b.mods?.proxmox ? ['proxmox'] : []), ...(b.hosts ?? []).slice(0, 6).map((h: { name: string }) => h.name)];
  const opts = [...new Set(['all', ...SOURCES, ...(b.targets ?? []).map((t: { name: string }) => t.name), ...(b.hosts ?? []).map((h: { name: string }) => h.name)])];
  const startTs = later && at ? new Date(at).getTime() / 1000 : Date.now() / 1000;
  const sum = later && at ? `Starts ${dtime(startTs)}, ends ${dtime(startTs + hours * 3600)}.` : `Starts now, ends in ${lenText(hours)}.`;
  const save = async () => {
    setBusy(true);
    const r = await act('/maint', { action: 'add', target, start: later && at ? new Date(at).toISOString() : '', hours, note, instatus: inst, comp: inst ? pick : undefined });
    setBusy(false);
    if (r) onClose();
  };
  return (
    <div className="box mform">
      <div className="sec-h"><b>Plan a maintenance window</b><span className="spacer" /><Button size="small" appearance="subtle" icon={<DismissRegular />} aria-label="Close" onClick={onClose} /></div>
      <Field label="What is under maintenance" hint="'all' hides every item; a source hides that source; anything else matches item keys (host names, uptime check names)">
        <Input className="mono" value={target} maxLength={80} onChange={(_, d) => setTarget(d.value)} list="lw-mtargets" placeholder="all · a source (uptime, proxmox…) · a host or check name" />
      </Field>
      <datalist id="lw-mtargets">{opts.map((o) => <option key={o} value={o} />)}</datalist>
      <div className="mchips">{chips.map((c) => <ToggleButton key={c} size="small" shape="circular" checked={target === c} onClick={() => setTarget(c)}>{c}</ToggleButton>)}</div>
      <div className="mgrid">
        <Field label="Starts"><div className="seg">
          <ToggleButton size="small" checked={!later} onClick={() => setLater(false)}>Now</ToggleButton>
          <ToggleButton size="small" checked={later} onClick={() => setLater(true)}>At…</ToggleButton>
          {later && <Input size="small" type="datetime-local" value={at} onChange={(_, d) => setAt(d.value)} />}
        </div></Field>
        <Field label="Lasts"><div className="seg">{LENS.map(([v, l]) => <ToggleButton key={v} size="small" checked={hours === v} onClick={() => setHours(v)}>{l}</ToggleButton>)}</div></Field>
      </div>
      <Field label="Note (internal, optional)"><Input value={note} maxLength={300} onChange={(_, d) => setNote(d.value)} placeholder="e.g. kernel updates and reboot" /></Field>
      {b.instatus && <>
        <Checkbox checked={inst} onChange={(_, d) => setInst(!!d.checked)} label="Also post it on the public status page"
          title="Posts “We're applying important security updates.” on the public status page, auto-starts and auto-ends" />
        {inst && <div className="comps"><span className="muted">Components shown as under maintenance:</span>
          {!comps ? <Spinner size="extra-tiny" /> : !comps.length ? <span className="muted">No components (is the Instatus key set?)</span>
            : comps.map((c) => <Checkbox key={c.id} label={c.name} checked={pick.includes(c.id)} onChange={(_, d) => setPick((p) => (d.checked ? [...p, c.id] : p.filter((x) => x !== c.id)))} />)}
        </div>}
      </>}
      <div className="drow"><Button appearance="primary" disabled={busy || !target.trim() || (later && !at) || (inst && !pick.length)} onClick={() => void save()}>{later ? 'Plan window' : 'Start window'}</Button><span className="muted">{sum}</span></div>
    </div>
  );
}

/** Maintenance windows: matching items are hidden and uptime checks don't alert while one runs. */
export function Maintenance() {
  const ms = (useStore((s) => s.board?.maint) ?? []) as Maint[];
  const nowN = (useStore((s) => s.board?.maint_now) ?? []).length;
  const admin = useStore((s) => can.act(s.me?.role));
  const [plan, setPlan] = useState(false);
  const now = Date.now() / 1000;
  const stop = async (m: Maint, on: boolean) => {
    if (await confirm({ title: `${on ? 'End' : 'Cancel'} the maintenance window for ${m.target}?`, body: m.instatus_id ? 'This also updates the public status page.' : undefined, ok: on ? 'End window' : 'Cancel window', cancel: 'Keep it', danger: true }))
      await act('/maint', { action: on ? 'end' : 'delete', id: m.id });
  };
  return (
    <section>
      <div className="sec-h"><h2>Maintenance</h2><span className="muted">{nowN > 0 && `${nowN} active · `}matching items are hidden, uptime checks don't alert</span>
        <span className="spacer" />{admin && !plan && <Button size="small" icon={<AddRegular />} onClick={() => setPlan(true)}>Plan a window</Button>}</div>
      {plan && <Planner onClose={() => setPlan(false)} />}
      <div className="list">
        {ms.map((m) => {
          const on = m.start <= now, pct = on ? Math.min(100, Math.round(((now - m.start) / Math.max(m.end - m.start, 1)) * 100)) : 0;
          return (
            <div key={m.id} className={`list-row mrow${on ? ' act' : ''}`}>
              <WrenchRegular className="mico" />
              <div className="main-col">
                <div className="t">{m.target} <Badge appearance="tint" color={on ? 'warning' : 'informative'}>{on ? 'in progress' : 'planned'}</Badge>{m.instatus_id && <Badge appearance="outline">status page</Badge>}</div>
                <div className="s">{on ? `ends in ${left(m.end)} · ${hm(m.start)} → ${dtime(m.end)}` : `starts in ${left(m.start)} · ${dtime(m.start)} → ${hm(m.end)}`}{m.note && ` · ${m.note}`}{m.who && ` · ${m.who}`}</div>
                {on && <div className="mbar"><i style={{ width: `${pct}%` }} /></div>}
              </div>
              {admin && <Button size="small" onClick={() => void stop(m, on)}>{on ? 'End now' : 'Cancel'}</Button>}
            </div>
          );
        })}
        {!ms.length && <div className="empty-state small"><WrenchRegular /><div><b>No maintenance planned</b><div className="muted">Working on something? Plan a window so its alerts stay quiet until you're done.</div></div></div>}
      </div>
    </section>
  );
}
