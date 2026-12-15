import { useEffect, useState } from 'react';
import Markdown from 'react-markdown';
import { Badge, Button, Input, ProgressBar, Spinner, Switch, Tooltip } from '@fluentui/react-components';
import { ArrowClockwiseRegular, ArrowDownloadRegular, ArrowSyncRegular, ArrowUndoRegular, CalendarClockRegular } from '@fluentui/react-icons';
import { ago, api } from '../api';
import { confirm } from '../lib/confirm';
import { toast } from '../addons/host';
import { store, useStore, type UpdateState } from '../store';
import { Copy } from '../tabs/features/Features';
import { Group, Row } from './ui';

const at = (t: number) => new Date(t * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
const localInput = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);

type Status = { state: string; action?: string; version?: string; from?: string; message?: string; at?: number; phase?: string; percent?: number; detail?: string; startedAt?: number };

const STAGES = [
  { id: 'download', label: 'Download' }, { id: 'backup', label: 'Back up' }, { id: 'build', label: 'Build' },
  { id: 'restart', label: 'Restart' }, { id: 'verify', label: 'Health check' },
];
const fmtDur = (s: number) => s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
const NOUN: Record<string, string> = { update: 'install', restart: 'restart', rollback: 'rollback' };

/** Live progress of a running update / rollback / restart: stage list, percent where known, and what happens next. */
function UpdateProgress({ status, down, now }: { status: Status; down: boolean; now: number }) {
  const st = status.state, act = status.action ?? 'update';
  const stages = STAGES.filter((x) => act === 'update' || (act === 'rollback' ? x.id !== 'download' : ['restart', 'verify'].includes(x.id)));
  const active = status.phase ? stages.findIndex((x) => x.id === status.phase) : -1;
  const finished = st === 'done' || st === 'ok';
  const failed = st === 'failed';
  const pct = typeof status.percent === 'number' && status.percent >= 0 ? status.percent : undefined;
  const elapsed = status.startedAt ? Math.max(0, Math.floor(now / 1000 - status.startedAt)) : 0;
  const title = finished ? 'Complete'
    : failed ? 'Failed'
    : down ? 'The board is restarting…'
    : st === 'queued' ? 'Queued, waiting for the host updater'
    : status.phase === 'download' ? `Downloading ${status.version ?? ''}`
    : status.phase === 'backup' ? `Backing up ${status.from ?? 'this version'}`
    : status.phase === 'build' ? (act === 'rollback' ? `Building ${status.version}` : 'Building the new version')
    : status.phase === 'restart' ? (act === 'restart' ? 'Restarting the containers' : 'Swapping to the new containers')
    : status.phase === 'verify' ? 'Checking the board starts'
    : 'Working';
  const next = finished ? (act === 'restart' ? 'Everything is back up.' : 'Everything is installed. The page reloads into the new version on its own.')
    : failed ? (act === 'restart' ? 'Check docker compose ps on the board\'s VM.' : 'Nothing is left half-installed; the version from before is running.')
    : st === 'queued' ? 'Starts within a few seconds.'
    : status.phase === 'build' ? 'The board keeps running during the build.'
    : status.phase === 'restart' || status.phase === 'verify' ? 'The page may disconnect for a few seconds.' : '';
  return (
    <div className={`upd-prog ${finished ? 'ok' : failed ? 'bad' : ''}`}>
      <div className="upd-prog-head">
        <b>{title}</b>
        <span>{pct !== undefined && !finished && !failed ? `${pct}%` : ''}{!finished && !failed && elapsed > 0 ? ` · ${fmtDur(elapsed)}` : ''}</span>
      </div>
      {!finished && !failed && <ProgressBar thickness="large" {...(pct !== undefined && st === 'running' ? { value: pct / 100 } : {})} />}
      <div className="upd-stages">
        {stages.map((x, i) => {
          const state = finished || i < active ? 'done' : i === active ? (failed ? 'fail' : 'now') : 'todo';
          return <div key={x.id} className={`upd-stage ${state}`}><i>{state === 'done' ? '✓' : state === 'fail' ? '✕' : i + 1}</i>{x.label}{state === 'now' && status.detail ? <em> {status.detail}</em> : null}</div>;
        })}
      </div>
      {status.message && <div className="upd-prog-msg">{status.message}</div>}
      {next && <div className="upd-prog-next">{next}</div>}
    </div>
  );
}

/** Settings › Updates, laid out like Synapse's: Updater (how), Status (what's running, progress, actions), What's new. */
export function Updates() {
  const u = useStore((s) => s.update);
  const version = useStore((s) => s.version);
  const [busy, setBusy] = useState('');
  const [down, setDown] = useState(false);
  const [now, setNow] = useState(Date.now());
  const [when, setWhen] = useState(() => { const d = new Date(); d.setDate(d.getDate() + 1); d.setHours(3, 0, 0, 0); return localInput(d); });

  const req = u?.request as { action?: string; version: string; at: number; by: string; requested?: number } | null;
  const raw = (u?.status ?? {}) as Status;
  // a due request the host hasn't picked up yet shows as queued, like Synapse
  const queued = !!req && (req.at ?? 0) * 1000 <= now && !(raw.state === 'running' && (raw.startedAt ?? 0) >= (req.requested ?? 0));
  const status: Status | null = queued ? { state: 'queued', action: req!.action ?? 'update', version: req!.version, from: u!.current } : raw.state ? raw : null;
  const working = !!status && ['queued', 'running'].includes(status.state);

  useEffect(() => {
    const load = () => store.loadUpdate().then(() => setDown(false), () => setDown(true));
    void load();
    const t = setInterval(() => { void load(); setNow(Date.now()); }, working || down ? 1500 : 5000);
    return () => clearInterval(t);
  }, [working, down]);
  useEffect(() => { if (u && version && u.current !== version) toast(`Logwatch is now ${u.current}. Reload the page to use it.`, 'success'); }, [u?.current, version]); // eslint-disable-line react-hooks/exhaustive-deps

  const op = async (o: string, extra: Record<string, unknown> = {}) => {
    setBusy(o);
    try { store.set({ update: await api.post<UpdateState>('/api/update', { op: o, ...extra }) }); }
    catch (e) { toast((e as Error).message, 'error'); }
    finally { setBusy(''); }
  };
  const restart = async () => {
    if (!await confirm({ title: 'Restart the dashboard?', body: 'Every container of the stack restarts: about 20 seconds without the board. Running jobs start over.', ok: 'Restart', danger: true })) return;
    setBusy('restart');
    try { await api.post('/api/restart'); await store.loadUpdate().catch(() => {}); }
    catch (e) { toast((e as Error).message, 'error'); }
    finally { setBusy(''); }
  };
  const rollback = async () => {
    if (!await confirm({ title: `Roll back to ${u!.prev}?`, body: `The board goes back to the ${u!.prev} code it backed up before updating to ${u!.current}. Settings, secrets and data stay as they are, and ${u!.current} is skipped so automatic updates don't put it straight back. About a minute without the board.`, ok: `Roll back to ${u!.prev}`, danger: true })) return;
    await op('rollback');
  };
  if (!u) return <Spinner size="small" />;
  const showProg = !!status && (working || down || (!!status.phase && Date.now() / 1000 - (status.at ?? 0) < 600));

  return (
    <>
      <Group title="Updater" extra={<Badge appearance="tint" color={u.check ? 'success' : 'subtle'} size="small" style={{ marginLeft: 8 }}>{u.check ? 'On' : 'Off'}</Badge>}>
        <div className="set-note">Logwatch checks its release channel for new versions and installs them through a small updater on the board's VM, which backs up, rebuilds, checks the board comes back and rolls back if it doesn't.</div>
        {u.repo && <Row label="Release channel" hint="Where updates come from (LW_RELEASES on the VM).">{u.repo}</Row>}
        <Row label="Check automatically" hint={u.check ? `Every ${u.check_hours} hours. Turn off with updates.check in config.yaml.` : 'Off in config.yaml (updates.check).'}>
          <Switch checked={u.check} disabled />
        </Row>
        <Row label="Install automatically" hint={`New versions install at ${u.auto_at} (board time). Leave off to choose when yourself.`}>
          <Switch checked={u.auto} disabled={!!busy || !u.updater || !u.check} onChange={(_, d) => op('auto', { on: d.checked })} />
        </Row>
        {u.later > Date.now() / 1000 && <Row label="Reminder snoozed" hint={`Until ${at(u.later)}.`}><span /></Row>}
      </Group>

      <Group title="Status">
        <Row label="Running" hint={u.prev ? `Backed up before this: ${u.prev}` : undefined}><code>v{u.current}</code></Row>
        <Row label="Host updater" hint={u.updater ? `Last seen ${ago(u.seen)}` : <>Not running. Run the installer on the board's VM once: <Copy text="sudo bash /opt/logwatch-dashboard/install.sh" /></>}>
          <Badge appearance="tint" color={u.updater ? 'success' : 'warning'} size="small">{u.updater ? `installed${u.agent ? ` ${u.agent}` : ''}` : 'missing'}</Badge>
        </Row>
        <Row label="Latest" hint={u.error ? <span className="bad">{u.error}</span> : u.checked ? `Checked ${ago(u.checked)}${u.published ? ` · released ${u.published.slice(0, 10)}` : ''}` : u.check ? 'Not checked yet' : 'Turn update checks on first'}>
          {u.available ? <Badge appearance="tint" color="brand" size="small">v{u.latest} out{u.skip === u.latest ? ' · skipped' : ''}</Badge> : u.latest && !u.error ? <Badge appearance="tint" color="success" size="small">up to date</Badge> : null}
        </Row>
        {showProg && <UpdateProgress status={status!} down={down} now={now} />}
        {status && status.state !== 'queued' && (
          <Row label={`Last ${NOUN[status.action ?? 'update'] ?? 'install'}`} hint={`${status.message ?? ''}${status.at ? ` · ${ago(status.at)}` : ''}`}>
            <Badge appearance="tint" size="small" color={status.state === 'done' || status.state === 'ok' ? 'success' : working ? 'informative' : 'danger'}>{working && <Spinner size="extra-tiny" style={{ marginRight: 4 }} />}{status.state === 'done' ? 'ok' : status.state}</Badge>
          </Row>
        )}
        {req && !queued && (
          <div className="set-actions">
            <CalendarClockRegular /><span>{req.version} scheduled for <b>{at(req.at)}</b>{req.by ? ` by ${req.by}` : ''}.</span><span className="spacer" />
          </div>
        )}
        <div className="set-actions">
          <div className="spacer" />
          {req && <Button disabled={!!busy || status?.state === 'running'} onClick={() => op('cancel')}>Cancel</Button>}
          {!working && u.prev && <Tooltip content={`Go back to the ${u.prev} backup taken before this update`} relationship="description">
            <Button icon={busy === 'rollback' ? <Spinner size="extra-tiny" /> : <ArrowUndoRegular />} disabled={!u.updater || !!busy || !!req} onClick={rollback}>Roll back to {u.prev}</Button>
          </Tooltip>}
          {!working && <Button icon={busy === 'restart' ? <Spinner size="extra-tiny" /> : <ArrowClockwiseRegular />} disabled={!u.updater || !!busy} onClick={restart}>Restart</Button>}
          <Button icon={busy === 'check' ? <Spinner size="extra-tiny" /> : <ArrowSyncRegular />} disabled={!u.check || !!busy} onClick={() => op('check')}>Check now</Button>
          <Button appearance="primary" icon={<ArrowDownloadRegular />} disabled={!u.available || !u.updater || !!busy || working || !!req} onClick={() => op('now')}>Update now</Button>
        </div>
      </Group>

      {u.available && (
        <Group title={`What's new in ${u.latest}`}>
          {u.notes ? <div className="set-note upd-notes"><Markdown>{u.notes}</Markdown></div> : <div className="set-empty">No release notes.</div>}
          {u.url && <div className="set-note"><a className="lnk" href={u.url} target="_blank" rel="noreferrer">Release page</a></div>}
          {!req && !working && (
            <>
              <div className="set-actions upd-acts">
                <Input type="datetime-local" value={when} onChange={(_, d) => setWhen(d.value)} />
                <Button icon={<CalendarClockRegular />} disabled={!!busy || !u.updater || !when} onClick={() => op('schedule', { at: new Date(when).getTime() / 1000 })}>Schedule</Button>
                <span className="spacer" />
                <Button appearance="subtle" disabled={!!busy} onClick={() => op('later')}>Remind me tomorrow</Button>
                <Button appearance="subtle" disabled={!!busy || u.skip === u.latest} onClick={() => op('skip')}>{u.skip === u.latest ? 'Skipped' : 'Skip this version'}</Button>
              </div>
              <div className="set-note">Updating backs up this version first, then rebuilds the containers: about a minute without the board. If the new version doesn't start, the backup goes back on by itself.</div>
            </>
          )}
        </Group>
      )}
    </>
  );
}
