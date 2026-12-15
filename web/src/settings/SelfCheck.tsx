import { useEffect, useRef, useState } from 'react';
import { Button, Dropdown, Input, Option, Spinner, Switch } from '@fluentui/react-components';
import { AddRegular, ArrowSyncRegular, CheckmarkCircleFilled, DeleteRegular, ErrorCircleFilled, PlayRegular, WarningFilled } from '@fluentui/react-icons';
import { ago, api } from '../api';
import { toast } from '../addons/host';
import { pageErrors } from '../lib/errors';
import { useStore } from '../store';
import { Copy, FeatureHealth } from '../tabs/features/Features';
import { Group } from './ui';

type Fx = { text: string; cmd?: string };
type Res = { id: string; title: string; level: 'ok' | 'warn' | 'fail'; msg: string; fix: Fx[]; act?: string | null; secs?: number; custom?: boolean };
type Cat = { id: string; title: string; tier: 'load' | 'hourly'; builtin: boolean; off: boolean; client?: boolean; kind?: string; target?: string };
type Meta = { version: string; now: number; catalog: Cat[]; off: string[]; apis: [string, string[]][] };
type Custom = { name: string; kind: 'http' | 'tcp' | 'logsql'; target: string; expect: string; tier: 'load' | 'hourly'; mins: string };

const DOT = { ok: 'ok', warn: 'warning', fail: 'critical' } as const;
const KHINT = { http: 'https://example.com/health', tcp: 'db.lan:5432', logsql: '_stream:{app="backup"} "finished"' };
const blank = (): Custom => ({ name: '', kind: 'http', target: '', expect: '', tier: 'hourly', mins: '60' });

/** The browser's own checks: what the server can't see (this tab's build, the session, the panel APIs, script errors, clock). */
async function clientChecks(meta: Meta, version: string): Promise<Res[]> {
  const r = (id: string, title: string, level: Res['level'], msg: string, fix: Fx[] = []): Res => ({ id, title, level, msg, fix });
  const out: Res[] = [];
  out.push(meta.version === version ? r('c_version', 'Tab version', 'ok', `This tab runs ${version}.`)
    : r('c_version', 'Tab version', 'warn', `This tab runs ${version}, the board is ${meta.version}.`, [{ text: 'Reload the page.' }]));
  try { await api.get('/api/me'); out.push(r('c_session', 'Sign-in', 'ok', 'Session valid.')); }
  catch (e) { out.push(r('c_session', 'Sign-in', 'fail', (e as Error).message, [{ text: 'Sign in again.' }])); }
  const bad: string[] = [];
  await Promise.all(meta.apis.map(async ([u, keys]) => {
    try { const d = await api.get<Record<string, unknown>>(u); const miss = keys.filter((k) => !(k in d)); if (miss.length) bad.push(`${u}: no ${miss.join(', ')}`); }
    catch (e) { bad.push(`${u}: ${(e as Error).message}`); }
  }));
  out.push(bad.length ? r('c_apis', 'Panel data', 'fail', bad.join('; '), [{ text: 'Check the board log: docker compose logs board' }]) : r('c_apis', 'Panel data', 'ok', `${meta.apis.length} APIs answer.`));
  out.push(pageErrors.length ? r('c_js', 'Page script errors', 'warn', `${pageErrors.length}: ${pageErrors.slice(-3).join(' · ')}`.slice(0, 400), [{ text: 'Reload the page; if it comes back, try safe mode (?safe=1) to rule out an extension.' }])
    : r('c_js', 'Page script errors', 'ok', 'None since the page loaded.'));
  const skew = Math.round(Date.now() / 1000 - meta.now);
  out.push(Math.abs(skew) > 120 ? r('c_clock', 'Clock', 'warn', `This computer's clock is ${Math.abs(skew)} s ${skew > 0 ? 'ahead of' : 'behind'} the board.`, [{ text: 'Times on the board will look off; MFA codes may fail. Sync the clock.' }])
    : r('c_clock', 'Clock', 'ok', 'In sync with the board.'));
  return out;
}

export function SelfCheck() {
  const version = useStore((s) => s.version);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [res, setRes] = useState<Record<string, Res>>({});
  const [plan, setPlan] = useState<{ id: string; title: string; tier: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [cached, setCached] = useState(false);
  const [done, setDone] = useState<string[]>([]);
  const [add, setAdd] = useState<Custom | null>(null);
  const [test, setTest] = useState<Res | null>(null);
  const ran = useRef(false);

  const stream = async (tier: 'load' | 'hourly', force = false, only = '') => {
    const r = await fetch(`/api/selfcheck/stream?tier=${tier}${force ? '&force=1' : ''}${only ? `&id=${encodeURIComponent(only)}` : ''}`, { credentials: 'same-origin' });
    if (!r.ok || !r.body) throw new Error(`${r.status} ${r.statusText}`);
    const rd = r.body.pipeThrough(new TextDecoderStream()).getReader();
    let buf = ''; let m: Meta | null = null;
    for (;;) {
      const { value, done: end } = await rd.read();
      if (end) break;
      buf += value;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line) continue;
        const o = JSON.parse(line);
        if (o.meta) { m = o.meta; setMeta(o.meta); if (tier === 'hourly') setCached(!!o.cached); if (!only) setPlan((p) => [...p.filter((x) => x.tier !== tier), ...o.plan.map((x: { id: string; title: string }) => ({ ...x, tier }))]); }
        if (o.r) setRes((p) => ({ ...p, [o.r.id]: o.r }));
        if (o.end && o.done?.length) setDone((d) => [...d, ...o.done]);
      }
    }
    return m;
  };

  const runAll = async (force = false) => {
    setBusy(true); setDone([]);
    if (force) setRes({});
    try {
      const m = await stream('load');
      if (m) { const c = await clientChecks(m, version); const off = new Set(m.off); setRes((p) => ({ ...p, ...Object.fromEntries(c.filter((x) => !off.has(x.id)).map((x) => [x.id, x])) })); }
      await stream('hourly', force);
    } catch (e) { toast(`Diagnostics: ${(e as Error).message}`, 'error'); }
    finally { setBusy(false); }
  };
  useEffect(() => { if (!ran.current) { ran.current = true; void runAll(); } }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const post = async (body: Record<string, unknown>) => {
    try { const r = await api.post<{ catalog: Cat[] }>('/api/selfcheck', body); setMeta((m) => (m ? { ...m, catalog: r.catalog, off: r.catalog.filter((c) => c.off).map((c) => c.id) } : m)); return true; }
    catch (e) { toast((e as Error).message, 'error'); return false; }
  };
  const tryIt = async () => {
    if (!add) return;
    setTest(null);
    try { setTest({ ...(await api.post<Res>('/api/selfcheck/test', add)), id: 'test', title: add.name }); }
    catch (e) { toast((e as Error).message, 'error'); }
  };

  const list = plan.map((p) => res[p.id] ?? { ...p, level: 'run' as unknown as Res['level'], msg: '', fix: [] });
  const client = Object.values(res).filter((r) => r.id.startsWith('c_'));
  const all = [...list.filter((r) => !r.id.startsWith('c_')), ...client];
  const n = { fail: all.filter((r) => r.level === 'fail').length, warn: all.filter((r) => r.level === 'warn').length };
  const sorted = [...all].sort((a, b) => ['fail', 'warn', 'ok'].indexOf(a.level) - ['fail', 'warn', 'ok'].indexOf(b.level));

  const icon = (l: string) => l === 'run' ? <Spinner size="extra-tiny" /> : l === 'ok' ? <CheckmarkCircleFilled color="var(--ok)" /> : l === 'warn' ? <WarningFilled color="var(--warn)" /> : <ErrorCircleFilled color="var(--crit)" />;
  const sum = busy ? 'Checking…' : n.fail ? `${n.fail} problem${n.fail === 1 ? '' : 's'}${n.warn ? `, ${n.warn} warning${n.warn === 1 ? '' : 's'}` : ''}` : n.warn ? `${n.warn} warning${n.warn === 1 ? '' : 's'}` : 'All good';

  return (
    <>
      <Group title="Self tests" extra={<div className="h-actions"><Button size="small" icon={busy ? <Spinner size="extra-tiny" /> : <PlayRegular />} disabled={busy} onClick={() => runAll(true)}>Run again</Button></div>}>
        <div className="set-note"><b className={n.fail && !busy ? 'bad' : ''}>{sum}{busy ? '' : '.'}</b> Logwatch's own parts: collectors, database, VictoriaLogs, the worker and this browser. {cached ? 'Hourly checks are from the last run (up to an hour old). ' : ''}Runs when this page opens.</div>
        {done.length > 0 && <div className="set-note">Fixed automatically: {done.join('; ')}</div>}
        {sorted.map((r) => (
          <div key={r.id} className="sc-row">
            <span className="diag">{icon(r.level as string)}</span>
            <div className="sc-m">
              <div className="t">{r.title}</div>
              {r.msg && <div className="h">{r.msg}</div>}
              {r.level !== 'ok' && r.fix?.map((f, i) => <div key={i} className="sc-fix">{f.text}{f.cmd && <Copy text={f.cmd} />}</div>)}
            </div>
            {r.secs != null && r.secs > 0 && <span className="msg-meta">{r.secs < 1 ? `${Math.round(r.secs * 1000)} ms` : `${r.secs} s`}</span>}
            {!r.id.startsWith('c_') && (r.level as string) !== 'run' && <Button size="small" appearance="subtle" icon={<ArrowSyncRegular />} title="Run this check again" disabled={busy}
              onClick={() => stream(meta?.catalog.find((c) => c.id === r.id)?.tier === 'hourly' ? 'hourly' : 'load', true, r.id).catch(() => {})} />}
          </div>
        ))}
        {!sorted.length && <div className="set-empty">{busy ? <Spinner size="tiny" /> : 'No checks ran.'}</div>}
      </Group>

      <FeatureHealth />

      <Group title="Checks" extra={<span className="h-actions"><Button size="small" icon={<AddRegular />} onClick={() => { setAdd(blank()); setTest(null); }}>Add a check</Button></span>}>
        {add && (
          <div className="usr-sso">
            <div className="usr-sso-g">
              <label>Name<Input value={add.name} placeholder="Backup finished" onChange={(_, d) => setAdd({ ...add, name: d.value })} /></label>
              <label>Kind<Dropdown value={{ http: 'HTTP(S) answers', tcp: 'TCP port open', logsql: 'Logs contain' }[add.kind]} selectedOptions={[add.kind]} onOptionSelect={(_, d) => setAdd({ ...add, kind: d.optionValue as Custom['kind'], expect: '' })}>
                <Option value="http">HTTP(S) answers</Option><Option value="tcp">TCP port open</Option><Option value="logsql">Logs contain</Option>
              </Dropdown></label>
              <label className="wide">{add.kind === 'logsql' ? 'LogsQL query' : add.kind === 'tcp' ? 'host:port' : 'URL'}<Input value={add.target} placeholder={KHINT[add.kind]} onChange={(_, d) => setAdd({ ...add, target: d.value })} /></label>
              {add.kind === 'http' && <label>Expected status<Input value={add.expect} placeholder="any below 400" onChange={(_, d) => setAdd({ ...add, expect: d.value })} /></label>}
              {add.kind === 'logsql' && <>
                <label>OK when<Dropdown value={add.expect === 'none' ? 'nothing matches' : 'something matches'} selectedOptions={[add.expect || 'rows']} onOptionSelect={(_, d) => setAdd({ ...add, expect: d.optionValue! })}>
                  <Option value="rows">something matches</Option><Option value="none">nothing matches</Option></Dropdown></label>
                <label>In the last (minutes)<Input type="number" value={add.mins} onChange={(_, d) => setAdd({ ...add, mins: d.value })} /></label>
              </>}
              <label>Runs<Dropdown value={add.tier === 'load' ? 'every page load' : 'hourly'} selectedOptions={[add.tier]} onOptionSelect={(_, d) => setAdd({ ...add, tier: d.optionValue as Custom['tier'] })}>
                <Option value="hourly">hourly</Option><Option value="load">every page load</Option></Dropdown></label>
            </div>
            {test && <div className="sc-row"><span className={`dot ${DOT[test.level]}`} /><div className="sc-m"><div className="h">{test.msg}</div></div></div>}
            <div className="usr-add-b">
              <Button disabled={!add.name || !add.target} onClick={tryIt}>Test</Button>
              <Button appearance="primary" disabled={!add.name || !add.target} onClick={async () => { if (await post({ op: 'add', check: add })) { setAdd(null); toast('Check added.', 'success'); } }}>Save</Button>
              <Button appearance="subtle" onClick={() => setAdd(null)}>Cancel</Button>
            </div>
          </div>
        )}
        {(meta?.catalog ?? []).map((c) => (
          <div key={c.id} className="set-row">
            <div className="set-l">
              <div className="t">{c.title}{!c.builtin && <span className="pill">custom</span>}</div>
              <div className="h">{[c.tier === 'load' ? 'every page load' : 'hourly', c.client ? 'in the browser' : '', c.target ? `${c.kind} ${c.target}` : ''].filter(Boolean).join(' · ')}</div>
            </div>
            <div className="set-c">
              {!c.builtin && <Button size="small" appearance="subtle" icon={<DeleteRegular />} aria-label="Delete" onClick={() => post({ op: 'del', id: c.id })} />}
              <Switch checked={!c.off} onChange={(_, d) => post({ op: 'off', id: c.id, off: !d.checked })} />
            </div>
          </div>
        ))}
        {meta && <div className="set-note">Board time {new Date(meta.now * 1000).toLocaleTimeString()} · checked {ago(meta.now)}</div>}
      </Group>
    </>
  );
}
