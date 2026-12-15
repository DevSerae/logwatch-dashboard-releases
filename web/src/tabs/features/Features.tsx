import { useEffect, useState, type ReactNode } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { Button, MessageBar, MessageBarBody, Spinner, Tooltip } from '@fluentui/react-components';
import { ArrowDownloadRegular, CheckmarkRegular, CopyRegular, WrenchRegular } from '@fluentui/react-icons';
import Markdown from 'react-markdown';
import { api } from '../../api';
import { toast } from '../../addons/host';
import { TabPage } from '../../components/Page';
import { installMods } from '../../lib/features';
import { notice } from '../../lib/confirm';
import { TAB, type TabId } from '../../lib/tabs';
import { can, store, useStore } from '../../store';

// Features: install monitors, finish their setup, fix the ones that stopped working, open the settings editor.
// The same pieces (FSetup) stand in for a tab whose modules are installed but not set up yet.
type Fx = { text: string; cmd?: string };
type Health = { level: 'broken' | 'todo' | 'setup'; reason: string; fix?: Fx[]; servers?: { name: string; address?: string; what?: string; cmd?: string }[]; steps?: string };
type Mod = { id: string; title: string; what: string; state: 'on' | 'off' | 'setup' | 'installing'; failed: boolean; tab: string; health: Health | null; marked: boolean };
type Field = { label: string; help?: string; where?: string; secret?: boolean; required?: boolean };

export function Copy({ text }: { text: string }) {
  const [ok, setOk] = useState(false);
  return (
    <span className="f-copy">
      <code>{text}</code>
      <Tooltip content={ok ? 'Copied' : 'Copy'} relationship="label">
        <Button size="small" appearance="subtle" icon={ok ? <CheckmarkRegular /> : <CopyRegular />}
          onClick={() => void navigator.clipboard?.writeText(text).then(() => { setOk(true); setTimeout(() => setOk(false), 1500); })} />
      </Tooltip>
    </span>
  );
}

async function featOp(body: Record<string, unknown>) {
  try { await api.post('/api/features', body); void store.loadBoard(); return true; } catch (e) { await notice('Features', (e as Error).message || 'Failed'); return false; }
}

/** Edit settings: ask the host helper to start the installer in edit mode, wait for it, then open it. */
export function EditSettings({ label = 'Edit settings' }: { label?: string }) {
  const [busy, setBusy] = useState(false);
  if (!can.admin()) return null;
  const go = async () => {
    setBusy(true);
    try {
      let s = await api.post<{ ready: boolean }>('/api/setup/open', {});
      for (let i = 0; i < 45; i++) {
        if (s.ready) { location.href = '/setup/'; return; }
        await new Promise((r) => setTimeout(r, 2000));
        s = await api.get<{ ready: boolean }>('/api/setup/status');
      }
      await notice('Edit settings', "The settings editor didn't start within 90 seconds. On the board VM, see journalctl -u logwatch-installer.");
    } catch (e) {
      await notice('Edit settings', (e as Error).message || "Couldn't start the settings editor");
    } finally { setBusy(false); }
  };
  return <Button size="small" disabled={busy} icon={busy ? <Spinner size="extra-tiny" /> : <WrenchRegular />} onClick={() => void go()}>{busy ? 'Starting…' : label}</Button>;
}

function Notes({ ms }: { ms: string[] }) {
  const f = useStore((s) => s.board?.feat);
  if (!f) return null;
  const failed = (f.failed ?? []).filter((m: string) => ms.includes(m));
  const busy = (f.busy ?? []).some((m: string) => ms.includes(m));
  return <>
    {!f.updater && <MessageBar intent="warning"><MessageBarBody>The host helper on the board VM isn't running, so Install is off. Run the setup there once: <Copy text={f.install} /></MessageBarBody></MessageBar>}
    {failed.length > 0 && <MessageBar intent="error"><MessageBarBody>Install of {failed.join(', ')} failed, nothing changed. {f.status?.message}</MessageBarBody></MessageBar>}
    {busy && <MessageBar intent="info"><MessageBarBody><Spinner size="extra-tiny" /> {f.request ? 'Queued: the host helper picks it up in a few seconds.' : 'Switching on and restarting the board, about a minute…'}</MessageBarBody></MessageBar>}
  </>;
}

export function FHealth({ m, h }: { m: string; h: Health }) {
  return (
    <div className={`f-hl ${h.level}`}>
      <div><b>{{ broken: 'Not working', todo: 'Almost there', setup: 'Not set up' }[h.level]}:</b> {h.reason}</div>
      {h.fix?.length ? <ol>{h.fix.map((s, i) => <li key={i}>{s.text}{s.cmd && <Copy text={s.cmd} />}</li>)}</ol> : null}
      {h.servers?.length ? <>
        <div className="f-srv">{h.servers.map((x) => (
          <div key={x.name} className="r"><b>{x.name}{x.address && <span className="muted"> {x.address}</span>}</b><div>{x.what && <div className="muted small">{x.what}</div>}{x.cmd && <Copy text={x.cmd} />}</div></div>
        ))}</div>
        {can.admin() && <div><Button size="small" title="You ran these lines: stop listing them" onClick={() => void featOp({ op: 'servers_done', mod: m })}>Mark servers done</Button></div>}
      </> : null}
      {h.steps && <details><summary>Setup steps from the installer</summary><div className="f-md"><Markdown>{h.steps}</Markdown></div></details>}
    </div>
  );
}

/** "Finish setting up …" for modules that are installed but not set up yet. */
export function FSetup({ ms, title, take, onPeek }: { ms: string[]; title: string; take?: boolean; onPeek?: () => void }) {
  const f = useStore((s) => s.board?.feat);
  if (!f || !ms.length) return null;
  return (
    <div className="fgate f-set">
      <div className="fgate-hero">
        <div className="fgate-ico"><WrenchRegular /></div>
        <div className="fgate-t"><h2>Finish setting up {title}</h2>
          <p>{take ? "It's installed and switched on, but nothing on this page is set up yet. " : ''}Fill in the settings below with the settings editor or the setup on the board VM; it also gives you one line per server to run, or a prompt for your AI agent.</p></div>
        {onPeek && <Button onClick={onPeek} title="Show the page behind the setup, e.g. to check data is arriving">Preview page</Button>}
      </div>
      {can.admin() && <ol className="f-how">
        <li>Open <EditSettings /> or run the setup on the board VM: <Copy text={f.install} /></li>
        <li>Fill in the fields of each module below and save.</li>
        <li>Click <b>Done</b> on each one once its data shows up.</li>
        <li className="muted small">Edited config.yaml by hand instead? Restart: <Copy text={f.restart} /></li>
      </ol>}
      {ms.map((m) => {
        const st = f.steps?.[m], fm: Mod | undefined = f.mods?.[m], h: Health | undefined = f.health?.[m];
        if (!st) return null;
        const fromInst = !!h?.reason?.startsWith('Installed from');
        return (
          <div key={m} className="panel f-card" id={`fs-${m}`}>
            <div className="f-ch"><div><h3>{st.title}</h3><p className="muted">{st.what}</p></div>
              {can.admin() && fm?.marked && (!h || fromInst) && <Button appearance="primary" size="small" onClick={() => void featOp({ op: 'done', mod: m }).then((ok) => ok && toast(`${st.title} set up`, 'success'))}>Done, it's set up</Button>}
            </div>
            {h && !fromInst && <FHealth m={m} h={h} />}
            {st.fields?.length ? <div className="f-fields">{(st.fields as Field[]).map((x, i) => (
              <div key={i}><div className="f-fl"><b>{x.label}</b>{x.required && <span className="pill warn">required</span>}{x.secret && <span className="pill">secret</span>}</div>
                {x.help && <div className="muted small">{x.help}</div>}{x.where && <div className="muted small">by hand: <code>{x.where}</code></div>}</div>
            ))}</div> : <p className="muted small">Nothing to fill in: it works once your servers send data.</p>}
          </div>
        );
      })}
    </div>
  );
}

/** Used by TabPage: a tab whose installed modules all still need setup shows the setup until "Preview page". */
export function SetupGate({ tab, children }: { tab: TabId; children: ReactNode }) {
  const g = useStore((s) => s.board?.feat?.gates?.[tab]);
  const [peek, setPeek] = useState(false);
  if (!g?.take || !g.setup?.length) return <>{children}</>;
  if (peek) return <><MessageBar intent="info"><MessageBarBody>Preview: {g.title} isn't set up yet. <Button size="small" appearance="transparent" onClick={() => setPeek(false)}>Back to setup</Button></MessageBarBody></MessageBar>{children}</>;
  return <FSetup ms={g.setup} title={g.title} take onPeek={() => setPeek(true)} />;
}

function ModCard({ x }: { x: Mod }) {
  const f = useStore((s) => s.board?.feat);
  const nav = useNavigate();
  const h = x.health;
  const pill = h?.level === 'broken' ? <span className="pill bad" title={h.reason}>not working</span>
    : x.state === 'setup' ? <span className="pill warn">set up</span>
      : h?.level === 'todo' ? <span className="pill warn" title={h.reason}>servers left</span>
        : x.state === 'on' ? <span className="pill ok">installed</span> : null;
  const scroll = (id: string) => document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  const tabPath = x.tab ? TAB[x.tab as TabId]?.path : undefined;
  return (
    <div className={`panel f-mod f-${x.state}`}>
      <div className="f-mh"><b>{x.title}</b>{pill}</div>
      <p className="muted">{x.what}</p>
      <div className="f-ma">
        {x.state === 'installing' ? <span className="muted small"><Spinner size="extra-tiny" /> Installing…</span>
          : x.state === 'off' ? (can.admin() && <Button size="small" icon={<ArrowDownloadRegular />} disabled={!f?.updater || !!f?.busy?.length} onClick={() => void installMods([x.id], x.title)}>Install</Button>)
            : x.state === 'setup' ? <Button size="small" onClick={() => (tabPath ? nav(tabPath) : scroll(`fs-${x.id}`))}>Finish setup</Button>
              : h ? <Button size="small" onClick={() => (h.level === 'broken' && can.admin() ? nav(`/settings/diagnostics?f=${x.id}`) : scroll(`fm-${x.id}`))}>{h.level === 'broken' ? 'How to fix' : "Show what's left"}</Button> : null}
      </div>
    </div>
  );
}

export function FeaturesTab() {
  const f = useStore((s) => s.board?.feat);
  const nav = useNavigate();
  if (!f) return <TabPage tab="features"><div className="empty-state"><Spinner size="small" /></div></TabPage>;
  const groups: { id: string; title: string; what: string; modules: Mod[] }[] = f.groups ?? [];
  const gates = Object.entries((f.gates ?? {}) as Record<string, { title: string; setup: string[] }>).filter(([, g]) => g.setup?.length);
  const att = groups.flatMap((g) => g.modules).filter((x) => x.health && x.state !== 'setup');
  const broken = att.filter((x) => x.health!.level !== 'todo'), todo = att.filter((x) => x.health!.level === 'todo');
  const a = f.access;
  return (
    <TabPage tab="features" actions={<EditSettings />}>
      <div className="f-page">
        <Notes ms={Object.keys(f.mods ?? {})} />
        {gates.length > 0 && <section className="hsec"><div className="sec-h"><h2>Waiting for setup</h2></div>
          <div className="f-grid">{gates.map(([t, g]) => (
            <div key={t} className="panel f-mod f-setup"><div className="f-mh"><b>{g.title}</b><span className="pill warn">set up</span></div>
              <p className="muted">{g.setup.map((m) => f.mods?.[m]?.title ?? m).join(', ')}</p>
              <div className="f-ma"><Button size="small" appearance="primary" onClick={() => nav(TAB[t as TabId]?.path ?? '/')}>Open setup</Button></div></div>
          ))}</div></section>}
        <FSetup ms={f.loose ?? []} title="these features" />
        {a && <div className="panel f-card" id="fm-access">
          <div className="f-ch"><div><h3>Board access through a proxy or tunnel</h3>
            <p className="muted">Someone opened the board through {a.peer}{a.cf ? ' (Cloudflare)' : ''}{a.host ? `, as ${a.host}` : ''}, which isn't a trusted proxy. Logins work, but every visitor shows up as {a.peer}, so allowed networks and bans can't tell people apart.</p></div>
            {can.admin() && <Button size="small" title="Hide this note" onClick={() => void featOp({ op: 'access_ok' })}>Dismiss</Button>}</div>
          <div className="f-hl"><ol><li>Open <EditSettings /> → Board, add <code>{a.peer}</code> to <b>Reverse proxies / tunnel connectors</b>{a.cf ? ' and switch on Let visitors through those proxies in from anywhere if the board is meant to be public' : ''}.</li><li>Save &amp; restart. More in docs/reverse-proxy.md.</li></ol></div>
        </div>}
        {broken.length > 0 && <MessageBar intent="error" className="f-att"><MessageBarBody>
          {broken.length === 1 ? `${broken[0].title} is installed but not working` : `${broken.length} installed features aren't working`}: its buttons stay greyed out until it works.
          {can.admin() && <> <Link className="lnk" to={`/settings/diagnostics?f=${broken[0].id}`}>See how to fix it in Diagnostics</Link></>}
        </MessageBarBody></MessageBar>}
        {todo.length > 0 && <section className="hsec"><div className="sec-h"><h2>Servers left to set up</h2></div>
          {todo.map((x) => <div key={x.id} className="panel f-card" id={`fm-${x.id}`}><div className="f-ch"><div><h3>{x.title}</h3><p className="muted">{x.what}</p></div></div><FHealth m={x.id} h={x.health!} /></div>)}
        </section>}
        {groups.map((g) => (
          <section key={g.id} className="hsec">
            <div className="sec-h"><h2>{g.title}</h2><span className="muted">{g.what}</span></div>
            <div className="f-grid">{g.modules.map((x) => <ModCard key={x.id} x={x} />)}</div>
          </section>
        ))}
        {can.admin() && <div className="muted small f-hand">Or the full setup in a terminal on the board VM: <Copy text={f.install} /></div>}
      </div>
    </TabPage>
  );
}

/** Installed features that don't work (Settings › Diagnostics): why, and the steps to fix each. */
export function FeatureHealth() {
  const f = useStore((s) => s.board?.feat);
  const [sp] = useSearchParams();
  const want = sp.get('f');
  const groups: { modules: Mod[] }[] = f?.groups ?? [];
  const att = groups.flatMap((g) => g.modules).filter((x) => x.health && x.state !== 'setup' && x.health.level !== 'todo');
  useEffect(() => { if (want) setTimeout(() => document.getElementById(`fm-${want}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 200); }, [want, att.length]);
  if (!att.length) return null;
  return (
    <section className="set-group"><h3>Features that need attention</h3>
      {att.map((x) => <div key={x.id} className={`panel f-card${want === x.id ? ' f-want' : ''}`} id={`fm-${x.id}`}><div className="f-ch"><div><h3>{x.title}</h3><p className="muted">{x.what}</p></div></div><FHealth m={x.id} h={x.health!} /></div>)}
    </section>
  );
}
