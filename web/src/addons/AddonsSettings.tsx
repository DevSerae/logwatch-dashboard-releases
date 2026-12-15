import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { Badge, Button, Dropdown, Input, Option, Spinner, Switch, Textarea, Tooltip, SpinButton } from '@fluentui/react-components';
import {
  AddRegular, ArrowDownloadRegular, ArrowUploadRegular, DeleteRegular, ShieldErrorRegular, ArrowSyncRegular, OpenRegular,
} from '@fluentui/react-icons';
import { api } from '../api';
import { store, useStore } from '../store';
import { PALETTES, type Prefs } from '../theme';
import {
  activeThemeId, addonState, loadUserData, reload, setUserSetting, unquarantine, useAddons, type AddonInfo, type SettingDef,
} from './host';
import { AddonIcon, Contribution } from './Slot';

// Settings › Themes & extensions (everyone) and the theme picker in Settings › Appearance.

function Row({ label, hint, children }: { label: ReactNode; hint?: ReactNode; children: ReactNode }) {
  return <div className="set-row"><div className="set-l"><div className="t">{label}</div>{hint && <div className="h">{hint}</div>}</div><div className="set-c">{children}</div></div>;
}
function Group({ title, children, extra }: { title: string; children: ReactNode; extra?: ReactNode }) {
  return <section className="set-group"><h3>{title}{extra}</h3><div className="set-card">{children}</div></section>;
}
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** One manifest setting. `value` is the effective value (saved or default). */
function SettingField({ d, value, onChange, disabled }: { d: SettingDef; value: unknown; onChange: (v: unknown) => void; disabled?: boolean }) {
  const [text, setText] = useState(String(value ?? ''));
  useEffect(() => { setText(String(value ?? '')); }, [value]);
  switch (d.type) {
    case 'boolean': return <Switch checked={!!value} disabled={disabled} onChange={(_, x) => onChange(x.checked)} />;
    case 'number': return <SpinButton value={typeof value === 'number' ? value : Number(value) || 0} min={d.min} max={d.max} disabled={disabled}
      onChange={(_, x) => { const n = x.value ?? Number(x.displayValue); if (Number.isFinite(n)) onChange(n); }} style={{ width: 110 }} />;
    case 'select': {
      const cur = d.options?.find((o) => o.value === value);
      return <Dropdown value={cur?.label ?? String(value ?? '')} selectedOptions={[String(value ?? '')]} disabled={disabled} onOptionSelect={(_, x) => onChange(x.optionValue)}>
        {(d.options ?? []).map((o) => <Option key={o.value} value={o.value}>{o.label}</Option>)}
      </Dropdown>;
    }
    case 'color': return <span style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
      <input type="color" className="addon-color" value={/^#[0-9a-f]{6}$/i.test(String(value)) ? String(value) : '#808080'} disabled={disabled} onChange={(e) => onChange(e.target.value)} />
      <Input size="small" className="mono" style={{ width: 100 }} value={text} disabled={disabled} onChange={(_, x) => setText(x.value)} onBlur={() => onChange(text)} />
    </span>;
    case 'text': return <Textarea value={text} disabled={disabled} resize="vertical" style={{ minWidth: 260 }} onChange={(_, x) => setText(x.value)} onBlur={() => text !== value && onChange(text)} />;
    default: return <Input value={text} disabled={disabled} style={{ minWidth: 220 }} onChange={(_, x) => setText(x.value)} onBlur={() => text !== value && onChange(text)} />;
  }
}

/** A manifest's settings form: user-scope for everyone, server-scope for the owner. */
function AddonSettingsForm({ a, owner }: { a: AddonInfo; owner: boolean }) {
  const userData = useAddons((r) => r.userData[a.id]);
  useEffect(() => { void loadUserData(a.id); }, [a.id]);
  const custom = useAddons((r) => r.settingsUi.filter((s) => s.addon === a.id));
  const defs = a.settings.filter((d) => d.scope !== 'server' || owner);
  if (!defs.length && !custom.length) return null;
  const mine = (userData?.__settings ?? {}) as Record<string, unknown>;
  const saveServer = async (k: string, v: unknown) => { await api.patch(`/api/addons/${a.id}`, { config: { [k]: v } }); void reload(); };
  return (
    <div className="addon-settings">
      {defs.map((d) => {
        const v = d.scope === 'server' ? a.serverConfig[d.key] ?? d.default : mine[d.key] ?? d.default;
        return <Row key={d.key} label={<>{d.label}{d.scope === 'server' && <Badge size="small" appearance="tint" style={{ marginLeft: 6 }}>everyone</Badge>}</>} hint={d.hint}>
          <SettingField d={d} value={v} onChange={(x) => (d.scope === 'server' ? void saveServer(d.key, x) : setUserSetting(a.id, d.key, x))} />
        </Row>;
      })}
      {custom.map((c) => <div key={c.key} className="addon-custom-settings"><Contribution item={c} ctx={{}} /></div>)}
    </div>
  );
}

function Status({ a }: { a: AddonInfo }) {
  const st = useAddons((r) => r.active[a.id]);
  const err = useAddons((r) => r.errors[a.id]);
  if (!a.compatible) return <Tooltip content={a.problems.join('; ')} relationship="description"><Badge appearance="tint" color="danger">Not compatible</Badge></Tooltip>;
  if (st === 'quarantined') return <span className="addon-state"><Badge appearance="tint" color="danger">Stopped after a crash</Badge><Button size="small" appearance="subtle" onClick={() => unquarantine(a.id)}>Try again</Button></span>;
  if (st === 'error') return <Tooltip content={err ?? ''} relationship="description"><Badge appearance="tint" color="danger">Error</Badge></Tooltip>;
  return null;
}

function OwnerControls({ a }: { a: AddonInfo }) {
  const [busy, setBusy] = useState('');
  const [e, setE] = useState('');
  const [confirm, setConfirm] = useState(false);
  const act = async (k: string, f: () => Promise<unknown>) => { setBusy(k); setE(''); try { await f(); await reload(); } catch (x) { setE(msg(x)); } finally { setBusy(''); } };
  const patch = (p: Record<string, unknown>) => act('patch', () => api.patch(`/api/addons/${a.id}`, p));
  const src = a.source;
  return (
    <div className="addon-owner">
      <Row label="Available to members" hint="Other users can only see and pick add-ons an admin makes available.">
        <Switch checked={a.available} onChange={(_, d) => void patch({ available: d.checked })} />
      </Row>
      <Row label={a.type === 'theme' ? 'Default theme' : 'On for everyone'}
        hint={a.type === 'theme' ? 'Used by everyone who hasn\'t picked a theme. Only one theme can be the default.' : 'Runs for every user; they can\'t turn it off.'}>
        <Switch checked={a.forced} onChange={(_, d) => void patch({ forced: d.checked })} />
      </Row>
      {a.hasServer && (
        <Row label="Allow server code" hint={<>This extension runs Python code inside the Logwatch server, with its access to your hosts, secrets and database. Only allow code you trust; it turns off again after every install or update.{a.server?.status === 'error' && <div className="addon-error">{a.server.error}</div>}</>}>
          <span className="addon-state">
            {a.server && <Badge appearance="tint" color={a.server.status === 'running' ? 'success' : a.server.status === 'error' ? 'danger' : 'informative'}>{a.server.status}</Badge>}
            <Switch checked={!!a.trustServer} onChange={(_, d) => void patch({ trustServer: d.checked })} />
          </span>
        </Row>
      )}
      <Row label="Source" hint={<span className="mono">{src?.kind === 'git' ? `${src.url}${src.ref ? ` @ ${src.ref}` : ''}${src.commit ? ` (${src.commit.slice(0, 7)})` : ''}` : src?.kind === 'upload' ? `uploaded ${src.file ?? ''}` : src?.kind ?? ''}<br />{a.dir}</span>}>
        <span className="addon-state">
          {src?.kind === 'git' && <Button size="small" icon={busy === 'up' ? <Spinner size="extra-tiny" /> : <ArrowDownloadRegular />} disabled={!!busy} onClick={() => void act('up', () => api.post(`/api/addons/${a.id}/update`))}>Update</Button>}
          {!a.builtin && <Button size="small" icon={<DeleteRegular />} disabled={!!busy} className={confirm ? 'confirm' : ''}
            onClick={() => { if (!confirm) { setConfirm(true); setTimeout(() => setConfirm(false), 4000); return; } void act('rm', () => api.del(`/api/addons/${a.id}`)); }}>
            {confirm ? (a.overrides ? 'Click again (built-in comes back)' : 'Click again to remove') : 'Remove'}</Button>}
        </span>
      </Row>
      {e && <div className="set-note addon-error">{e}</div>}
    </div>
  );
}

function AddonCard({ a, owner }: { a: AddonInfo; owner: boolean }) {
  const prefs = useStore((s) => s.prefs);
  const [open, setOpen] = useState(false);
  const on = a.type === 'theme' ? activeThemeId() === a.id : a.forced || !!prefs.extensions?.[a.id];
  const toggle = (v: boolean) => {
    if (a.type === 'theme') store.setPrefs({ addonTheme: v ? a.id : '' } as Partial<Prefs>);
    else store.setPrefs({ extensions: { ...(prefs.extensions ?? {}), [a.id]: v } } as Partial<Prefs>);
  };
  const hasSettings = a.settings.some((d) => d.scope !== 'server' || owner);
  return (
    <div className={`addon-card${on ? ' on' : ''}`}>
      <div className="addon-head">
        <span className="addon-big-ico"><AddonIcon icon={a.icon} addon={a.id} /></span>
        <div className="addon-meta">
          <div className="t">{a.name} <span className="v">{a.version}</span>
            {a.builtin && <Badge size="small" appearance="outline">built-in</Badge>}
            {a.overrides && <Badge size="small" appearance="outline">overrides built-in</Badge>}
            {owner && !a.available && <Badge size="small" appearance="tint" color="warning">admins only</Badge>}
            {a.apps?.length > 1 && <Badge size="small" appearance="outline">Logwatch + Synapse</Badge>}
          </div>
          <div className="h">{a.description}{a.author && <> · {a.author}</>}{a.homepage && <> · <a href={a.homepage} target="_blank" rel="noreferrer">site <OpenRegular /></a></>}</div>
        </div>
        <Status a={a} />
        {(owner || hasSettings) && <Button size="small" appearance="subtle" onClick={() => setOpen(!open)}>{open ? 'Less' : owner ? 'Manage' : 'Settings'}</Button>}
        <Tooltip content={a.type === 'extension' && a.forced ? 'Turned on for everyone' : on ? 'Turn off' : 'Turn on'} relationship="label">
          <Switch checked={on} disabled={!a.compatible || (a.type === 'extension' && a.forced)} onChange={(_, d) => toggle(d.checked)} />
        </Tooltip>
      </div>
      {open && <div className="addon-body"><AddonSettingsForm a={a} owner={owner} />{owner && <OwnerControls a={a} />}</div>}
    </div>
  );
}

function Install() {
  const [git, setGit] = useState('');
  const [ref, setRef] = useState('');
  const [name, setName] = useState('');
  const [busy, setBusy] = useState('');
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const run = async (k: string, f: () => Promise<{ addon?: AddonInfo }>) => {
    setBusy(k); setNote(null);
    try { const r = await f(); await reload(); setNote({ ok: true, text: r.addon ? `${r.addon.name} ${r.addon.version} installed${r.addon.hasServer ? '. Its server code stays off until you allow it.' : '.'}` : 'Done.' }); }
    catch (e) { setNote({ ok: false, text: msg(e) }); } finally { setBusy(''); }
  };
  const upload = async (f: File) => run('zip', async () => {
    const r = await fetch('/api/addons/install', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/octet-stream', 'x-file-name': f.name }, body: f });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error ?? j.detail ?? j.msg ?? `HTTP ${r.status}`);
    return j;
  });
  return (
    <Group title="Install" extra={<span className="h-actions"><Button size="small" appearance="subtle" icon={<ArrowSyncRegular />} onClick={() => void run('rl', () => api.post('/api/addons/reload'))}>Rescan folders</Button></span>}>
      <div className="set-note">Add-ons live in Logwatch's data folder, not in its source, so updating Logwatch never touches them. If one needs a newer Logwatch (or is made only for Synapse) it is listed but stays off.</div>
      <Row label="From git" hint="Any repo with a synapse-addon.json at the top (or one folder down): Logwatch and Synapse share the format. Pull updates from here later.">
        <span className="addon-state">
          <Input placeholder="https://github.com/you/my-theme" value={git} onChange={(_, d) => setGit(d.value)} style={{ minWidth: 260 }} />
          <Input placeholder="branch/tag" value={ref} onChange={(_, d) => setRef(d.value)} style={{ width: 110 }} />
          <Button appearance="primary" disabled={!git.trim() || !!busy} icon={busy === 'git' ? <Spinner size="extra-tiny" /> : <ArrowDownloadRegular />}
            onClick={() => void run('git', () => api.post('/api/addons/install', { git, ref }))}>Install</Button>
        </span>
      </Row>
      <Row label="From a file" hint=".zip or .tar.gz with the manifest inside">
        <input ref={file} type="file" accept=".zip,.tar.gz,.tgz" hidden onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) void upload(f); }} />
        <Button icon={busy === 'zip' ? <Spinner size="extra-tiny" /> : <ArrowUploadRegular />} disabled={!!busy} onClick={() => file.current?.click()}>Upload</Button>
      </Row>
      <Row label="Start a new one" hint="Creates a working skeleton in the add-ons folder that you can edit; changes show after Rescan.">
        <span className="addon-state">
          <Input placeholder="Name" value={name} onChange={(_, d) => setName(d.value)} style={{ width: 160 }} />
          <Button icon={<AddRegular />} disabled={!name.trim() || !!busy} onClick={() => void run('sc', () => api.post('/api/addons/scaffold', { type: 'theme', name }))}>Theme</Button>
          <Button icon={<AddRegular />} disabled={!name.trim() || !!busy} onClick={() => void run('sc', () => api.post('/api/addons/scaffold', { type: 'extension', name }))}>Extension</Button>
        </span>
      </Row>
      {note && <div className={`set-note${note.ok ? '' : ' addon-error'}`}>{note.text}</div>}
    </Group>
  );
}

export function AddonsSection({ owner }: { owner: boolean }) {
  const list = useAddons((r) => r.list);
  const loaded = useAddons((r) => r.loaded);
  const safe = useAddons((r) => r.safe);
  const [dirs, setDirs] = useState<{ user: string; builtin: string } | null>(null);
  useEffect(() => { void reload(); if (owner) api.get<{ dirs?: { user: string; builtin: string } }>('/api/addons').then((r) => setDirs(r.dirs ?? null), () => {}); }, [owner]);
  if (!loaded) return <Spinner size="small" />;
  const themes = list.filter((a) => a.type === 'theme');
  const exts = list.filter((a) => a.type === 'extension');
  return (
    <>
      <div className="set-note" style={{ marginBottom: 16 }}>
        Themes restyle Logwatch (the same themes work in Synapse); extensions add pages, commands and buttons. Your choices are saved to your account.
        {safe ? ' Safe mode is on, so none of them are running right now.' : <> If something breaks, open Logwatch with <a href="/?safe" className="mono">?safe</a> to start with all of them off.</>}
      </div>
      <Group title="Themes">
        {themes.length ? themes.map((a) => <AddonCard key={a.id} a={a} owner={owner} />) : <div className="set-note">No themes installed.</div>}
      </Group>
      <Group title="Extensions">
        {exts.length ? exts.map((a) => <AddonCard key={a.id} a={a} owner={owner} />) : <div className="set-note">No extensions installed.</div>}
      </Group>
      {owner && <Install />}
      {owner && dirs && <div className="set-note mono" style={{ fontSize: 12 }}>Add-ons folder: {dirs.user}<br />Built-in: {dirs.builtin}</div>}
    </>
  );
}

/** Appearance › Theme add-ons: None + one card per theme the user can pick. */
export function ThemePicker() {
  const list = useAddons((r) => r.list).filter((a) => a.type === 'theme' && a.compatible);
  const prefs = useStore((s) => s.prefs);
  const safe = useAddons((r) => r.safe);
  const owner = useStore((s) => s.me?.role === 'admin');
  useEffect(() => { if (!addonState().loaded) void reload(); }, []);
  if (!list.length) return null;
  const cur = activeThemeId();
  const pick = (id: string) => store.setPrefs({ addonTheme: id } as Partial<Prefs>);
  const sel = list.find((a) => a.id === cur);
  return (
    <Group title="Theme add-ons" extra={safe ? <Badge size="small" appearance="tint" color="warning" style={{ marginLeft: 8 }} icon={<ShieldErrorRegular />}>off in safe mode</Badge> : undefined}>
      <div className="swatches">
        <button className={`swatch${!cur ? ' on' : ''}`} onClick={() => pick('')}>
          <span className="prev" style={{ background: PALETTES.dark.bg }}><span style={{ background: PALETTES.dark.side }} /><span style={{ background: PALETTES.dark.panel, borderColor: PALETTES.dark.line }}><i style={{ background: 'var(--accent)' }} /></span></span>
          <span className="n">None</span>
        </button>
        {list.map((a) => {
          const m = a.theme?.modes?.[0] ?? 'dark';
          const p = { ...PALETTES[m], ...(a.theme?.palette?.[m] ?? {}) } as Record<string, string>;
          return (
            <button key={a.id} className={`swatch${cur === a.id ? ' on' : ''}`} onClick={() => pick(a.id)} title={a.description}>
              <span className="prev" style={{ background: p.bg }}><span style={{ background: p.side }} /><span style={{ background: p.panel, borderColor: p.line }}><i style={{ background: a.theme?.accent ?? 'var(--accent)' }} /></span></span>
              <span className="n">{a.name}</span>
            </button>
          );
        })}
      </div>
      {sel?.theme?.accent && <Row label="Use the theme's accent colour" hint="Off keeps your own accent colour with this theme.">
        <Switch checked={prefs.themeAccent !== false} onChange={(_, d) => store.setPrefs({ themeAccent: d.checked })} />
      </Row>}
      {sel && <AddonSettingsForm a={sel} owner={owner} />}
      {sel?.theme?.modes?.length === 1 && <div className="set-note">{sel.name} is {sel.theme.modes[0]}-only, so it uses {sel.theme.modes[0]} mode whatever you pick above.</div>}
      <div className="set-note"><Link to="/settings/addons">Manage themes and extensions</Link></div>
    </Group>
  );
}
