import * as React from 'react';
import * as ReactDOM from 'react-dom';
import { createRoot } from 'react-dom/client';
import { useRef, useSyncExternalStore, type ReactNode } from 'react';
import {
  Badge, Button, Checkbox, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle, DialogTrigger, Divider, Dropdown, Field, Input,
  Link as FluentLink, Menu, MenuItem, MenuList, MenuPopover, MenuTrigger, Option, ProgressBar, Spinner, Switch, Tab, TabList, Textarea, Tooltip,
} from '@fluentui/react-components';
import { api, events, type ServerEvent } from '../api';
import { store } from '../store';
import type { Prefs } from '../theme';

// The browser half of the add-on system, the same as Synapse's (one manifest format and API for the app family).
// Everything an add-on can touch goes through the object built in makeApi(); it is versioned (API_VERSION, docs/addons.md)
// so Logwatch internals can change without breaking add-ons. `app` says which app is running it.

export const API_VERSION = 1;

export type SettingDef = {
  key: string; label: string; type: 'boolean' | 'string' | 'text' | 'number' | 'select' | 'color';
  default?: unknown; hint?: string; options?: { value: string; label: string }[]; min?: number; max?: number;
  scope?: 'user' | 'server'; var?: string; unit?: string;
};
export type ThemeSpec = {
  modes?: ('dark' | 'light')[]; accent?: string;
  palette?: Partial<Record<'dark' | 'light', Record<string, string>>>;
  tokens?: Partial<Record<'dark' | 'light', Record<string, string>>>;
  vars?: Partial<Record<'dark' | 'light' | 'all', Record<string, string>>>;
};
export type AddonInfo = {
  id: string; name: string; version: string; type: 'theme' | 'extension'; description: string; author: string; homepage: string; icon: string | null;
  styles: string[]; main: string | null; theme: ThemeSpec | null; settings: SettingDef[]; serverConfig: Record<string, unknown>;
  apps: string[]; builtin: boolean; overrides: boolean; compatible: boolean; problems: string[]; rev: number; available: boolean; forced: boolean;
  // owner only
  hasServer?: boolean; trustServer?: boolean; server?: { status: 'running' | 'error' | 'stopped'; error?: string; at: number } | null;
  source?: { kind: 'builtin' | 'folder' | 'git' | 'upload'; url?: string; ref?: string; commit?: string; file?: string }; dir?: string; installed?: number | null; updated?: number | null;
};

/** What a contribution renders: a React node from render(), or plain DOM via mount(el) (return a cleanup). */
export type Renderable<C> = { render?: (ctx: C) => ReactNode; mount?: (el: HTMLElement, ctx: C) => void | (() => void) };
type Owned = { addon: string; key: string };
export type Page = Owned & Renderable<{ params: URLSearchParams }> & { id: string; title: string; icon?: unknown; sidebar?: boolean };
export type SideItem = Owned & { id: string; label: string; icon?: unknown; to?: string; onClick?: () => void };
export type Command = Owned & { id: string; label: string; hint?: string; group?: string; icon?: unknown; run: () => void };
export type SlotItem = Owned & Renderable<any> & { slot: string; order: number };
export type SettingsUi = Owned & Renderable<Record<string, never>>;
export type Replacement = Owned & Renderable<any> & { region: string };
type Toast = { id: number; text: string; kind: 'info' | 'success' | 'warning' | 'error'; addon: string };

/** Slots an extension can fill (docs/addons.md lists what each gets as ctx). */
export const SLOTS = ['appbar.end', 'sidebar.top', 'sidebar.bottom', 'tab.top', 'tab.bottom', 'item.actions'] as const;
/** Regions an extension can take over entirely; Logwatch falls back to its own if the replacement throws. */
export const REGIONS = ['sidebar'] as const;

type Reg = {
  list: AddonInfo[]; safe: boolean; serverSafe: boolean; loaded: boolean; settled: boolean;
  active: Record<string, 'running' | 'error' | 'quarantined' | 'off'>; errors: Record<string, string>;
  pages: Page[]; side: SideItem[]; commands: Command[]; slots: SlotItem[]; settingsUi: SettingsUi[]; replace: Replacement[];
  toasts: Toast[]; theme: AddonInfo | null; userData: Record<string, Record<string, unknown>>;
};
let reg: Reg = {
  list: [], safe: false, serverSafe: false, loaded: false, settled: false, active: {}, errors: {}, pages: [], side: [], commands: [], slots: [], settingsUi: [], replace: [],
  toasts: [], theme: null, userData: {},
};
const listeners = new Set<() => void>();
const set = (p: Partial<Reg>) => { reg = { ...reg, ...p }; for (const l of listeners) l(); };
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };
/** Selectors may derive (filter/map): the result is cached until the registry changes, so it stays referentially stable. */
export function useAddons<T>(sel: (r: Reg) => T): T {
  const memo = useRef<{ r: Reg; sel: (r: Reg) => T; v: T } | null>(null);
  return useSyncExternalStore(subscribe, () => {
    if (memo.current?.r !== reg || memo.current.sel !== sel) memo.current = { r: reg, sel, v: sel(reg) };
    return memo.current.v;
  });
}
export const addonState = () => reg;

// ---------- safe mode + crash guard ----------
const SAFE = 'logwatch.safe';
const BOOT = 'logwatch.addonBoot';
const QUAR = 'logwatch.addonQuarantine';
if (new URLSearchParams(location.search).has('safe')) sessionStorage.setItem(SAFE, '1');
export const clientSafe = () => sessionStorage.getItem(SAFE) === '1';
export function exitSafeMode() { sessionStorage.removeItem(SAFE); const u = new URL(location.href); u.searchParams.delete('safe'); location.replace(u); }
const quarantined = (): string[] => { try { return JSON.parse(localStorage.getItem(QUAR) ?? '[]'); } catch { return []; } };
export function unquarantine(id: string) { localStorage.setItem(QUAR, JSON.stringify(quarantined().filter((x) => x !== id))); void reload(); }
// an extension was mid-activation when this page last died (froze or crashed the tab): keep it off in this browser
{
  const stuck = localStorage.getItem(BOOT);
  if (stuck) { localStorage.setItem(QUAR, JSON.stringify([...new Set([...quarantined(), stuck])])); localStorage.removeItem(BOOT); }
}

export const fileUrl = (a: Pick<AddonInfo, 'id' | 'rev'>, f: string) => `/api/addons/${encodeURIComponent(a.id)}/files/${f.split('/').map(encodeURIComponent).join('/')}?v=${a.rev}`;

// ---------- which add-ons are on for this user ----------
type AddonPrefs = { addonTheme?: string | null; extensions?: Record<string, boolean> };
const prefs = () => store.get().prefs as Prefs & AddonPrefs;

export function activeThemeId(list = reg.list): string | null {
  const usable = (id?: string | null) => list.find((a) => a.id === id && a.type === 'theme' && a.compatible);
  const pick = prefs().addonTheme;
  if (pick === '') return null; // picked "none"
  if (pick && usable(pick)) return pick;
  return list.find((a) => a.type === 'theme' && a.forced && a.compatible)?.id ?? null; // owner's default theme
}
export function extensionOn(a: AddonInfo) {
  if (a.type !== 'extension' || !a.compatible) return false;
  return a.forced || !!prefs().extensions?.[a.id];
}

// ---------- styles ----------
function syncStyles(want: AddonInfo[]) {
  const keep = new Set<string>();
  for (const a of want) for (const f of a.styles) {
    const href = fileUrl(a, f); keep.add(href);
    if (!document.head.querySelector(`link[data-addon][href="${CSS.escape(href)}"]`)) {
      const l = document.createElement('link'); l.rel = 'stylesheet'; l.href = href; l.dataset.addon = a.id; document.head.appendChild(l);
    }
  }
  document.head.querySelectorAll<HTMLLinkElement>('link[data-addon]').forEach((l) => { if (!keep.has(l.getAttribute('href')!)) l.remove(); });
}

// ---------- extensions ----------
type Running = { rev: number; dispose: (() => void)[] };
const running = new Map<string, Running>();

function stop(id: string) {
  const r = running.get(id);
  if (!r) return;
  running.delete(id);
  for (const f of r.dispose.reverse()) { try { f(); } catch (e) { console.warn(`[addon ${id}] dispose`, e); } }
  const drop = <T extends Owned>(xs: T[]) => xs.filter((x) => x.addon !== id);
  set({ pages: drop(reg.pages), side: drop(reg.side), commands: drop(reg.commands), slots: drop(reg.slots), settingsUi: drop(reg.settingsUi), replace: drop(reg.replace) });
}

let toastN = 0;
/** A short message in the corner (the app's own board actions use it too; addon '' = Logwatch itself). */
export function toast(text: string, kind: Toast['kind'] = 'info', addon = '') {
  const t = { id: ++toastN, text: String(text), kind, addon };
  set({ toasts: [...reg.toasts, t] });
  setTimeout(() => set({ toasts: reg.toasts.filter((x) => x.id !== t.id) }), kind === 'error' ? 7000 : 4000);
}
function makeApi(a: AddonInfo, run: Running, navigate: (to: string) => void) {
  const id = a.id;
  let n = 0;
  const own = <T extends object>(x: T) => ({ ...x, addon: id, key: `${id}:${n++}` });
  const add = <K extends 'pages' | 'side' | 'commands' | 'slots' | 'settingsUi' | 'replace'>(k: K, item: Reg[K][number]) => {
    set({ [k]: [...reg[k], item] } as Partial<Reg>);
    const off = () => set({ [k]: (reg[k] as Owned[]).filter((x) => x.key !== (item as Owned).key) } as Partial<Reg>);
    run.dispose.push(off); return off;
  };
  const defs = a.settings.filter((d) => d.scope !== 'server');
  const data = () => reg.userData[id] ?? {};
  const listeners = settingListeners.get(id) ?? new Set();
  settingListeners.set(id, listeners);
  const server = (m: 'get' | 'post' | 'put' | 'patch' | 'del') => (p: string, b?: unknown) => {
    const url = `/api/x/${id}/${p.replace(/^\/+/, '')}`;
    return m === 'get' || m === 'del' ? api[m](url) : (api[m] as (u: string, b: unknown) => Promise<unknown>)(url, b ?? {});
  };
  const host = {
    id, app: 'logwatch' as const, apiVersion: API_VERSION, version: store.get().version, manifest: a,
    React, ReactDOM, createRoot, h: React.createElement, Fragment: React.Fragment,
    Fluent: { Badge, Button, Checkbox, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle, DialogTrigger, Divider, Dropdown, Field, Input, Link: FluentLink, Menu, MenuItem, MenuList, MenuPopover, MenuTrigger, Option, ProgressBar, Spinner, Switch, Tab, TabList, Textarea, Tooltip },
    ui: {
      /** A full page at /x/<addon>/<id>; sidebar: true also puts it in the sidebar. */
      page: (p: Omit<Page, 'addon' | 'key'>) => add('pages', own(p)),
      sidebar: (s: Omit<SideItem, 'addon' | 'key'>) => add('side', own(s)),
      command: (c: Omit<Command, 'addon' | 'key'>) => add('commands', own(c)),
      slot: (slot: string, r: Renderable<any> | ((ctx: any) => ReactNode), order = 0) =>
        add('slots', own({ slot, order, ...(typeof r === 'function' ? { render: r } : r) })),
      settings: (r: Renderable<Record<string, never>> | (() => ReactNode)) => add('settingsUi', own(typeof r === 'function' ? { render: r } : r)),
      replace: (region: string, r: Renderable<any> | ((ctx: any) => ReactNode)) => add('replace', own({ region, ...(typeof r === 'function' ? { render: r } : r) })),
      style(css: string) {
        const s = document.createElement('style'); s.dataset.addon = id; s.textContent = css; document.head.appendChild(s);
        const off = () => s.remove(); run.dispose.push(off); return off;
      },
    },
    store: {
      get: () => { const s = store.get(); return { me: s.me, prefs: s.prefs, board: s.board, version: s.version, title: s.title }; },
      subscribe: (fn: () => void) => { const off = store.subscribe(fn); run.dispose.push(off); return off; },
    },
    api: { get: api.get, post: api.post, put: api.put, patch: api.patch, del: api.del, form: api.form },
    board: { reload: () => store.loadBoard() },
    server: { get: server('get'), post: server('post'), put: server('put'), patch: server('patch'), del: server('del') },
    events: { on: (fn: (ev: ServerEvent | { t: 'addon'; id: string; data: unknown }) => void) => { const off = events.on(fn as never); run.dispose.push(off); return off; } },
    navigate,
    prefs: { get: () => store.get().prefs, set: (p: Partial<Prefs>) => store.setPrefs(p) },
    settings: {
      get: (k: string) => {
        const d = a.settings.find((x) => x.key === k);
        if (d?.scope === 'server') return a.serverConfig[k] ?? d.default;
        const v = (data().__settings as Record<string, unknown> | undefined)?.[k];
        return v === undefined ? d?.default : v;
      },
      all: () => Object.fromEntries(a.settings.map((d) => [d.key, host.settings.get(d.key)])),
      set: (k: string, v: unknown) => { if (defs.some((d) => d.key === k)) setUserSetting(id, k, v); },
      onChange: (fn: (k: string, v: unknown) => void) => { listeners.add(fn); const off = () => listeners.delete(fn); run.dispose.push(off); return off; },
    },
    /** Small per-user key/value store kept on the server (256 KB per add-on). */
    storage: {
      get: (k: string) => data()[k],
      set: (k: string, v: unknown) => { if (k !== '__settings') writeUserData(id, { ...data(), [k]: v }); },
      remove: (k: string) => { const d = { ...data() }; delete d[k]; writeUserData(id, d); },
      all: () => { const { __settings: _s, ...rest } = data(); return rest; },
    },
    toast: (text: string, kind: Toast['kind'] = 'info') => toast(text, kind, id),
    asset: (f: string) => fileUrl(a, f),
    onDispose(fn: () => void) { run.dispose.push(fn); },
  };
  return host;
}

async function start(a: AddonInfo, navigate: (to: string) => void) {
  if (!a.main) { set({ active: { ...reg.active, [a.id]: 'running' } }); return; }
  const run: Running = { rev: a.rev, dispose: [] };
  running.set(a.id, run);
  if (!(a.id in reg.userData)) {
    const d = await api.get<{ data: Record<string, unknown> }>(`/api/addons/${a.id}/data`).catch(() => ({ data: {} }));
    set({ userData: { ...reg.userData, [a.id]: d.data } });
  }
  localStorage.setItem(BOOT, a.id);
  try {
    const mod = await import(/* @vite-ignore */ fileUrl(a, a.main));
    const activate = mod.default ?? mod.activate;
    if (typeof activate !== 'function') throw new Error(`${a.main} must export default function activate(app)`);
    const r = await activate(makeApi(a, run, navigate));
    if (typeof r === 'function') run.dispose.push(r);
    set({ active: { ...reg.active, [a.id]: 'running' }, errors: { ...reg.errors, [a.id]: '' } });
  } catch (e) {
    console.error(`[addon ${a.id}]`, e);
    stop(a.id);
    set({ active: { ...reg.active, [a.id]: 'error' }, errors: { ...reg.errors, [a.id]: e instanceof Error ? e.message : String(e) } });
  } finally { localStorage.removeItem(BOOT); }
}

let nav: (to: string) => void = (to) => { history.pushState(null, '', to); dispatchEvent(new PopStateEvent('popstate')); };
let syncing: Promise<void> = Promise.resolve();

/** Bring running extensions, loaded styles and the theme in line with the list + this user's prefs. */
function sync() {
  syncing = syncing.then(async () => {
    const safe = reg.safe;
    const theme = safe ? null : reg.list.find((a) => a.id === activeThemeId()) ?? null;
    const q = quarantined();
    const exts = safe ? [] : reg.list.filter((a) => extensionOn(a) && !q.includes(a.id));
    if (theme?.settings.some((d) => d.var)) await loadUserData(theme.id);
    syncStyles([...(theme ? [theme] : []), ...exts]);
    const want = new Map(exts.map((a) => [a.id, a]));
    const active: Reg['active'] = {};
    for (const id of [...running.keys()]) if (!want.has(id) || want.get(id)!.rev !== running.get(id)!.rev) stop(id);
    for (const a of reg.list) if (a.type === 'extension') active[a.id] = q.includes(a.id) && extensionOn(a) ? 'quarantined' : 'off';
    set({ theme, active: { ...active, ...Object.fromEntries([...running.keys()].map((id) => [id, reg.active[id] ?? 'running'])) } });
    for (const a of exts) if (!running.has(a.id)) await start(a, nav);
    set({ settled: true });
  }).catch((e) => console.error('add-on sync', e));
  return syncing;
}

export async function reload() {
  const r = await api.get<{ addons: AddonInfo[]; safe: boolean }>('/api/addons').catch(() => null);
  if (!r) return;
  set({ list: r.addons, serverSafe: r.safe, safe: r.safe || clientSafe(), loaded: true });
  await sync();
}

let started = false;
/** Called once the store is ready (prefs + me loaded). */
export function startAddons(navigate: (to: string) => void) {
  nav = navigate;
  if (started) return;
  started = true;
  void reload();
  events.on((ev) => { if ((ev as { t: string }).t === 'addons') void reload(); });
  // theme / extension toggles live in prefs: follow them (and other devices' changes after a reload)
  let last = JSON.stringify([prefs().addonTheme, prefs().extensions]);
  store.subscribe(() => {
    const k = JSON.stringify([prefs().addonTheme, prefs().extensions]);
    if (k !== last) { last = k; void sync(); }
  });
}

/** Theme settings that write CSS variables, with this user's values. */
export function themeSettingVars(a: AddonInfo | null): Record<string, string> {
  if (!a) return {};
  const user = (reg.userData[a.id]?.__settings ?? {}) as Record<string, unknown>;
  const out: Record<string, string> = {};
  for (const d of a.settings) {
    if (!d.var) continue;
    const v = d.scope === 'server' ? a.serverConfig[d.key] ?? d.default : user[d.key] ?? d.default;
    if (v === undefined || v === null || v === '') continue;
    out[d.var] = typeof v === 'number' ? `${v}${d.unit ?? ''}` : typeof v === 'boolean' ? (v ? '1' : '0') : String(v);
  }
  return out;
}

/** Settings UI writes for any add-on (themes don't run code, so the host does it for them). */
export async function loadUserData(id: string) {
  if (id in reg.userData) return reg.userData[id];
  const d = await api.get<{ data: Record<string, unknown> }>(`/api/addons/${id}/data`).catch(() => ({ data: {} }));
  set({ userData: { ...reg.userData, [id]: d.data } });
  return d.data;
}
const saveTimers: Record<string, ReturnType<typeof setTimeout>> = {};
const settingListeners = new Map<string, Set<(k: string, v: unknown) => void>>();
function writeUserData(id: string, d: Record<string, unknown>) {
  set({ userData: { ...reg.userData, [id]: d } });
  clearTimeout(saveTimers[id]); saveTimers[id] = setTimeout(() => { void api.put(`/api/addons/${id}/data`, { data: d }); }, 400);
}
export function setUserSetting(id: string, k: string, v: unknown) {
  writeUserData(id, { ...(reg.userData[id] ?? {}), __settings: { ...((reg.userData[id]?.__settings as object) ?? {}), [k]: v } });
  for (const f of settingListeners.get(id) ?? []) { try { f(k, v); } catch (e) { console.warn(`[addon ${id}] settings.onChange`, e); } }
}
