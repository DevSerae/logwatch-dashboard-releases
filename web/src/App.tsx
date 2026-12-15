import { PageGuard } from './components/PageGuard';
import { Resizer, saveWidth, storedWidth } from './components/Resizer';
import { useEffect, useMemo, useRef, useState } from 'react';
import { FluentProvider, Spinner } from '@fluentui/react-components';
import { Navigate, Route, Routes, useLocation, useNavigate } from 'react-router';
import { accentOf, applyPrefs, fluentTheme, resolveTheme, type Resolved, type ThemeOverlay } from './theme';
import { startAddons, themeSettingVars, useAddons } from './addons/host';
import { AddonPage, AddonToasts, Replaceable, SafeModeBanner } from './addons/Slot';
import { store, useStore } from './store';
import { Sidebar } from './components/Sidebar';
import { AppBar } from './components/AppBar';
import { Palette } from './components/Palette';
import { Logo } from './components/Logo';
import { ConfirmHost } from './lib/confirm';
import { KnownHost } from './components/KnownDialog';
import { CtxMenuHost, setCtxNav } from './lib/ctx';
import { UxHost } from './lib/ux';
import { KeysHost } from './components/Keys';
import { TABS } from './lib/tabs';
import { Stub } from './tabs/Stub';
import { SettingsPage } from './pages/SettingsPage';
import { AiRunPage } from './pages/AiRun';
import { ActionTab } from './tabs/action/Action';
import { StatusTab } from './tabs/status/Status';
import { HostsTab } from './tabs/hosts/Hosts';
import { InfraTab } from './tabs/infra/Infra';
import { LogsTab } from './tabs/logs/Logs';
import { EventsTab } from './tabs/events/Events';
import { FeaturesTab } from './tabs/features/Features';
import { EdgeTab } from './tabs/edge/Edge';
import { ItemDrawer } from './components/ItemDrawer';
import { AskWatcher } from './components/Ai';
import { NeedBoard } from './components/Page';
import type { TabId } from './lib/tabs';

/** The active theme add-on as an overlay for theme.ts (null = Logwatch's own look). */
function useThemeOverlay(): ThemeOverlay {
  const a = useAddons((r) => r.theme);
  const data = useAddons((r) => (a ? r.userData[a.id] : undefined));
  return useMemo(() => (a?.theme || a ? { id: a.id, ...(a.theme ?? {}), settingVars: themeSettingVars(a) } : null), [a, data]); // eslint-disable-line react-hooks/exhaustive-deps
}

function useResolvedTheme(ov: ThemeOverlay): Resolved {
  const pref = useStore((s) => s.prefs.theme);
  const [sys, setSys] = useState(0);
  useEffect(() => {
    const m = matchMedia('(prefers-color-scheme: light)');
    const f = () => setSys((n) => n + 1);
    m.addEventListener('change', f); return () => m.removeEventListener('change', f);
  }, []);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  return useMemo(() => resolveTheme(pref, ov), [pref, sys, ov]);
}

export function App() {
  const [ready, setReady] = useState(false);
  const [error, setError] = useState('');
  const prefs = useStore((s) => s.prefs);
  const mustEnroll = useStore((s) => s.mustEnroll);
  const overlay = useThemeOverlay();
  const resolved = useResolvedTheme(overlay);
  const narrow = () => window.matchMedia('(max-width: 860px)').matches;
  const [collapsed, setCollapsed] = useState(narrow);
  const [palette, setPalette] = useState(false);
  const [sideW, setSideW] = useState<number | null>(() => storedWidth('logwatch.sideW'));
  const resizeSide = (w: number | null) => { setSideW(w); saveWidth('logwatch.sideW', w); };
  const loc = useLocation();
  const nav = useNavigate();
  useEffect(() => { setCtxNav((to) => nav(to)); }, [nav]);
  const started = useRef(false);

  useEffect(() => { store.init().then(() => setReady(true), (e) => setError(String(e.message ?? e))); }, []);
  useEffect(() => { if (ready) startAddons((to) => nav(to)); }, [ready, nav]);
  // the start tab (Settings › Appearance) applies to the first load of the bare board URL only
  useEffect(() => {
    if (!ready || started.current) return;
    started.current = true;
    const start = store.get().prefs.start;
    const remember = start === 'last' ? localStorage.getItem('logwatch.lastTab') : start;
    const t = TABS.find((x) => x.id === remember);
    if (loc.pathname === '/' && !loc.search && t && t.path !== '/') nav(t.path, { replace: true });
  }, [ready]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const t = TABS.find((x) => x.path === loc.pathname);
    if (t) localStorage.setItem('logwatch.lastTab', t.id);
  }, [loc.pathname]);
  // an account that must set up MFA first can only reach its account page (the server enforces it too)
  useEffect(() => { if (ready && mustEnroll && loc.pathname !== '/settings/account') nav('/settings/account?enroll=1', { replace: true }); }, [ready, mustEnroll, loc.pathname, nav]);
  useEffect(() => applyPrefs(prefs, resolved, overlay), [prefs, resolved, overlay]);
  // first path segment on <html>, so themes can style one page differently (html[data-route='edge'])
  useEffect(() => { document.documentElement.dataset.route = loc.pathname.split('/')[1] || 'action'; }, [loc.pathname]);
  useEffect(() => { if (narrow()) setCollapsed(true); }, [loc.pathname]);
  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setPalette((p) => !p); }
      else if ((e.ctrlKey || e.metaKey) && e.key === '\\') { e.preventDefault(); setCollapsed((c) => !c); }
    };
    addEventListener('keydown', k); return () => removeEventListener('keydown', k);
  }, []);

  // iOS ignores interactive-widget=resizes-content: track how much of the screen the keyboard covers.
  useEffect(() => {
    const vv = window.visualViewport; if (!vv) return;
    const root = document.documentElement;
    const on = () => {
      const kb = Math.max(0, Math.round(innerHeight - vv.height - vv.offsetTop));
      root.style.setProperty('--kb', kb > 80 ? `${kb}px` : '0px');
      root.classList.toggle('kb-open', kb > 80);
    };
    vv.addEventListener('resize', on); vv.addEventListener('scroll', on); on();
    return () => { vv.removeEventListener('resize', on); vv.removeEventListener('scroll', on); };
  }, []);

  // phones: the sidebar follows the finger. Swipe right opens it, swipe left closes it; past a third of the way, or a flick, commits.
  useEffect(() => {
    type G = { x: number; y: number; t: number; mode: 'side-open' | 'side-close' | null; locked: boolean; dead: boolean; el: HTMLElement | null; w: number; dx: number };
    let g: G | null = null;
    const skip = (el: EventTarget | null) => {
      for (let n = el as HTMLElement | null; n && n !== document.body; n = n.parentElement) {
        if (n.matches('input, textarea, select, pre, canvas, svg.chart, [contenteditable], [data-no-swipe], [role="dialog"], [role="menu"], [role="listbox"]')) return true;
        const ox = getComputedStyle(n).overflowX;
        if ((ox === 'auto' || ox === 'scroll') && n.scrollWidth > n.clientWidth + 2) return true;
      }
      return !!document.querySelector('[role="dialog"], .pal-scrim');
    };
    const sideEl = () => document.querySelector<HTMLElement>('.shell > .side');
    const scrimEl = () => document.querySelector<HTMLElement>('.shell > .scrim');
    const reset = (el: HTMLElement | null) => { if (el) { el.style.transition = ''; el.style.transform = ''; el.style.visibility = ''; } const s = scrimEl(); if (s) { s.style.transition = ''; s.style.opacity = ''; } };
    const down = (e: TouchEvent) => {
      g = narrow() && e.touches.length === 1 && !skip(e.target) ? { x: e.touches[0].clientX, y: e.touches[0].clientY, t: Date.now(), mode: null, locked: false, dead: false, el: null, w: 0, dx: 0 } : null;
    };
    const move = (e: TouchEvent) => {
      if (!g || g.dead) return;
      const t = e.touches[0]; const dx = t.clientX - g.x; const dy = t.clientY - g.y;
      if (!g.locked) {
        if (Math.abs(dx) < 10 && Math.abs(dy) < 10) return;
        if (Math.abs(dy) > Math.abs(dx)) { g.dead = true; return; }
        const open = !document.querySelector('.shell.collapsed');
        g.mode = open ? (dx < 0 ? 'side-close' : null) : dx > 0 ? 'side-open' : null;
        if (!g.mode) { g.dead = true; return; }
        g.locked = true; g.x = t.clientX; g.t = Date.now();
        g.el = sideEl(); g.w = g.el?.offsetWidth || innerWidth;
        if (g.el) { g.el.style.transition = 'none'; g.el.style.visibility = 'visible'; }
        const s = scrimEl(); if (s) s.style.transition = 'none';
        return;
      }
      e.preventDefault();
      g.dx = t.clientX - g.x;
      const el = g.el; if (!el) return;
      const off = g.mode === 'side-open' ? Math.min(0, -g.w + g.dx) : Math.min(0, g.dx);
      el.style.transform = `translateX(${off}px)`;
      const s = scrimEl(); if (s && g.mode === 'side-close') s.style.opacity = String(1 + off / g.w);
    };
    const up = () => {
      if (!g?.locked) { g = null; return; }
      const { mode, el, w, dx, t } = g; g = null;
      const v = Math.abs(dx) / Math.max(1, Date.now() - t);
      const commit = Math.abs(dx) > w / 3 || (v > 0.45 && Math.abs(dx) > 30);
      reset(el);
      if (mode === 'side-open' && commit && dx > 0) setCollapsed(false);
      else if (mode === 'side-close' && commit && dx < 0) setCollapsed(true);
      if (commit) navigator.vibrate?.(8);
    };
    const cancel = () => { if (g?.locked) reset(g.el); g = null; };
    addEventListener('touchstart', down, { passive: true }); addEventListener('touchmove', move, { passive: false });
    addEventListener('touchend', up, { passive: true }); addEventListener('touchcancel', cancel);
    return () => { removeEventListener('touchstart', down); removeEventListener('touchmove', move); removeEventListener('touchend', up); removeEventListener('touchcancel', cancel); };
  }, []);

  const accent = accentOf(prefs, overlay);
  const theme = useMemo(() => fluentTheme(resolved, accent, overlay), [resolved, accent, overlay]);
  const toggleSide = () => setCollapsed((c) => !c);
  const pp = { collapsed, onToggle: toggleSide };
  const closeOnNarrow = () => { if (narrow()) setCollapsed(true); };

  return (
    <FluentProvider theme={theme} className="root-provider">
      {!ready ? (
        <div className="boot">
          {error ? <div className="msg-err">Couldn't reach Logwatch: {error}</div> : <><Logo size={44} /><Spinner size="tiny" /></>}
        </div>
      ) : (
        <div className={`shell${collapsed ? ' collapsed' : ''}`} style={sideW ? { ['--side-user' as string]: `${sideW}px` } : undefined}>
          {!collapsed && <Resizer className="rz-side" label="Resize sidebar" grow={1} value={sideW ?? 248} min={200} max={() => Math.min(440, innerWidth * 0.5)} onChange={resizeSide} onReset={() => resizeSide(null)} />}
          <AppBar onToggle={toggleSide} onSearch={() => setPalette(true)} />
          <Replaceable region="sidebar" ctx={{ onNav: closeOnNarrow }}><Sidebar onNav={closeOnNarrow} /></Replaceable>
          {!collapsed && <div className="scrim" onClick={toggleSide} style={narrow() ? undefined : { display: 'none' }} />}
          <main className="main">
            <SafeModeBanner />
            <div className="page-anim" key={loc.pathname.split('/').slice(0, 2).join('/')}>
              <PageGuard at={loc.pathname + loc.search}>
              <Routes>
                {TABS.map((t) => <Route key={t.id} path={t.path} element={<NeedBoard tab={t.id}>{tabEl(t.id)}</NeedBoard>} />)}
                <Route path="/x/:addon/:page" element={<AddonPage {...pp} />} />
                <Route path="/ai/:rid" element={<AiRunPage />} />
                <Route path="/settings/:section?" element={<SettingsPage />} />
                <Route path="/account" element={<Navigate to="/settings/account" replace />} />
                <Route path="/users" element={<Navigate to="/settings/users" replace />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
              </PageGuard>
            </div>
          </main>
          <Palette open={palette} onClose={() => setPalette(false)} />
          <ItemDrawer />
          <AskWatcher />
          <ConfirmHost />
          <KnownHost />
          <CtxMenuHost />
          <UxHost />
          <KeysHost />
          <AddonToasts />
        </div>
      )}
    </FluentProvider>
  );
}

/** Ported tabs; the rest still show the placeholder. */
function tabEl(id: TabId) {
  switch (id) {
    case 'action': return <ActionTab />;
    case 'up': return <StatusTab />;
    case 'edge': return <EdgeTab />;
    case 'hosts': return <HostsTab />;
    case 'infra': return <InfraTab />;
    case 'logs': return <LogsTab />;
    case 'week': return <EventsTab />;
    case 'features': return <FeaturesTab />;
    default: return <Stub tab={id} />;
  }
}

export type PageProps = { collapsed: boolean; onToggle: () => void };
