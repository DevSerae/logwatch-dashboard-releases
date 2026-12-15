import { useRef, useSyncExternalStore } from 'react';
import { api, events, type Sev } from './api';
import { DEFAULT_PREFS, type Prefs } from './theme';

export type Role = 'admin' | 'auditor' | string;
export type Me = {
  name: string; role: Role; external: boolean; via: string; email: string; totp_on: boolean; has_pw: boolean;
  recovery_left: number; last_login: number | null; created: number | null; prefs: Partial<Prefs>;
};
export type Policy = Record<string, any>;

export type Item = {
  key: string; source: string; kind: string; severity: Sev; title: string; detail: string; host?: string | null;
  first_seen: number; last_seen: number; count: number; status: string; note?: string | null; fix?: string | null;
  snooze_until?: number | null; acked_by?: string | null; tab?: string; [k: string]: any;
};
/** /api/board: everything the board pages draw from (see board_state() in app/web.py). */
export type Board = {
  items: Item[]; xs: { snoozed: Item[]; muted: Item[]; [k: string]: Item[] }; hidden: Record<string, number>;
  sev: Record<Sev, number>; worst: Sev | ''; tab_n: Record<string, number>; tab_sev: Record<string, Sev>;
  mods: Record<string, boolean>; feat: Record<string, any>; running: boolean; last_run: number | null; now: number;
  hosts: any[]; crowdsec: Record<string, any>; infra: Record<string, any>; expiries: any[]; up_bad: number; bans_now: number;
  ai_asks: any[]; ai_live: any[]; ai: Record<string, any>; ai_agent: string; title: string; host_label: string; user: string; role: Role;
  [k: string]: any;
};
export type UpdateState = { current: string; latest: string; available: boolean; url: string; notes: string; checked: number; published: string; error: string;
  check: boolean; auto: boolean; auto_at: string; repo: string; skip: string; later: number; request: any; status: Record<string, any>; updater: boolean;
  check_hours: number; seen: number; agent: string; prev: string };

type State = {
  me: Me | null; policy: Policy; mustEnroll: boolean; minPw: number; title: string; hostLabel: string; version: string;
  prefs: Prefs; board: Board | null; boardErr: string; boardAt: number; loadingBoard: boolean; update: UpdateState | null;
};

const PKEY = 'logwatch.prefs';
/** First visit on 4.0: carry the old board's appearance settings (lw-cust) over. */
function localPrefs(): Partial<Prefs> {
  try {
    const s = localStorage.getItem(PKEY);
    if (s) return JSON.parse(s);
    const c = JSON.parse(localStorage.getItem('lw-cust') ?? '{}') ?? {};
    const out: Partial<Prefs> = {};
    if (['system', 'dark', 'dim', 'black', 'light'].includes(c.theme)) out.theme = c.theme;
    if (typeof c.accent === 'string' && /^#[0-9a-f]{6}$/i.test(c.accent)) out.accent = c.accent;
    if (c.density === 'compact') out.density = 'compact';
    if (c.scale === 's') out.scale = 'small'; else if (c.scale === 'l') out.scale = 'large';
    if (c.glass === false) out.glass = false;
    if (c.motion === false) out.motion = false;
    if (typeof c.refresh === 'number') out.refresh = c.refresh;
    if (typeof c.start === 'string') out.start = c.start;
    return out;
  } catch { return {}; }
}

let state: State = {
  me: null, policy: {}, mustEnroll: false, minPw: 12, title: 'Logwatch', hostLabel: '', version: '',
  prefs: { ...DEFAULT_PREFS, ...localPrefs() }, board: null, boardErr: '', boardAt: 0, loadingBoard: false, update: null,
};
const listeners = new Set<() => void>();
const set = (p: Partial<State>) => { state = { ...state, ...p }; for (const l of listeners) l(); };
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };

/** Selectors may derive (filter/map): the value is cached until the state changes, so it stays referentially stable. */
export function useStore<T>(sel: (s: State) => T): T {
  const memo = useRef<{ s: State; sel: (s: State) => T; v: T } | null>(null);
  return useSyncExternalStore(subscribe, () => {
    if (memo.current?.s !== state || memo.current.sel !== sel) memo.current = { s: state, sel, v: sel(state) };
    return memo.current.v;
  });
}

let prefTimer: ReturnType<typeof setTimeout> | undefined;
let pollTimer: ReturnType<typeof setTimeout> | undefined;
let inflight: Promise<void> | null = null;
let again = false;

function schedule() {
  clearTimeout(pollTimer);
  const b = state.board;
  // a job is running: follow it closely; otherwise the user's refresh period (0 = events only)
  const s = b?.running ? 5 : state.prefs.refresh;
  if (s > 0) pollTimer = setTimeout(() => { if (document.visibilityState === 'visible') void store.loadBoard(); else schedule(); }, s * 1000);
}

/** Browser notification for new critical/error items while the tab is in the background. */
function notifyNew(prev: Board | null, next: Board) {
  if (!prev || !state.prefs.browserNotify || document.visibilityState === 'visible' || !('Notification' in window) || Notification.permission !== 'granted') return;
  const had = new Set(prev.items.map((i) => i.key));
  const fresh = next.items.filter((i) => !had.has(i.key) && (i.severity === 'critical' || i.severity === 'error'));
  if (!fresh.length) return;
  const n = new Notification(fresh.length === 1 ? fresh[0].title : `${fresh.length} new problems`, {
    body: fresh.length === 1 ? fresh[0].detail.slice(0, 180) : fresh.slice(0, 4).map((i) => i.title).join('\n'), tag: 'logwatch-new', icon: '/static/app/favicon.svg',
  });
  n.onclick = () => { window.focus(); n.close(); };
}

export const can = {
  /** auditors are read-only (the server refuses their changes too); admins can act */
  act: (r = state.me?.role) => r === 'admin',
  admin: (r = state.me?.role) => r === 'admin',
};

export const store = {
  get: () => state,
  subscribe,
  set,
  async loadMe() {
    const r = await api.get<{ user: Me; policy: Policy; must_enroll: boolean; min_pw: number; title: string; host_label: string; version: string }>('/api/me');
    // server prefs win over this browser's copy, so a second device picks them up
    const prefs = { ...DEFAULT_PREFS, ...localPrefs(), ...(r.user.prefs ?? {}) };
    set({ me: r.user, policy: r.policy, mustEnroll: r.must_enroll, minPw: r.min_pw, title: r.title || 'Logwatch', hostLabel: r.host_label, version: r.version, prefs });
  },
  /** One fetch at a time; a request while one is in flight queues exactly one more. */
  loadBoard(): Promise<void> {
    if (inflight) { again = true; return inflight; }
    set({ loadingBoard: true });
    inflight = api.get<Board>('/api/board').then((b) => {
      notifyNew(state.board, b);
      set({ board: b, boardErr: '', boardAt: Date.now() });
    }, (e: Error) => set({ boardErr: e.message })).finally(() => {
      inflight = null; set({ loadingBoard: false });
      if (again) { again = false; void store.loadBoard(); } else schedule();
    });
    return inflight;
  },
  async loadUpdate() { set({ update: await api.get<UpdateState>('/api/update') }); },
  setPrefs(p: Partial<Prefs>) {
    const prefs = { ...state.prefs, ...p };
    set({ prefs });
    localStorage.setItem(PKEY, JSON.stringify(prefs));
    clearTimeout(prefTimer);
    prefTimer = setTimeout(() => { void api.put('/api/me/prefs', prefs).catch(() => {}); }, 600);
    if ('refresh' in p) schedule();
  },
  async init() {
    await this.loadMe();
    await this.loadBoard();
    void this.loadUpdate().catch(() => {});
    events.on((ev) => {
      if (ev.t === 'board' || ev.t === 'ai') void this.loadBoard();
    });
    events.onReconnect(() => {
      void this.loadBoard();
      // the server came back on a new version (an update just went live): load the new web app instead of running the old one
      void api.get<{ version: string }>('/api/me').then((m) => { const v = state.version; if (v && m.version && m.version !== v) location.reload(); }, () => {});
    });
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && Date.now() - state.boardAt > 15_000) void this.loadBoard();
    });
    setInterval(() => { void this.loadUpdate().catch(() => {}); }, 30 * 60_000);
    events.connect();
  },
};
