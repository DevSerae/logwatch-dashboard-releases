// Talks to the Logwatch FastAPI backend. JSON endpoints live under /api; board actions are form posts that answer
// {ok, msg, tab} (400 + ok:false when refused). Errors throw an Error carrying the server's message.

export type Sev = 'critical' | 'error' | 'warning' | 'info';
export const SEVS: Sev[] = ['critical', 'error', 'warning', 'info'];
export type Reply = { ok: boolean; msg?: string; tab?: string; [k: string]: unknown };

export class ApiError extends Error {
  constructor(msg: string, public status: number, public data: Record<string, unknown>) { super(msg); }
}

/** 401 = the session ran out (or was signed out elsewhere): go to the sign-in page and come back here after. */
function signedOut(): never {
  if (location.pathname !== '/login') location.href = `/login?next=${encodeURIComponent(location.pathname + location.search)}`;
  throw new ApiError('Signed out', 401, {});
}

const message = (d: Record<string, unknown>, r: Response) => {
  const m = [d.err, d.msg, d.detail, d.error].find((x) => (typeof x === 'string' && x) || Array.isArray(x)); // first non-empty
  if (typeof m === 'string') return m;
  if (Array.isArray(m)) return m.map((x) => (x as { msg?: string }).msg ?? String(x)).join('; '); // FastAPI validation errors
  return `${r.status} ${r.statusText}`;
};

async function send<T>(method: string, url: string, body?: BodyInit, type?: string): Promise<T> {
  const r = await fetch(url, { method, credentials: 'same-origin', headers: type ? { 'content-type': type } : {}, body });
  if (r.status === 401 && !url.startsWith('/login') && !url.startsWith('/api/public/')) signedOut();
  const text = await r.text().catch(() => '');
  let data: Record<string, unknown> = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { msg: text.slice(0, 300) }; } // the guard answers in plain text
  if (!r.ok || data.ok === false) throw new ApiError(message(data, r), r.status, data);
  return data as T;
}

const json = (b: unknown) => JSON.stringify(b ?? {});
type FormValue = string | number | boolean | null | undefined | File | Blob | (string | number)[];
export type FormBody = Record<string, FormValue> | FormData | URLSearchParams;

function toForm(b: FormBody): BodyInit {
  if (b instanceof FormData || b instanceof URLSearchParams) return b;
  const files = Object.values(b).some((v) => v instanceof Blob);
  const f = files ? new FormData() : new URLSearchParams();
  for (const [k, v] of Object.entries(b)) {
    if (v === undefined || v === null || v === false) continue;
    for (const x of Array.isArray(v) ? v : [v]) {
      if (x instanceof Blob) (f as FormData).append(k, x, x instanceof File ? x.name : 'file');
      else f.append(k, x === true ? '1' : String(x));
    }
  }
  return f;
}

export const api = {
  get: <T = Record<string, any>>(u: string) => send<T>('GET', u),
  post: <T = Reply>(u: string, b: unknown = {}) => send<T>('POST', u, json(b), 'application/json'),
  put: <T = Reply>(u: string, b: unknown) => send<T>('PUT', u, json(b), 'application/json'),
  patch: <T = Reply>(u: string, b: unknown) => send<T>('PATCH', u, json(b), 'application/json'),
  del: <T = Reply>(u: string) => send<T>('DELETE', u),
  /** A board action (form post). false / null / undefined fields are left out, true is sent as "1". */
  form: <T = Reply>(u: string, b: FormBody) => send<T>('POST', u, toForm(b)),
};

// ---------- server events (SSE) ----------
export type ServerEvent =
  | { t: 'board' }
  | { t: 'addons' }
  | { t: 'addon'; id: string; data: unknown }
  | { t: 'ai' }
  | { t: string; [k: string]: unknown };

type Handler = (ev: ServerEvent) => void;

/** One shared event stream with reconnect. The board refetches on {t:'board'}; add-ons get their own events. */
class Events {
  private es: EventSource | null = null;
  private handlers = new Set<Handler>();
  private reconnects = new Set<() => void>();
  private delay = 1000;
  private opened = false;
  connect() {
    if (this.es) return;
    const es = new EventSource('/api/events');
    this.es = es;
    es.onopen = () => { this.delay = 1000; if (this.opened) for (const r of this.reconnects) r(); this.opened = true; };
    es.onmessage = (e) => { try { const ev = JSON.parse(e.data) as ServerEvent; for (const h of this.handlers) h(ev); } catch { /* keep-alive */ } };
    es.onerror = () => {
      es.close(); this.es = null;
      setTimeout(() => this.connect(), this.delay); this.delay = Math.min(this.delay * 2, 30_000);
    };
  }
  on(h: Handler) { this.handlers.add(h); return () => { this.handlers.delete(h); }; }
  onReconnect(f: () => void) { this.reconnects.add(f); return () => { this.reconnects.delete(f); }; }
}
export const events = new Events();

// ---------- formatting (the old board's Jinja filters) ----------
/** "3m ago" style, from epoch seconds. */
export function ago(ts: number | null | undefined, now = Date.now() / 1000) {
  if (!ts) return 'never';
  const s = Math.max(0, now - ts);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return new Date(ts * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}
/** Time until epoch seconds: "in 3h", "in 2d". */
export function left(ts: number | null | undefined, now = Date.now() / 1000) {
  if (!ts) return '';
  const s = ts - now;
  if (s <= 0) return 'now';
  if (s < 3600) return `${Math.ceil(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}
/** Local "YYYY-MM-DD HH:MM". */
export function isoTs(ts: number | null | undefined) {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
export function bytes(n: number | null | undefined) {
  if (n == null) return '';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0; let v = n;
  while (Math.abs(v) >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}
export const num = (n: number | null | undefined) => (n == null ? '' : n.toLocaleString());
export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** Compact age like the old board: "5m", "3h", "2d" (epoch seconds). */
export function age(ts: number | null | undefined, now = Date.now() / 1000) {
  if (!ts) return '';
  const s = Math.max(0, now - ts);
  return s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h` : `${Math.floor(s / 86400)}d`;
}
/** cscli / heartbeat times are UTC ISO strings without a zone. */
export const isoEpoch = (v: string | null | undefined) => { if (!v) return 0; const t = Date.parse(`${String(v).slice(0, 19)}Z`); return Number.isNaN(t) ? 0 : t / 1000; };
/** Time left until a UTC ISO timestamp (ban expiry). */
export function leftIso(v: string | null | undefined) {
  const s = isoEpoch(v) - Date.now() / 1000;
  return s <= 0 ? 'expired' : age(Date.now() / 1000 - s);
}
