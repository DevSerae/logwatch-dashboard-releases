// /api/waf cache shared by the Rules, Lists and Suggestions sub-tabs and the builder; changes go through wchange().
import { useEffect, useSyncExternalStore, type ReactNode } from 'react';
import { api, ApiError } from '../../../api';
import { toast } from '../../../addons/host';
import { confirm, notice } from '../../../lib/confirm';
import type { Waf } from './lib';

let waf: Waf | null = null, at = 0, err = '', pending: Promise<void> | null = null;
const ls = new Set<() => void>();
const emit = () => { snap = { waf, err }; for (const l of ls) l(); };
let snap: { waf: Waf | null; err: string } = { waf, err };

export function loadWaf(force = false) {
  if (pending) return pending;
  if (!force && waf && Date.now() - at < 60e3) return Promise.resolve();
  pending = api.get<Waf>('/api/waf').then((d) => { waf = d; at = Date.now(); err = ''; }, (e) => { err = String(e.message || e); })
    .finally(() => { pending = null; emit(); });
  return pending;
}
export const wafNow = () => waf;
/** Patch the cached payload (e.g. suggestions refreshed) without a reload. */
export function patchWaf(p: Partial<Waf>) { if (waf) { waf = { ...waf, ...p }; emit(); } }

export function useWaf() {
  const s = useSyncExternalStore((l) => { ls.add(l); return () => { ls.delete(l); }; }, () => snap);
  useEffect(() => { void loadWaf(); }, []);
  return s;
}

export type Ask = { title: string; body?: ReactNode; ok?: string; danger?: boolean; warn?: string };
export type ChangeReply = { ok: boolean; result?: string; audit?: number; id?: number; sugg?: Waf['sugg']; [k: string]: unknown };

/** Confirm (when asked), POST /api/waf/change, reload. null = cancelled or refused (the refusal is already shown). */
export async function wchange(body: Record<string, unknown>, ask?: Ask | null): Promise<ChangeReply | null> {
  if (ask && !(await confirm(ask))) return null;
  try {
    const r = await api.post<ChangeReply>('/api/waf/change', body);
    await loadWaf(true);
    return r;
  } catch (e) {
    // 200 + ok:false = saved, but a layer didn't take it: that's a reply, not a refusal
    if (e instanceof ApiError && e.status === 200 && 'result' in e.data) { await loadWaf(true); return e.data as ChangeReply; }
    await notice('Change not applied', (e as Error).message);
    return null;
  }
}
/** Tell how a change landed: a toast when every layer took it, a dialog when one didn't. */
export function wres(r: ChangeReply | null) {
  if (!r) return;
  if (r.ok) toast(r.result || 'Applied', 'success');
  else void notice('Saved, but a layer failed', r.result);
}
