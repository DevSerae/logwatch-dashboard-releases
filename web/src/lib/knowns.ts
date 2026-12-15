// The browser copy of app/knowns.py's matcher, for the Events and Logs tabs (items are matched on the server).
// Keep the two in step.
import { useMemo } from 'react';
import { useStore } from '../store';
import { hostOf, type LogLine } from './logsql';

export type Sev = 'critical' | 'error' | 'warning' | 'info';
export const SEVS: Sev[] = ['critical', 'error', 'warning', 'info'];
export type Rule = { source?: string; host?: string; key?: string; text?: string; text_re?: boolean; severity?: Sev[]; any?: string };
export type Action = 'expected' | 'suppress' | 'lower' | 'resolve';
export type Scope = 'items' | 'events' | 'logs';
export type Timing = { kind: 'always' } | { kind: 'expires'; until: number } | { kind: 'recurring'; days: number[]; from: string; to: string };
export type Known = {
  id: number; text: string; rule: Rule; action: Action; lower_to: Sev; scope: Scope[]; timing: Timing; enabled: boolean;
  has_rule: boolean; hits: number; last_hit: number | null; who: string; created: number; updated: number | null;
  status?: 'active' | 'waiting' | 'expired' | 'off';
};
export type Obj = { kind: 'item' | 'event' | 'log'; source: string; key?: string; host?: string; title: string; detail?: string; severity?: string };

export const ACTION_TXT: Record<Action, string> = { expected: 'Expected', suppress: 'Suppress', lower: 'Lower severity', resolve: 'Auto-resolve' };
export const ACTION_HINT: Record<Action, string> = {
  expected: 'Off Needs action, listed under Expected with this fact.',
  suppress: 'Hidden as noise. Counted, and listed under Suppressed / "hidden by knowns".',
  lower: 'Stays in the list at a lower severity.',
  resolve: 'Open items it covers are resolved on their own (they reopen if they fire again).',
};
export const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

export const hasRule = (r: Rule) => !!(r.source || r.host || r.key || r.text || r.severity?.length || r.any);

const words = (s: string) => new Set(s.toLowerCase().match(/[a-z0-9][a-z0-9._-]*/g) ?? []);
const glob = (pat: string, s: string) => new RegExp(`^${pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`).test(s);

function textOk(r: Rule, hay: string) {
  if (!r.text) return true;
  if (r.text_re) { try { return new RegExp(r.text, 'i').test(hay); } catch { return false; } }
  return hay.toLowerCase().includes(r.text.toLowerCase());
}

export function matches(r: Rule, o: Obj): boolean {
  if (!hasRule(r)) return false;
  const src = (o.source || '').toLowerCase();
  if (r.source && !r.source.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean).includes(src)) return false;
  if (r.key && (o.kind !== 'item' || !glob(r.key.toLowerCase(), (o.key || '').toLowerCase()))) return false;
  if (r.host) {
    const h = r.host.toLowerCase();
    if (o.host !== undefined) { const oh = (o.host || '').toLowerCase(); if (oh !== h && !oh.startsWith(h + '.')) return false; }
    else if (!words(`${o.key || ''} ${o.title || ''}`.replace(/:/g, ' ')).has(h)) return false;
  }
  if (!textOk(r, o.title || '')) return false;
  if (r.severity?.length && !r.severity.includes((o.severity || '').toLowerCase() as Sev)) return false;
  if (r.any) {
    const m = r.any.trim().toLowerCase(), k = (o.key || '').toLowerCase(), t = (o.title || '').toLowerCase();
    if (!(m === src || k.includes(m) || t.includes(m) || (/[*?]/.test(m) && glob(m, k)))) return false;
  }
  return true;
}

/** The server marks status; recurring windows tick over between board refreshes, which is close enough here. */
export const inForce = (k: Known) => k.status === 'active';

export function first(ks: Known[], o: Obj, scope: Scope) {
  return ks.find((k) => k.scope.includes(scope) && k.has_rule && inForce(k) && matches(k.rule, o)) ?? null;
}

export const logObj = (x: LogLine): Obj => ({ kind: 'log', source: x.app_name || x.type || '', host: hostOf(x), title: String(x._msg ?? ''), severity: (x.level || x.severity || '').toLowerCase() });
export const evObj = (e: { source: string; severity: string; title: string }): Obj => ({ kind: 'event', source: e.source, title: e.title, severity: e.severity });

export function useKnowns() {
  const ks = useStore((s) => s.board?.knowns) as Known[] | undefined;
  return ks ?? [];
}

/** Split rows by the knowns for a scope: shown rows (lowered ones get a lower severity), the suppressed ones, and the
 *  known that covers each covered row. */
export function applyKnowns<T>(rows: T[], toObj: (r: T) => Obj, scope: Scope, ks: Known[]) {
  const live = ks.filter((k) => k.scope.includes(scope) && k.has_rule && inForce(k));
  const shown: T[] = [], hidden: T[] = [], by = new Map<T, Known>();
  if (!live.length) return { shown: rows, hidden, by };
  for (const r of rows) {
    const k = first(live, toObj(r), scope);
    if (k) by.set(r, k);
    if (k?.action === 'suppress') hidden.push(r); else shown.push(r);
  }
  return { shown, hidden, by };
}

export function useApplied<T>(rows: T[], toObj: (r: T) => Obj, scope: Scope) {
  const ks = useKnowns();
  return useMemo(() => applyKnowns(rows, toObj, scope, ks), [rows, ks]); // eslint-disable-line react-hooks/exhaustive-deps
}

export function lowered(k: Known | undefined, sev: string) {
  if (!k || k.action !== 'lower') return sev;
  const a = SEVS.indexOf(sev as Sev), b = SEVS.indexOf(k.lower_to);
  return a < 0 || b > a ? k.lower_to : sev;
}

export function ruleText(r: Rule) {
  const p: string[] = [];
  if (r.source) p.push(`source ${r.source}`);
  if (r.host) p.push(`host ${r.host}`);
  if (r.key) p.push(`key ${r.key}`);
  if (r.text) p.push(r.text_re ? `text /${r.text}/` : `text “${r.text}”`);
  if (r.severity?.length) p.push(r.severity.join('/'));
  if (r.any) p.push(`covers ${r.any}`);
  return p.join(' · ');
}

export function timingText(t: Timing) {
  if (t.kind === 'expires') return `until ${new Date(t.until * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}`;
  if (t.kind === 'recurring') {
    const d = t.days.length === 7 ? 'every day' : t.days.join() === '0,1,2,3,4' ? 'weekdays' : t.days.join() === '5,6' ? 'weekends' : t.days.map((x) => DAYS[x]).join(', ');
    return `${d} ${t.from}–${t.to}`;
  }
  return 'always';
}
