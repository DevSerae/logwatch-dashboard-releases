import type { ReactNode } from 'react';
import { eq } from '../../lib/query';
import type { Query } from '../../lib/useQuery';

export type Mode = 'all' | 'threats';
/** A value that filters the tab when clicked (label defaults to the value). */
export function Fv({ q, k, v, children, cls = '', tip = '' }: { q: Query; k: string; v: unknown; children?: ReactNode; cls?: string; tip?: string }) {
  const s = v == null ? '' : String(v);
  if (!s || s === '?') return <>{children ?? s}</>;
  const t = eq(k, s.toLowerCase()), on = q.has(t);
  return (
    <button type="button" className={`fv ${cls}${on ? ' on' : ''}`} title={`${tip ? `${tip} · ` : ''}${on ? 'Remove the filter' : `Filter the tab to ${k} ${s}`}`}
      onClick={(e) => { e.stopPropagation(); q.toggle(t); }}>{children ?? s}</button>
  );
}
/** One row of hit detail for the filter box suggestions (same keys the server filters on). */
export function hitQ(x: any, mode: Mode) {
  return mode === 'all'
    ? { ip: x.ip, cn: x.cn, as: x.as, node: x.host, action: x.action, target: x.target, status: x.status || (x.proto || '').toUpperCase(), method: x.method, proto: x.proto,
        path: x.path, port: x.dport, server: x.server, ua: x.ua, ref: x.ref, upstream: x.upstream, bytes: x.bytes, ts: x.ts }
    : { ip: x.ip, cn: x.cn, as: x.as, node: x.host, action: x.ban ? 'ban' : 'blocked', what: x.what, target: x.target, status: x.status, method: x.method,
        path: x.path, ua: x.ua, rule: x.rule, ts: x.ts };
}
