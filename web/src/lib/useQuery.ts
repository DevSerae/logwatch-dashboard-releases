import { useCallback, useEffect, useMemo, useState } from 'react';
import { matches, parseQ, toggleTok, type Row } from './query';

const KEY = 'logwatch.q';
const saved = (): Record<string, string> => { try { return JSON.parse(sessionStorage.getItem(KEY) ?? '{}'); } catch { return {}; } };

/** One filter box per scope (tab or section), kept for the browser session like 3.x did. */
export function useQuery(scope: string) {
  const [q, setQ] = useState(() => saved()[scope] ?? '');
  const set = useCallback((v: string) => {
    setQ(v);
    const all = saved(); all[scope] = v; sessionStorage.setItem(KEY, JSON.stringify(all));
  }, [scope]);
  // the right-click menu's "Filter the … tab" sets a scope from outside
  useEffect(() => {
    const on = (e: Event) => { const d = (e as CustomEvent<{ scope: string; q: string }>).detail; if (d?.scope === scope) setQ(d.q); };
    addEventListener('lw-q', on);
    return () => removeEventListener('lw-q', on);
  }, [scope]);
  const toks = useMemo(() => parseQ(q), [q]);
  const toggle = useCallback((e: string) => set(toggleTok(q, e)), [q, set]);
  const has = useCallback((e: string) => { const t = parseQ(e)[0]; return !!t && toks.some((x) => !x.neg && x.k === t.k && x.v === t.v); }, [toks]);
  const filter = useCallback(<T,>(list: T[], row: (x: T) => Row) => (toks.length ? list.filter((x) => matches(row(x), toks)) : list), [toks]);
  return { q, set, toks, toggle, has, filter };
}
export type Query = ReturnType<typeof useQuery>;
