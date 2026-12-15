import { useRef, useState } from 'react';
import { DismissRegular, FilterRegular } from '@fluentui/react-icons';
import { KEYS, unknownKeys, type Row } from '../lib/query';
import type { Query } from '../lib/useQuery';

/** The filter box over a list: shows "shown/total", the first unknown key, and suggests keys the rows have. */
export function QueryBar({ query, rows, shown, placeholder }: { query: Query; rows: Row[]; shown: number; placeholder: string }) {
  const [focus, setFocus] = useState(false);
  const inp = useRef<HTMLInputElement>(null);
  const bad = unknownKeys(rows, query.toks);
  const keys = [...new Set(rows.flatMap((r) => Object.keys(r.q)))].filter((k) => k in KEYS);
  const last = query.q.split(/\s+/).pop() ?? '';
  const sugg = focus && last && !last.includes(':') ? keys.filter((k) => k.startsWith(last.replace(/^-/, '').toLowerCase())).slice(0, 6) : [];
  return (
    <div className={`qbar${query.toks.length ? ' act' : ''}`}>
      <FilterRegular />
      <input ref={inp} value={query.q} placeholder={placeholder} spellCheck={false} autoComplete="off" aria-label="Filter"
        onChange={(e) => query.set(e.target.value)} onFocus={() => setFocus(true)} onBlur={() => setTimeout(() => setFocus(false), 120)}
        onKeyDown={(e) => { if (e.key === 'Escape') { query.set(''); inp.current?.blur(); } }} />
      {query.toks.length > 0
        ? <span className={`qn ${shown ? 'some' : 'none'}`}>{bad.length ? `no key “${bad[0]}”` : `${shown}/${rows.length}`}
            <button type="button" title="Clear filter (Esc)" aria-label="Clear filter" onClick={() => query.set('')}><DismissRegular /></button></span>
        : !focus && <span className="qn">{rows.length}</span>}
      {sugg.length > 0 && <div className="qsugg">{sugg.map((k) => (
        <button key={k} type="button" onMouseDown={(e) => { e.preventDefault(); query.set(query.q.replace(/\S*$/, (last.startsWith('-') ? '-' : '') + k + ':')); inp.current?.focus(); }}>
          <b>{k}:</b> <span>{KEYS[k]}</span></button>))}</div>}
    </div>
  );
}
