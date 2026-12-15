// Single-key shortcuts (3.3.4 parity), the shortcuts help (?) and saved views (v): a view is the page, its URL and the
// filters of every tab, kept in this browser.
import { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { Button, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle, Input } from '@fluentui/react-components';
import { DeleteRegular } from '@fluentui/react-icons';
import { toast } from '../addons/host';
import { store } from '../store';
import { TABS, tabByPath } from '../lib/tabs';

export const SHORTCUTS: [string[], string][] = [
  [['Ctrl K', '/'], 'Search everything'],
  [['f'], 'Filter the open page'],
  [['1', '–', String(TABS.length)], 'Switch page'],
  [['r'], 'Refresh now'],
  [['v'], 'Saved views'],
  [['Ctrl \\'], 'Show or hide the sidebar'],
  [['Esc'], 'Clear the selection / close a panel'],
  [['?'], 'This list'],
  [['Shift', 'right-click'], 'Browser menu instead of the board\'s'],
];

export function KeyList() {
  return (
    <dl className="keys-dl">
      {SHORTCUTS.map(([k, d]) => (
        <div key={d}><dt>{k.map((x, i) => (x === '–' ? <span key={i}>–</span> : <kbd key={i}>{x}</kbd>))}</dt><dd>{d}</dd></div>
      ))}
    </dl>
  );
}

type View = { name: string; path: string; q: Record<string, string>; lq: string; at: number };
const VKEY = 'logwatch.views';
const views = (): View[] => { try { return JSON.parse(localStorage.getItem(VKEY) ?? '[]'); } catch { return []; } };
const saveViews = (v: View[]) => localStorage.setItem(VKEY, JSON.stringify(v));

function defaultName(path: string) {
  const t = tabByPath(path.split('?')[0]);
  let q: Record<string, string> = {};
  try { q = JSON.parse(sessionStorage.getItem('logwatch.q') ?? '{}'); } catch { /* none */ }
  const f = t?.id === 'logs' ? new URLSearchParams(path.split('?')[1] ?? '').get('q') || sessionStorage.getItem('lw-lq') || '' : q[t?.id ?? ''] ?? '';
  return `${t?.label ?? document.title}${f ? `: ${f}` : ''}`.slice(0, 60);
}

/** Mount once in the shell. */
export function KeysHost() {
  const nav = useNavigate();
  const loc = useLocation();
  const [help, setHelp] = useState(false);
  const [vopen, setVopen] = useState(false);
  const [list, setList] = useState<View[]>(views);
  const [name, setName] = useState('');

  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      const a = document.activeElement as HTMLElement | null;
      if (e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented) return;
      if (a && (/INPUT|TEXTAREA|SELECT/.test(a.tagName) || a.isContentEditable)) return;
      if (document.querySelector('[role="dialog"], [role="menu"]')) return;
      const key = e.key;
      if (key === '/') { e.preventDefault(); dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true })); }
      else if (key === '?') { e.preventDefault(); setHelp(true); }
      else if (key === 'v') { e.preventDefault(); setList(views()); setVopen(true); }
      else if (key === 'r') { e.preventDefault(); void store.loadBoard().then(() => toast('Refreshed', 'success'), () => {}); }
      else if (key === 'f') {
        const i = document.querySelector<HTMLInputElement>('.main .qbar input, .main input[aria-label="LogsQL query"], .main input[type="search"]');
        if (i) { e.preventDefault(); i.focus(); i.select(); }
      } else if (/^[1-9]$/.test(key) && +key <= TABS.length) { e.preventDefault(); nav(TABS[+key - 1].path); }
    };
    addEventListener('keydown', k);
    return () => removeEventListener('keydown', k);
  }, [nav]);
  useEffect(() => { if (vopen) setName(defaultName(loc.pathname + loc.search)); }, [vopen]); // eslint-disable-line react-hooks/exhaustive-deps

  const save = () => {
    let q: Record<string, string> = {};
    try { q = JSON.parse(sessionStorage.getItem('logwatch.q') ?? '{}'); } catch { /* none */ }
    const n = name.trim() || defaultName(loc.pathname + loc.search);
    const v = [{ name: n, path: loc.pathname + loc.search, q, lq: sessionStorage.getItem('lw-lq') ?? '', at: Date.now() }, ...list.filter((x) => x.name !== n)].slice(0, 30);
    saveViews(v); setList(v); toast(`Saved “${n}”`, 'success');
  };
  const openView = (v: View) => {
    sessionStorage.setItem('logwatch.q', JSON.stringify(v.q ?? {}));
    if (v.lq) sessionStorage.setItem('lw-lq', v.lq);
    for (const [scope, q] of Object.entries(v.q ?? {})) dispatchEvent(new CustomEvent('lw-q', { detail: { scope, q } }));
    setVopen(false); nav(v.path);
  };
  const del = (v: View) => { const l = list.filter((x) => x !== v); saveViews(l); setList(l); };

  return (
    <>
      <Dialog open={help} onOpenChange={(_, d) => setHelp(d.open)}>
        <DialogSurface className="keys-dlg">
          <DialogBody>
            <DialogTitle>Keyboard shortcuts</DialogTitle>
            <DialogContent><KeyList /></DialogContent>
            <DialogActions><Button onClick={() => setHelp(false)}>Close</Button></DialogActions>
          </DialogBody>
        </DialogSurface>
      </Dialog>
      <Dialog open={vopen} onOpenChange={(_, d) => setVopen(d.open)}>
        <DialogSurface className="keys-dlg">
          <DialogBody>
            <DialogTitle>Saved views</DialogTitle>
            <DialogContent>
              <div className="set-note">A view is this page with its filters and search, kept in this browser.</div>
              <div className="views-save">
                <Input value={name} onChange={(_, d) => setName(d.value)} placeholder="Name" onKeyDown={(e) => { if (e.key === 'Enter') save(); }} />
                <Button appearance="primary" onClick={save}>Save this view</Button>
              </div>
              {list.length ? (
                <div className="views-list">
                  {list.map((v) => (
                    <div key={v.name} className="views-row">
                      <button type="button" className="views-open" onClick={() => openView(v)}><b>{v.name}</b><span>{tabByPath(v.path.split('?')[0])?.label ?? v.path}</span></button>
                      <Button size="small" appearance="subtle" icon={<DeleteRegular />} aria-label={`Delete ${v.name}`} onClick={() => del(v)} />
                    </div>
                  ))}
                </div>
              ) : <div className="set-empty">No saved views yet.</div>}
            </DialogContent>
            <DialogActions><Button onClick={() => setVopen(false)}>Close</Button></DialogActions>
          </DialogBody>
        </DialogSurface>
      </Dialog>
    </>
  );
}

/** Open the saved views dialog from elsewhere (palette). */
export const openViews = () => setTimeout(() => dispatchEvent(new KeyboardEvent('keydown', { key: 'v' })), 60);
export const openKeys = () => setTimeout(() => dispatchEvent(new KeyboardEvent('keydown', { key: '?' })), 60);
