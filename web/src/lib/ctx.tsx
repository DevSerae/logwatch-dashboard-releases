// Right-click menus (3.x parity). Rows add their own entries with ctxAdd() in onContextMenu; one document listener then
// puts the menu together: the selected text, the IP / host under the pointer ([data-ent][data-ev]), the rows' entries
// (innermost first), a link, the buttons of the row or card, and finally page actions. Shift+right-click = browser menu.
import { useEffect, useState, type ReactElement } from 'react';
import { Menu, MenuDivider, MenuGroup, MenuGroupHeader, MenuItem, MenuList, MenuPopover } from '@fluentui/react-components';
import {
  ArrowClockwiseRegular, ArrowUpRegular, ChevronRightRegular, CopyRegular, DocumentSearchRegular, EyeOffRegular, LinkRegular, OpenRegular,
  PanelLeftRegular, SearchRegular,
} from '@fluentui/react-icons';
import { toast } from '../addons/host';
import { store } from '../store';
import { hostItems, ipItems } from './ctxItems';
import { lqAnd } from './logsql';

export type CItem = { icon?: ReactElement; label: string; hint?: string; danger?: boolean; run: () => void } | '-';
type Part = { head?: string; items: CItem[]; short?: CItem[]; lead?: boolean };
type Ev = MouseEvent & { __lw?: Part[] };

/** Add entries for this element to the menu being built (call from onContextMenu; inner elements run first). */
export function ctxAdd(e: React.MouseEvent | MouseEvent, head: string | undefined, items: CItem[], short?: CItem[], lead = false) {
  const ne = ('nativeEvent' in e ? e.nativeEvent : e) as Ev;
  if (ne.shiftKey || !items.length) return;
  (ne.__lw ??= []).push({ head, items, short, lead });
}

// ---- shared actions ----
let nav: (to: string) => void = (to) => { location.href = to; };
export const setCtxNav = (f: (to: string) => void) => { nav = f; };
export const go = (to: string) => nav(to);

export function copy(s: string) {
  const done = () => toast(`Copied${s.length <= 48 && !s.includes('\n') ? `: ${s}` : ` (${s.length.toLocaleString()} chars)`}`, 'success');
  if (navigator.clipboard?.writeText) void navigator.clipboard.writeText(s).then(done, () => fallback(s, done));
  else fallback(s, done);
}
function fallback(s: string, done: () => void) {
  const ta = document.body.appendChild(document.createElement('textarea'));
  ta.value = s; ta.select();
  try { document.execCommand('copy'); done(); } catch { toast("Couldn't copy", 'error'); }
  ta.remove();
}
export const q = (v: string) => JSON.stringify(String(v));
/** Open the Logs tab on a query, optionally in a fixed window [start, end] (unix seconds). */
export function logs(query: string, win?: [number, number] | null, range?: string) {
  const p = new URLSearchParams({ q: query });
  if (win) p.set('w', `${Math.floor(win[0])}-${Math.ceil(win[1])}`);
  if (range) p.set('r', range);
  nav(`/logs?${p}`);
}
/** Add "-term" to the current Logs query. */
export const excludeLogs = (term: string) => logs(lqAnd(sessionStorage.getItem('lw-lq') ?? '', `-${term}`));
/** Add a term to the current Logs query. */
export const addLogs = (term: string) => logs(lqAnd(sessionStorage.getItem('lw-lq') ?? '', term));
/** Set a tab's filter box (useQuery scope) and go there. */
export function filterTab(scope: string, path: string, tok: string) {
  let all: Record<string, string> = {};
  try { all = JSON.parse(sessionStorage.getItem('logwatch.q') ?? '{}'); } catch { /* fresh */ }
  all[scope] = tok;
  sessionStorage.setItem('logwatch.q', JSON.stringify(all));
  dispatchEvent(new CustomEvent('lw-q', { detail: { scope, q: tok } }));
  nav(path);
}
export const newTab = (href: string) => open(href, '_blank', 'noopener');

// ---- the menu ----
type Open = { x: number; y: number; head: string; items: CItem[]; n: number };
let setOpen: ((o: Open | null) => void) | null = null;
let n = 0;
export function openCtx(x: number, y: number, head: string, items: CItem[]) { setOpen?.({ x, y, head, items: tidy(items), n: ++n }); }

/** Drop repeated / leading / trailing dividers and repeated labels. */
function tidy(items: CItem[]) {
  const seen = new Set<string>(), out: CItem[] = [];
  for (const it of items) {
    if (it === '-') { if (out.length && out[out.length - 1] !== '-') out.push('-'); continue; }
    const k = it.label.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k); out.push(it);
  }
  while (out[out.length - 1] === '-') out.pop();
  return out;
}

const join = (...groups: CItem[][]) => groups.filter((g) => g.length).flatMap((g, i) => (i ? ['-' as const, ...g] : g));

function selItems(s: string): CItem[] {
  const ip = /^\d{1,3}(\.\d{1,3}){3}$/.test(s);
  const t = /^[\w.-]+$/.test(s) && !/^\d+$/.test(s) ? q(s) : `~${q(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))}`;
  return join(
    [{ icon: <SearchRegular />, label: 'Search logs for this', run: () => logs(t) },
      { icon: <DocumentSearchRegular />, label: 'Add to the logs query', run: () => addLogs(t) },
      { icon: <EyeOffRegular />, label: 'Exclude from the logs', run: () => excludeLogs(t) }],
    ip ? ipItems(s) : [],
    [{ icon: <CopyRegular />, label: 'Copy', run: () => copy(s) }],
  );
}

const visible = (el: HTMLElement) => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
const label = (b: HTMLElement) => {
  const t = (b.textContent || '').replace(/\s+/g, ' ').trim();
  return (/[A-Za-z]{2}/.test(t) ? t : b.getAttribute('aria-label') || b.title || t).replace(/\s+/g, ' ').trim();
};
/** The visible, enabled buttons and links of a row or card, as menu entries. */
function buttons(box: Element): CItem[] {
  const out: CItem[] = [];
  for (const b of box.querySelectorAll<HTMLElement>('button, a[href]')) {
    if ((b as HTMLButtonElement).disabled || b.getAttribute('aria-disabled') === 'true' || !visible(b)) continue;
    if (b.closest('[role="menu"], .cleg, .rseg') || b.matches('[role="checkbox"], [role="radio"], [role="tab"], [aria-haspopup], .fv, .lnk, .itag')) continue;
    const l = label(b).split(' · ')[0].slice(0, 46);
    if (l.length < 2 || /^more$/i.test(l)) continue;
    const ext = b.tagName === 'A';
    out.push({ icon: ext ? <OpenRegular /> : <ChevronRightRegular />, label: l, danger: b.classList.contains('danger') || /^(remove|delete|ban|mute|disable|revoke|purge)/i.test(l), run: () => { if (b.isConnected) b.click(); } });
    if (out.length >= 10) break;
  }
  return out;
}
const BOX = 'tr, .irow, .list-row, .ev-row, .hostrow, .hdetail, .box, .card, [data-ctx-box]';

function pageItems(): CItem[] {
  return [
    { icon: <ArrowClockwiseRegular />, label: 'Refresh now', run: () => { void store.loadBoard(); } },
    { icon: <SearchRegular />, label: 'Search the board', hint: 'Ctrl+K', run: () => dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true })) },
    { icon: <PanelLeftRegular />, label: 'Show or hide the sidebar', hint: 'Ctrl+\\', run: () => dispatchEvent(new KeyboardEvent('keydown', { key: '\\', ctrlKey: true })) },
    '-',
    { icon: <LinkRegular />, label: 'Copy link to this view', run: () => copy(location.href) },
    { icon: <ArrowUpRegular />, label: 'Back to top', run: () => { document.querySelector('.page')?.scrollTo({ top: 0, behavior: 'smooth' }); scrollTo({ top: 0 }); } },
  ];
}

function onCtx(ev: Event) {
  const e = ev as Ev, t = e.target;
  if (e.shiftKey || !(t instanceof Element)) return;
  if (t.closest('input, textarea, select, [contenteditable="true"], [role="menu"], .fui-DialogSurface')) return;
  // a menu of its own (Fluent openOnContext etc.) already took it
  if (e.defaultPrevented && !e.__lw) return;
  const sel = String(getSelection() ?? '').trim();
  if (sel && sel.length < 300 && getSelection()?.containsNode(t, true)) {
    e.preventDefault(); openCtx(e.clientX, e.clientY, `“${sel.slice(0, 50)}”`, selItems(sel)); return;
  }
  let head = '';
  const groups: CItem[][] = [];
  const ent = t.closest<HTMLElement>('[data-ent][data-ev]');
  // parts marked lead (the tab's own filter on a ranked row) go above the IP / host entries
  for (const p of e.__lw ?? []) if (p.lead) groups.push(p.items);
  if (ent) {
    const v = ent.dataset.ev!, kind = ent.dataset.ent;
    if (kind === 'ip') { groups.push(ipItems(v)); head = v; }
    else if (kind === 'host') { groups.push(hostItems(v)); head = v; }
  }
  // an IP / host inside a row leads; the row then only adds its short list ("this line" basics)
  for (const p of e.__lw ?? []) { if (!p.lead) groups.push(ent && p.short ? p.short : p.items); head ||= p.head ?? ''; }
  let items = join(...groups);
  if (!items.length) {
    const a = t.closest<HTMLAnchorElement>('a[href]:not([href^="#"]):not([href^="javascript"])');
    if (a) {
      const h = a.href;
      items = [{ icon: <ChevronRightRegular />, label: 'Open', run: () => a.click() }, { icon: <OpenRegular />, label: 'Open in a new browser tab', run: () => newTab(h) },
        { icon: <LinkRegular />, label: 'Copy link', run: () => copy(h) }];
      head = label(a).slice(0, 50) || h;
    }
  }
  if (items.filter((x) => x !== '-').length < 3) {
    const box = t.closest(BOX);
    const bi = box ? buttons(box) : [];
    if (bi.length) {
      items = join(items, bi);
      head ||= (box!.querySelector('h2, h3, .ititle, .hn, .nm, .ttl, b, td')?.textContent ?? '').trim().slice(0, 50);
    }
  }
  if (!items.length) {
    if (!t.closest('.main, .side')) return;
    items = pageItems();
    head = `${document.querySelector('.page-title, h1')?.textContent ?? 'Logwatch'} · Shift+right-click: browser menu`;
  }
  e.preventDefault();
  openCtx(e.clientX, e.clientY, head, items);
}

/** Mount once in the shell. */
export function CtxMenuHost() {
  const [o, set] = useState<Open | null>(null);
  useEffect(() => {
    setOpen = set;
    document.addEventListener('contextmenu', onCtx);
    const close = () => set(null);
    addEventListener('resize', close); addEventListener('blur', close);
    return () => { setOpen = null; document.removeEventListener('contextmenu', onCtx); removeEventListener('resize', close); removeEventListener('blur', close); };
  }, []);
  if (!o) return null;
  const target = { getBoundingClientRect: () => DOMRect.fromRect({ x: o.x, y: o.y, width: 0, height: 0 }) };
  return (
    <Menu key={o.n} open onOpenChange={(_, d) => { if (!d.open) set(null); }} positioning={{ target, position: 'below', align: 'start', offset: 2, autoSize: true }}>
      <MenuPopover className="ctxm" onContextMenu={(e) => e.preventDefault()}>
        <MenuList>
          <MenuGroup>
            {o.head && <MenuGroupHeader className="ctxm-h" title={o.head}>{o.head}</MenuGroupHeader>}
            {o.items.map((it, i) => (it === '-' ? <MenuDivider key={i} />
              : <MenuItem key={i} icon={it.icon} secondaryContent={it.hint} className={it.danger ? 'ctxm-bad' : undefined} onClick={() => { set(null); it.run(); }}>{it.label}</MenuItem>))}
          </MenuGroup>
        </MenuList>
      </MenuPopover>
    </Menu>
  );
}
