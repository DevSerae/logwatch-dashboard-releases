import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useAddons } from '../addons/host';
import { AddonIcon } from '../addons/Slot';
import { useNavigate } from 'react-router';
import {
  SettingsRegular, DarkThemeRegular, ArrowSyncRegular, SearchRegular, PuzzlePieceRegular, ErrorCircleRegular, WarningRegular, InfoRegular, ServerRegular,
  PersonRegular, PeopleRegular, ArrowDownloadRegular, StethoscopeRegular, ArrowClockwiseRegular, BookmarkRegular, KeyboardRegular,
} from '@fluentui/react-icons';
import { can, store, useStore } from '../store';
import { THEME_NAMES, type ThemeId } from '../theme';
import { act } from '../lib/act';
import { TABS } from '../lib/tabs';
import { openKeys, openViews } from './Keys';

type Item = { id: string; label: string; hint?: string; icon: ReactNode; group: string; run: () => void; text?: string };

const score = (q: string, s: string) => {
  const a = s.toLowerCase(); const i = a.indexOf(q);
  if (i === 0) return 3; if (i > 0) return a[i - 1] === ' ' ? 2 : 1;
  let j = 0; for (const ch of a) if (ch === q[j]) j++;
  return j === q.length ? 0.5 : 0;
};
const SEV_ICON: Record<string, ReactNode> = {
  critical: <ErrorCircleRegular color="var(--crit)" />, error: <ErrorCircleRegular color="var(--error)" />, warning: <WarningRegular color="var(--warn)" />, info: <InfoRegular color="var(--info)" />,
};

export function Palette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const nav = useNavigate();
  const board = useStore((s) => s.board);
  const me = useStore((s) => s.me);
  const theme = useStore((s) => s.prefs.theme);
  const extPages = useAddons((r) => r.pages);
  const extCmds = useAddons((r) => r.commands);
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);

  useEffect(() => { if (open) { setQ(''); setSel(0); setTimeout(() => input.current?.focus(), 10); } }, [open]);

  const items = useMemo(() => {
    const go = (to: string) => () => nav(to);
    const admin = can.admin(me?.role);
    const actions: Item[] = [
      ...TABS.map((t) => ({ id: `tab-${t.id}`, label: t.label, icon: t.icon, group: 'Go to', run: go(t.path) })),
      { id: 'settings', label: 'Settings', icon: <SettingsRegular />, group: 'Go to', run: go('/settings') },
      ...(!me?.external ? [{ id: 'account', label: 'Account and sign-in', icon: <PersonRegular />, group: 'Go to', run: go('/settings/account') }] : []),
      { id: 'addons', label: 'Themes and extensions', icon: <PuzzlePieceRegular />, group: 'Go to', run: go('/settings/addons') },
      ...(admin ? [
        { id: 'users', label: 'Users and sign-in', icon: <PeopleRegular />, group: 'Go to', run: go('/settings/users') },
        { id: 'updates', label: 'Updates', icon: <ArrowDownloadRegular />, group: 'Go to', run: go('/settings/updates') },
        { id: 'diagnostics', label: 'Diagnostics', icon: <StethoscopeRegular />, group: 'Go to', run: go('/settings/diagnostics') },
      ] : []),
      ...(Object.keys(THEME_NAMES) as ThemeId[]).filter((t) => t !== theme).map((t) => ({
        id: `theme-${t}`, label: `Theme: ${THEME_NAMES[t]}`, icon: <DarkThemeRegular />, group: 'Actions', run: () => store.setPrefs({ theme: t }),
      })),
      { id: 'refresh', label: 'Refresh the board', hint: 'r', icon: <ArrowClockwiseRegular />, group: 'Actions', run: () => void store.loadBoard() },
      { id: 'views', label: 'Saved views', hint: 'v', icon: <BookmarkRegular />, group: 'Actions', run: openViews },
      { id: 'keys', label: 'Keyboard shortcuts', hint: '?', icon: <KeyboardRegular />, group: 'Actions', run: openKeys },
      ...(can.act(me?.role) ? [{ id: 'collect', label: 'Run every check now', icon: <ArrowSyncRegular />, group: 'Actions', run: () => void act('/collect') }] : []),
      ...extPages.map((p) => ({ id: `x:${p.key}`, label: p.title, icon: <AddonIcon icon={p.icon} addon={p.addon} />, group: 'Go to', run: go(`/x/${p.addon}/${p.id}`) })),
      ...extCmds.map((c) => ({ id: `x:${c.key}`, label: c.label, hint: c.hint, icon: <AddonIcon icon={c.icon} addon={c.addon} />, group: c.group || 'Extensions', run: () => { try { c.run(); } catch (e) { console.error(`[addon ${c.addon}]`, e); } } })),
    ];
    const its = board?.items ?? [];
    const itemRow = (i: (typeof its)[number]): Item => ({
      id: i.key, label: i.title, hint: i.host || i.source, icon: SEV_ICON[i.severity] ?? <InfoRegular />, group: 'Needs action',
      text: `${i.detail ?? ''} ${i.key}`, run: go(`/?item=${encodeURIComponent(i.key)}`),
    });
    const hosts: Item[] = (board?.hosts ?? []).map((h: any) => {
      const name = String(h.host ?? h.name ?? '');
      return { id: `host-${name}`, label: name, hint: h.source ?? 'Host', icon: <ServerRegular />, group: 'Hosts', run: go(`/hosts?host=${encodeURIComponent(name)}`) };
    }).filter((h: Item) => h.label);
    const ql = q.trim().toLowerCase();
    if (!ql) return [...its.slice(0, 6).map(itemRow), ...actions];
    const all: (Item & { s: number })[] = [
      ...actions.map((a) => ({ ...a, s: score(ql, a.label) + 0.2 })),
      ...its.map((i) => { const r = itemRow(i); return { ...r, s: Math.max(score(ql, r.label), score(ql, r.hint ?? '') * 0.8, score(ql, r.text ?? '') * 0.5) }; }),
      ...hosts.map((h) => ({ ...h, s: score(ql, h.label) + 0.1 })),
    ];
    const ranked = all.filter((x) => x.s > 0).sort((a, b) => b.s - a.s).slice(0, 50);
    const order = [...new Set(ranked.map((x) => x.group))];
    return ranked.sort((a, b) => order.indexOf(a.group) - order.indexOf(b.group));
  }, [q, board, me, theme, nav, extPages, extCmds]);

  useEffect(() => { list.current?.querySelector('.pal-item.sel')?.scrollIntoView({ block: 'nearest' }); }, [sel]);
  if (!open) return null;

  const run = (i: Item | undefined) => { if (!i) return; onClose(); i.run(); };
  let last = '';
  return (
    <div className="pal-scrim" onMouseDown={onClose}>
      <div className="pal" onMouseDown={(e) => e.stopPropagation()}>
        <div className="pal-input">
          <SearchRegular />
          <input ref={input} value={q} placeholder="Search problems, hosts, tabs and commands" onChange={(e) => { setQ(e.target.value); setSel(0); }}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') { e.preventDefault(); setSel((s) => Math.min(s + 1, items.length - 1)); }
              else if (e.key === 'ArrowUp') { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
              else if (e.key === 'Enter') { e.preventDefault(); run(items[sel]); }
              else if (e.key === 'Escape') onClose();
            }} />
          <kbd>Esc</kbd>
        </div>
        <div className="pal-list" ref={list}>
          {items.length === 0 && <div className="pal-empty">Nothing matches “{q}”.</div>}
          {items.map((it, i) => {
            const head = it.group !== last ? (last = it.group) : null;
            return (
              <div key={`${it.group}:${it.id}`}>
                {head && <div className="pal-group">{head}</div>}
                <div className={`pal-item${i === sel ? ' sel' : ''}`} onMouseMove={() => setSel(i)} onClick={() => run(it)}>
                  {it.icon}<span className="l">{it.label}</span>{it.hint && <span className="h">{it.hint}</span>}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
