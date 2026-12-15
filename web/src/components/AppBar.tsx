import { useEffect, useState } from 'react';
import { Slot } from '../addons/Slot';
import { Link, useNavigate } from 'react-router';
import {
  Avatar, Badge, Button, Menu, MenuDivider, MenuItem, MenuItemRadio, MenuList, MenuPopover, MenuTrigger, Popover, PopoverSurface, PopoverTrigger, Spinner, Tooltip,
} from '@fluentui/react-components';
import {
  SettingsRegular, PanelLeftRegular, SearchRegular, SignOutRegular, PersonRegular, DarkThemeRegular, ArrowClockwiseRegular, ArrowDownloadRegular, SparkleRegular,
} from '@fluentui/react-icons';
import { api } from '../api';
import { can, store, useStore } from '../store';
import { THEME_NAMES, type ThemeId } from '../theme';
import { Logo } from './Logo';

/** "✦ 2 AI approvals": runs waiting for an OK right now (live) plus fixes that asked before acting. */
function AiAsks() {
  const asks = useStore((s) => s.board?.ai_asks ?? []);
  const live = useStore((s) => s.board?.ai_live ?? []);
  const agent = useStore((s) => s.board?.ai_agent || 'AI agent');
  const nav = useNavigate();
  const n = asks.length + live.length;
  if (!n || !can.act()) return null;
  const rows = [
    ...live.map((a: any) => ({ key: a.key, title: a.title, what: a.action, now: true })),
    ...asks.map((a: any) => ({ key: a.key, title: a.title, what: a.ask, now: false })),
  ];
  return (
    <Popover positioning="below-end">
      <PopoverTrigger disableButtonEnhancement>
        <button className={`bar-chip ai${live.length ? ' live' : ''}`}><SparkleRegular />{n} AI {n === 1 ? 'approval' : 'approvals'}{live.length > 0 && ' · waiting'}</button>
      </PopoverTrigger>
      <PopoverSurface className="pop">
        <div className="pop-head"><b>{agent} is asking</b></div>
        <div className="pop-list">
          {rows.map((r) => (
            <button key={r.key + String(r.now)} className="pop-item" onClick={() => nav(`/?item=${encodeURIComponent(r.key)}`)}>
              {r.now ? <Spinner size="extra-tiny" /> : <SparkleRegular color="var(--accent)" />}
              <div className="c"><div className="t">{r.title}</div><div className="b">{r.now ? 'Waiting now: ' : ''}{String(r.what ?? '').slice(0, 200)}</div></div>
            </button>
          ))}
        </div>
      </PopoverSurface>
    </Popover>
  );
}

function UpdateChip() {
  const u = useStore((s) => s.update);
  const nav = useNavigate();
  if (!u?.available || !can.admin() || u.skip === u.latest) return null;
  return (
    <Tooltip content={`Logwatch ${u.latest} is out (you run ${u.current})`} relationship="description">
      <button className="bar-chip upd" onClick={() => nav('/settings/updates')}><ArrowDownloadRegular />Update {u.latest}</button>
    </Tooltip>
  );
}

export function AppBar({ onToggle, onSearch }: { onToggle: () => void; onSearch: () => void }) {
  const me = useStore((s) => s.me);
  const theme = useStore((s) => s.prefs.theme);
  const running = useStore((s) => !!s.board?.running);
  const loading = useStore((s) => s.loadingBoard);
  const version = useStore((s) => s.version);
  const title = useStore((s) => s.title);
  const nav = useNavigate();
  const [mac, setMac] = useState(false);
  useEffect(() => setMac(/Mac|iPhone|iPad/.test(navigator.platform)), []);
  const name = me?.name || me?.email || '';
  const brand = !title || /^logwatch( dashboard)?$/i.test(title) ? 'Logwatch' : title;

  const signOut = async () => {
    try { await api.post('/logout'); } catch { /* signed out either way */ }
    location.href = '/login';
  };

  return (
    <header className="appbar">
      <Tooltip content="Toggle sidebar" relationship="label">
        <Button appearance="subtle" className="bar-btn" icon={<PanelLeftRegular />} onClick={onToggle} />
      </Tooltip>
      <Link to="/" className="brand"><Logo size={24} busy={running} /><span>{brand}</span>{version && <span className="hver" title="Running version">v{version}</span>}</Link>
      <button className="search" onClick={onSearch}>
        <SearchRegular /><span>Search or jump to…</span><kbd>{mac ? '⌘' : 'Ctrl'} K</kbd>
      </button>
      <div className="spacer" />
      <Slot name="appbar.end" className="inline" />
      <UpdateChip />
      <AiAsks />
      <Tooltip content={running ? 'Collecting now…' : 'Refresh'} relationship="label">
        <Button appearance="subtle" className="bar-btn" icon={running || loading ? <Spinner size="extra-tiny" /> : <ArrowClockwiseRegular />} onClick={() => void store.loadBoard()} />
      </Tooltip>
      <Tooltip content="Settings" relationship="label">
        <Button appearance="subtle" className="bar-btn wide-only" icon={<SettingsRegular />} onClick={() => nav('/settings')} />
      </Tooltip>
      <Menu checkedValues={{ theme: [theme] }} onCheckedValueChange={(_, d) => { if (d.name === 'theme') store.setPrefs({ theme: d.checkedItems[0] as ThemeId }); }}>
        <MenuTrigger disableButtonEnhancement>
          <button className="avatar-btn" aria-label="Account"><Avatar name={name} size={28} color="colorful" /></button>
        </MenuTrigger>
        <MenuPopover>
          <div className="me-card"><Avatar name={name} size={36} color="colorful" /><div><b>{me?.name || 'You'}</b><div>{me?.email || (me?.external ? `Signed in via ${me.via}` : '')}</div></div>
            <Badge appearance="tint" size="small" color={me?.role === 'admin' ? 'brand' : 'informative'}>{me?.role === 'admin' ? 'Admin' : 'Auditor'}</Badge></div>
          <MenuList>
            <MenuItem icon={<PersonRegular />} onClick={() => nav(me?.external ? '/settings' : '/settings/account')}>Profile and settings</MenuItem>
            <MenuDivider />
            {(Object.keys(THEME_NAMES) as ThemeId[]).map((t) => <MenuItemRadio key={t} name="theme" value={t} icon={<DarkThemeRegular />}>{THEME_NAMES[t]}</MenuItemRadio>)}
            <MenuDivider />
            <MenuItem icon={<SignOutRegular />} onClick={() => void signOut()}>Sign out</MenuItem>
          </MenuList>
        </MenuPopover>
      </Menu>
    </header>
  );
}
