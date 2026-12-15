import type { ReactNode } from 'react';
import { NavLink, useParams } from 'react-router';
import {
  PersonRegular, PaintBrushRegular, PuzzlePieceRegular, PeopleRegular, ArrowDownloadRegular, StethoscopeRegular, InfoRegular,
} from '@fluentui/react-icons';
import { can, useStore } from '../store';
import { AddonsSection } from '../addons/AddonsSettings';
import { Appearance } from '../settings/Appearance';
import { Account } from '../settings/Account';
import { Users } from '../settings/Users';
import { Updates } from '../settings/Updates';
import { SelfCheck } from '../settings/SelfCheck';
import { About } from '../settings/About';

type Sec = { id: string; label: string; icon: ReactNode; admin?: boolean; local?: boolean };
const SECTIONS: Sec[] = [
  { id: 'account', label: 'Account', icon: <PersonRegular />, local: true },
  { id: 'appearance', label: 'Appearance', icon: <PaintBrushRegular /> },
  { id: 'addons', label: 'Themes & extensions', icon: <PuzzlePieceRegular /> },
  { id: 'users', label: 'Users & sign-in', icon: <PeopleRegular />, admin: true },
  { id: 'updates', label: 'Updates', icon: <ArrowDownloadRegular />, admin: true },
  { id: 'diagnostics', label: 'Diagnostics', icon: <StethoscopeRegular />, admin: true },
  { id: 'about', label: 'About', icon: <InfoRegular /> },
];

export function SettingsPage() {
  const { section } = useParams();
  const me = useStore((s) => s.me);
  const admin = can.admin(me?.role);
  const list = SECTIONS.filter((x) => (!x.admin || admin) && (!x.local || !me?.external));
  const cur = list.find((x) => x.id === (section === 'selfcheck' ? 'diagnostics' : section)) ?? list.find((x) => x.id === 'appearance')!;
  return (
    <div className="page settings">
      <nav className="set-nav">
        <h2>Settings</h2>
        {list.map((x) => <NavLink key={x.id} to={`/settings/${x.id}`} className={`nav-item${x.id === cur.id ? ' active' : ''}`}>{x.icon}{x.label}</NavLink>)}
      </nav>
      <div className="set-body" key={cur.id}>
        <h1>{cur.label}</h1>
        {cur.id === 'appearance' && <Appearance />}
        {cur.id === 'addons' && <AddonsSection owner={admin} />}
        {cur.id === 'account' && <Account />}
        {cur.id === 'users' && <Users />}
        {cur.id === 'updates' && <Updates />}
        {cur.id === 'diagnostics' && <SelfCheck />}
        {cur.id === 'about' && <About />}
      </div>
    </div>
  );
}
