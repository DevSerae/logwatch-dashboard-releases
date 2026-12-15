import { useAddons } from '../addons/host';
import { AddonIcon, Slot } from '../addons/Slot';
import { NavLink } from 'react-router';
import { Spinner, Tooltip } from '@fluentui/react-components';
import { ArrowSyncRegular } from '@fluentui/react-icons';
import { ago } from '../api';
import { can, useStore } from '../store';
import { act } from '../lib/act';
import { TABS, badge, gate, tabOn, type TabDef } from '../lib/tabs';

/** The tabs in the user's order, without the ones they hid (Settings › Appearance). Needs action can't be hidden. */
export function useTabs(): TabDef[] {
  const order = useStore((s) => s.prefs.tabOrder);
  const hidden = useStore((s) => s.prefs.hiddenTabs);
  const main = TABS.filter((t) => t.id !== 'features');
  const ranked = order?.length ? [...main].sort((a, b) => rank(order, a.id) - rank(order, b.id)) : main;
  return ranked.filter((t) => t.id === 'action' || !hidden?.includes(t.id));
}
const rank = (order: string[], id: string) => { const i = order.indexOf(id); return i < 0 ? 99 : i; };

function TabLink({ t }: { t: TabDef }) {
  const b = useStore((s) => s.board);
  const bd = badge(t.id, b);
  const g = gate(t.id, b);
  const on = tabOn(t, b);
  return (
    <NavLink to={t.path} end={t.path === '/'} className={`nav-item${on ? '' : ' off'}`} title={on ? t.label : `${t.label}: install ${t.mods.join(', ')} to use it`}>
      {t.icon}<span className="lb">{t.label}</span>
      {g === 'busy' ? <span className="nbadge busy"><Spinner size="extra-tiny" /></span>
        : g === 'install' ? <span className="nbadge muted">Install</span>
        : g === 'setup' ? <span className="nbadge warning" title="Installed: finish its setup">Set up</span>
        : bd && <span className={`nbadge ${bd.sev}`} title={bd.title}>{bd.sev === 'busy' ? <Spinner size="extra-tiny" /> : bd.text}</span>}
    </NavLink>
  );
}

function Footer() {
  const last = useStore((s) => s.board?.last_run ?? null);
  const running = useStore((s) => !!s.board?.running);
  const err = useStore((s) => s.boardErr);
  const sev = useStore((s) => s.board?.sev);
  const host = useStore((s) => s.hostLabel);
  return (
    <div className="side-run">
      <div className="side-sev">
        {sev && (['critical', 'error', 'warning'] as const).map((k) => sev[k] > 0 && <span key={k} className={`sev-dot ${k}`} title={`${sev[k]} ${k}`}><i />{sev[k]}</span>)}
        {sev && !sev.critical && !sev.error && !sev.warning && <span className="sev-dot ok"><i />All clear</span>}
      </div>
      <div className="side-last">
        {err ? <span className="bad" title={err}>Can't reach the board</span>
          : running ? <><Spinner size="extra-tiny" /> Collecting now…</>
          : <span title={last ? new Date(last * 1000).toLocaleString() : ''}>Checked {last ? ago(last) : 'never'}{host ? ` · ${host}` : ''}</span>}
        {can.act() && !running && (
          <Tooltip content="Run every check now" relationship="label">
            <button className="side-x" aria-label="Run every check now" onClick={() => void act('/collect')}><ArrowSyncRegular /></button>
          </Tooltip>
        )}
      </div>
    </div>
  );
}

export function Sidebar({ onNav }: { onNav?: () => void }) {
  const tabs = useTabs();
  const extPages = useAddons((r) => r.pages);
  const extSide = useAddons((r) => r.side);
  const feat = TABS.find((t) => t.id === 'features')!;
  const allOn = useStore((s) => !s.board?.feat?.off?.length);

  return (
    <aside className="side" onClick={(e) => { if ((e.target as HTMLElement).closest('a,button.nav-item')) onNav?.(); }}>
      <div className="side-scroll">
        <div className="side-nav">
          {tabs.map((t) => <TabLink key={t.id} t={t} />)}
        </div>
        <Slot name="sidebar.top" />
        {(extPages.some((p) => p.sidebar) || extSide.length > 0) && (
          <>
            <div className="side-label">Extensions</div>
            <div className="side-nav">
              {extPages.filter((p) => p.sidebar).map((p) => <NavLink key={p.key} to={`/x/${p.addon}/${p.id}`} className="nav-item"><AddonIcon icon={p.icon} addon={p.addon} />{p.title}</NavLink>)}
              {extSide.map((s) => s.to
                ? <NavLink key={s.key} to={s.to} className="nav-item"><AddonIcon icon={s.icon} addon={s.addon} />{s.label}</NavLink>
                : <button key={s.key} className="nav-item" onClick={() => { try { s.onClick?.(); } catch (e) { console.error(e); } }}><AddonIcon icon={s.icon} addon={s.addon} />{s.label}</button>)}
            </div>
          </>
        )}
      </div>
      <Slot name="sidebar.bottom" />
      <div className="side-nav side-feat">
        <TabLink t={{ ...feat, label: allOn ? 'Features' : 'Add features' }} />
      </div>
      <div className="side-foot"><Footer /></div>
    </aside>
  );
}
