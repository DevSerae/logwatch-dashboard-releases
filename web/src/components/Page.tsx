import type { ReactNode } from 'react';
import { Spinner } from '@fluentui/react-components';
import { Slot } from '../addons/Slot';
import { useStore } from '../store';
import { TAB, tabOn, type TabId } from '../lib/tabs';
import { TopBar } from './TopBar';
import { FeatureGate } from './FeatureGate';
import { SetupGate } from '../tabs/features/Features';

/** Frame for every board tab: heading, one-line description, actions, and the tab.top / tab.bottom extension slots. */
export function TabPage({ tab, actions, sub, children, wide = true }: { tab: TabId; actions?: ReactNode; sub?: ReactNode; children: ReactNode; wide?: boolean }) {
  const b = useStore((s) => s.board);
  const t = TAB[tab];
  return (
    <>
      <TopBar>{sub}</TopBar>
      <div className="page">
        <div className={`page-inner${wide ? ' wide' : ''}`}>
          <div className="page-head"><h1>{t.label}</h1>{actions}</div>
          <p className="lede">{t.desc(b)}</p>
          <Slot name="tab.top" ctx={{ tab }} />
          {tabOn(t, b) ? <SetupGate tab={tab}>{children}</SetupGate> : <FeatureGate tab={tab} />}
          <Slot name="tab.bottom" ctx={{ tab }} />
        </div>
      </div>
    </>
  );
}

/** Board tabs draw from /api/board: show a spinner (or the load error) until the first copy is in. */
export function NeedBoard({ tab, children }: { tab: TabId; children: ReactNode }) {
  const has = useStore((s) => !!s.board);
  const err = useStore((s) => s.boardErr);
  if (has) return <>{children}</>;
  return <TabPage tab={tab}>{err ? <div className="msg-err">Couldn't load the board: {err}</div> : <div className="empty-state"><Spinner size="small" /></div>}</TabPage>;
}
