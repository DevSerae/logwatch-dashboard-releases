import { Button, MessageBar, MessageBarBody, Spinner } from '@fluentui/react-components';
import { ArrowDownloadRegular } from '@fluentui/react-icons';
import { can, useStore } from '../store';
import { installMods } from '../lib/features';
import type { TabId } from '../lib/tabs';

/** Shown instead of a tab whose modules are all off: install it from here. */
export function FeatureGate({ tab }: { tab: TabId }) {
  const f = useStore((s) => s.board?.feat);
  const g = f?.gates?.[tab];
  if (!f || !g) return null;
  const busy = !!g.busy?.length;
  const off: string[] = g.off ?? [];
  const failed = (f.failed ?? []).filter((m: string) => off.includes(m));
  return (
    <div className="fgate">
      <div className="fgate-hero">
        <div className="fgate-ico"><ArrowDownloadRegular /></div>
        <div className="fgate-t"><h2>{g.title} isn't installed</h2><p>Install it from here: the board switches it on and restarts (about a minute), then this page walks you through its setup.</p></div>
        {can.admin() && (
          <Button appearance="primary" disabled={busy || !f.updater || !!f.busy?.length} icon={busy ? <Spinner size="extra-tiny" /> : undefined}
            onClick={() => void installMods(off, g.title)}>{busy ? 'Installing…' : off.length > 1 ? `Install all ${off.length}` : 'Install'}</Button>
        )}
      </div>
      {!f.updater && <MessageBar intent="warning"><MessageBarBody>The host helper on the board VM isn't running, so Install is off. Run the setup there once: <code>{f.install}</code></MessageBarBody></MessageBar>}
      {failed.length > 0 && <MessageBar intent="error"><MessageBarBody>Install of {failed.join(', ')} failed, nothing changed. {f.status?.message}</MessageBarBody></MessageBar>}
      <div className="grid fgate-mods">
        {off.map((m) => { const x = f.mods?.[m]; return x && <div key={m} className="panel"><b>{x.title}</b><p className="muted">{x.what}</p></div>; })}
      </div>
    </div>
  );
}
