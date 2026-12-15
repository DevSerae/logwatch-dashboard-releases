import { TabPage } from '../components/Page';
import type { TabId } from '../lib/tabs';

// Placeholder while the 3.x tabs are ported one by one.
export function Stub({ tab }: { tab: TabId }) {
  return <TabPage tab={tab}><div className="empty-state"><b>Coming in this build</b></div></TabPage>;
}
