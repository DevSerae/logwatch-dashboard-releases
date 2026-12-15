import type { ReactNode } from 'react';
import {
  TaskListSquareLtrRegular, PulseRegular, ShieldRegular, ServerRegular, DeveloperBoardRegular, DocumentSearchRegular, DataBarVerticalRegular, AppsAddInRegular,
} from '@fluentui/react-icons';
import type { Sev } from '../api';
import type { Board } from '../store';

export type TabId = 'action' | 'up' | 'edge' | 'hosts' | 'infra' | 'logs' | 'week' | 'features';
export type TabDef = {
  id: TabId; path: string; label: string; desc: (b: Board | null) => string; icon: ReactNode;
  /** modules that switch the tab on (any of them); empty = always on */
  mods: string[];
};

const has = (b: Board | null, m: string) => !!b?.mods?.[m];

export const TABS: TabDef[] = [
  { id: 'action', path: '/', label: 'Needs action', icon: <TaskListSquareLtrRegular />, mods: [],
    desc: () => 'Problems and to-dos that need a person. Resolve, snooze or mute each one.' },
  { id: 'up', path: '/status', label: 'Status', icon: <PulseRegular />, mods: ['uptime'],
    desc: () => 'Websites, APIs, ports and hosts, checked every minute.' },
  { id: 'edge', path: '/edge', label: 'Edge WAF', icon: <ShieldRegular />, mods: ['crowdsec', 'traffic', 'waf'],
    desc: (b) => [
      has(b, 'traffic') ? 'Every request and connection through the edge nodes' : '',
      has(b, 'traffic') && has(b, 'crowdsec') ? ', plus ' : '',
      has(b, 'crowdsec') ? 'CrowdSec bans and WAF blocks' : '',
      has(b, 'traffic') || has(b, 'crowdsec') ? '. ' : '',
      has(b, 'waf') ? 'Custom WAF rules, bans and country rules. ' : '',
      'Click a hit for its details.',
    ].join('') },
  { id: 'hosts', path: '/hosts', label: 'Hosts', icon: <ServerRegular />, mods: [],
    desc: (b) => `Log ingest per source and per host${has(b, 'action1') ? ', plus patch status from Action1' : ''}${has(b, 'wazuh') ? ', plus Wazuh agents' : ''}.` },
  { id: 'infra', path: '/infra', label: 'Infrastructure', icon: <DeveloperBoardRegular />, mods: ['proxmox', 'unifi', 'action1', 'expiry'],
    desc: () => 'Hypervisors, backups, disks, WAN and expiry dates.' },
  { id: 'logs', path: '/logs', label: 'Logs', icon: <DocumentSearchRegular />, mods: [],
    desc: () => 'Search every log line in VictoriaLogs with LogsQL. Click a field in a row to filter by it.' },
  { id: 'week', path: '/events', label: 'Events', icon: <DataBarVerticalRegular />, mods: [],
    desc: () => 'Everything the collectors logged, by severity.' },
  { id: 'features', path: '/features', label: 'Features', icon: <AppsAddInRegular />, mods: [],
    desc: () => 'Install monitors and finish their setup. Installing switches a module on and restarts the board (about a minute).' },
];
export const TAB = Object.fromEntries(TABS.map((t) => [t.id, t])) as Record<TabId, TabDef>;
export const tabByPath = (p: string) => TABS.find((t) => t.path === p || (t.path !== '/' && p.startsWith(t.path + '/')));

/** A tab whose modules are all off still shows, greyed, with an Install pill (feature gate). */
export const tabOn = (t: TabDef, b: Board | null) => !t.mods.length || t.mods.some((m) => has(b, m));

export function counts(b: Board) {
  const nodes = b.infra?.proxmox?.nodes as { online?: boolean }[] | undefined;
  return {
    pveBad: nodes ? nodes.filter((n) => !n.online).length : 0,
    expSoon: (b.expiries ?? []).filter((e: any) => e.days != null && e.days < 30).length,
    hostsBad: (b.hosts?.length ?? 0) - (b.hosts_ok ?? 0) + (b.hosts_missing?.length ?? 0),
  };
}

export type TabBadge = { text: string; sev: Sev | 'busy' | 'muted'; title?: string } | null;

/** The same count badges the 3.x tab strip showed. */
export function badge(id: TabId, b: Board | null): TabBadge {
  if (!b) return null;
  const n = b.tab_n ?? {}; const s = b.tab_sev ?? {};
  const c = counts(b);
  switch (id) {
    case 'action': return b.items?.length ? { text: String(b.items.length), sev: (b.worst || 'info') as Sev } : null;
    case 'up': return b.up_bad ? { text: String(b.up_bad), sev: (s.up || 'critical') as Sev, title: 'Down now' } : n.up ? { text: String(n.up), sev: s.up } : null;
    case 'edge': {
      const st = b.crowdsec?.status as { ok?: boolean }[] | undefined;
      if (st?.some((x) => !x.ok)) return { text: '!', sev: 'critical', title: 'An engine or bouncer is unhealthy' };
      return n.edge ? { text: String(n.edge), sev: s.edge } : b.bans_now ? { text: String(b.bans_now), sev: 'info', title: 'Banned now' } : null;
    }
    case 'hosts': return n.hosts ? { text: String(n.hosts), sev: s.hosts } : c.hostsBad > 0 ? { text: String(c.hostsBad), sev: 'warning', title: 'Silent or missing' } : null;
    case 'infra':
      if (c.pveBad || (b.infra?.wan && !b.infra.wan.up)) return { text: '!', sev: 'critical', title: c.pveBad ? 'A node is offline' : 'WAN is down' };
      return n.infra ? { text: String(n.infra), sev: s.infra } : c.expSoon ? { text: String(c.expSoon), sev: 'warning', title: 'Expiring within 30 days' } : null;
    case 'features': {
      const f = b.feat ?? {};
      if (f.busy?.length) return { text: '…', sev: 'busy', title: 'Installing' };
      if (f.setup?.length) return { text: String(f.setup.length), sev: 'warning', title: 'Installed, setup not finished' };
      if (f.off?.length) return { text: String(f.off.length), sev: 'muted', title: 'Not installed' };
      return null;
    }
    default: return null;
  }
}

/** Feature gate state for a tab ("Install" / "Set up" / installing). */
export function gate(id: TabId, b: Board | null): 'install' | 'setup' | 'busy' | null {
  const g = b?.feat?.gates?.[id];
  if (!g) return null;
  if (g.busy?.length) return 'busy';
  if (!g.on?.length) return 'install';
  if (g.setup?.length) return 'setup';
  return null;
}

export const SEV_LABEL: Record<Sev, string> = { critical: 'Critical', error: 'Error', warning: 'Warning', info: 'Info' };
