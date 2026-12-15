// Menu entries for the things the board shows (IPs, hosts, items, log lines, edge hits, events, knowns), shared by
// the right-click menu and anything else that wants them.
import {
  ArrowUndoRegular, CheckboxCheckedRegular, CheckboxUncheckedRegular, CheckmarkRegular, CodeRegular, CopyRegular, DeleteRegular, DocumentSearchRegular,
  EditRegular, ErrorCircleRegular, EyeOffRegular, FilterRegular, GlobeRegular, HistoryRegular, InfoRegular, OpenRegular, ProhibitedRegular,
  ServerRegular, ShieldRegular, SnoozeRegular, SparkleRegular, SpeakerMuteRegular, TextBulletListRegular, WindowConsoleRegular, BookmarkRegular,
} from '@fluentui/react-icons';
import { act } from './act';
import { confirm } from './confirm';
import { copy, excludeLogs, filterTab, go, logs, newTab, q, type CItem } from './ctx';
import { hostField, hostKind, hostOf, ipKind, lineCtx, type LogLine } from './logsql';
import { can, store, type Item } from '../store';
import { openBuilder } from '../tabs/edge/waf/Builder';
import { loadWaf, wafNow } from '../tabs/edge/waf/store';
import { presets, type Ctx } from '../tabs/edge/waf/lib';
import { knownFromEvent, knownFromItem, knownFromLog } from '../components/KnownDialog';
import { startAi } from '../components/Ai';

const board = () => store.get().board;
const banned = () => new Set<string>(((board()?.crowdsec?.status ?? []) as { bans?: unknown[] }[]).flatMap((s) => (s.bans ?? []).map((x: any) => String(x?.ip ?? x?.value ?? x))));
const canBan = () => can.act() && (((board()?.csctl_hosts ?? []) as unknown[]).length > 0 || !!board()?.mods?.waf);
const wafOn = () => can.act() && !!board()?.mods?.waf;
const isPub = (ip: string) => ['pub', 'flag', 'ban'].includes(ipKind(ip, banned()));

export async function ruleFrom(c: Ctx, title = 'Rule suggestions') {
  await loadWaf();
  openBuilder({ ctx: c, presets: presets(wafNow(), c), title });
}
export async function ban(ip: string, dur = '24h', what = '24 hours') {
  if (await confirm({ title: `Ban ${ip} for ${what}?`, body: 'Everywhere: edge nodes, Cloudflare and the port proxies.', ok: `Ban ${dur}`, danger: true })) await act('/ban', { host: 'all', ip, duration: dur });
}
export async function unban(ip: string) {
  if (await confirm({ title: `Unban ${ip} everywhere?`, ok: 'Unban' })) await act('/unban', { host: 'all', ip });
}

/** "Make a WAF rule…" + quick ban for anything with a request context. */
function ruleItems(c: Ctx, title: string): CItem[] {
  if (!Object.keys(c).length) return [];
  const out: CItem[] = [];
  if (wafOn()) out.push({ icon: <ShieldRegular />, label: 'Make a WAF rule…', run: () => void ruleFrom(c, title) });
  if (c.ip && isPub(c.ip) && ipKind(c.ip, banned()) !== 'ban' && canBan()) out.push({ icon: <ProhibitedRegular />, label: `Ban ${c.ip} 24h everywhere`, danger: true, run: () => void ban(c.ip!) });
  return out;
}

export function ipItems(ip: string): CItem[] {
  const k = ipKind(ip, banned()), pub = k === 'pub' || k === 'flag' || k === 'ban', edge = !!(board()?.mods?.crowdsec || board()?.mods?.traffic);
  return [
    { icon: <DocumentSearchRegular />, label: 'Logs for this IP', run: () => logs(q(ip)) },
    { icon: <EyeOffRegular />, label: 'Exclude from logs', run: () => excludeLogs(q(ip)) },
    ...(edge && location.pathname !== '/edge' ? [{ icon: <FilterRegular />, label: 'Filter the Edge tab', run: () => filterTab('edge', '/edge?sub=hits', `ip:${ip}`) }] : []),
    { icon: <CopyRegular />, label: 'Copy IP', hint: ip, run: () => copy(ip) },
    ...(pub && wafOn() ? ['-' as const, { icon: <ShieldRegular />, label: 'Make a WAF rule…', run: () => void ruleFrom({ ip }, `Rule for ${ip}`) }] : []),
    ...(pub ? ['-' as const, { icon: <GlobeRegular />, label: 'Look up on ipinfo.io', run: () => newTab(`https://ipinfo.io/${encodeURIComponent(ip)}`) },
      { icon: <GlobeRegular />, label: 'Check on AbuseIPDB', run: () => newTab(`https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`) }] : []),
    ...(pub && canBan() ? ['-' as const, k === 'ban' ? { icon: <CheckmarkRegular />, label: `Unban ${ip} everywhere`, run: () => void unban(ip) }
      : { icon: <ProhibitedRegular />, label: `Ban ${ip} 24h everywhere`, danger: true, run: () => void ban(ip) }] : []),
  ];
}

export function hostItems(h: string): CItem[] {
  const f = hostF(h), hk = hostKind(h), b = board();
  const onHosts = ((b?.hosts ?? []) as { name: string }[]).some((x) => x.name === h) || h in (b?.pulled ?? {});
  const onInfra = ((b?.infra?.proxmox?.nodes ?? []) as { name?: string; node?: string }[]).some((x) => (x.name ?? x.node) === h);
  return [
    { icon: <DocumentSearchRegular />, label: 'Logs from this host', run: () => logs(f) },
    { icon: <ErrorCircleRegular />, label: 'Errors from this host', run: () => logs(`${f} (error OR fail* OR denied OR critical)`) },
    { icon: <EyeOffRegular />, label: 'Exclude from logs', run: () => excludeLogs(f) },
    ...(onHosts && location.pathname !== '/hosts' ? [{ icon: <ServerRegular />, label: 'Show on the Hosts tab', run: () => go(`/hosts?host=${encodeURIComponent(h)}`) }] : []),
    ...(onInfra && location.pathname !== '/infra' ? [{ icon: <ServerRegular />, label: 'Show on the Infrastructure tab', run: () => go('/infra') }] : []),
    '-',
    { icon: <CopyRegular />, label: 'Copy name', hint: h, run: () => copy(h) },
    ...(hk === 'linux' || hk === 'pve' || hk === 'cloud' ? [{ icon: <WindowConsoleRegular />, label: 'Copy ssh command', hint: `ssh ${h}`, run: () => copy(`ssh ${h}`) }] : []),
    ...(hk === 'site' ? [{ icon: <OpenRegular />, label: `Open https://${h}`, run: () => newTab(`https://${h}`) }] : []),
    ...(hk === 'pve' || onInfra ? [{ icon: <OpenRegular />, label: 'Open the Proxmox web UI', hint: ':8006', run: () => newTab(`https://${h}:8006`) }] : []),
  ];
}

const openItem = (key: string) => go(`${location.pathname}?${new URLSearchParams({ ...Object.fromEntries(new URLSearchParams(location.search)), item: key })}`);
const sel = (selected: boolean, onSel?: (on: boolean) => void): CItem[] => (onSel && can.act()
  ? [{ icon: selected ? <CheckboxUncheckedRegular /> : <CheckboxCheckedRegular />, label: selected ? 'Unselect' : 'Select for a bulk action', run: () => onSel(!selected) }] : []);
const hostF = (h: string) => `(hostname:${q(h)} OR host:${q(h)} OR node:${q(h)})`;
const known = (h: string) => { const b = board(); return ((b?.hosts ?? []) as { name: string }[]).some((x) => x.name.toLowerCase() === h.toLowerCase()) || h in (b?.pulled ?? {}); };
const hostName = (h: string) => ((board()?.hosts ?? []) as { name: string }[]).find((x) => x.name.toLowerCase() === h.toLowerCase())?.name ?? h;
const showHost = (h: string): CItem[] => (known(h) ? [{ icon: <ServerRegular />, label: `Show ${hostName(h)} on the Hosts tab`, run: () => go(`/hosts?host=${encodeURIComponent(hostName(h))}`) }] : []);
const showInfra: CItem = { icon: <ServerRegular />, label: 'Show on the Infrastructure tab', run: () => go('/infra') };

/** What the item is about, from its key: the host, site, check, node or rule, with the entries that fit it. */
function subject(i: Item): CItem[] {
  const [kind, ...rest] = i.key.split(':'), last = rest[rest.length - 1] ?? '', b = board();
  const hostLogs = (h: string, lab = `Logs from ${h}`, extra = '', r?: string): CItem => ({ icon: <DocumentSearchRegular />, label: lab, run: () => logs(`${hostF(h)}${extra}`, null, r) });
  switch (kind) {
    case 'host-silent': case 'host-never':
      return [hostLogs(last, `Last logs from ${last}`, '', '7d'), ...showHost(last), ...hostItems(last).filter((x) => x !== '-' && /ssh/.test(x.label))];
    case 'ssh-bruteforce':
      return [hostLogs(last, `Failed logins on ${last}`, ' ("Failed password" OR "Invalid user" OR "authentication failure")'), hostLogs(last), ...showHost(last)];
    case 'win-bruteforce':
      return [hostLogs(last, `Failed logons on ${last}`, ' (4625 OR "logon failure" OR "failed to log on")'), hostLogs(last), ...showHost(last)];
    case 'wazuh-vuln': case 'backup': case 'action1': {
      const h = kind === 'action1' ? last : rest[rest.length - 1];
      return [hostLogs(h), ...showHost(h)];
    }
    case 'trivy': {
      const h = rest[0], img = rest.slice(1).join(':');
      return [hostLogs(h), ...showHost(h), ...(img ? [{ icon: <CopyRegular />, label: 'Copy image name', hint: img, run: () => copy(img) }] : [])];
    }
    case 'tls': {
      const d = rest[0], port = rest[1] && rest[1] !== '443' ? `:${rest[1]}` : '';
      return [{ icon: <OpenRegular />, label: `Open https://${d}${port}`, run: () => newTab(`https://${d}${port}`) },
        { icon: <GlobeRegular />, label: 'Check the certificate on crt.sh', run: () => newTab(`https://crt.sh/?q=${encodeURIComponent(d)}`) },
        { icon: <ServerRegular />, label: 'Show on the Status tab', run: () => go('/status') },
        { icon: <CopyRegular />, label: 'Copy domain', hint: d, run: () => copy(d) }];
    }
    case 'uptime': {
      const t = ((b?.targets ?? []) as { name: string; url?: string; host?: string }[]).find((x) => x.name === rest.join(':')), u = t?.url || t?.host || '';
      return [{ icon: <ServerRegular />, label: 'Show on the Status tab', run: () => filterTab('up', '/status', q(rest.join(':'))) },
        ...(/^https?:/.test(u) ? [{ icon: <OpenRegular />, label: 'Open the checked URL', run: () => newTab(u) }] : []),
        ...(u ? [{ icon: <CopyRegular />, label: /^https?:/.test(u) ? 'Copy URL' : 'Copy address', hint: u.slice(0, 32), run: () => copy(u) }] : [])];
    }
    case 'pve-storage': case 'pve-backup': case 'disk': {
      const node = kind === 'pve-storage' ? rest[0] : kind === 'disk' ? (last.split('/')[0] ?? '') : (/UPID:([^:]+)/.exec(i.key)?.[1] ?? '');
      return [showInfra, ...(node ? [hostLogs(node, kind === 'pve-backup' ? `Backup logs on ${node}` : `Logs from ${node}`, kind === 'pve-backup' ? ' vzdump' : '')] : [])];
    }
    case 'crowdsec-vpatch': {
      const sc = rest.join(':'), short = sc.split('/').pop() ?? sc;
      return [{ icon: <ShieldRegular />, label: 'Show these hits on Edge WAF', run: () => filterTab('edge', '/edge?sub=hits', `what:${short}`) },
        { icon: <DocumentSearchRegular />, label: 'CrowdSec events for it', run: () => logs(`app_name:crowdsec-event ${q(short)}`) }];
    }
    case 'waf': return [{ icon: <ShieldRegular />, label: 'Open the WAF rules', run: () => go('/edge?sub=rules') }];
    case 'ips': return [{ icon: <DocumentSearchRegular />, label: 'IPS alerts in the logs', run: () => logs(`${q(i.title.replace(/^IPS alert:\s*/, ''))}`) }];
    case 'todo': return [];
  }
  return i.kind === 'event' ? [{ icon: <DocumentSearchRegular />, label: 'Search logs for it', run: () => logs(q(i.title)) }] : [];
}

/** An open item (Needs action). */
export function itemItems(i: Item, o: { selected?: boolean; onSel?: (on: boolean) => void; onWatch?: (rid: string) => void } = {}): CItem[] {
  const todo = i.kind === 'todo', admin = can.act(), b = board(), go1 = (action: string, extra: Record<string, string | number> = {}) => act('/item', { key: i.key, action, ...extra });
  return [
    { icon: <InfoRegular />, label: 'Open details', run: () => openItem(i.key) },
    ...(admin ? [
      { icon: <CheckmarkRegular />, label: todo ? 'Mark done' : 'Resolve', run: () => void go1('resolve') },
      { icon: <SnoozeRegular />, label: 'Snooze 1 day', run: () => void go1('snooze', { days: 1 }) },
      { icon: <SnoozeRegular />, label: 'Snooze 1 week', run: () => void go1('snooze', { days: 7 }) },
      ...(todo ? [] : [
        ...(b?.mods?.ai && o.onWatch ? [{ icon: <SparkleRegular />, label: `Resolve with ${b.ai_agent || 'AI'}`, run: () => void startAi(i.key, i.title, b.ai_agent || 'The AI agent').then((rid) => rid && o.onWatch?.(rid)) }] : []),
        { icon: <SpeakerMuteRegular />, label: 'Mute…', danger: true, run: () => void confirm({ title: `Mute “${i.title}”?`, body: "It won't show again until you unmute it.", ok: 'Mute', danger: true }).then((y) => { if (y) void go1('mute'); }) },
      ]),
    ] : []),
    '-',
    ...subject(i),
    '-',
    ...sel(!!o.selected, o.onSel),
    ...(admin && !todo ? [{ icon: <BookmarkRegular />, label: 'Mark as known…', run: () => knownFromItem(i) }] : []),
    { icon: <CopyRegular />, label: todo ? 'Copy text' : 'Copy title', run: () => copy(i.title) },
  ];
}

/** Snoozed / muted / closed rows. */
export function otherItems(i: Item, o: { selected?: boolean; onSel?: (on: boolean) => void } = {}): CItem[] {
  const admin = can.act(), st = String(i.state || i.status || '');
  const reopen = st === 'snoozed' ? 'Wake up now' : st === 'muted' ? 'Unmute' : 'Reopen';
  return [
    { icon: <InfoRegular />, label: 'Open details', run: () => openItem(i.key) },
    ...(admin ? [{ icon: <ArrowUndoRegular />, label: reopen, run: () => void act('/item', { key: i.key, action: 'reopen' }) }] : []),
    ...(admin && !['resolved', 'cleared', 'closed'].includes(st) ? [{ icon: <CheckmarkRegular />, label: i.kind === 'todo' ? 'Mark done' : 'Resolve', run: () => void act('/item', { key: i.key, action: 'resolve' }) }] : []),
    '-',
    ...subject(i),
    '-',
    ...sel(!!o.selected, o.onSel),
    { icon: <CopyRegular />, label: 'Copy title', run: () => copy(i.title) },
  ];
}

/** A log line. Traffic lines get source / target searches; other lines get "lines like this one". */
export function logItems(x: LogLine, o: { toggle?: () => void; open?: boolean; exclude?: (t: string) => void; around?: (q: string, w: [number, number] | null) => void; onLines?: () => LogLine[] } = {}) {
  const ts = Math.floor(Date.parse(x._time) / 1000), host = hostOf(x), app = x.app_name || '', traffic = x.type === 'traffic';
  const hf = host ? `${hostField(x)}:${q(host)}` : '';
  const around = (qq: string, w: [number, number] | null) => (o.around ? o.around(qq, w) : logs(qq, w));
  const like = !traffic && x._msg ? [app ? `app_name:${q(app)}` : '', ...String(x._msg).split(/[^\w]+/).filter((w) => /^[A-Za-z_]{3,}$/.test(w)).filter((w, i, a) => a.indexOf(w) === i).slice(0, 5).map(q)].filter(Boolean).join(' ') : '';
  const src = x.src || x.client_ip || '', tgt = x.target || '';
  const fields: CItem = { icon: <TextBulletListRegular />, label: o.open ? 'Hide the fields' : 'Show all fields', run: o.toggle ?? (() => {}) };
  const copyLine: CItem = { icon: <CopyRegular />, label: 'Copy line', run: () => copy(`${x._time} ${host} ${app} ${x._msg || ''}`.replace(/\s+/g, ' ').trim()) };
  const near: CItem[] = hf ? [{ icon: <HistoryRegular />, label: `Lines around it on ${host}`, hint: '±5 min', run: () => around(hf, [ts - 300, ts + 300]) }] : [];
  const full: CItem[] = [
    ...(o.toggle ? [fields, '-' as const] : []),
    ...(traffic ? [
      ...(src ? [{ icon: <DocumentSearchRegular />, label: 'Requests from this source', run: () => around(`type:traffic src:${q(src)}`, null) }] : []),
      ...(tgt ? [{ icon: <DocumentSearchRegular />, label: `Requests to ${tgt.slice(0, 32)}`, run: () => around(`type:traffic target:${q(tgt)}`, null) }] : []),
      ...(src && x.path ? [{ icon: <DocumentSearchRegular />, label: 'Same path from anyone', run: () => around(`type:traffic path:${q(x.path)}`, null) }] : []),
    ] : [
      ...near,
      ...(like ? [{ icon: <DocumentSearchRegular />, label: 'Lines like this one', run: () => around(like, null) }] : []),
    ]),
    { icon: <HistoryRegular />, label: 'Everything around it', hint: '±1 min', run: () => around('*', [ts - 60, ts + 60]) },
    ...(app ? [{ icon: <EyeOffRegular />, label: `Hide ${app} lines`, run: () => (o.exclude ? o.exclude(`app_name:${q(app)}`) : excludeLogs(`app_name:${q(app)}`)) }] : []),
    '-',
    copyLine,
    { icon: <CodeRegular />, label: 'Copy as JSON', run: () => copy(JSON.stringify(x, null, 2)) },
    ...(can.act() ? ['-' as const, { icon: <BookmarkRegular />, label: 'Mark as known…', run: () => knownFromLog(x, o.onLines?.()) }] : []),
    ...(() => { const r = ruleItems(lineCtx(x) as Ctx, 'Rule from this log line'); return r.length ? (can.act() ? r : ['-' as const, ...r]) : []; })(),
  ];
  const short: CItem[] = [...(o.toggle ? [fields] : []), ...near, copyLine];
  return { full, short };
}

/** An Edge hit (request / ban / WAF block). */
export function hitItems(x: any, c: Ctx, o: { onlyIp?: () => void; toggle?: () => void; open?: boolean; mode: 'all' | 'threats' }): CItem[] {
  const ext = x.cn !== 'LAN' && isPub(x.ip), lq = o.mode === 'all' ? `type:traffic src:${x.ip}` : `app_name:crowdsec-event "${x.ip}"`;
  return [
    ...(o.toggle ? [{ icon: <TextBulletListRegular />, label: o.open ? 'Hide details' : 'Show details', run: o.toggle }] : []),
    ...(o.onlyIp ? [{ icon: <FilterRegular />, label: 'Filter the list to this IP', run: o.onlyIp }] : []),
    { icon: <DocumentSearchRegular />, label: o.mode === 'all' ? 'Traffic logs from this IP' : 'CrowdSec events for this IP', run: () => logs(lq) },
    ...(x.ts ? [{ icon: <HistoryRegular />, label: 'Everything around it', hint: '±1 min', run: () => logs('*', [x.ts - 60, x.ts + 60]) }] : []),
    { icon: <CopyRegular />, label: 'Copy IP', hint: x.ip, run: () => copy(x.ip) },
    ...(x.path || x.uri ? [{ icon: <CopyRegular />, label: 'Copy path', run: () => copy(String(x.uri || x.path)) }] : []),
    ...(ext ? ['-' as const, { icon: <GlobeRegular />, label: 'Look up on ipinfo.io', run: () => newTab(`https://ipinfo.io/${encodeURIComponent(x.ip)}`) },
      { icon: <GlobeRegular />, label: 'Check on AbuseIPDB', run: () => newTab(`https://www.abuseipdb.com/check/${encodeURIComponent(x.ip)}`) }] : []),
    ...(ext && (wafOn() || canBan()) ? ['-' as const,
      ...(wafOn() ? [{ icon: <ShieldRegular />, label: 'Make a WAF rule…', run: () => void ruleFrom(c) }] : []),
      ...(canBan() ? (ipKind(x.ip, banned()) === 'ban' ? [{ icon: <CheckmarkRegular />, label: `Unban ${x.ip} everywhere`, run: () => void unban(x.ip) }]
        : [{ icon: <ProhibitedRegular />, label: `Ban ${x.ip} 24h everywhere`, danger: true, run: () => void ban(x.ip) }]) : [])] : []),
  ];
}

/** An Events row (source + title). */
export function eventItems(e: { source: string; title: string; severity?: string }, o: { only?: (tok: string) => void; tok?: (k: string, v: string) => string } = {}): CItem[] {
  const hs = ((board()?.hosts ?? []) as { name: string }[]).map((h) => h.name).filter((h) => new RegExp(`\\b${h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(e.title));
  return [
    ...(o.only && o.tok ? [{ icon: <FilterRegular />, label: `Show only ${e.source}`, run: () => o.only!(o.tok!('source', e.source)) },
      ...(e.severity ? [{ icon: <FilterRegular />, label: `Show only ${e.severity}`, run: () => o.only!(`sev:${e.severity}`) }] : []), '-' as const] : []),
    ...hs.slice(0, 2).flatMap((h) => [{ icon: <DocumentSearchRegular />, label: `Logs from ${h}`, run: () => logs(hostF(h)) }, ...showHost(h)]),
    { icon: <DocumentSearchRegular />, label: 'Search logs for this text', run: () => logs(q(e.title)) },
    ...(can.act() ? ['-' as const, { icon: <BookmarkRegular />, label: 'Mark as known…', run: () => knownFromEvent(e) }] : []),
    '-',
    { icon: <CopyRegular />, label: 'Copy title', run: () => copy(e.title) },
  ];
}

/** A known in the Knowns list. */
export function knownItems(k: { id: number; text: string }, o: { edit?: () => void; toggle?: () => void; enabled?: boolean; remove?: () => void }): CItem[] {
  return [
    ...(o.edit ? [{ icon: <EditRegular />, label: 'Edit…', run: o.edit }] : []),
    ...(o.toggle ? [{ icon: o.enabled ? <CheckboxUncheckedRegular /> : <CheckboxCheckedRegular />, label: o.enabled ? 'Turn off' : 'Turn on', run: o.toggle }] : []),
    { icon: <CopyRegular />, label: 'Copy text', run: () => copy(k.text) },
    ...(o.remove ? ['-' as const, { icon: <DeleteRegular />, label: 'Remove this known', danger: true, run: o.remove }] : []),
  ];
}

/** An uptime check on the Status tab. */
export function checkItems(t: { name: string; url?: string; host?: string; port?: number | string; kind?: string }, o: { edit?: () => void; where: string }): CItem[] {
  const web = /^https?:/.test(t.url || ''), h = t.host || /^https?:\/\/([^/:?#]+)/.exec(t.url || '')?.[1] || '';
  return [
    ...(web ? [{ icon: <OpenRegular />, label: 'Open the checked URL', run: () => newTab(t.url!) }] : []),
    ...(o.edit ? [{ icon: <EditRegular />, label: 'Edit or delete this check…', run: o.edit }] : []),
    ...(h ? ['-' as const, { icon: <DocumentSearchRegular />, label: `Logs from ${h}`, run: () => logs(hostF(h)) }, ...showHost(h)] : []),
    '-',
    { icon: <CopyRegular />, label: web ? 'Copy URL' : 'Copy address', hint: o.where.slice(0, 32), run: () => copy(o.where) },
    { icon: <CopyRegular />, label: 'Copy name', run: () => copy(t.name) },
  ];
}
