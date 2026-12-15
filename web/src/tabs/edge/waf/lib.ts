// Edge WAF rule model (same format as 3.x): constants, rule sentences, which layer runs what,
// and the builder state (Simple goals ⇄ Advanced fields). Pure functions over the /api/waf payload.
import { ago } from '../../../api';
import { cname } from '../../../lib/series';

/* eslint-disable @typescript-eslint/no-explicit-any */
export type Waf = Record<string, any>;
export type Spec = Record<string, any>;
export type Cond = { zone?: string; var?: string; op?: string; value?: any; measure?: string; case?: boolean };

export const WZL: Record<string, string> = { URI: 'Path', URI_FULL: 'Path + query', ARGS: 'Any parameter', ARGS_GET: 'Query parameter', ARGS_POST: 'Form field', BODY_ARGS: 'Body field',
  ARGS_NAMES: 'Parameter names', HEADERS: 'Header', HEADERS_NAMES: 'Header names', COOKIES: 'Cookie', COOKIES_NAMES: 'Cookie names', METHOD: 'Method', FILENAMES: 'Upload file name',
  FILES_TOTAL_SIZE: 'Upload size (bytes)', RAW_BODY: 'Raw body', PROTOCOL: 'Protocol' };
export const WVAR = new Set(['ARGS', 'ARGS_GET', 'ARGS_POST', 'BODY_ARGS', 'HEADERS', 'COOKIES']);
export const WOP: Record<string, string> = { contains: 'contains', equals: 'equals', startsWith: 'starts with', endsWith: 'ends with', regex: 'matches regex', libinjectionSQL: 'is SQL injection', libinjectionXSS: 'is XSS',
  gt: 'more than', lt: 'less than', gte: 'at least', lte: 'at most', eq: 'exactly' };
export const WNUM = new Set(['gt', 'lt', 'gte', 'lte', 'eq']);
export const WMEAS: Record<string, string> = { '': 'value itself', length: 'length', count: 'how many (0 = missing)' };
export const CFL: Record<string, string> = { continent: 'Continent', eu: 'From the EU', http_version: 'HTTP version', ssl: 'HTTPS', ext: 'File extension', referer: 'Referer', query: 'Query string',
  cookie: 'Cookie', header: 'Header', bot: 'Known good bot (Cloudflare)', path: 'Path', ua: 'User agent', method: 'Method' };
export const CFOP: Record<string, string> = { eq: 'equals', ne: "isn't", contains: 'contains', starts: 'starts with', ends: 'ends with', in: 'is one of', notin: "isn't one of" };
export const CFOPB: Record<string, string> = { is: 'yes', isnot: 'no' };
export const CFOPN: Record<string, string> = { is: 'is present', isnot: 'is missing' };
export const RLK: Record<string, string> = { ip: 'IP', ip_path: 'IP + path', ip_host: 'IP + site', net: '/24 network', asn: 'network (AS)', ua: 'user agent', host: 'site (all clients)' };
export const RLD: Record<string, string> = { '10m': '10 minutes', '1h': '1 hour', '4h': '4 hours', '24h': '24 hours', '168h': '7 days' };
export const WOS = ['Linux', 'Windows', 'FreeBSD', 'OpenBSD', 'MacOS', 'unknown'];
export const WDAY = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
export const WEXP: Record<string, string> = { '': 'never', 1: 'in 1 hour', 24: 'in 24 hours', 168: 'in 7 days', 720: 'in 30 days' };
export const LKIND: Record<string, string> = { ports: 'Port list', addr: 'Address list', hosts: 'Site list', feed: 'Threat feed', dynamic: 'Dynamic list' };
export const WDUR: Record<string, string> = { '1h': '1 hour', '4h': '4 hours', '24h': '24 hours', '168h': '7 days', '720h': '30 days', permanent: 'permanent' };
const WEARLY = ['frag', 'tcp_bad', 'mss', 'ttl', 'len', 'bogon', 'mac', 'vlan', 'flags', 'icmp', 'invalid', 'osf', 'dscp'];
const WCONN = ['limit', 'payload', 'spoof', 'nosyn', 'dst', 'state'];
export const WGOAL: Record<string, [string, string]> = {
  src: ['Block or challenge visitors', 'Countries, networks (AS) or IPs · websites and/or port traffic'],
  flood: ['Limit connection floods', 'New connections per IP on forwarded ports · port proxies'],
  syn: ['Guard against SYN floods', 'Caps new TCP connections per IP and in total · port proxies'],
  rate: ['Rate-limit requests', 'Too many requests, or 404/401 answers, per IP → ban · websites'],
  web: ['Block bad web requests', 'Paths, file types, scanners, methods, SQL injection, XSS · websites'],
  harden: ['Harden open ports', 'Malformed packets, fragments, spoofed/bogon sources, connection hogs · port proxies'] };
export const WPATHS = ['/wp-admin/', '/wp-login.php', '/xmlrpc.php', '/.env', '/.git/', '/phpmyadmin/', '/cgi-bin/', '/vendor/', '/admin/', '/actuator/', '/boaform/', '/server-status'];
export const WEXT = ['.php', '.asp', '.aspx', '.jsp', '.cgi', '.env', '.git', '.bak', '.old', '.sql', '.ini', '.log', '.zip', '.tar.gz', '.swp'];
export const WUAS: Record<string, string> = { curl: 'curl', wget: 'Wget', 'python-requests': 'Python requests', 'python-urllib': 'Python urllib', 'go-http-client': 'Go HTTP client', 'libwww-perl': 'Perl LWP',
  zgrab: 'zgrab', masscan: 'masscan', nmap: 'Nmap', sqlmap: 'sqlmap', nikto: 'Nikto', nuclei: 'Nuclei', scrapy: 'Scrapy', headlesschrome: 'Headless Chrome', gptbot: 'GPTBot', ccbot: 'CCBot',
  bytespider: 'Bytespider', ahrefsbot: 'AhrefsBot', semrushbot: 'SemrushBot', mj12bot: 'MJ12bot', petalbot: 'PetalBot' };
export const WMISS: Record<string, [string, string]> = { 'user-agent': ['User-Agent', 'No user agent'], host: ['Host', 'No Host header'], accept: ['Accept', 'No Accept header'], 'accept-language': ['Accept-Language', 'No Accept-Language'] };
export const WBIG: Record<string, [string, Cond]> = { uri: ['Path over 2 kB', { zone: 'URI_FULL', op: 'gt', measure: 'length', value: 2048 }], args: ['Over 100 parameters', { zone: 'ARGS', op: 'gt', measure: 'count', value: 100 }],
  hdrs: ['Over 50 headers', { zone: 'HEADERS', op: 'gt', measure: 'count', value: 50 }], cookie: ['Cookies over 8 kB', { zone: 'COOKIES', op: 'gt', measure: 'length', value: 8192 }],
  upload: ['Uploads over 10 MB', { zone: 'FILES_TOTAL_SIZE', op: 'gt', value: 10485760 }] };
export const WRP: Record<string, [string, string, Record<string, any>]> = {
  login: ['Login guessing', '20 POSTs to /login in 10 minutes per IP → 4 h ban', { kind: 'rate', n: 20, secs: 600, key: 'ip', ban: '4h', paths: '/login, /wp-login.php, /user/login', methods: 'POST' }],
  s404: ['404 scanners', 'Over 50 not-found answers in 5 minutes per IP → 4 h ban', { kind: 'resp', n: 50, secs: 300, key: 'ip', ban: '4h', statuses: '404', paths: '', methods: '' }],
  auth: ['401/403 bursts', 'Over 20 denied answers in 10 minutes per IP → 4 h ban', { kind: 'resp', n: 20, secs: 600, key: 'ip', ban: '4h', statuses: '401, 403', paths: '', methods: '' }],
  heavy: ['Heavy clients', 'Over 600 requests a minute per IP → 1 h ban', { kind: 'rate', n: 600, secs: 60, key: 'ip', ban: '1h', paths: '', methods: '' }] };
export const WMETH = ['PUT', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE', 'CONNECT', 'PROPFIND', 'POST', 'GET', 'HEAD'];
export const WRATE: Record<string, [number, number, string]> = { loose: [120, 60, 'Loose · 120/min'], normal: [60, 30, 'Normal · 60/min'], strict: [20, 10, 'Strict · 20/min'], custom: [0, 0, 'Custom'] };
export const WHARD: [string, string, string][] = [
  ['flags', 'Malformed TCP', 'Impossible flag combinations (Xmas, null, SYN+FIN…) and SYNs with a tiny MSS; first packet'],
  ['frag', 'Fragments', 'Fragmented first packets to these ports: normal clients rarely fragment, floods do; first packet'],
  ['invalid', 'Invalid packets', "Packets connection tracking can't place (out-of-window, broken state); first packet"],
  ['bogon', 'Bogon sources', "Sources that can't exist on the internet (private, reserved, documentation ranges); first packet"],
  ['spoof', 'Spoofed sources', "Reverse-path check: the source wouldn't be routed back out the interface it came in on"],
  ['nosyn', 'TCP without SYN', "New TCP connections that don't start with a SYN (ACK/RST floods)"],
  ['conc', 'Connection hogs', 'More open connections per IP than the cap below']];

/** Every country Intl knows: [code, name], for the "+ any country" picker. */
export const WCN: [string, string][] = (() => {
  const o: [string, string][] = [], A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let dn: Intl.DisplayNames | null = null;
  try { dn = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' } as Intl.DisplayNamesOptions); } catch { return o; }
  for (const a of A) for (const b of A) { const c = a + b, n = dn.of(c); if (n && n !== c && !/^(Unknown|EU|UN|EZ|QO)$/.test(n) && !['EU', 'EZ', 'UN', 'QO', 'XA', 'XB', 'ZZ'].includes(c)) o.push([c, n]); }
  return o.sort((x, y) => x[1].localeCompare(y[1]));
})();

// ---- reading the payload
export const lists = (w: Waf | null): any[] => w?.state?.lists ?? [];
export const listById = (w: Waf | null, id: any) => lists(w).find((l) => l.id === +id);
export const bigFeed = (w: Waf | null, l: any) => !!l && l.kind === 'feed' && !(w?.feeds?.[l.feed] ?? {}).static;
export const secs = (n: number) => (n >= 86400 ? `${+(n / 86400).toFixed(1)} d` : n >= 3600 ? `${+(n / 3600).toFixed(1)} h` : n >= 60 ? `${Math.round(n / 60)} min` : `${n} s`);
export const l4on = (w: Waf | null) => !!w?.l4nodes?.length;
export const cfon = (w: Waf | null) => !!w?.cf;
export const edgeon = (w: Waf | null) => !!w?.nodes?.length;
export const condTxt = (c: Cond) => `${WZL[c.zone ?? ''] ?? c.zone}${c.var ? ` ${c.var}` : ''} ${WOP[c.op ?? ''] ?? c.op}${String(c.op).startsWith('libinjection') ? '' : ` ${JSON.stringify(c.value ?? '')}`}${c.case ? ' (case-sensitive)' : ''}`;
export function gname(w: Waf | null, it: string) {
  const i = String(it).indexOf(':'), k = it.slice(0, i), v = it.slice(i + 1);
  return k === 'cn' ? `${cname(v)} (${v})` : k === 'as' ? `AS${v}` : k === 'list' ? `list '${(listById(w, v) ?? { name: `#${v}` }).name}'` : it;
}
export const srcTxt = (w: Waf | null, src: string[]) => src.slice(0, 5).map((x) => gname(w, x)).join(', ') + (src.length > 5 ? ` +${src.length - 5}` : '');
export const has = (sp: Spec, k: string) => { const v = sp[k]; return Array.isArray(v) ? v.length > 0 : !!v && v !== 'any'; };

/** Which website layer takes a rule: request checks and rate limits → edge nodes, big feeds → edge nodes, the rest → Cloudflare. */
export const webKind = (w: Waf | null, sp: Spec) => (sp.rate ? 'rate' : (sp.match ?? []).length ? 'appsec'
  : (sp.src ?? []).some((x: string) => String(x).startsWith('list:') && bigFeed(w, listById(w, x.slice(5)))) ? 'list' : 'cf');

/** Why a layer can't take this rule ('' = it can). */
export function layerNa(w: Waf | null, where: string, sp: Spec) {
  if (!w) return '';
  const k = webKind(w, sp);
  if (where === 'web' && k !== 'cf' && !edgeon(w)) return `${sp.rate ? 'Rate limits' : (sp.match ?? []).length ? 'Request checks' : 'Threat feeds'} need the WAF engine on an edge node (a host with role waf), and none is set up.`;
  if (where === 'web' && k === 'cf' && !cfon(w)) return "Website rules about IPs, countries, networks and Cloudflare fields go to Cloudflare, which isn't set up (zone ID, account ID and API token).";
  if (where === 'ports' && !l4on(w)) return 'No port proxy is set up (no host with role l4waf).';
  return '';
}
export const specNa = (w: Waf | null, sp: Spec) => (sp.where ?? []).map((x: string) => layerNa(w, x, sp)).filter(Boolean).join(' ');
/** Why a builder tab can't be used ('' = it can). */
export function tabNa(w: Waf | null, t: string) {
  if (!w) return '';
  if (t === 'excl' && !edgeon(w)) return "The WAF engine isn't on any edge node yet (no host with role waf).";
  if (t === 'rule' && !edgeon(w) && !cfon(w) && !l4on(w)) return 'Nothing to apply rules to yet: no edge node with the WAF engine, no port proxy and no Cloudflare.';
  if (t === 'ban' && !edgeon(w) && !cfon(w) && !l4on(w)) return 'No layer to ban on: no edge node, port proxy or Cloudflare.';
  return '';
}

/** OSI layers a rule looks at. */
export function layers(sp: Spec) {
  const L: string[] = [];
  if (has(sp, 'mac') || has(sp, 'vlan')) L.push('L2');
  if (has(sp, 'src') || has(sp, 'src_not') || ['ttl', 'len', 'frag', 'bogon', 'spoof', 'dst', 'dscp', 'invalid'].some((k) => has(sp, k)) || (sp.family && sp.family !== 'any')) L.push('L3');
  if ((sp.where ?? []).includes('ports') && (has(sp, 'proto') || has(sp, 'ports') || has(sp, 'sports') || ['tcp_bad', 'nosyn', 'mss', 'limit', 'flags', 'icmp', 'osf'].some((k) => has(sp, k)) || (sp.state && sp.state !== ''))) L.push('L4');
  if (has(sp, 'match') || has(sp, 'hosts') || has(sp, 'payload') || has(sp, 'cf') || sp.rate) L.push('L7');
  return L;
}
export const chips = (w: Waf | null, sp: Spec): [string, string][] => (sp.where ?? []).map((x: string) => [x === 'web' ? (webKind(w, sp) === 'cf' ? 'websites · cloudflare' : 'websites · edge') : 'ports', x] as [string, string])
  .concat(layers(sp).map((l) => [l, l === 'L2' ? 'l2' : 'osi'] as [string, string]));

/** Where a rule runs, in words: [where, how, bad?]. */
export function runAt(w: Waf | null, sp: Spec): [string, string, boolean?][] {
  const out: [string, string, boolean?][] = [], wh = sp.where ?? [], k = webKind(w, sp), en = w?.nodes?.length ? ` (${w.nodes.join(', ')})` : '';
  if (wh.includes('web')) out.push(k === 'appsec' ? ['Edge nodes', `CrowdSec AppSec checks each HTTP request after Cloudflare${en}; a match gets a 403`]
    : k === 'rate' ? ['Edge nodes', `CrowdSec counts the access log per ${RLK[sp.rate.key] ?? sp.rate.key}${en}; over the limit = a ban on the edge nodes (log mode: an alert only)`]
    : k === 'list' ? ['Edge nodes', `the feed becomes CrowdSec decisions on every edge node${en} (too big for a Cloudflare rule), for every site`]
    : ['Cloudflare', `custom rule, before the request reaches the tunnel${sp.mode === 'log' ? ' (log only: saved and simulated here; Cloudflare Free has no log action)' : ''}`]);
  if (wh.includes('ports')) {
    const e = WEARLY.some((x) => has(sp, x)), c = WCONN.some((x) => has(sp, x)) || (sp.src ?? []).some((x: string) => String(x).startsWith('list:') && listById(w, x.slice(5))?.kind === 'dynamic');
    if (e && c) out.push(['Port proxy', 'Packet checks (fragments, flags, MSS, TTL, size, bogons, L2) and connection checks (limits, payload, spoofing, state, backends) run at different points: make two rules.', true]);
    else if (e) out.push(['Port proxy · first packet', `at the network card (nftables netdev ingress, before connection tracking): cheapest place to drop floods${sp.action === 'reject' ? ". Reject can't answer this early: use block." : ''}`, sp.action === 'reject']);
    else out.push(['Port proxy · forwarded connections', `nftables forward hook with connection tracking, ${sp.state === 'est' ? 'established connections' : sp.state === 'any' || has(sp, 'payload') || (sp.limit && ['pkt', 'bytes'].includes(sp.limit.what)) ? 'every packet' : 'new connections'}; management and backend tunnels are never touched`]);
  }
  return out;
}

/** A rule in plain words. */
export function sentence(w: Waf | null, sp: Spec) {
  const wh = sp.where ?? [], ports = wh.includes('ports') && !wh.includes('web');
  const act = ({ block: ports ? 'Drop' : 'Block', challenge: 'Challenge', reject: 'Reject', allow: 'Always allow' } as Record<string, string>)[sp.action] ?? 'Block';
  const p: string[] = [], lim = sp.limit;
  if (sp.rate) {
    const r = { statuses: [], paths: [], methods: [], ...sp.rate };
    return `${sp.mode === 'log' ? 'Alert on' : `Ban (${RLD[r.ban] ?? r.ban})`} any ${RLK[r.key] ?? r.key} ${r.kind === 'resp' ? `getting over ${r.n} ${r.statuses.join('/')} answers` : `sending over ${r.n} requests`} in ${r.secs} s`
      + (r.methods.length ? ` (${r.methods.join(', ')})` : '') + (r.paths.length ? ` to ${r.paths.join(', ')}` : '') + (has(sp, 'hosts') ? ` on ${sp.hosts.map((x: string) => gname(w, x)).join(', ')}` : '');
  }
  if ((sp.match ?? []).length) p.push(`requests where ${sp.match.map(condTxt).join(' and ')}`);
  else if (has(sp, 'cf')) p.push(`requests where ${sp.cf.map((c: any) => `${CFL[c.f] ?? c.f} ${({ ...CFOP, ...(w?.kinds?.cf?.[c.f] === 'names' ? CFOPN : CFOPB) } as Record<string, string>)[c.op] ?? c.op}${c.v ? ` ${JSON.stringify(c.v)}` : ''}`).join(' and ')}`);
  else if (lim) p.push(({ conn: `new connections over ${lim.n}/${lim.per === 'second' ? 's' : 'min'}`, pkt: `packets over ${lim.n}/${lim.per === 'second' ? 's' : 'min'}`, bytes: `traffic over ${lim.n} kB/${lim.per === 'second' ? 's' : 'min'}`, concurrent: `more than ${lim.n} open connections` } as Record<string, string>)[lim.what]
    + ({ ip: ' per IP', net: ' per /24 (IPv6 /64)', all: ' in total' } as Record<string, string>)[lim.by] + (lim.burst && lim.what !== 'concurrent' ? ` (burst ${lim.burst})` : ''));
  else p.push(ports ? 'traffic' : wh.includes('ports') ? 'visitors and traffic' : 'visitors');
  if ((sp.src ?? []).length) p.push(`from ${srcTxt(w, sp.src)}`);
  if ((sp.src_not ?? []).length) p.push(`except ${srcTxt(w, sp.src_not)}`);
  const chk = [sp.tcp_bad && 'bad TCP flags', sp.nosyn && 'TCP without SYN', sp.mss && `TCP MSS ${sp.mss}`, sp.ttl && `TTL ${sp.ttl}`, sp.len && `size ${sp.len} B`,
    sp.frag && 'fragments', sp.bogon && 'bogon sources', sp.spoof && 'spoofed sources', has(sp, 'mac') && `MAC ${sp.mac.join(', ')}`, has(sp, 'vlan') && `VLAN ${sp.vlan.join(', ')}`,
    has(sp, 'payload') && `payload ${sp.payload.map((x: any) => `@${x.at} ${x.hex}`).join(', ')}`, sp.flags && (sp.flags.mask ?? []).length && `TCP flags ${sp.flags.mask.map((f: string) => (sp.flags.set.includes(f) ? '+' : '-') + f).join(' ')}`,
    has(sp, 'icmp') && `ICMP ${sp.icmp.join(', ')}`, sp.invalid && 'invalid packets', has(sp, 'dscp') && `DSCP ${sp.dscp.join(', ')}`, has(sp, 'osf') && `OS ${sp.osf.join('/')}`].filter(Boolean);
  if (chk.length) p.push(`with ${chk.join(', ')}`);
  if (sp.ports) p.push(`to ${sp.proto && sp.proto !== 'any' ? `${sp.proto.toUpperCase()} ` : ''}${sp.ports}`);
  else if (wh.includes('ports') && sp.proto && sp.proto !== 'any') p.push(`over ${sp.proto.toUpperCase()}`);
  if (has(sp, 'dst')) p.push(`for backends ${sp.dst.join(', ')}`);
  if (has(sp, 'hosts')) p.push(`on ${sp.hosts.join(', ')}`);
  if (has(sp, 'nodes')) p.push(`via ${sp.nodes.join(', ')}`);
  if (sp.hours || has(sp, 'days')) p.push([sp.hours, (sp.days ?? []).join('/')].filter(Boolean).join(' '));
  if (sp.ban) p.push(`and put the source on list '${(listById(w, sp.ban.list) ?? { name: `#${sp.ban.list}` }).name}' for ${secs(sp.ban.secs)}`);
  return `${act} ${p.join(' ').replace(/list:(\d+)/g, (_m, i) => `list '${(listById(w, i) ?? { name: `#${i}` }).name}'`)}`;
}

/** One rule's hits across layers (AppSec log/enforce names + port proxies). */
export function ruleHits(w: Waf | null, id: number) {
  const h = w?.hits ?? {}, xs = [`lw/waf-${id}`, `lw/waf-log-${id}`, `l4:${id}`].map((k) => h[k]).filter(Boolean);
  if (!xs.length) return null;
  return xs.reduce((a: any, x: any) => ({ hits: a.hits + (x.hits || 0), ips: a.ips + (x.ips || 0), last: (x.last || '') > a.last ? x.last : a.last, packets: a.packets + (x.packets || 0) }), { hits: 0, ips: 0, last: '', packets: 0 });
}
export const oldAgents = (w: Waf | null, id: number) => Object.entries(w?.agents ?? {}).filter(([, a]: [string, any]) => (a.skipped ?? []).includes(id)).map(([n]) => n);
export const leftTxt = (ts: number | null) => (!ts ? 'permanent' : ts * 1000 <= Date.now() ? 'expired' : `${ago(Date.now() / 1000 - (ts - Date.now() / 1000)).replace(' ago', '')} left`);
export const inTxt = (ts: number) => (ts * 1000 <= Date.now() ? 'expired' : `expires in ${ago(Date.now() / 1000 - (ts - Date.now() / 1000)).replace(' ago', '')}`);

// ---- builder state
const reEsc = (s: string) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), reUn = (s: string) => String(s).replace(/\\(.)/g, '$1');
export const wlist = (v: unknown) => String(v ?? '').split(/[\s,]+/).filter(Boolean);
export const uaTok = (ua: string) => { const t = String(ua).split(/[/\s;()]/).find((x) => x.length >= 3); return t && t.length < String(ua).length ? t.toLowerCase() : String(ua).toLowerCase().slice(0, 200); };

export type Picks = { pop: string; pv: string; exts: string[]; uas: string[]; methods: string[]; attack: string; miss: string[]; big: string; extra: Cond[] };
/** web request picks ⇄ conditions; anything the picks can't express stays as an extra condition */
export function parsePicks(match: Cond[]): Picks {
  const s: Picks = { pop: '', pv: '', exts: [], uas: [], methods: [], attack: '', miss: [], big: '', extra: [] };
  for (const c of match ?? []) {
    const v = String(c.value ?? ''); let m: RegExpExecArray | null = null;
    if (c.zone === 'URI' && !c.case && ['startsWith', 'equals', 'contains'].includes(c.op ?? '') && !s.pop) { s.pop = c.op!; s.pv = v; }
    else if (c.zone === 'URI' && !c.case && c.op === 'endsWith' && v.startsWith('.') && !s.exts.length) s.exts = [v];
    else if (c.zone === 'URI' && !c.case && c.op === 'regex' && (m = /^\\\.\((.+)\)\$$/.exec(v)) && !s.exts.length) s.exts = m[1].split('|').map((x) => `.${reUn(x)}`);
    else if (c.zone === 'HEADERS' && /^user-agent$/i.test(c.var ?? '') && !c.case && c.op === 'contains' && !s.uas.length) s.uas = [v];
    else if (c.zone === 'HEADERS' && /^user-agent$/i.test(c.var ?? '') && !c.case && c.op === 'regex' && (m = /^\(([^()]+)\)$/.exec(v)) && !s.uas.length) s.uas = m[1].split('|').map(reUn);
    else if (c.zone === 'METHOD' && c.op === 'equals' && !s.methods.length) s.methods = [v.toUpperCase()];
    else if (c.zone === 'METHOD' && c.op === 'regex' && (m = /^\^\(([A-Z|]+)\)\$$/.exec(v)) && !s.methods.length) s.methods = m[1].split('|');
    else if (c.zone === 'HEADERS' && c.op === 'eq' && c.measure === 'count' && +c.value === 0 && WMISS[String(c.var ?? '').toLowerCase()] && !s.miss.includes(String(c.var).toLowerCase())) s.miss.push(String(c.var).toLowerCase());
    else if (!s.big && Object.entries(WBIG).some(([k, b]) => b[1].zone === c.zone && b[1].op === c.op && (b[1].measure ?? '') === (c.measure ?? '') && +b[1].value === +c.value && !c.var && (s.big = k))) { /* matched a size check */ }
    else if (c.zone === 'ARGS' && !c.var && c.op === 'libinjectionSQL' && !s.attack) s.attack = 'sqli';
    else if (c.zone === 'ARGS' && !c.var && c.op === 'libinjectionXSS' && !s.attack) s.attack = 'xss';
    else s.extra.push(c);
  }
  return s;
}
export function compilePicks(s: Picks): Cond[] {
  const m: Cond[] = [];
  if (s.pop && s.pv) m.push({ zone: 'URI', op: s.pop, value: s.pv.toLowerCase() });
  if (s.exts.length === 1) m.push({ zone: 'URI', op: 'endsWith', value: s.exts[0] });
  else if (s.exts.length) m.push({ zone: 'URI', op: 'regex', value: `\\.(${s.exts.map((e) => reEsc(e.slice(1))).join('|')})$` });
  if (s.uas.length === 1) m.push({ zone: 'HEADERS', var: 'User-Agent', op: 'contains', value: s.uas[0] });
  else if (s.uas.length) m.push({ zone: 'HEADERS', var: 'User-Agent', op: 'regex', value: `(${s.uas.map(reEsc).join('|')})` });
  if (s.methods.length === 1) m.push({ zone: 'METHOD', op: 'equals', value: s.methods[0] });
  else if (s.methods.length) m.push({ zone: 'METHOD', op: 'regex', value: `^(${s.methods.join('|')})$` });
  if (s.attack) m.push({ zone: 'ARGS', op: s.attack === 'sqli' ? 'libinjectionSQL' : 'libinjectionXSS' });
  s.miss.forEach((h) => m.push({ zone: 'HEADERS', var: WMISS[h][0], op: 'eq', measure: 'count', value: 0 }));
  if (s.big && WBIG[s.big]) m.push({ ...WBIG[s.big][1] });
  return m.concat(s.extra);
}
export const portGroups = (w: Waf | null) => lists(w).filter((l) => l.kind === 'ports').map((l) => ({ name: l.name as string, ports: `list:${l.id}`, title: String(l.entries) }));
export function splitPorts(w: Waf | null, ports: string) {
  const left = String(ports || '').split(/\s*,\s*/).filter(Boolean), g: string[] = [];
  for (const x of portGroups(w)) { const parts = x.ports.split(/\s*,\s*/); if (parts.every((p) => left.includes(p))) { g.push(x.ports); parts.forEach((p) => left.splice(left.indexOf(p), 1)); } }
  return { groups: g, ports: left.join(', ') };
}
export const portsOf = (s: Rule) => s.groups.concat(wlist(s.ports)).join(', ');

/** The click a builder was opened from (a hit, an IP, a country…). */
export type Ctx = Partial<Record<'ip' | 'cn' | 'as' | 'target' | 'method' | 'path' | 'ua' | 'ref' | 'what' | 'rule' | 'node' | 'proto' | 'dport', string>>;
export function ctxWhere(w: Waf | null, c: Ctx) {
  const ports = /^(tcp|udp)$/i.test(c.proto ?? '') || !!c.dport || (w?.l4nodes ?? []).includes(c.node);
  const web = !ports && !!(c.method || c.path || c.ua || c.ref || c.target);
  return ports ? ['ports'] : web ? ['web'] : ['web', 'ports'];
}
const LIM0 = { on: false, what: 'conn', n: 60, per: 'minute', burst: 30, by: 'ip' };
export const RATE0 = { on: false, kind: 'rate', key: 'ip', n: 600, secs: 60, ban: '1h', statuses: '404', paths: '', methods: '' };
export type Rule = ReturnType<typeof blankRule>;
export function blankRule(w: Waf | null, c: Ctx = {}) {
  const host = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(c.target ?? '') && !c.dport ? c.target!.toLowerCase() : '';
  const ip = c.ip && /^[0-9a-f:.]+$/i.test(c.ip) ? c.ip : '', cn = c.cn && /^[A-Z]{2}$/i.test(c.cn) ? `cn:${c.cn.toUpperCase()}` : '', as = parseInt(c.as ?? '') > 0 ? `as:${parseInt(c.as!)}` : '';
  const dport = parseInt(c.dport ?? '') > 0 ? String(parseInt(c.dport!)) : '';
  const where = ctxWhere(w, c), goal = c.method || c.path || c.ua ? 'web' : dport ? 'flood' : ip || cn || as ? 'src' : '';
  return { simple: true, goal, name: '', mode: 'log', action: 'block', where, gk: as && !cn ? 'as' : ip && !cn && !as ? 'ip' : 'cn', src: [cn, as].filter(Boolean) as string[],
    srcNot: '', hosts: host ? [host] : [] as string[], match: [] as Cond[], ...parsePicks([]),
    proto: /^(tcp|udp)$/i.test(c.proto ?? '') ? c.proto!.toLowerCase() : 'any', groups: dport ? [] : portGroups(w).map((x) => x.ports), ports: dport, sports: '', dst: '', state: '', family: 'any',
    nodes: [] as string[], tcp_bad: false, nosyn: false, mss: '', ttl: '', len: '', frag: false, bogon: false, spoof: false, mac: '', vlan: '', payload: [] as { at: number; hex: string }[],
    lim: { ...LIM0 } as Record<string, any>, preset: 'normal', conc: false, concN: 10, hard: ['flags', 'frag', 'bogon', 'conc'],
    fmask: [] as string[], fset: [] as string[], icmp: [] as string[], invalid: false, hours: '', days: [] as string[], dscp: '', osf: [] as string[], banL: '', banS: 3600,
    cf: [] as { f: string; op: string; v?: string }[], exp: '', expires: null as number | null,
    rate: { ...RATE0 } as Record<string, any>, synN: 20, synAll: 2000 };
}
export type Ban = { value: string; dur: string; note: string };
export type Excl = { host: string; paths: string; bearer: boolean; cookie: string };
export type BState = { rule: Rule; ban: Ban; excl: Excl };
export function blank(w: Waf | null, c: Ctx = {}): BState {
  const host = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(c.target ?? '') ? c.target!.toLowerCase() : '', ip = c.ip && /^[0-9a-f:.]+$/i.test(c.ip) ? c.ip : '';
  return { rule: blankRule(w, c), ban: { value: ip, dur: '24h', note: '' },
    excl: { host, paths: c.path && c.path.startsWith('/') ? c.path.replace(/[^/]*$/, '') || '/' : '/', bearer: false, cookie: '' } };
}
/** A stored rule (or an old rule's suggestion) → the builder, in Advanced. */
export function fromSpec(w: Waf | null, p: { name?: string; mode?: string; spec?: Spec }): Rule {
  const sp = p.spec ?? {}, s = blankRule(w), lim = sp.limit;
  Object.assign(s, { simple: false, goal: '', name: p.name ?? '', mode: p.mode ?? 'log', action: sp.action ?? 'block', where: [...(sp.where ?? ['web'])],
    src: [...(sp.src ?? [])], srcNot: (sp.src_not ?? []).join(', '), hosts: [...(sp.hosts ?? [])], match: (sp.match ?? []).map((c: Cond) => ({ ...c })),
    proto: sp.proto ?? 'any', ...splitPorts(w, sp.ports ?? ''), sports: sp.sports ?? '', dst: (sp.dst ?? []).join(', '), state: sp.state ?? '', family: sp.family ?? 'any',
    nodes: [...(sp.nodes ?? [])], tcp_bad: !!sp.tcp_bad, nosyn: !!sp.nosyn, mss: sp.mss ?? '', ttl: sp.ttl ?? '', len: sp.len ?? '', frag: !!sp.frag, bogon: !!sp.bogon,
    spoof: !!sp.spoof, mac: (sp.mac ?? []).join(', '), vlan: (sp.vlan ?? []).join(', '), payload: (sp.payload ?? []).map((x: any) => ({ ...x })),
    lim: lim ? { on: true, burst: 0, ...lim } : { ...LIM0 },
    fmask: [...(sp.flags?.mask ?? [])], fset: [...(sp.flags?.set ?? [])], icmp: [...(sp.icmp ?? [])], invalid: !!sp.invalid, hours: sp.hours ?? '',
    days: [...(sp.days ?? [])], dscp: (sp.dscp ?? []).join(', '), osf: [...(sp.osf ?? [])], banL: sp.ban ? String(sp.ban.list) : '', banS: sp.ban ? sp.ban.secs : 3600,
    cf: (sp.cf ?? []).map((c: any) => ({ ...c })), exp: sp.expires ? 'keep' : '', expires: sp.expires ?? null,
    rate: sp.rate ? { on: true, ...sp.rate, statuses: (sp.rate.statuses ?? []).join(', '), paths: (sp.rate.paths ?? []).join(', '), methods: (sp.rate.methods ?? []).join(', ') } : { ...RATE0 } });
  return s;
}
const expOf = (s: Rule) => (s.exp === 'keep' ? s.expires : s.exp ? Math.round(Date.now() / 1000 + +s.exp * 3600) : null);
const rateOf = (r: Record<string, any>) => ({ kind: r.kind, key: r.key, n: +r.n, secs: +r.secs, ban: r.ban, statuses: wlist(r.statuses).map(Number), paths: wlist(r.paths), methods: wlist(r.methods).map((m) => m.toUpperCase()) });
/** Advanced → one rule; fields that don't belong where it acts are left out. */
export function specAdv(s: Rule): Spec {
  const w = s.where, ports = w.includes('ports'), web = w.includes('web'), both = ports && web, rate = web && !both && s.rate.on;
  const sp: Spec = { where: w, action: rate ? 'block' : s.action, src: rate ? [] : s.src, src_not: rate ? [] : wlist(s.srcNot), hosts: web ? s.hosts : [], expires: expOf(s),
    match: web && !both && !rate ? s.match.filter((c) => c.zone && (String(c.op).startsWith('libinjection') || (c.value !== '' && c.value != null))) : [],
    cf: web && !both && !rate ? s.cf.filter((c) => c.f && (c.v || ['is', 'isnot'].includes(c.op))) : [], rate: rate ? rateOf(s.rate) : null };
  if (ports) Object.assign(sp, { proto: s.proto, ports: portsOf(s), nodes: s.nodes });
  if (ports && !both) Object.assign(sp, { sports: s.sports, dst: wlist(s.dst), state: s.state, family: s.family, tcp_bad: s.tcp_bad, nosyn: s.nosyn, mss: s.mss, ttl: s.ttl,
    len: s.len, frag: s.frag, bogon: s.bogon, spoof: s.spoof, mac: wlist(s.mac), vlan: wlist(s.vlan), payload: s.payload.filter((x) => x.hex),
    limit: s.lim.on ? { what: s.lim.what, n: +s.lim.n, per: s.lim.per, burst: +s.lim.burst || 0, by: s.lim.by } : null,
    flags: s.fmask.length || s.fset.length ? { mask: s.fmask, set: s.fset } : null, icmp: s.icmp, invalid: s.invalid, hours: s.hours.trim(), days: s.days,
    dscp: wlist(s.dscp), osf: s.osf, ban: s.banL ? { list: +s.banL, secs: +s.banS || 3600 } : null });
  return sp;
}
export type Made = { name: string; mode: string; spec: Spec };
/** Simple → one or more rules; harden makes one rule per check (they run at different points and count apart). */
export function specSimple(s: Rule): Made[] {
  const ports = portsOf(s), g = s.goal, R: { name?: string; spec: Spec }[] = [];
  if (g === 'src') R.push({ spec: { where: s.where, action: s.action, src: s.src, src_not: wlist(s.srcNot), ports: s.where.includes('ports') ? ports : '', proto: 'any' } });
  else if (g === 'web') R.push({ spec: { where: ['web'], action: 'block', hosts: s.hosts, match: compilePicks(s) } });
  else if (g === 'rate') R.push({ name: s.rate.kind === 'resp' ? `Ban on ${wlist(s.rate.statuses).join('/')} bursts` : `Rate limit ${s.rate.n}/${s.rate.secs}s`,
    spec: { where: ['web'], action: 'block', hosts: s.hosts, rate: rateOf(s.rate) } });
  else if (g === 'syn') {
    R.push({ name: `SYN guard: ${s.synN}/s per IP ${ports || 'every port'}`, spec: { where: ['ports'], action: 'block', proto: 'tcp', ports, state: 'new', limit: { what: 'conn', n: +s.synN, per: 'second', burst: +s.synN * 2, by: 'ip' } } });
    if (+s.synAll) R.push({ name: `SYN guard: ${s.synAll}/s in total ${ports || 'every port'}`, spec: { where: ['ports'], action: 'block', proto: 'tcp', ports, state: 'new', limit: { what: 'conn', n: +s.synAll, per: 'second', burst: +s.synAll * 2, by: 'all' } } });
  } else if (g === 'flood') {
    const r = s.preset === 'custom' ? [+s.lim.n, +s.lim.burst || 0] : WRATE[s.preset];
    R.push({ name: `Connection flood limit ${ports}`, spec: { where: ['ports'], action: 'block', proto: s.proto, ports, state: 'new', limit: { what: 'conn', n: r[0], per: 'minute', burst: r[1], by: 'ip' } } });
    if (s.conc) R.push({ name: `Max ${s.concN} open connections per IP ${ports}`, spec: { where: ['ports'], action: s.proto === 'tcp' ? 'reject' : 'block', proto: s.proto === 'udp' ? 'udp' : 'tcp', ports, limit: { what: 'concurrent', n: +s.concN, per: 'minute', burst: 0, by: 'ip' } } });
  } else if (g === 'harden') {
    const P = (name: string, x: Spec) => R.push({ name: `${name} ${ports}`, spec: { where: ['ports'], action: 'block', ports, proto: 'any', ...x } });
    if (s.hard.includes('flags')) { P('Malformed TCP', { proto: 'tcp', tcp_bad: true }); P('Tiny TCP MSS', { proto: 'tcp', mss: '0-535' }); }
    if (s.hard.includes('frag')) P('Fragments', { frag: true });
    if (s.hard.includes('bogon')) P('Bogon sources', { bogon: true });
    if (s.hard.includes('invalid')) P('Invalid packets', { invalid: true });
    if (s.hard.includes('spoof')) P('Spoofed sources', { spoof: true });
    if (s.hard.includes('nosyn')) P('TCP without SYN', { proto: 'tcp', nosyn: true });
    if (s.hard.includes('conc')) P(`Max ${s.concN} open connections per IP`, { proto: 'tcp', action: 'reject', limit: { what: 'concurrent', n: +s.concN, per: 'minute', burst: 0, by: 'ip' } });
  }
  const ex = expOf(s);
  return R.map((r) => ({ name: R.length === 1 && s.name ? s.name : r.name || s.name || '', mode: s.mode, spec: { ...r.spec, expires: ex } }));
}
export const rulesOf = (s: Rule): Made[] => (s.simple ? specSimple(s) : [{ name: s.name, mode: s.mode, spec: specAdv(s) }]);
/** Advanced fields Simple can't show (Simple stays off for such a rule, so nothing is dropped silently). */
export function advOnly(s: Rule) {
  const x: string[] = [];
  if (s.where.includes('ports') && s.where.includes('web') && portsOf(s)) x.push('ports on a websites + ports rule');
  if (s.sports || s.dst || s.state || s.family !== 'any' || s.ttl || s.len || s.mac || s.vlan || s.payload.length || s.nodes.length) x.push('advanced port fields');
  if (s.lim.on && !(s.lim.what === 'conn' && s.lim.per === 'minute' && s.lim.by === 'ip')) x.push('this kind of limit');
  if (s.match.length && s.src.length) x.push('request checks and sources together');
  if (s.lim.on && (s.src.length || s.tcp_bad || s.frag || s.bogon)) x.push('a limit combined with other checks');
  if ([s.tcp_bad, s.mss, s.frag, s.bogon, s.spoof, s.nosyn].filter(Boolean).length > 1) x.push('several packet checks in one rule');
  if (s.action === 'reject' || (s.action === 'allow' && !s.src.length)) x.push('this action');
  if (s.fmask.length || s.fset.length || s.icmp.length || s.hours || s.days.length || s.dscp || s.osf.length || s.banL) x.push('next-gen port checks');
  if (s.invalid && [s.tcp_bad, s.frag, s.bogon, s.spoof, s.nosyn].some(Boolean)) x.push('several packet checks in one rule');
  if (s.cf.length) x.push('Cloudflare fields');
  if (s.rate.on && (s.rate.methods || (s.rate.kind === 'rate' && s.rate.statuses && s.rate.statuses !== '404'))) x.push('rate limit details');
  return [...new Set(x)];
}
/** Advanced → Simple: the goal that shows the rule as it is. */
export function toSimple(s: Rule) {
  if (s.rate.on) s.goal = 'rate';
  else if (s.match.length) { Object.assign(s, parsePicks(s.match)); s.goal = 'web'; }
  else if (s.lim.on) { s.goal = 'flood'; s.preset = Object.keys(WRATE).find((k) => WRATE[k][0] === +s.lim.n && WRATE[k][1] === +s.lim.burst) ?? 'custom'; }
  else if (s.src.length) s.goal = 'src';
  else if (s.tcp_bad || s.mss || s.frag || s.bogon || s.spoof || s.nosyn || s.invalid) {
    s.goal = 'harden';
    s.hard = [s.tcp_bad || s.mss ? 'flags' : '', s.frag ? 'frag' : '', s.bogon ? 'bogon' : '', s.spoof ? 'spoof' : '', s.nosyn ? 'nosyn' : '', s.invalid ? 'invalid' : ''].filter(Boolean);
  }
  s.simple = true;
}
/** Simple → Advanced (the first rule the goal makes; harden's several rules can't be one). */
export function toAdv(w: Waf | null, s: Rule) {
  const r = specSimple(s)[0];
  if (!r) { s.simple = false; return; }
  const f = fromSpec(w, r); f.name = s.name; f.mode = s.mode; Object.assign(s, f, { simple: false });
}
export const netOf = (ip: string) => (ip.includes(':') ? `${ip.split(':').slice(0, 4).join(':')}::/64` : `${ip.split('.').slice(0, 3).join('.')}.0/24`);

export type Preset = { t: string; sub: string; kind: 'rule' | 'ban' | 'excl'; spec: Record<string, any>; lay?: string; na?: string };
/** Suggestions from whatever was clicked; each one opens the builder filled in. */
export function presets(w: Waf | null, c: Ctx): Preset[] {
  const P: Preset[] = [], host = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(c.target ?? '') ? c.target!.toLowerCase() : '', where = w ? ctxWhere(w, c) : ['web'];
  const rule = (t: string, sub: string, r: Record<string, any>) => P.push({ t, sub, kind: 'rule', spec: r });
  const okIp = !!c.ip && /^[0-9a-f:.]+$/i.test(c.ip);
  if (okIp) {
    P.push({ t: `Ban ${c.ip}`, sub: 'Edge nodes + Cloudflare + port proxies', lay: 'everywhere', kind: 'ban', spec: { value: c.ip, dur: '24h' } });
    const net = netOf(c.ip!);
    P.push({ t: `Ban the range ${net}`, sub: 'Everything in that block', lay: 'everywhere', kind: 'ban', spec: { value: net, dur: '24h' } });
  }
  const web = (t: string, sub: string, match: Cond[], name: string) => rule(t, sub, { goal: 'web', where: ['web'], hosts: host && !c.dport ? [host] : [], name, ...parsePicks(match) });
  if (c.path && c.path.startsWith('/')) {
    web(`Block ${c.path}${host ? ` on ${host}` : ''}`, 'Exact path; upper-case and %-encoded variants are caught too', [{ zone: 'URI', op: 'equals', value: c.path }], `block ${c.path}`.slice(0, 120));
    const dir = c.path.replace(/[^/]*$/, '');
    if (dir.length > 1) web(`Block everything under ${dir}`, host ? `On ${host}` : 'Every site', [{ zone: 'URI', op: 'startsWith', value: dir }], `block ${dir}*`.slice(0, 120));
    const ext = (/\.(php\d?|asp|aspx|jsp|cgi|env|git|bak|sql|ini|log|zip|tar|gz)$/i.exec(c.path) ?? [])[0];
    if (ext) web(`Block every *${ext.toLowerCase()} request`, host ? `On ${host}` : 'Every site', [{ zone: 'URI', op: 'endsWith', value: ext.toLowerCase() }], `block *${ext.toLowerCase()}`);
  }
  if (c.ua && c.ua !== '-') web(`Block user agent “${uaTok(c.ua)}”`, String(c.ua).slice(0, 140), [{ zone: 'HEADERS', var: 'User-Agent', op: 'contains', value: uaTok(c.ua) }], `user agent ${uaTok(c.ua)}`.slice(0, 120));
  if (c.method && !/^(GET|HEAD|POST)$/i.test(c.method)) web(`Block ${c.method.toUpperCase()} requests`, host ? `On ${host}` : 'Every site', [{ zone: 'METHOD', op: 'equals', value: c.method.toUpperCase() }], `no ${c.method.toUpperCase()}`);
  if (c.ref) { const rh = (/^https?:\/\/([^/]+)/i.exec(c.ref) ?? [])[1]; if (rh) web(`Block referrer ${rh}`, 'Requests linked from that site', [{ zone: 'HEADERS', var: 'Referer', op: 'contains', value: rh.toLowerCase() }], `referrer ${rh}`); }
  const dport = parseInt(c.dport ?? '') > 0 ? String(parseInt(c.dport!)) : '', px = /^(tcp|udp)$/i.test(c.proto ?? '') ? c.proto!.toLowerCase() : 'any';
  const src = (id: string, lbl: string) => {
    if (where.includes('web')) rule(`Challenge ${lbl} on websites`, "Cloudflare managed challenge (humans pass, bots mostly don't)", { goal: 'src', where: ['web'], action: 'challenge', src: [id] });
    rule(`Block ${lbl}${dport ? ` on ${px === 'any' ? '' : `${px.toUpperCase()} `}${dport}` : where.length > 1 ? ' everywhere' : where[0] === 'ports' ? ' on port traffic' : ' on websites'}`,
      where.length > 1 ? 'Websites (Cloudflare) and port proxies' : where[0] === 'ports' ? 'Port proxies (nftables), raw TCP/UDP' : 'Websites (Cloudflare)',
      { goal: 'src', where: [...where], action: 'block', src: [id], ...(dport ? { ports: dport, groups: [], proto: px } : {}) });
  };
  if (c.cn && /^[A-Z]{2}$/i.test(c.cn)) src(`cn:${c.cn.toUpperCase()}`, cname(c.cn.toUpperCase()));
  if (parseInt(c.as ?? '') > 0) src(`as:${parseInt(c.as!)}`, `network AS${parseInt(c.as!)}`);
  if (okIp && where.includes('ports') && dport) rule(`Drop ${c.ip} on ${dport} only`, 'Port proxies; everything else stays reachable', { goal: 'src', where: ['ports'], action: 'block', src: [c.ip], gk: 'ip', ports: dport, groups: [], proto: px });
  if (dport) {
    rule(`Limit connection floods on ${px === 'any' ? '' : `${px.toUpperCase()} `}${dport}`, 'New connections per minute per IP (port proxies)', { goal: 'flood', where: ['ports'], ports: dport, groups: [], proto: px });
    rule(`Harden port ${dport}`, 'Malformed TCP, fragments, bogon sources, connection hogs', { goal: 'harden', where: ['ports'], ports: dport, groups: [], proto: px });
  }
  if (host && c.path && /anomaly|crs|owasp|native_rule|9[0-9]{5}/i.test(`${c.what ?? ''} ${c.rule ?? ''}`))
    P.push({ t: `False positive? Exclude CRS on ${host}${c.path.replace(/[^/]*$/, '')}`, sub: 'Turns the OWASP CRS off for that path prefix (vpatch rules stay on)', lay: 'edge', kind: 'excl', spec: { host, paths: c.path.replace(/[^/]*$/, '') || '/' } });
  for (const p of P) {
    if (p.kind !== 'rule') { p.na = tabNa(w, p.kind); continue; }
    const r = p.spec, sp = { where: r.where, match: r.goal === 'web' ? [1] : [] };
    const ok = (r.where as string[]).filter((x) => !layerNa(w, x, sp));
    if (!ok.length) p.na = layerNa(w, r.where[0], sp);
    else if (ok.length < r.where.length) { r.where = ok; p.sub = `${ok[0] === 'ports' ? 'Port proxies' : 'Websites'} (the other layer isn't set up)`; p.t = p.t.replace(' everywhere', ok[0] === 'ports' ? ' on port traffic' : ' on websites'); }
    p.lay = (r.where as string[]).map((x) => (x === 'web' ? (r.goal === 'web' ? 'edge' : 'cloudflare') : 'ports')).join(' + ');
  }
  return P;
}
