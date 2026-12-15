// VictoriaLogs through the board's /select proxy, plus the LogsQL helpers of the Logs tab.
// Every query goes out as one base64url blob (lw=…): pipes, quotes and words like sudo in a query would otherwise look
// like command injection to a WAF in front of the board.

export type LogLine = Record<string, string> & { _time: string; _msg?: string };

export function b64url(text: string) {
  const u = new TextEncoder().encode(text);
  let b = '';
  for (let i = 0; i < u.length; i += 8192) b += String.fromCharCode(...u.subarray(i, i + 8192));
  return btoa(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function vl(path: string, params: Record<string, string | number>, signal?: AbortSignal) {
  const r = await fetch(`/select/logsql/${path}`, {
    method: 'POST', credentials: 'same-origin', signal,
    headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `lw=${b64url(JSON.stringify(params))}`,
  });
  if (r.status === 401) { location.href = `/login?next=${encodeURIComponent(location.pathname + location.search)}`; throw new Error('Signed out'); }
  const t = await r.text();
  if (!r.ok) throw new Error(t.slice(0, 300) || `${r.status} ${r.statusText}`);
  return t;
}

const lines = (t: string) => t.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);

export const vlQuery = async (query: string, start: number | string, end: number | string, signal?: AbortSignal): Promise<LogLine[]> =>
  lines(await vl('query', { query, start, end }, signal));

export type Hits = { hits?: { fields?: Record<string, string>; timestamps: string[]; values: number[] }[] };
export const vlHits = async (query: string, start: number, end: number, step: number, field: string, signal?: AbortSignal): Promise<Hits> =>
  JSON.parse(await vl('hits', { query, start, end, step: `${step}s`, field }, signal));

const cache: Record<string, { at: number; v: [string, number][] }> = {};
/** Top values of one field over the last `secs` (max 24 h), cached a minute. */
export async function vlTop(field: string, secs: number): Promise<[string, number][]> {
  const w = Math.min(secs, 86400), k = `${field}|${w}`, c = cache[k];
  if (c && Date.now() - c.at < 60000) return c.v;
  const end = Math.floor(Date.now() / 1000);
  const v = (await vlQuery(`* | top 15 by (${field})`, end - w, end)).filter((r) => r[field]).map((r) => [String(r[field]), +r.hits] as [string, number]);
  cache[k] = { at: Date.now(), v };
  return v;
}
/** Field names seen in the last hour, cached five minutes. */
export async function vlFields(): Promise<[string, number][]> {
  const c = cache._fields;
  if (c && Date.now() - c.at < 300000) return c.v;
  const end = Math.floor(Date.now() / 1000);
  const r = JSON.parse(await vl('field_names', { query: '*', start: end - 3600, end })) as { values: { value: string; hits: number }[] };
  const v = r.values.filter((x) => !['_stream_id', '_time'].includes(x.value)).map((x) => [x.value, x.hits] as [string, number]);
  cache._fields = { at: Date.now(), v };
  return v;
}

/** AND a filter onto a LogsQL query: it goes before the first pipe, and a top-level OR gets wrapped so it binds right. */
export function lqAnd(base: string, term: string) {
  base = (base || '').trim();
  let depth = 0, q: string | false = false, cut = base.length, or = false;
  for (let i = 0; i < base.length; i++) {
    const c = base[i];
    if (q) { if (c === '\\') i++; else if (c === q) q = false; continue; }
    if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (!depth && c === '|') { cut = i; break; }
    else if (!depth && /\s/.test(c) && /^or\s/i.test(base.slice(i + 1, i + 4))) or = true;
  }
  let f = base.slice(0, cut).trim();
  const rest = base.slice(cut).trim();
  if (!f || f === '*') f = term.startsWith('-') ? `* ${term}` : term;
  else f = `${or ? `(${f})` : f} ${term}`;
  return rest ? `${f} ${rest}` : f;
}
export const lqTerm = (field: string, val: string) => `${field ? `${field}:` : ''}${JSON.stringify(String(val))}`;

// source: / destination: are board keys (the Source / Destination columns), expanded to the real fields of every line type
export const LVK: Record<string, string[]> = { source: ['src', 'src_ip', 'client', 'src_name'], destination: ['dst_ip', 'dst_name', 'target', 'hostname'] };
export const LVD: Record<string, string> = { source: 'Source column · src, src_ip, client, “from <ip>”', destination: 'Destination column · dst_ip, target, hostname' };
export function lexpand(q: string) {
  return q.replace(/(^|[\s(])([-!]?)(source|destination|dest):("(?:[^"\\]|\\.)*"|\S+)/gi, (_, pre, neg, k: string, v: string) => {
    const key = k.toLowerCase() === 'dest' ? 'destination' : k.toLowerCase();
    const ex = key === 'source' ? ` or "from ${v.replace(/^"|"$/g, '')}"` : ''; // sshd & co: "… from 1.2.3.4" is the Source column too
    return `${pre}${neg}(${LVK[key].map((f) => `${f}:${v}`).join(' or ')}${ex})`;
  });
}

/** Words, phrases and field values a search asks for (not the excluded ones), longest first: marked in the result rows. */
export function lqTerms(q: string) {
  const out: string[] = [];
  for (const t of q.match(/[-!]?(?:[\w.]+:)?(?:~?"(?:[^"\\]|\\.)*"|\S+)/g) ?? []) {
    if (/^[-!]/.test(t) || /^(and|or|not)$/i.test(t) || /^_time:/.test(t)) continue;
    const v = t.replace(/^[\w.]+:/, '').replace(/^[(]+|[)]+$/g, '').replace(/^i\((.*)\)$/, '$1').replace(/^~/, '').replace(/^"|"$/g, '').replace(/\*$/, '');
    if (t.includes(':~') || v.length < 2 || v === '*') continue;
    out.push(v.toLowerCase());
  }
  return [...new Set(out)].sort((a, b) => b.length - a.length);
}

export const isNet = (x: Record<string, unknown>) => /^(traffic|unifi_flow|netflow)$/.test(String(x.type ?? ''));
export const NETQ = 'type:(traffic or unifi_flow or netflow)';
const MAC = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
export const lnm = (n?: string) => (n && !MAC.test(n) ? n : 'unknown host');
export const hostOf = (x: LogLine) => x.hostname || x.host || x.node || '';
export const hostField = (x: LogLine) => (x.hostname ? 'hostname' : x.host ? 'host' : x.node ? 'node' : 'hostname');
export const lineKey = (x: LogLine) => `${x._time}\u0000${hostOf(x)}\u0000${x.app_name || x.type || ''}\u0000${x._msg ?? ''}`;

/** Older UniFi flow lines carry bare IPs: show "name (ip:port)" like new ones. */
export function lmsg(x: LogLine) {
  if (x.type !== 'unifi_flow' || !x.src_ip || /\) → /.test(x._msg || '')) return x._msg || '';
  return `${x.action || ''} ${x.proto || ''} ${lnm(x.src_name)} (${x.src_ip}:${x.src_port || ''}) → ${lnm(x.dst_name)} (${x.dst_ip}:${x.dst_port || ''}) ${x.ips_signature || x.policy || ''}`;
}

// ---- IP state and host kinds ----
export type Kind = 'lan' | 'nb' | 'pub' | 'flag' | 'ban' | 'linux' | 'win' | 'unifi' | 'cisco' | 'pve' | 'cloud' | 'site' | 'host';
export const KIND_LABEL: Record<Kind, string> = {
  lan: 'local network', nb: 'overlay network (CGNAT range)', pub: 'public internet', flag: 'repeat offender', ban: 'banned on the edge',
  linux: 'Linux', win: 'Windows', unifi: 'UniFi', cisco: 'Cisco', pve: 'Proxmox', cloud: 'Cloudflare tunnel', site: 'website / service', host: 'host',
};
export function ipKind(ip: string, banned?: Set<string>): Kind {
  ip = String(ip || '');
  if (!ip) return 'pub';
  if (banned?.has(ip)) return 'ban';
  if (/^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|f[cd][0-9a-f]{2}:|::1$)/i.test(ip)) return 'lan';
  const m = /^100\.(\d+)\./.exec(ip);
  if (m && +m[1] >= 64 && +m[1] < 128) return 'nb';
  return 'pub';
}
export function hostKind(h: string, x?: LogLine, banned?: Set<string>): Kind {
  const s = String(h || ''), t = x?.type || '';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return ipKind(s, banned);
  if (/^unifi/.test(t) || /unifi|ucg|^u[67]-|^usw|^uap/i.test(s)) return 'unifi';
  if (/cisco|^sw[-\d]|switch/i.test(s)) return 'cisco';
  if (/proxmox|^pve/i.test(s)) return 'pve';
  if (/tunnel|cloudflare/i.test(s)) return 'cloud';
  if (t === 'winevt' || /^(srv|pc|dc|ws|win)-/i.test(s)) return 'win';
  if (/\.[a-z]{2,}$/i.test(s)) return 'site';
  if (/^[a-z0-9][a-z0-9_-]*$/.test(s)) return 'linux';
  return 'host';
}
const hue = (s: string) => { let h = 7; for (const c of String(s)) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h % 360; };
export const ncol = (s: string) => `hsl(${hue(s)} 62% var(--name-l, 74%))`;

// ---- Source / Destination per line type ----
export type End = { f: string; v: string; n?: string; ip?: string; port?: string; sub?: string } | null;
export function lends(x: LogLine): [End, End] {
  const h = hostOf(x), self: End = h ? { f: hostField(x), v: h, n: h } : null;
  if (x.type === 'unifi_flow') return [{ f: 'src_ip', v: x.src_ip, n: x.src_name, ip: x.src_ip, port: x.src_port }, { f: 'dst_ip', v: x.dst_ip, n: x.dst_name, ip: x.dst_ip, port: x.dst_port }];
  if (x.type === 'traffic') return [{ f: 'src', v: x.src, ip: x.src }, x.target ? { f: 'target', v: x.target, n: x.target, sub: x.node } : self];
  if (x.type === 'dns') return [{ f: 'client', v: x.client, ip: x.client }, self];
  const m = /\bfrom (\d{1,3}(?:\.\d{1,3}){3})\b/.exec(x._msg || ''); // sshd & co: "… from 1.2.3.4" → the source; the logging host is the destination
  return m ? [{ f: '', v: m[1], ip: m[1] }, self] : [self, null];
}

// ---- severity bar + the reason shown when hovering it ----
const HTTPW: Record<string, string> = {
  400: 'bad request', 401: 'not signed in', 403: 'forbidden', 404: 'not found', 405: 'method not allowed', 408: 'client timed out', 413: 'request too large', 429: 'rate-limited',
  500: 'server error', 502: 'bad gateway (upstream down?)', 503: 'service unavailable', 504: 'upstream timed out',
};
function cause(x: LogLine, m: string) {
  const g = (k: string) => { const r = m.match(new RegExp(`\\b${k}=(\\S+)`)); return r ? r[1] : ''; };
  if (/\[UFW (BLOCK|AUDIT|LIMIT)/.test(m) || /\bIN=\S* OUT=/.test(m)) {
    const pr = g('PROTO'), dp = g('DPT');
    return `firewall dropped ${pr || 'a packet'} ${g('SRC')} → ${g('DST')}${dp ? `:${dp}` : ''}`.replace(/\s+/g, ' ');
  }
  const st = String(x.status ?? '');
  if (/^[45]\d\d$/.test(st)) return HTTPW[st] || (st[0] === '4' ? 'client error' : 'server error');
  if (x.action === 'blocked') return x.type === 'unifi_flow' ? `UniFi firewall blocked it${x.policy ? ` (policy ${x.policy})` : ''}`
    : `blocked by ${x.origin || x.source || (x.type === 'traffic' ? 'CrowdSec / WAF' : x.type) || 'the edge'}${x.what ? ` (${x.what})` : ''}`;
  return '';
}
/** [severity '' | 'err' | 'warn', why, cause] */
export function sevWhy(x: LogLine): [string, string, string] {
  const lf = x.level != null ? 'level' : x.severity != null ? 'severity' : 'status', l = String(x[lf] ?? '').toLowerCase(), m = x._msg || '';
  const snip = (re: RegExp) => { const k = m.match(re); if (!k || k.index == null) return ''; const i = k.index, t = m.slice(Math.max(0, i - 30), i + k[0].length + 40).trim();
    return (i > 30 ? '…' : '') + t + (i + k[0].length + 40 < m.length ? '…' : ''); };
  const hit = (re: RegExp) => { const k = m.match(re); return k ? `message contains “${k[0]}”` : ''; }, cz = cause(x, m);
  if (/^(err|error|crit|critical|alert|emerg|fatal|[45]\d\d)$/.test(l)) return ['err', /^\d/.test(l) ? `HTTP ${l}` : `${lf}: ${l}`, cz];
  if (x.action === 'blocked') return ['err', 'action: blocked', cz];
  const ER = /\b(error|failed|failure|denied|refused|fatal|panic|critical)\b/i, WR = /\bwarn(ing)?\b/i;
  let w = hit(ER);
  if (w) return ['err', w, cz || snip(ER)];
  if (/^(warn|warning)$/.test(l)) return ['warn', `${lf}: ${l}`, cz || snip(ER) || snip(WR)];
  w = hit(WR);
  if (w) return ['warn', w, cz || snip(WR)];
  return ['', '', ''];
}

// ---- message highlighter: tokens are matched on the raw text ----
export const LHRE = /(\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b)|("[^"\n]{0,300}"|'[^'\n]{1,300}')|\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b|\b([A-Za-z_][\w.-]{0,40})=(?=[^\s=])|\b(errors?|err|fail(?:ed|ure|s)?|denied|refused|invalid|critical|crit|fatal|panic|blocked|block|drop(?:ped)?|banned|ban|timeout|timed out|unreachable|rejected|reject|unauthori[sz]ed|forbidden|corrupt\w*)\b|\b(warn(?:ing)?|retry(?:ing)?|deprecated|degraded|slow)\b|\b(ok|success(?:ful(?:ly)?)?|accepted|allow(?:ed)?|started|connected|healthy|passed|completed?)\b|((?:\/[\w.@%+~-]+){2,}\/?)|\b((?:[a-z0-9-]+\.)+(?:com|net|org|ca|io|dev|sbs|local|lan|app|cloud|ai|sh|me|xyz)\b)|(→|->|=>|←)|\b(\d+(?:\.\d+)?(?:ms|s|KB|MB|GB|kB|B|%)?)\b/gi;
export type Piece = { t: string; c?: string; ip?: string; host?: string };
export function hlPieces(s: string): Piece[] {
  const out: Piece[] = [];
  let i = 0, m: RegExpExecArray | null;
  const re = new RegExp(LHRE.source, 'gi');
  while ((m = re.exec(s))) {
    const v = m[0];
    if (!v) { re.lastIndex++; continue; }
    if (m.index > i) out.push({ t: s.slice(i, m.index) });
    i = m.index + v.length;
    if (m[1]) out.push({ t: v, c: 'ip', ip: v.split(':')[0] });
    else if (m[2]) out.push({ t: v, c: 'hq' });
    else if (m[3]) out.push(v === v.toUpperCase() ? { t: v, c: 'hm' } : { t: v });
    else if (m[4]) { out.push({ t: m[4], c: 'hk' }); out.push({ t: '=' }); }
    else if (m[5]) out.push({ t: v, c: 'he' });
    else if (m[6]) out.push({ t: v, c: 'hw' });
    else if (m[7]) out.push({ t: v, c: 'ho' });
    else if (m[8]) out.push({ t: v, c: 'hp' });
    else if (m[9]) out.push({ t: v, c: 'hd', host: v });
    else if (m[10]) out.push({ t: v, c: 'ha' });
    else out.push({ t: v, c: 'hn' });
  }
  if (i < s.length) out.push({ t: s.slice(i) });
  return out;
}

/** What a log line says about a request, for the WAF rule builder: edge traffic fields, or the first public IP in the message. */
export function lineCtx(x: LogLine) {
  let ip = x.src || x.client_ip || x.src_ip || x.remote_addr || x.ip || '';
  if (!ip) for (const m of String(x._msg || '').matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) { if (ipKind(m[1]) === 'pub') { ip = m[1]; break; } }
  const c: Record<string, string> = { ip, cn: x.cn, as: x.as, target: x.target, method: x.method, path: x.path, ua: x.ua, ref: x.ref, node: x.node };
  for (const k of Object.keys(c)) if (!c[k]) delete c[k];
  return c;
}
