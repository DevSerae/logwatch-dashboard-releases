// The board's filter language (same as 3.x): key:value, -key:value (exclude), a|b (either), <n / >n on numbers,
// "quoted values", bare words match anywhere in the row.

export type Tok = { neg: boolean; k: string; v: string };
export type Row = { q: Record<string, unknown>; text: string };

export const KEYS: Record<string, string> = {
  sev: 'severity: critical, error, warning, info', source: 'where it came from', type: 'to-do, event or condition', host: 'host name',
  state: 'snoozed, muted, resolved', status: 'current state', via: 'syslog or pull', node: 'node it runs on', ip: 'IP address',
  cn: 'country code (US, CA…)', as: 'network / ASN', action: 'allowed, blocked, dropped · threats: ban, blocked', what: 'scenario or WAF rule',
  target: 'site or service hit', method: 'GET, POST…', proto: 'https, http, tcp, udp', path: 'request path', port: 'destination port · port:443',
  ua: 'user agent', ref: 'referrer', upstream: 'backend it went to', bytes: 'bytes sent · bytes:>100000', rule: 'WAF rule', time: 'time slot (click a chart bar)',
  name: 'name', kind: 'domain, tls, manual…', days: 'days left · days:<30', updates: 'pending updates · updates:>20', reboot: 'yes / no',
  online: 'yes / no', os: 'operating system', cpu: 'CPU % · cpu:>50', ram: 'RAM % · ram:>80', disk: 'fullest disk % · disk:>85', group: 'group',
  env: 'environment', overdue: 'yes / no', important: 'important updates · important:>0', critical: 'critical count · critical:>0', high: 'high CVEs · high:>0',
  wstatus: 'Wazuh agent: active, disconnected', wsev: 'worst CVE: critical, high, none', vulns: 'vulnerabilities · vulns:>10', sca: 'SCA score % · sca:<60',
  alerts: 'Wazuh alerts 24h · alerts:>100', walerts: 'high-level alerts: high, low',
  guest: 'Proxmox guest name', id: 'VMID', vmid: 'VMID', covered: 'in a backup job: yes / no', age: 'hours since the newest backup · age:>48', stale: 'backup too old: yes / no',
  health: 'SMART health: ok, failed, unknown', wear: 'endurance used % · wear:>50', model: 'disk model', storage: 'storage name', used: 'storage used % · used:>85',
  full: 'days until full · full:<30', gb24: 'GiB moved in 24 h · gb24:>50',
};

export function parseQ(s: string): Tok[] {
  const out: Tok[] = [], re = /(-?)(?:([a-z]+):)?(?:"([^"]*)"?|(\S+))/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(s))) {
    const k = (m[2] ?? '').toLowerCase(), v = (m[3] ?? m[4] ?? '').toLowerCase();
    if (!k && (!v || v === '-' || /^[a-z]+:$/.test(v))) continue;
    out.push({ neg: !!m[1], k, v });
  }
  return out;
}

function test(r: Row, t: Tok) {
  let ok: boolean;
  if (!t.k) ok = (r.text + ' ' + Object.values(r.q).join(' ')).toLowerCase().includes(t.v);
  else if (t.k === 'time') {
    const [a, b] = t.v.split('-').map(Number), x = Number(r.q.ts);
    ok = !('ts' in r.q) || (x >= a && x < b);
  } else {
    const fv = r.q[t.k];
    ok = fv !== undefined && fv !== null && t.v.split('|').some((v) => {
      const m = /^([<>]=?)(-?\d+(?:\.\d+)?)$/.exec(v);
      if (m && fv !== '' && !Number.isNaN(Number(fv))) {
        const a = Number(fv), b = Number(m[2]);
        return { '<': a < b, '>': a > b, '<=': a <= b, '>=': a >= b }[m[1]]!;
      }
      return String(fv).toLowerCase().includes(v);
    });
  }
  return t.neg ? !ok : ok;
}

export const matches = (r: Row, toks: Tok[]) => toks.every((t) => test(r, t));

/** Keys used in the query that no row has (shown as "no key x"). */
export function unknownKeys(rows: Row[], toks: Tok[]) {
  const known = new Set(rows.flatMap((r) => Object.keys(r.q)));
  if (known.has('ts')) known.add('time');
  return toks.filter((t) => t.k && !known.has(t.k)).map((t) => t.k);
}

const PARTS = /-?(?:[a-z]+:)?(?:"[^"]*"?|\S+)/gi;
/** Click a value to filter by it; clicking the same value again removes it. Other values of the same key are replaced. */
export function toggleTok(q: string, eq: string) {
  const t0 = parseQ(eq)[0];
  if (!t0) return q;
  const parts = q.match(PARTS) ?? [];
  const same = parts.findIndex((p) => { const t = parseQ(p)[0]; return t && !t.neg && t.k === t0.k && t.v === t0.v; });
  const kept = parts.filter((p, i) => i !== same && (same >= 0 || parseQ(p)[0]?.k !== t0.k));
  if (same < 0) kept.push(eq);
  return kept.join(' ');
}

/** "host:x" with quotes when needed. */
export const eq = (k: string, v: string) => (/[\s"]/.test(v) ? `${k}:"${v.replace(/"/g, '')}"` : `${k}:${v}`);
