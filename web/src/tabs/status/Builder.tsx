import { useState } from 'react';
import {
  Button, Checkbox, DrawerBody, DrawerFooter, DrawerHeader, DrawerHeaderTitle, Field, Input, OverlayDrawer, Select, Tab, TabList, Textarea, ToggleButton,
} from '@fluentui/react-components';
import { DeleteRegular, DismissRegular, SendRegular } from '@fluentui/react-icons';
import { api, ApiError } from '../../api';
import { act } from '../../lib/act';
import { confirm } from '../../lib/confirm';

export type Spec = Record<string, any>;
type TT = 'http' | 'tcp' | 'udp' | 'icmp';
type Res = { ok: boolean; why?: string; error?: string; code?: number; ms?: number | null; size?: number; headers?: Record<string, string>; body?: string };
const TYPES: [TT, string][] = [['http', 'HTTP / API'], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'Ping (ICMP)']];
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

function init(s: Spec | null) {
  const v = s ?? {};
  return {
    ttype: (v.ttype || 'http') as TT, method: v.method || 'GET', url: v.url || '', host: v.host || '', port: v.port ? String(v.port) : '',
    name: v.name || '', group: v.group || '', timeout: v.timeout ? String(v.timeout) : '',
    headers: v.headers ? Object.entries(v.headers).map(([a, b]) => `${a}: ${b}`).join('\n') : '', body: v.body || '',
    auth_type: v.auth_type || '', auth_user: v.auth_user || '', auth_pass: '', auth_token: '',
    expect: Array.isArray(v.expect) ? v.expect.join(', ') : '', contains: v.contains || '', follow: !!v.follow, verify: !!v.verify,
    payload: v.payload || '', reply: !!v.reply,
  };
}
type F = ReturnType<typeof init>;

/** New / edit an uptime check: HTTP request (method, headers, body, auth, expected answer), TCP, UDP or ping.
 *  Send test runs it once on the server (nothing saved) and shows the answer like an API client. */
export function CheckBuilder({ spec, groups, onClose }: { spec: Spec | null; groups: string[]; onClose: () => void }) {
  const [f, setF] = useState<F>(() => init(spec));
  const [pane, setPane] = useState('hdr');
  const [res, setRes] = useState<Res | 'busy' | null>(null);
  const [rp, setRp] = useState('b');
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof F>(k: K, v: F[K]) => setF((x) => ({ ...x, [k]: v }));
  const t = f.ttype, http = t === 'http';
  const body = () => {
    const base = { kind: 'uptime', ttype: t, name: f.name, group: f.group, timeout: f.timeout };
    if (http) return { ...base, method: f.method, url: f.url, headers: f.headers, body: f.body, auth_type: f.auth_type, auth_user: f.auth_user, auth_pass: f.auth_pass,
      auth_token: f.auth_token, expect: f.expect, contains: f.contains, follow: f.follow, verify: f.verify };
    return { ...base, host: f.host, port: t === 'icmp' ? '' : f.port, ...(t === 'udp' ? { payload: f.payload, contains: f.contains, reply: f.reply } : {}) };
  };
  const test = async () => {
    setRes('busy');
    try { setRes(await api.form<Res>('/target/test', body())); }
    catch (e) { setRes(e instanceof ApiError && 'ok' in e.data ? (e.data as Res) : { ok: false, error: String((e as Error).message || e) }); }
  };
  const save = async () => {
    setBusy(true);
    const r = await act('/target', { ...body(), action: 'add', id: spec?.id || 0 });
    setBusy(false);
    if (r) onClose();
  };
  const del = async () => {
    if (!spec || !(await confirm({ title: `Delete ${spec.name}?`, body: 'The check stops. Its history stays.', ok: 'Delete', danger: true }))) return;
    if (await act('/target', { action: 'remove', kind: 'uptime', id: spec.id })) onClose();
  };
  const n = { hdr: f.headers.split('\n').filter((l) => l.trim()).length, body: f.body ? 1 : 0, auth: f.auth_type ? 1 : 0, exp: (f.expect ? 1 : 0) + (f.contains ? 1 : 0) };
  const cnt = (k: keyof typeof n) => (n[k] ? <span className="tabn">{n[k]}</span> : null);
  let shownBody = typeof res === 'object' && res?.body ? res.body : '';
  try { if (/^\s*[{[]/.test(shownBody)) shownBody = JSON.stringify(JSON.parse(shownBody), null, 2); } catch { /* not JSON after all */ }

  return (
    <OverlayDrawer open position="end" size="medium" className="ubuild" onOpenChange={(_, d) => { if (!d.open) onClose(); }}>
      <DrawerHeader>
        <DrawerHeaderTitle action={<Button appearance="subtle" icon={<DismissRegular />} aria-label="Close" onClick={onClose} />}>{spec ? `Edit ${spec.name}` : 'New check'}</DrawerHeaderTitle>
      </DrawerHeader>
      <DrawerBody>
        <form className="ubform" id="ubform" onSubmit={(e) => { e.preventDefault(); void save(); }}>
          <div className="seg" role="group" aria-label="Check type">
            {TYPES.map(([k, l]) => <ToggleButton key={k} size="small" checked={t === k} onClick={() => set('ttype', k)}>{l}</ToggleButton>)}
          </div>
          {http ? (
            <div className="ureq">
              <Select className="umeth" value={f.method} onChange={(_, d) => set('method', d.value)} aria-label="Method">{METHODS.map((m) => <option key={m}>{m}</option>)}</Select>
              <Input className="grow mono" value={f.url} onChange={(_, d) => set('url', d.value)} placeholder="https://api.example.com/health" maxLength={300} aria-label="URL" required />
            </div>
          ) : (
            <div className="ureq">
              <span className="upfx mono">{t === 'icmp' ? 'ping' : `${t}://`}</span>
              <Input className="grow mono" value={f.host} onChange={(_, d) => set('host', d.value)} placeholder="host or IP, e.g. db.example.com" maxLength={253} aria-label="Host" required />
              {t !== 'icmp' && <Input className="mono uport" type="number" min={1} max={65535} value={f.port} onChange={(_, d) => set('port', d.value)} placeholder="port" aria-label="Port" required />}
            </div>
          )}
          <div className="ugrid">
            <Field label="Name" required><Input value={f.name} onChange={(_, d) => set('name', d.value)} placeholder="API health" maxLength={60} /></Field>
            <Field label="Group"><Input value={f.group} onChange={(_, d) => set('group', d.value)} placeholder="Other" maxLength={40} list="lw-ugroups" /></Field>
            <Field label="Timeout (s)"><Input className="mono" type="number" min={1} max={60} value={f.timeout} onChange={(_, d) => set('timeout', d.value)} placeholder="default" /></Field>
          </div>
          <datalist id="lw-ugroups">{groups.map((g) => <option key={g} value={g} />)}</datalist>
          {http && <>
            <TabList size="small" selectedValue={pane} onTabSelect={(_, d) => setPane(String(d.value))}>
              <Tab value="hdr">Headers{cnt('hdr')}</Tab><Tab value="body">Body{cnt('body')}</Tab><Tab value="auth">Auth{cnt('auth')}</Tab><Tab value="exp">Expect{cnt('exp')}</Tab>
            </TabList>
            {pane === 'hdr' && <Textarea className="mono" rows={4} value={f.headers} onChange={(_, d) => set('headers', d.value)} placeholder={'One per line:\nAccept: application/json\nX-Api-Key: …'} resize="vertical" />}
            {pane === 'body' && <Textarea className="mono" rows={5} value={f.body} onChange={(_, d) => set('body', d.value)} placeholder='Request body, sent as is. Set Content-Type under Headers, e.g. {"ping": true}' resize="vertical" />}
            {pane === 'auth' && <div className="ugrid">
              <Field label="Type"><Select value={f.auth_type} onChange={(_, d) => set('auth_type', d.value)}><option value="">None</option><option value="basic">Basic</option><option value="bearer">Bearer token</option></Select></Field>
              {f.auth_type === 'basic' && <>
                <Field label="User"><Input value={f.auth_user} onChange={(_, d) => set('auth_user', d.value)} maxLength={200} autoComplete="off" /></Field>
                <Field label="Password"><Input type="password" value={f.auth_pass} onChange={(_, d) => set('auth_pass', d.value)} maxLength={500} autoComplete="new-password" placeholder={spec ? 'blank = keep stored' : ''} /></Field>
              </>}
              {f.auth_type === 'bearer' && <Field label="Token" className="w2"><Input className="mono" type="password" value={f.auth_token} onChange={(_, d) => set('auth_token', d.value)} maxLength={4000} autoComplete="off" placeholder={spec ? 'blank = keep stored' : ''} /></Field>}
            </div>}
            {pane === 'exp' && <div className="ugrid">
              <Field label="Status codes that count as up"><Input className="mono" value={f.expect} onChange={(_, d) => set('expect', d.value)} placeholder="default: below 400" maxLength={40} /></Field>
              <Field label="Response body contains" className="w2"><Input className="mono" value={f.contains} onChange={(_, d) => set('contains', d.value)} placeholder='optional, e.g. "status":"ok"' maxLength={200} /></Field>
              <Checkbox label="Follow redirects" checked={f.follow} onChange={(_, d) => set('follow', !!d.checked)} />
              <Checkbox label="Require a valid certificate" checked={f.verify} onChange={(_, d) => set('verify', !!d.checked)} />
            </div>}
          </>}
          {t === 'udp' && <>
            <div className="ugrid">
              <Field label="Payload to send" className="w2"><Input className="mono" value={f.payload} onChange={(_, d) => set('payload', d.value)} placeholder="optional; \x escapes allowed" maxLength={1000} /></Field>
              <Field label="Reply contains"><Input className="mono" value={f.contains} onChange={(_, d) => set('contains', d.value)} placeholder="optional" maxLength={200} /></Field>
            </div>
            <Checkbox label="A reply is required" checked={f.reply} onChange={(_, d) => set('reply', !!d.checked)} />
            <p className="muted small">UDP has no handshake: without a required reply, the check is up unless the host answers “port unreachable”.</p>
          </>}
          {t === 'icmp' && <p className="muted small">Three pings; up if any of them is answered.</p>}
        </form>
        {res && (
          <div className="ures">
            {res === 'busy' ? <div className="rh"><span className="muted">Sending…</span></div> : <>
              <div className="rh">
                <span className={`pill ${res.ok ? 'ok' : 'bad'}`}>{res.ok ? 'UP' : res.error && res.code == null && res.ms == null ? 'ERROR' : 'DOWN'}</span>
                {res.code != null && <b className="mono">HTTP {res.code}</b>}
                {res.ms != null && <span className="muted">{res.ms} ms</span>}
                {res.size != null && <span className="muted">{res.size} bytes</span>}
                <span className="muted">{res.why || res.error || (res.ok ? 'Counts as up.' : '')}</span>
              </div>
              {res.headers && <>
                <TabList size="small" selectedValue={rp} onTabSelect={(_, d) => setRp(String(d.value))}><Tab value="b">Body</Tab><Tab value="h">Headers</Tab></TabList>
                <pre>{rp === 'b' ? (shownBody || '(empty)') : Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`).join('\n')}</pre>
              </>}
            </>}
          </div>
        )}
      </DrawerBody>
      <DrawerFooter>
        <Button appearance="primary" type="submit" form="ubform" disabled={busy}>Save check</Button>
        <Button icon={<SendRegular />} onClick={test} disabled={res === 'busy'}>Send test</Button>
        <span className="spacer" />
        {spec && <Button appearance="subtle" icon={<DeleteRegular />} onClick={del}>Delete</Button>}
      </DrawerFooter>
    </OverlayDrawer>
  );
}
