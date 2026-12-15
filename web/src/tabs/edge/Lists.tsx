import { useState, useSyncExternalStore } from 'react';
import { Button, Checkbox, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle, Field, Input, Select, Spinner, Textarea, Tooltip } from '@fluentui/react-components';
import { AddRegular } from '@fluentui/react-icons';
import { ago, plural } from '../../api';
import { can } from '../../store';
import { gname, l4on, LKIND, listById, lists, secs, type Waf } from './waf/lib';
import { useWaf, wafNow, wchange, wres } from './waf/store';

type LForm = { id: number; name: string; kind: string; entries: string; note: string; feed: string; timeout: number | string; enforce: boolean };
let form: LForm | null = null;
const ls = new Set<() => void>();
const setForm = (f: LForm | null) => { form = f; for (const l of ls) l(); };

/** Open the list form (a dialog, so the trap and suggestions can use it from any sub-tab). */
export function openListForm(l?: Partial<LForm> & { entries?: unknown }) {
  const x = l?.id ? listById(wafNow(), l.id) : null;
  setForm(x ? { id: x.id, name: x.name, kind: x.kind, note: x.note ?? '', feed: x.feed ?? 'spamhaus', timeout: x.timeout ?? 3600, enforce: !!x.enforce,
    entries: x.kind === 'ports' ? String(x.entries ?? '') : (x.entries ?? []).join('\n') }
    : { id: 0, name: '', kind: 'ports', entries: '', note: '', feed: 'spamhaus', timeout: 3600, enforce: false, ...(l as Partial<LForm>) });
}

export function ListDialog() {
  const f = useSyncExternalStore((l) => { ls.add(l); return () => { ls.delete(l); }; }, () => form);
  const { waf: w } = useWaf();
  if (!f || !w) return null;
  const F = w.feeds ?? {}, isNew = !f.id, up = (p: Partial<LForm>) => setForm({ ...f, ...p });
  const ph = ({ ports: '443, 8000-8100', addr: '203.0.113.0/24, 198.51.100.7, DE, AS14061', hosts: 'app.example.com, *.example.com' } as Record<string, string>)[f.kind] ?? '';
  const save = async () => {
    const x: Record<string, unknown> = { id: f.id || 0, name: f.name.trim(), kind: f.kind, note: f.note };
    if (['ports', 'addr', 'hosts'].includes(f.kind)) x.entries = f.entries;
    if (f.kind === 'feed') x.feed = f.feed;
    if (f.kind === 'dynamic') Object.assign(x, { timeout: +f.timeout, enforce: f.enforce });
    const users: string[] = f.id ? w.list_users?.[f.id] ?? [] : [];
    const r = await wchange({ op: 'list_save', list: x }, users.length ? { title: `Save list '${f.name}'?`, body: `Rules using it are pushed again with the new entries: ${users.join(', ')}`, ok: 'Save' } : null);
    if (r) { setForm(null); wres(r); }
  };
  return (
    <Dialog open onOpenChange={(_, d) => { if (!d.open) setForm(null); }}>
      <DialogSurface style={{ maxWidth: 560 }}>
        <DialogBody>
          <DialogTitle>{isNew ? 'New list' : `Edit list '${f.name}'`}</DialogTitle>
          <DialogContent className="lform">
            {isNew && <Field label="Kind"><span className="rseg">{Object.entries(LKIND).map(([k, l]) => {
              const na = k === 'dynamic' && !l4on(w);
              return <button key={k} type="button" className={f.kind === k ? 'on' : ''} disabled={na} title={na ? 'Dynamic lists live on the port proxies: none is set up' : ''} onClick={() => up({ kind: k })}>{l}</button>;
            })}</span></Field>}
            <Field label="Name"><Input value={f.name} maxLength={60} onChange={(_, x) => up({ name: x.value })} /></Field>
            {['ports', 'addr', 'hosts'].includes(f.kind) && <Field label="Entries" hint="Comma, space or one per line">
              <Textarea className="mono" rows={4} value={f.entries} placeholder={ph} onChange={(_, x) => up({ entries: x.value })} /></Field>}
            {f.kind === 'feed' && <>
              {isNew && <Field label="Feed"><Select value={f.feed} onChange={(_, x) => up({ feed: x.value, name: f.name || F[x.value]?.name || '' })}>{Object.entries(F).map(([k, x]: [string, any]) => <option key={k} value={k}>{x.name}</option>)}</Select></Field>}
              <div className="muted small">{F[f.feed]?.why ?? ''}{F[f.feed]?.hours ? ` · fetched every ${F[f.feed].hours} h` : ''}. Websites: big feeds become CrowdSec decisions on the edge nodes; port proxies: an nftables set.</div>
            </>}
            {f.kind === 'dynamic' && <>
              <Field label="Entries stay (seconds)"><Input type="number" min={60} max={2592000} value={String(f.timeout)} onChange={(_, x) => up({ timeout: x.value })} /></Field>
              <Checkbox checked={f.enforce} onChange={(_, x) => up({ enforce: !!x.checked })} label="Drop its members on the port proxies (off: the list only records)" />
              <div className="muted small">Filled by rules ("Then: put the source on") and by the port-scan trap; a rule can also use it under Who.</div>
            </>}
            <Field label="Note" hint="Optional"><Input value={f.note} maxLength={200} onChange={(_, x) => up({ note: x.value })} /></Field>
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setForm(null)}>Cancel</Button>
            <Button appearance="primary" disabled={!f.name.trim()} onClick={() => void save()}>{isNew ? 'Add list' : 'Save'}</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

function Holds({ w, l, admin }: { w: Waf; l: any; admin: boolean }) {
  if (l.kind === 'ports') return <span className="mono">{l.entries}</span>;
  if (l.kind === 'addr' || l.kind === 'hosts') return <span className="mono">{(l.entries ?? []).slice(0, 6).map((x: string) => gname(w, x)).join(', ')}{l.entries.length > 6 && <span className="muted"> +{l.entries.length - 6}</span>}</span>;
  if (l.kind === 'feed') {
    const f = w.feeds?.[l.feed] ?? {};
    return <span>{f.name ?? l.feed} · {(f.n ?? 0).toLocaleString()} entries{f.static ? '' : f.ts ? ` · updated ${ago(f.ts)}` : ' · not fetched yet'}{f.err && <span className="warnc"> · {f.err}</span>}</span>;
  }
  const m: any[] = w.dyn?.[String(l.id)] ?? [];
  return (
    <span>{m.length} in it now · entries stay {secs(l.timeout)} · {l.enforce ? <b>drops its members</b> : "log only (members aren't dropped)"}
      {m.length > 0 && <details><summary className="muted small">Show</summary><div className="dynl">{m.slice(0, 200).map((x) => (
        <div key={x.ip + x.node} className="row-g"><span className="mono">{x.ip}</span><span className="muted small">{secs(x.left)} left · {x.node}</span>
          {admin && <Button size="small" appearance="subtle" onClick={() => void wchange({ op: 'dyn_clear', list: l.id, ip: x.ip }, { title: `Remove ${x.ip} from '${l.name}'?`, body: 'On every port proxy. Rules and the trap can add it again.', ok: 'Remove' })}>Remove</Button>}</div>
      ))}</div></details>}
    </span>
  );
}

/** Port, address and site lists, threat feeds and dynamic lists that rules pick by name. */
export function WafLists() {
  const { waf: w, err } = useWaf();
  if (err && !w) return <div className="msg-err">Couldn't load the WAF: {err}</div>;
  if (!w) return <div className="empty-state"><Spinner size="small" /></div>;
  const admin = can.act(), L = lists(w), U: Record<string, string[]> = w.list_users ?? {}, F = w.feeds ?? {};
  return (
    <>
      <div className="sec-h">
        <h2>Lists {L.length > 0 && <span className="count">{L.length}</span>}</h2>
        <span className="muted">{L.length ? 'rules pick them by name' : 'ports, addresses, sites, threat feeds and dynamic lists that rules use'}</span>
        <span className="spacer" />
        {admin && <Button size="small" appearance="primary" icon={<AddRegular />} onClick={() => openListForm()}>List</Button>}
      </div>
      {!L.length ? <div className="empty-state small">No lists yet. <b>+ List</b> makes one: ports, addresses, sites, a threat feed, or a dynamic list for the trap and rules to fill.</div> : (
        <div className="wlist">
          <div className="wrow lists head"><span>List</span><span>Holds</span><span>Used by</span><span /></div>
          {L.map((l) => {
            const used = U[l.id] ?? [], dn = (w.dyn?.[String(l.id)] ?? []).length;
            return (
              <div key={l.id} className="wrow lists">
                <div><b>{l.name}</b><div className="muted small">{LKIND[l.kind]}{l.note ? ` · ${l.note}` : ''}</div></div>
                <div className="small"><Holds w={w} l={l} admin={admin} /></div>
                <span className="muted small">{used.join(', ') || 'nothing'}</span>
                <span className="r wacts">{admin && <>
                  {l.kind === 'feed' && !F[l.feed]?.static && <Button size="small" appearance="subtle" onClick={async () => wres(await wchange({ op: 'list_refresh', list: l.id }))}>Refresh</Button>}
                  {l.kind === 'dynamic' && dn > 0 && <Button size="small" appearance="subtle" onClick={() => void wchange({ op: 'dyn_clear', list: l.id, ip: '' }, { title: `Empty '${l.name}'?`, body: `${plural(dn, 'entry', 'entries')}, on every port proxy. Rules and the trap can add them again.`, ok: 'Empty it' })}>Clear</Button>}
                  <Button size="small" appearance="subtle" onClick={() => openListForm({ id: l.id })}>Edit</Button>
                  <Tooltip content={used.length ? `In use by ${used.join(', ')}` : 'Delete the list'} relationship="description">
                    <Button size="small" appearance="subtle" className="qdanger" disabled={used.length > 0}
                      onClick={async () => wres(await wchange({ op: 'list_del', list: l.id }, { title: `Delete list '${l.name}'?`, body: 'You can undo it from History.', ok: 'Delete', danger: true }))}>Delete</Button>
                  </Tooltip>
                </>}</span>
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
