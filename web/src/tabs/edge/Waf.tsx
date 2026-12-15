import { useEffect, useState, type ReactNode } from 'react';
import { Button, Checkbox, Input, Select, Spinner, Tooltip } from '@fluentui/react-components';
import { AddRegular, ArrowUndoRegular } from '@fluentui/react-icons';
import { ago, isoTs, plural } from '../../api';
import { can } from '../../store';
import { chips, edgeon, cfon, l4on, inTxt, leftTxt, lists, listById, oldAgents, ruleHits, sentence, specNa, tabNa, webKind, WDAY, WDUR, fromSpec, advOnly, toSimple, type Waf } from './waf/lib';
import { useWaf, wchange, wres } from './waf/store';
import { openBuilder } from './waf/Builder';
import { openListForm } from './Lists';

type WT = 'rules' | 'bans' | 'crs' | 'hist';
const WTK = 'logwatch.wt';
/** Switch the Rules sub-view (rules/bans/crs/hist), e.g. after the builder saved a ban. */
export function showWafView(v: 'rules' | 'bans' | 'crs' | 'hist') { localStorage.setItem(WTK, v); window.dispatchEvent(new CustomEvent('lw:wt', { detail: v })); }

export function Chips({ w, sp }: { w: Waf | null; sp: Record<string, any> }) {
  return <>{chips(w, sp).map(([t, c]) => <span key={t} className={`wchip ${c}`}>{t}</span>)}</>;
}
const St = ({ on, children, tip, bad, onClick }: { on: boolean; children: ReactNode; tip: string; bad?: boolean; onClick?: () => void }) => (
  <Tooltip content={tip} relationship="description">
    {onClick ? <button type="button" className={`wst${on ? '' : ' off'}${bad ? ' bad' : ''}`} onClick={onClick}><i />{children}</button>
      : <span className={`wst${on ? '' : ' off'}${bad ? ' bad' : ''}`} tabIndex={0}><i />{children}</span>}
  </Tooltip>
);

/** Every WAF rule, ban, CRS setting and change, plus automatic protection. */
export function WafRules() {
  const { waf: w, err } = useWaf();
  const [wt, setWtS] = useState<WT>(() => (['rules', 'bans', 'crs', 'hist'].includes(localStorage.getItem(WTK) ?? '') ? localStorage.getItem(WTK) as WT : 'rules'));
  const setWt = (v: WT) => { setWtS(v); localStorage.setItem(WTK, v); };
  useEffect(() => { const f = (e: Event) => setWtS((e as CustomEvent).detail as WT); window.addEventListener('lw:wt', f); return () => window.removeEventListener('lw:wt', f); }, []);
  if (err && !w) return <div className="msg-err">Couldn't load the WAF: {err}</div>;
  if (!w) return <div className="empty-state"><Spinner size="small" /></div>;
  const admin = can.act(), st = w.state, pol: any[] = st.policies ?? [];
  const old = Object.entries(w.agents ?? {}).filter(([, a]: [string, any]) => a.v && a.v < 2).map(([n]) => n);
  const none = !!tabNa(w, 'rule') && !!tabNa(w, 'ban');
  const n = { rules: pol.filter((r) => r.enabled).length, bans: (st.bans ?? []).length } as Record<string, number>;
  const at = [edgeon(w) && 'Edge nodes (CrowdSec AppSec)', cfon(w) && 'Cloudflare', l4on(w) && 'Port proxies (nftables, L2-L7)'].filter(Boolean) as string[];
  const a0 = w.audit?.[0];
  return (
    <>
      <div className="sec-h">
        <h2>WAF rules</h2>
        <div className="wsts">
          {w.nodes.length ? <St on tip={`logwatch-wafctl on ${w.nodes.join(', ')}`}>engine on {plural(w.nodes.length, 'node')}</St>
            : <St on={false} tip="logwatch-wafctl isn't on the edge nodes yet: request checks can't apply">engine not deployed</St>}
          {l4on(w) && <St on bad={!!old.length} tip={`logwatch-nfwafctl (nftables) on ${w.l4nodes.join(', ')}${old.length ? `. Old agent on ${old.join(', ')}: re-run install-agent.sh` : ''}`}>port proxies{old.length ? ' · old agent' : ''}</St>}
          <St on={cfon(w)} tip={cfon(w) ? 'Bans and website rules about IPs, countries and networks go to Cloudflare' : 'No Cloudflare zone/token on the board'}>{cfon(w) ? 'Cloudflare' : 'Cloudflare off'}</St>
          {a0 && <St on bad={!a0.ok} tip={a0.summary} onClick={() => setWt('hist')}>changed {ago(a0.ts)}{a0.ok ? '' : ' · failed'}</St>}
        </div>
        <span className="spacer" />
        {admin && <Tooltip content={none ? 'Nothing to apply rules to yet: no edge node with the WAF engine, no port proxy and no Cloudflare' : 'Open the rule builder'} relationship="description">
          <Button appearance="primary" size="small" icon={<AddRegular />} disabled={none}
            onClick={() => openBuilder({ title: wt === 'bans' ? 'New ban' : wt === 'crs' ? 'New CRS exclusion' : 'New rule', tab: wt === 'bans' ? 'ban' : wt === 'crs' ? 'excl' : 'rule' })}>{wt === 'bans' ? 'Ban' : wt === 'crs' ? 'CRS exclusion' : 'WAF rule'}</Button>
        </Tooltip>}
      </div>
      <Legacy w={w} admin={admin} />
      <div className="qrow">
        <span className="rseg" role="tablist" aria-label="WAF section">
          {([['rules', 'Rules'], ['bans', 'Bans'], ['crs', 'OWASP CRS'], ['hist', 'History']] as [WT, string][]).map(([k, t]) => (
            <button key={k} type="button" role="tab" aria-selected={wt === k} className={wt === k ? 'on' : ''} onClick={() => setWt(k)}>{t}{n[k] ? <span className="tabn">{n[k]}</span> : null}</button>
          ))}
        </span>
      </div>
      {wt === 'rules' && <Rules w={w} pol={pol} admin={admin} />}
      {wt === 'bans' && <Bans w={w} admin={admin} />}
      {wt === 'crs' && <Crs w={w} admin={admin} />}
      {wt === 'hist' && <Hist w={w} admin={admin} />}
      {at.length > 0 && wt !== 'hist' && <div className="wfoot">Layers: {at.join(' · ')}</div>}
      <Auto w={w} admin={admin} />
    </>
  );
}

function Legacy({ w, admin }: { w: Waf; admin: boolean }) {
  const L: any[] = w.legacy ?? [], A = Object.entries(w.agents ?? {}).filter(([, a]: [string, any]) => a.v && a.v < 2) as [string, any][];
  if (!L.length && !A.length) return null;
  const KN: Record<string, string> = { rule: 'Web rule', geo: 'Country / network rule', l4: 'Port-proxy rule' };
  return (
    <div className="box wlegacy">
      {L.length > 0 && <>
        <h3>{plural(L.length, 'old WAF rule')} couldn't move to the new rule format</h3>
        <div className="muted small">Since 2.8.0 every WAF rule, for websites and for port proxies, uses one format. These rules couldn't be converted as they were, so they are <b>not active</b>. <b>Fix</b> opens the builder with the closest new rule filled in.</div>
        {L.map((x) => (
          <div key={x.id} className="wlg">
            <div><b>{KN[x.kind] ?? x.kind}</b> · {x.text}</div>
            <div className="small warnc">Why: {x.reason}</div>
            <details><summary className="muted small">All details (as stored before the update)</summary><pre className="pre mono small">{JSON.stringify(x.old, null, 1)}</pre></details>
            {admin && <div className="row-g">
              <Button size="small" appearance="primary" disabled={!x.suggest} onClick={() => openBuilder({ title: 'Recreate old rule', tab: 'rule', legacy: x.id, rule: fromSpec(w, x.suggest) })}>Fix: recreate it…</Button>
              <Button size="small" appearance="subtle" onClick={() => void wchange({ op: 'legacy_dismiss', legacy: x.id }, { title: 'Dismiss this old rule?', body: "It stays inactive and won't be listed again. Its details stay in the update's event.", ok: 'Dismiss' })}>Dismiss</Button>
              <span className="muted small">{ago(x.ts)}</span>
            </div>}
          </div>
        ))}
      </>}
      {A.map(([n, a]) => (
        <div key={n} className="wlg">
          <div><b>Port proxy {n}</b> runs an old WAF agent{(a.skipped ?? []).length ? `: rule #${a.skipped.join(', #')} not applied there` : ''}.</div>
          <div className="muted small">Re-run <span className="mono">install-agent.sh</span> on {n} with the same roles to update logwatch-nfwafctl. Until then it only takes simple source and connection-rate rules (IPv4), and changes there aren't confirmed (no automatic revert).</div>
        </div>
      ))}
    </div>
  );
}

function editRule(w: Waf, p: any) {
  const s = fromSpec(w, p);
  if (!advOnly(s).length && !(s.where.includes('ports') && s.where.includes('web'))) toSimple(s);
  openBuilder({ title: `Rule #${p.id}`, tab: 'rule', id: p.id, rule: s });
}
async function setMode(w: Waf, p: any, m: string) {
  const wh: string[] = p.spec.where ?? [];
  wres(await wchange({ op: 'pol_mode', id: p.id, mode: m }, {
    title: `${m === 'enforce' ? 'Enforce' : 'Back to log only'}: ${p.name || `rule #${p.id}`}?`,
    body: m === 'enforce' ? [wh.includes('web') ? ((p.spec.match ?? []).length ? 'Websites: matching requests get a 403 on every edge node.' : webKind(w, p.spec) === 'rate' ? 'Websites: over the limit = a ban on the edge nodes.' : 'Websites: goes live on Cloudflare.') : '',
      wh.includes('ports') ? 'Port traffic: matching packets are dropped on the port proxies.' : ''].filter(Boolean).join(' ') : 'Matches are only recorded from now on.',
    ok: m === 'enforce' ? 'Enforce' : 'Log only', danger: m === 'enforce' }));
}

function Rules({ w, pol, admin }: { w: Waf; pol: any[]; admin: boolean }) {
  const l4b = w.hits?.['l4:ban'];
  if (!pol.length) return <div className="empty-state small">No rules yet. Use <b>WAF rule…</b> on a hit for suggestions, or the <b>WAF rule</b> button above.</div>;
  return (
    <>
      <div className="wlist">
        <div className="wrow head"><span>#</span><span>Rule</span><span>Mode</span><span className="r">Hits 24h</span><span /></div>
        {pol.map((p) => {
          const x = ruleHits(w, p.id), o = oldAgents(w, p.id), sp = p.spec, na = p.mode === 'log' ? specNa(w, sp) : '';
          const cflog = p.mode === 'log' && (sp.where ?? []).includes('web') && webKind(w, sp) === 'cf';
          return (
            <div key={p.id} className={`wrow${p.enabled ? '' : ' off'}`}>
              <span className="muted num">{p.id}</span>
              <div className="wmain">
                <b>{p.name || <span className="muted">(no name)</span>}</b>{!p.enabled && <span className="tag">disabled</span>}
                <div className="wsent">{sentence(w, { ...sp, mode: p.mode })}</div>
                <div className="wmeta"><Chips w={w} sp={sp} />{p.origin && <span className="muted"> · {p.origin}</span>}{sp.expires && <span className="muted"> · {inTxt(sp.expires)}</span>}</div>
                {cflog && <div className="muted small">Websites: log mode isn't pushed to Cloudflare (no log action on Free); simulate it in the builder.</div>}
                {o.length > 0 && <div className="small warnc">Not applied on {o.join(', ')} (old agent)</div>}
              </div>
              <span>
                <Tooltip content={na || (p.mode === 'log' ? 'Log only: matches are recorded and counted, nothing is blocked. Click to enforce.' : 'Enforced. Click to go back to log only.')} relationship="description">
                  <button type="button" className={`mtog ${p.mode}`} disabled={!admin || !!na} onClick={() => void setMode(w, p, p.mode === 'log' ? 'enforce' : 'log')}>{p.mode}</button>
                </Tooltip>
              </span>
              <span className="r num" title={x ? `${x.ips} IPs · last ${x.last || '—'}${x.packets ? ` · ${x.packets.toLocaleString()} packets since last apply` : ''}` : 'No hits in 24 h'}>{x ? x.hits.toLocaleString() : '—'}</span>
              <span className="r wacts">{admin && <>
                <Button size="small" appearance="subtle" onClick={() => editRule(w, p)}>Edit</Button>
                <Button size="small" appearance="subtle" onClick={async () => wres(await wchange({ op: 'pol_enable', id: p.id, enabled: !p.enabled }))}>{p.enabled ? 'Disable' : 'Enable'}</Button>
                <Button size="small" appearance="subtle" className="qdanger" onClick={async () => wres(await wchange({ op: 'pol_del', id: p.id }, { title: 'Delete this rule?', body: 'You can undo it from History.', ok: 'Delete', danger: true }))}>Delete</Button>
              </>}</span>
            </div>
          );
        })}
      </div>
      {l4b?.hits > 0 && <div className="muted small wnote">Bans dropped traffic from {plural(l4b.ips, 'IP')} on the port proxies in 24 h.</div>}
    </>
  );
}

export async function unbanEverywhere(ip: string) {
  ip = ip.trim(); if (!ip) return;
  wres(await wchange({ op: 'unban_ip', value: ip }, { title: `Unban ${ip} everywhere?`, body: 'Removes it from the WAF ban list (edge nodes, Cloudflare, port proxies) and clears any other CrowdSec decision for it on the edge nodes.', ok: 'Unban everywhere' }));
}
export const banLayers = (w: Waf) => [edgeon(w) && 'Edge nodes (CrowdSec)', cfon(w) && 'Cloudflare IP list', l4on(w) && 'port proxies'].filter(Boolean).join(' + ');

function Bans({ w, admin }: { w: Waf; admin: boolean }) {
  const [v, setV] = useState(''), [d, setD] = useState('24h'), [note, setNote] = useState('');
  const bans: any[] = w.state.bans ?? [], na = tabNa(w, 'ban');
  const add = async () => {
    const x = v.trim(); if (!x) return;
    const r = await wchange({ op: 'ban_add', value: x, dur: d, note }, { title: `Ban ${x} for ${WDUR[d]}?`, body: `${banLayers(w)}.`, ok: 'Ban everywhere', danger: true });
    wres(r); if (r) { setV(''); setNote(''); }
  };
  return (
    <>
      {!bans.length ? <div className="empty-state small">No bans on the WAF list. Bans CrowdSec made by itself are listed per node on the Overview.</div> : (
        <div className="wlist">
          <div className="wrow bans head"><span>IP / range</span><span>Left</span><span>Note</span><span>By</span><span /></div>
          {bans.map((b) => (
            <div key={b.id} className="wrow bans">
              <span className="mono">{b.value}</span><span className="muted">{leftTxt(b.expires)}</span><span className="muted ell" title={b.note}>{b.note}</span>
              <span className="muted">{b.who} · {ago(b.created)}</span>
              <span className="r">{admin && <Button size="small" appearance="subtle" onClick={async () => wres(await wchange({ op: 'ban_del', id: b.id }, { title: `Unban ${b.value} on every layer?`, body: 'You can undo it from History.', ok: 'Unban' }))}>Unban</Button>}</span>
            </div>
          ))}
        </div>
      )}
      {admin && (
        <div className="row-g wform-row">
          <Input className="grow mono" value={v} onChange={(_, x) => setV(x.value)} placeholder="203.0.113.7 or 203.0.113.0/24" onKeyDown={(e) => { if (e.key === 'Enter') void add(); }} />
          <Select value={d} onChange={(_, x) => setD(x.value)}>{Object.entries(WDUR).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select>
          <Input value={note} onChange={(_, x) => setNote(x.value)} placeholder="Note" maxLength={200} style={{ width: '12em' }} />
          <Tooltip content={na || banLayers(w)} relationship="description"><Button className="danger" disabled={!!na || !v.trim()} onClick={() => void add()}>Ban everywhere</Button></Tooltip>
          <Tooltip content="Every ban for this IP: the WAF list and any other CrowdSec decision on the edge nodes" relationship="description"><Button disabled={!v.trim()} onClick={() => void unbanEverywhere(v)}>Unban everywhere</Button></Tooltip>
        </div>
      )}
    </>
  );
}

function Crs({ w, admin }: { w: Waf; admin: boolean }) {
  const c = w.state.crs;
  const [m, setM] = useState<string>(c?.mode ?? ''), [pl, setPl] = useState<number>(c?.pl ?? 1);
  const apply = async () => wres(await wchange({ op: 'crs_set', crs: m ? { mode: m, pl, exclusions: c ? c.exclusions : undefined } : null }, {
    title: m ? `CRS → ${m} at paranoia level ${pl}?` : 'CRS back to the hub default?',
    body: m === 'enforce' ? 'Requests above the anomaly threshold get a 403 in-band.' : m === 'log' ? 'Level-1 blocking stays; higher levels are only reported.' : 'Back to the stock CrowdSec CRS setup.',
    warn: m === 'enforce' && pl > 1 ? 'Levels 2+ raise false positives. Run it in log mode first and watch the hits.' : '', ok: 'Apply', danger: m === 'enforce' && pl > 1 }));
  const dropExcl = async (i: number) => {
    const ex = (c.exclusions ?? []).filter((_: unknown, j: number) => j !== i);
    wres(await wchange({ op: 'crs_set', crs: { ...c, exclusions: ex } }, { title: `Remove the CRS exclusion for ${c.exclusions[i].host}?`, body: 'The CRS checks those paths again. You can undo it from History.', ok: 'Remove' }));
  };
  return (
    <div className="box">
      <div className="muted small">OWASP Core Rule Set inside CrowdSec AppSec (websites only). <b>Hub default</b> = what runs now (scores out-of-band at paranoia level 1, bans repeat offenders).
        {' '}<b>Log</b> = still blocks at level 1, and reports what a higher level would add without acting on it. <b>Enforce</b> = blocks in-band (403) at the chosen level.</div>
      <div className="row-g">
        <Select value={m} disabled={!admin} onChange={(_, x) => setM(x.value)}><option value="">Hub default</option><option value="log">Log</option><option value="enforce">Enforce</option></Select>
        <Select value={String(pl)} disabled={!admin || !m} onChange={(_, x) => setPl(+x.value)}>{[1, 2, 3, 4].map((k) => <option key={k} value={k}>Paranoia level {k}{k === 1 ? ' (low)' : k === 4 ? ' (strictest)' : ''}</option>)}</Select>
        {admin && <Tooltip content={edgeon(w) ? 'Push it to every edge node' : "The WAF engine isn't on any edge node yet"} relationship="description"><Button appearance="primary" disabled={!edgeon(w)} onClick={() => void apply()}>Apply</Button></Tooltip>}
        <span className="muted small">now: {c ? `${c.mode} at level ${c.pl}` : 'hub default'}</span>
      </div>
      {(c?.exclusions ?? []).length > 0 && <>
        <div className="rank-h">CRS exclusions</div>
        {c.exclusions.map((x: any, i: number) => (
          <div key={i} className="row-g wexcl"><span className="mono grow">{x.host} {x.paths.join(' ')}{(x.auth ?? []).length ? ` · when ${x.auth.join(' or ')}` : ''}</span>
            {admin && <Button size="small" appearance="subtle" onClick={() => void dropExcl(i)}>Remove</Button>}</div>
        ))}
      </>}
    </div>
  );
}

function Hist({ w, admin }: { w: Waf; admin: boolean }) {
  const A: any[] = w.audit ?? [];
  return (
    <>
      {!A.length ? <div className="empty-state small">No changes yet.</div> : (
        <div className="wlist">
          <div className="wrow hist head"><span>#</span><span>When</span><span>Change</span><span>Result</span><span /></div>
          {A.map((a) => (
            <div key={a.id} className="wrow hist">
              <span className="muted num">{a.id}</span>
              <span className="muted" title={isoTs(a.ts)}>{ago(a.ts)}<div className="small">{a.who}</div></span>
              <span>{a.summary}</span>
              <span className="muted small"><span className={`dot ${a.ok ? 'ok' : 'critical'}`} /> {a.result}</span>
              <span className="r">{admin && <Tooltip content="Put back the rules from before this change" relationship="description">
                <Button size="small" appearance="subtle" icon={<ArrowUndoRegular />} onClick={async () => wres(await wchange({ op: 'undo', id: a.id }, { title: `Undo change #${a.id}?`, body: 'Puts back the rules, bans and settings from before it, on every layer.', ok: 'Undo', danger: true }))}>Undo</Button>
              </Tooltip>}</span>
            </div>
          ))}
        </div>
      )}
      {admin && <div className="row-g wform-row"><Tooltip content="Push the current rule set again (e.g. after a node was down)" relationship="description">
        <Button onClick={async () => wres(await wchange({ op: 'reapply' }, { title: 'Push the current rule set to every layer again?', ok: 'Re-apply' }))}>Re-apply everything</Button></Tooltip></div>}
    </>
  );
}

/** Port-scan trap, auto-escalation and Cloudflare Under Attack: all off until switched on. */
function Auto({ w, admin }: { w: Waf; admin: boolean }) {
  const tr0 = w.state.trap ?? { on: false, mode: 'log', list: null, n: 10, secs: 3600, decoys: '' };
  const es0 = w.escalate ?? { on: false, times: 3, days: 7, dur: '168h' }, ua = w.ua ?? {}, sc0 = ua.sched ?? {};
  const [tr, setTr] = useState({ ...tr0 }), [es, setEs] = useState({ ...es0 }), [um, setUm] = useState('30'), [sc, setSc] = useState({ hours: sc0.hours ?? '', days: [...(sc0.days ?? [])] as string[] });
  const D = lists(w).filter((l) => l.kind === 'dynamic'), trm = tr0.list ? (w.dyn?.[String(tr0.list)] ?? []).length : 0;
  const Lb = ({ on, t }: { on: boolean; t: string }) => <span className={`wst${on ? '' : ' off'}`}><i />{t}</span>;
  const saveTrap = async () => {
    const t = { ...tr, list: +(tr.list ?? 0) || (D[0]?.id ?? null), n: +tr.n, secs: +tr.secs };
    wres(await wchange({ op: 'trap_set', trap: t }, { title: t.on ? `Port-scan trap on (${t.mode})?` : 'Port-scan trap off?',
      body: t.on ? `${t.mode === 'enforce' ? "Sources that scan are dropped on every forwarded port while they're on the list." : 'Scanners are only recorded on the list.'} The port proxies confirm the change or revert it.` : 'The list keeps its entries until they time out.',
      ok: 'Save', danger: t.on && t.mode === 'enforce' }));
  };
  const saveEsc = async () => {
    const e = { ...es, times: +es.times, days: +es.days };
    wres(await wchange({ op: 'escalate_set', escalate: e }, e.on ? { title: 'Auto-escalation on?', body: `An IP banned ${e.times} times within ${e.days} days is banned for ${WDUR[e.dur]} on every layer by the board.`, ok: 'Turn on' } : null));
  };
  const uaSet = async (on: boolean) => {
    const m = on ? +um : 0;
    wres(await wchange({ op: 'ua_set', on, mins: m }, on ? { title: 'Cloudflare Under Attack on?', body: `Every visitor gets the browser check${m ? ` for ${m} minutes` : ' until you turn it off'}. API clients and apps without a browser can't pass it.`, ok: 'Turn on', danger: true } : null));
  };
  const saveSch = async () => {
    const s = { hours: sc.hours.trim(), days: sc.days };
    wres(await wchange({ op: 'ua_set', on: !!ua.on, mins: 0, sched: s }, { title: s.hours || s.days.length ? 'Save the Under Attack schedule?' : 'Clear the Under Attack schedule?', body: s.hours || s.days.length ? 'The board turns it on during those times and back off after.' : '', ok: 'Save' }));
  };
  return (
    <>
      <div className="sec-h" id="wauto"><h2>Automatic protection</h2><span className="muted">all off until switched on</span></div>
      <div className="wauto">
        <div className="box">
          <div className="row-g"><b>Port-scan trap</b><Lb on={!!tr0.on} t={tr0.on ? tr0.mode : 'off'} />{tr0.on && tr0.list && <span className="muted small">{trm} on list '{listById(w, tr0.list)?.name ?? '?'}'</span>}</div>
          <div className="muted small">A source that knocks on many closed ports a minute (or touches a decoy port) goes on a dynamic list; with enforce, the list drops it on every forwarded port.</div>
          {!l4on(w) ? <div className="muted small">Needs a port proxy (a host with role l4waf).</div> : (
            <div className="row-g">
              <Checkbox label="On" checked={!!tr.on} disabled={!admin} onChange={(_, x) => setTr({ ...tr, on: !!x.checked })} />
              <Select value={tr.mode} disabled={!admin} onChange={(_, x) => setTr({ ...tr, mode: x.value })}><option value="log">log only</option><option value="enforce">enforce</option></Select>
              {D.length ? <Select value={String(tr.list ?? D[0].id)} disabled={!admin} title="The dynamic list it fills" onChange={(_, x) => setTr({ ...tr, list: +x.value })}>{D.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}</Select>
                : admin && <Button size="small" onClick={() => openListForm({ kind: 'dynamic', name: 'Port scanners' })}>+ dynamic list</Button>}
              <label className="muted small row-g">over <Input type="number" min={2} max={1000} value={String(tr.n)} disabled={!admin} style={{ width: '5.5em' }} onChange={(_, x) => setTr({ ...tr, n: x.value })} /> closed ports/min</label>
              <label className="muted small row-g">for <Input type="number" min={60} max={2592000} value={String(tr.secs)} disabled={!admin} style={{ width: '7.5em' }} onChange={(_, x) => setTr({ ...tr, secs: x.value })} /> s</label>
              <Tooltip content="Ports nothing listens on: one touch is enough" relationship="description"><Input className="mono" placeholder="decoy ports: 23, 445, 3389" value={tr.decoys ?? ''} disabled={!admin} style={{ width: '15em' }} onChange={(_, x) => setTr({ ...tr, decoys: x.value })} /></Tooltip>
              {admin && <Button appearance="primary" size="small" disabled={tr.on && !D.length} onClick={() => void saveTrap()}>Save</Button>}
            </div>
          )}
        </div>
        <div className="box">
          <div className="row-g"><b>Auto-escalation</b><Lb on={!!es0.on} t={es0.on ? 'on' : 'off'} /></div>
          <div className="muted small">An IP banned again and again (CrowdSec on the edge nodes, dynamic lists on the port proxies) gets a long ban from the board on every layer.</div>
          <div className="row-g">
            <Checkbox label="On" checked={!!es.on} disabled={!admin} onChange={(_, x) => setEs({ ...es, on: !!x.checked })} />
            <label className="muted small row-g">after <Input type="number" min={2} max={50} value={String(es.times)} disabled={!admin} style={{ width: '5em' }} onChange={(_, x) => setEs({ ...es, times: x.value })} /> bans</label>
            <label className="muted small row-g">within <Input type="number" min={1} max={90} value={String(es.days)} disabled={!admin} style={{ width: '5em' }} onChange={(_, x) => setEs({ ...es, days: x.value })} /> days</label>
            <label className="muted small row-g">ban for <Select value={es.dur} disabled={!admin} onChange={(_, x) => setEs({ ...es, dur: x.value })}>{Object.entries(WDUR).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</Select></label>
            {admin && <Button appearance="primary" size="small" onClick={() => void saveEsc()}>Save</Button>}
          </div>
        </div>
        <div className="box">
          <div className="row-g"><b>Cloudflare Under Attack</b><Lb on={!!ua.on} t={ua.on ? `on${ua.until ? ` · until ${new Date(ua.until * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : ''}` : 'off'} />
            {(sc0.hours || (sc0.days ?? []).length > 0) && <span className="muted small">scheduled {[sc0.hours, (sc0.days ?? []).join('/')].filter(Boolean).join(' ')}</span>}</div>
          <div className="muted small">Every visitor gets Cloudflare's browser check first. For a flood the rules can't keep up with; API clients break while it's on. Needs the token permission Zone Settings: Edit.</div>
          {!cfon(w) ? <div className="muted small">Needs Cloudflare (zone ID, account ID, API token).</div> : admin && (
            <>
              <div className="row-g">
                {ua.on ? <Button onClick={() => void uaSet(false)}>Turn off</Button> : <>
                  <Select value={um} onChange={(_, x) => setUm(x.value)}><option value="30">for 30 min</option><option value="60">for 1 hour</option><option value="240">for 4 hours</option><option value="0">until turned off</option></Select>
                  <Button className="danger" onClick={() => void uaSet(true)}>Turn on</Button></>}
              </div>
              <div className="row-g">
                <span className="muted small">Schedule</span>
                <Tooltip content="Hours it's on (board time)" relationship="description"><Input className="mono" placeholder="22:00-06:00" value={sc.hours} style={{ width: '9em' }} onChange={(_, x) => setSc({ ...sc, hours: x.value })} /></Tooltip>
                <span className="rseg">{WDAY.map((d) => <button key={d} type="button" className={sc.days.includes(d) ? 'on' : ''} aria-pressed={sc.days.includes(d)}
                  onClick={() => setSc({ ...sc, days: sc.days.includes(d) ? sc.days.filter((x) => x !== d) : [...sc.days, d] })}>{d}</button>)}</span>
                <Button size="small" onClick={() => void saveSch()}>Save schedule</Button>
              </div>
            </>
          )}
        </div>
      </div>
    </>
  );
}
