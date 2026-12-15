import { useEffect, useState } from 'react';
import { Button, Checkbox, Dropdown, Input, Menu, MenuItem, MenuList, MenuPopover, MenuTrigger, Option, Spinner, Switch } from '@fluentui/react-components';
import { AddRegular, MoreHorizontalRegular, PersonRegular, ShieldCheckmarkRegular } from '@fluentui/react-icons';
import { ago, api } from '../api';
import { confirm } from '../lib/confirm';
import { toast } from '../addons/host';
import { store, useStore } from '../store';
import { Copy } from '../tabs/features/Features';
import { Group, Row } from './ui';

type U = { name: string; email: string; role: string; totp_on: number; disabled: number; created: number; last_login: number | null;
  last_ip: string; last_via: string; recovery_left: number; has_pw: boolean };
type P = { id: string; kind: string; label: string; client_id: string; issuer: string; auto_role: string; domains: string;
  trust_email: number; enabled: number; has_secret: boolean; redirect: string };
type Preset = { label: string; console?: string };
type St = { users: U[]; policy: Record<string, any>; presets: Record<string, Preset>; base: string; roles: string[]; min_pw: number; providers: P[] };

const OPEN = ['google', 'github', 'discord'];
const blankP = (kind = 'microsoft') => ({ kind, id: '', label: '', client_id: '', client_secret: '', issuer: '', auto_role: '', domains: '', trust_email: false });

/** Board accounts, the sign-in policy (MFA required, public URL) and single sign-on providers. Admins only. */
export function Users() {
  const me = useStore((s) => s.me)!;
  const [st, setSt] = useState<St | null>(null);
  const [err, setErr] = useState('');
  const [add, setAdd] = useState<{ name: string; email: string; role: string; password: string } | null>(null);
  const [pol, setPol] = useState<{ mfa: boolean; url: string } | null>(null);
  const [sso, setSso] = useState<ReturnType<typeof blankP> | null>(null);

  const load = () => api.get<St>('/api/users').then((r) => { setSt(r); setPol({ mfa: !!r.policy.mfa_required, url: r.policy.public_url ?? '' }); setErr(''); }, (e) => setErr(e.message));
  useEffect(() => { void load(); }, []);

  const op = async (body: Record<string, string | boolean>, after?: () => void) => {
    try {
      const r = await api.form<{ msg: string; signed_out?: boolean }>('/users', body);
      if (r.signed_out) { location.href = '/login'; return; }
      toast(r.msg, 'success'); after?.(); await load(); void store.loadMe();
      return true;
    } catch (e) { toast((e as Error).message, 'error'); return false; }
  };
  const ask = async (title: string, body: string, b: Record<string, string>, ok = 'OK') => { if (await confirm({ title, body, ok, danger: true })) void op(b); };
  const prompt = async (title: string, field: 'email' | 'password', name: string, cur = '') => {
    let v = cur;
    const yes = await confirm({ title, ok: 'Save', body: <Input type={field === 'password' ? 'password' : 'email'} defaultValue={cur} style={{ width: '100%' }}
      placeholder={field === 'password' ? `${st?.min_pw ?? 12}+ characters` : 'name@example.com'} onChange={(_, d) => { v = d.value; }} /> });
    if (yes) void op({ op: field, name, [field]: v });
  };

  if (err) return <div className="msg-err">{err}</div>;
  if (!st || !pol) return <Spinner size="small" />;
  const preset = sso ? st.presets[sso.kind] : null;

  return (
    <>
      <Group title="Users" extra={<span className="h-actions"><Button size="small" icon={<AddRegular />} onClick={() => setAdd({ name: '', email: '', role: 'auditor', password: '' })}>Add user</Button></span>}>
        {add && (
          <div className="usr-add">
            <Input placeholder="Name" value={add.name} onChange={(_, d) => setAdd({ ...add, name: d.value })} />
            <Input placeholder="E-mail (for single sign-on)" value={add.email} onChange={(_, d) => setAdd({ ...add, email: d.value })} />
            <Dropdown value={add.role} selectedOptions={[add.role]} onOptionSelect={(_, d) => setAdd({ ...add, role: d.optionValue! })}>
              {st.roles.map((r) => <Option key={r} value={r}>{r}</Option>)}
            </Dropdown>
            <Input type="password" placeholder={`Password (empty = SSO only)`} value={add.password} onChange={(_, d) => setAdd({ ...add, password: d.value })} />
            <div className="usr-add-b">
              <Button appearance="primary" disabled={!add.name} onClick={() => op({ op: 'add', ...add }, () => setAdd(null))}>Add</Button>
              <Button appearance="subtle" onClick={() => setAdd(null)}>Cancel</Button>
            </div>
          </div>
        )}
        {st.users.map((u) => {
          const self = u.name.toLowerCase() === me.name.toLowerCase();
          return (
            <div key={u.name} className={`set-row usr${u.disabled ? ' off' : ''}`}>
              <span className="usr-ico"><PersonRegular /></span>
              <div className="set-l">
                <div className="t">{u.name}{self && <span className="pill">you</span>}{u.disabled ? <span className="pill bad">disabled</span> : null}
                  {u.totp_on ? <span className="pill ok" title="MFA on"><ShieldCheckmarkRegular /> MFA</span> : null}</div>
                <div className="h">{[u.email, u.has_pw ? 'password' : 'SSO only', u.last_login ? `last sign-in ${ago(u.last_login)}${u.last_via ? ` (${u.last_via})` : ''}` : 'never signed in'].filter(Boolean).join(' · ')}</div>
              </div>
              <div className="set-c">
                <Dropdown size="small" className="usr-role" value={u.role} selectedOptions={[u.role]}
                  onOptionSelect={(_, d) => { if (d.optionValue && d.optionValue !== u.role) void op({ op: 'role', name: u.name, role: d.optionValue }); }}>
                  {st.roles.map((r) => <Option key={r} value={r}>{r}</Option>)}
                </Dropdown>
                <Menu>
                  <MenuTrigger disableButtonEnhancement><Button size="small" appearance="subtle" icon={<MoreHorizontalRegular />} aria-label="More" /></MenuTrigger>
                  <MenuPopover><MenuList>
                    <MenuItem onClick={() => prompt(`E-mail of ${u.name}`, 'email', u.name, u.email)}>Change e-mail…</MenuItem>
                    <MenuItem onClick={() => prompt(`New password for ${u.name}`, 'password', u.name)}>Set password…</MenuItem>
                    {u.totp_on ? <MenuItem onClick={() => ask(`Reset MFA of ${u.name}?`, 'They set it up again at their next sign-in.', { op: 'mfa_reset', name: u.name }, 'Reset')}>Reset MFA</MenuItem> : null}
                    <MenuItem onClick={() => ask(`Sign ${u.name} out everywhere?`, 'Every session of this account ends.', { op: 'signout', name: u.name }, 'Sign out')}>Sign out everywhere</MenuItem>
                    <MenuItem onClick={() => (u.disabled ? op({ op: 'enable', name: u.name }) : ask(`Disable ${u.name}?`, 'They can no longer sign in; their sessions end.', { op: 'disable', name: u.name }, 'Disable'))}>{u.disabled ? 'Enable' : 'Disable'}</MenuItem>
                    <MenuItem onClick={() => ask(`Delete ${u.name}?`, 'The account is removed. This cannot be undone.', { op: 'delete', name: u.name }, 'Delete')}>Delete…</MenuItem>
                  </MenuList></MenuPopover>
                </Menu>
              </div>
            </div>
          );
        })}
        {!st.users.length && <div className="set-empty">No board accounts. The first one is made on the setup page.</div>}
      </Group>

      <Group title="Sign-in policy">
        <Row label="Require MFA for password sign-in" hint="Users without it set it up at their next sign-in. Single sign-on users are not asked (their provider handles it).">
          <Switch checked={pol.mfa} onChange={(_, d) => setPol({ ...pol, mfa: d.checked })} />
        </Row>
        <Row label="Board URL" hint="The address people use. Single sign-on redirect URIs are built from it; empty = the address of this request.">
          <Input className="usr-url" placeholder={st.base} value={pol.url} onChange={(_, d) => setPol({ ...pol, url: d.value })} />
        </Row>
        <div className="set-actions"><span className="spacer" />
          <Button appearance="primary" disabled={pol.mfa === !!st.policy.mfa_required && pol.url === (st.policy.public_url ?? '')}
            onClick={() => op({ op: 'policy', mfa_required: pol.mfa, public_url: pol.url })}>Save</Button>
        </div>
      </Group>

      <Group title="Single sign-on" extra={<span className="h-actions"><Button size="small" icon={<AddRegular />} onClick={() => setSso(blankP())}>Add provider</Button></span>}>
        {st.providers.map((p) => (
          <div key={p.id} className="set-row">
            <div className="set-l">
              <div className="t">{p.label}<span className="muted small">{st.presets[p.kind]?.label ?? p.kind}</span>{!p.enabled && <span className="pill">off</span>}</div>
              <div className="h">{p.auto_role ? `New users become ${p.auto_role}${p.domains ? ` (only ${p.domains})` : ''}` : 'Existing users only (matched by e-mail)'}</div>
              <div className="h">Redirect URI: <Copy text={p.redirect} /></div>
            </div>
            <div className="set-c">
              <Switch checked={!!p.enabled} onChange={(_, d) => op({ op: d.checked ? 'sso_on' : 'sso_off', id: p.id })} />
              <Button size="small" onClick={() => setSso({ ...blankP(p.kind), ...p, client_secret: '', trust_email: !!p.trust_email })}>Edit</Button>
              <Button size="small" appearance="subtle" onClick={() => ask(`Remove ${p.label}?`, 'People can no longer sign in with it.', { op: 'sso_delete', id: p.id }, 'Remove')}>Remove</Button>
            </div>
          </div>
        ))}
        {!st.providers.length && !sso && <div className="set-empty">Let people sign in with Microsoft, Google, GitHub, Discord or any OpenID Connect provider.</div>}
        {sso && preset && (
          <div className="usr-sso">
            <div className="usr-sso-g">
              <label>Provider<Dropdown value={preset.label} selectedOptions={[sso.kind]} onOptionSelect={(_, d) => setSso({ ...sso, kind: d.optionValue! })}>
                {Object.entries(st.presets).map(([k, v]) => <Option key={k} value={k}>{v.label}</Option>)}
              </Dropdown></label>
              <label>ID (in the redirect URI)<Input placeholder={sso.kind} value={sso.id} onChange={(_, d) => setSso({ ...sso, id: d.value })} /></label>
              <label>Button label<Input placeholder={preset.label} value={sso.label} onChange={(_, d) => setSso({ ...sso, label: d.value })} /></label>
              {(sso.kind === 'microsoft' || sso.kind === 'oidc') && <label>{sso.kind === 'microsoft' ? 'Tenant ID or domain' : 'Issuer URL'}
                <Input placeholder={sso.kind === 'microsoft' ? 'contoso.onmicrosoft.com' : 'https://auth.example.com/application/o/logwatch'} value={sso.issuer} onChange={(_, d) => setSso({ ...sso, issuer: d.value })} /></label>}
              <label>Client ID<Input value={sso.client_id} onChange={(_, d) => setSso({ ...sso, client_id: d.value })} /></label>
              <label>Client secret<Input type="password" placeholder={st.providers.some((p) => p.id === (sso.id || sso.kind) && p.has_secret) ? 'unchanged' : ''} value={sso.client_secret} onChange={(_, d) => setSso({ ...sso, client_secret: d.value })} /></label>
              <label>First sign-in of an unknown e-mail<Dropdown value={sso.auto_role ? `create as ${sso.auto_role}` : 'refuse'} selectedOptions={[sso.auto_role]} onOptionSelect={(_, d) => setSso({ ...sso, auto_role: d.optionValue ?? '' })}>
                <Option value="">refuse</Option>{st.roles.map((r) => <Option key={r} value={r} text={`create as ${r}`}>create as {r}</Option>)}
              </Dropdown></label>
              {sso.auto_role && <label>Only these e-mail domains{OPEN.includes(sso.kind) ? ' (required)' : ''}<Input placeholder="example.com, example.org" value={sso.domains} onChange={(_, d) => setSso({ ...sso, domains: d.value })} /></label>}
            </div>
            {sso.kind === 'oidc' && <Checkbox label="Accept e-mails the provider doesn't mark as verified" checked={sso.trust_email} onChange={(_, d) => setSso({ ...sso, trust_email: !!d.checked })} />}
            <div className="h">Redirect URI to register: <Copy text={`${st.base}/auth/sso/${sso.id || sso.kind}/callback`} />
              {preset.console && <> · <a className="lnk" href={preset.console} target="_blank" rel="noreferrer">open the {preset.label} console</a></>}</div>
            <div className="usr-add-b">
              <Button appearance="primary" disabled={!sso.client_id} onClick={() => op({ op: 'sso_save', ...sso }, () => setSso(null))}>Save</Button>
              <Button appearance="subtle" onClick={() => setSso(null)}>Cancel</Button>
            </div>
          </div>
        )}
      </Group>
    </>
  );
}
