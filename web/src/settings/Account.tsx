import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { Button, Input, MessageBar, MessageBarBody } from '@fluentui/react-components';
import { ShieldCheckmarkRegular, KeyRegular, SignOutRegular } from '@fluentui/react-icons';
import { ago, api, ApiError } from '../api';
import { confirm } from '../lib/confirm';
import { store, useStore } from '../store';
import { Copy } from '../tabs/features/Features';
import { Group, Row } from './ui';

type Setup = { secret: string; uri: string; qr: string };
type AcctReply = { ok: boolean; msg?: string; codes?: string[] | null; setup?: Setup | null; signed_out?: boolean };

const VIA: Record<string, string> = { s: 'password', o: 'single sign-on' };

/** Profile, password, MFA (TOTP + recovery codes) and "sign out everywhere" for the signed-in board account. */
export function Account() {
  const me = useStore((s) => s.me)!;
  const pol = useStore((s) => s.policy);
  const minPw = useStore((s) => s.minPw);
  const mustEnroll = useStore((s) => s.mustEnroll);
  const [qs] = useSearchParams();
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [setup, setSetup] = useState<Setup | null>(null);
  const [pw, setPw] = useState({ current: '', new: '', new2: '' });
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState('');

  const run = async (op: string, body: Record<string, string> = {}) => {
    setBusy(op); setMsg(null);
    try {
      const r = await api.form<AcctReply>('/account', { op, ...body });
      if (r.signed_out) { location.href = '/login'; return; }
      if (r.msg) setMsg({ ok: true, text: r.msg });
      if (r.codes) setCodes(r.codes);
      setSetup(r.setup ?? null);
      if (op !== 'mfa_start') setCode('');
      if (op === 'password') setPw({ current: '', new: '', new2: '' });
      await store.loadMe();
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
      const s = (e as ApiError).data?.setup as Setup | undefined;
      if (s) setSetup(s);
    } finally { setBusy(''); }
  };

  if (me.external) {
    return <div className="set-note">You're signed in through {me.email ? 'Cloudflare Access' : 'a trusted network'}, not a board account. Your appearance settings stay in this browser.</div>;
  }
  const pwOk = pw.new.length >= minPw && pw.new === pw.new2 && (!me.has_pw || pw.current);

  return (
    <>
      {(mustEnroll || qs.get('enroll')) && !me.totp_on && (
        <MessageBar intent="warning" className="set-msg"><MessageBarBody>An admin requires two-step sign-in (MFA) for password accounts. Set it up below to continue.</MessageBarBody></MessageBar>
      )}
      {msg && <MessageBar intent={msg.ok ? 'success' : 'error'} className="set-msg"><MessageBarBody>{msg.text}</MessageBarBody></MessageBar>}
      {codes && (
        <Group title="Recovery codes">
          <div className="set-note">Each code signs you in once if you lose your phone. They're shown only now: save them somewhere safe.</div>
          <div className="acct-codes mono">{codes.map((c) => <span key={c}>{c}</span>)}</div>
          <div className="set-actions"><Copy text={codes.join('\n')} /><span className="spacer" /><Button size="small" onClick={() => setCodes(null)}>I saved them</Button></div>
        </Group>
      )}

      <Group title="Profile">
        <Row label="Name"><b>{me.name}</b></Row>
        <Row label="Role" hint={me.role === 'admin' ? 'Can change everything, including users and settings.' : 'Can see the board and handle items, not change settings.'}>{me.role}</Row>
        {me.email && <Row label="E-mail" hint="Single sign-on matches on it. An admin can change it under Users & sign-in.">{me.email}</Row>}
        <Row label="Signed in with">{VIA[me.via] ?? me.via}</Row>
        {me.last_login && <Row label="Last sign-in">{ago(me.last_login)}</Row>}
      </Group>

      <Group title="Password">
        {!me.has_pw && <div className="set-note">This account signs in with single sign-on only. Set a password to also sign in with it.</div>}
        <div className="acct-form">
          {me.has_pw && <Input type="password" placeholder="Current password" autoComplete="current-password" value={pw.current} onChange={(_, d) => setPw({ ...pw, current: d.value })} />}
          <Input type="password" placeholder={`New password (${minPw}+ characters)`} autoComplete="new-password" value={pw.new} onChange={(_, d) => setPw({ ...pw, new: d.value })} />
          <Input type="password" placeholder="New password again" autoComplete="new-password" value={pw.new2} onChange={(_, d) => setPw({ ...pw, new2: d.value })} />
        </div>
        <div className="set-actions">
          <span className="h">{pw.new && pw.new.length < minPw ? `At least ${minPw} characters.` : pw.new2 && pw.new !== pw.new2 ? "The passwords don't match." : 'Changing it signs out your other sessions.'}</span>
          <span className="spacer" />
          <Button appearance="primary" icon={<KeyRegular />} disabled={!pwOk || !!busy} onClick={() => run('password', pw)}>Change password</Button>
        </div>
      </Group>

      <Group title="Two-step sign-in (MFA)">
        <Row label={<><ShieldCheckmarkRegular />{me.totp_on ? 'On' : 'Off'}</>}
          hint={me.totp_on ? `Authenticator app codes at password sign-in. ${me.recovery_left} recovery code${me.recovery_left === 1 ? '' : 's'} left.`
            : 'Ask for a code from an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password…) after the password.'}>
          {!me.totp_on && !setup && <Button appearance="primary" disabled={!!busy} onClick={() => run('mfa_start')}>Set up</Button>}
        </Row>
        {setup && !me.totp_on && (
          <div className="acct-mfa">
            <div className="acct-qr" dangerouslySetInnerHTML={{ __html: setup.qr }} />
            <div className="acct-mfa-r">
              <div>1. Scan the code with your authenticator app, or enter this key by hand:</div>
              <div><Copy text={setup.secret} /></div>
              <div>2. Type the 6-digit code it shows:</div>
              <div className="acct-row">
                <Input value={code} inputMode="numeric" autoComplete="one-time-code" placeholder="123456" onChange={(_, d) => setCode(d.value.trim())}
                  onKeyDown={(e) => { if (e.key === 'Enter' && code) void run('mfa_confirm', { code }); }} />
                <Button appearance="primary" disabled={!code || !!busy} onClick={() => run('mfa_confirm', { code })}>Turn on</Button>
                <Button appearance="subtle" onClick={() => setSetup(null)}>Cancel</Button>
              </div>
            </div>
          </div>
        )}
        {me.totp_on && (
          <div className="set-actions">
            <Input value={code} placeholder="Code or recovery code" autoComplete="one-time-code" onChange={(_, d) => setCode(d.value.trim())} />
            <Button disabled={!code || !!busy} onClick={() => run('recovery', { code })}>New recovery codes</Button>
            <span className="spacer" />
            <Button disabled={!code || !!busy || (pol.mfa_required && me.via === 's')} title={pol.mfa_required ? 'An admin requires MFA' : ''}
              onClick={async () => { if (await confirm({ title: 'Turn off MFA?', body: 'Password sign-in will no longer ask for a code.', ok: 'Turn off', danger: true })) void run('mfa_off', { code }); }}>Turn off</Button>
          </div>
        )}
      </Group>

      <Group title="Sessions">
        <Row label="Sign out everywhere" hint="Ends every session of this account, this browser too.">
          <Button icon={<SignOutRegular />} disabled={!!busy}
            onClick={async () => { if (await confirm({ title: 'Sign out everywhere?', body: 'Every browser signed in to this account has to sign in again.', ok: 'Sign out', danger: true })) void run('signout_all'); }}>Sign out</Button>
        </Row>
      </Group>
    </>
  );
}
