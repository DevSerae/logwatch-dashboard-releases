import { useEffect, useMemo, useState } from 'react';
import { Button, FluentProvider, Input, Spinner } from '@fluentui/react-components';
import { KeyRegular, PersonRegular, ShieldKeyholeRegular, ErrorCircleRegular } from '@fluentui/react-icons';
import { api, ApiError } from '../api';
import { applyPrefs, fluentTheme, resolveTheme, accentOf } from '../theme';
import { store } from '../store';
import { Logo } from '../components/Logo';

type Info = { title: string; configured: boolean; providers: { id: string; label: string; kind: string }[]; errors: Record<string, string>;
  insecure: boolean; version: string; mfa_pending: boolean };

/** Sign-in page: password (+ second factor) and SSO buttons. Lives outside the shell. */
export function Login() {
  const prefs = store.get().prefs;
  const resolved = resolveTheme(prefs.theme, null);
  const theme = useMemo(() => fluentTheme(resolved, accentOf(prefs, null), null), [resolved, prefs]);
  useEffect(() => applyPrefs(prefs, resolved, null), [prefs, resolved]);

  const qs = new URLSearchParams(location.search);
  const next = qs.get('next') || '/';
  const [info, setInfo] = useState<Info | null>(null);
  const [step, setStep] = useState<'pw' | 'mfa'>(qs.get('step') === 'mfa' ? 'mfa' : 'pw');
  const [user, setUser] = useState(''); const [pw, setPw] = useState(''); const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    api.get<Info>('/api/public/login').then((i) => {
      setInfo(i);
      if (!i.configured) location.href = '/setup';
      if (step === 'mfa' && !i.mfa_pending) setStep('pw');
      const e = qs.get('err'); if (e) setErr(i.errors[e] ?? e);
      if (i.insecure) setErr(i.errors.insecure);
    }, (e: Error) => setErr(e.message));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr('');
    try {
      const r = step === 'pw' ? await api.form<{ step?: string; next?: string }>('/login', { username: user, password: pw, next })
        : await api.form<{ next?: string }>('/login/mfa', { code, next });
      if ((r as { step?: string }).step === 'mfa') { setStep('mfa'); setBusy(false); return; }
      location.href = r.next || next;
    } catch (x) {
      const d = x instanceof ApiError ? (x.data as { err?: string }) : {};
      if (d?.err === 'expired') { setStep('pw'); setCode(''); }
      setErr((x as Error).message); setBusy(false);
    }
  };

  const title = info?.title && !/^logwatch( dashboard)?$/i.test(info.title) ? info.title : 'Logwatch';
  return (
    <FluentProvider theme={theme} className="root-provider">
      <div className="login">
        <form className="login-card" onSubmit={submit}>
          <div className="login-brand"><Logo size={40} /><div><b>{title}</b><span>{info?.version ? `v${info.version}` : ''}</span></div></div>
          {step === 'pw' ? (
            <>
              <h1>Sign in</h1>
              <label>Username<Input autoFocus autoComplete="username" contentBefore={<PersonRegular />} value={user} onChange={(_, d) => setUser(d.value)} /></label>
              <label>Password<Input type="password" autoComplete="current-password" contentBefore={<KeyRegular />} value={pw} onChange={(_, d) => setPw(d.value)} /></label>
            </>
          ) : (
            <>
              <h1>Two-step check</h1>
              <p className="login-note">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
              <label>Code<Input autoFocus autoComplete="one-time-code" inputMode="text" contentBefore={<ShieldKeyholeRegular />} value={code} onChange={(_, d) => setCode(d.value)} /></label>
            </>
          )}
          {err && <div className="login-err"><ErrorCircleRegular />{err}</div>}
          <Button type="submit" appearance="primary" disabled={busy || !info || (step === 'pw' ? !user || !pw : !code.trim())} icon={busy ? <Spinner size="extra-tiny" /> : undefined}>
            {step === 'pw' ? 'Sign in' : 'Verify'}
          </Button>
          {step === 'mfa' && <Button appearance="subtle" onClick={() => { setStep('pw'); setCode(''); setErr(''); }}>Back</Button>}
          {step === 'pw' && !!info?.providers.length && (
            <>
              <div className="login-or"><span>or</span></div>
              {info.providers.map((p) => <a key={p.id} className="login-sso" href={`/auth/sso/${encodeURIComponent(p.id)}?next=${encodeURIComponent(next)}`}>Sign in with {p.label}</a>)}
            </>
          )}
        </form>
      </div>
    </FluentProvider>
  );
}
