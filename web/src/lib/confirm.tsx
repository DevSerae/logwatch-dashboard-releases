import { useSyncExternalStore, type ReactNode } from 'react';
import { Button, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle } from '@fluentui/react-components';

type Ask = { title: string; body?: ReactNode; ok?: string; cancel?: string; danger?: boolean; warn?: string; resolve: (v: boolean) => void };
let cur: Ask | null = null;
const ls = new Set<() => void>();
const set = (a: Ask | null) => { cur = a; for (const l of ls) l(); };

/** A yes/no dialog. cancel: '' = an OK-only notice. Resolves true on OK. */
export function confirm(o: Omit<Ask, 'resolve'>): Promise<boolean> {
  cur?.resolve(false);
  return new Promise((resolve) => set({ ...o, resolve }));
}
export const notice = (title: string, body?: ReactNode) => confirm({ title, body, ok: 'OK', cancel: '' });

export function ConfirmHost() {
  const a = useSyncExternalStore((l) => { ls.add(l); return () => { ls.delete(l); }; }, () => cur);
  if (!a) return null;
  const done = (v: boolean) => { set(null); a.resolve(v); };
  return (
    <Dialog open onOpenChange={(_, d) => { if (!d.open) done(false); }}>
      <DialogSurface style={{ maxWidth: 480 }}>
        <DialogBody>
          <DialogTitle>{a.title}</DialogTitle>
          {(a.body || a.warn) && <DialogContent className="dlg-text">{a.body}{a.warn && <div className="dlg-warn">{a.warn}</div>}</DialogContent>}
          <DialogActions>
            {a.cancel !== '' && <Button appearance="secondary" onClick={() => done(false)}>{a.cancel ?? 'Cancel'}</Button>}
            <Button appearance="primary" className={a.danger ? 'danger' : undefined} onClick={() => done(true)} autoFocus>{a.ok ?? 'OK'}</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
