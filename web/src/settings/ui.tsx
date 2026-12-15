import type { ReactNode } from 'react';

export function Row({ label, hint, children }: { label: ReactNode; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="set-row">
      <div className="set-l"><div className="t">{label}</div>{hint && <div className="h">{hint}</div>}</div>
      <div className="set-c">{children}</div>
    </div>
  );
}

export function Group({ title, children, extra }: { title: string; children: ReactNode; extra?: ReactNode }) {
  return <section className="set-group"><h3>{title}{extra}</h3><div className="set-card">{children}</div></section>;
}
