import type { ReactNode } from 'react';

/** Page header under the app bar (title, breadcrumbs, page actions). */
export function TopBar({ children, lined }: { collapsed?: boolean; onToggle?: () => void; children?: ReactNode; lined?: boolean }) {
  if (!children) return null;
  return <div className={`topbar${lined ? ' lined' : ''}`}>{children}</div>;
}
