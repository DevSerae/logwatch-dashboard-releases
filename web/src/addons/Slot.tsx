import { Component, useEffect, useLayoutEffect, useRef, type ErrorInfo, type ReactNode } from 'react';
import { useParams, useSearchParams } from 'react-router';
import { Button } from '@fluentui/react-components';
import { DismissRegular, PuzzlePieceRegular, ShieldErrorRegular } from '@fluentui/react-icons';
import { addonState, exitSafeMode, fileUrl, useAddons, type Renderable } from './host';
import { TopBar } from '../components/TopBar';
import type { PageProps } from '../App';

// React side of the add-on host: every piece of extension UI renders through <Contribution>, which isolates it
// behind an error boundary so a broken extension shows a small notice instead of taking the page down.

class Boundary extends Component<{ addon: string; fallback?: ReactNode; children: ReactNode }, { err: Error | null }> {
  state = { err: null as Error | null };
  static getDerivedStateFromError(err: Error) { return { err }; }
  componentDidCatch(err: Error, info: ErrorInfo) { console.error(`[addon ${this.props.addon}] render failed`, err, info.componentStack); }
  render() {
    if (!this.state.err) return this.props.children;
    if (this.props.fallback !== undefined) return this.props.fallback;
    const name = addonState().list.find((a) => a.id === this.props.addon)?.name ?? this.props.addon;
    return <span className="addon-err" title={this.state.err.message}><ShieldErrorRegular /> {name} hit an error</span>;
  }
}

function Mount<C>({ mount, ctx }: { mount: NonNullable<Renderable<C>['mount']>; ctx: C }) {
  const el = useRef<HTMLDivElement>(null);
  const ctxRef = useRef(ctx);
  ctxRef.current = ctx;
  useLayoutEffect(() => {
    const off = el.current ? mount(el.current, ctxRef.current) : undefined;
    return () => { if (typeof off === 'function') off(); if (el.current) el.current.replaceChildren(); };
  }, [mount]);
  return <div ref={el} className="addon-mount" />;
}

function Inner<C>({ item, ctx }: { item: Renderable<C>; ctx: C }) {
  if (item.mount) return <Mount mount={item.mount} ctx={ctx} />;
  return <>{item.render?.(ctx) ?? null}</>;
}

export function Contribution<C>({ item, ctx, fallback }: { item: Renderable<C> & { addon: string }; ctx: C; fallback?: ReactNode }) {
  return <Boundary addon={item.addon} fallback={fallback}><Inner item={item} ctx={ctx} /></Boundary>;
}

/** Extension UI for a named slot (appbar.end, tab.top …); renders nothing when nobody fills it. */
export function Slot<C>({ name, ctx, className }: { name: string; ctx?: C; className?: string }) {
  const items = useAddons((r) => r.slots).filter((s) => s.slot === name).sort((a, b) => a.order - b.order);
  if (!items.length) return null;
  return <div className={`addon-slot ${className ?? ''}`} data-slot={name}>{items.map((s) => <Contribution key={s.key} item={s} ctx={ctx ?? {}} />)}</div>;
}

/** A region an extension may replace; Logwatch's own UI comes back if the replacement throws. */
export function Replaceable<C>({ region, ctx, children }: { region: string; ctx?: C; children: ReactNode }) {
  const r = useAddons((x) => x.replace).findLast((x) => x.region === region);
  if (!r) return <>{children}</>;
  return <Contribution item={r} ctx={ctx ?? {}} fallback={children} />;
}

/** Icons from add-ons: an inline <svg>, an image file in the add-on, an emoji/text, or a React node. */
export function AddonIcon({ icon, addon }: { icon: unknown; addon: string }) {
  if (icon == null || icon === '') return <PuzzlePieceRegular />;
  if (typeof icon !== 'string') return <>{icon as ReactNode}</>;
  if (icon.trimStart().startsWith('<svg')) return <span className="addon-ico" dangerouslySetInnerHTML={{ __html: icon }} />;
  const a = addonState().list.find((x) => x.id === addon);
  // .svg files are drawn as a mask so they take the text colour, like Logwatch's own icons
  if (a && /\.svg$/i.test(icon)) { const m = `url("${fileUrl(a, icon)}") center / contain no-repeat`; return <span className="addon-ico" style={{ background: 'currentColor', mask: m, WebkitMask: m }} />; }
  if (a && /\.(png|jpe?g|gif|webp)$/i.test(icon)) return <img className="addon-ico" src={fileUrl(a, icon)} alt="" />;
  return <span className="addon-ico">{icon}</span>;
}

/** /x/:addon/:page */
export function AddonPage({ collapsed, onToggle }: PageProps) {
  const { addon = '', page = '' } = useParams();
  const [params] = useSearchParams();
  const p = useAddons((r) => r.pages.find((x) => x.addon === addon && x.id === page));
  const loaded = useAddons((r) => r.settled);
  useEffect(() => { if (p) document.title = `${p.title} · Logwatch`; return () => { document.title = 'Logwatch'; }; }, [p]);
  return (
    <>
      <TopBar collapsed={collapsed} onToggle={onToggle} lined><span className="title">{p?.title ?? ''}</span></TopBar>
      <div className="addon-page" data-addon={addon}>
        {p ? <Contribution item={p} ctx={{ params }} />
          : <div className="addon-missing">{loaded ? 'This page belongs to an extension that is turned off or not installed.' : ''}</div>}
      </div>
    </>
  );
}

export function AddonToasts() {
  const toasts = useAddons((r) => r.toasts);
  if (!toasts.length) return null;
  return <div className="addon-toasts">{toasts.map((t) => <div key={t.id} className={`addon-toast ${t.kind}`}>{t.text}</div>)}</div>;
}

export function SafeModeBanner() {
  const safe = useAddons((r) => r.safe);
  const server = useAddons((r) => r.serverSafe);
  if (!safe) return null;
  return (
    <div className="safe-banner">
      <ShieldErrorRegular />
      <span>Safe mode: themes and extensions are off{server ? ' (LOGWATCH_SAFE_MODE is set on the server)' : ' in this tab'}.</span>
      {!server && <Button size="small" appearance="subtle" icon={<DismissRegular />} onClick={exitSafeMode}>Leave safe mode</Button>}
    </div>
  );
}
