import { useRef, useState, type KeyboardEvent, type PointerEvent } from 'react';

/** Drag handle on the edge of a panel. `grow` = which way a drag to the right changes the width:
 *  1 for a handle on the right edge of a left-anchored panel, -1 for the left edge of a right-anchored one. */
export function Resizer({ value, min, max, grow, onChange, onReset, label, className, style }: {
  value: number; min: number; max: () => number; grow: 1 | -1; onChange: (px: number) => void; onReset: () => void;
  label: string; className?: string; style?: React.CSSProperties;
}) {
  const [on, setOn] = useState(false);
  const start = useRef({ x: 0, v: 0 });
  const clamp = (n: number) => Math.round(Math.max(min, Math.min(max(), n)));
  const down = (e: PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    start.current = { x: e.clientX, v: value };
    setOn(true); document.documentElement.classList.add('resizing');
  };
  const move = (e: PointerEvent<HTMLDivElement>) => { if (on) onChange(clamp(start.current.v + grow * (e.clientX - start.current.x))); };
  const up = () => { setOn(false); document.documentElement.classList.remove('resizing'); };
  const key = (e: KeyboardEvent) => {
    const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
    if (d) { e.preventDefault(); onChange(clamp(value + d * grow * (e.shiftKey ? 64 : 16))); }
  };
  return (
    <div className={`rz${on ? ' on' : ''}${className ? ` ${className}` : ''}`} style={style} role="separator" aria-orientation="vertical" aria-label={label}
      aria-valuenow={Math.round(value)} aria-valuemin={min} tabIndex={0} title="Drag to resize · double-click to reset"
      onPointerDown={down} onPointerMove={move} onPointerUp={up} onPointerCancel={up} onDoubleClick={onReset} onKeyDown={key} />
  );
}

/** A width that survives reloads. null = use the CSS default. */
export function storedWidth(key: string): number | null {
  const n = Number(localStorage.getItem(key));
  return n > 0 ? n : null;
}
export function saveWidth(key: string, n: number | null) {
  if (n == null) localStorage.removeItem(key); else localStorage.setItem(key, String(n));
}
