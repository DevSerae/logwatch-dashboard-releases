import { useEffect, useRef } from 'react';

// The Logwatch mark: a pulse line on the accent tile. Every so often the pulse redraws itself
// (stroke-dashoffset only, skipped with reduced motion), like Synapse's mark spins.
export function Logo({ size = 26, busy }: { size?: number; busy?: boolean }) {
  const el = useRef<SVGSVGElement>(null);
  useEffect(() => {
    const play = () => {
      const s = el.current;
      if (!s || document.hidden || document.documentElement.classList.contains('nomotion')) return;
      s.classList.remove('play'); void s.getBoundingClientRect(); s.classList.add('play');
    };
    const first = setTimeout(play, 900);
    const t = setInterval(play, busy ? 7000 : 16000);
    return () => { clearTimeout(first); clearInterval(t); };
  }, [busy]);
  return (
    <svg ref={el} className="logo" width={size} height={size} viewBox="0 0 24 24" aria-hidden onMouseEnter={(e) => {
      const s = e.currentTarget; if (s.classList.contains('play')) return; s.classList.add('play');
    }} onAnimationEnd={(e) => { if (e.animationName === 'logo-draw') e.currentTarget.classList.remove('play'); }}>
      <rect width="24" height="24" rx="5.6" fill="var(--accent)" />
      <path className="pulse" pathLength={40} transform="translate(4.2 4.2) scale(.65)" d="M2 12.5h4.5L9 6l5.5 12L17 12.5h5"
        fill="none" stroke="#fff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
