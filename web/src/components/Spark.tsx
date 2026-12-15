/** Tiny line chart for KPI tiles. */
export function Spark({ values, className = 'spark' }: { values: number[]; className?: string }) {
  if (values.length < 2) return null;
  const max = Math.max(...values, 1), w = 100, h = 28;
  const pts = values.map((v, i) => `${(i / (values.length - 1)) * w},${h - (v / max) * (h - 2) - 1}`);
  return (
    <svg className={className} viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" aria-hidden="true">
      <path d={`M0,${h} L${pts.join(' L')} L${w},${h} Z`} className="sp-fill" />
      <path d={`M${pts.join(' L')}`} className="sp-line" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}
