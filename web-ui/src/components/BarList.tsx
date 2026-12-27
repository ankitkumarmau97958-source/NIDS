import { useState } from "react";

export type BarItem = { key: string; label: string; n: number; title?: string };

/** Ranked horizontal bars (one series): label + value as text, bar as the visual magnitude. */
export function BarList({ items, total, testId, onSelect }: {
  items: BarItem[]; total: number; testId: string; onSelect?: (key: string) => void;
}) {
  const [hover, setHover] = useState<string | null>(null);
  const max = Math.max(1, ...items.map((i) => i.n));
  if (!items.length) return <div className="empty">No data</div>;
  return (
    <div className="barlist" data-testid={testId}>
      {items.map((it) => (
        <div key={it.key} className="barrow" title={it.title ?? it.label}
          onMouseEnter={() => setHover(it.key)} onMouseLeave={() => setHover(null)}
          onClick={() => onSelect?.(it.key)} style={{ cursor: onSelect ? "pointer" : undefined }}>
          <span className="name">{it.label}</span>
          <span className="val">{it.n}</span>
          <div className="track"><div className="bar" style={{ width: `${(it.n / max) * 100}%` }} /></div>
          {hover === it.key && (
            <div className="tooltip" style={{ left: "50%", top: 0 }}>
              <b>{it.n}</b> alerts · {total ? ((it.n / total) * 100).toFixed(1) : 0}% of total
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
