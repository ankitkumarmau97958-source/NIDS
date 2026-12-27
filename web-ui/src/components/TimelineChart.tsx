import { useMemo, useRef, useState } from "react";

type Point = { minute: string; n: number };

const H = 180;
const PAD = { top: 10, right: 8, bottom: 22, left: 36 };
const MAX_BINS = 120;

function niceMax(v: number) {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function fmtTime(d: Date, spanMs: number) {
  return spanMs > 36 * 3600e3
    ? d.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + d.toLocaleTimeString([], { hour: "2-digit" })
    : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/** Alerts per time bucket: one series, so one colour and no legend. Gaps are filled with zero
 *  buckets so time reads correctly; long ranges are re-bucketed to at most MAX_BINS bars. */
function bucketize(points: Point[], startMs: number | null, endMs: number) {
  if (!points.length && startMs === null) return { bins: [] as { t: number; n: number }[], step: 60e3 };
  const times = points.map((p) => Date.parse(p.minute));
  const from = Math.floor((startMs ?? Math.min(...times)) / 60e3) * 60e3;
  const to = Math.max(endMs, ...times);
  const minutes = Math.max(1, Math.ceil((to - from) / 60e3) + 1);
  const stepMin = Math.max(1, Math.ceil(minutes / MAX_BINS));
  const step = stepMin * 60e3;
  const count = Math.ceil((to - from + 1) / step);
  const bins = Array.from({ length: count }, (_, i) => ({ t: from + i * step, n: 0 }));
  points.forEach((p, i) => {
    const idx = Math.floor((times[i] - from) / step);
    if (bins[idx]) bins[idx].n += p.n;
  });
  return { bins, step };
}

export function TimelineChart({ data, startMs }: { data: Point[]; startMs: number | null }) {
  const wrap = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<number | null>(null);
  const W = 720;
  const { bins, step } = useMemo(() => bucketize(data, startMs, Date.now()), [data, startMs]);
  const maxN = niceMax(Math.max(0, ...bins.map((b) => b.n)));
  const innerW = W - PAD.left - PAD.right;
  const innerH = H - PAD.top - PAD.bottom;
  const slot = bins.length ? innerW / bins.length : innerW;
  const gap = Math.min(2, slot * 0.25); // 2px surface gap between adjacent bars
  const barW = Math.max(1, slot - gap);
  const y = (n: number) => PAD.top + innerH - (n / maxN) * innerH;
  const ticks = [0, maxN / 2, maxN];
  const span = bins.length ? bins[bins.length - 1].t - bins[0].t : 0;
  const labelEvery = Math.max(1, Math.ceil(bins.length / 6));

  if (!bins.length || bins.every((b) => b.n === 0))
    return <div className="empty" data-testid="timeline-empty">No alerts in this time range</div>;

  const h = hover !== null ? bins[hover] : null;
  return (
    <div className="chart" ref={wrap} data-testid="timeline">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Alerts over time, ${bins.length} buckets`}
        onMouseLeave={() => setHover(null)}>
        <g className="axis">
          {ticks.map((t) => (
            <g key={t}>
              <line className="gridline" x1={PAD.left} x2={W - PAD.right} y1={y(t)} y2={y(t)} />
              <text x={PAD.left - 6} y={y(t) + 4} textAnchor="end">{Number.isInteger(t) ? t : t.toFixed(1)}</text>
            </g>
          ))}
          {bins.map((b, i) =>
            i % labelEvery === 0 ? (
              <text key={b.t} x={PAD.left + i * slot + slot / 2} y={H - 6} textAnchor="middle">
                {fmtTime(new Date(b.t), span)}
              </text>
            ) : null,
          )}
        </g>
        {h && hover !== null && (
          <rect x={PAD.left + hover * slot} y={PAD.top} width={slot} height={innerH} fill="var(--grid)" opacity={0.6} />
        )}
        {bins.map((b, i) => {
          if (!b.n) return null;
          const x = PAD.left + i * slot + gap / 2;
          const top = y(b.n);
          const r = Math.min(4, barW / 2, (PAD.top + innerH - top));
          const base = PAD.top + innerH;
          // rounded data-end (top), square at the baseline
          const d = `M${x},${base} V${top + r} Q${x},${top} ${x + r},${top} H${x + barW - r} Q${x + barW},${top} ${x + barW},${top + r} V${base} Z`;
          return <path key={b.t} d={d} fill="var(--series-1)" />;
        })}
        {/* hit targets larger than the marks: the full column */}
        {bins.map((b, i) => (
          <rect key={`hit-${b.t}`} x={PAD.left + i * slot} y={PAD.top} width={slot} height={innerH} fill="transparent"
            onMouseEnter={() => setHover(i)} />
        ))}
      </svg>
      {h && hover !== null && (
        <div className="tooltip" style={{ left: `${((PAD.left + hover * slot + slot / 2) / W) * 100}%`, top: `${(y(h.n) / H) * 100}%` }}>
          {fmtTime(new Date(h.t), span)}{step > 60e3 ? ` +${Math.round(step / 60e3)}m` : ""} · <b>{h.n}</b> alert{h.n === 1 ? "" : "s"}
        </div>
      )}
    </div>
  );
}
