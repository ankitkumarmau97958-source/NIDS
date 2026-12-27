// Severity is a *status*: fixed status colours, always paired with an icon + text label.
const SEV: Record<number, { label: string; color: string; icon: "octagon" | "triangle" | "circle" | "info" }> = {
  1: { label: "High", color: "var(--status-critical)", icon: "octagon" },
  2: { label: "Medium", color: "var(--status-serious)", icon: "triangle" },
  3: { label: "Low", color: "var(--status-warning)", icon: "circle" },
  4: { label: "Info", color: "var(--status-good)", icon: "info" },
};

export function sevLabel(sev: number) {
  return SEV[sev]?.label ?? `Sev ${sev}`;
}

export function SevIcon({ sev, size = 14 }: { sev: number; size?: number }) {
  const s = SEV[sev] ?? SEV[4];
  const common = { fill: s.color, stroke: "none" };
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true">
      {s.icon === "octagon" && <polygon points="5,1 11,1 15,5 15,11 11,15 5,15 1,11 1,5" {...common} />}
      {s.icon === "triangle" && <polygon points="8,1 15.5,14.5 0.5,14.5" {...common} />}
      {s.icon === "circle" && <circle cx="8" cy="8" r="7" {...common} />}
      {s.icon === "info" && <rect x="1" y="1" width="14" height="14" rx="3" {...common} />}
      <text x="8" y={s.icon === "triangle" ? 13 : 12} textAnchor="middle" fontSize="10" fontWeight="700" fill="#fff">
        {s.icon === "info" ? "i" : "!"}
      </text>
    </svg>
  );
}

export function Severity({ sev }: { sev: number }) {
  return (
    <span className="sev" data-sev={sev}>
      <SevIcon sev={sev} />
      {sevLabel(sev)}
    </span>
  );
}
