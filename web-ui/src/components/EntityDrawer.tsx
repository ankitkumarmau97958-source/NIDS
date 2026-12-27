import { useEffect, useMemo, useState } from "react";
import { api, type EntityGraph, type GraphEdge, type GraphNode } from "../api";
import { Risk } from "./IncidentsPage";

const W = 560, H = 420, CX = W / 2, CY = H / 2, R = 165;

function fmtBytes(n: number) {
  return n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(1)} kB` : `${n} B`;
}

// Radial neighbourhood: the host in the middle, peers around it (findings first, clockwise from the top).
// Zone is shape (internal = circle, external = square) and text; findings are a thicker, warm edge with a count label.
export function EntityGraphView({ g, onPivot }: { g: EntityGraph; onPivot: (ip: string) => void }) {
  const [hover, setHover] = useState<GraphEdge | null>(null);
  const peers = g.nodes.filter((n) => !n.center);
  const pos = useMemo(() => {
    const m: Record<string, { x: number; y: number }> = { [g.center]: { x: CX, y: CY } };
    peers.forEach((n, i) => {
      const a = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(1, peers.length);
      m[n.id] = { x: CX + R * Math.cos(a), y: CY + R * Math.sin(a) };
    });
    return m;
  }, [g, peers]);
  const maxEv = Math.max(1, ...g.edges.map((e) => e.events));
  const byId: Record<string, GraphNode> = Object.fromEntries(g.nodes.map((n) => [n.id, n]));
  return (
    <div className="graph-wrap">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Peers of ${g.center}`} data-testid="entity-graph">
        {g.edges.map((e) => {
          const a = pos[e.source], b = pos[e.target];
          const w = 1.5 + 3.5 * Math.log1p(e.events) / Math.log1p(maxEv);
          return (
            <g key={e.target} data-testid="graph-edge" data-target={e.target} data-findings={e.findings}
              onMouseEnter={() => setHover(e)} onMouseLeave={() => setHover(null)}>
              <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className={e.findings ? "edge edge-finding" : "edge"} strokeWidth={w} />
              <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="transparent" strokeWidth={14} />
              {e.findings > 0 && (
                <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 4} className="edge-label" textAnchor="middle">{e.findings}</text>
              )}
            </g>
          );
        })}
        {g.nodes.map((n) => {
          const p = pos[n.id];
          const ext = n.zone === "external";
          const r = n.center ? 12 : 8;
          return (
            <g key={n.id} className={`node ${n.center ? "node-center" : ""}`} data-testid="graph-node" data-ip={n.id}
              onClick={() => !n.center && onPivot(n.id)} style={{ cursor: n.center ? "default" : "pointer" }}>
              {ext ? <rect x={p.x - r} y={p.y - r} width={2 * r} height={2 * r} rx={3} className="node-ext" />
                : <circle cx={p.x} cy={p.y} r={r} className="node-int" />}
              <text x={p.x} y={p.y + r + 13} textAnchor="middle" className="node-label">{n.id}</text>
              <title>{`${n.id} (${n.zone}${n.hostname ? `, ${n.hostname}` : ""}) - ${n.events} events${n.findings ? `, ${n.findings} findings` : ""}`}</title>
            </g>
          );
        })}
      </svg>
      <div className="graph-legend muted">
        <span><svg width="12" height="12" aria-hidden><circle cx="6" cy="6" r="5" className="node-int" /></svg> internal</span>
        <span><svg width="12" height="12" aria-hidden><rect x="1" y="1" width="10" height="10" rx="2" className="node-ext" /></svg> external</span>
        <span><svg width="22" height="8" aria-hidden><line x1="0" y1="4" x2="22" y2="4" className="edge edge-finding" strokeWidth="3" /></svg> with findings (count)</span>
        <span>edge width: events · click a peer to pivot</span>
      </div>
      <div className="graph-tip" data-testid="graph-tip" aria-live="polite">
        {hover ? <>
          <b className="mono">{hover.target}</b> ({byId[hover.target]?.zone}) · {hover.events} events, {hover.findings} findings ·
          sent {fmtBytes(hover.bytes_sent)}, received {fmtBytes(hover.bytes_received)} · ports {hover.ports.join(", ") || "-"}
        </> : <span className="muted">Hover an edge for its details</span>}
      </div>
    </div>
  );
}

export function EntityDrawer({ ip, onClose }: { ip: string; onClose: () => void }) {
  const [cur, setCur] = useState(ip);
  const [hours, setHours] = useState(24);
  const [g, setG] = useState<EntityGraph | null>(null);
  const [error, setError] = useState("");
  const [trail, setTrail] = useState<string[]>([]);

  useEffect(() => {
    setG(null);
    api.entity(cur, hours).then((x) => { setG(x); setError(""); }).catch((e) => setError((e as Error).message));
  }, [cur, hours]);
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);

  function pivot(next: string) {
    setTrail((t) => [...t, cur]);
    setCur(next);
  }

  const center = g?.nodes.find((n) => n.center);
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer drawer-wide" role="dialog" aria-label="Entity" data-testid="entity-drawer" data-ip={cur}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <h3 style={{ flex: 1 }} className="mono">{cur}</h3>
          {trail.length > 0 && <button className="btn" onClick={() => { setCur(trail[trail.length - 1]); setTrail(trail.slice(0, -1)); }}
            data-testid="entity-back">Back to {trail[trail.length - 1]}</button>}
          <button className="btn" onClick={onClose} aria-label="Close">Close</button>
        </div>
        <div className="seg" role="group" aria-label="Time window">
          {[1, 24, 168].map((h) => <button key={h} aria-pressed={hours === h} onClick={() => setHours(h)}>{h === 168 ? "7 d" : `${h} h`}</button>)}
        </div>
        {error && <div className="error">{error}</div>}
        {!g && !error && <div className="muted">Loading…</div>}
        {g && center && (
          <>
            <dl className="kv">
              <dt>Zone</dt><dd><span className={`zone zone-${center.zone}`}>{center.zone}</span></dd>
              {center.hostname && <><dt>Asset</dt><dd>{center.hostname}{center.criticality ? ` · ${center.criticality}` : ""}</dd></>}
              {center.country && <><dt>Country</dt><dd>{center.country}</dd></>}
              <dt>Activity</dt><dd data-testid="entity-summary">{center.events} events, {g.alerts} alerts, {g.edges.length} peers ({g.hours} h)</dd>
            </dl>
            {g.edges.length ? <EntityGraphView g={g} onPivot={pivot} /> : <div className="empty">No traffic in this window</div>}
            {g.incidents.length > 0 && (
              <div>
                <h2 className="section-title">Incidents</h2>
                <ul className="occ" data-testid="entity-incidents">
                  {g.incidents.map((i) => <li key={i.id}><Risk value={i.risk} /> {i.title}</li>)}
                </ul>
              </div>
            )}
            <div>
              <h2 className="section-title">Peers</h2>
              <table className="compact" data-testid="entity-peers">
                <thead><tr><th>Peer</th><th>Zone</th><th style={{ textAlign: "right" }}>Events</th><th style={{ textAlign: "right" }}>Findings</th>
                  <th style={{ textAlign: "right" }}>Sent</th><th style={{ textAlign: "right" }}>Received</th><th>Ports</th></tr></thead>
                <tbody>
                  {g.edges.map((e) => (
                    <tr key={e.target} data-testid="entity-peer" data-ip={e.target}>
                      <td className="mono"><button className="linkish" onClick={() => pivot(e.target)}>{e.target}</button></td>
                      <td>{g.nodes.find((n) => n.id === e.target)?.zone}</td>
                      <td className="mono" style={{ textAlign: "right" }}>{e.events}</td>
                      <td className="mono" style={{ textAlign: "right" }}>{e.findings}</td>
                      <td className="mono" style={{ textAlign: "right" }}>{fmtBytes(e.bytes_sent)}</td>
                      <td className="mono" style={{ textAlign: "right" }}>{fmtBytes(e.bytes_received)}</td>
                      <td className="mono">{e.ports.join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </aside>
    </>
  );
}
