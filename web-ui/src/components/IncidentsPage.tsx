import { useCallback, useEffect, useState } from "react";
import { api, can, type AttackMatrix, type Incident, type IncidentDetail, type Session } from "../api";
import { CaseDrawer } from "./CasesPage";
import { EntityDrawer } from "./EntityDrawer";
import { ProposeBlock } from "./ResponsePage";
import { Severity } from "./Severity";

const VIEWS: { key: string; label: string; status: ("open" | "closed" | "merged")[] }[] = [
  { key: "open", label: "Open", status: ["open"] },
  { key: "all", label: "All", status: ["open", "closed"] },
  { key: "merged", label: "Merged", status: ["merged"] },
];
const PAGE = 50;

function when(ts: string) {
  return new Date(ts).toLocaleString();
}

// OCSF severity_id (1 informational .. 5 critical) -> the console's alert severity scale (1 high .. 4 info)
const OCSF_SEV: Record<number, number> = { 1: 4, 2: 3, 3: 2, 4: 1, 5: 1, 6: 1 };
const sev = (id: number) => OCSF_SEV[id] ?? 2;

// risk band: the number is always shown; the band word and colour only reinforce it
export function riskBand(r: number): "critical" | "high" | "medium" | "low" {
  return r >= 85 ? "critical" : r >= 70 ? "high" : r >= 40 ? "medium" : "low";
}

export function Risk({ value }: { value: number }) {
  const band = riskBand(value);
  return (
    <span className={`risk risk-${band}`} data-testid="incident-risk" data-risk={value} title={`Risk ${value}/100 (${band})`}>
      <span className="risk-num">{value}</span>
      <span className="risk-track" aria-hidden><span className="risk-fill" style={{ width: `${value}%` }} /></span>
      <span className="risk-band">{band}</span>
    </span>
  );
}

export function IncidentsPage({ session }: { session: Session }) {
  const [view, setView] = useState("open");
  const [search, setSearch] = useState("");
  const [minRisk, setMinRisk] = useState(0);
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<{ total: number; items: Incident[] } | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [matrix, setMatrix] = useState<AttackMatrix | null>(null);
  const status = VIEWS.find((v) => v.key === view)!.status;
  const close = useCallback(() => setSelected(null), []);

  const load = useCallback(() => {
    api.incidents({ status, q: search.trim() || undefined, min_risk: minRisk, limit: PAGE, offset })
      .then((p) => { setPage(p); setError(""); })
      .catch((e) => setError((e as Error).message));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view, search, minRisk, offset]);

  useEffect(() => { setOffset(0); }, [view, search, minRisk]);
  useEffect(() => { load(); const t = setInterval(load, 3000); return () => clearInterval(t); }, [load]);
  useEffect(() => { api.attack().then(setMatrix).catch(() => undefined); }, []);

  return (
    <>
      <section className="card filters" aria-label="Incident filters">
        <div className="seg" role="group" aria-label="Status">
          {VIEWS.map((v) => (
            <button key={v.key} aria-pressed={view === v.key} onClick={() => setView(v.key)}>{v.label}</button>
          ))}
        </div>
        <div className="seg" role="group" aria-label="Minimum risk">
          {[0, 40, 70].map((r) => (
            <button key={r} aria-pressed={minRisk === r} onClick={() => setMinRisk(r)} data-testid={`min-risk-${r}`}>
              {r === 0 ? "Any risk" : `Risk ≥ ${r}`}
            </button>
          ))}
        </div>
        <input type="search" placeholder="Search title, IP, technique or id" aria-label="Search incidents" value={search}
          onChange={(e) => setSearch(e.target.value)} data-testid="incident-search" />
      </section>
      {error && <div className="error">{error}</div>}
      <section className="card" aria-label="Incidents">
        <h2>Incidents {page && <span style={{ textTransform: "none" }}>({page.total})</span>}</h2>
        <div style={{ overflowX: "auto" }}>
          <table data-testid="incident-table">
            <thead><tr>
              <th>Risk</th><th>Incident</th><th>Kill chain</th><th>Primary entity</th>
              <th style={{ textAlign: "right" }}>Findings</th><th>Last activity</th>
            </tr></thead>
            <tbody>
              {page?.items.map((i) => (
                <tr key={i.id} data-testid="incident-row" data-incident-id={i.id} tabIndex={0}
                  onClick={() => setSelected(i.id)} onKeyDown={(e) => e.key === "Enter" && setSelected(i.id)}>
                  <td><Risk value={i.risk} /></td>
                  <td>{i.title}{i.status !== "open" && <span className={`status status-${i.status}`}> {i.status}</span>}</td>
                  <td><Chain tactics={i.tactics} /></td>
                  <td className="mono">{i.primary_entity}</td>
                  <td className="mono" style={{ textAlign: "right" }} data-testid="incident-alerts">{i.alert_count}</td>
                  <td className="mono">{when(i.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {page && !page.items.length && <div className="empty">No incidents in this view</div>}
        </div>
        {page && page.total > PAGE && (
          <div className="pager">
            <span>{offset + 1}–{Math.min(offset + PAGE, page.total)} of {page.total}</span>
            <button className="btn" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Newer</button>
            <button className="btn" disabled={offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>Older</button>
          </div>
        )}
      </section>
      {selected !== null && <IncidentDrawer id={selected} matrix={matrix} session={session} onClose={close} onOpen={setSelected} />}
    </>
  );
}

function Chain({ tactics }: { tactics: string[] }) {
  if (!tactics.length) return <span className="muted">unmapped</span>;
  return (
    <span className="chain" data-testid="incident-tactics">
      {tactics.map((t, n) => <span key={t}>{n > 0 && <span className="muted" aria-hidden> → </span>}<span className="pill">{t}</span></span>)}
    </span>
  );
}

const RISK_PARTS: [keyof IncidentDetail["risk_detail"], string][] = [
  ["base", "Highest severity"], ["stages", "Kill-chain stages"], ["asset", "Asset criticality"],
  ["intel", "Threat intelligence"], ["volume", "Volume"],
];

function IncidentDrawer({ id, matrix, session, onClose, onOpen }:
  { id: string; matrix: AttackMatrix | null; session: Session; onClose: () => void; onOpen: (id: string) => void }) {
  const [inc, setInc] = useState<IncidentDetail | null>(null);
  const [error, setError] = useState("");
  const [caseId, setCaseId] = useState<number | null>(null);
  const closeCase = useCallback(() => setCaseId(null), []);
  const [entity, setEntity] = useState<string | null>(null);
  const closeEntity = useCallback(() => setEntity(null), []);
  const [block, setBlock] = useState<string | null>(null);

  async function openCase() {
    try {
      const c = await api.createCase({ incident_id: id });
      setInc((x) => (x ? { ...x, case_id: c.id } : x));
      setCaseId(c.id);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  useEffect(() => {
    const load = () => api.incident(id).then((d) => { setInc(d); setError(""); }).catch((e) => setError((e as Error).message));
    load();
    const t = setInterval(load, 5000);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => { clearInterval(t); window.removeEventListener("keydown", esc); };
  }, [id, onClose]);

  const seen = new Set(inc?.tactics ?? []);
  const techByTactic: Record<string, Set<string>> = {};
  for (const a of inc?.alerts ?? []) {
    if (a.tactic && a.technique) (techByTactic[a.tactic] ??= new Set()).add(`${a.technique} ${a.technique_name ?? ""}`.trim());
  }
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label="Incident" data-testid="incident-drawer">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <h3 style={{ flex: 1 }}>{inc?.title ?? "Incident"}</h3>
          <button className="btn" onClick={onClose} aria-label="Close">Close</button>
        </div>
        {error && <div className="error">{error}</div>}
        {inc && (
          <>
            {inc.status === "merged" && inc.merged_into && (
              <div className="ok">Merged into <button className="linkish" onClick={() => onOpen(inc.merged_into!)}>{inc.merged_into}</button></div>
            )}
            <div className="triage" data-testid="incident-case">
              {inc.case_id
                ? <button className="btn" onClick={() => setCaseId(inc.case_id!)} data-testid="incident-open-case">Case #{inc.case_id}</button>
                : can(session, "cases:write") && inc.status === "open"
                  ? <button className="btn primary" onClick={openCase} data-testid="incident-create-case">Open a case</button>
                  : <span className="muted">No case</span>}
            </div>
            <dl className="kv">
              <dt>Risk</dt><dd><Risk value={inc.risk} /></dd>
              <dt>Status</dt><dd><span className={`status status-${inc.status}`}>{inc.status}</span></dd>
              <dt>Severity</dt><dd>{inc.severity_id ? <Severity sev={sev(inc.severity_id)} /> : "—"}</dd>
              <dt>First seen</dt><dd className="mono">{when(inc.first_seen)}</dd>
              <dt>Last seen</dt><dd className="mono">{when(inc.last_seen)}</dd>
              <dt>Incident id</dt><dd className="mono">{inc.id}</dd>
            </dl>
            <div>
              <h2 className="section-title">Risk breakdown</h2>
              <table className="compact" data-testid="risk-breakdown">
                <tbody>
                  {RISK_PARTS.map(([k, label]) => (
                    <tr key={k} data-part={k}><td>{label}</td><td className="mono" style={{ textAlign: "right" }}>+{inc.risk_detail[k] ?? 0}</td></tr>
                  ))}
                  <tr><td><b>Total (capped at 100)</b></td><td className="mono" style={{ textAlign: "right" }}><b>{inc.risk}</b></td></tr>
                </tbody>
              </table>
            </div>
            <div>
              <h2 className="section-title">ATT&amp;CK kill chain</h2>
              <ol className="killchain" data-testid="killchain">
                {(matrix?.tactics ?? inc.tactics.map((t) => ({ name: t, id: "" }))).map((t) => (
                  <li key={t.name} className={seen.has(t.name) ? "hit" : ""} data-tactic={t.name} data-hit={seen.has(t.name) ? "1" : "0"}>
                    <span className="kc-name">{seen.has(t.name) ? "● " : ""}{t.name}</span>
                    {t.id && <span className="muted mono"> {t.id}</span>}
                    {techByTactic[t.name] && <div className="kc-tech">{[...techByTactic[t.name]].join(", ")}</div>}
                  </li>
                ))}
              </ol>
            </div>
            <div>
              <h2 className="section-title">Entities ({inc.entities.length})</h2>
              <table className="compact" data-testid="incident-entities">
                <thead><tr><th>Entity</th><th>Zone</th><th>Criticality</th><th style={{ textAlign: "right" }}>Findings</th>{can(session, "response:request") && <th />}</tr></thead>
                <tbody>
                  {inc.entities.map((e) => (
                    <tr key={e.entity} data-testid="incident-entity" data-entity={e.entity}>
                      <td className="mono"><button className="linkish" onClick={() => setEntity(e.entity)}
                        data-testid="incident-entity-pivot">{e.entity}</button>{e.hostname ? <span className="muted"> {e.hostname}</span> : null}</td>
                      <td><span className={`zone zone-${e.zone}`}>{e.zone}</span></td>
                      <td>{e.criticality || "—"}</td>
                      <td className="mono" style={{ textAlign: "right" }}>{e.alerts}</td>
                      {can(session, "response:request") &&
                        <td><button className="btn" onClick={() => setBlock(block === e.entity ? null : e.entity)}
                          data-testid="incident-propose-block">Block…</button></td>}
                    </tr>
                  ))}
                </tbody>
              </table>
              {block && <ProposeBlock key={block} target={block} incidentId={inc.id} />}
            </div>
            <div>
              <h2 className="section-title">Timeline ({inc.alerts.length} findings)</h2>
              <ul className="timeline" data-testid="incident-timeline">
                {inc.alerts.map((a) => (
                  <li key={a.event_uid} data-testid="incident-finding" data-tactic={a.tactic ?? ""}>
                    <span className="mono muted">{new Date(a.ts).toLocaleTimeString()}</span>{" "}
                    <Severity sev={sev(a.severity_id)} /> {a.title}
                    <div className="muted mono">{a.src_ip} → {a.dst_ip}{a.tactic ? ` · ${a.tactic} (${a.technique})` : ""}{a.intel ? " · intel" : ""}</div>
                  </li>
                ))}
              </ul>
            </div>
          </>
        )}
      </aside>
      {caseId !== null && <CaseDrawer id={caseId} session={session} onClose={closeCase} onChange={() => undefined} />}
      {entity && <EntityDrawer ip={entity} onClose={closeEntity} />}
    </>
  );
}
