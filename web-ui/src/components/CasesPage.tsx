import { useCallback, useEffect, useState } from "react";
import { api, can, type CaseDetail, type CaseItem, type CaseStatus, type Session, type SlaClock } from "../api";
import { Risk } from "./IncidentsPage";

const VIEWS: { key: string; label: string; status: CaseStatus[]; assignee?: string; breached?: boolean }[] = [
  { key: "open", label: "Open", status: ["new", "in_progress", "on_hold"] },
  { key: "mine", label: "Assigned to me", status: ["new", "in_progress", "on_hold"], assignee: "me" },
  { key: "unassigned", label: "Unassigned", status: ["new", "in_progress", "on_hold"], assignee: "" },
  { key: "breached", label: "SLA breached", status: ["new", "in_progress", "on_hold"], breached: true },
  { key: "done", label: "Resolved / closed", status: ["resolved", "closed"] },
];
const STATUS_LABEL: Record<CaseStatus, string> = {
  new: "New", in_progress: "In progress", on_hold: "On hold", resolved: "Resolved", closed: "Closed",
};
const NEXT: Record<CaseStatus, CaseStatus[]> = {
  new: ["in_progress", "on_hold", "resolved"], in_progress: ["on_hold", "resolved"],
  on_hold: ["in_progress", "resolved"], resolved: ["closed", "in_progress"], closed: ["in_progress"],
};
const RESOLUTIONS = [
  ["true_positive", "True positive"], ["false_positive", "False positive"], ["benign", "Benign"], ["duplicate", "Duplicate"],
] as const;

function when(ts: string) {
  return new Date(ts).toLocaleString();
}

function dur(sec: number) {
  const a = Math.abs(sec);
  const s = a >= 86400 ? `${Math.floor(a / 86400)}d ${Math.floor((a % 86400) / 3600)}h`
    : a >= 3600 ? `${Math.floor(a / 3600)}h ${Math.floor((a % 3600) / 60)}m` : `${Math.max(1, Math.floor(a / 60))}m`;
  return s;
}

// SLA is a status: text first (due in / overdue / met), colour only reinforces it
export function Sla({ name, clock }: { name: string; clock: SlaClock }) {
  if (clock.state === "none") return null;
  const text = clock.state === "met" ? "met" : clock.state === "breached"
    ? (clock.remaining != null ? `overdue ${dur(clock.remaining)}` : "breached")
    : `${clock.paused ? "paused, " : ""}due in ${dur(clock.remaining ?? 0)}`;
  return (
    <span className={`sla sla-${clock.state}`} data-testid={`sla-${name}`} data-state={clock.state}>
      <span aria-hidden>{clock.state === "breached" ? "▲ " : clock.state === "met" ? "✓ " : "◷ "}</span>{name} {text}
    </span>
  );
}

export function CasesPage({ session }: { session: Session }) {
  const [view, setView] = useState("open");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState<{ total: number; items: CaseItem[] } | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<number | null>(null);
  const v = VIEWS.find((x) => x.key === view)!;
  const close = useCallback(() => setSelected(null), []);

  const load = useCallback(() => {
    api.cases({ status: v.status, assignee: v.assignee, breached: v.breached, q: search.trim() || undefined })
      .then((p) => { setPage(p); setError(""); })
      .catch((e) => setError((e as Error).message));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view, search]);
  useEffect(() => { load(); const t = setInterval(load, 4000); return () => clearInterval(t); }, [load]);

  return (
    <>
      <section className="card filters" aria-label="Case filters">
        <div className="seg" role="group" aria-label="View">
          {VIEWS.map((x) => (
            <button key={x.key} aria-pressed={view === x.key} onClick={() => setView(x.key)} data-testid={`case-view-${x.key}`}>{x.label}</button>
          ))}
        </div>
        <input type="search" placeholder="Search title, case or incident id" aria-label="Search cases" value={search}
          onChange={(e) => setSearch(e.target.value)} data-testid="case-search" />
      </section>
      {error && <div className="error">{error}</div>}
      <section className="card" aria-label="Cases">
        <h2>Cases {page && <span style={{ textTransform: "none" }}>({page.total})</span>}</h2>
        <div style={{ overflowX: "auto" }}>
          <table data-testid="case-table">
            <thead><tr><th>Priority</th><th>Case</th><th>Status</th><th>Assignee</th><th>SLA</th><th>Opened</th></tr></thead>
            <tbody>
              {page?.items.map((c) => (
                <tr key={c.id} data-testid="case-row" data-case-id={c.id} tabIndex={0}
                  onClick={() => setSelected(c.id)} onKeyDown={(e) => e.key === "Enter" && setSelected(c.id)}>
                  <td><span className={`prio prio-${c.priority}`} data-testid="case-priority">{c.priority}</span></td>
                  <td>#{c.id} {c.title}</td>
                  <td><span className={`status status-${c.status}`} data-testid="case-status">{STATUS_LABEL[c.status]}</span></td>
                  <td>{c.assignee ?? <span className="muted">unassigned</span>}</td>
                  <td><div className="sla-cell"><Sla name="ack" clock={c.sla.ack} /><Sla name="resolve" clock={c.sla.resolve} /></div></td>
                  <td className="mono">{when(c.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {page && !page.items.length && <div className="empty">No cases in this view</div>}
        </div>
      </section>
      {selected !== null && <CaseDrawer id={selected} session={session} onClose={close} onChange={load} />}
    </>
  );
}

export function CaseDrawer({ id, session, onClose, onChange }:
  { id: number; session: Session; onClose: () => void; onChange: () => void }) {
  const [c, setC] = useState<CaseDetail | null>(null);
  const [error, setError] = useState("");
  const [comment, setComment] = useState("");
  const [resolution, setResolution] = useState("true_positive");
  const [assignees, setAssignees] = useState<string[]>([]);
  const writable = can(session, "cases:write");

  const load = useCallback(() => {
    api.caseDetail(id).then((d) => { setC(d); setError(""); }).catch((e) => setError((e as Error).message));
  }, [id]);
  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => { clearInterval(t); window.removeEventListener("keydown", esc); };
  }, [load, onClose]);
  useEffect(() => {
    if (writable) api.caseAssignees().then((a) => setAssignees(a.map((x) => x.username))).catch(() => undefined);
  }, [writable]);

  async function act(fn: () => Promise<CaseDetail>) {
    try {
      setC(await fn());
      setError("");
      onChange();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label="Case" data-testid="case-drawer">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <h3 style={{ flex: 1 }}>{c ? `#${c.id} ${c.title}` : "Case"}</h3>
          <button className="btn" onClick={onClose} aria-label="Close">Close</button>
        </div>
        {error && <div className="error" data-testid="case-error">{error}</div>}
        {c && (
          <>
            <dl className="kv">
              <dt>Priority</dt><dd><span className={`prio prio-${c.priority}`}>{c.priority}</span></dd>
              <dt>Status</dt><dd><span className={`status status-${c.status}`} data-testid="drawer-case-status" data-status={c.status}>
                {STATUS_LABEL[c.status]}{c.resolution ? ` · ${c.resolution.replace("_", " ")}` : ""}</span></dd>
              <dt>Assignee</dt><dd data-testid="drawer-assignee">{c.assignee ?? "unassigned"}</dd>
              <dt>SLA</dt><dd><div className="sla-cell"><Sla name="ack" clock={c.sla.ack} /><Sla name="resolve" clock={c.sla.resolve} /></div></dd>
              <dt>Opened</dt><dd className="mono">{when(c.created_at)} by {c.created_by}</dd>
              {c.description && <><dt>Description</dt><dd>{c.description}</dd></>}
            </dl>
            {writable && (
              <div className="triage" data-testid="case-actions">
                {c.assignee !== session.username &&
                  <button className="btn" onClick={() => act(() => api.assignCase(id, session.username))} data-testid="case-take">Assign to me</button>}
                <select aria-label="Assign to" value={c.assignee ?? ""} data-testid="case-assign"
                  onChange={(e) => act(() => api.assignCase(id, e.target.value || null))}>
                  <option value="">unassigned</option>
                  {assignees.map((u) => <option key={u} value={u}>{u}</option>)}
                </select>
                {NEXT[c.status].includes("resolved") && (
                  <select aria-label="Resolution" value={resolution} onChange={(e) => setResolution(e.target.value)} data-testid="case-resolution">
                    {RESOLUTIONS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
                  </select>
                )}
                {NEXT[c.status].map((s) => (
                  <button key={s} className={`btn ${s === "resolved" || s === "closed" ? "primary" : ""}`} data-testid={`case-to-${s}`}
                    onClick={() => act(() => api.caseStatus(id, s, s === "resolved" ? resolution : undefined))}>
                    {s === "in_progress" && (c.status === "resolved" || c.status === "closed") ? "Reopen"
                      : s === "in_progress" && c.status === "on_hold" ? "Resume" : s === "in_progress" ? "Start work"
                      : s === "on_hold" ? "Put on hold" : s === "resolved" ? "Resolve" : "Close case"}
                  </button>
                ))}
              </div>
            )}
            <div>
              <h2 className="section-title">Incidents ({c.incidents.length})</h2>
              <ul className="occ" data-testid="case-incidents">
                {c.incidents.map((i) => (
                  <li key={i.id} data-incident-id={i.id}><Risk value={i.risk} /> {i.title}
                    <span className="muted"> · {i.alert_count} findings{i.status !== "open" ? ` · ${i.status}` : ""}</span></li>
                ))}
                {!c.incidents.length && <li className="muted">No incidents linked</li>}
              </ul>
            </div>
            {writable && (
              <form className="comment-form" onSubmit={(e) => { e.preventDefault(); if (comment.trim()) act(() => api.commentCase(id, comment)).then(() => setComment("")); }}>
                <textarea aria-label="Comment" placeholder="Add a comment for the timeline" value={comment} rows={3}
                  onChange={(e) => setComment(e.target.value)} data-testid="case-comment" />
                <button className="btn" type="submit" disabled={!comment.trim()} data-testid="case-comment-send">Comment</button>
              </form>
            )}
            <div>
              <h2 className="section-title">Timeline</h2>
              <ol className="case-timeline" data-testid="case-timeline">
                {[...c.timeline].reverse().map((t, n) => (
                  <li key={n} className={`tl-${t.type} tl-${t.kind}`} data-testid="timeline-entry" data-kind={t.kind}>
                    <span className="mono muted">{when(t.ts)}</span> <TimelineText t={t} />
                  </li>
                ))}
              </ol>
            </div>
          </>
        )}
      </aside>
    </>
  );
}

function TimelineText({ t }: { t: CaseDetail["timeline"][number] }) {
  const d = t.detail as Record<string, string | number | null>;
  switch (t.kind) {
    case "created": return <span><b>{t.actor}</b> opened the case ({String(d.priority)})</span>;
    case "assigned": return <span><b>{t.actor}</b> assigned it to {d.to ?? "nobody"}{d.from ? ` (was ${d.from})` : ""}</span>;
    case "status": return <span><b>{t.actor}</b> moved it to {STATUS_LABEL[d.to as CaseStatus]}{d.resolution ? ` as ${String(d.resolution).replace("_", " ")}` : ""}{d.note ? `: ${d.note}` : ""}</span>;
    case "comment": return <span><b>{t.actor}</b>: <span className="comment-body">{String(d.body)}</span></span>;
    case "incident_linked": return <span><b>{t.actor}</b> linked incident {String(d.title)} (risk {String(d.risk)})</span>;
    case "incident_merged": return <span>Incident {String(d.incident_id).slice(0, 8)} merged into {String(d.into).slice(0, 8)}</span>;
    case "priority": return <span><b>{t.actor}</b> raised priority {String(d.from)} → {String(d.to)} ({String(d.reason)})</span>;
    case "sla_breach": return <span className="error-text">▲ SLA breached: {d.clock === "ack" ? "not acknowledged" : "not resolved"} in time</span>;
    case "finding": return <span className="muted">finding: {String(d.title)} {d.tactic ? `· ${d.tactic}` : ""} ({String(d.src_ip)} → {String(d.dst_ip)})</span>;
    default: return <span>{t.kind}</span>;
  }
}
