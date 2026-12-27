import { useCallback, useEffect, useState } from "react";
import { api, can, type Playbook, type ResponseAction, type ResponseStatus, type Session } from "../api";

const VIEWS: { key: string; label: string; status: ResponseStatus[] }[] = [
  { key: "pending", label: "Awaiting approval", status: ["proposed"] },
  { key: "active", label: "Active blocks", status: ["approved", "applied", "reverting"] },
  { key: "history", label: "History", status: ["rejected", "expired", "failed", "reverted"] },
];
const STATUS_LABEL: Record<ResponseStatus, string> = {
  proposed: "Awaiting approval", approved: "Approved, applying", applied: "Blocked", reverting: "Removing",
  rejected: "Rejected", expired: "Expired", failed: "Failed", reverted: "Removed",
};
const DURATIONS = [[900, "15 minutes"], [3600, "1 hour"], [14400, "4 hours"], [86400, "1 day"], [604800, "7 days"]] as const;

function when(ts: string | null) {
  return ts ? new Date(ts).toLocaleString() : "";
}

function span(sec: number) {
  return sec >= 86400 ? `${Math.round(sec / 86400)}d` : sec >= 3600 ? `${Math.round(sec / 3600)}h` : `${Math.round(sec / 60)}m`;
}

export function ProposeBlock({ target, incidentId, onDone }: { target?: string; incidentId?: string; onDone?: (a: ResponseAction) => void }) {
  const [ip, setIp] = useState(target ?? "");
  const [duration, setDuration] = useState(3600);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try {
      const a = await api.proposeBlock({ target: ip.trim(), duration_seconds: duration, reason, incident_id: incidentId });
      setMsg(`Block of ${a.target} proposed (#${a.id}). It needs another person's approval.`);
      setError("");
      setReason("");
      onDone?.(a);
    } catch (ex) {
      setError((ex as Error).message);
      setMsg("");
    }
  }
  return (
    <form className="card filters propose" onSubmit={submit} aria-label="Propose a block" data-testid="response-propose-form">
      <input aria-label="IP address to block" placeholder="IP address" value={ip} onChange={(e) => setIp(e.target.value)}
        data-testid="response-propose-target" readOnly={!!target} />
      <select aria-label="Duration" value={duration} onChange={(e) => setDuration(Number(e.target.value))} data-testid="response-propose-duration">
        {DURATIONS.map(([s, l]) => <option key={s} value={s}>{l}</option>)}
      </select>
      <input aria-label="Reason" placeholder="Reason" value={reason} onChange={(e) => setReason(e.target.value)}
        data-testid="response-propose-reason" />
      <button className="btn primary" type="submit" disabled={!ip.trim()} data-testid="response-propose">Propose block</button>
      {msg && <span className="muted" role="status" data-testid="response-propose-msg">{msg}</span>}
      {error && <span className="error" role="alert" data-testid="response-propose-error">{error}</span>}
    </form>
  );
}

export function ResponsePage({ session }: { session: Session }) {
  const [view, setView] = useState("pending");
  const [page, setPage] = useState<{ total: number; items: ResponseAction[] } | null>(null);
  const [books, setBooks] = useState<Playbook[]>([]);
  const [error, setError] = useState("");
  const [notes, setNotes] = useState<Record<number, string>>({});
  const v = VIEWS.find((x) => x.key === view)!;
  const approver = can(session, "response:approve");
  const requester = can(session, "response:request");

  const load = useCallback(() => {
    api.responseActions({ status: v.status }).then((p) => { setPage(p); setError(""); })
      .catch((e) => setError((e as Error).message));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);
  useEffect(() => { load(); const t = setInterval(load, 3000); return () => clearInterval(t); }, [load]);
  useEffect(() => { api.playbooks().then(setBooks).catch(() => undefined); }, []);

  async function act(fn: () => Promise<unknown>) {
    try {
      await fn();
      setError("");
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <>
      <section className="card filters" aria-label="Response views">
        <div className="seg" role="group" aria-label="View">
          {VIEWS.map((x) => (
            <button key={x.key} aria-pressed={view === x.key} onClick={() => setView(x.key)} data-testid={`response-view-${x.key}`}>{x.label}</button>
          ))}
        </div>
      </section>
      {requester && <ProposeBlock onDone={() => { setView("pending"); load(); }} />}
      {error && <div className="error" role="alert" data-testid="response-error">{error}</div>}
      <section className="card" aria-label="Response actions">
        <h2>{v.label} {page && <span style={{ textTransform: "none" }}>({page.total})</span>}</h2>
        <p className="muted">Nothing is blocked until a person other than the requester approves it. Blocks end by themselves after their duration.</p>
        <div style={{ overflowX: "auto" }}>
          <table data-testid="response-table">
            <thead><tr><th>#</th><th>Block</th><th>Status</th><th>Requested</th><th>Why</th><th>Decision</th><th /></tr></thead>
            <tbody>
              {page?.items.map((a) => {
                const own = a.requested_by === session.username;
                return (
                  <tr key={a.id} data-testid="response-row" data-id={a.id} data-status={a.status} data-target={a.target}>
                    <td className="mono">{a.id}</td>
                    <td><span className="mono">{a.target}</span><div className="muted">{a.backend} · {span(a.duration_seconds)}
                      {a.expires_at && a.status === "applied" ? ` · until ${when(a.expires_at)}` : ""}</div></td>
                    <td><span className={`status resp-${a.status}`} data-testid="response-status">{STATUS_LABEL[a.status]}</span>
                      {a.error && <div className="muted">{a.error}</div>}</td>
                    <td>{a.requested_by}<div className="muted mono">{when(a.requested_at)}</div></td>
                    <td>{a.reason || <span className="muted">no reason given</span>}{a.playbook && <div className="muted">playbook {a.playbook}</div>}</td>
                    <td>{a.decided_by ? `${a.decision === "approve" ? "approved" : "rejected"} by ${a.decided_by}` : ""}
                      {a.decision_note && <div className="muted">{a.decision_note}</div>}
                      {a.reverted_by && <div className="muted">removed by {a.reverted_by}</div>}</td>
                    <td>
                      <div className="triage">
                        {a.status === "proposed" && approver && !own && <>
                          <input aria-label={`Note for #${a.id}`} placeholder="Note" value={notes[a.id] ?? ""} data-testid="response-note"
                            onChange={(e) => setNotes({ ...notes, [a.id]: e.target.value })} />
                          <button className="btn primary" data-testid="response-approve"
                            onClick={() => act(() => api.decideAction(a.id, true, notes[a.id] ?? ""))}>Approve</button>
                          <button className="btn" data-testid="response-reject"
                            onClick={() => act(() => api.decideAction(a.id, false, notes[a.id] ?? ""))}>Reject</button>
                        </>}
                        {a.status === "proposed" && own &&
                          <span className="muted" data-testid="response-four-eyes">Needs another approver</span>}
                        {a.status === "proposed" && own && approver &&
                          <button className="btn" data-testid="response-withdraw"
                            onClick={() => act(() => api.decideAction(a.id, false, "withdrawn"))}>Withdraw</button>}
                        {(a.status === "applied" || a.status === "approved") && requester &&
                          <button className="btn" data-testid="response-revert"
                            onClick={() => act(() => api.revertAction(a.id))}>Unblock</button>}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {page && !page.items.length && <div className="empty">Nothing here</div>}
        </div>
      </section>
      <section className="card" aria-label="Playbooks">
        <h2>Playbooks</h2>
        <ul className="occ" data-testid="playbooks">
          {books.map((b) => (
            <li key={b.name} data-name={b.name}><strong>{b.name}</strong>{!b.enabled && <span className="muted"> (disabled)</span>}
              <span className="muted"> · risk ≥ {b.min_risk}{b.tactics_any.length ? ` · ${b.tactics_any.join(" / ")}` : ""}
                {" · "}{b.steps.map((s) => s.do === "block_ip" ? `propose block of ${s.targets.replace("_", " ")}` : "comment on case").join(", ")}</span>
              {b.description && <div className="muted">{b.description}</div>}</li>
          ))}
          {!books.length && <li className="muted">No playbooks loaded</li>}
        </ul>
      </section>
    </>
  );
}
