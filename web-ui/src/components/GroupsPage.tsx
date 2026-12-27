import { useCallback, useEffect, useState } from "react";
import { api, can, type AlertGroup, type GroupDetail, type GroupPage, type GroupStatus, type Session } from "../api";
import { Severity } from "./Severity";

const VIEWS: { key: string; label: string; status: GroupStatus[] }[] = [
  { key: "active", label: "Active", status: ["open", "acknowledged"] },
  { key: "open", label: "Open", status: ["open"] },
  { key: "closed", label: "Closed", status: ["closed"] },
  { key: "suppressed", label: "Suppressed", status: ["suppressed"] },
];
const PAGE = 50;

function when(ts: string) {
  return new Date(ts).toLocaleString();
}

export function GroupsPage({ session }: { session: Session }) {
  const [view, setView] = useState("active");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<GroupPage | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<number | null>(null);
  const status = VIEWS.find((v) => v.key === view)!.status;
  const close = useCallback(() => setSelected(null), []);

  const load = useCallback(() => {
    api.groups({ status, q: search.trim() || undefined, limit: PAGE, offset })
      .then((p) => { setPage(p); setError(""); })
      .catch((e) => setError((e as Error).message));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view, search, offset]);

  useEffect(() => { setOffset(0); }, [view, search]);
  useEffect(() => { load(); const t = setInterval(load, 3000); return () => clearInterval(t); }, [load]);

  return (
    <>
      <section className="card filters" aria-label="Group filters">
        <div className="seg" role="group" aria-label="Status">
          {VIEWS.map((v) => (
            <button key={v.key} aria-pressed={view === v.key} onClick={() => setView(v.key)}>{v.label}</button>
          ))}
        </div>
        <input type="search" placeholder="Search signature, IP or rule" aria-label="Search groups" value={search}
          onChange={(e) => setSearch(e.target.value)} data-testid="group-search" />
        {page && (
          <span className="muted" data-testid="group-summary">
            {page.total} alert{page.total === 1 ? "" : "s"} from {page.events} finding{page.events === 1 ? "" : "s"}
          </span>
        )}
      </section>
      {error && <div className="error">{error}</div>}
      <section className="card" aria-label="Alert groups">
        <h2>Alert groups {page && <span style={{ textTransform: "none" }}>({page.total})</span>}</h2>
        <div style={{ overflowX: "auto" }}>
          <table data-testid="group-table">
            <thead><tr>
              <th>Last seen</th><th>Severity</th><th>Signature</th><th>Source → Destination</th>
              <th style={{ textAlign: "right" }}>Count</th><th>Status</th>
            </tr></thead>
            <tbody>
              {page?.items.map((g) => (
                <tr key={g.id} data-testid="group-row" data-group-id={g.id} data-rule={g.rule_uid} tabIndex={0}
                  onClick={() => setSelected(g.id)} onKeyDown={(e) => e.key === "Enter" && setSelected(g.id)}>
                  <td className="mono">{when(g.last_seen)}</td>
                  <td><Severity sev={g.severity} /></td>
                  <td>{g.signature}</td>
                  <td className="mono">{g.src_ip} → {g.dst_ip}{g.dst_port ? `:${g.dst_port}` : ""}</td>
                  <td className="mono" style={{ textAlign: "right" }} data-testid="group-count">{g.count}</td>
                  <td><StatusLabel g={g} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {page && !page.items.length && <div className="empty">No alert groups in this view</div>}
        </div>
        {page && page.total > PAGE && (
          <div className="pager">
            <span>{offset + 1}–{Math.min(offset + PAGE, page.total)} of {page.total}</span>
            <button className="btn" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Newer</button>
            <button className="btn" disabled={offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>Older</button>
          </div>
        )}
      </section>
      {selected !== null && (
        <GroupDrawer id={selected} session={session} onClose={close} onChange={load} />
      )}
    </>
  );
}

function StatusLabel({ g }: { g: AlertGroup }) {
  return (
    <span className={`status status-${g.status}`} data-testid="group-status">
      {g.status}{g.assignee ? ` · ${g.assignee}` : ""}
    </span>
  );
}

function GroupDrawer({ id, session, onClose, onChange }:
  { id: number; session: Session; onClose: () => void; onChange: () => void }) {
  const [g, setG] = useState<GroupDetail | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState("");

  const load = useCallback(() => {
    api.group(id).then(setG).catch((e) => setError((e as Error).message));
  }, [id]);
  useEffect(() => {
    load();
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [load, onClose]);

  async function triage(status: "open" | "acknowledged" | "closed") {
    try {
      await api.triage(id, status, note || undefined);
      setNote("");
      load();
      onChange();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function suppressSimilar() {
    if (!g) return;
    const reason = prompt("Reason for suppressing this rule from this source (expires in 7 days):", "known benign scanner");
    if (!reason) return;
    try {
      const s = await api.addSuppression({ rule_uid: g.rule_uid.split("|")[0], src_cidr: g.src_ip, reason, days: 7 });
      setMsg(`Suppression #${s.id} created: new matching findings will be counted but not notified.`);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const triageable = can(session, "groups:triage") && g && g.status !== "suppressed";
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label="Alert group" data-testid="group-drawer">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <h3 style={{ flex: 1 }}>{g?.signature ?? "Alert group"}</h3>
          <button className="btn" onClick={onClose} aria-label="Close">Close</button>
        </div>
        {error && <div className="error">{error}</div>}
        {msg && <div className="ok" data-testid="group-msg">{msg}</div>}
        {g && (
          <>
            <dl className="kv">
              <dt>Severity</dt><dd><Severity sev={g.severity} /></dd>
              <dt>Status</dt><dd><StatusLabel g={g} />{g.updated_by ? <span className="muted"> by {g.updated_by}</span> : null}</dd>
              <dt>Occurrences</dt><dd className="mono" data-testid="drawer-count">{g.count}</dd>
              <dt>First seen</dt><dd className="mono">{when(g.first_seen)}</dd>
              <dt>Last seen</dt><dd className="mono">{when(g.last_seen)}</dd>
              <dt>Rule</dt><dd className="mono">{g.rule_uid} <span className="muted">({g.engine})</span></dd>
              <dt>Source</dt><dd className="mono">{g.src_ip}</dd>
              <dt>Destination</dt><dd className="mono">{g.dst_ip}{g.dst_port ? `:${g.dst_port}` : ""}</dd>
              <dt>Sensor</dt><dd>{g.sensor_id}</dd>
              {g.note && <><dt>Note</dt><dd>{g.note}</dd></>}
            </dl>
            {triageable && (
              <div className="triage" data-testid="triage">
                <input aria-label="Triage note" placeholder="Note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
                {g.status !== "acknowledged" && g.status !== "closed" &&
                  <button className="btn" onClick={() => triage("acknowledged")} data-testid="btn-ack">Acknowledge</button>}
                {g.status !== "closed" &&
                  <button className="btn primary" onClick={() => triage("closed")} data-testid="btn-close">Close alert</button>}
                {g.status === "closed" &&
                  <button className="btn" onClick={() => triage("open")} data-testid="btn-reopen">Reopen</button>}
              </div>
            )}
            {can(session, "suppressions:write") && g.status !== "suppressed" && (
              <div><button className="btn" onClick={suppressSimilar} data-testid="btn-suppress">Suppress this rule from {g.src_ip}…</button></div>
            )}
            <div>
              <h2 className="section-title">Recent occurrences ({g.occurrences.length} shown)</h2>
              <ul className="occ">
                {g.occurrences.map((o) => (
                  <li key={o.id} className="mono">{when(o.ts)} · {g.src_ip}:{o.src_port} → {g.dst_ip}:{o.dest_port}</li>
                ))}
                {!g.occurrences.length && <li className="muted">Occurrences are listed for rule-based alerts.</li>}
              </ul>
            </div>
            <div>
              <h2 className="section-title">First finding (common event)</h2>
              <pre className="json">{JSON.stringify(g.sample, null, 2)}</pre>
            </div>
          </>
        )}
      </aside>
    </>
  );
}
