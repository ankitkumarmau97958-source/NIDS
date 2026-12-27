import { useEffect, useState } from "react";
import { api, type HuntResult, type RetroHunt, type SavedHunt } from "../api";

function csv(r: HuntResult): string {
  const esc = (v: unknown) => {
    const s = v === null || v === undefined ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return [r.columns.map((c) => esc(c.name)).join(","), ...r.rows.map((row) => row.map(esc).join(","))].join("\n");
}

// v4.4: every new indicator is hunted for in stored history (up to 400 days, hot and cold storage)
function RetroHunts() {
  const [items, setItems] = useState<RetroHunt[]>([]);
  useEffect(() => {
    const load = () => api.retroHunts().then((r) => setItems(r.items)).catch(() => undefined);
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);
  return (
    <section className="card" aria-label="Retro-hunts">
      <h2>Retro-hunts</h2>
      <p className="muted">Each new indicator, from a feed or added by hand, is searched for in stored history.
        Matches become alerts with the original event time.</p>
      <div style={{ overflowX: "auto" }}>
        <table data-testid="retro-table">
          <thead><tr><th>Indicator</th><th>Status</th><th>Searched</th><th style={{ textAlign: "right" }}>Matches</th><th>Oldest match</th></tr></thead>
          <tbody>
            {items.map((h) => (
              <tr key={h.id} data-testid="retro-row" data-value={h.ioc_value} data-status={h.status} data-matches={h.matches}>
                <td><span className="mono">{h.ioc_value}</span><div className="muted">{h.ioc_type} · {h.ioc_source || "manual"} · by {h.requested_by}</div></td>
                <td><span className="status">{h.status}</span>{h.error && <div className="muted">{h.error}</div>}</td>
                <td className="mono">{h.days_searched}/{h.lookback_days} days · {h.events_scanned} events</td>
                <td className="mono" style={{ textAlign: "right" }}>{h.matches}</td>
                <td className="mono">{h.oldest_match ? new Date(h.oldest_match).toLocaleDateString() : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!items.length && <div className="empty">No retro-hunts yet</div>}
      </div>
    </section>
  );
}

export function HuntPage() {
  const [sql, setSql] = useState("SELECT signature, count() AS alerts\nFROM nids.alerts\nWHERE ts > now() - INTERVAL 1 HOUR\nGROUP BY signature ORDER BY alerts DESC LIMIT 20");
  const [res, setRes] = useState<HuntResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<SavedHunt[]>([]);
  const [examples, setExamples] = useState<{ name: string; sql: string }[]>([]);
  const [name, setName] = useState("");

  const loadSaved = () => api.hunts().then((h) => { setSaved(h.saved); setExamples(h.examples); }).catch(() => undefined);
  useEffect(() => { loadSaved(); }, []);

  async function run() {
    setBusy(true);
    try {
      setRes(await api.hunt(sql));
      setError("");
    } catch (e) {
      setRes(null);
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    try {
      await api.saveHunt(name.trim(), sql);
      setName("");
      loadSaved();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  function download() {
    if (!res) return;
    const url = URL.createObjectURL(new Blob([csv(res)], { type: "text/csv" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "hunt.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <>
      <section className="card hunt" aria-label="Hunt">
        <h2>Hunt</h2>
        <p className="muted">One read-only SQL query over the event store (<span className="mono">nids.events</span>,{" "}
          <span className="mono">nids.alerts</span>, <span className="mono">nids.zeek</span>, <span className="mono">nids.labels</span>):
          20 s and 10 000 rows at most. Every hunt is audited.</p>
        <div className="hunt-pick">
          <select aria-label="Load a hunt" data-testid="hunt-load" value="" onChange={(e) => e.target.value && setSql(e.target.value)}>
            <option value="">Load an example or a saved hunt…</option>
            <optgroup label="Examples">{examples.map((x) => <option key={x.name} value={x.sql}>{x.name}</option>)}</optgroup>
            {saved.length > 0 && <optgroup label="Saved">{saved.map((x) => <option key={x.id} value={x.sql}>{x.name} ({x.created_by})</option>)}</optgroup>}
          </select>
        </div>
        <textarea className="mono hunt-sql" aria-label="SQL" rows={8} value={sql} spellCheck={false} data-testid="hunt-sql"
          onChange={(e) => setSql(e.target.value)}
          onKeyDown={(e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") run(); }} />
        <div className="triage">
          <button className="btn primary" onClick={run} disabled={busy || !sql.trim()} data-testid="hunt-run">{busy ? "Running…" : "Run (Ctrl+Enter)"}</button>
          <button className="btn" onClick={download} disabled={!res?.rows.length} data-testid="hunt-csv">Download CSV</button>
          <input aria-label="Name to save as" placeholder="Save as…" value={name} onChange={(e) => setName(e.target.value)} data-testid="hunt-name" />
          <button className="btn" onClick={save} disabled={name.trim().length < 3} data-testid="hunt-save">Save</button>
        </div>
        {error && <div className="error" data-testid="hunt-error">{error}</div>}
      </section>
      {res && (
        <section className="card" aria-label="Results">
          <h2>Results <span style={{ textTransform: "none" }} data-testid="hunt-summary">({res.row_count} row{res.row_count === 1 ? "" : "s"}
            {res.truncated ? ", truncated" : ""} · {res.elapsed_ms} ms · {res.rows_read.toLocaleString()} rows read)</span></h2>
          <div style={{ overflowX: "auto" }}>
            <table data-testid="hunt-table">
              <thead><tr>{res.columns.map((c) => <th key={c.name} title={c.type}>{c.name}</th>)}</tr></thead>
              <tbody>
                {res.rows.slice(0, 1000).map((row, i) => (
                  <tr key={i} data-testid="hunt-row">{row.map((v, j) => <td key={j} className="mono">{typeof v === "object" ? JSON.stringify(v) : String(v)}</td>)}</tr>
                ))}
              </tbody>
            </table>
            {res.rows.length > 1000 && <div className="muted">Showing the first 1000 rows; download the CSV for all {res.rows.length}.</div>}
            {!res.rows.length && <div className="empty">No rows</div>}
          </div>
        </section>
      )}
      <RetroHunts />
    </>
  );
}
