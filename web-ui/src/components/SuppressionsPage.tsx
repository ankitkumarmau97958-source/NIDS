import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, can, type Session, type Suppression } from "../api";

export function SuppressionsPage({ session }: { session: Session }) {
  const [items, setItems] = useState<Suppression[] | null>(null);
  const [form, setForm] = useState({ rule_uid: "", src_cidr: "", dst_cidr: "", reason: "", days: 7 });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const refresh = useCallback(() => api.suppressions().then(setItems).catch((e) => setMsg({ ok: false, text: e.message })), []);
  useEffect(() => { refresh(); }, [refresh]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      const s = await api.addSuppression({
        rule_uid: form.rule_uid.trim() || undefined, src_cidr: form.src_cidr.trim() || undefined,
        dst_cidr: form.dst_cidr.trim() || undefined, reason: form.reason.trim(), days: form.days,
      });
      setMsg({ ok: true, text: `Suppression #${s.id} active until ${new Date(s.expires_at).toLocaleString()}.` });
      setForm({ rule_uid: "", src_cidr: "", dst_cidr: "", reason: "", days: 7 });
    } catch (err) {
      setMsg({ ok: false, text: (err as Error).message });
    }
    refresh();
  }

  async function remove(id: number) {
    if (!confirm(`Delete suppression #${id}?`)) return;
    try { await api.deleteSuppression(id); } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
    refresh();
  }

  return (
    <>
      {can(session, "suppressions:write") && (
        <form className="card supp-form" onSubmit={submit} aria-label="New suppression">
          <h2>New suppression</h2>
          <p className="muted">Matching findings are still counted, but they go to a suppressed group: never notified and hidden
            from the active view. Give at least one of rule, source or destination. Suppressions always expire.</p>
          <div className="supp-grid">
            <label>Rule (SID or rule id)<input value={form.rule_uid} onChange={(e) => setForm({ ...form, rule_uid: e.target.value })}
              placeholder="1000001" data-testid="supp-rule" /></label>
            <label>Source IP / CIDR<input value={form.src_cidr} onChange={(e) => setForm({ ...form, src_cidr: e.target.value })}
              placeholder="10.0.5.0/24" data-testid="supp-src" /></label>
            <label>Destination IP / CIDR<input value={form.dst_cidr} onChange={(e) => setForm({ ...form, dst_cidr: e.target.value })}
              placeholder="any" /></label>
            <label>Expires after (days)<input type="number" min={1} max={90} value={form.days}
              onChange={(e) => setForm({ ...form, days: Number(e.target.value) })} /></label>
            <label className="wide">Reason<input value={form.reason} required minLength={3}
              onChange={(e) => setForm({ ...form, reason: e.target.value })} placeholder="authorised vulnerability scanner"
              data-testid="supp-reason" /></label>
          </div>
          <button className="btn primary" type="submit" data-testid="supp-submit">Add suppression</button>
        </form>
      )}
      {msg && <div className={msg.ok ? "ok" : "error"} data-testid="supp-msg">{msg.text}</div>}
      <section className="card" aria-label="Suppressions">
        <h2>Suppressions {items && <span style={{ textTransform: "none" }}>({items.length})</span>}</h2>
        <table data-testid="supp-table">
          <thead><tr><th>#</th><th>Rule</th><th>Source</th><th>Destination</th><th>Reason</th><th>By</th>
            <th>Expires</th><th style={{ textAlign: "right" }}>Hits</th><th /></tr></thead>
          <tbody>
            {items?.map((s) => (
              <tr key={s.id} data-testid="supp-row" className={s.active ? "" : "inactive"}>
                <td className="mono">{s.id}</td>
                <td className="mono">{s.rule_uid ?? "any"}</td>
                <td className="mono">{s.src_cidr ?? "any"}</td>
                <td className="mono">{s.dst_cidr ?? "any"}</td>
                <td>{s.reason}</td>
                <td>{s.created_by}</td>
                <td className="mono">{s.active ? new Date(s.expires_at).toLocaleString() : "expired"}</td>
                <td className="mono" style={{ textAlign: "right" }}>{s.hits}</td>
                <td>{can(session, "suppressions:delete") &&
                  <button className="btn" onClick={() => remove(s.id)} aria-label={`Delete suppression ${s.id}`}>Delete</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {items && !items.length && <div className="empty">No suppressions</div>}
      </section>
    </>
  );
}
