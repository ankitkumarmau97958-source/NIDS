import { useCallback, useEffect, useState } from "react";
import { api, type RuleList, type Session } from "../api";

const EXAMPLE =
  'alert http any any -> $HOME_NET any (msg:"CUSTOM admin panel probe"; flow:established,to_server; ' +
  'http.uri; content:"/wp-admin"; nocase; classtype:web-application-attack; sid:1100001; rev:1;)';

export function RulesPage({ session }: { session: Session }) {
  const [list, setList] = useState<RuleList | null>(null);
  const [rule, setRule] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const canEdit = session.role === "admin" || session.role === "analyst";

  const refresh = useCallback(() => api.rules().then(setList).catch((e) => setMsg({ ok: false, text: e.message })), []);
  useEffect(() => { refresh(); }, [refresh]);

  async function upload() {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.addRule(rule.trim());
      const live = r.sensors.filter((x) => x.online).length;
      setMsg({ ok: r.applied, text: r.applied
        ? `Rule ${r.sid} validated and live on the sensor${live === 1 ? "" : "s"} (${live} online).`
        : `Rule ${r.sid} stored but not yet applied on every online sensor.` });
      setRule("");
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message });
    } finally {
      setBusy(false);
      refresh();
    }
  }

  async function remove(sid: number) {
    if (!confirm(`Delete custom rule ${sid}?`)) return;
    try { await api.deleteRule(sid); } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
    refresh();
  }

  return (
    <>
      {canEdit && (
        <section className="card" style={{ display: "grid", gap: 10 }}>
          <h2>Upload custom rule</h2>
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>
            One Suricata rule, SID 1100000–1199999. It is checked by the sensor's Suricata engine and hot-reloaded
            without a restart.
          </p>
          <textarea value={rule} onChange={(e) => setRule(e.target.value)} placeholder={EXAMPLE} aria-label="Rule text"
            data-testid="rule-input" />
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <button className="btn primary" disabled={busy || rule.trim().length < 10} onClick={upload} data-testid="rule-submit">
              {busy ? "Validating on sensor…" : "Validate & deploy"}
            </button>
            <button className="btn" onClick={() => setRule(EXAMPLE)}>Insert example</button>
            {msg && <span className={msg.ok ? "ok" : "error"} data-testid="rule-message" role="status">{msg.text}</span>}
          </div>
        </section>
      )}
      <section className="card">
        <h2>Custom rules {list && (
          <span className="badge" style={{ textTransform: "none", marginLeft: 8 }} data-testid="rules-sync">
            {list.in_sync ? `● in sync with ${list.sensors.filter((x) => x.online).length} online sensor(s)`
              : "○ sensors not in sync"}
          </span>)}
        </h2>
        <table>
          <thead><tr><th>SID</th><th>Message</th><th>Rule</th><th>By</th>{session.role === "admin" && <th />}</tr></thead>
          <tbody>
            {list?.items.map((r) => (
              <tr key={r.sid} data-testid="rule-row" style={{ cursor: "default" }}>
                <td className="mono">{r.sid}</td>
                <td>{r.msg}</td>
                <td className="rule-text">{r.rule}</td>
                <td>{r.created_by}</td>
                {session.role === "admin" && <td><button className="btn danger" onClick={() => remove(r.sid)}>Delete</button></td>}
              </tr>
            ))}
          </tbody>
        </table>
        {list && !list.items.length && <div className="empty">No custom rules yet</div>}
      </section>
    </>
  );
}
