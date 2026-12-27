import { useEffect, useState } from "react";
import { api, can, type DriftWindow, type ModelVersion, type RegisteredModel, type Serving, type Session } from "../api";

const num = new Intl.NumberFormat();
const KEY_METRICS: [string, string][] = [["unsw_holdout_20pct.f1", "F1 held-out"], ["lab_seed2.f1", "F1 lab"],
                                         ["unsw_holdout_20pct.fpr", "FPR held-out"]];

function when(ms: number) {
  return ms ? new Date(ms).toLocaleString() : "";
}

/** PSI per feature: magnitude only (one hue), with the alert threshold marked on the same scale. */
function DriftBars({ w }: { w: DriftWindow }) {
  const max = Math.max(w.threshold * 2, ...w.top.map((t) => t.psi));
  return (
    <div className="psi" data-testid="drift-top">
      {w.top.map((t) => (
        <div className="psi-row" key={t.feature} data-testid="drift-row" data-feature={t.feature}>
          <span className="mono psi-feat" title={t.feature}>{t.feature}</span>
          <span className="psi-track" aria-hidden="true">
            <span className="psi-bar" style={{ width: `${Math.min(100, (100 * t.psi) / max)}%` }} />
            <span className="psi-thr" style={{ left: `${(100 * w.threshold) / max}%` }} />
          </span>
          <span className="mono psi-val">{t.psi.toFixed(2)}</span>
        </div>
      ))}
      <div className="muted psi-legend">Tick: alert threshold (PSI {w.threshold})</div>
    </div>
  );
}

function ServingCard({ s, name, admin, onChange }: { s: Serving; name: string; admin: boolean; onChange: () => void }) {
  const c = s.counters;
  const both = (c.shadow_agree ?? 0) + (c.shadow_disagree ?? 0);
  const last = s.last;
  const [busy, setBusy] = useState(false);
  return (
    <div className="serving" data-testid="model-serving">
      <dl className="kv">
        <dt>Champion</dt><dd className="mono" data-testid="serving-champion">{s.models.champion?.label ?? "-"}</dd>
        <dt>Challenger</dt>
        <dd className="mono" data-testid="serving-challenger">
          {s.models.challenger ? `${s.models.challenger.label} · ${s.canary_percent > 0 ? `canary ${s.canary_percent}%` : "shadow"}` : "none"}
        </dd>
        {s.models.challenger && <>
          <dt>Agreement</dt>
          <dd data-testid="serving-agreement">
            {both ? `${(100 * (c.shadow_agree ?? 0) / both).toFixed(1)}% of ${num.format(both)} flows` : "no flows yet"}
          </dd>
        </>}
        <dt>Source</dt>
        <dd>{s.models.source}{!s.models.registry_ok && <span className="error-text"> · registry unreachable</span>}</dd>
      </dl>
      <h3>Input drift</h3>
      <div data-testid="drift-state" data-state={s.state} data-drifted={last?.drifted ? "1" : "0"}>
        {s.state === "collecting_reference"
          ? <span className="muted">Collecting the reference: {num.format(s.reference_rows)} of {num.format(s.reference_size)} flows</span>
          : last
            ? <span>
                {last.drifted
                  ? <span className="status status-drift"><span aria-hidden="true">▲</span> Drift</span>
                  : <span className="status status-online"><span aria-hidden="true">●</span> Stable</span>}
                {" "}window {last.window + 1}: max PSI <b className="mono" data-testid="drift-psi">{last.psi_max.toFixed(2)}</b>
                {" "}({last.features_drifted} feature{last.features_drifted === 1 ? "" : "s"} at or above {last.threshold})
              </span>
            : <span className="muted">Monitoring: {num.format(s.window_rows)} of {num.format(s.window)} flows in the first window</span>}
      </div>
      {last && <DriftBars w={last} />}
      {admin && (
        <button className="btn" data-testid="drift-reset" disabled={busy}
                onClick={() => { setBusy(true); api.resetDrift(name).then(onChange).finally(() => setBusy(false)); }}>
          Start a new reference
        </button>
      )}
    </div>
  );
}

function VersionRow({ v, name, admin, onChange }: { v: ModelVersion; name: string; admin: boolean; onChange: (m: string) => void }) {
  const isChamp = v.aliases.includes("champion"), isChal = v.aliases.includes("challenger");
  const act = (p: Promise<unknown>, msg: string) => p.then(() => onChange(msg)).catch((e) => onChange((e as Error).message));
  return (
    <tr data-testid="model-version" data-version={v.version} data-aliases={v.aliases.join(",")}>
      <td className="mono">v{v.version}</td>
      <td>{v.aliases.map((a) => <span key={a} className={`status alias alias-${a}`}>{a}</span>)}</td>
      <td className="muted">{when(v.created)}</td>
      <td className="muted">{v.tags.origin ?? ""}</td>
      {KEY_METRICS.map(([k]) => (
        <td key={k} className="mono" style={{ textAlign: "right" }}>{v.metrics[k] !== undefined ? v.metrics[k].toFixed(4) : "-"}</td>
      ))}
      {admin && (
        <td><div className="actions">
          {!isChamp && !isChal && <button className="btn" data-testid="make-challenger"
            onClick={() => act(api.setAlias(name, "challenger", v.version), `v${v.version} is the challenger`)}>Challenger</button>}
          {!isChamp && <button className="btn" data-testid="promote"
            onClick={() => act(api.setAlias(name, "champion", v.version), `v${v.version} is the champion`)}>Promote</button>}
          {isChal && <button className="btn" data-testid="clear-challenger"
            onClick={() => act(api.clearChallenger(name), "challenger removed")}>Remove</button>}
        </div></td>
      )}
    </tr>
  );
}

export function ModelsPage({ session }: { session: Session }) {
  const [items, setItems] = useState<RegisteredModel[] | null>(null);
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const admin = can(session, "models:manage");
  const load = () => api.models().then((d) => { setItems(d.items); setError(""); }).catch((e) => setError((e as Error).message));

  useEffect(() => {
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, []);

  return (
    <>
      {error && <div className="error">{error}</div>}
      {msg && <div className="ok" role="status" data-testid="model-message">{msg}</div>}
      {items?.map((m) => (
        <section className="card" key={m.name} aria-label={`Model ${m.name}`} data-testid="model-card" data-model={m.name}>
          <h2>{m.name} <span className="muted" style={{ textTransform: "none" }}>{m.served ? "served from the registry" : "registered (served from the image)"}</span></h2>
          {m.serving && <ServingCard s={m.serving} name={m.name} admin={admin} onChange={() => { setMsg("new drift reference requested"); load(); }} />}
          <div style={{ overflowX: "auto" }}>
            <table data-testid="model-versions">
              <thead><tr>
                <th>Version</th><th>Alias</th><th>Registered</th><th>Origin</th>
                {KEY_METRICS.map(([k, label]) => <th key={k} style={{ textAlign: "right" }}>{label}</th>)}
                {admin && <th />}
              </tr></thead>
              <tbody>
                {m.versions.map((v) => <VersionRow key={v.version} v={v} name={m.name} admin={admin}
                                                   onChange={(s) => { setMsg(s); load(); }} />)}
              </tbody>
            </table>
          </div>
        </section>
      ))}
      {items && !items.length && <div className="empty">No model is registered yet</div>}
    </>
  );
}
