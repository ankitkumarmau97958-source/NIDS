import { Fragment, useCallback, useEffect, useState } from "react";
import { api, can, loadSession, type Alert, type EndpointContext, type Feedback, type Verdict } from "../api";
import { EntityDrawer } from "./EntityDrawer";
import { Severity } from "./Severity";

export function AlertDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const [alert, setAlert] = useState<Alert | null>(null);
  const [error, setError] = useState("");
  const [entity, setEntity] = useState<string | null>(null);
  const closeEntity = useCallback(() => setEntity(null), []);
  const [pcapBusy, setPcapBusy] = useState(false);
  const [pcapMsg, setPcapMsg] = useState("");

  async function downloadPcap() {
    setPcapBusy(true);
    try {
      const { blob, packets } = await api.alertPcap(id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `alert-${id}.pcap`;
      a.click();
      URL.revokeObjectURL(url);
      setPcapMsg(`${packets} packet${packets === 1 ? "" : "s"} downloaded`);
    } catch (e) {
      setPcapMsg((e as Error).message);
    } finally {
      setPcapBusy(false);
    }
  }

  useEffect(() => {
    let live = true;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const load = (attempt: number) =>
      api.alert(id).then((a) => {
        if (!live) return;
        setAlert(a);
        // enrichment is written by the enricher a moment after the alert; poll briefly for it
        if (!a.enrichment && attempt < 5) retry = setTimeout(() => load(attempt + 1), 1500);
      }).catch((e) => live && setError(String(e.message)));
    load(0);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => { live = false; clearTimeout(retry); window.removeEventListener("keydown", esc); };
  }, [id, onClose]);

  const ti = (alert?.raw as { threat_intel?: ThreatIntelInfo } | undefined)?.threat_intel;
  const bhv = (alert?.raw as { behavior?: BehaviorInfo } | undefined)?.behavior;
  const ml = (alert?.raw as { ml?: MlInfo } | undefined)?.ml;
  const anomaly = (alert?.raw as { anomaly?: AnomalyInfo } | undefined)?.anomaly;
  const drift = (alert?.raw as { drift?: DriftInfo } | undefined)?.drift;
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label="Alert detail" data-testid="alert-drawer">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <h3 style={{ flex: 1 }}>{alert?.signature ?? "Alert"}</h3>
          <button className="btn" onClick={onClose} aria-label="Close">Close</button>
        </div>
        {error && <div className="error">{error}</div>}
        {alert && (
          <>
            <dl className="kv">
              <dt>Severity</dt><dd><Severity sev={alert.severity} /></dd>
              <dt>Time (UTC)</dt><dd className="mono">{alert.ts}</dd>
              <dt>Signature ID</dt><dd className="mono">{alert.gid}:{alert.sid}:{alert.rev}</dd>
              <dt>Category</dt><dd>{alert.category || "—"}</dd>
              <dt>Source</dt><dd className="mono"><button className="linkish" onClick={() => setEntity(alert.src_ip)}
                data-testid="pivot-src" title="Show this host's neighbourhood">{alert.src_ip}</button>:{alert.src_port}</dd>
              <dt>Destination</dt><dd className="mono"><button className="linkish" onClick={() => setEntity(alert.dest_ip)}
                data-testid="pivot-dst" title="Show this host's neighbourhood">{alert.dest_ip}</button>:{alert.dest_port}</dd>
              <dt>Protocol</dt><dd>{alert.proto}{alert.app_proto ? ` / ${alert.app_proto}` : ""}</dd>
              <dt>Action</dt><dd>{alert.action}</dd>
              <dt>Sensor</dt><dd>{alert.sensor_id}</dd>
              <dt>Community ID</dt><dd className="mono">{alert.community_id}</dd>
              <dt>Alert ID</dt><dd className="mono">{alert.id}</dd>
            </dl>
            {can(loadSession(), "pcap:read") && (
              <div className="triage" data-testid="alert-packets">
                <button className="btn" onClick={downloadPcap} disabled={pcapBusy} data-testid="alert-pcap">
                  {pcapBusy ? "Extracting…" : "Download packets (PCAP)"}</button>
                {pcapMsg && <span className="muted" data-testid="pcap-msg">{pcapMsg}</span>}
              </div>
            )}
            <AnalystVerdict alert={alert} onChange={(fb) => setAlert({ ...alert, feedback: fb })} />
            {ti && <ThreatIntel ti={ti} />}
            {bhv && <Behavior b={bhv} />}
            {ml && <MachineLearning m={ml} />}
            {anomaly && <Anomaly a={anomaly} />}
            {drift && <Drift d={drift} />}
            <div data-testid="alert-context">
              <h2 className="section-title">Context</h2>
              {alert.enrichment ? (
                <div className="ctx-grid">
                  <EndpointCard title="Source" ep={alert.enrichment.src} />
                  <EndpointCard title="Destination" ep={alert.enrichment.dst} />
                </div>
              ) : (
                <div className="muted" data-testid="context-pending">Enrichment pending…</div>
              )}
            </div>
            <div>
              <h2 className="section-title">{ti || bhv || ml ? "Raw finding (common event)" : "Raw event (EVE JSON)"}</h2>
              <pre className="json" data-testid="alert-raw">{JSON.stringify(alert.raw, null, 2)}</pre>
            </div>
          </>
        )}
      </aside>
      {entity && <EntityDrawer ip={entity} onClose={closeEntity} />}
    </>
  );
}

function EndpointCard({ title, ep }: { title: string; ep: EndpointContext }) {
  const network = ep.asn ? `AS${ep.asn}${ep.as_org ? ` ${ep.as_org}` : ""}` : "—";
  return (
    <section className="ctx-card" aria-label={`${title} context`} data-testid={`ctx-${title.toLowerCase()}`}>
      <div className="ctx-head">
        <span>{title}</span>
        <span className={`zone zone-${ep.zone}`}>{ep.zone}</span>
      </div>
      <dl className="kv kv-tight">
        <dt>Address</dt><dd className="mono">{ep.ip}{ep.port ? `:${ep.port}` : ""}</dd>
        <dt>Asset</dt><dd data-testid="ctx-asset">{ep.hostname || "unknown asset"}</dd>
        <dt>Owner</dt><dd>{ep.owner || "—"}</dd>
        <dt>Criticality</dt><dd>{ep.criticality ? <span className="pill">{ep.criticality}</span> : "—"}</dd>
        <dt>Country</dt><dd data-testid="ctx-country">{ep.country || "—"}</dd>
        <dt>Network</dt><dd data-testid="ctx-asn">{network}</dd>
      </dl>
    </section>
  );
}

type ThreatIntelInfo = {
  ioc: { type: string; value: string; source: string; confidence: number; threat?: string; tags?: string[]; reference?: string };
  sources?: string[]; matched_field: string; observed_value: string; source_log?: string;
};

function ThreatIntel({ ti }: { ti: ThreatIntelInfo }) {
  const ref = ti.ioc.reference ?? "";
  const safeRef = /^https:\/\//.test(ref);
  return (
    <section data-testid="alert-ti">
      <h2 className="section-title">Threat intelligence</h2>
      <dl className="kv">
        <dt>Indicator</dt><dd className="mono" data-testid="ti-indicator">{ti.ioc.type}: {ti.ioc.value}</dd>
        <dt>Observed</dt><dd className="mono">{ti.observed_value} <span className="muted">({ti.matched_field}{ti.source_log ? `, ${ti.source_log}` : ""})</span></dd>
        <dt>Threat</dt><dd>{ti.ioc.threat || "—"}</dd>
        <dt>Confidence</dt><dd>{ti.ioc.confidence}/100</dd>
        <dt>Sources</dt><dd data-testid="ti-sources">{(ti.sources ?? [ti.ioc.source]).join(", ")}</dd>
        <dt>Tags</dt><dd>{ti.ioc.tags?.length ? ti.ioc.tags.map((t) => <span key={t} className="pill" style={{ marginRight: 4 }}>{t}</span>) : "—"}</dd>
        <dt>Reference</dt><dd className="mono">{safeRef ? <a href={ref} target="_blank" rel="noopener noreferrer">{ref}</a> : (ref || "—")}</dd>
      </dl>
    </section>
  );
}

type BehaviorInfo = {
  detector: string; entity: string; window_seconds: number; evidence_count: number; attack_technique?: string;
  features?: Record<string, unknown>; evidence_uids?: string[];
};

function Behavior({ b }: { b: BehaviorInfo }) {
  const tech = b.attack_technique ?? "";
  const techUrl = /^T\d{4}(\.\d{3})?$/.test(tech) ? `https://attack.mitre.org/techniques/${tech.replace(".", "/")}/` : "";
  const feats = Object.entries(b.features ?? {});
  return (
    <section data-testid="alert-behavior">
      <h2 className="section-title">Behaviour</h2>
      <dl className="kv">
        <dt>Detector</dt><dd data-testid="bhv-detector">{b.detector}</dd>
        <dt>Entity</dt><dd className="mono" data-testid="bhv-entity">{b.entity}</dd>
        <dt>ATT&amp;CK</dt><dd className="mono">{techUrl ? <a href={techUrl} target="_blank" rel="noopener noreferrer">{tech}</a> : (tech || "—")}</dd>
        <dt>Evidence</dt><dd data-testid="bhv-evidence">{b.evidence_count} events in {b.window_seconds}s</dd>
        {feats.map(([k, v]) => (
          <Fragment key={k}><dt>{k.replace(/_/g, " ")}</dt><dd className="mono" data-testid={`bhv-f-${k}`}>{Array.isArray(v) ? v.join(", ") : String(v)}</dd></Fragment>
        ))}
      </dl>
    </section>
  );
}

type MlInfo = {
  model: string; score: number; threshold: number; source_event_uid?: string; features?: Record<string, number>;
  explanation?: { method: string; base: number; other?: number; top: { feature: string; value?: number; contribution: number }[] };
};

type ExplainRow = { feature: string; value?: number; contribution: number };

/** Per-feature attributions as a diverging bar list: right (red) pushes towards the alert, left (blue) away.
 * The signed number is always printed, so the direction never depends on colour alone. */
function Explanation({ rows, unit, caption }: { rows: ExplainRow[]; unit: string; caption: string }) {
  const max = Math.max(...rows.map((r) => Math.abs(r.contribution)), 1e-9);
  return (
    <div data-testid="alert-explanation">
      <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>{caption}</div>
      <div className="explain" role="table" aria-label="Feature contributions">
        <span className="explain-head" role="columnheader">Feature (value)</span>
        <span className="explain-head" role="columnheader">← benign · towards alert →</span>
        <span className="explain-head explain-val" role="columnheader">{unit}</span>
        {rows.map((r) => {
          const w = `${(Math.abs(r.contribution) / max) * 50}%`;
          return (
            <Fragment key={r.feature}>
              <span className="explain-feat mono" role="cell" data-testid="explain-row" title={r.feature}>
                {r.feature.replace(/_/g, " ")}
                {r.value !== undefined && <span className="muted">({r.value})</span>}
              </span>
              <span className="explain-track" role="cell" aria-hidden="true">
                <span className={`explain-bar ${r.contribution >= 0 ? "pos" : "neg"}`} style={{ width: w }} />
              </span>
              <span className="explain-val mono" role="cell" data-testid={`explain-val-${r.feature}`}>
                {r.contribution >= 0 ? "+" : "−"}{Math.abs(r.contribution).toFixed(3)}
              </span>
            </Fragment>
          );
        })}
      </div>
    </div>
  );
}

function MachineLearning({ m }: { m: MlInfo }) {
  const pct = Math.round(m.score * 100);
  return (
    <section data-testid="alert-ml">
      <h2 className="section-title">Machine learning</h2>
      <dl className="kv">
        <dt>Model</dt><dd className="mono" data-testid="ml-model">{m.model}</dd>
        <dt>Score</dt>
        <dd>
          <span className="mono" data-testid="ml-score">{m.score.toFixed(2)}</span>
          <span className="muted"> (flagged at ≥ {m.threshold.toFixed(2)})</span>
          <div className="meter" aria-hidden="true"><div className="meter-fill" style={{ width: `${pct}%` }} /></div>
        </dd>
        {Object.entries(m.features ?? {}).map(([k, v]) => (
          <Fragment key={k}><dt>{k.replace(/_/g, " ")}</dt><dd className="mono" data-testid={`ml-f-${k}`}>{v}</dd></Fragment>
        ))}
        {m.source_event_uid && <><dt>Flow event</dt><dd className="mono">{m.source_event_uid}</dd></>}
      </dl>
      {m.explanation && (
        <Explanation rows={m.explanation.top} unit="log-odds"
          caption={`Why: TreeSHAP, top ${m.explanation.top.length} features (base ${m.explanation.base.toFixed(2)}, others ${(m.explanation.other ?? 0).toFixed(2)})`} />
      )}
    </section>
  );
}

type AnomalyInfo = {
  model: string; entity: string; score: number; threshold: number; window_flows: number; host_windows?: number;
  cold?: boolean; scores?: Record<string, number>; thresholds?: Record<string, number>;
  window?: Record<string, number>; deviations?: Record<string, number>; evidence_uids?: string[];
  explanation?: { method: string; top: { feature: string; value?: number; iforest?: number; autoencoder?: number }[] };
};

type DriftInfo = { model: string; psi_max: number; threshold: number; features_drifted: number; window_flows: number;
                   top: { feature: string; psi: number }[] };

/** Model input drift: which features moved, by PSI (a magnitude, so one hue; tick = alert threshold). */
function Drift({ d }: { d: DriftInfo }) {
  const max = Math.max(d.threshold * 2, ...d.top.map((t) => t.psi));
  return (
    <section data-testid="alert-drift">
      <h2 className="section-title">Model input drift</h2>
      <dl className="kv">
        <dt>Model</dt><dd className="mono" data-testid="drift-model">{d.model}</dd>
        <dt>Max PSI</dt><dd className="mono">{d.psi_max.toFixed(2)} (threshold {d.threshold})</dd>
        <dt>Window</dt><dd>{d.window_flows} flows · {d.features_drifted} features drifted</dd>
      </dl>
      <div className="psi">
        {d.top.map((t) => (
          <div className="psi-row" key={t.feature} data-testid="alert-drift-row">
            <span className="mono psi-feat">{t.feature}</span>
            <span className="psi-track" aria-hidden="true">
              <span className="psi-bar" style={{ width: `${Math.min(100, (100 * t.psi) / max)}%` }} />
              <span className="psi-thr" style={{ left: `${(100 * d.threshold) / max}%` }} />
            </span>
            <span className="mono psi-val">{t.psi.toFixed(2)}</span>
          </div>
        ))}
      </div>
      <p className="muted">The flow classifier's alerts are less reliable until the change is understood: review it,
        then retrain or start a new reference on the Models page.</p>
    </section>
  );
}

function Anomaly({ a }: { a: AnomalyInfo }) {
  // score is min(model / threshold) over both models: 1.0 is the alert line; the meter tops out at 3x
  const pct = Math.min(100, Math.round((a.score / 3) * 100));
  return (
    <section data-testid="alert-anomaly">
      <h2 className="section-title">Host anomaly</h2>
      <dl className="kv">
        <dt>Model</dt><dd className="mono" data-testid="anomaly-model">{a.model}</dd>
        <dt>Host</dt><dd className="mono" data-testid="anomaly-entity">{a.entity}</dd>
        <dt>Score</dt>
        <dd>
          <span className="mono" data-testid="anomaly-score">{a.score.toFixed(2)}</span>
          <span className="muted"> × threshold (both models must reach 1.00)</span>
          <div className="meter" aria-hidden="true"><div className="meter-fill" style={{ width: `${pct}%` }} /></div>
        </dd>
        {Object.entries(a.scores ?? {}).map(([k, v]) => (
          <Fragment key={k}>
            <dt>{k}</dt>
            <dd className="mono" data-testid={`anomaly-model-${k}`}>
              {v.toFixed(4)}{a.thresholds?.[k] !== undefined && <span className="muted"> / {a.thresholds[k].toFixed(4)}</span>}
            </dd>
          </Fragment>
        ))}
        <dt>Baseline</dt>
        <dd>{a.cold ? "cold (new host, no baseline yet)" : `${a.host_windows ?? "?"} windows learned`}</dd>
        <dt>Window</dt><dd>{a.window_flows} connections</dd>
        {Object.entries(a.deviations ?? {}).map(([k, v]) => (
          <Fragment key={k}><dt>{k.replace(/_/g, " ")}</dt><dd className="mono" data-testid={`anomaly-dev-${k}`}>{v}</dd></Fragment>
        ))}
      </dl>
      {a.explanation && (
        <Explanation
          rows={a.explanation.top.map((t) => ({ feature: t.feature, value: t.value, contribution: t.autoencoder ?? 0 }))}
          unit="AE share"
          caption={`Why: top ${a.explanation.top.length} features by combined evidence; bar = share of the autoencoder's reconstruction error`} />
      )}
    </section>
  );
}

const VERDICT_TEXT: Record<Verdict, string> = { true_positive: "True positive", false_positive: "False positive" };

/** v2.4: the analyst's verdict on this alert. It becomes a label on the `labels` topic and, for ML alerts,
 * a training row (the model input travels with the alert). Each change is a new revision. */
function AnalystVerdict({ alert, onChange }: { alert: Alert; onChange: (fb: Feedback) => void }) {
  const session = loadSession();
  const fb = alert.feedback;
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const mayLabel = can(session, "alerts:label");
  const raw = alert.raw as { ml?: { input?: unknown }; anomaly?: { input?: unknown } } | undefined;
  const trainable = Boolean(raw?.ml?.input || raw?.anomaly?.input);
  const submit = (v: Verdict) => {
    setBusy(true);
    setErr("");
    api.labelAlert(alert.id, v, note).then((r) => { onChange({ ...r, published: false }); setNote(""); })
      .catch((e) => setErr(String(e.message))).finally(() => setBusy(false));
  };
  return (
    <section data-testid="alert-verdict">
      <h2 className="section-title">Analyst verdict</h2>
      <dl className="kv">
        <dt>Verdict</dt>
        <dd data-testid="verdict-current" data-verdict={fb?.verdict ?? "none"}>
          {fb ? <>
            <strong>{VERDICT_TEXT[fb.verdict]}</strong>
            <span className="muted"> by {fb.analyst}, revision {fb.revision}{fb.published ? "" : " (queued for the label topic)"}</span>
          </> : <span className="muted">not reviewed</span>}
        </dd>
        <dt>Training</dt>
        <dd className="muted">{trainable ? "an ML alert: the verdict becomes a training row" : "kept as a label (not a model input)"}</dd>
      </dl>
      {mayLabel && (
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginTop: 8 }}>
          <input aria-label="Verdict note" placeholder="Note (optional)" value={note} maxLength={2000}
            onChange={(e) => setNote(e.target.value)} data-testid="verdict-note" style={{ flex: "1 1 180px" }} />
          <button className="btn" disabled={busy || fb?.verdict === "true_positive"} data-testid="verdict-tp"
            onClick={() => submit("true_positive")}>True positive</button>
          <button className="btn" disabled={busy || fb?.verdict === "false_positive"} data-testid="verdict-fp"
            onClick={() => submit("false_positive")}>False positive</button>
        </div>
      )}
      {err && <div className="error">{err}</div>}
    </section>
  );
}
