import { useCallback, useEffect, useState } from "react";
import { api, can, type Heatmap, type ReportItem, type Session, type SocMetrics, type TimeSummary } from "../api";

const PERIODS = [[24, "Last 24 hours"], [168, "Last 7 days"], [720, "Last 30 days"]] as const;
const RAMP_STEPS = 6;

function human(s: number | null) {
  if (s == null) return "–";
  if (s < 60) return `${s.toFixed(1)} s`;
  if (s < 3600) return `${(s / 60).toFixed(1)} min`;
  if (s < 86400) return `${(s / 3600).toFixed(1)} h`;
  return `${(s / 86400).toFixed(1)} d`;
}

// same scale as the PDF (sqrt, so one finding still shows); colours come from CSS (light and dark ramps)
export function heatStep(n: number, max: number) {
  if (n <= 0 || max <= 0) return -1;
  return Math.min(RAMP_STEPS - 1, Math.round(Math.sqrt(n / max) * (RAMP_STEPS - 1)));
}

function Kpi({ id, label, t, hint }: { id: string; label: string; t: TimeSummary; hint: string }) {
  return (
    <div className="card kpi" data-testid="soc-kpi" data-kpi={id} data-n={t.n} title={hint}>
      <div className="label">{label}</div>
      <div className="value">{human(t.mean)}</div>
      <div className="muted" style={{ fontSize: 12 }}>
        {t.n ? `median ${human(t.median)} · p90 ${human(t.p90)} · n=${t.n}` : "no data in this period"}
      </div>
    </div>
  );
}

export function HeatmapView({ hm }: { hm: Heatmap }) {
  return (
    <div className="heatmap" data-testid="heatmap" role="table" aria-label="ATT&CK findings per technique">
      {hm.tactics.map((t) => (
        <div key={t.id} className="heat-col" role="rowgroup" data-testid="heat-col" data-tactic={t.name}>
          <div className="heat-head" role="columnheader"><strong>{t.name}</strong><span className="muted">{t.id} · {t.findings}</span></div>
          {t.techniques.map((x) => {
            const step = heatStep(x.findings, hm.max);
            return (
              <div key={x.technique} role="cell" className={`heat-cell heat-${step}`} data-testid="heat-cell"
                data-technique={x.technique} data-findings={x.findings}
                title={`${x.technique} ${x.name}: ${x.findings} findings in ${x.incidents} incidents (${t.name})`}>
                <strong>{x.technique}</strong> <span className="heat-name">{x.name}</span>
                <div className="heat-n">{x.findings}<span> ({x.incidents})</span></div>
              </div>
            );
          })}
        </div>
      ))}
    </div>
  );
}

export function ReportsPage({ session }: { session: Session }) {
  const [hours, setHours] = useState<number>(24);
  const [m, setM] = useState<SocMetrics | null>(null);
  const [list, setList] = useState<{ total: number; items: ReportItem[] } | null>(null);
  const [schedules, setSchedules] = useState<{ name: string; spec: string }[]>([]);
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const writer = can(session, "reports:write");

  const load = useCallback(() => {
    api.socMetrics(hours).then((x) => { setM(x); setError(""); }).catch((e) => setError((e as Error).message));
    api.reports().then(setList).catch((e) => setError((e as Error).message));
  }, [hours]);
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t); }, [load]);
  useEffect(() => { api.reportSchedules().then(setSchedules).catch(() => undefined); }, []);

  async function generate() {
    try {
      const r = await api.requestReport(hours);
      setMsg(`Report #${r.id} queued; it appears below when generated.`);
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  }
  async function download(r: ReportItem) {
    try {
      const blob = await api.reportPdf(r.id);
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `nids-report-${r.id}.pdf`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <>
      <section className="card filters" aria-label="Report period">
        <div className="seg" role="group" aria-label="Period">
          {PERIODS.map(([h, l]) => (
            <button key={h} aria-pressed={hours === h} onClick={() => setHours(h)} data-testid={`report-period-${h}`}>{l}</button>
          ))}
        </div>
        {writer && <button className="btn primary" onClick={generate} data-testid="report-generate">Generate PDF for this period</button>}
        {msg && <span className="muted" role="status" data-testid="report-msg">{msg}</span>}
      </section>
      {error && <div className="error" role="alert">{error}</div>}
      {m && (
        <>
          <section className="kpis" aria-label="Response times">
            <Kpi id="mttd" label="MTTD" t={m.mttd} hint="Mean time to detect: first finding of an incident to the incident" />
            <Kpi id="mtta" label="MTTA" t={m.mtta} hint="Mean time to acknowledge: case opened to acknowledged" />
            <Kpi id="mttr" label="MTTR" t={m.mttr} hint="Mean time to resolve: case opened to resolved" />
            <div className="card kpi" data-testid="soc-kpi" data-kpi="incidents">
              <div className="label">Incidents</div>
              <div className="value">{m.incidents.total}</div>
              <div className="muted" style={{ fontSize: 12 }}>{m.incidents.high_risk} high risk · {m.alerts.available ? `${m.alerts.total} alerts` : "alerts unavailable"}</div>
            </div>
          </section>
          <section className="card" aria-label="ATT&CK heatmap">
            <h2>MITRE ATT&amp;CK heatmap</h2>
            <p className="muted">Findings per technique, under its tactic; incidents in brackets. Darker means more findings.
              {m.unmapped_findings ? ` ${m.unmapped_findings} findings (ML, anomaly) have no technique.` : ""}</p>
            <HeatmapView hm={m.heatmap} />
            {!m.heatmap.max && <div className="empty">No findings mapped to ATT&amp;CK in this period</div>}
          </section>
        </>
      )}
      <section className="card" aria-label="Reports">
        <h2>Reports {list && <span style={{ textTransform: "none" }}>({list.total})</span>}</h2>
        <p className="muted">Scheduled: {schedules.map((s) => `${s.name} (${s.spec})`).join(", ") || "none"}. Times are UTC.</p>
        <div style={{ overflowX: "auto" }}>
          <table data-testid="report-table">
            <thead><tr><th>#</th><th>Report</th><th>Period (UTC)</th><th>Status</th><th>Generated</th><th /></tr></thead>
            <tbody>
              {list?.items.map((r) => (
                <tr key={r.id} data-testid="report-row" data-id={r.id} data-status={r.status} data-schedule={r.schedule ?? ""}>
                  <td className="mono">{r.id}</td>
                  <td>{r.title}<div className="muted">by {r.requested_by}</div></td>
                  <td className="mono">{r.period_start.slice(0, 16).replace("T", " ")} – {r.period_end.slice(0, 16).replace("T", " ")}</td>
                  <td><span className={`status rep-${r.status}`}>{r.status}</span>{r.error && <div className="muted">{r.error}</div>}</td>
                  <td className="mono">{r.generated_at ? new Date(r.generated_at).toLocaleString() : ""}
                    {r.pages ? <div className="muted">{r.pages} pages · {Math.round((r.size ?? 0) / 1024)} KB</div> : null}</td>
                  <td>{r.status === "done" && <button className="btn" onClick={() => download(r)} data-testid="report-download">PDF</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {list && !list.items.length && <div className="empty">No reports yet</div>}
        </div>
      </section>
    </>
  );
}
