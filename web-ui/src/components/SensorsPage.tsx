import { useEffect, useState } from "react";
import { api, type Sensor, type SensorList } from "../api";

const num = new Intl.NumberFormat();

function age(s: number) {
  if (s < 60) return `${Math.round(s)} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}

function dropPct(st: Sensor["stats"]) {
  const p = st.packets ?? 0, d = st.drops ?? 0;
  if (!p && !d) return "0%";
  return `${((100 * d) / (p + d)).toFixed(d && d / (p + d) < 0.001 ? 3 : 1)}%`;
}

export function SensorsPage() {
  const [data, setData] = useState<SensorList | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    const load = () => api.sensors().then((d) => { setData(d); setError(""); }).catch((e) => setError((e as Error).message));
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, []);

  return (
    <>
      {error && <div className="error">{error}</div>}
      <section className="card" aria-label="Sensor fleet">
        <h2>Sensors {data && (
          <span style={{ textTransform: "none" }} data-testid="sensors-summary">
            ({data.online} of {data.items.length} online)
          </span>)}
        </h2>
        <div style={{ overflowX: "auto" }}>
          <table data-testid="sensor-table">
            <thead><tr>
              <th>Sensor</th><th>Site</th><th>Status</th><th>Last heartbeat</th>
              <th style={{ textAlign: "right" }}>Packets</th><th style={{ textAlign: "right" }}>Drops</th>
              <th style={{ textAlign: "right" }}>Alerts</th><th>Rules</th><th>Engine</th>
            </tr></thead>
            <tbody>
              {data?.items.map((s) => (
                <tr key={s.sensor_id} data-testid="sensor-row" data-sensor-id={s.sensor_id} style={{ cursor: "default" }}>
                  <td className="mono">{s.sensor_id}</td>
                  <td>{s.site}</td>
                  <td>
                    <span className={`status status-${s.online ? "online" : "offline"}`} data-testid="sensor-status">
                      <span aria-hidden="true">{s.online ? "●" : "○"}</span> {s.status}
                    </span>
                  </td>
                  <td className="mono" title={new Date(s.last_seen).toLocaleString()}>{age(s.heartbeat_age_seconds)}</td>
                  <td className="mono" style={{ textAlign: "right" }}>{num.format(s.stats.packets ?? 0)}</td>
                  <td className="mono" style={{ textAlign: "right" }}>{dropPct(s.stats)}</td>
                  <td className="mono" style={{ textAlign: "right" }}>{num.format(s.stats.alerts ?? 0)}</td>
                  <td data-testid="sensor-rules">
                    {num.format(s.stats.rules_loaded ?? 0)} loaded ·{" "}
                    {s.rules_in_sync ? "in sync" : s.applied_error ? <span className="error-text">{s.applied_error}</span> : "updating…"}
                  </td>
                  <td className="muted">{s.engine}{s.stats.engine_up === false ? " (not responding)" : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {data && !data.items.length && <div className="empty">No sensor has registered yet</div>}
        </div>
        <p className="muted" style={{ marginTop: 8 }}>
          A sensor is offline after {data?.offline_after_seconds ?? 15} s without a heartbeat. Its shipper keeps
          buffering events on the sensor and delivers them when the site reconnects.
        </p>
      </section>
    </>
  );
}
