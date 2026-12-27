import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, type AlertPage, type Stats } from "../api";
import { BarList } from "./BarList";
import { AlertDrawer } from "./AlertDrawer";
import { Severity, SevIcon } from "./Severity";
import { TimelineChart } from "./TimelineChart";

const RANGES = [
  { key: "15m", label: "15m", ms: 15 * 60e3 },
  { key: "1h", label: "1h", ms: 3600e3 },
  { key: "24h", label: "24h", ms: 24 * 3600e3 },
  { key: "7d", label: "7d", ms: 7 * 24 * 3600e3 },
  { key: "all", label: "All", ms: 0 },
] as const;
type RangeKey = (typeof RANGES)[number]["key"];
const PAGE = 25;
const POLL_MS = 2000;

function useDebounced<T>(v: T, ms: number) {
  const [d, setD] = useState(v);
  useEffect(() => { const t = setTimeout(() => setD(v), ms); return () => clearTimeout(t); }, [v, ms]);
  return d;
}

export function Dashboard() {
  const [range, setRange] = useState<RangeKey>("1h");
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [srcIp, setSrcIp] = useState("");
  const q = useDebounced(search.trim(), 300);
  const [live, setLive] = useState(true);
  const [offset, setOffset] = useState(0);
  const [snapshot, setSnapshot] = useState<string | undefined>();
  const [page, setPage] = useState<AlertPage | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [updated, setUpdated] = useState<Date | null>(null);
  const seen = useRef<Set<string>>(new Set());
  const [fresh, setFresh] = useState<Set<string>>(new Set());

  const rangeMs = RANGES.find((r) => r.key === range)!.ms;
  const startIso = useCallback(() => (rangeMs ? new Date(Date.now() - rangeMs).toISOString() : undefined), [rangeMs]);

  // filter change -> back to first page, new snapshot
  useEffect(() => { setOffset(0); setSnapshot(undefined); seen.current = new Set(); }, [range, severity, q, srcIp]);

  const load = useCallback(async () => {
    const start = startIso();
    const browsing = offset > 0;
    try {
      const p = await api.alerts({
        start, severity: severity || undefined, q: q || undefined, src_ip: srcIp || undefined,
        limit: PAGE, offset, snapshot: browsing ? snapshot : undefined,
      });
      if (!browsing) {
        setSnapshot(p.snapshot);
        const s = await api.stats({
          start, snapshot: p.snapshot, severity: severity || undefined, q: q || undefined, src_ip: srcIp || undefined,
        });
        setStats(s);
        const newIds = p.items.filter((a) => seen.current.size && !seen.current.has(a.id)).map((a) => a.id);
        p.items.forEach((a) => seen.current.add(a.id));
        setFresh(new Set(newIds));
      }
      setPage(p);
      setError("");
      setUpdated(new Date());
    } catch (e) {
      setError((e as Error).message);
    }
  }, [startIso, severity, q, srcIp, offset, snapshot]);

  useEffect(() => { load(); }, [range, severity, q, srcIp, offset]); // eslint-disable-line react-hooks/exhaustive-deps

  // live mode polls the first page; browsing older pages freezes on the snapshot
  useEffect(() => {
    if (!live || offset > 0) return;
    const t = setInterval(load, POLL_MS);
    return () => clearInterval(t);
  }, [live, offset, load]);

  const sevCount = (s: number) => stats?.by_severity.find((r) => r.severity === s)?.n ?? 0;
  const topSigs = useMemo(() => (stats?.top_signatures ?? []).map((r) => ({
    key: String(r.sid), label: r.signature, n: r.n, title: `${r.signature} (sid ${r.sid})` })), [stats]);
  const topSrc = useMemo(() => (stats?.top_sources ?? []).map((r) => ({ key: r.src_ip, label: r.src_ip, n: r.n })), [stats]);

  return (
    <>
      <section className="card filters" aria-label="Filters">
        <div className="seg" role="group" aria-label="Time range">
          {RANGES.map((r) => (
            <button key={r.key} aria-pressed={range === r.key} onClick={() => setRange(r.key)}>{r.label}</button>
          ))}
        </div>
        <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)} data-testid="filter-severity">
          <option value="">All severities</option>
          <option value="1">High</option>
          <option value="2">Medium</option>
          <option value="3">Low</option>
        </select>
        <input type="search" placeholder="Search signature, IP or SID" aria-label="Search" value={search}
          onChange={(e) => setSearch(e.target.value)} data-testid="search" />
        <input placeholder="Source IP" aria-label="Source IP" value={srcIp} onChange={(e) => setSrcIp(e.target.value.trim())}
          style={{ width: 140 }} />
        <span className="spacer" />
        <button className="live" onClick={() => setLive(!live)} aria-pressed={live} data-testid="live-toggle"
          style={{ border: 0, background: "none" }}>
          <span className={`dot ${live && offset === 0 ? "on" : ""}`} />
          {offset > 0 ? "Paused (browsing)" : live ? "Live" : "Paused"}
          {updated && <span style={{ color: "var(--text-muted)" }}>· {updated.toLocaleTimeString()}</span>}
        </button>
      </section>

      {error && <div className="card error" role="alert">{error}</div>}

      <section className="kpis" aria-label="Summary">
        <div className="card kpi"><div className="label">Total alerts</div>
          <div className="value" data-testid="kpi-total">{stats?.total ?? "—"}</div></div>
        {[1, 2, 3].map((s) => (
          <div className="card kpi" key={s}>
            <div className="label"><SevIcon sev={s} /> {s === 1 ? "High" : s === 2 ? "Medium" : "Low"} severity</div>
            <div className="value" data-testid={`kpi-sev-${s}`}>{stats ? sevCount(s) : "—"}</div>
          </div>
        ))}
      </section>

      <section className="grid-2">
        <div className="card"><h2>Alerts over time</h2>
          <TimelineChart data={stats?.timeline ?? []} startMs={rangeMs ? Date.now() - rangeMs : null} /></div>
        <div className="card"><h2>Top signatures</h2>
          <BarList items={topSigs} total={stats?.total ?? 0} testId="top-signatures" onSelect={(sid) => setSearch(sid)} /></div>
        <div className="card"><h2>Top sources</h2>
          <BarList items={topSrc} total={stats?.total ?? 0} testId="top-sources" onSelect={(ip) => setSrcIp(ip)} /></div>
      </section>

      <section className="card" aria-label="Alerts">
        <h2>Alerts {page && <span style={{ textTransform: "none" }}>({page.total})</span>}</h2>
        <div style={{ overflowX: "auto" }}>
          <table data-testid="alert-table">
            <thead><tr>
              <th>Time</th><th>Severity</th><th>Signature</th><th>SID</th><th>Source</th><th>Destination</th><th>Proto</th>
            </tr></thead>
            <tbody>
              {page?.items.map((a) => (
                <tr key={a.id} data-testid="alert-row" data-id={a.id} data-sid={a.sid} className={fresh.has(a.id) ? "fresh" : ""}
                  onClick={() => setSelected(a.id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setSelected(a.id)}>
                  <td className="mono">{new Date(a.ts).toLocaleString()}</td>
                  <td><Severity sev={a.severity} /></td>
                  <td>{a.signature}</td>
                  <td className="mono">{a.sid}</td>
                  <td className="mono">{a.src_ip}:{a.src_port}</td>
                  <td className="mono">{a.dest_ip}:{a.dest_port}</td>
                  <td>{a.app_proto || a.proto}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {page && !page.items.length && <div className="empty">No alerts match these filters</div>}
        </div>
        {page && page.total > PAGE && (
          <div className="pager">
            <span>{offset + 1}–{Math.min(offset + PAGE, page.total)} of {page.total}</span>
            <button className="btn" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Newer</button>
            <button className="btn" disabled={offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}
              data-testid="next-page">Older</button>
          </div>
        )}
      </section>

      {selected && <AlertDrawer id={selected} onClose={() => setSelected(null)} />}
    </>
  );
}
