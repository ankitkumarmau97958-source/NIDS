// Typed client for the NIDS REST API.

export type Alert = {
  id: string;
  ts: string;
  sensor_id: string;
  src_ip: string;
  src_port: number;
  dest_ip: string;
  dest_port: number;
  proto: string;
  app_proto: string;
  gid: number;
  sid: number;
  rev: number;
  signature: string;
  category: string;
  severity: number;
  action: string;
  community_id: string;
  raw?: Record<string, unknown>;
  enrichment?: Enrichment | null;
  feedback?: Feedback | null;
};

export type Verdict = "true_positive" | "false_positive";
export type Feedback = {
  label_uid: string; revision: number; alert_id: string; verdict: Verdict; label: 0 | 1; analyst: string;
  labelled_at: string; note?: string; model?: string; published: boolean;
};

export type EndpointContext = {
  ip: string; port: number; zone: "internal" | "external" | "unknown"; hostname: string; owner: string;
  criticality: "" | "low" | "medium" | "high" | "critical"; country: string; asn: number; as_org: string;
};
export type Enrichment = { event_id: string; class_uid: number; severity_id: number; src: EndpointContext; dst: EndpointContext };

export type AlertPage = { total: number; limit: number; offset: number; snapshot: string; items: Alert[] };

export type Stats = {
  snapshot: string;
  total: number;
  by_severity: { severity: number; n: number }[];
  top_signatures: { sid: number; signature: string; n: number }[];
  top_sources: { src_ip: string; n: number }[];
  top_destinations: { dest_ip: string; n: number }[];
  timeline: { minute: string; n: number }[];
};

export type CustomRule = {
  id: number; sid: number; msg: string; rule: string; enabled: boolean; created_by: string; created_at: string;
};
export type RuleSensor = {
  sensor_id: string; site: string; online: boolean; rules_in_sync: boolean; applied_sha: string; applied_ok: boolean;
  applied_error: string; applied_at: string | null;
};
export type RuleList = {
  in_sync: boolean; desired_sha: string; sensors: RuleSensor[];
  sensor: { ok: boolean; ts?: number; error?: string }; items: CustomRule[];
};

export type SensorStats = {
  packets?: number; drops?: number; alerts?: number; rules_loaded?: number; rules_failed?: number;
  uptime_seconds?: number; engine_up?: boolean;
};
export type Sensor = {
  sensor_id: string; hostname: string; site: string; version: string; engine: string; interfaces: string[];
  registered_at: string; last_seen: string; heartbeats: number; stats: SensorStats; applied_sha: string;
  applied_ok: boolean; applied_error: string; online: boolean; status: "online" | "offline";
  heartbeat_age_seconds: number; rules_in_sync: boolean;
};
export type SensorList = { desired_ruleset_sha: string; offline_after_seconds: number; online: number; items: Sensor[] };

export type Session = { token: string; username: string; role: string; permissions?: string[] };

export function can(s: Session | null, perm: string): boolean {
  return !!s?.permissions?.includes(perm);
}

export type GroupStatus = "open" | "acknowledged" | "closed" | "suppressed";
export type AlertGroup = {
  id: number; rule_uid: string; sid: number | null; engine: string; signature: string; category: string;
  severity: number; sensor_id: string; src_ip: string; dst_ip: string; dst_port: number;
  first_seen: string; last_seen: string; count: number; status: GroupStatus; suppression_id: number | null;
  assignee: string | null; note: string; updated_by: string | null; updated_at: string;
};
export type GroupPage = { total: number; events: number; limit: number; offset: number; items: AlertGroup[] };
export type GroupDetail = AlertGroup & {
  sample: Record<string, unknown>; occurrences: { id: string; ts: string; src_port: number; dest_port: number }[];
};
export type Suppression = {
  id: number; rule_uid: string | null; src_cidr: string | null; dst_cidr: string | null; reason: string;
  created_by: string; created_at: string; expires_at: string; hits: number; active: boolean;
};

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const KEY = "nids.session";

export function loadSession(): Session | null {
  try {
    return JSON.parse(sessionStorage.getItem(KEY) || "null");
  } catch {
    return null;
  }
}
export function saveSession(s: Session | null) {
  if (s) sessionStorage.setItem(KEY, JSON.stringify(s));
  else sessionStorage.removeItem(KEY);
}

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

function detail(body: unknown): string {
  if (body && typeof body === "object" && "detail" in body) {
    const d = (body as { detail: unknown }).detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) return d.map((e) => (e as { msg?: string }).msg ?? String(e)).join("; ");
    if (d && typeof d === "object") {
      const o = d as { message?: string; error?: string };
      return [o.message, o.error].filter(Boolean).join(": ");
    }
  }
  return "request failed";
}

// ---- v2.5 model registry / rollout / drift
export interface ModelVersion {
  version: string; created: number; status: string; description: string;
  tags: Record<string, string>; aliases: string[]; metrics: Record<string, number>; params: Record<string, string>;
}
export interface DriftWindow {
  window: number; flows: number; psi_max: number; threshold: number; drifted: boolean; features_drifted: number;
  top: { feature: string; psi: number }[]; reference: string;
}
export interface Serving {
  state: "collecting_reference" | "monitoring"; reference_rows: number; reference_size: number; window: number;
  window_rows: number; windows: number; threshold: number; last: DriftWindow | null; canary_percent: number;
  models: { source: string; registry_ok: boolean; champion: { version: string; label: string } | null;
            challenger: { version: string; label: string } | null; last_error: string };
  counters: Record<string, number>;
}
export interface RegisteredModel {
  name: string; served: boolean; aliases: Record<string, string>; versions: ModelVersion[]; serving: Serving | null;
}

// ---- v3.0 incidents (correlator)
export interface RiskDetail { score: number; base: number; stages: number; asset: number; intel: number; volume: number;
  tactics: number; alerts: number }
export interface Incident {
  id: string; status: "open" | "closed" | "merged"; title: string; risk: number; risk_detail: RiskDetail;
  severity_id: number; tactics: string[]; techniques: string[]; primary_entity: string; first_seen: string;
  last_seen: string; alert_count: number; entity_count: number; merged_into: string | null;
}
export interface IncidentFinding {
  event_uid: string; ts: string; rule_uid: string; sid: number | null; title: string; engine: string; severity_id: number;
  src_ip: string; dst_ip: string; technique: string | null; technique_name: string | null; tactic: string | null; intel: boolean;
}
export interface IncidentEntity { entity: string; zone: string; criticality: string; hostname: string; alerts: number }
export interface IncidentDetail extends Incident { alerts: IncidentFinding[]; entities: IncidentEntity[]; case_id?: number | null }
export interface AttackMatrix {
  tactics: { name: string; id: string }[]; techniques: Record<string, { name: string; tactic: string }>;
}

// ---- v3.1 cases
export type CaseStatus = "new" | "in_progress" | "on_hold" | "resolved" | "closed";
export interface SlaClock { state: "none" | "pending" | "met" | "breached"; due: string | null; remaining: number | null; paused?: boolean }
export interface CaseItem {
  id: number; title: string; description: string; status: CaseStatus; priority: "P1" | "P2" | "P3" | "P4";
  resolution: string | null; assignee: string | null; created_by: string; created_at: string; updated_at: string;
  acknowledged_at: string | null; resolved_at: string | null; closed_at: string | null; ack_due: string;
  resolve_due: string; hold_since: string | null; incidents: string[]; sla: { ack: SlaClock; resolve: SlaClock };
}
export interface TimelineEntry { ts: string; type: "event" | "finding"; actor: string; kind: string; detail: Record<string, unknown> }
export interface CaseDetail extends Omit<CaseItem, "incidents"> {
  incidents: { id: string; title: string; status: string; risk: number; tactics: string[]; alert_count: number;
               first_seen: string; last_seen: string; primary_entity: string }[];
  timeline: TimelineEntry[]; comments: TimelineEntry[];
}

// ---- v3.2 investigation
export interface GraphNode { id: string; center: boolean; zone: string; hostname: string; country: string;
  criticality?: string; events: number; findings?: number }
export interface GraphEdge { source: string; target: string; events: number; findings: number; outbound: number;
  inbound: number; bytes_sent: number; bytes_received: number; ports: number[]; first_seen: string; last_seen: string }
export interface EntityGraph { center: string; hours: number; alerts: number; nodes: GraphNode[]; edges: GraphEdge[];
  incidents: Incident[] }
export interface HuntResult { columns: { name: string; type: string }[]; rows: unknown[][]; row_count: number;
  truncated: boolean; elapsed_ms: number; rows_read: number }
export interface SavedHunt { id: number; name: string; description: string; sql: string; created_by: string; created_at: string }

// ---- v3.3 response
export type ResponseStatus = "proposed" | "approved" | "rejected" | "expired" | "applied" | "failed" | "reverting" | "reverted";
export interface ResponseAction {
  id: number; action: "block_ip"; target: string; backend: string; duration_seconds: number; reason: string;
  playbook: string | null; incident_id: string | null; status: ResponseStatus; requested_by: string; requested_at: string;
  decision: "approve" | "reject" | null; decided_by: string | null; decided_at: string | null; decision_note: string;
  applied_at: string | null; expires_at: string | null; reverted_at: string | null; reverted_by: string | null;
  attempts: number; error: string;
}
export interface Playbook { name: string; description: string; enabled: boolean; min_risk: number; min_tactics: number;
  tactics_any: string[]; steps: { do: string; targets: string; duration?: number; backend?: string }[] }

// ---- v3.4 reports
export interface TimeSummary { n: number; mean: number | null; median: number | null; p90: number | null }
export interface Heatmap { max: number; tactics: { name: string; id: string; findings: number;
  techniques: { technique: string; name: string; findings: number; incidents: number }[] }[] }
export interface SocMetrics {
  period: { start: string; end: string }; mttd: TimeSummary; mtta: TimeSummary; mttr: TimeSummary;
  incidents: { total: number; high_risk: number; top: { id: string; title: string; risk: number }[] };
  heatmap: Heatmap; unmapped_findings: number; alerts: { available: boolean; total?: number };
  cases: { opened: Record<string, number>; resolved: number; sla_breaches: number };
}
export interface ReportItem { id: number; title: string; schedule: string | null; schedule_spec: string | null;
  period_start: string; period_end: string; status: "pending" | "done" | "failed"; requested_by: string;
  requested_at: string; generated_at: string | null; attempts: number; error: string; pages: number | null;
  size: number | null; sha256: string | null }

// ---- v4.4 retro-hunt
export interface RetroHunt { id: number; ioc_type: string; ioc_value: string; ioc_source: string; status: string;
  lookback_days: number; requested_by: string; requested_at: string; finished_at: string | null; days_searched: number;
  events_scanned: number; matches: number; oldest_match: string | null; truncated_days: number; error: string }

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const s = loadSession();
  const headers = new Headers(init.headers);
  if (s) headers.set("Authorization", `Bearer ${s.token}`);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const r = await fetch(path, { ...init, headers });
  const body = await r.json().catch(() => null);
  if (r.status === 401 && s) onUnauthorized();
  if (!r.ok) throw new ApiError(r.status, detail(body));
  return body as T;
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const api = {
  login: (username: string, password: string) =>
    request<{ access_token: string; role: string }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  alerts: (p: Record<string, string | number | undefined>) => request<AlertPage>(`/api/v1/alerts${qs(p)}`),
  alert: (id: string) => request<Alert>(`/api/v1/alerts/${encodeURIComponent(id)}`),
  labelAlert: (id: string, verdict: Verdict, note?: string) =>
    request<Feedback>(`/api/v1/alerts/${encodeURIComponent(id)}/feedback`, {
      method: "POST", body: JSON.stringify({ verdict, note: note || undefined }),
    }),
  stats: (p: Record<string, string | number | undefined>) => request<Stats>(`/api/v1/stats/summary${qs(p)}`),
  rules: () => request<RuleList>("/api/v1/rules"),
  addRule: (rule: string) =>
    request<CustomRule & { applied: boolean; sensors: RuleSensor[] }>("/api/v1/rules", { method: "POST", body: JSON.stringify({ rule }) }),
  deleteRule: (sid: number) => request<{ deleted: number }>(`/api/v1/rules/${sid}`, { method: "DELETE" }),
  me: () => request<{ username: string; role: string; permissions: string[] }>("/api/v1/auth/me"),
  ssoConfig: () => request<{ enabled: boolean; client_id?: string; authorization_endpoint?: string }>("/api/v1/auth/sso"),
  ssoExchange: (code: string, code_verifier: string, redirect_uri: string) =>
    request<{ access_token: string; role: string; username: string }>("/api/v1/auth/sso/exchange",
      { method: "POST", body: JSON.stringify({ code, code_verifier, redirect_uri }) }),
  groups: (p: { status?: GroupStatus[]; q?: string; severity?: string; limit?: number; offset?: number }) => {
    const u = new URLSearchParams();
    for (const s of p.status ?? []) u.append("status", s);
    if (p.q) u.set("q", p.q);
    if (p.severity) u.set("severity", p.severity);
    u.set("limit", String(p.limit ?? 50));
    u.set("offset", String(p.offset ?? 0));
    return request<GroupPage>(`/api/v1/alert-groups?${u}`);
  },
  group: (id: number) => request<GroupDetail>(`/api/v1/alert-groups/${id}`),
  triage: (id: number, status: "open" | "acknowledged" | "closed", note?: string) =>
    request<AlertGroup>(`/api/v1/alert-groups/${id}/status`, { method: "POST", body: JSON.stringify({ status, note }) }),
  suppressions: () => request<Suppression[]>("/api/v1/suppressions"),
  addSuppression: (b: { rule_uid?: string; src_cidr?: string; dst_cidr?: string; reason: string; days: number }) =>
    request<Suppression>("/api/v1/suppressions", { method: "POST", body: JSON.stringify(b) }),
  sensors: () => request<SensorList>("/api/v1/sensors"),
  models: () => request<{ items: RegisteredModel[] }>("/api/v1/models"),
  setAlias: (name: string, alias: "champion" | "challenger", version: string) =>
    request<{ aliases: Record<string, string> }>(`/api/v1/models/${encodeURIComponent(name)}/aliases`,
      { method: "POST", body: JSON.stringify({ alias, version }) }),
  clearChallenger: (name: string) =>
    request<{ aliases: Record<string, string> }>(`/api/v1/models/${encodeURIComponent(name)}/aliases/challenger`,
      { method: "DELETE" }),
  resetDrift: (name: string) =>
    request<{ drift_reset: string }>(`/api/v1/models/${encodeURIComponent(name)}/drift/reset`, { method: "POST" }),
  incidents: (p: { status?: string[]; q?: string; min_risk?: number; limit?: number; offset?: number }) => {
    const u = new URLSearchParams();
    for (const s of p.status ?? []) u.append("status", s);
    if (p.q) u.set("q", p.q);
    if (p.min_risk) u.set("min_risk", String(p.min_risk));
    u.set("limit", String(p.limit ?? 50));
    u.set("offset", String(p.offset ?? 0));
    return request<{ total: number; items: Incident[] }>(`/api/v1/incidents?${u}`);
  },
  incident: (id: string) => request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}`),
  attack: () => request<AttackMatrix>("/api/v1/attack"),
  cases: (p: { status?: CaseStatus[]; assignee?: string; breached?: boolean; q?: string; limit?: number }) => {
    const u = new URLSearchParams();
    for (const s of p.status ?? []) u.append("status", s);
    if (p.assignee !== undefined) u.set("assignee", p.assignee);
    if (p.breached !== undefined) u.set("breached", String(p.breached));
    if (p.q) u.set("q", p.q);
    u.set("limit", String(p.limit ?? 100));
    return request<{ total: number; items: CaseItem[] }>(`/api/v1/cases?${u}`);
  },
  caseDetail: (id: number) => request<CaseDetail>(`/api/v1/cases/${id}`),
  caseAssignees: () => request<{ username: string; role: string }[]>("/api/v1/cases/assignees"),
  createCase: (b: { incident_id?: string; title?: string; description?: string; priority?: string }) =>
    request<CaseDetail>("/api/v1/cases", { method: "POST", body: JSON.stringify(b) }),
  assignCase: (id: number, assignee: string | null) =>
    request<CaseDetail>(`/api/v1/cases/${id}/assign`, { method: "POST", body: JSON.stringify({ assignee }) }),
  caseStatus: (id: number, status: CaseStatus, resolution?: string, note?: string) =>
    request<CaseDetail>(`/api/v1/cases/${id}/status`, { method: "POST", body: JSON.stringify({ status, resolution, note }) }),
  commentCase: (id: number, body: string) =>
    request<CaseDetail>(`/api/v1/cases/${id}/comments`, { method: "POST", body: JSON.stringify({ body }) }),
  entity: (ip: string, hours = 24) => request<EntityGraph>(`/api/v1/entities/${encodeURIComponent(ip)}?hours=${hours}`),
  hunt: (sql: string) => request<HuntResult>("/api/v1/hunt", { method: "POST", body: JSON.stringify({ sql }) }),
  hunts: () => request<{ saved: SavedHunt[]; examples: { name: string; sql: string }[] }>("/api/v1/hunts"),
  saveHunt: (name: string, sql: string, description = "") =>
    request<SavedHunt>("/api/v1/hunts", { method: "POST", body: JSON.stringify({ name, sql, description }) }),
  alertPcap: async (id: string): Promise<{ blob: Blob; packets: number }> => {
    const s = loadSession();
    const r = await fetch(`/api/v1/alerts/${encodeURIComponent(id)}/pcap`, { headers: s ? { Authorization: `Bearer ${s.token}` } : {} });
    if (r.status === 401 && s) onUnauthorized();
    if (!r.ok) throw new ApiError(r.status, detail(await r.json().catch(() => null)));
    return { blob: await r.blob(), packets: Number(r.headers.get("X-Packets") ?? 0) };
  },
  responseActions: (p: { status?: ResponseStatus[]; target?: string; incident_id?: string; limit?: number }) => {
    const u = new URLSearchParams();
    (p.status ?? []).forEach((s) => u.append("status", s));
    if (p.target) u.set("target", p.target);
    if (p.incident_id) u.set("incident_id", p.incident_id);
    u.set("limit", String(p.limit ?? 100));
    return request<{ total: number; items: ResponseAction[] }>(`/api/v1/response/actions?${u}`);
  },
  proposeBlock: (b: { target: string; duration_seconds: number; reason?: string; incident_id?: string; backend?: string }) =>
    request<ResponseAction>("/api/v1/response/actions", { method: "POST", body: JSON.stringify(b) }),
  decideAction: (id: number, approve: boolean, note = "") =>
    request<ResponseAction>(`/api/v1/response/actions/${id}/${approve ? "approve" : "reject"}`, { method: "POST", body: JSON.stringify({ note }) }),
  revertAction: (id: number, note = "") =>
    request<ResponseAction>(`/api/v1/response/actions/${id}/revert`, { method: "POST", body: JSON.stringify({ note }) }),
  playbooks: () => request<{ backends: string[]; playbooks: Playbook[] }>("/api/v1/playbooks").then((r) => r.playbooks),
  socMetrics: (hours: number) => request<SocMetrics>(`/api/v1/soc-metrics?hours=${hours}`),
  reports: () => request<{ total: number; items: ReportItem[] }>("/api/v1/reports?limit=50"),
  reportSchedules: () => request<{ name: string; spec: string }[]>("/api/v1/reports/schedules"),
  requestReport: (hours: number) => request<ReportItem>("/api/v1/reports", { method: "POST", body: JSON.stringify({ hours }) }),
  reportPdf: async (id: number): Promise<Blob> => {
    const s = loadSession();
    const r = await fetch(`/api/v1/reports/${id}/pdf`, { headers: s ? { Authorization: `Bearer ${s.token}` } : {} });
    if (r.status === 401 && s) onUnauthorized();
    if (!r.ok) throw new ApiError(r.status, detail(await r.json().catch(() => null)));
    return r.blob();
  },
  retroHunts: () => request<{ total: number; items: RetroHunt[] }>("/api/v1/retrohunts?limit=20"),
  deleteSuppression: (id: number) => request<{ deleted: number }>(`/api/v1/suppressions/${id}`, { method: "DELETE" }),
};
