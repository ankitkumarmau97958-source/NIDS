import { useEffect, useState, type FormEvent } from "react";
import { api, can, loadSession, saveSession, setUnauthorizedHandler, type Session } from "./api";
import { Dashboard } from "./components/Dashboard";
import { GroupsPage } from "./components/GroupsPage";
import { RulesPage } from "./components/RulesPage";
import { SensorsPage } from "./components/SensorsPage";
import { ModelsPage } from "./components/ModelsPage";
import { IncidentsPage } from "./components/IncidentsPage";
import { CasesPage } from "./components/CasesPage";
import { HuntPage } from "./components/HuntPage";
import { ResponsePage } from "./components/ResponsePage";
import { ReportsPage } from "./components/ReportsPage";
import { SuppressionsPage } from "./components/SuppressionsPage";

// v4.3 single sign-on (Keycloak, MFA enforced there): authorization code + PKCE. The browser only ever talks to
// the identity provider by redirect; the API redeems the code (the console's CSP allows no other origin).
const SSO_KEY = "nids.sso";

function b64url(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function startSso(cfg: { client_id?: string; authorization_endpoint?: string }) {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
  sessionStorage.setItem(SSO_KEY, JSON.stringify({ verifier, state }));
  const q = new URLSearchParams({ client_id: cfg.client_id ?? "", response_type: "code", scope: "openid",
    redirect_uri: `${window.location.origin}/`, code_challenge: challenge, code_challenge_method: "S256", state });
  window.location.assign(`${cfg.authorization_endpoint}?${q}`);
}

async function finishSso(): Promise<Session | null> {
  const q = new URLSearchParams(window.location.search);
  const code = q.get("code");
  if (!code) return null;
  const saved = JSON.parse(sessionStorage.getItem(SSO_KEY) || "null") as { verifier: string; state: string } | null;
  sessionStorage.removeItem(SSO_KEY);
  window.history.replaceState(null, "", "/");
  if (!saved || q.get("state") !== saved.state) throw new Error("Single sign-on failed: the response did not match this sign-in");
  const r = await api.ssoExchange(code, saved.verifier, `${window.location.origin}/`);
  saveSession({ token: r.access_token, username: r.username, role: r.role });
  const me = await api.me();
  return { token: r.access_token, username: r.username, role: me.role, permissions: me.permissions };
}

function Login({ onLogin }: { onLogin: (s: Session) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState<{ enabled: boolean; client_id?: string; authorization_endpoint?: string } | null>(null);

  useEffect(() => {
    api.ssoConfig().then(setSso).catch(() => setSso(null));
    finishSso().then((s) => { if (s) onLogin(s); })
      .catch((err) => { saveSession(null); setError((err as Error).message); });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await api.login(username, password);
      saveSession({ token: r.access_token, username, role: r.role });
      const me = await api.me();
      onLogin({ token: r.access_token, username, role: me.role, permissions: me.permissions });
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="card login" onSubmit={submit} aria-label="Sign in">
        <h1>NIDS Console</h1>
        <div className="field"><label htmlFor="u">Username</label>
          <input id="u" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required /></div>
        <div className="field"><label htmlFor="p">Password</label>
          <input id="p" type="password" autoComplete="current-password" value={password}
            onChange={(e) => setPassword(e.target.value)} required /></div>
        {error && <div className="error" role="alert" data-testid="login-error">{error}</div>}
        <button className="btn primary" type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        {sso?.enabled && <>
          <div className="muted" style={{ textAlign: "center" }}>or</div>
          <button className="btn" type="button" onClick={() => startSso(sso)} data-testid="sso-login">
            Sign in with single sign-on</button>
        </>}
      </form>
    </div>
  );
}

export default function App() {
  const [session, setSession] = useState<Session | null>(loadSession);
  const [tab, setTab] = useState<"alerts" | "groups" | "suppressions" | "rules" | "sensors" | "models" | "incidents" | "cases" | "hunt" | "response" | "reports">("alerts");

  useEffect(() => { setUnauthorizedHandler(() => { saveSession(null); setSession(null); }); }, []);
  useEffect(() => {          // sessions from before v1.4 carry no permissions: fetch them
    if (session && !session.permissions) {
      api.me().then((me) => { const s = { ...session, role: me.role, permissions: me.permissions }; saveSession(s); setSession(s); })
        .catch(() => {});
    }
  }, [session]);

  if (!session) return <Login onLogin={(s) => { saveSession(s); setSession(s); }} />;

  return (
    <>
      <header className="app-header">
        <div className="brand">NIDS<small>Console</small></div>
        <nav className="tabs" role="tablist">
          <button className="tab" role="tab" aria-selected={tab === "alerts"} onClick={() => setTab("alerts")}>Alerts</button>
          {can(session, "incidents:read") &&
            <button className="tab" role="tab" aria-selected={tab === "incidents"} onClick={() => setTab("incidents")}>Incidents</button>}
          {can(session, "cases:read") &&
            <button className="tab" role="tab" aria-selected={tab === "cases"} onClick={() => setTab("cases")}>Cases</button>}
          <button className="tab" role="tab" aria-selected={tab === "groups"} onClick={() => setTab("groups")}>Alert groups</button>
          <button className="tab" role="tab" aria-selected={tab === "suppressions"} onClick={() => setTab("suppressions")}>Suppressions</button>
          <button className="tab" role="tab" aria-selected={tab === "rules"} onClick={() => setTab("rules")}>Rules</button>
          {can(session, "hunt:run") &&
            <button className="tab" role="tab" aria-selected={tab === "hunt"} onClick={() => setTab("hunt")}>Hunt</button>}
          {can(session, "reports:read") &&
            <button className="tab" role="tab" aria-selected={tab === "reports"} onClick={() => setTab("reports")}>Reports</button>}
          {can(session, "response:read") &&
            <button className="tab" role="tab" aria-selected={tab === "response"} onClick={() => setTab("response")}>Response</button>}
          {can(session, "sensors:read") &&
            <button className="tab" role="tab" aria-selected={tab === "sensors"} onClick={() => setTab("sensors")}>Sensors</button>}
          {can(session, "models:read") &&
            <button className="tab" role="tab" aria-selected={tab === "models"} onClick={() => setTab("models")}>Models</button>}
        </nav>
        <span className="spacer" />
        <span className="user" data-testid="whoami">{session.username} · {session.role}</span>
        <button className="btn" onClick={() => { saveSession(null); setSession(null); }}>Sign out</button>
      </header>
      <main>
        {tab === "alerts" && <Dashboard />}
        {tab === "incidents" && <IncidentsPage session={session} />}
        {tab === "cases" && <CasesPage session={session} />}
        {tab === "hunt" && <HuntPage />}
        {tab === "response" && <ResponsePage session={session} />}
        {tab === "reports" && <ReportsPage session={session} />}
        {tab === "groups" && <GroupsPage session={session} />}
        {tab === "suppressions" && <SuppressionsPage session={session} />}
        {tab === "rules" && <RulesPage session={session} />}
        {tab === "sensors" && <SensorsPage />}
        {tab === "models" && <ModelsPage session={session} />}
      </main>
    </>
  );
}
