"""NIDS REST API (v0.8): authentication, alert search, alert detail, stats, Zeek log search."""
from __future__ import annotations

import json
import logging
import re
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi import Path as PathParam
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field, field_validator

from nids_core.alerting import TRIAGE_STATUSES, AlertStore
from nids_core.cases import CaseError, CaseStore, parse_sla
from nids_core.assets import AssetStore
from nids_core.clickhouse import ClickHouse, ClickHouseError
from nids_core.hunt import EXAMPLES as HUNT_EXAMPLES
from nids_core.hunt import GRAPH_SQL, NODE_SQL, HuntError, SavedHunts, check_ip
from nids_core.hunt import graph as entity_graph
from nids_core.hunt import run as hunt_run
from nids_core.hunt import validate as validate_hunt
from nids_core.correlation import IncidentStore, attack_matrix
from nids_core.iocs import IocStore
from nids_core.labels import FeedbackStore
from nids_core.ti import BadIOC
from nids_core.soar import ResponseError, ResponseStore, load_playbooks, parse_protect
from nids_core.reports import ReportStore, parse_schedules
from .oidc import OIDC, OIDCError, role_from_claims, username_from_claims
from nids_core.pii import redact
from nids_core.retrohunt import RetroError, RetroStore

from . import queries
from .config import Settings
from .rules import RuleError, RuleStore, lint
from .security import (DUMMY_HASH, PERMISSIONS, ROLES, LoginLimiter, has_perm, TokenError, create_token, decode_token,
                       hash_password, verify_password)
from .users import UserStore

log = logging.getLogger("nids.api")
settings = Settings()
ch = ClickHouse(url=settings.ch_url)
hunter = ClickHouse(url=settings.ch_url, user=settings.ch_hunter_user, password=settings.ch_hunter_password,
                    timeout=30)                       # v3.2: read-only hunting user (08_hunter.sql)
users = UserStore(settings.pg_dsn)
limiter = LoginLimiter(settings.login_max_failures, settings.login_lock_seconds)
rules = RuleStore(settings.pg_dsn, offline_after=settings.fleet_offline_seconds)
assets = AssetStore(settings.pg_dsn)
iocs = IocStore(settings.pg_dsn)
groups = AlertStore(settings.pg_dsn)
feedback = FeedbackStore(settings.pg_dsn)
incidents = IncidentStore(settings.pg_dsn)
cases_store = CaseStore(settings.pg_dsn, parse_sla(settings.case_sla))
saved_hunts = SavedHunts(settings.pg_dsn)
oidc = OIDC(settings.oidc_issuer, settings.oidc_internal, settings.oidc_audience, settings.oidc_console_client) \
    if settings.oidc_issuer else None                                              # v4.3 SSO
retro = RetroStore(settings.pg_dsn)                                                 # v4.4
report_store = ReportStore(settings.pg_dsn)                                        # v3.4
report_schedules = parse_schedules(settings.report_schedules)
playbooks = load_playbooks(settings.soar_playbooks, settings.soar_backends)          # v3.3: refuse to start on a bad file
response = ResponseStore(settings.pg_dsn, settings.soar_backends, protect=parse_protect(settings.soar_protect),
                         proposal_ttl=settings.soar_proposal_ttl, playbooks=playbooks)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate()
    users.init()
    rules.init()
    iocs.init()
    groups.init()
    feedback.init()
    incidents.init()
    cases_store.init()
    saved_hunts.init()
    response.init()
    report_store.init()
    retro.init()
    seeded = assets.init(settings.asset_seed or None)
    if seeded:
        log.warning("asset inventory seeded with %d entries", seeded)
    if settings.admin_password:
        if users.ensure_admin(settings.admin_user, hash_password(settings.admin_password)):
            log.warning("bootstrap admin user %r created", settings.admin_user)
    yield


app = FastAPI(title="NIDS API", version=settings.version, lifespan=lifespan,
              docs_url="/docs", openapi_url="/openapi.json")
app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins),
                   allow_methods=["GET", "POST", "DELETE"], allow_headers=["Authorization", "Content-Type"])

oauth2 = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token", auto_error=False)


@app.exception_handler(ClickHouseError)
async def ch_error(_: Request, exc: ClickHouseError):
    log.error("clickhouse error: %s", exc)
    return JSONResponse(status_code=502, content={"detail": "event store query failed"})


# ------------------------------------------------------------------ auth helpers
class Principal(BaseModel):
    username: str
    role: str


UNAUTH = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or missing credentials",
                       headers={"WWW-Authenticate": "Bearer"})


def current_user(token: Annotated[str | None, Depends(oauth2)]) -> Principal:
    if not token:
        raise UNAUTH
    try:
        claims = decode_token(token, settings.jwt_secret, settings.jwt_issuer)
    except TokenError:
        if oidc is None:
            raise UNAUTH
        try:                                       # v4.3: a Keycloak access token (API / CLI clients)
            kc = oidc.verify(token)
        except OIDCError:
            raise UNAUTH
        role = role_from_claims(kc)
        if role is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "no NIDS role for this identity")
        return Principal(username=username_from_claims(kc), role=role)
    if claims.get("idp") == "keycloak":            # console session of an SSO user: role checked at sign-in
        return Principal(username=claims["sub"], role=claims["role"])
    u = users.get_for_auth(claims["sub"])
    if not u or u["disabled"]:
        raise UNAUTH
    return Principal(username=u["username"], role=u["role"])  # role from DB, not token


def require(*roles: str):
    def dep(p: Annotated[Principal, Depends(current_user)]) -> Principal:
        if p.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
        return p
    return dep


def perm(name: str):
    """Dependency: the caller's role must grant permission `name` (see security.PERMISSIONS)."""
    has_perm("admin", name)                       # validates the name when the route is declared

    def dep(p: Annotated[Principal, Depends(current_user)]) -> Principal:
        if not has_perm(p.role, name):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"missing permission {name}")
        return p
    return dep


READ = require("admin", "analyst", "viewer")      # any signed-in user (auth/me)


def shield(p: Principal, data, where: str):
    """v4.4: personal data (e-mails, credentials in URLs, auth headers, owners, card numbers) is masked unless
    the caller holds pii:read; a clear-text response that contained any is audited."""
    masked, n = redact(data)
    if not n:
        return data
    if has_perm(p.role, "pii:read"):
        users.audit(p.username, "pii_access", {"endpoint": where, "items": n})
        return data
    return masked


def _login(username: str, password: str) -> dict:
    wait = limiter.retry_after(username)
    if wait:
        users.audit(username, "login_locked")
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many failed logins",
                            headers={"Retry-After": str(wait)})
    u = users.get(username)
    ok = verify_password(password, u["password_hash"] if u else DUMMY_HASH)
    if not u or not ok or u["disabled"]:
        limiter.failure(username)
        users.audit(username, "login_failed")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid username or password")
    limiter.success(username)
    users.touch_login(username)
    users.audit(username, "login_ok")
    token = create_token(u["username"], u["role"], settings.jwt_secret, settings.jwt_issuer,
                         settings.token_ttl_min)
    return {"access_token": token, "token_type": "bearer", "expires_in": settings.token_ttl_min * 60,
            "role": u["role"]}


# ------------------------------------------------------------------ models
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class NewUser(BaseModel):
    username: str
    password: str = Field(min_length=10, max_length=256)
    role: Literal["admin", "analyst", "viewer"] = "viewer"

    @field_validator("username")
    @classmethod
    def _u(cls, v: str) -> str:
        if not USERNAME_RE.match(v):
            raise ValueError("username must be 3-32 chars of letters, digits, _ . -")
        return v


def _filter(start, end, sid, src_ip, dest_ip, severity, category, q, sensor_id=None) -> queries.AlertFilter:
    for name, ip in (("src_ip", src_ip), ("dest_ip", dest_ip)):
        if ip:
            try:
                queries.valid_ip(ip)
            except ValueError:
                raise HTTPException(422, f"{name} is not a valid IP address")
    if start and end and end <= start:
        raise HTTPException(422, "'end' must be after 'start'")
    return queries.AlertFilter(start, end, sid, src_ip, dest_ip, severity, category, q, sensor_id=sensor_id)


def _alert(row: dict) -> dict:
    row = dict(row)
    row["ts"] = queries.iso(row["ts"])
    for k in ("src_port", "dest_port", "gid", "sid", "rev", "severity"):
        row[k] = int(row[k])
    return row


# ------------------------------------------------------------------ routes
@app.get("/health", tags=["system"])
def health():
    ch_ok, pg_ok = ch.ping(), users.ping()
    body = {"status": "ok" if ch_ok and pg_ok else "degraded", "version": settings.version,
            "clickhouse": ch_ok, "postgres": pg_ok}
    return JSONResponse(body, status_code=200 if ch_ok and pg_ok else 503)


@app.post("/api/v1/auth/login", tags=["auth"])
def login(body: LoginBody):
    return _login(body.username, body.password)


@app.post("/api/v1/auth/token", tags=["auth"], include_in_schema=True)
def token(form: Annotated[OAuth2PasswordRequestForm, Depends()]):
    """OAuth2 password flow (used by the Swagger 'Authorize' button)."""
    return _login(form.username, form.password)


class SSOExchange(BaseModel):
    code: str = Field(min_length=10, max_length=4096)
    code_verifier: str = Field(min_length=43, max_length=128)
    redirect_uri: str = Field(min_length=8, max_length=512)


@app.get("/api/v1/auth/sso", tags=["auth"])
def sso_config():
    """v4.3: whether single sign-on is available, and where the console sends the browser."""
    return oidc.public_config() if oidc else {"enabled": False}


@app.post("/api/v1/auth/sso/exchange", tags=["auth"])
def sso_exchange(body: SSOExchange):
    """v4.3: redeem the console's authorization code (PKCE) with Keycloak and open a NIDS session. Keycloak has
    already required the second factor; the NIDS role comes from the realm roles."""
    if oidc is None:
        raise HTTPException(404, "single sign-on is not configured")
    try:
        kc = oidc.exchange(body.code, body.code_verifier, body.redirect_uri)
    except OIDCError as e:
        users.audit(None, "sso_failed", {"reason": str(e)[:200]})
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "single sign-on failed") from None
    name, role = username_from_claims(kc), role_from_claims(kc)
    if role is None:
        users.audit(name, "sso_denied", {"reason": "no NIDS role"})
        raise HTTPException(status.HTTP_403_FORBIDDEN, "no NIDS role for this identity")
    users.audit(name, "sso_login", {"role": role, "idp": "keycloak", "session": kc.get("sid", "")})
    token = create_token(name, role, settings.jwt_secret, settings.jwt_issuer, settings.token_ttl_min, idp="keycloak")
    return {"access_token": token, "token_type": "bearer", "role": role, "username": name,
            "expires_in": settings.token_ttl_min * 60}


@app.get("/api/v1/auth/me", tags=["auth"])
def me(p: Annotated[Principal, Depends(READ)]):
    return {**p.model_dump(), "permissions": sorted(PERMISSIONS[p.role])}


@app.get("/api/v1/alerts", tags=["alerts"])
def list_alerts(
    p: Annotated[Principal, Depends(perm("alerts:read"))],
    start: datetime | None = None,
    end: datetime | None = None,
    sid: Annotated[int | None, Query(ge=1, le=4_294_967_295)] = None,
    src_ip: Annotated[str | None, Query(max_length=45)] = None,
    dest_ip: Annotated[str | None, Query(max_length=45)] = None,
    severity: Annotated[int | None, Query(ge=1, le=4)] = None,
    category: Annotated[str | None, Query(max_length=128)] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    sensor_id: Annotated[str | None, Query(pattern=r"^[a-z0-9][a-z0-9-]{2,62}$")] = None,
    sort: Literal["ts_desc", "ts_asc", "severity"] = "ts_desc",
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    snapshot: datetime | None = None,
):
    """Alerts keep arriving while an analyst pages through results. Every response carries a
    `snapshot` (event-store time); pass it back on the next pages so count and pages stay
    consistent and nothing shifts or repeats."""
    f = _filter(start, end, sid, src_ip, dest_ip, severity, category, q, sensor_id)
    f.snapshot = queries.ch_time(snapshot) if snapshot else str(ch.scalar("SELECT now64(3, 'UTC') AS t"))
    count_sql, list_sql, params = queries.alerts_list(f, limit, offset, sort)
    total = int(ch.scalar(count_sql, params) or 0)
    items = [_alert(r) for r in ch.query(list_sql, params)]
    return {"total": total, "limit": limit, "offset": offset, "snapshot": queries.iso(f.snapshot),
            "items": shield(p, items, "alerts")}


@app.get("/api/v1/alerts/{alert_id}", tags=["alerts"])
def get_alert(alert_id: UUID, p: Annotated[Principal, Depends(perm("alerts:read"))]):
    rows = ch.query(queries.alert_detail(), {"id": str(alert_id)})
    if not rows:
        raise HTTPException(404, "alert not found")
    a = _alert(rows[0])
    try:
        a["raw"] = json.loads(a["raw"])
    except (TypeError, ValueError):
        pass
    a["enrichment"] = None             # filled once the enricher has processed the alert
    coords = ch.query(queries.alert_coords(), {"id": str(alert_id)})
    topic = coords[0]["kafka_topic"] if coords else ""
    if topic == "detections" and isinstance(a.get("raw"), dict):
        # a finding from another engine carries its own enriched endpoints; its bus coordinates are
        # detections-topic offsets and must never be looked up as sensor.eve offsets
        f = a["raw"]
        a["enrichment"] = {"event_id": f["metadata"]["uid"], "class_uid": f["class_uid"],
                           "severity_id": f["severity_id"],
                           "src": _endpoint_from_doc(f["src_endpoint"]), "dst": _endpoint_from_doc(f["dst_endpoint"])}
    elif topic == "sensor.eve" and int(coords[0]["kafka_partition"]) >= 0:
        ev = ch.query(queries.event_for_source(), {"topic": "sensor.eve",
                                                    "part": int(coords[0]["kafka_partition"]),
                                                    "off": int(coords[0]["kafka_offset"])})
        if ev:
            e = _event(ev[0])
            a["enrichment"] = {"event_id": e["event_id"], "src": e["src"], "dst": e["dst"],
                               "class_uid": e["class_uid"], "severity_id": e["severity_id"]}
    a["feedback"] = feedback.latest(a["id"])
    return shield(p, a, "alert")


# ------------------------------------------------------------------ v2.4 analyst feedback -> labels
class FeedbackBody(BaseModel):
    verdict: Literal["true_positive", "false_positive"]
    note: str | None = Field(default=None, max_length=2000)


@app.post("/api/v1/alerts/{alert_id}/feedback", tags=["alerts"], status_code=201)
def alert_feedback(alert_id: UUID, body: FeedbackBody, p: Annotated[Principal, Depends(perm("alerts:label"))]):
    """Record the analyst's verdict on an alert. Each call adds a revision (the newest is the alert's verdict);
    the labeler publishes it to the `labels` topic, from where it reaches the training sets. Verdicts on ML
    alerts carry the model's input row."""
    a = get_alert(alert_id, p)
    lab = feedback.record(a, body.verdict, p.username, body.note)
    users.audit(p.username, "alert_labelled", {"alert_id": a["id"], "sid": a["sid"], "verdict": body.verdict,
                                                "revision": lab["revision"]})
    return lab


@app.get("/api/v1/labels", tags=["alerts"])
def list_labels(p: Annotated[Principal, Depends(perm("alerts:read"))], limit: int = Query(100, ge=1, le=1000)):
    """Most recent verdicts (every revision), newest first, and whether each has reached the bus."""
    return {"items": feedback.history(limit), **feedback.counts()}


# ------------------------------------------------------------------ v2.5 model registry, rollout, drift
MODEL_NAMES = ("flow-xgb", "host-anomaly")
SERVED = {"flow-xgb"}                              # served from the registry by the mlscore service


def _registry():
    from nids_core.modelregistry import Registry
    if not settings.model_registry:
        raise HTTPException(503, "no model registry configured")
    return Registry(settings.model_registry, timeout=10)


def _model_name(name: str) -> str:
    if name not in MODEL_NAMES:
        raise HTTPException(404, "unknown model")
    return name


def _serving() -> dict | None:
    if not settings.mlscore_url:
        return None
    import urllib.request
    try:
        with urllib.request.urlopen(settings.mlscore_url.rstrip("/") + "/drift", timeout=5) as r:
            return json.loads(r.read())
    except (OSError, ValueError):
        return None


def _version_out(reg, v: dict, aliases: dict) -> dict:
    metrics, params = {}, {}
    if v.get("run_id"):
        try:
            data = reg.run(v["run_id"]).get("data", {})
            metrics = {m["key"]: m["value"] for m in data.get("metrics", [])}
            params = {m["key"]: m["value"] for m in data.get("params", [])}
        except Exception:  # noqa: BLE001 - a missing run must not hide the version
            pass
    return {"version": str(v["version"]), "created": int(v.get("creation_timestamp", 0)),
            "status": v.get("status", ""), "description": v.get("description", ""),
            "tags": {t["key"]: t["value"] for t in v.get("tags", [])},
            "aliases": sorted(a for a, n in aliases.items() if n == str(v["version"])),
            "metrics": metrics, "params": params}


@app.get("/api/v1/models", tags=["models"])
def list_models(p: Annotated[Principal, Depends(perm("models:read"))]):
    """Registered models, their versions (metrics, aliases) and, for the served model, what the scorer runs:
    champion, challenger, canary share, shadow agreement and the input-drift monitor."""
    from nids_core.modelregistry import RegistryError
    reg = _registry()
    serving = _serving()
    out = []
    try:
        for name in MODEL_NAMES:
            m = reg.model(name)
            if m is None:
                continue
            aliases = {a["alias"]: str(a["version"]) for a in m.get("aliases", [])}
            out.append({"name": name, "served": name in SERVED, "aliases": aliases,
                        "tags": {t["key"]: t["value"] for t in m.get("tags", [])},
                        "versions": [_version_out(reg, v, aliases) for v in reversed(reg.versions(name))],
                        "serving": serving if name in SERVED else None})
    except RegistryError as ex:
        raise HTTPException(503, f"model registry unavailable: {ex}"[:300])
    return {"items": out, "registry": settings.model_registry}


class AliasBody(BaseModel):
    alias: Literal["champion", "challenger"]
    version: str = Field(pattern=r"^[0-9]{1,6}$")


@app.post("/api/v1/models/{name}/aliases", tags=["models"])
def set_model_alias(name: str, body: AliasBody, p: Annotated[Principal, Depends(perm("models:manage"))]):
    """Point champion (promotion, rollback) or challenger (shadow / canary) at a version. The scorer picks the
    change up within seconds, between two transactions."""
    from nids_core.modelregistry import NotFound, RegistryError
    reg = _registry()
    name = _model_name(name)
    try:
        reg.version(name, body.version)
    except NotFound:
        raise HTTPException(404, "unknown model version")
    except RegistryError as ex:
        raise HTTPException(503, f"model registry unavailable: {ex}"[:300])
    before = reg.aliases(name).get(body.alias)
    reg.set_alias(name, body.alias, body.version)
    if body.alias == "champion" and reg.aliases(name).get("challenger") == body.version:
        reg.delete_alias(name, "challenger")             # the promoted challenger is the champion now
    users.audit(p.username, "model_alias_set", {"model": name, "alias": body.alias, "version": body.version,
                                                "previous": before})
    return {"name": name, "aliases": reg.aliases(name)}


@app.delete("/api/v1/models/{name}/aliases/challenger", tags=["models"])
def clear_challenger(name: str, p: Annotated[Principal, Depends(perm("models:manage"))]):
    reg = _registry()
    name = _model_name(name)
    before = reg.aliases(name).get("challenger")
    reg.delete_alias(name, "challenger")
    users.audit(p.username, "model_alias_cleared", {"model": name, "alias": "challenger", "previous": before})
    return {"name": name, "aliases": reg.aliases(name)}


@app.post("/api/v1/models/{name}/drift/reset", tags=["models"])
def reset_drift_reference(name: str, p: Annotated[Principal, Depends(perm("models:manage"))]):
    """Start a new drift reference (after a reviewed, expected change in traffic). The scorer collects it
    from the next flows."""
    import uuid as _uuid
    from nids_core.modelserving import DRIFT_RESET_TAG
    reg = _registry()
    name = _model_name(name)
    if name not in SERVED:
        raise HTTPException(409, "this model has no drift monitor")
    token = _uuid.uuid4().hex
    reg.set_tag(name, DRIFT_RESET_TAG, token)
    users.audit(p.username, "model_drift_reset", {"model": name, "token": token})
    return {"name": name, "drift_reset": token}

def _endpoint_from_doc(ep: dict) -> dict:
    """Common-event endpoint -> the flat shape used by the alert-detail `enrichment` block."""
    return {"ip": ep.get("ip", ""), "port": int(ep.get("port", 0)), "zone": ep.get("zone", "unknown"),
            "hostname": ep.get("hostname", ""), "owner": (ep.get("owner") or {}).get("name", ""),
            "criticality": ep.get("criticality", ""), "country": (ep.get("location") or {}).get("country", ""),
            "asn": int((ep.get("autonomous_system") or {}).get("number", 0)),
            "as_org": (ep.get("autonomous_system") or {}).get("name", "")}


def _endpoint_out(row: dict, prefix: str) -> dict:
    return {k: row.get(f"{prefix}_{k}") for k in ("ip", "port", "zone", "hostname", "owner", "criticality",
                                                  "country", "asn", "as_org")}


def _event(row: dict) -> dict:
    row = dict(row)
    row["event_id"] = row.pop("eid")
    row["ts"] = queries.iso(row["ts"])
    for k in queries.EVENT_INTS:
        row[k] = int(row[k])
    out = {k: v for k, v in row.items() if not k.startswith(("src_", "dst_"))}
    out["src"], out["dst"] = _endpoint_out(row, "src"), _endpoint_out(row, "dst")
    if "doc" in out:
        try:
            out["doc"] = json.loads(out["doc"])
        except (TypeError, ValueError):
            pass
    return out


# ------------------------------------------------------------------ v1.2 common events + assets
@app.get("/api/v1/events", tags=["events"])
def list_events(
    p: Annotated[Principal, Depends(perm("events:read"))],
    start: datetime | None = None,
    end: datetime | None = None,
    class_uid: Annotated[int | None, Query(description="2004 finding, 4001 network, 4002 http, 4003 dns, 4007 ssh")] = None,
    ip: Annotated[str | None, Query(max_length=45)] = None,
    zone: Literal["internal", "external", "unknown"] | None = None,
    country: Annotated[str | None, Query(pattern="^[A-Za-z]{2}$")] = None,
    hostname: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
):
    """Normalised + enriched events (NIDS common event v1, OCSF-aligned)."""
    if class_uid is not None and class_uid not in queries.EVENT_CLASSES:
        raise HTTPException(422, f"class_uid must be one of {queries.EVENT_CLASSES}")
    if ip:
        try:
            queries.valid_ip(ip)
        except ValueError:
            raise HTTPException(422, "ip is not a valid IP address")
    sql, params = queries.events_list(start, end, class_uid, ip, zone, country, hostname, limit, offset)
    return {"limit": limit, "offset": offset, "items": shield(p, [_event(r) for r in ch.query(sql, params)], "events")}


@app.get("/api/v1/events/{event_id}", tags=["events"])
def get_event(event_id: UUID, p: Annotated[Principal, Depends(perm("events:read"))]):
    rows = ch.query(queries.event_detail(), {"id": str(event_id)})
    if not rows:
        raise HTTPException(404, "event not found")
    return shield(p, _event(rows[0]), "event")


@app.get("/api/v1/stats/summary", tags=["stats"])
def stats_summary(
    p: Annotated[Principal, Depends(perm("alerts:read"))],
    start: datetime | None = None,
    end: datetime | None = None,
    top: Annotated[int, Query(ge=1, le=50)] = 10,
    snapshot: datetime | None = None,
    sid: Annotated[int | None, Query(ge=1, le=4_294_967_295)] = None,
    src_ip: Annotated[str | None, Query(max_length=45)] = None,
    dest_ip: Annotated[str | None, Query(max_length=45)] = None,
    severity: Annotated[int | None, Query(ge=1, le=4)] = None,
    category: Annotated[str | None, Query(max_length=128)] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    sensor_id: Annotated[str | None, Query(pattern=r"^[a-z0-9][a-z0-9-]{2,62}$")] = None,
):
    """Same filters as /alerts, so dashboard tiles and charts always describe the listed alerts."""
    f = _filter(start, end, sid, src_ip, dest_ip, severity, category, q, sensor_id)
    f.snapshot = queries.ch_time(snapshot) if snapshot else str(ch.scalar("SELECT now64(3, 'UTC') AS t"))
    out = {"snapshot": queries.iso(f.snapshot)}
    for key, (sql, params) in queries.stats(f, top).items():
        rows = ch.query(sql, params)
        if key == "total":
            out[key] = int(rows[0]["n"]) if rows else 0
            continue
        for r in rows:
            r["n"] = int(r["n"])
            if "sig_name" in r:
                r["signature"] = r.pop("sig_name")
            for k in ("sid", "severity"):
                if k in r:
                    r[k] = int(r[k])
            if "minute" in r:
                r["minute"] = queries.iso(r["minute"])
        out[key] = rows
    return out


@app.get("/api/v1/zeek", tags=["zeek"])
def list_zeek(
    p: Annotated[Principal, Depends(perm("events:read"))],
    log_type: Literal["conn", "dns", "http", "ssl", "ssh", "notice", "weird", "files"] | None = None,
    src_ip: Annotated[str | None, Query(max_length=45)] = None,
    q: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
):
    if src_ip:
        try:
            queries.valid_ip(src_ip)
        except ValueError:
            raise HTTPException(422, "src_ip is not a valid IP address")
    sql, params = queries.zeek_list(log_type, src_ip, q, limit, offset)
    items = []
    for r in ch.query(sql, params):
        r["ts"] = queries.iso(r["ts"])
        r["src_port"], r["dest_port"] = int(r["src_port"]), int(r["dest_port"])
        try:
            r["raw"] = json.loads(r["raw"])
        except (TypeError, ValueError):
            pass
        items.append(r)
    return {"limit": limit, "offset": offset, "items": shield(p, items, "zeek")}


class RuleBody(BaseModel):
    rule: str = Field(min_length=10, max_length=4096)




def _sensor_compat(st: dict) -> dict:
    """v1.0 single-sensor shape kept for older clients: ok == the fleet is in sync."""
    err = "" if st["in_sync"] else ("rejected by " + ", ".join(st["failed"]) if st["failed"]
                                    else "waiting for sensors to apply the ruleset")
    return {"sha256": st["desired_sha"], "ok": st["in_sync"], "error": err}


@app.get("/api/v1/rules", tags=["rules"])
def list_rules(p: Annotated[Principal, Depends(perm("rules:read"))]):
    st = rules.fleet_status()
    return {"in_sync": st["in_sync"], "desired_sha": st["desired_sha"], "sensors": st["sensors"],
            "sensor": _sensor_compat(st), "items": rules.list()}


@app.post("/api/v1/rules", tags=["rules"], status_code=201)
def upload_rule(body: RuleBody, p: Annotated[Principal, Depends(perm("rules:write"))]):
    """Upload one custom Suricata rule (sid 1100000-1199999). The rule is syntax-checked by the validation
    sensor's own Suricata engine before it is stored; the fleet manager then pushes it to every sensor,
    which hot-reloads (no restart). `applied` is true once every online sensor runs it."""
    try:
        parsed = lint(body.rule)
    except RuleError as e:
        raise HTTPException(422, str(e))
    if rules.get(parsed["sid"]):
        raise HTTPException(409, f"sid {parsed['sid']} already exists")
    check = rules.validate_on_sensor(parsed["rule"])
    if not check.get("ok"):
        users.audit(p.username, "rule_rejected", {"sid": parsed["sid"], "error": check.get("error")})
        raise HTTPException(503 if check.get("timeout") else 422,
                            {"message": "rule rejected by Suricata", "error": check.get("error", "")})
    row = rules.add(parsed, p.username)
    st = rules.wait_applied()
    users.audit(p.username, "rule_added", {"sid": parsed["sid"], "applied": st["in_sync"]})
    return {**row, "applied": st["in_sync"], "desired_sha": st["desired_sha"], "sensors": st["sensors"],
            "sensor": _sensor_compat(st)}


@app.delete("/api/v1/rules/{sid}", tags=["rules"])
def delete_rule(sid: int, p: Annotated[Principal, Depends(perm("rules:delete"))]):
    if not rules.delete(sid):
        raise HTTPException(404, "rule not found")
    st = rules.wait_applied()
    users.audit(p.username, "rule_deleted", {"sid": sid})
    return {"deleted": sid, "applied": st["in_sync"], "sensors": st["sensors"]}


# ------------------------------------------------------------------ v1.5 sensor fleet
@app.get("/api/v1/sensors", tags=["sensors"])
def list_sensors(p: Annotated[Principal, Depends(perm("sensors:read"))]):
    """Registered sensors with health (last heartbeat, engine counters) and ruleset state."""
    items, desired = rules.fleet.sensors(settings.fleet_offline_seconds)
    return {"desired_ruleset_sha": desired, "offline_after_seconds": settings.fleet_offline_seconds,
            "online": sum(x["online"] for x in items), "items": items}


@app.delete("/api/v1/sensors/{sensor_id}", tags=["sensors"])
def delete_sensor(sensor_id: Annotated[str, PathParam(pattern=r"^[a-z0-9][a-z0-9-]{2,62}$")],
                  p: Annotated[Principal, Depends(perm("sensors:manage"))]):
    """Decommission a sensor record (a running agent re-registers on its next heartbeat)."""
    if not rules.fleet.delete(sensor_id):
        raise HTTPException(404, "sensor not found")
    users.audit(p.username, "sensor_deleted", {"sensor_id": sensor_id})
    return {"deleted": sensor_id}


@app.get("/api/v1/notifications", tags=["notifications"])
def notifications(p: Annotated[Principal, Depends(perm("notifications:read"))],
                  limit: Annotated[int, Query(ge=1, le=200)] = 50):
    try:
        with users._conn() as c:
            return c.execute("SELECT ts, channel, alerts, ok, error FROM notifications_log "
                             "ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
    except Exception:  # table appears once the notifier has started
        return []


class AssetBody(BaseModel):
    cidr: str = Field(min_length=3, max_length=49)
    name: str = Field(min_length=1, max_length=128)
    owner: str = Field(default="", max_length=128)
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    tags: list[str] = Field(default_factory=list, max_length=16)


@app.get("/api/v1/assets", tags=["assets"])
def list_assets(p: Annotated[Principal, Depends(perm("assets:read"))]):
    return assets.list()


@app.post("/api/v1/assets", tags=["assets"], status_code=201)
def upsert_asset(body: AssetBody, p: Annotated[Principal, Depends(perm("assets:write"))]):
    """Create or update (by cidr) an asset. The enricher picks the change up within seconds."""
    try:
        row = assets.upsert(body.model_dump(), p.username)
    except ValueError as e:
        raise HTTPException(422, str(e))
    users.audit(p.username, "asset_upserted", {"cidr": row["cidr"], "name": row["name"]})
    return row


@app.delete("/api/v1/assets/{asset_id}", tags=["assets"])
def delete_asset(asset_id: int, p: Annotated[Principal, Depends(perm("assets:delete"))]):
    if not assets.delete(asset_id):
        raise HTTPException(404, "asset not found")
    users.audit(p.username, "asset_deleted", {"id": asset_id})
    return {"deleted": asset_id}


# ------------------------------------------------------------------ v1.3 threat intelligence
class IocBody(BaseModel):
    type: Literal["ip", "domain", "url", "sha256", "md5"]
    value: str = Field(min_length=1, max_length=2048)
    confidence: int = Field(default=80, ge=0, le=100)
    threat: str = Field(default="", max_length=120)
    tags: list[str] = Field(default_factory=list, max_length=16)
    ttl_days: int | None = Field(default=None, ge=1, le=3650)


@app.get("/api/v1/iocs", tags=["threat-intel"])
def list_iocs(p: Annotated[Principal, Depends(perm("iocs:read"))],
              q: Annotated[str | None, Query(min_length=1, max_length=256)] = None,
              type: Literal["ip", "domain", "url", "sha256", "md5"] | None = None,  # noqa: A002
              source: Annotated[str | None, Query(max_length=64)] = None,
              limit: Annotated[int, Query(ge=1, le=500)] = 50,
              offset: Annotated[int, Query(ge=0, le=100_000)] = 0):
    """Active indicators (feeds + manual), newest first."""
    return {"limit": limit, "offset": offset, **iocs.search(q, type, source, limit, offset)}


@app.post("/api/v1/iocs", tags=["threat-intel"], status_code=201)
def add_ioc(body: IocBody, p: Annotated[Principal, Depends(perm("iocs:write"))]):
    """Add a manual indicator (source `manual`). The matcher picks it up within seconds."""
    try:
        row = iocs.add_manual(body.type, body.value, body.confidence, body.threat, body.tags, p.username,
                              body.ttl_days)
    except BadIOC as e:
        raise HTTPException(422, str(e))
    users.audit(p.username, "ioc_added", {"type": row["type"], "value": row["value"]})
    return row


@app.delete("/api/v1/iocs/{ioc_id}", tags=["threat-intel"])
def delete_ioc(ioc_id: int, p: Annotated[Principal, Depends(perm("iocs:delete"))]):
    if not iocs.delete(ioc_id):
        raise HTTPException(404, "indicator not found")
    users.audit(p.username, "ioc_deleted", {"id": ioc_id})
    return {"deleted": ioc_id}


@app.get("/api/v1/ti/feeds", tags=["threat-intel"])
def ti_feeds(p: Annotated[Principal, Depends(perm("iocs:read"))]):
    """Feed health (last fetch, last success, indicator count, error) and active indicators per source."""
    return {"feeds": iocs.feeds(), **iocs.stats()}


# ------------------------------------------------------------------ v3.0 incidents (correlator) and ATT&CK
@app.get("/api/v1/incidents", tags=["incidents"])
def list_incidents(p: Annotated[Principal, Depends(perm("incidents:read"))],
                   status_: Annotated[list[Literal["open", "closed", "merged"]] | None, Query(alias="status")] = None,
                   min_risk: Annotated[int, Query(ge=0, le=100)] = 0,
                   q: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
                   limit: Annotated[int, Query(ge=1, le=500)] = 50,
                   offset: Annotated[int, Query(ge=0, le=100_000)] = 0):
    """Correlated incidents, newest activity first. q: title text, entity IP, incident id or technique id."""
    res = incidents.list(list(status_ or ["open"]), min_risk, q, limit, offset)
    return {"limit": limit, "offset": offset, **res}


@app.get("/api/v1/incidents/{iid}", tags=["incidents"])
def get_incident(iid: UUID, p: Annotated[Principal, Depends(perm("incidents:read"))]):
    """One incident with its findings (time order), entities and risk breakdown. A merged incident names the
    incident it was merged into (`merged_into`)."""
    inc = incidents.get(str(iid))
    if not inc:
        raise HTTPException(404, "incident not found")
    inc["case_id"] = cases_store.case_of(str(iid))
    return inc


@app.get("/api/v1/attack", tags=["incidents"])
def attack(p: Annotated[Principal, Depends(perm("incidents:read"))]):
    """The ATT&CK mapping the correlator applies (tactics in kill-chain order, techniques, Suricata classtypes)."""
    return attack_matrix()


# ------------------------------------------------------------------ v4.4 retro-hunt: new indicators vs stored history
class RetroBody(BaseModel):
    type: Literal["ip", "domain", "url", "sha256", "md5"]
    value: str = Field(min_length=1, max_length=2048)
    lookback_days: int = Field(default=365, ge=1, le=400)


@app.get("/api/v1/retrohunts", tags=["threat-intel"])
def list_retrohunts(p: Annotated[Principal, Depends(perm("iocs:read"))],
                    value: Annotated[str | None, Query(max_length=2048)] = None,
                    limit: Annotated[int, Query(ge=1, le=500)] = 50,
                    offset: Annotated[int, Query(ge=0, le=100_000)] = 0):
    """Retro-hunts, newest first. Every new indicator (feed or manual) is hunted for in stored history."""
    return {"limit": limit, "offset": offset, **retro.list(limit, offset, value)}


@app.get("/api/v1/retrohunts/{hid}", tags=["threat-intel"])
def get_retrohunt(hid: int, p: Annotated[Principal, Depends(perm("iocs:read"))]):
    h = retro.get(hid)
    if not h:
        raise HTTPException(404, "retro-hunt not found")
    return h


@app.post("/api/v1/retrohunts", tags=["threat-intel"], status_code=202)
def request_retrohunt(body: RetroBody, p: Annotated[Principal, Depends(perm("iocs:write"))]):
    """Hunt one indicator through stored history again (e.g. with a longer look-back)."""
    try:
        h = retro.request(body.type, body.value, p.username, body.lookback_days)
    except RetroError as e:
        raise HTTPException(e.status, str(e)) from None
    users.audit(p.username, "retrohunt_requested", {"id": h["id"], "type": body.type, "value": h["ioc_value"]})
    return h


# ------------------------------------------------------------------ v3.4 reports: MTTD / MTTA / MTTR, ATT&CK heatmap, PDF
class ReportRequest(BaseModel):
    hours: int | None = Field(default=None, ge=1, le=92 * 24)
    start: datetime | None = None
    end: datetime | None = None
    title: str = Field(default="", max_length=200)


def _report_out(r: dict) -> dict:
    return {k: v for k, v in r.items() if k != "pdf"}


@app.get("/api/v1/soc-metrics", tags=["reports"])
def soc_metrics(p: Annotated[Principal, Depends(perm("reports:read"))],
                hours: Annotated[int, Query(ge=1, le=92 * 24)] = 24):
    """MTTD / MTTA / MTTR (mean, median, p90, n), activity counts and the ATT&CK heatmap for the last `hours`:
    the numbers a report would contain, live."""
    return report_store.live(hunter, hours)


@app.get("/api/v1/reports/schedules", tags=["reports"])
def report_schedule_list(p: Annotated[Principal, Depends(perm("reports:read"))]):
    return [{"name": s.name, "spec": s.spec} for s in report_schedules]


@app.get("/api/v1/reports", tags=["reports"])
def list_reports(p: Annotated[Principal, Depends(perm("reports:read"))],
                 schedule: Annotated[str | None, Query(max_length=40)] = None,
                 limit: Annotated[int, Query(ge=1, le=500)] = 50,
                 offset: Annotated[int, Query(ge=0, le=100_000)] = 0):
    """Generated and queued reports, newest first (scheduled and on demand)."""
    return {"limit": limit, "offset": offset, **report_store.list(limit, offset, schedule)}


@app.post("/api/v1/reports", tags=["reports"], status_code=202)
def request_report(body: ReportRequest, p: Annotated[Principal, Depends(perm("reports:write"))]):
    """Queue a PDF report for the last `hours`, or for start .. end. The reporter generates it within seconds."""
    from datetime import timedelta, timezone
    if body.hours:
        end = datetime.now(timezone.utc)
        start = end - timedelta(hours=body.hours)
    elif body.start and body.end:
        start, end = (x if x.tzinfo else x.replace(tzinfo=timezone.utc) for x in (body.start, body.end))
    else:
        raise HTTPException(422, "give hours, or start and end")
    try:
        r = report_store.request(start, end, p.username, body.title)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    users.audit(p.username, "report_requested", {"id": r["id"], "start": start.isoformat(), "end": end.isoformat()})
    return r


@app.get("/api/v1/reports/{rid}", tags=["reports"])
def get_report(rid: int, p: Annotated[Principal, Depends(perm("reports:read"))]):
    r = report_store.get(rid)
    if not r:
        raise HTTPException(404, "report not found")
    return r


@app.get("/api/v1/reports/{rid}/pdf", tags=["reports"])
def report_pdf(rid: int, p: Annotated[Principal, Depends(perm("reports:read"))]):
    r = report_store.get(rid, with_pdf=True)
    if not r:
        raise HTTPException(404, "report not found")
    if r["status"] != "done":
        raise HTTPException(409, f"report is {r['status']}" + (f": {r['error']}" if r["error"] else ""))
    users.audit(p.username, "report_download", {"id": rid})
    return Response(content=bytes(r["pdf"]), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="nids-report-{rid}.pdf"',
                             "X-SHA256": r["sha256"]})


# ------------------------------------------------------------------ v3.3 response: playbooks, human-approved blocks
RESPONSE_STATUSES = Literal["proposed", "approved", "rejected", "expired", "applied", "failed", "reverting", "reverted"]


def response_call(fn, *args, **kw):
    try:
        return fn(*args, **kw)
    except ResponseError as e:
        raise HTTPException(e.status, str(e)) from None


class ProposeBody(BaseModel):
    action: Literal["block_ip"] = "block_ip"
    target: str = Field(min_length=2, max_length=64)
    duration_seconds: int = Field(default=3600, ge=60, le=30 * 86400)
    backend: str = Field(default="", max_length=64)
    reason: str = Field(default="", max_length=1000)
    incident_id: UUID | None = None


class DecisionBody(BaseModel):
    note: str = Field(default="", max_length=1000)


@app.get("/api/v1/playbooks", tags=["response"])
def list_playbooks(p: Annotated[Principal, Depends(perm("response:read"))]):
    """The loaded playbooks (NIDS_SOAR_PLAYBOOKS) and the enforcement backends blocks can go to."""
    return {"backends": list(settings.soar_backends),
            "playbooks": [{"name": b.name, "description": b.description, "enabled": b.enabled, "min_risk": b.min_risk,
                           "min_tactics": b.min_tactics, "tactics_any": list(b.tactics_any),
                           "steps": [{"do": s.do, "targets": s.targets, "duration": s.duration,
                                      "backend": s.backend or response.default_backend} if s.do == "block_ip"
                                     else {"do": s.do} for s in b.steps]} for b in playbooks]}


@app.get("/api/v1/response/actions", tags=["response"])
def list_actions(p: Annotated[Principal, Depends(perm("response:read"))],
                 status_: Annotated[list[RESPONSE_STATUSES] | None, Query(alias="status")] = None,
                 target: Annotated[str | None, Query(max_length=64)] = None,
                 incident_id: UUID | None = None,
                 limit: Annotated[int, Query(ge=1, le=500)] = 100,
                 offset: Annotated[int, Query(ge=0, le=100_000)] = 0):
    """Response actions, newest first."""
    res = response_call(response.list, list(status_ or []), target, str(incident_id) if incident_id else None,
                        limit, offset)
    return {"limit": limit, "offset": offset, **res}


@app.get("/api/v1/response/actions/{aid}", tags=["response"])
def get_action(aid: int, p: Annotated[Principal, Depends(perm("response:read"))]):
    """One action with its event history (proposed, approved / rejected, applied, reverted ...)."""
    return response_call(response.get, aid)


@app.post("/api/v1/response/actions", tags=["response"], status_code=201)
def propose_action(body: ProposeBody, p: Annotated[Principal, Depends(perm("response:request"))]):
    """Propose blocking an IP. Nothing happens until someone else with response:approve approves it."""
    a = response_call(response.propose, body.target, p.username, body.duration_seconds, body.backend, body.reason,
                      str(body.incident_id) if body.incident_id else None)
    users.audit(p.username, "response_proposed", {"id": a["id"], "target": a["target"], "backend": a["backend"],
                                                  "duration": a["duration_seconds"]})
    return a


@app.post("/api/v1/response/actions/{aid}/approve", tags=["response"])
def approve_action(aid: int, body: DecisionBody, p: Annotated[Principal, Depends(perm("response:approve"))]):
    """Approve a proposed block (four-eyes: not your own request). The responder applies it within seconds."""
    try:
        a = response_call(response.decide, aid, p.username, True, body.note)
    except HTTPException as e:
        users.audit(p.username, "response_approve_refused", {"id": aid, "reason": e.detail})
        raise
    users.audit(p.username, "response_approved", {"id": aid, "target": a["target"], "backend": a["backend"]})
    return a


@app.post("/api/v1/response/actions/{aid}/reject", tags=["response"])
def reject_action(aid: int, body: DecisionBody, p: Annotated[Principal, Depends(perm("response:approve"))]):
    a = response_call(response.decide, aid, p.username, False, body.note)
    users.audit(p.username, "response_rejected", {"id": aid, "target": a["target"]})
    return a


@app.post("/api/v1/response/actions/{aid}/revert", tags=["response"])
def revert_action(aid: int, body: DecisionBody, p: Annotated[Principal, Depends(perm("response:request"))]):
    """Take a block away (or cancel an approved one before it is applied)."""
    a = response_call(response.revert, aid, p.username, body.note)
    users.audit(p.username, "response_reverted", {"id": aid, "target": a["target"]})
    return a


# ------------------------------------------------------------------ v3.1 cases: assign, comment, SLA, timeline
CASE_STATUSES = Literal["new", "in_progress", "on_hold", "resolved", "closed"]


def case_call(fn, *args):
    try:
        return fn(*args)
    except CaseError as e:
        raise HTTPException(e.status, str(e)) from None


class NewCase(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=250)
    description: str = Field(default="", max_length=4000)
    priority: Literal["P1", "P2", "P3", "P4"] | None = None
    incident_id: UUID | None = None


class CaseStatusBody(BaseModel):
    status: CASE_STATUSES
    resolution: Literal["true_positive", "false_positive", "benign", "duplicate"] | None = None
    note: str | None = Field(default=None, max_length=2000)


class AssignBody(BaseModel):
    assignee: str | None = Field(default=None, max_length=64)       # null = unassign


class CommentBody(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class LinkBody(BaseModel):
    incident_id: UUID


@app.get("/api/v1/cases", tags=["cases"])
def list_cases(p: Annotated[Principal, Depends(perm("cases:read"))],
               status_: Annotated[list[CASE_STATUSES] | None, Query(alias="status")] = None,
               assignee: Annotated[str | None, Query(max_length=64)] = None,
               priority: Annotated[Literal["P1", "P2", "P3", "P4"] | None, Query()] = None,
               breached: bool | None = None,
               q: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
               limit: Annotated[int, Query(ge=1, le=500)] = 50,
               offset: Annotated[int, Query(ge=0, le=100_000)] = 0):
    """Cases, most urgent first. Default view: new, in progress and on hold. assignee='' = unassigned;
    `me` = the caller. breached: SLA overdue (acknowledge or resolve)."""
    who = p.username if assignee == "me" else assignee
    res = cases_store.list(list(status_ or ["new", "in_progress", "on_hold"]), who, priority, breached, q, limit, offset)
    return {"limit": limit, "offset": offset, **res}


@app.get("/api/v1/cases/assignees", tags=["cases"])
def case_assignees(p: Annotated[Principal, Depends(perm("cases:read"))]):
    """Users a case can be assigned to (analysts and admins that are not disabled)."""
    return [{"username": u["username"], "role": u["role"]} for u in users.list()
            if not u["disabled"] and has_perm(u["role"], "cases:write")]


@app.post("/api/v1/cases", tags=["cases"], status_code=201)
def create_case(body: NewCase, p: Annotated[Principal, Depends(perm("cases:write"))]):
    """Open a case, from an incident (title and priority default to the incident's) or by hand."""
    title = body.title
    if body.incident_id and not title:
        inc = incidents.get(str(body.incident_id))
        if not inc:
            raise HTTPException(404, "incident not found")
        title = inc["title"]
    if not title:
        raise HTTPException(422, "a case needs a title or an incident")
    c = case_call(cases_store.create, title, body.priority, p.username, body.description,
                  str(body.incident_id) if body.incident_id else None)
    users.audit(p.username, "case_created", {"id": c["id"], "incident_id": str(body.incident_id or "")})
    return c


@app.get("/api/v1/cases/{cid}", tags=["cases"])
def get_case(cid: int, p: Annotated[Principal, Depends(perm("cases:read"))]):
    """A case with its SLA clocks, incidents and timeline (case events and the incidents' findings)."""
    return case_call(cases_store.get, cid)


@app.post("/api/v1/cases/{cid}/assign", tags=["cases"])
def assign_case(cid: int, body: AssignBody, p: Annotated[Principal, Depends(perm("cases:write"))]):
    if body.assignee:
        u = users.get(body.assignee)
        if not u or u["disabled"] or not has_perm(u["role"], "cases:write"):
            raise HTTPException(422, "assignee must be an active analyst or admin")
    c = case_call(cases_store.assign, cid, body.assignee, p.username)
    users.audit(p.username, "case_assigned", {"id": cid, "assignee": body.assignee})
    return c


@app.post("/api/v1/cases/{cid}/status", tags=["cases"])
def case_status(cid: int, body: CaseStatusBody, p: Annotated[Principal, Depends(perm("cases:write"))]):
    """Move a case through its workflow. Resolving needs a resolution; reopening is a move to in_progress."""
    c = case_call(cases_store.set_status, cid, body.status, p.username, body.resolution, body.note)
    users.audit(p.username, "case_" + body.status, {"id": cid, "resolution": body.resolution})
    return c


@app.post("/api/v1/cases/{cid}/comments", tags=["cases"], status_code=201)
def comment_case(cid: int, body: CommentBody, p: Annotated[Principal, Depends(perm("cases:write"))]):
    c = case_call(cases_store.comment, cid, p.username, body.body)
    users.audit(p.username, "case_comment", {"id": cid})
    return c


@app.post("/api/v1/cases/{cid}/incidents", tags=["cases"])
def link_case_incident(cid: int, body: LinkBody, p: Annotated[Principal, Depends(perm("cases:write"))]):
    c = case_call(cases_store.link, cid, str(body.incident_id), p.username)
    users.audit(p.username, "case_incident_linked", {"id": cid, "incident_id": str(body.incident_id)})
    return c


# ------------------------------------------------------------------ v3.2 investigation: packets, entity graph, hunting
def _pcapd(params: dict) -> tuple[bytes, dict]:
    import urllib.error
    import urllib.parse
    import urllib.request
    if not settings.pcapd_url:
        raise HTTPException(503, "packet capture is not configured")
    url = settings.pcapd_url.rstrip("/") + "/pcap?" + urllib.parse.urlencode(params)
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            return r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:200]
        if e.code == 400 and "unknown sensor" in body:
            raise HTTPException(404, "this alert's sensor has no packet capture") from None
        raise HTTPException(400 if e.code == 400 else 502, "packet store: " + body) from None
    except OSError as e:
        raise HTTPException(502, f"packet store unreachable: {e}") from None


@app.get("/api/v1/alerts/{alert_id}/pcap", tags=["alerts"])
def alert_pcap(alert_id: UUID, p: Annotated[Principal, Depends(perm("pcap:read"))],
               before: Annotated[int, Query(ge=0, le=3000)] = 300, after: Annotated[int, Query(ge=0, le=600)] = 60):
    """The packets of the alert's flow (both directions), from `before` seconds before the alert to `after`
    seconds after it, as a pcap file, from the capture ring of the sensor that raised it. 404 when the ring
    holds none of them (rotated away, or a sensor without capture)."""
    if before + after == 0:
        raise HTTPException(422, "the time window is empty: before + after must be at least 1 second")
    rows = ch.query(queries.alert_detail(), {"id": str(alert_id)})
    if not rows:
        raise HTTPException(404, "alert not found")
    a = _alert(rows[0])
    ts = datetime.fromisoformat(a["ts"].replace("Z", "+00:00")).timestamp()
    proto = (a["proto"] or "").lower()
    params = {"sensor": a["sensor_id"], "src": a["src_ip"], "dst": a["dest_ip"],
              "proto": proto if proto in ("tcp", "udp", "icmp", "ipv6-icmp") else "",
              "sport": a["src_port"], "dport": a["dest_port"], "start": ts - before, "end": ts + after}
    data, h = _pcapd(params)
    n = int(h.get("x-packets", "0"))
    users.audit(p.username, "pcap_download", {"alert_id": str(alert_id), "packets": n})
    if n == 0:
        raise HTTPException(404, "no packets for this alert in the capture ring (older than the ring, or the "
                                 "sensor does not capture)")
    return Response(content=data, media_type="application/vnd.tcpdump.pcap",
                    headers={"Content-Disposition": f'attachment; filename="alert-{alert_id}.pcap"',
                             "X-Packets": str(n), "X-Truncated": h.get("x-truncated", "0")})


@app.get("/api/v1/entities/{ip}", tags=["investigation"])
def entity(ip: str, p: Annotated[Principal, Depends(perm("events:read"))],
           hours: Annotated[int, Query(ge=1, le=720)] = 24, limit: Annotated[int, Query(ge=1, le=200)] = 40):
    """A host and its neighbourhood: what the event store knows about it, its peers within `hours` (events,
    findings, ports, bytes each way), and the incidents it is part of."""
    try:
        ip = check_ip(ip)
    except HuntError as e:
        raise HTTPException(422, str(e)) from None
    node = ch.query(NODE_SQL, {"ip": ip, "hours": hours})
    peers = ch.query(GRAPH_SQL, {"ip": ip, "hours": hours, "limit": limit})
    g = entity_graph(ip, node[0] if node else None, peers)
    g["hours"] = hours
    g["alerts"] = int(ch.scalar("SELECT count() AS n FROM nids.alerts WHERE (src_ip = {ip:String} OR dest_ip = {ip:String}) "
                                "AND ts >= now64(6) - toIntervalHour({hours:UInt32})", {"ip": ip, "hours": hours}) or 0)
    g["incidents"] = incidents.list(["open", "closed"], 0, ip, 20, 0)["items"]
    return g


class HuntBody(BaseModel):
    sql: str = Field(min_length=1, max_length=8000)


class SavedHuntBody(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=1000)
    sql: str = Field(min_length=1, max_length=8000)


@app.post("/api/v1/hunt", tags=["investigation"])
def run_hunt(body: HuntBody, p: Annotated[Principal, Depends(perm("hunt:run"))]):
    """Run one read-only SQL query over the event store (`nids.events`, `nids.alerts`, `nids.zeek`, ...) as the
    ClickHouse user `hunter`: SELECT only, 20 s, at most 10 000 rows. Every hunt is audited."""
    try:
        res = hunt_run(hunter, body.sql)
    except HuntError as e:
        users.audit(p.username, "hunt_refused", {"sql": body.sql[:500], "error": str(e)[:200]})
        raise HTTPException(422, str(e)) from None
    users.audit(p.username, "hunt_run", {"sql": body.sql[:500], "rows": res["row_count"]})
    return shield(p, res, "hunt")


@app.get("/api/v1/hunts", tags=["investigation"])
def list_hunts(p: Annotated[Principal, Depends(perm("hunt:run"))]):
    """Saved hunts, and built-in examples."""
    return {"saved": saved_hunts.list(), "examples": [{"name": n, "sql": s} for n, s in HUNT_EXAMPLES]}


@app.post("/api/v1/hunts", tags=["investigation"], status_code=201)
def save_hunt(body: SavedHuntBody, p: Annotated[Principal, Depends(perm("hunt:run"))]):
    try:
        validate_hunt(body.sql)
    except HuntError as e:
        raise HTTPException(422, str(e)) from None
    h = saved_hunts.save(body.name, body.description, body.sql, p.username)
    if not h:
        raise HTTPException(409, "a saved hunt with this name exists")
    users.audit(p.username, "hunt_saved", {"id": h["id"], "name": body.name})
    return h


@app.delete("/api/v1/hunts/{hid}", tags=["investigation"])
def delete_hunt(hid: int, p: Annotated[Principal, Depends(perm("hunt:run"))]):
    h = saved_hunts.get(hid)
    if not h:
        raise HTTPException(404, "saved hunt not found")
    if h["created_by"] != p.username and p.role != "admin":
        raise HTTPException(403, "only its author or an admin can delete a saved hunt")
    saved_hunts.delete(hid)
    users.audit(p.username, "hunt_deleted", {"id": hid})
    return {"deleted": hid}


# ------------------------------------------------------------------ v1.4 alert groups, triage, suppression
GROUP_STATUSES = ("open", "acknowledged", "closed", "suppressed")


@app.get("/api/v1/alert-groups", tags=["alert-groups"])
def list_groups(p: Annotated[Principal, Depends(perm("groups:read"))],
                status_: Annotated[list[Literal["open", "acknowledged", "closed", "suppressed"]] | None,
                                   Query(alias="status")] = None,
                severity: Annotated[int | None, Query(ge=1, le=4)] = None,
                q: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
                limit: Annotated[int, Query(ge=1, le=500)] = 50,
                offset: Annotated[int, Query(ge=0, le=100_000)] = 0):
    """Deduplicated alerts. Default view: open + acknowledged. `events` = raw findings folded into them."""
    res = groups.list_groups(list(status_ or ["open", "acknowledged"]), severity, q, limit, offset)
    return {"limit": limit, "offset": offset, **res}


@app.get("/api/v1/alert-groups/{gid}", tags=["alert-groups"])
def get_group(gid: int, p: Annotated[Principal, Depends(perm("groups:read"))]):
    g = groups.get_group(gid)
    if not g:
        raise HTTPException(404, "alert group not found")
    occ = []
    if g["sid"]:
        occ = ch.query(
            "SELECT toString(alert_id) AS id, ts, src_port, dest_port FROM nids.alerts WHERE sid = {sid:UInt32} "
            "AND src_ip = {src:String} AND dest_ip = {dst:String} "
            "AND ts BETWEEN parseDateTime64BestEffort({a:String}, 6, 'UTC') "
            "AND parseDateTime64BestEffort({b:String}, 6, 'UTC') ORDER BY ts DESC LIMIT 50",
            {"sid": int(g["sid"]), "src": g["src_ip"], "dst": g["dst_ip"],
             "a": queries.ch_time(g["first_seen"]), "b": queries.ch_time(g["last_seen"])})
        for o in occ:
            o["ts"] = queries.iso(o["ts"])
    return {**g, "occurrences": occ}


class TriageBody(BaseModel):
    status: Literal["open", "acknowledged", "closed"]
    note: str | None = Field(default=None, max_length=2000)
    assignee: str | None = Field(default=None, max_length=64)


@app.post("/api/v1/alert-groups/{gid}/status", tags=["alert-groups"])
def triage_group(gid: int, body: TriageBody, p: Annotated[Principal, Depends(perm("groups:triage"))]):
    """Acknowledge / close / reopen. A closed group never reopens by itself: the next occurrence starts a
    new group (and notifies again). Suppressed groups are managed through their suppression rule."""
    assert body.status in TRIAGE_STATUSES
    if body.assignee and not users.get(body.assignee):
        raise HTTPException(422, "assignee is not a user")
    g = groups.set_status(gid, body.status, p.username, body.note, body.assignee)
    if not g:
        raise HTTPException(404 if not groups.get_group(gid) else 409, "alert group not found or suppressed")
    users.audit(p.username, "group_" + body.status, {"id": gid, "assignee": body.assignee})
    return g


class SuppressionBody(BaseModel):
    rule_uid: str | None = Field(default=None, max_length=300)
    src_cidr: str | None = Field(default=None, max_length=49)
    dst_cidr: str | None = Field(default=None, max_length=49)
    reason: str = Field(min_length=3, max_length=500)
    days: int = Field(default=7, ge=1, le=90)          # suppressions always expire


@app.get("/api/v1/suppressions", tags=["alert-groups"])
def list_suppressions(p: Annotated[Principal, Depends(perm("suppressions:read"))]):
    return groups.suppressions()


@app.post("/api/v1/suppressions", tags=["alert-groups"], status_code=201)
def add_suppression(body: SuppressionBody, p: Annotated[Principal, Depends(perm("suppressions:write"))]):
    """Matching findings are still counted (in a separate, suppressed group) but never notified or shown
    in the default view. At least one of rule_uid / src_cidr / dst_cidr; max 90 days."""
    try:
        row = groups.add_suppression(body.rule_uid, body.src_cidr, body.dst_cidr, body.reason, p.username, body.days)
    except ValueError as e:
        raise HTTPException(422, str(e))
    users.audit(p.username, "suppression_added", {"id": row["id"], "rule_uid": row["rule_uid"],
                                                  "src": row["src_cidr"], "dst": row["dst_cidr"]})
    return row


@app.delete("/api/v1/suppressions/{sid}", tags=["alert-groups"])
def delete_suppression(sid: int, p: Annotated[Principal, Depends(perm("suppressions:delete"))]):
    if not groups.delete_suppression(sid):
        raise HTTPException(404, "suppression not found")
    users.audit(p.username, "suppression_deleted", {"id": sid})
    return {"deleted": sid}


@app.get("/api/v1/audit", tags=["users"])
def audit_log(p: Annotated[Principal, Depends(perm("audit:read"))],
              limit: Annotated[int, Query(ge=1, le=500)] = 100,
              action: Annotated[str | None, Query(max_length=64)] = None):
    with users._conn() as c:
        if action:
            return c.execute("SELECT id, seq, ts, username, action, detail, hash FROM audit_log WHERE action = %s "
                             "ORDER BY id DESC LIMIT %s", (action, limit)).fetchall()
        return c.execute("SELECT id, seq, ts, username, action, detail, hash FROM audit_log ORDER BY id DESC LIMIT %s",
                         (limit,)).fetchall()


@app.get("/api/v1/audit/verify", tags=["users"])
def audit_verify(p: Annotated[Principal, Depends(perm("audit:read"))]):
    """v4.3: verify the audit log's hash chain end to end. ok=false names the first broken entry (seq) and why.
    Keep `head` somewhere else: it is what proves later that nothing was rewritten after this check."""
    res = users.verify_audit()
    users.audit(p.username, "audit_verified", {"ok": res["ok"], "entries": res["entries"]})
    return res


@app.get("/api/v1/users", tags=["users"])
def list_users(p: Annotated[Principal, Depends(perm("users:manage"))]):
    return users.list()


@app.post("/api/v1/users", tags=["users"], status_code=201)
def create_user(body: NewUser, p: Annotated[Principal, Depends(perm("users:manage"))]):
    if body.role not in ROLES:
        raise HTTPException(422, "invalid role")
    if users.get(body.username):
        raise HTTPException(409, "user already exists")
    u = users.create(body.username, hash_password(body.password), body.role)
    users.audit(p.username, "user_created", {"username": body.username, "role": body.role})
    return u
