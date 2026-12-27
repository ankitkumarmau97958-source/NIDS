"""API settings from environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _version() -> str:
    for p in (Path("/srv/VERSION"), Path(__file__).resolve().parents[2] / "VERSION"):
        if p.exists():
            return p.read_text().strip()
    return "0.0.0"


@dataclass(frozen=True)
class Settings:
    version: str = field(default_factory=_version)
    ch_url: str = field(default_factory=lambda: os.environ.get("NIDS_CH_URL", "http://127.0.0.1:18123"))
    pg_dsn: str = field(default_factory=lambda: os.environ.get(
        "NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids"))
    jwt_secret: str = field(default_factory=lambda: os.environ.get("NIDS_JWT_SECRET", ""))
    jwt_issuer: str = "nids-api"
    token_ttl_min: int = field(default_factory=lambda: int(os.environ.get("NIDS_TOKEN_TTL_MIN", "60")))
    admin_user: str = field(default_factory=lambda: os.environ.get("NIDS_ADMIN_USER", "admin"))
    admin_password: str = field(default_factory=lambda: os.environ.get("NIDS_ADMIN_PASSWORD", ""))
    login_max_failures: int = field(default_factory=lambda: int(os.environ.get("NIDS_LOGIN_MAX_FAILURES", "5")))
    login_lock_seconds: int = field(default_factory=lambda: int(os.environ.get("NIDS_LOGIN_LOCK_SECONDS", "300")))
    model_registry: str = field(default_factory=lambda: os.environ.get("NIDS_MODEL_REGISTRY", ""))
    mlscore_url: str = field(default_factory=lambda: os.environ.get("NIDS_MLSCORE_URL", ""))
    case_sla: str = field(default_factory=lambda: os.environ.get("NIDS_CASE_SLA", ""))   # v3.1, see nids_core.cases
    pcapd_url: str = field(default_factory=lambda: os.environ.get("NIDS_PCAPD_URL", ""))  # v3.2
    report_schedules: str = field(default_factory=lambda: os.environ.get(                 # v3.4
        "NIDS_REPORT_SCHEDULES", "daily=daily@06:00,weekly=weekly@mon/06:00"))
    oidc_issuer: str = field(default_factory=lambda: os.environ.get("NIDS_OIDC_ISSUER", ""))           # v4.3 SSO
    oidc_internal: str = field(default_factory=lambda: os.environ.get("NIDS_OIDC_INTERNAL_BASE", ""))
    oidc_audience: str = field(default_factory=lambda: os.environ.get("NIDS_OIDC_AUDIENCE", "nids-api"))
    oidc_console_client: str = field(default_factory=lambda: os.environ.get("NIDS_OIDC_CONSOLE_CLIENT", "nids-console"))
    soar_backends: tuple = field(default_factory=lambda: tuple(                         # v3.3
        b for b in os.environ.get("NIDS_SOAR_BACKENDS", "nft-lab-01").split(",") if b))
    soar_protect: str | None = field(default_factory=lambda: os.environ.get("NIDS_SOAR_PROTECT"))
    soar_playbooks: str = field(default_factory=lambda: os.environ.get("NIDS_SOAR_PLAYBOOKS", ""))
    soar_proposal_ttl: int = field(default_factory=lambda: int(os.environ.get("NIDS_SOAR_PROPOSAL_TTL", "86400")))
    ch_hunter_user: str = field(default_factory=lambda: os.environ.get("NIDS_CH_HUNTER_USER", "hunter"))
    ch_hunter_password: str = field(default_factory=lambda: os.environ.get("NIDS_CH_HUNTER_PASSWORD",
                                                                           "hunter-lab-only"))
    fleet_offline_seconds: float = field(default_factory=lambda: float(os.environ.get("NIDS_FLEET_OFFLINE_SECONDS", "15")))
    asset_seed: str = field(default_factory=lambda: os.environ.get("NIDS_ASSET_SEED", ""))
    cors_origins: tuple = field(default_factory=lambda: tuple(
        o for o in os.environ.get("NIDS_CORS_ORIGINS", "http://localhost:5173").split(",") if o))

    def validate(self) -> None:
        if len(self.jwt_secret) < 32:
            raise RuntimeError("NIDS_JWT_SECRET must be set and at least 32 characters")
