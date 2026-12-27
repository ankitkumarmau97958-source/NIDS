"""Lab Keycloak bootstrap (v4.3), one-shot `kc-init` job after the realm import; idempotent.

Makes "Configure OTP" a default required action of the `nids` realm: every user who signs in without a second
factor must enrol one first, so no NIDS session is ever opened on a password alone. (The lab users are imported
with an OTP credential already, ops/keycloak/import/nids-realm.json.)
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("KC_URL", "http://keycloak:8080").rstrip("/")
REALM = os.environ.get("KC_REALM", "nids")


def http(method: str, url: str, data=None, token: str | None = None, form: bool = False):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def main() -> None:
    for _ in range(180):
        try:
            http("GET", f"{BASE}/realms/{REALM}/.well-known/openid-configuration")
            break
        except (OSError, urllib.error.URLError):
            time.sleep(2)
    else:
        raise SystemExit("keycloak realm not available")
    tok = http("POST", f"{BASE}/realms/master/protocol/openid-connect/token",
               {"grant_type": "password", "client_id": "admin-cli", "username": os.environ["KC_ADMIN"],
                "password": os.environ["KC_ADMIN_PASSWORD"]}, form=True)["access_token"]
    url = f"{BASE}/admin/realms/{REALM}/authentication/required-actions/CONFIGURE_TOTP"
    ra = http("GET", url, token=tok)
    ra.update({"enabled": True, "defaultAction": True})
    http("PUT", url, ra, token=tok)
    print(f"kc-init: realm {REALM}: OTP enrolment is a default required action", flush=True)


if __name__ == "__main__":
    main()
