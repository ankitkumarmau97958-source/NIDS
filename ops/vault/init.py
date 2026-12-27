"""Lab Vault bootstrap (v4.3), run once per `compose up` as the `vault-init` job; idempotent.

Vault runs in dev mode in the lab: in memory, unsealed, with a known root token. That is LAB ONLY; production
runs Vault with real storage, auto-unseal, and AppRole / Kubernetes auth instead of handing out tokens.

It sets up:
  transit/keys/nids-rules  Ed25519 key that signs rule bundles (the private key never leaves Vault)
  pki/                     the lab CA; roles fleet-server (CN fleet) and sensor (CN sensor-*), client certs
  policy fleet-signer      may only sign with transit/keys/nids-rules; a token with it goes to the fleet
and writes, each to the volume of the one component that needs it:
  /out/trust/rules-ed25519.pub            pinned public key for every sensor (engine + agent)
  /out/pki-fleet/{ca.crt,tls.crt,tls.key} fleet manager's server certificate (owned by uid 10005)
  /out/pki-<sensor>/{ca.crt,tls.crt,tls.key}  each sensor agent's client certificate, CN = sensor id
  /out/fleet-secrets/vault-token          the fleet's signing token
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

ADDR = os.environ.get("VAULT_ADDR", "http://vault:8200").rstrip("/")
TOKEN = os.environ["VAULT_TOKEN"]
OUT = os.environ.get("OUT", "/out")
SENSORS = [s for s in os.environ.get("NIDS_PKI_SENSORS", "sensor-lab-01,sensor-lab-02").split(",") if s]
FLEET_UID = int(os.environ.get("FLEET_UID", "10005"))
CERT_TTL = os.environ.get("NIDS_PKI_CERT_TTL", "720h")


def call(method: str, path: str, body: dict | None = None, ok404: bool = False) -> dict:
    req = urllib.request.Request(f"{ADDR}/v1/{path}", method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Vault-Token": TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as ex:
        if ok404 and ex.code in (400, 404):
            return {}
        raise SystemExit(f"vault {method} {path}: HTTP {ex.code} {ex.read()[:300]!r}") from None


def write(path: str, text: str, mode: int = 0o644, uid: int | None = None) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
    if uid is not None:
        os.chown(tmp, uid, uid)
    os.replace(tmp, path)


def main() -> None:
    for _ in range(120):
        try:
            with urllib.request.urlopen(f"{ADDR}/v1/sys/health", timeout=3) as r:
                if json.loads(r.read()).get("initialized"):
                    break
        except (OSError, ValueError):
            pass
        time.sleep(1)
    else:
        raise SystemExit("vault did not come up")
    mounts = call("GET", "sys/mounts")
    mounts = mounts.get("data", mounts)
    # ---- transit: the rule-signing key
    if "transit/" not in mounts:
        call("POST", "sys/mounts/transit", {"type": "transit"})
    if not call("GET", "transit/keys/nids-rules", ok404=True):
        call("POST", "transit/keys/nids-rules", {"type": "ed25519"})
    keys = call("GET", "transit/keys/nids-rules")["data"]["keys"]
    latest = keys[str(max(int(k) for k in keys))]["public_key"]
    write(f"{OUT}/trust/rules-ed25519.pub", latest + "\n")
    # ---- policy + token for the fleet: sign only
    call("PUT", "sys/policies/acl/fleet-signer",
         {"policy": 'path "transit/sign/nids-rules" { capabilities = ["update"] }\n'
                    'path "transit/keys/nids-rules" { capabilities = ["read"] }\n'})
    tok = call("POST", "auth/token/create", {"policies": ["fleet-signer"], "no_default_policy": True,
                                             "ttl": "8760h", "display_name": "fleet-signer"})["auth"]["client_token"]
    write(f"{OUT}/fleet-secrets/vault-token", tok + "\n", 0o600, FLEET_UID)
    # ---- PKI: lab CA, roles, certificates
    if "pki/" not in mounts:
        call("POST", "sys/mounts/pki", {"type": "pki", "config": {"max_lease_ttl": "87600h"}})
    if not call("GET", "pki/cert/ca", ok404=True).get("data", {}).get("certificate"):
        call("POST", "pki/root/generate/internal", {"common_name": "NIDS lab root CA", "ttl": "87600h"})
    call("POST", "pki/roles/fleet-server", {"allowed_domains": "fleet", "allow_bare_domains": True,
                                            "allow_subdomains": False, "server_flag": True, "client_flag": False,
                                            "max_ttl": "8760h"})
    call("POST", "pki/roles/sensor", {"allowed_domains": "sensor-*", "allow_glob_domains": True,
                                      "allow_bare_domains": True, "enforce_hostnames": False, "server_flag": False,
                                      "client_flag": True, "max_ttl": "8760h"})
    ca = call("GET", "pki/cert/ca")["data"]["certificate"]
    srv = call("POST", "pki/issue/fleet-server", {"common_name": "fleet", "ttl": CERT_TTL})["data"]
    write(f"{OUT}/pki-fleet/ca.crt", ca + "\n", 0o644, FLEET_UID)
    write(f"{OUT}/pki-fleet/tls.crt", srv["certificate"] + "\n", 0o644, FLEET_UID)
    write(f"{OUT}/pki-fleet/tls.key", srv["private_key"] + "\n", 0o600, FLEET_UID)
    for s in SENSORS:
        c = call("POST", "pki/issue/sensor", {"common_name": s, "ttl": CERT_TTL})["data"]
        write(f"{OUT}/pki-{s}/ca.crt", ca + "\n")
        write(f"{OUT}/pki-{s}/tls.crt", c["certificate"] + "\n")
        write(f"{OUT}/pki-{s}/tls.key", c["private_key"] + "\n", 0o600)
    print(f"vault-init: transit key v{max(int(k) for k in keys)}, CA, fleet + {len(SENSORS)} sensor certificates",
          flush=True)


if __name__ == "__main__":
    sys.exit(main())
