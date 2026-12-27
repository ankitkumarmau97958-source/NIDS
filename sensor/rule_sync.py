"""Custom-rule sync agent (runs inside the sensor container next to Suricata).

Contract with the API over the shared /custom volume:
  /custom/validate/<id>.rules   -> candidate rule; agent writes /custom/validate/<id>.result (JSON)
  /custom/custom.rules          -> desired set of enabled custom rules (written by the API)
  /custom/applied.json          -> {"sha256", "ok", "ts", "error"} after each reload
  /custom/custom.rules.sig      -> v4.3 signed-bundle header; custom.rules is loaded ONLY if it is exactly what
                                   the pinned fleet key signed, at a version not older than the last one loaded
                                   (the high-water mark lives on the engine's own volume, not the shared one)
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, os.environ.get("NIDS_LIB", "/opt/nids"))
import rulesig  # noqa: E402  (nids_core/rulesig.py, mounted read-only; pure Python)

CUSTOM = Path("/custom")
VALIDATE = CUSTOM / "validate"
DESIRED = CUSTOM / "custom.rules"
APPLIED = CUSTOM / "applied.json"
RULEDIR = Path("/var/lib/suricata/rules")
COMBINED = RULEDIR / "nids-all.rules"
SOCKET = "/var/run/suricata/suricata-command.socket"
CONF = os.environ.get("SURICATA_CONF", "/etc/suricata/nids.yaml")  # same config the engine runs
SIG = CUSTOM / "custom.rules.sig"
PUBKEY = Path(os.environ.get("NIDS_RULES_PUBKEY", "/trust/rules-ed25519.pub"))
VERSIONS = RULEDIR / ".nids-bundle-versions.json"                   # {key fingerprint: highest version loaded}


def log(msg: str) -> None:
    print(f"[rule_sync] {msg}", flush=True)


def write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data))
    os.chmod(tmp, 0o666)
    tmp.replace(path)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes() if path.exists() else b"").hexdigest()


def build_combined(custom: bytes) -> None:
    """ET + local rules + the custom rules that were VERIFIED (never re-read from the shared volume)."""
    parts = []
    et = RULEDIR / "suricata.rules"
    if et.exists() and et.stat().st_size:
        parts.append(et.read_text(errors="replace"))
    parts.append(Path("/rules/local.rules").read_text())
    if custom:
        parts.append(custom.decode("utf-8", "replace"))
    tmp = COMBINED.with_suffix(".tmp")
    tmp.write_text("\n".join(parts) + "\n")
    tmp.replace(COMBINED)


def validate(rule_file: Path) -> dict:
    res = subprocess.run(
        ["suricata", "-T", "-c", CONF, "-S", str(rule_file), "-l", "/tmp", "-k", "none"],
        capture_output=True, text=True, timeout=60)
    out = (res.stdout + res.stderr).splitlines()
    # `suricata -T` exits non-zero when a signature fails to parse; also guard against a rule
    # that is silently skipped ("no rules were loaded").
    errors = [l for l in out if l.startswith(("E: ", "Error: ")) or "no rules were loaded" in l]
    ok = res.returncode == 0 and not errors
    return {"ok": ok, "error": "" if ok else "\n".join(errors[:5] or out[-5:])}


def reload_rules() -> tuple[bool, str]:
    res = subprocess.run(["suricatasc", "-c", "reload-rules", SOCKET], capture_output=True,
                         text=True, timeout=300)
    text = (res.stdout + res.stderr).strip()
    try:
        reply = json.loads(text.splitlines()[-1])
    except (IndexError, ValueError):
        return False, text[-500:]
    return res.returncode == 0 and reply.get("return") == "OK", text[-500:]


def load_versions() -> dict:
    try:
        return json.loads(VERSIONS.read_text())
    except (OSError, ValueError):
        return {}


def verify_custom(versions: dict):
    """(rules bytes, header) if custom.rules may be loaded; raises rulesig.RuleSigError otherwise."""
    rules = DESIRED.read_bytes() if DESIRED.exists() else b""
    if not rules.strip() and not SIG.exists():
        return b"", None                                   # never had custom rules: nothing to trust
    # an empty set that was signed is verified like any other: its version must count, or an older
    # (non-empty) bundle could be replayed over it

    try:
        key = rulesig.load_public_key(PUBKEY.read_text())
    except OSError:
        raise rulesig.RuleSigError("rejected: no pinned rules key on this sensor") from None
    info = rulesig.verify_bundle(rules, rulesig.read_meta(SIG), key, int(versions.get(rulesig.fingerprint(key), 0)))
    return rules, info


def wait_for_socket(timeout: float = 600) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline and not Path(SOCKET).exists():
        time.sleep(1)


def main() -> None:
    VALIDATE.mkdir(parents=True, exist_ok=True)
    os.chmod(CUSTOM, 0o777)
    os.chmod(VALIDATE, 0o777)
    wait_for_socket()
    versions = load_versions()
    seen = sha(DESIRED) + sha(SIG)
    loaded = hashlib.sha256(b"").hexdigest()  # custom rules the engine runs now
    try:                                       # live.sh loaded custom.rules at startup only if it verified
        rules, info = verify_custom(versions)
        loaded = hashlib.sha256(rules).hexdigest()
        write_json(APPLIED, {"sha256": sha(DESIRED), "ok": True, "ts": time.time(), "error": ""})
        if info:
            versions[info["key"]] = max(info["version"], int(versions.get(info["key"], 0)))
            write_json(VERSIONS, versions)
    except rulesig.RuleSigError as ex:
        write_json(APPLIED, {"sha256": sha(DESIRED), "ok": False, "ts": time.time(), "error": str(ex)})
        log(f"startup: custom rules NOT loaded: {ex}")
    log(f"ready, custom rules sha={sha(DESIRED)[:12]}")
    while True:
        for cand in sorted(VALIDATE.glob("*.rules")):
            result = cand.with_suffix(".result")
            if result.exists():
                continue
            try:
                r = validate(cand)
            except Exception as e:  # noqa: BLE001
                r = {"ok": False, "error": f"validator error: {e}"}
            write_json(result, r)
            log(f"validated {cand.name}: {'ok' if r['ok'] else 'REJECTED'}")
        now = sha(DESIRED) + sha(SIG)
        if now != seen:
            seen = now
            desired = sha(DESIRED)
            try:
                rules, info = verify_custom(versions)
            except rulesig.RuleSigError as ex:          # keep running the last good rules; report why
                write_json(APPLIED, {"sha256": desired, "ok": False, "ts": time.time(), "error": str(ex)})
                log(f"REFUSED custom rules sha={desired[:12]}: {ex}")
                time.sleep(1)
                continue
            if hashlib.sha256(rules).hexdigest() == loaded:   # e.g. the agent restored the genuine set
                write_json(APPLIED, {"sha256": desired, "ok": True, "ts": time.time(), "error": ""})
                log(f"custom rules sha={desired[:12]} already loaded")
                time.sleep(1)
                continue
            build_combined(rules)
            ok, detail = reload_rules()
            write_json(APPLIED, {"sha256": desired, "ok": ok, "ts": time.time(),
                                 "error": "" if ok else detail})
            if ok:
                loaded = hashlib.sha256(rules).hexdigest()
            if ok and info:
                versions[info["key"]] = max(info["version"], int(versions.get(info["key"], 0)))
                write_json(VERSIONS, versions)
            log(f"reload sha={desired[:12]} ok={ok}" + (f" bundle v{info['version']}" if info else ""))
        time.sleep(1)


if __name__ == "__main__":
    main()
