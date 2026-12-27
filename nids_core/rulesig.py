"""Signed rule bundles (v4.3): only rules signed by the fleet's key ever reach a sensor's engine.

The fleet manager signs each custom ruleset it distributes with an Ed25519 key that lives in Vault's transit
engine; the private key never leaves Vault. A bundle is the ruleset plus a small signed header:

    nids-rules-v1\\n<version>\\n<sha256 of the rules>\\n<rule count>\\n

`version` only ever grows, so a sensor can refuse an older (validly signed) bundle that someone replays to
roll it back. Sensors pin the public key at provisioning (/trust/rules-ed25519.pub), not from the fleet, so a
compromised fleet cannot swap the key either.

Verification is done twice on a sensor: by the agent before it writes a bundle, and by the engine side
(rule_sync / live.sh) before it loads one, so rules dropped straight onto the shared volume are refused too.
This module is pure Python and runs on the engine container's Python 3.9 (no third-party packages): Ed25519
verification after RFC 8032 section 5.1.7.

    python3 rulesig.py verify <rules file> <bundle .sig file> <public key file>    exit 0 = valid
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys

FORMAT = "nids-rules-v1"


class RuleSigError(ValueError):
    """The bundle must not be loaded. The message says why (shown on the sensor's fleet status)."""


# ------------------------------------------------------------------ Ed25519 verify (RFC 8032)
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)                       # sqrt(-1)


def _recover_x(y: int, sign: int):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _I % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % _P
    bb = (y1 + x1) * (y2 + x2) % _P
    cc = 2 * t1 * t2 * _D % _P
    dd = 2 * z1 * z2 % _P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(a, b) -> bool:
    x1, y1, z1, _ = a
    x2, y2, z2, _ = b
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


_GY = 4 * pow(5, _P - 2, _P) % _P
_G = (_recover_x(_GY, 0), _GY, 1, _recover_x(_GY, 0) * _GY % _P)


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


# ------------------------------------------------------------------ bundles
def message(version: int, sha256: str, count: int) -> bytes:
    """The exact bytes the fleet's key signs."""
    return f"{FORMAT}\n{int(version)}\n{sha256}\n{int(count)}\n".encode()


def load_public_key(text: str) -> bytes:
    """Base64 of the raw 32-byte key (what Vault's transit engine exports for an ed25519 key)."""
    try:
        key = base64.b64decode(text.strip(), validate=True)
    except (ValueError, TypeError):
        raise RuleSigError("pinned public key is not base64") from None
    if len(key) != 32:
        raise RuleSigError("pinned public key is not a 32-byte Ed25519 key")
    return key


def fingerprint(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:16]


def count_rules(rules: bytes) -> int:
    return sum(1 for line in rules.decode("utf-8", "replace").splitlines() if line.strip() and not line.lstrip().startswith("#"))


def verify_bundle(rules: bytes, meta: dict | None, public: bytes, min_version: int = 0) -> dict:
    """Raise RuleSigError unless `rules` is exactly what the pinned key signed, at a version >= min_version.
    Returns the bundle header on success."""
    if not meta:
        raise RuleSigError("rejected: unsigned ruleset (no signature)")
    if meta.get("format") != FORMAT:
        raise RuleSigError(f"rejected: unknown bundle format {meta.get('format')!r}")
    try:
        version, sha, count = int(meta["version"]), str(meta["sha256"]), int(meta["count"])
        sig = base64.b64decode(str(meta["signature"]), validate=True)
    except (KeyError, ValueError, TypeError):
        raise RuleSigError("rejected: malformed signature header") from None
    if hashlib.sha256(rules).hexdigest() != sha:
        raise RuleSigError("rejected: rules do not match the signed digest (tampered)")
    if count_rules(rules) != count:
        raise RuleSigError("rejected: rule count does not match the signed header")
    if not ed25519_verify(public, message(version, sha, count), sig):
        raise RuleSigError("rejected: bad signature (not signed by the pinned fleet key)")
    if version < min_version:
        raise RuleSigError(f"rejected: bundle version {version} is older than the applied {min_version} (rollback)")
    return {"version": version, "sha256": sha, "count": count, "key": fingerprint(public)}


def read_meta(path) -> dict | None:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {"format": "unreadable"}


def main(argv: list) -> int:
    if len(argv) != 5 or argv[1] != "verify":
        print("usage: rulesig.py verify <rules> <sig> <pubkey>", file=sys.stderr)
        return 2
    try:
        with open(argv[2], "rb") as f:
            rules = f.read()
        with open(argv[4], encoding="utf-8") as f:
            key = load_public_key(f.read())
        info = verify_bundle(rules, read_meta(argv[3]), key)
    except FileNotFoundError as ex:
        print(f"rejected: {ex.filename} missing", file=sys.stderr)
        return 1
    except RuleSigError as ex:
        print(str(ex), file=sys.stderr)
        return 1
    print(json.dumps(info))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
