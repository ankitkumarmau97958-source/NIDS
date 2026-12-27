"""Rule-bundle signing through Vault's transit engine (v4.3). The private key never leaves Vault; the fleet
holds a token that may only sign with `transit/keys/<key>` (policy fleet-signer, ops/vault/init.py)."""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request


class SigningError(RuntimeError):
    pass


class VaultTransitSigner:
    def __init__(self, addr: str, token_file: str, key: str = "nids-rules", timeout: float = 10.0):
        self.addr, self.token_file, self.key, self.timeout = addr.rstrip("/"), token_file, key, timeout

    def _token(self) -> str:
        try:
            with open(self.token_file, encoding="utf-8") as f:
                return f.read().strip()                       # re-read: vault-init may rotate it
        except OSError as ex:
            raise SigningError(f"no signing token ({ex})") from None

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(f"{self.addr}/v1/{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"X-Vault-Token": self._token(), "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as ex:
            raise SigningError(f"vault {path}: HTTP {ex.code} {ex.read()[:200]!r}") from None
        except (urllib.error.URLError, OSError, ValueError) as ex:
            raise SigningError(f"vault unreachable: {ex}") from None

    def sign(self, message: bytes) -> tuple[str, int]:
        """(base64 Ed25519 signature, key version) for `message`."""
        d = self._call("POST", f"transit/sign/{self.key}", {"input": base64.b64encode(message).decode()})["data"]
        sig = d["signature"]                                    # vault:v<N>:<base64>
        try:
            _, ver, b64 = sig.split(":", 2)
            return b64, int(ver.lstrip("v"))
        except ValueError:
            raise SigningError(f"unexpected signature format {sig[:30]!r}") from None

    def public_key(self) -> str:
        keys = self._call("GET", f"transit/keys/{self.key}")["data"]["keys"]
        return keys[str(max(int(k) for k in keys))]["public_key"]
