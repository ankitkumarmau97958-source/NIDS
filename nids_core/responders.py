"""Enforcement backends for approved blocks (v3.3). Each backend can set up, add, remove and list its blocks.

* nftables  - a table `inet nids_block` with two sets (IPv4, IPv6) that drop both directions in input, output
              and forward. Elements carry a kernel timeout, so a block ends on time even if the responder is down.
* opnsense  - adds addresses to a firewall alias via the OPNsense API (alias_util). The alias and the rule
              that drops it are the firewall admin's job. That keeps the platform from writing firewall rules.
* aws-nacl  - an AWS network ACL deny entry, inbound from and outbound to the address. Security groups are
              allow-only and cannot deny, so a cloud block is a NACL entry. Requests are signed with SigV4
              (standard library only), and the rule number is kept as the action's backend reference.

Only nftables runs in the lab. The other two are exercised against mock servers in the unit tests.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

KINDS = ("nftables", "nftables-agent", "opnsense", "aws-nacl")


class BackendError(RuntimeError):
    pass


def _net(ip: str) -> str:
    a = ipaddress.ip_address(ip)
    return f"{a}/{32 if a.version == 4 else 128}"


# ------------------------------------------------------------------ nftables
NFT_TABLE = "nids_block"
NFT_SETUP = """add table inet {t}
add set inet {t} block4 {{ type ipv4_addr; flags timeout; }}
add set inet {t} block6 {{ type ipv6_addr; flags timeout; }}
add chain inet {t} input {{ type filter hook input priority -5; policy accept; }}
add chain inet {t} output {{ type filter hook output priority -5; policy accept; }}
add chain inet {t} forward {{ type filter hook forward priority -5; policy accept; }}
add rule inet {t} input ip saddr @block4 counter drop
add rule inet {t} input ip6 saddr @block6 counter drop
add rule inet {t} output ip daddr @block4 counter drop
add rule inet {t} output ip6 daddr @block6 counter drop
add rule inet {t} forward ip saddr @block4 counter drop
add rule inet {t} forward ip daddr @block4 counter drop
add rule inet {t} forward ip6 saddr @block6 counter drop
add rule inet {t} forward ip6 daddr @block6 counter drop
"""


def _run(argv: list[str], stdin: str | None = None) -> str:
    p = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=20)
    if p.returncode != 0:
        raise BackendError(f"{' '.join(argv[:3])}: {(p.stderr or p.stdout).strip()[:500]}")
    return p.stdout


class NftBackend:
    kind = "nftables"

    def __init__(self, nft: str = "nft", runner=_run, table: str = NFT_TABLE):
        self.nft, self.run, self.table = nft, runner, table

    def setup(self) -> None:
        try:
            self.run([self.nft, "list", "table", "inet", self.table])
            return                                                   # ours, already there (rules intact)
        except BackendError:
            pass
        self.run([self.nft, "-f", "-"], NFT_SETUP.format(t=self.table))

    @staticmethod
    def _set(ip: str) -> str:
        return "block4" if ipaddress.ip_address(ip).version == 4 else "block6"

    def add(self, ip: str, ttl: int) -> str:
        ip = str(ipaddress.ip_address(ip))
        self.run([self.nft, "add", "element", "inet", self.table, self._set(ip), "{", f"{ip} timeout {max(1, int(ttl))}s", "}"])
        return ""

    def remove(self, ip: str, ref: str = "") -> None:
        ip = str(ipaddress.ip_address(ip))
        try:
            self.run([self.nft, "delete", "element", "inet", self.table, self._set(ip), "{", ip, "}"])
        except BackendError as ex:
            if "No such file" not in str(ex) and "does not exist" not in str(ex):
                raise                                               # already gone (expired in the kernel) is fine

    def list(self) -> dict[str, str]:
        out = {}
        for s in ("block4", "block6"):
            doc = json.loads(self.run([self.nft, "-j", "list", "set", "inet", self.table, s]) or "{}")
            for item in doc.get("nftables", []):
                for e in (item.get("set") or {}).get("elem", []) or []:
                    v = e.get("elem", {}).get("val") if isinstance(e, dict) else e
                    if isinstance(v, str):
                        out[v] = ""
        return out


# ------------------------------------------------------------------ nftables through an agent (no network in the host)
def _write_json(path: str, doc: dict) -> None:
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    for attempt in range(50):                                    # readers never see a half-written file
        try:
            os.replace(tmp, path)
            return
        except PermissionError:                                  # Windows: the target is open by a reader
            if attempt == 49:
                raise
            __import__("time").sleep(0.01)


def _read_json(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


class AgentBackend:
    """nftables on a protected host without putting the responder (its database connection, its metrics) in
    the host's network namespace, where the sensor would see that traffic.

    The responder writes the desired blocklist ({ip: expiry}) to `desired.json` on a volume shared with
    `python -m nids_core.responders agent`, which runs in the host's namespace with no network I/O at all.
    The agent applies the list with `nft` and writes back what the kernel holds (`actual.json`). `add` and
    `remove` return once the agent has applied that version. If the agent has not reported within
    `stale_after` seconds, the backend is down."""
    kind = "nftables-agent"

    def __init__(self, state_dir: str, timeout: float = 10.0, stale_after: float = 10.0, clock=None):
        self.dir, self.timeout, self.stale_after = state_dir, timeout, stale_after
        self.clock = clock or __import__("time").time
        self.desired_path = os.path.join(state_dir, "desired.json")
        self.actual_path = os.path.join(state_dir, "actual.json")

    def _desired(self) -> dict:
        return _read_json(self.desired_path) or {"version": 0, "blocks": {}}

    def _actual(self) -> dict:
        a = _read_json(self.actual_path)
        if not a or self.clock() - float(a.get("ts", 0)) > self.stale_after:
            raise BackendError("enforcement agent not reporting (is nft-agent running?)")
        if a.get("error"):
            raise BackendError(f"enforcement agent: {a['error']}")
        return a

    def _publish(self, blocks: dict) -> None:
        d = self._desired()
        version = int(d.get("version", 0)) + 1
        _write_json(self.desired_path, {"version": version, "blocks": blocks})
        import time as _t
        deadline = self.clock() + self.timeout
        while self.clock() < deadline:
            a = _read_json(self.actual_path) or {}
            if int(a.get("version", -1)) >= version:
                if a.get("error"):
                    raise BackendError(f"enforcement agent: {a['error']}")
                return
            _t.sleep(0.1)
        raise BackendError(f"enforcement agent did not apply version {version} within {self.timeout:.0f} s")

    def setup(self) -> None:
        os.makedirs(self.dir, exist_ok=True)
        if _read_json(self.desired_path) is None:
            _write_json(self.desired_path, {"version": 0, "blocks": {}})
        self._actual()

    def add(self, ip: str, ttl: int) -> str:
        ip = str(ipaddress.ip_address(ip))
        blocks = dict(self._desired()["blocks"])
        blocks[ip] = self.clock() + max(1, int(ttl))
        self._publish(blocks)
        return ""

    def remove(self, ip: str, ref: str = "") -> None:
        ip = str(ipaddress.ip_address(ip))
        blocks = dict(self._desired()["blocks"])
        if blocks.pop(ip, None) is not None:
            self._publish(blocks)

    def list(self) -> dict[str, str]:
        return {ip: "" for ip in self._actual().get("blocks", [])}

    def agent_stats(self) -> dict:
        a = _read_json(self.actual_path) or {}
        return {k: a.get(k, 0) for k in ("added", "removed", "passes")}


def agent_pass(state_dir: str, nft: "NftBackend", now: float, counters: dict) -> dict:
    """One agent pass: make the kernel set equal the desired, unexpired blocks; report what it holds."""
    d = _read_json(os.path.join(state_dir, "desired.json")) or {"version": 0, "blocks": {}}
    want = {ip: exp for ip, exp in d.get("blocks", {}).items() if exp > now}
    report = {"version": d.get("version", 0), "ts": now, "error": ""}
    try:
        have = nft.list()
        for ip, exp in want.items():
            if ip not in have:
                nft.add(ip, int(exp - now) + 1)
                counters["added"] += 1
        for ip in have:
            if ip not in want:
                nft.remove(ip)
                counters["removed"] += 1
        report["blocks"] = sorted(nft.list())
    except (BackendError, ValueError, OSError, subprocess.SubprocessError) as ex:
        report["error"] = str(ex)[:300]
        report["blocks"] = []
    counters["passes"] += 1
    report.update(counters)
    _write_json(os.path.join(state_dir, "actual.json"), report)
    return report


def run_agent(state_dir: str, interval: float = 0.5) -> None:
    import time as _t
    nft = NftBackend(os.environ.get("NIDS_NFT", "nft"))
    while True:
        try:
            nft.setup()
            break
        except BackendError as ex:
            print(f"nft-agent: setup failed: {ex}", flush=True)
            _t.sleep(3)
    counters = {"added": 0, "removed": 0, "passes": 0}
    print(f"nft-agent: enforcing {state_dir}/desired.json", flush=True)
    while True:
        agent_pass(state_dir, nft, _t.time(), counters)
        _t.sleep(interval)


# ------------------------------------------------------------------ http helper
def _http(method: str, url: str, headers: dict, body: bytes | None, ctx, timeout: float = 15) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as ex:
        return ex.code, ex.read()
    except (urllib.error.URLError, OSError) as ex:
        raise BackendError(f"{method} {urllib.parse.urlsplit(url).netloc}: {ex}") from None


def _tls(url: str, ca_file: str | None):
    if not url.startswith("https"):
        return None
    return ssl.create_default_context(cafile=ca_file or None)


# ------------------------------------------------------------------ OPNsense
class OpnsenseBackend:
    kind = "opnsense"

    def __init__(self, url: str, key: str, secret: str, alias: str = "nids_block", ca_file: str | None = None):
        if not url or not key or not secret:
            raise BackendError("opnsense backend needs a URL, an API key and a secret")
        self.url, self.alias = url.rstrip("/"), alias
        self.auth = "Basic " + base64.b64encode(f"{key}:{secret}".encode()).decode()
        self.ctx = _tls(url, ca_file)

    def _call(self, method: str, path: str, payload: dict | None = None) -> dict:
        body = json.dumps(payload).encode() if payload is not None else None
        headers = {"Authorization": self.auth, "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        status, raw = _http(method, f"{self.url}{path}", headers, body, self.ctx)
        if status != 200:
            raise BackendError(f"opnsense {path}: HTTP {status} {raw[:200]!r}")
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            raise BackendError(f"opnsense {path}: not JSON") from None

    def setup(self) -> None:
        self.list()                                                  # the alias must exist: fail early if not

    def add(self, ip: str, ttl: int) -> str:
        r = self._call("POST", f"/api/firewall/alias_util/add/{self.alias}", {"address": str(ipaddress.ip_address(ip))})
        if r.get("status") not in ("done", "ok"):
            raise BackendError(f"opnsense add {ip}: {r}")
        return ""

    def remove(self, ip: str, ref: str = "") -> None:
        r = self._call("POST", f"/api/firewall/alias_util/delete/{self.alias}", {"address": str(ipaddress.ip_address(ip))})
        if r.get("status") not in ("done", "ok"):
            raise BackendError(f"opnsense delete {ip}: {r}")

    def list(self) -> dict[str, str]:
        r = self._call("GET", f"/api/firewall/alias_util/list/{self.alias}")
        return {row["ip"].split("/")[0]: "" for row in r.get("rows", []) if row.get("ip")}


# ------------------------------------------------------------------ AWS (SigV4 + EC2 network ACL)
def sigv4_headers(method: str, url: str, headers: dict, body: bytes, region: str, service: str,
                  access_key: str, secret_key: str, now: dt.datetime, session_token: str | None = None) -> dict:
    """Headers with an AWS Signature Version 4 Authorization for this request."""
    u = urllib.parse.urlsplit(url)
    amz = now.strftime("%Y%m%dT%H%M%SZ")
    day = amz[:8]
    h = {k.lower(): str(v).strip() for k, v in headers.items()}
    h["host"] = u.netloc
    h["x-amz-date"] = amz
    if session_token:
        h["x-amz-security-token"] = session_token
    signed = ";".join(sorted(h))
    query = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                     for k, v in sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    canonical = "\n".join([method, urllib.parse.quote(u.path or "/", safe="/-_.~"), query,
                           "".join(f"{k}:{h[k]}\n" for k in sorted(h)), signed, hashlib.sha256(body).hexdigest()])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = f"AWS4{secret_key}".encode()
    for part in (day, region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    h["authorization"] = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return h


class AwsNaclBackend:
    kind = "aws-nacl"
    VERSION = "2016-11-15"

    def __init__(self, region: str, nacl_id: str, access_key: str, secret_key: str, session_token: str | None = None,
                 endpoint: str | None = None, rule_range: tuple[int, int] = (1, 99), ca_file: str | None = None,
                 clock=lambda: dt.datetime.now(dt.timezone.utc)):
        if not region or not nacl_id or not access_key or not secret_key:
            raise BackendError("aws-nacl backend needs a region, a network ACL id and credentials")
        self.region, self.nacl = region, nacl_id
        self.creds = (access_key, secret_key, session_token)
        self.endpoint = (endpoint or f"https://ec2.{region}.amazonaws.com").rstrip("/") + "/"
        self.lo, self.hi = rule_range
        self.ctx = _tls(self.endpoint, ca_file)
        self.clock = clock

    def _call(self, action: str, **params) -> ET.Element:
        body = urllib.parse.urlencode({"Action": action, "Version": self.VERSION, **params}).encode()
        headers = sigv4_headers("POST", self.endpoint, {"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
                                body, self.region, "ec2", self.creds[0], self.creds[1], self.clock(), self.creds[2])
        status, raw = _http("POST", self.endpoint, headers, body, self.ctx)
        if status != 200:
            raise BackendError(f"aws {action}: HTTP {status} {raw[:300]!r}")
        try:
            return ET.fromstring(raw)
        except ET.ParseError:
            raise BackendError(f"aws {action}: not XML") from None

    def setup(self) -> None:
        self._entries()

    def _entries(self) -> list[dict]:
        root = self._call("DescribeNetworkAcls", **{"NetworkAclId.1": self.nacl})
        out = []
        for e in root.iter():
            if e.tag.split("}")[-1] != "item":
                continue
            f = {c.tag.split("}")[-1]: (c.text or "") for c in e}
            if "ruleNumber" in f and "ruleAction" in f:
                out.append(f)
        return out

    def add(self, ip: str, ttl: int) -> str:
        net = _net(ip)
        entries = self._entries()
        for e in entries:                                            # already there (a retry after a crash)
            if e["ruleAction"] == "deny" and net in (e.get("cidrBlock"), e.get("ipv6CidrBlock")):
                return e["ruleNumber"]
        used = {int(e["ruleNumber"]) for e in entries}
        free = next((n for n in range(self.lo, self.hi + 1) if n not in used), None)
        if free is None:
            raise BackendError(f"no free network ACL rule number in {self.lo}..{self.hi}")
        cidr = {"CidrBlock": net} if ipaddress.ip_address(ip).version == 4 else {"Ipv6CidrBlock": net}
        for egress in ("false", "true"):
            self._call("CreateNetworkAclEntry", NetworkAclId=self.nacl, RuleNumber=str(free), Protocol="-1",
                       RuleAction="deny", Egress=egress, **cidr)
        return str(free)

    def remove(self, ip: str, ref: str = "") -> None:
        net = _net(ip)
        numbers = {ref} if ref else set()
        numbers |= {e["ruleNumber"] for e in self._entries()
                    if e["ruleAction"] == "deny" and net in (e.get("cidrBlock"), e.get("ipv6CidrBlock"))}
        for n in sorted(numbers):
            for egress in ("false", "true"):
                try:
                    self._call("DeleteNetworkAclEntry", NetworkAclId=self.nacl, RuleNumber=n, Egress=egress)
                except BackendError as ex:
                    if "InvalidNetworkAclEntry.NotFound" not in str(ex):
                        raise

    def list(self) -> dict[str, str]:
        out = {}
        for e in self._entries():
            n = int(e["ruleNumber"])
            cidr = e.get("cidrBlock") or e.get("ipv6CidrBlock") or ""
            if e["ruleAction"] == "deny" and self.lo <= n <= self.hi and cidr.endswith(("/32", "/128")):
                out[cidr.split("/")[0]] = str(n)
        return out


# ------------------------------------------------------------------ configuration
def from_env(kind: str, env=os.environ):
    e = env.get
    if kind == "nftables":
        return NftBackend(e("NIDS_NFT", "nft"))
    if kind == "nftables-agent":
        return AgentBackend(e("NIDS_RESPONDER_STATE", "/state"))
    if kind == "opnsense":
        return OpnsenseBackend(e("NIDS_OPNSENSE_URL", ""), e("NIDS_OPNSENSE_KEY", ""), e("NIDS_OPNSENSE_SECRET", ""),
                               e("NIDS_OPNSENSE_ALIAS", "nids_block"), e("NIDS_OPNSENSE_CA") or None)
    if kind == "aws-nacl":
        lo, hi = (int(x) for x in e("NIDS_AWS_RULE_RANGE", "1-99").split("-"))
        return AwsNaclBackend(e("NIDS_AWS_REGION", ""), e("NIDS_AWS_NACL_ID", ""), e("AWS_ACCESS_KEY_ID", ""),
                              e("AWS_SECRET_ACCESS_KEY", ""), e("AWS_SESSION_TOKEN") or None,
                              e("NIDS_AWS_ENDPOINT") or None, (lo, hi), e("NIDS_AWS_CA") or None)
    raise BackendError(f"unknown backend kind {kind!r} (have {KINDS})")


if __name__ == "__main__":                                     # python -m nids_core.responders agent --state /state
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=["agent"])
    ap.add_argument("--state", default="/state")
    ap.add_argument("--interval", type=float, default=0.5)
    args = ap.parse_args()
    run_agent(args.state, args.interval)
