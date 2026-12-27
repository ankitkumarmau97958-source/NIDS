"""PII masking (v4.4): personal data in events and alerts is masked for anyone without `pii:read`.

What counts as personal data here:
  * e-mail addresses anywhere in text                        alice@corp.com  -> a***@***.com
  * values of credential / identity parameters in URLs       ?user=bob&password=x -> ?user=***&password=***
  * auth and cookie headers, password / token / user fields  {"authorization": "..."} -> "***"
  * asset owners (people)                                    "Jane Smith" -> "J***"
  * payment card numbers (13-19 digits that pass Luhn)       4111 1111 1111 1111 -> [card ****1111]
IP addresses, hostnames and ports are not masked: they are what the analysis is about, and in this system they
belong to hosts, not people.

`redact(obj)` returns a masked copy and how many items it masked. It walks dicts, lists and strings, including
JSON held inside a string (alerts keep the raw event that way). The API shows clear text only to roles with
`pii:read` (admins), and audits each response that contained personal data.
"""
from __future__ import annotations

import json
import re

EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.([A-Za-z]{2,24})\b")
PARAMS = ("password", "passwd", "pwd", "pass", "passphrase", "token", "access_token", "id_token", "auth", "apikey",
          "api_key", "key", "secret", "session", "sessionid", "jsessionid", "phpsessid", "user", "username", "login",
          "email", "mail", "ssn", "phone", "mobile", "card", "cc")
URL_PARAM = re.compile(r"([?&;](?:" + "|".join(PARAMS) + r")=)([^&;#\s\"'\\]+)", re.IGNORECASE)
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
SENSITIVE_KEYS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "password", "passwd", "secret",
                  "token", "access_token", "user", "username", "user_name", "email", "mail", "owner", "src_owner",
                  "dst_owner", "account", "credentials"}
PERSON_PARENTS = {"user", "users", "actor", "account", "owner", "person", "sender", "recipient"}
PERSON_FIELDS = {"name", "uid", "full_name", "email_addr", "display_name", "domain"}
MASK = "***"


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def redact_text(s: str) -> tuple[str, int]:
    n = 0

    def email(m):
        nonlocal n
        n += 1
        return f"{m.group(1)}***@***.{m.group(2)}"

    def param(m):
        nonlocal n
        n += 1
        return m.group(1) + MASK

    def card(m):
        nonlocal n
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            n += 1
            return f"[card ****{digits[-4:]}]"
        return m.group(0)

    s = EMAIL.sub(email, s)
    s = URL_PARAM.sub(param, s)
    s = CARD.sub(card, s)
    return s, n


def _person(v) -> str:
    v = str(v)
    return (v[0] + MASK) if v else v


def redact(obj, _key: str | None = None):
    """(masked copy, number of masked items)."""
    if isinstance(obj, dict):
        out, n = {}, 0
        header = str(obj.get("name", "")).lower() if "value" in obj else ""   # {"name": "Cookie", "value": ...}
        for k, v in obj.items():
            lk = str(k).lower()
            if (lk == "value" and header in SENSITIVE_KEYS or _key in PERSON_PARENTS and lk in PERSON_FIELDS) \
                    and isinstance(v, (str, int)) and v != "":
                out[k] = MASK
                n += 1
            elif lk in SENSITIVE_KEYS and isinstance(v, (str, int)) and v != "":
                out[k] = _person(v) if lk in ("owner", "src_owner", "dst_owner") else MASK
                n += 1
            else:
                out[k], m = redact(v, lk)
                n += m
        return out, n
    if isinstance(obj, list):
        out, n = [], 0
        for v in obj:
            r, m = redact(v, _key)
            out.append(r)
            n += m
        return out, n
    if isinstance(obj, str):
        t = obj.lstrip()
        if t[:1] in "{[" and len(t) > 1:                      # JSON inside a string (alerts.raw, events.doc)
            try:
                inner = json.loads(obj)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list)):
                masked, m = redact(inner)
                return (json.dumps(masked, separators=(",", ":")) if m else obj), m
        return redact_text(obj)
    return obj, 0
