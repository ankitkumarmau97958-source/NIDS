"""v0.8 unit tests (no Docker): password hashing, JWT, login limiter, SQL builders."""
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

from app import queries  # noqa: E402
from app.security import (LoginLimiter, TokenError, create_token, decode_token,  # noqa: E402
                          hash_password, verify_password)
from nids_core.clickhouse import _escape_param  # noqa: E402
from nids_core.migrate import statements  # noqa: E402

SECRET = "unit-test-secret-0123456789abcdef0123"


# TC-24 password hashing ------------------------------------------------------------
def test_tc24_password_hash_roundtrip_and_salted():
    h1, h2 = hash_password("Correct-Horse-1"), hash_password("Correct-Horse-1")
    assert h1 != h2, "hashes must be salted"
    assert h1.startswith("pbkdf2_sha256$310000$")
    assert "Correct-Horse-1" not in h1
    assert verify_password("Correct-Horse-1", h1)
    assert not verify_password("correct-horse-1", h1)
    assert not verify_password("x", "garbage")


# TC-25 JWT ----------------------------------------------------------------------------
def test_tc25_token_roundtrip():
    t = create_token("alice", "analyst", SECRET, "nids-api", 5)
    c = decode_token(t, SECRET, "nids-api")
    assert (c["sub"], c["role"], c["iss"]) == ("alice", "analyst", "nids-api")
    assert c["exp"] - c["iat"] == 300


@pytest.mark.parametrize("case", ["wrong_secret", "expired", "tampered", "wrong_issuer", "alg_none"])
def test_tc25_bad_tokens_rejected(case):
    good = create_token("alice", "viewer", SECRET, "nids-api", 5)
    if case == "wrong_secret":
        tok = create_token("alice", "viewer", "another-secret-0123456789abcdefXYZ", "nids-api", 5)
    elif case == "expired":
        tok = create_token("alice", "viewer", SECRET, "nids-api", 1, now=time.time() - 3600)
    elif case == "tampered":
        import base64, json  # noqa: E401
        h, p, s = good.split(".")
        claims = json.loads(base64.urlsafe_b64decode(p + "=="))
        claims["role"] = "admin"
        p2 = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        tok = f"{h}.{p2}.{s}"
    elif case == "wrong_issuer":
        tok = create_token("alice", "viewer", SECRET, "evil", 5)
    else:  # unsigned token with alg=none
        import jwt
        tok = jwt.encode({"sub": "alice", "role": "admin", "iss": "nids-api", "iat": int(time.time()),
                          "exp": int(time.time()) + 300}, key=None, algorithm="none")
    with pytest.raises(TokenError):
        decode_token(tok, SECRET, "nids-api")


# TC-26 brute-force limiter --------------------------------------------------------------
def test_tc26_limiter_locks_after_max_failures_and_expires():
    lim = LoginLimiter(max_failures=3, lock_seconds=60)
    t = 1000.0
    for i in range(2):
        lim.failure("Bob", now=t + i)
    assert lim.retry_after("bob", now=t + 2) == 0
    lim.failure("bob", now=t + 2)
    assert 0 < lim.retry_after("BOB", now=t + 3) <= 60
    assert lim.retry_after("bob", now=t + 63) == 0
    lim.success("bob")
    assert lim.retry_after("bob", now=t + 3) == 0


# TC-27 SQL builders use bound parameters only -------------------------------------------
INJECTION = "x' OR 1=1 --"


def test_tc27_user_values_never_in_sql_text():
    f = queries.AlertFilter(start=datetime(2026, 1, 1, tzinfo=timezone.utc), sid=1000003,
                            src_ip="203.0.113.7", category=INJECTION, q=INJECTION)
    count_sql, list_sql, p = queries.alerts_list(f, 50, 0, "ts_desc")
    for sql in (count_sql, list_sql):
        assert INJECTION not in sql and "203.0.113.7" not in sql and "1000003" not in sql
    assert p["q"] == INJECTION and p["category"] == INJECTION and p["src_ip"] == "203.0.113.7"
    assert p["start"] == "2026-01-01 00:00:00.000000"
    # no SELECT alias may shadow a column used by the filters (ClickHouse resolves aliases in WHERE)
    for sql, _ in queries.stats(queries.AlertFilter(q="x"), 5).values():
        for col in ("signature", "category", "src_ip", "dest_ip", "sid", "severity", "ts"):
            assert f" AS {col}," not in sql and f" AS {col} " not in sql, (col, sql)
    snap_sql, _, sp = queries.alerts_list(queries.AlertFilter(snapshot="2026-12-16 06:00:00.000"), 1, 0, "ts_desc")
    assert "ingest_ts <=" in snap_sql and sp["snapshot"] == "2026-12-16 06:00:00.000"
    zsql, zp = queries.zeek_list("http", None, INJECTION, 10, 0)
    assert INJECTION not in zsql and zp["q"] == INJECTION


def test_tc27_invalid_ip_rejected_and_sort_whitelisted():
    with pytest.raises(ValueError):
        queries.AlertFilter(src_ip="1.2.3.4' OR '1'='1").where()
    with pytest.raises(KeyError):
        queries.alerts_list(queries.AlertFilter(), 10, 0, "ts; DROP TABLE nids.alerts")


def test_tc27_param_escaping_and_time_helpers():
    assert _escape_param("a\\b\tc\nd") == "a\\\\b\\tc\\nd"
    assert queries.iso("2026-12-16 06:30:29.848999") == "2026-12-16T06:30:29.848999Z"
    assert statements("-- c\nA;\n\nB ; -- x\n") == ["A", "B"]
