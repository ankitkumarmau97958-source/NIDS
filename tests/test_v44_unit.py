"""v4.4 unit tests: hot/cold lifecycle, retro-hunt, PII masking (TC-216 .. TC-219)."""
import json
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nids_core import pii, retrohunt as rh, ti  # noqa: E402

UTC = timezone.utc


# TC-216 lifecycle: day partitions, hot 7 days, cold after, deleted after 400 -----------------------------------
def test_tc216_tables_age_from_hot_to_cold_by_day():
    import xml.etree.ElementTree as ET
    sql = (ROOT / "storage/clickhouse-init/01_schema.sql").read_text(encoding="utf-8") + \
        (ROOT / "storage/clickhouse-init/05_events.sql").read_text(encoding="utf-8")
    for table in ("nids.alerts", "nids.zeek", "nids.events"):
        ddl = sql[sql.index(f"CREATE TABLE IF NOT EXISTS {table}"):]
        ddl = ddl[:ddl.index(";")]
        assert "PARTITION BY toYYYYMMDD(ts)" in ddl, table
        assert "TTL toDateTime(ts) + INTERVAL 7 DAY TO VOLUME 'cold', toDateTime(ts) + INTERVAL 400 DAY" in ddl, table
        assert "storage_policy = 'hot_cold'" in ddl, table
        assert "INTERVAL 30 DAY" not in ddl, table
    cfg = ET.parse(ROOT / "storage/clickhouse-config/storage.xml").getroot()
    vols = cfg.find("storage_configuration/policies/hot_cold/volumes")
    assert [v.tag for v in vols] == ["hot", "cold"]
    assert vols.find("hot/disk").text == "default" and vols.find("cold/disk").text == "cold"
    import yaml
    ch = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["clickhouse"]
    assert "clickhouse-cold:/var/lib/clickhouse/cold" in ch["volumes"]
    assert any(v.endswith("config.d/storage.xml:ro") for v in ch["volumes"])


# TC-217 retro-hunt -----------------------------------------------------------------------------------------------
def event(ip_src="198.51.100.9", ip_dst="10.1.2.3", t=None, host="", url="") -> dict:
    t = t or datetime(2026, 9, 25, 12, 0, tzinfo=UTC)
    ms = int(t.timestamp() * 1000)
    ev = {"metadata": {"version": "1.0", "product": {"name": "NIDS", "vendor_name": "lab"}, "uid": str(uuid.uuid4()),
                       "sensor_id": "sensor-lab-01", "log_name": "zeek.conn",
                       "original_ref": {"topic": "sensor.zeek", "partition": 0, "offset": 1}},
          "time": ms, "time_dt": t.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "class_uid": 4001,
          "src_endpoint": {"ip": ip_src, "port": 40000}, "dst_endpoint": {"ip": ip_dst, "port": 80},
          "connection_info": {"protocol_name": "tcp"}}
    if host or url:
        ev["http_request"] = {"url": {"hostname": host, "url_string": url}}
    return ev


def test_tc217_prefilters_and_day_windows():
    assert rh.prefilter("ip") == "(src_ip = {v:String} OR dst_ip = {v:String})"
    assert "positionCaseInsensitive(doc" in rh.prefilter("domain") and "position(doc" in rh.prefilter("url")
    with pytest.raises(ValueError):
        rh.prefilter("email")
    now = datetime(2026, 12, 24, 10, 30, tzinfo=UTC)
    w = list(rh.days_back(now, 3))
    assert w[0] == (now - timedelta(days=1), now) and w[-1][0] == now - timedelta(days=3) and len(w) == 3
    assert all(a[0] == b[1] for a, b in zip(w, w[1:]))                         # contiguous, no gap or overlap


def test_tc217_retro_finding_keeps_the_event_time():
    ev = event()
    hit = ti.match(ev, ti.IocIndex([ti.make_ioc("ip", "198.51.100.9", "manual", confidence=80, threat="c2")]))[0]
    found = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    f = rh.retro_finding(ev, hit, ("events.enriched", 1, 77), 5, found)
    again = rh.retro_finding(ev, hit, ("events.enriched", 1, 77), 6, found)
    assert f["time"] == ev["time"] and f["metadata"]["log_name"] == "ti.retrohunt"
    assert f["metadata"]["uid"] == again["metadata"]["uid"] != ti.finding(ev, hit, ("x", 0, 0))["metadata"]["uid"]
    assert f["finding_info"]["analytic"]["uid"] == "3100001" and f["finding_info"]["title"].startswith("NIDS RETRO-HUNT ip")
    assert f["threat_intel"]["retrohunt"] == {"hunt_id": 5, "found_at": found.isoformat(), "event_age_days": 90.0}
    assert f["metadata"]["original_ref"] == {"topic": "events.enriched", "partition": 1, "offset": 77}


class FakeCH:
    def __init__(self, events):
        self.events, self.queries = events, []

    def query(self, sql, params):
        self.queries.append((sql, params))
        s = datetime.strptime(params["s"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)
        e = datetime.strptime(params["e"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)
        out = []
        for i, ev in enumerate(self.events):
            t = datetime.fromtimestamp(ev["time"] / 1000, UTC)
            if s <= t < e and params["v"].lower() in json.dumps(ev).lower():
                out.append({"doc": json.dumps(ev), "kafka_partition": 0, "kafka_offset": i})
        return out


class FakeStore:
    def __init__(self):
        self.recorded, self.progress_calls = {}, []

    def seen(self, uids):
        return {u for u in uids if u in self.recorded}

    def record(self, hunt_id, found):
        for uid, ev_uid, ts, field in found:
            self.recorded[uid] = (hunt_id, ev_uid, ts, field)

    def progress(self, *a):
        self.progress_calls.append(a)


def test_tc217_hunt_finds_old_events_once_and_never_loses_one():
    now = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    old, decoy = event(t=now - timedelta(days=90)), event(ip_src="198.51.100.10", t=now - timedelta(days=90))
    shared = event(ip_src="10.9.9.9", ip_dst="198.51.100.9", t=now - timedelta(days=3))
    ancient = event(t=now - timedelta(days=380))                                # beyond a 365-day look-back
    ch, store, sent = FakeCH([old, decoy, shared, ancient]), FakeStore(), []
    job = {"id": 1, "ioc_type": "ip", "ioc_value": "198.51.100.9", "ioc_source": "manual", "confidence": 80,
           "threat": "c2", "lookback_days": 365}
    res = rh.hunt(job, ch, store, sent.append, now=now)
    assert res["sent"] == 2 and res["days"] == 365 and len(ch.queries) == 365
    assert {d["metadata"]["log_name"] for d in sent} == {"ti.retrohunt"}
    assert sorted(d["threat_intel"]["matched_field"] for d in sent) == ["dst_endpoint.ip", "src_endpoint.ip"]
    assert all("AND class_uid != 2004 AND (src_ip = {v:String}" in q for q, _ in ch.queries)
    sent2 = []
    assert rh.hunt(job, ch, store, sent2.append, now=now)["sent"] == 0 and sent2 == []      # re-run: nothing twice

    def broken():
        raise RuntimeError("broker down")
    store3, sent3 = FakeStore(), []
    with pytest.raises(RuntimeError):
        rh.hunt(job, ch, store3, sent3.append, broken, now=now)
    assert sent3 and not store3.recorded                                        # not confirmed -> not recorded
    assert rh.hunt(job, ch, store3, sent3.append, now=now)["sent"] >= 1          # so the retry sends it


def test_tc217_domain_hunt_matches_subdomains_exactly():
    now = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    hit = event(host="cdn.evil-retro.example", t=now - timedelta(days=40))
    lookalike = event(host="notevil-retro.example", t=now - timedelta(days=40))
    store, sent = FakeStore(), []
    job = {"id": 2, "ioc_type": "domain", "ioc_value": "evil-retro.example", "ioc_source": "feed", "confidence": 60,
           "threat": "", "lookback_days": 60}
    rh.hunt(job, FakeCH([hit, lookalike]), store, sent.append, now=now)
    assert [d["threat_intel"]["observed_value"] for d in sent] == ["cdn.evil-retro.example"]


# TC-218 PII masking ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("text,masked,n", [
    ("from alice.smith@corp.example.com", "from a***@***.com", 1),
    ("GET /login?user=bob&password=hunter2&next=/home", "GET /login?user=***&password=***&next=/home", 2),
    ("/api?TOKEN=abc;JSESSIONID=x1", "/api?TOKEN=***;JSESSIONID=***", 2),
    ("pay 4111 1111 1111 1111 ok", "pay [card ****1111] ok", 1),
    ("order 1234567890123 sid 1000003 ts 1798088386735", "order 1234567890123 sid 1000003 ts 1798088386735", 0),
    ("10.0.0.5 -> 172.28.0.10:80 host-1", "10.0.0.5 -> 172.28.0.10:80 host-1", 0),
])
def test_tc218_text(text, masked, n):
    assert pii.redact_text(text) == (masked, n)


def test_tc218_documents_and_json_in_strings():
    doc = {"http_request": {"http_headers": [{"name": "Cookie", "value": "s=1"}, {"name": "Accept", "value": "*/*"}],
                            "url": {"url_string": "http://x/a?email=a@b.co&q=1"}},
           "src_endpoint": {"ip": "10.0.0.5", "owner": "Jane Smith", "hostname": "pc-17"},
           "user": {"name": "bob", "uid": "1001"}, "password": "x", "port": 80}
    out, n = pii.redact(doc)
    assert out["http_request"]["http_headers"] == [{"name": "Cookie", "value": "***"}, {"name": "Accept", "value": "*/*"}]
    assert out["src_endpoint"] == {"ip": "10.0.0.5", "owner": "J***", "hostname": "pc-17"}
    assert out["user"] == {"name": "***", "uid": "***"} and out["password"] == "***" and out["port"] == 80
    assert "a@b.co" not in json.dumps(out) and n >= 6
    raw = {"raw": json.dumps(doc), "sid": 1}                                     # alerts keep the event as a string
    masked, m = pii.redact(raw)
    assert m == n and "Jane" not in masked["raw"] and json.loads(masked["raw"])["src_endpoint"]["owner"] == "J***"
    clean = {"raw": json.dumps({"ip": "1.2.3.4"}), "items": [1, "x"]}
    assert pii.redact(clean) == (clean, 0)                                       # untouched when nothing to mask


# TC-219 wiring ---------------------------------------------------------------------------------------------------
def test_tc219_api_permissions_services_and_ui():
    sys.path.insert(0, str(ROOT / "api"))
    from app.security import PERMISSIONS
    assert "pii:read" in PERMISSIONS["admin"] and "pii:read" not in PERMISSIONS["analyst"]
    src = (ROOT / "api/app/main.py").read_text(encoding="utf-8")
    for where in ("alerts", "alert", "events", "event", "zeek", "hunt"):
        assert f'"{where}")' in src and "shield(p, " in src, where
    assert re.search(r'@app\.post\("/api/v1/retrohunts".*\n.*perm\("iocs:write"\)', src)
    import yaml
    svc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["retrohunt"]
    assert svc["environment"]["NIDS_CH_USER"] == "hunter" and svc["environment"]["NIDS_RETRO_LOOKBACK_DAYS"] == "365"
    assert "USER retrohunt" in (ROOT / "services/retrohunt/Dockerfile").read_text(encoding="utf-8")
    assert "<RetroHunts />" in (ROOT / "web-ui/src/components/HuntPage.tsx").read_text(encoding="utf-8")
