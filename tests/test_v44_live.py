"""v4.4 integration tests: hot/cold lifecycle, retro-hunt, PII masking (TC-220 .. TC-223).

Gate (TC-220): "New IOC finds 90-day-old event". An event from 90 days ago sits in cold storage. The moment an
analyst adds an indicator it contains, the retro-hunter searches the stored history, finds that event, and
raises an alert that carries the event's original time. A second hunt sends nothing twice.
"""
import contextlib
import json
import random
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

import lab

UTC = timezone.utc
MARK = uuid.uuid4().hex[:8]


def login(username, password):
    c = httpx.Client(base_url=lab.API_URL, timeout=60)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    c.username = username
    return c


@pytest.fixture(scope="module")
def admin(lab_ch):
    with contextlib.closing(login(lab.ADMIN_USER, lab.ADMIN_PASSWORD)) as c:
        yield c


def user(admin, role):
    name, pw = f"{role}-{MARK}-{uuid.uuid4().hex[:4]}", f"{role.title()}-Pass-2026!"
    assert admin.post("/api/v1/users", json={"username": name, "password": pw, "role": role}).status_code == 201
    return login(name, pw)


@pytest.fixture(scope="module")
def analyst(admin):
    with contextlib.closing(user(admin, "analyst")) as c:
        yield c


@pytest.fixture(scope="module")
def viewer(admin):
    with contextlib.closing(user(admin, "viewer")) as c:
        yield c


def wait_for(fn, timeout, every=1.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def plant_event(ch, when: datetime, src: str, dst: str, url: str = "", owner: str = "") -> dict:
    """Store an event at `when`: a real stored network event, cloned with new addresses and time."""
    base = ch.query("SELECT doc FROM nids.events WHERE class_uid = 4001 AND JSONHas(doc, 'metadata', 'uid') "
                    "AND sensor_id != '' ORDER BY ts DESC LIMIT 1")             # a real event, not a test stub
    assert base, "no network events stored yet"
    ev = json.loads(base[0]["doc"])
    ev["metadata"]["uid"] = str(uuid.uuid4())
    ev["time"] = int(when.timestamp() * 1000)
    ev["time_dt"] = when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"
    ev["src_endpoint"]["ip"], ev["dst_endpoint"]["ip"] = src, dst
    if owner:
        ev["src_endpoint"]["owner"] = owner
    if url:
        ev["http_request"] = {"url": {"url_string": url, "hostname": "portal.example"}}
    ch.insert_rows("events", [{
        "ts": when.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "event_id": ev["metadata"]["uid"],
        "sensor_id": ev["metadata"]["sensor_id"], "log_name": ev["metadata"]["log_name"], "class_uid": 4001,
        "class_name": "Network Activity", "type_uid": 400101, "severity_id": 1, "proto": "tcp", "src_ip": src,
        "dst_ip": dst, "src_port": 40000, "dst_port": 80, "doc": json.dumps(ev), "orig_topic": "test",
        "kafka_partition": 0, "kafka_offset": 0}])
    return ev


def unused_ip(ch) -> str:
    """A documentation address that no stored event mentions (the lab's mock feeds and their traffic replays use
    203.0.113.x too, so a random pick can collide)."""
    for _ in range(200):
        ip = f"198.51.{random.randint(0, 255)}.{random.randint(1, 254)}" if random.random() < 0.5 else \
            f"192.0.2.{random.randint(1, 254)}"
        if int(ch.scalar("SELECT count() AS n FROM nids.events WHERE src_ip = {i:String} OR dst_ip = {i:String} "
                         "OR positionCaseInsensitive(doc, {i:String}) > 0", {"i": ip})) == 0:
            return ip
    raise AssertionError("no unused test address found")


def disks_for(ch, when: datetime) -> set:
    return {r["disk_name"] for r in ch.query(
        "SELECT disk_name FROM system.parts WHERE database = 'nids' AND table = 'events' AND active "
        "AND partition = {p:String}", {"p": when.strftime("%Y%m%d")})}


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# TC-220 (release gate) a new IOC finds a 90-day-old event ----------------------------------------------------
def test_tc220_gate_new_ioc_finds_90_day_old_event(lab_ch, admin, analyst):
    now = datetime.now(UTC)
    old = (now - timedelta(days=90)).replace(microsecond=0)
    bad = unused_ip(lab_ch)
    victim = f"10.44.{random.randint(0, 255)}.{random.randint(1, 254)}"
    ev = plant_event(lab_ch, old, victim, bad)
    # the lifecycle put it on the cold disk (older than 7 days)
    assert wait_for(lambda: disks_for(lab_ch, old) == {"cold"}, 120, 3), disks_for(lab_ch, old)
    assert disks_for(lab_ch, now) <= {"default"}                                   # today's data stays hot
    window = {"sid": 3100001, "dest_ip": bad, "start": iso(old - timedelta(days=1)), "end": iso(now + timedelta(hours=1))}
    assert admin.get("/api/v1/alerts", params=window).json()["total"] == 0           # nothing knew it was bad

    # the indicator arrives (an analyst adds it): the retro-hunter picks it up by itself
    r = analyst.post("/api/v1/iocs", json={"type": "ip", "value": bad, "confidence": 85, "threat": f"c2 {MARK}"})
    assert r.status_code == 201, r.text
    t0 = time.time()

    def hunt():
        items = admin.get("/api/v1/retrohunts", params={"value": bad}).json()["items"]
        return items[0] if items and items[0]["status"] in ("done", "failed") else None
    h = wait_for(hunt, 300, 2)
    assert h and h["status"] == "done", (h, lab.retro_stats())
    assert h["requested_by"] == analyst.username and h["matches"] == 1 and h["days_searched"] == 365
    assert abs(datetime.fromisoformat(h["oldest_match"].replace("Z", "+00:00")) - old) < timedelta(seconds=1)
    # ... and an alert with the event's ORIGINAL time
    alerts = wait_for(lambda: admin.get("/api/v1/alerts", params=window).json()["items"], 60, 2)
    assert len(alerts) == 1, alerts
    a = admin.get(f"/api/v1/alerts/{alerts[0]['id']}").json()
    assert abs(datetime.fromisoformat(a["ts"].replace("Z", "+00:00")) - old) < timedelta(seconds=1)
    ti_ = a["raw"]["threat_intel"]
    assert ti_["source_event_uid"] == ev["metadata"]["uid"] and ti_["matched_field"] == "dst_endpoint.ip"
    assert 89.9 < ti_["retrohunt"]["event_age_days"] < 90.1 and ti_["retrohunt"]["hunt_id"] == h["id"]
    assert a["signature"].startswith("NIDS RETRO-HUNT ip match") and a["raw"]["metadata"]["log_name"] == "ti.retrohunt"
    print(f"\nretro-hunt found the 90-day-old event {time.time() - t0:.1f} s after the IOC was added")

    # hunting again (longer look-back) sends nothing twice
    r = analyst.post("/api/v1/retrohunts", json={"type": "ip", "value": bad, "lookback_days": 400})
    assert r.status_code == 202, r.text
    h2 = wait_for(lambda: (x := admin.get(f"/api/v1/retrohunts/{r.json()['id']}").json())["status"] == "done" and x, 300, 2)
    assert h2 and h2["days_searched"] == 400
    time.sleep(10)
    assert admin.get("/api/v1/alerts", params=window).json()["total"] == 1


# TC-221 lifecycle end: data older than 400 days is deleted -------------------------------------------------------
def test_tc221_expired_data_is_deleted(lab_ch):
    gone = (datetime.now(UTC) - timedelta(days=401)).replace(microsecond=0)
    ip = f"203.0.113.{random.randint(1, 254)}"
    plant_event(lab_ch, gone, ip, "10.45.0.1")
    lab_ch.command(f"OPTIMIZE TABLE nids.events PARTITION {gone.strftime('%Y%m%d')} FINAL")
    assert wait_for(lambda: int(lab_ch.scalar("SELECT count() AS n FROM nids.events WHERE src_ip = {i:String}",
                                              {"i": ip})) == 0, 60, 2), "data past retention must go"


# TC-222 retro-hunt API rules and feed indicators -----------------------------------------------------------------
def test_tc222_retrohunt_api(admin, analyst, viewer):
    assert viewer.post("/api/v1/retrohunts", json={"type": "ip", "value": "203.0.113.5"}).status_code == 403
    assert viewer.get("/api/v1/retrohunts").status_code == 200
    assert analyst.post("/api/v1/retrohunts", json={"type": "ip", "value": "not-an-ip"}).status_code == 422
    assert analyst.post("/api/v1/retrohunts", json={"type": "ip", "value": "203.0.113.6", "lookback_days": 500}).status_code == 422
    assert admin.get("/api/v1/retrohunts/99999999").status_code == 404
    st = lab.retro_stats()
    assert st["contract"] == "postgres:retro_hunts" and st["hunts_done"] >= 1 and st["findings_sent"] >= 1
    log = admin.get("/api/v1/audit", params={"action": "retrohunt_requested", "limit": 20}).json()
    assert any(e["username"] == analyst.username for e in log)


# TC-223 personal data is masked unless the role may see it (and seeing it is audited) ---------------------------
def test_tc223_pii_masked_for_non_admins(lab_ch, admin, analyst, viewer):
    now = datetime.now(UTC).replace(microsecond=0)
    ip = f"203.0.113.{random.randint(1, 254)}"
    plant_event(lab_ch, now - timedelta(minutes=5), ip, "10.46.0.1",
                url=f"http://portal.example/login?user=jdoe&password=S3cret{MARK}&next=/",
                owner="Jane Doe")
    lab_ch.command("INSERT INTO nids.events (ts, event_id, class_uid, src_ip, doc) SELECT now64(3), generateUUIDv4(), 4001, "
                   f"'{ip}', '{{\"note\": \"contact jane.doe@corp.example\"}}'")

    def get(c):
        """The listed events' full documents (the list has summary columns; the detail has the event)."""
        items = c.get("/api/v1/events", params={"ip": ip, "start": iso(now - timedelta(hours=1)),
                                                "end": iso(now + timedelta(hours=1)), "limit": 10}).json()["items"]
        assert len(items) == 2, items
        return json.dumps([c.get(f"/api/v1/events/{e['event_id']}").json() for e in items])
    seen_viewer, seen_analyst, seen_admin = get(viewer), get(analyst), get(admin)
    for text in (seen_viewer, seen_analyst):
        assert f"S3cret{MARK}" not in text and "jdoe" not in text and "Jane Doe" not in text and "jane.doe@" not in text
        assert "password=***" in text and "j***@***.example" in text and "J***" in text
        assert ip in text                                                           # addresses stay visible
    assert f"S3cret{MARK}" in seen_admin and "Jane Doe" in seen_admin and "jane.doe@corp.example" in seen_admin
    log = admin.get("/api/v1/audit", params={"action": "pii_access", "limit": 10}).json()
    assert any(e["username"] == lab.ADMIN_USER and e["detail"]["endpoint"] == "event" for e in log)
    hunt = analyst.post("/api/v1/hunt", json={"sql": f"SELECT doc FROM nids.events WHERE src_ip = '{ip}' LIMIT 5"}).json()
    assert f"S3cret{MARK}" not in json.dumps(hunt) and "password=***" in json.dumps(hunt)      # SQL cannot bypass it
