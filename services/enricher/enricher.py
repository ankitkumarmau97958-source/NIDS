"""Normaliser + enricher: sensor.eve / sensor.zeek -> NIDS common event v1 -> events.enriched.

Exactly-once (consume-transform-produce): each batch is one Kafka transaction holding the produced
events, any dead-lettered messages, and the consumer offsets. A crash aborts the transaction, so the
batch is re-processed and downstream readers (isolation.level=read_committed) never see a partial or
duplicated batch. Event ids are derived from the source coordinates, so even a replay is idempotent.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import time
from pathlib import Path

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core.enrich import DEFAULT_HOME_NETS, Enricher, GeoProvider  # noqa: E402
from nids_core.normalize import InvalidEvent, parse_envelope  # noqa: E402
from nids_core.ocsf import normalize  # noqa: E402
from nids_core.txloop import Stats, TxService, serve_health  # noqa: E402

log = logging.getLogger("nids.enricher")


class Config:
    def __init__(self):
        e = os.environ.get
        self.name = "enricher"
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.registry = e("NIDS_SCHEMA_REGISTRY", "http://127.0.0.1:18081")
        self.topics = e("NIDS_ENRICH_TOPICS", "sensor.eve,sensor.zeek").split(",")
        self.out_topic = e("NIDS_ENRICHED_TOPIC", "events.enriched")
        self.dlq = e("NIDS_DLQ_TOPIC", "dlq")
        self.group = e("NIDS_ENRICH_GROUP", "enricher")
        self.txn_id = e("NIDS_ENRICH_TXN_ID", "nids-enricher-0")
        self.batch_max = int(e("NIDS_ENRICH_BATCH", "500"))
        self.batch_wait = float(e("NIDS_ENRICH_WAIT_SECONDS", "0.3"))
        self.http_port = int(e("NIDS_ENRICH_HTTP_PORT", "8002"))
        self.pg_dsn = e("NIDS_PG_DSN", "")
        self.asset_refresh = float(e("NIDS_ASSET_REFRESH_SECONDS", "10"))
        # A transactional call that outlives this is treated as hung (seen with librdkafka after a broker
        # restart: send_offsets_to_transaction ignores its timeout). The process exits, the supervisor
        # restarts it, and the open transaction is aborted/fenced, so exactly-once still holds.
        self.stall_seconds = float(e("NIDS_ENRICH_STALL_SECONDS", "90"))
        self.home_nets = e("NIDS_HOME_NETS", DEFAULT_HOME_NETS)
        self.geo_file = Path(e("NIDS_GEO_CIDR_FILE", "/srv/enrichment/geo-lab.json"))
        self.mmdb_dir = Path(e("NIDS_MMDB_DIR", "/srv/enrichment/mmdb"))
        self.in_schema = Path(e("NIDS_SENSOR_SCHEMA_FILE", "/srv/schemas/sensor-event.json"))
        self.out_schema = Path(e("NIDS_EVENT_SCHEMA_FILE", "/srv/schemas/nids-event.json"))


class Processor:
    """Pure transform step (unit-testable): message bytes + coordinates -> (out_event | None, error | None)."""

    def __init__(self, enricher: Enricher, in_schema: dict, out_schema: dict):
        self.enricher = enricher
        self.in_v = jsonschema.Draft7Validator(in_schema)
        self.out_v = jsonschema.Draft7Validator(out_schema)

    @staticmethod
    def _first_error(v, doc) -> str | None:
        errs = sorted(v.iter_errors(doc), key=lambda er: list(er.path))
        if not errs:
            return None
        path = "/".join(str(p) for p in errs[0].path) or "(root)"
        return f"{path}: {errs[0].message[:200]}"

    def process(self, value: bytes, topic: str, partition: int, offset: int) -> dict:
        env = parse_envelope(value)
        err = self._first_error(self.in_v, env)
        if err:
            raise InvalidEvent(f"input schema: {err}")
        expected = {"sensor.eve": "eve", "sensor.zeek": "zeek"}.get(topic)
        if expected and env.get("type") != expected:
            raise InvalidEvent(f"event type {env.get('type')!r} does not belong on topic {topic}")
        ev = self.enricher.enrich(normalize(env, (topic, partition, offset)))
        err = self._first_error(self.out_v, ev)
        if err:   # a bug in the normaliser: never publish an event that breaks the contract
            raise InvalidEvent(f"output contract: {err}")
        return ev


class Service(TxService):
    def __init__(self, cfg: Config):
        super().__init__(cfg, Stats(assets=0, assets_version=0, geo_sources=[]))
        geo = GeoProvider(cfg.geo_file, cfg.mmdb_dir)
        self.enricher = Enricher(geo, cfg.home_nets)
        self.stats.set("geo_sources", geo.sources)
        self.proc = Processor(self.enricher, json.loads(cfg.in_schema.read_text()),
                              json.loads(cfg.out_schema.read_text()))

    def background(self) -> list:
        return [self.refresh_assets_forever]

    def transform(self, m) -> list[tuple[bytes, dict]]:
        ev = self.proc.process(m.value(), m.topic(), m.partition(), m.offset())
        ci = ev["connection_info"]
        key = ci.get("community_uid") or ev["src_endpoint"].get("ip") or ev["metadata"]["sensor_id"]
        return [(key.encode(), ev)]

    # -------------------------------------------------- assets
    def refresh_assets_forever(self) -> None:
        if not self.cfg.pg_dsn:
            return
        from nids_core.assets import AssetStore
        store, last = AssetStore(self.cfg.pg_dsn), None
        while self.running:
            try:
                store.init()
                fp = store.fingerprint()
                if fp != last:
                    rows = store.list()
                    self.enricher.set_assets(rows)
                    last = fp
                    self.stats.set("assets", len(rows))
                    self.stats.set("assets_version", self.enricher.assets_version)
                    log.warning("asset inventory loaded: %d entries", len(rows))
            except Exception as ex:  # noqa: BLE001 - keep enriching with the last good inventory
                self.stats.set("last_error", f"assets: {ex}"[:300])
            time.sleep(self.cfg.asset_refresh)


if __name__ == "__main__":
    import faulthandler
    faulthandler.register(signal.SIGUSR1, all_threads=True)    # `kill -USR1 1` dumps stacks to the log
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    svc = Service(Config())
    signal.signal(signal.SIGTERM, svc.stop)
    serve_health(svc.stats, svc.cfg.http_port, name="enricher")
    svc.run()
