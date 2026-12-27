"""Regenerate golden outputs. Only run this for an intended, reviewed contract change:
the diff of tests/contracts/expected/ IS the contract change."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from nids_core.enrich import Enricher, GeoProvider, validate_asset  # noqa: E402
from nids_core.ocsf import normalize  # noqa: E402

HOME_NETS = "172.28.0.0/16,10.0.0.0/8,192.168.0.0/16,fc00::/7"


def make_enricher() -> Enricher:
    assets = [validate_asset(a) for a in json.loads((HERE / "assets.json").read_text())]
    return Enricher(GeoProvider(ROOT / "enrichment" / "geo-lab.json"), HOME_NETS, assets)


def produce(case: dict, enricher: Enricher) -> dict:
    return enricher.enrich(normalize(case["envelope"], (case["topic"], case["partition"], case["offset"])))


def cases() -> list[dict]:
    return json.loads((HERE / "cases.json").read_text())


if __name__ == "__main__":
    e = make_enricher()
    for c in cases():
        out = HERE / "expected" / f"{c['name']}.json"
        out.write_text(json.dumps(produce(c, e), indent=2, sort_keys=True) + "\n")
        print("wrote", out.name)
