"""Retrain the flow classifier with the analysts' labels and hand it to the registry (v2.5).

    python tools/retrain.py                     # labels -> train -> evaluate -> register as challenger
    python tools/retrain.py --promote           # ... and make it champion if it is at least as good
    python tools/retrain.py --from DIR          # register an already-trained model directory (no training)

Steps:
1. build the feedback training set from ClickHouse (tools/build_training_set.py; skip with --no-labels);
2. train a candidate into data/output/retrain/<UTC time>/ (tools/train_flow_model.py: UNSW-NB15, the lab corpus
   and the feedback rows, weighted 50x), as version champion + 1;
3. compare it with the champion on the same evaluation sets (`decide`): no key metric may get worse by more
   than the tolerance;
4. register it (metrics, params, decision as tags) and point `challenger` at it, so the scorer runs it in
   shadow next to the champion. With --promote and a passing comparison it becomes champion directly; otherwise
   promotion is a reviewed step (console Models page or POST /api/v1/models/flow-xgb/aliases).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from nids_core.modelregistry import CHALLENGER, CHAMPION, Registry  # noqa: E402
from nids_core.modelserving import metadata_metrics  # noqa: E402

OUT = ROOT / "data" / "output" / "retrain"
# higher is better / lower is better; a candidate may lose at most TOLERANCE on each
KEY_METRICS = {"unsw_holdout_20pct.f1": +1, "lab_seed2.f1": +1, "unsw_holdout_20pct.fpr": -1, "lab_seed2.fpr": -1}
TOLERANCE = 0.005


def decide(champion: dict, candidate: dict, tolerance: float = TOLERANCE) -> dict:
    """Per key metric: champion value, candidate value, change in the good direction, ok?"""
    rows, ok = {}, True
    for k, sign in KEY_METRICS.items():
        if k not in candidate:
            rows[k] = {"ok": False, "reason": "missing in candidate"}
            ok = False
            continue
        if k not in champion:
            rows[k] = {"candidate": candidate[k], "ok": True, "reason": "champion has no value"}
            continue
        gain = sign * (candidate[k] - champion[k])
        good = gain >= -tolerance
        rows[k] = {"champion": champion[k], "candidate": candidate[k], "gain": round(gain, 6), "ok": good}
        ok &= good
    return {"promotable": ok, "tolerance": tolerance, "metrics": rows}


def champion_metrics(reg: Registry, name: str) -> tuple[str | None, dict]:
    mv = reg.by_alias(name, CHAMPION)
    if mv is None:
        return None, {}
    run = reg.run(mv["run_id"]) if mv.get("run_id") else {}
    return str(mv["version"]), {m["key"]: m["value"] for m in run.get("data", {}).get("metrics", [])}


def retrain(reg: Registry, name: str = "flow-xgb", from_dir: Path | None = None, labels: bool = True,
            promote: bool = False, train_fn=None, ch=None) -> dict:
    report: dict = {"model": name, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    champ_version, champ = champion_metrics(reg, name)
    report["champion"] = champ_version
    if labels and from_dir is None:
        import build_training_set as bts
        if ch is None:
            from nids_core.clickhouse import ClickHouse
            ch = ClickHouse()
        report["labels"] = bts.build(ch)
    if from_dir is None:
        next_version = 1 + max([int(v["version"]) for v in reg.versions(name)] or [0])
        out = OUT / f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-v{next_version}"
        if train_fn is None:
            import train_flow_model
            train_fn = train_flow_model.main
        train_fn(model_dir=out, version=next_version)
        from_dir = out
    meta = json.loads((Path(from_dir) / "metadata.json").read_text(encoding="utf-8"))
    cand = metadata_metrics(meta)
    decision = decide(champ, cand)
    report["decision"] = decision
    feedback = (meta.get("training_data") or {}).get("feedback") or {}
    mv = reg.register_dir(name, Path(from_dir), metrics=cand,
                          params={"model_version": meta.get("version", ""), "sha256": meta.get("sha256", ""),
                                  "feedback_rows": feedback.get("rows", 0)},
                          tags={"origin": "retrain", "model_version": meta.get("version", ""),
                                "promotable": str(decision["promotable"]).lower(),
                                "compared_to": champ_version or ""},
                          description=f"retrained {report['started']}")
    version = str(mv["version"])
    report["registered"] = version
    if promote and decision["promotable"]:
        reg.set_alias(name, CHAMPION, version)
        reg.delete_alias(name, CHALLENGER)
        report["alias"] = CHAMPION
    else:
        reg.set_alias(name, CHALLENGER, version)
        report["alias"] = CHALLENGER
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--registry", default="http://127.0.0.1:15000")
    ap.add_argument("--model", default="flow-xgb", choices=["flow-xgb"])
    ap.add_argument("--from", dest="from_dir", type=Path, help="register this trained model directory")
    ap.add_argument("--no-labels", action="store_true", help="do not rebuild the feedback training set")
    ap.add_argument("--promote", action="store_true", help="make it champion when the comparison passes")
    a = ap.parse_args(argv)
    rep = retrain(Registry(a.registry), a.model, a.from_dir, not a.no_labels, a.promote)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
