"""Turn analyst labels into training rows (v2.4).

    python tools/build_training_set.py            # -> data/datasets/feedback/{flow-xgb,host-anomaly}.jsonl + manifest.json

Reads nids.labels (fed by the `labels` topic) and takes each alert's current verdict: the label of its highest
revision. Labels on ML alerts carry the model's exact input row; a row is kept when its length matches the
feature list of the model directory it belongs to (models/<name>/metadata.json). Verdicts on other alerts
(Suricata, behaviour, threat intel) are counted but are not training rows for these models.

The training scripts read these files: train_flow_model.py adds them as weighted labelled rows,
train_anomaly_model.py adds false-positive windows to its benign training data.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OUT = ROOT / "data" / "datasets" / "feedback"
MODELS = ROOT / "models"

CURRENT = """
SELECT toString(alert_id) AS alert_id, max(revision) AS rev, argMax(toString(label_uid), revision) AS label_uid,
       argMax(label, revision) AS label, argMax(verdict, revision) AS verdict, argMax(model, revision) AS model,
       argMax(input, revision) AS input, argMax(sid, revision) AS sid,
       toString(argMax(labelled_at, revision)) AS labelled_at
FROM nids.labels GROUP BY alert_id ORDER BY alert_id
"""


def feature_count(name: str) -> int | None:
    meta = MODELS / name / "metadata.json"
    if not meta.exists():
        return None
    return len(json.loads(meta.read_text(encoding="utf-8"))["features"])


def build(ch, out_dir: Path = OUT) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    per_model: dict[str, list[dict]] = {}
    report = {"labels": 0, "other_alerts": 0, "skipped": 0, "models": {}}
    for r in ch.query(CURRENT):
        report["labels"] += 1
        model = str(r["model"])
        if not model:
            report["other_alerts"] += 1
            continue
        name = model.split(":", 1)[0]
        x = [float(v) for v in r["input"]]
        if feature_count(name) != len(x):
            report["skipped"] += 1                      # unknown model, or a different feature list
            continue
        per_model.setdefault(name, []).append(
            {"alert_id": r["alert_id"], "label_uid": r["label_uid"], "revision": int(r["rev"]),
             "model": model, "sid": int(r["sid"]), "label": int(r["label"]), "verdict": r["verdict"],
             "labelled_at": r["labelled_at"], "input": x})
    files = {}
    for name, rows in sorted(per_model.items()):
        p = out_dir / f"{name}.jsonl"
        p.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows), encoding="utf-8",
                     newline="\n")
        files[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
        report["models"][name] = {"rows": len(rows), "true_positive": sum(r["label"] == 1 for r in rows),
                                  "false_positive": sum(r["label"] == 0 for r in rows)}
    for stale in out_dir.glob("*.jsonl"):                 # a model with no labels left has no file
        if stale.name not in files:
            stale.unlink()
    (out_dir / "manifest.json").write_text(json.dumps({**report, "files": files}, indent=2) + "\n",
                                           encoding="utf-8", newline="\n")
    return {**report, "files": files}


def load(name: str, out_dir: Path = OUT) -> tuple[list[list[float]], list[int], list[dict]]:
    """Training rows of one model: inputs, labels (1 = malicious / anomalous) and the records."""
    p = out_dir / f"{name}.jsonl"
    if not p.exists():
        return [], [], []
    recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    n = feature_count(name)
    recs = [r for r in recs if len(r["input"]) == n]
    return [r["input"] for r in recs], [int(r["label"]) for r in recs], recs


if __name__ == "__main__":
    from nids_core.clickhouse import ClickHouse
    print(json.dumps(build(ClickHouse()), indent=2))
