"""Learn mode for the ML detectors (deployment): record instead of alert, for chosen sensors.

A model trained on lab traffic flags much of a new network's normal traffic. With
NIDS_ML_LEARN_SENSORS=sensor-home the flow classifier and the host-anomaly service still score that
sensor's traffic, but every flow or window they would have flagged is written as a benign training row
(the same record format as an analyst's false-positive label, tools/build_training_set.py) instead of
raising a detection. `tools/deploy.py learn-finish` later retrains on those rows and ends learn mode.

Rows are buffered per transaction and written on commit, so an aborted batch adds nothing. The file
stops growing at max_bytes; dropped rows are counted. Rows in the first `warmup` seconds after the service
starts are skipped: while the stack starts, Docker forwards lookups of not-yet-running containers to the host,
which broadcasts them on the real network (mDNS/LLMNR/NetBIOS), and that burst is not the network's normal use.
"""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path

log = logging.getLogger("nids.learnmode")


def learn_sensors(value: str | None) -> frozenset[str]:
    return frozenset(s.strip() for s in (value or "").split(",") if s.strip())


class LearnRecorder:
    def __init__(self, sensors: frozenset[str], path: Path | None, model: str, max_bytes: int = 200_000_000,
                 warmup: float = 0.0):
        self.sensors, self.path, self.model, self.max_bytes = sensors, path, model, max_bytes
        self.until = time.monotonic() + warmup
        self.buf: list[str] = []
        self.recorded = self.dropped = self.warmup_skipped = 0

    def active(self, sensor: str) -> bool:
        return bool(self.sensors) and sensor in self.sensors

    def record(self, sensor: str, x, score: float, model_version: str = "") -> None:
        if time.monotonic() < self.until:
            self.warmup_skipped += 1
            return
        self.buf.append(json.dumps({"model": model_version or self.model,
                                    "sensor": sensor, "score": round(float(score), 4), "ts": round(time.time(), 1),
                                    "label": 0, "verdict": "learn_mode",
                                    "input": [round(float(v), 6) for v in x]}, separators=(",", ":")))

    def commit(self) -> None:
        if not self.buf or self.path is None:
            self.buf.clear()
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            size = self.path.stat().st_size if self.path.exists() else 0
            keep = []
            for line in self.buf:
                if size + len(line) + 1 > self.max_bytes:
                    self.dropped += 1
                    continue
                keep.append(line)
                size += len(line) + 1
            if keep:
                with self.path.open("a", encoding="utf-8", newline="\n") as f:
                    f.write("\n".join(keep) + "\n")
                self.recorded += len(keep)
        except OSError as ex:
            log.error("learn mode: could not write %s: %s", self.path, ex)
        self.buf.clear()

    def abort(self) -> None:
        self.buf.clear()
