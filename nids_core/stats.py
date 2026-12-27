"""Thread-safe service counters (JSON at GET /, Prometheus at GET /metrics). No Kafka dependency."""
from __future__ import annotations

import json
import threading
import time


class Stats:
    def __init__(self, **extra):
        self.lock = threading.Lock()
        self.data = {"consumed": 0, "produced": 0, "dead_lettered": 0, "transactions": 0, "aborted": 0,
                     "contract": "", "last_error": "", "started": time.time(), **extra}

    def bump(self, key, n=1):
        with self.lock:
            self.data[key] += n

    def set(self, key, value):
        with self.lock:
            self.data[key] = value

    def snapshot(self):
        with self.lock:
            return json.loads(json.dumps(self.data))
