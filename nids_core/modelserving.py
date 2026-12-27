"""Registry-backed model serving (v2.5): which model versions a scoring service runs, and how they change.

The registry's aliases are the control plane:
    champion    serves every flow (its findings are the alerts);
    challenger  optional; scores every flow in shadow (no findings) or, with a canary percentage, decides a
                deterministic slice of flows.
Moving an alias (promotion, rollback) is picked up by the next poll. New versions are downloaded and loaded in
the poller thread, then swapped in by the service between two transactions, so a batch never mixes models.

Bootstrap: a registry without the model gets the image's baked model as version 1, aliased champion. Registry
unreachable: the baked model serves, and polling continues until the registry is back.

The registered model's tag `drift_reset` is an operator's request to start a new drift reference.
"""
from __future__ import annotations

import json
import logging
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .modelregistry import CHALLENGER, CHAMPION, Registry

log = logging.getLogger("nids.modelserving")
DRIFT_RESET_TAG = "drift_reset"


@dataclass
class Loaded:
    alias: str
    version: str              # registry version ("baked" when not from the registry)
    scorer: object
    label: str                # what findings record: <name>:<metadata version>+r<registry version>


def metadata_metrics(meta: dict) -> dict:
    """Numeric evaluation metrics from a model's metadata, flattened (MLflow metric keys)."""
    out = {}

    def walk(prefix, d):
        for k, v in d.items():
            key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, float)):
                out[key] = float(v)
            elif isinstance(v, dict) and len(out) < 200:
                walk(key, v)
    walk("", meta.get("metrics") or {})
    return out


class ModelManager:
    def __init__(self, name: str, baked_dir: Path, registry: Registry | None, cache_dir: Path,
                 loader: Callable[[Path], object], poll_seconds: float = 10.0):
        self.name, self.baked_dir, self.registry = name, Path(baked_dir), registry
        self.cache_dir, self.loader, self.poll_seconds = Path(cache_dir), loader, poll_seconds
        self.lock = threading.Lock()
        self.champion: Loaded | None = None
        self.challenger: Loaded | None = None
        self.pending: dict | None = None            # {"champion": Loaded|None, "challenger": Loaded|None|False}
        self.drift_token = ""
        self.pending_token: str | None = None
        self.source = "baked"
        self.registry_ok = False
        self.last_error = ""
        self.polls = 0

    # ------------------------------------------------------------------ loading
    def _label(self, scorer, version: str) -> str:
        meta = getattr(scorer, "meta", {}) or {}
        base = f"{meta.get('name', self.name)}:{meta.get('version', '0')}"
        return base if version == "baked" else f"{base}+r{version}"

    def _load_version(self, alias: str, version: str) -> Loaded:
        dest = self.cache_dir / self.name / str(version)
        if not (dest / "metadata.json").exists():
            tmp = self.cache_dir / self.name / f".{version}.tmp"
            shutil.rmtree(tmp, ignore_errors=True)
            self.registry.download(self.name, version, tmp)
            shutil.rmtree(dest, ignore_errors=True)
            tmp.rename(dest)
        scorer = self.loader(dest)                  # verifies digests: a tampered download is refused here
        return Loaded(alias, str(version), scorer, self._label(scorer, str(version)))

    def load_baked(self) -> Loaded:
        scorer = self.loader(self.baked_dir)
        return Loaded(CHAMPION, "baked", scorer, self._label(scorer, "baked"))

    def bootstrap(self) -> None:
        """Register the baked model as the first version when the registry does not know this model."""
        if self.registry.versions(self.name):
            return
        meta = json.loads((self.baked_dir / "metadata.json").read_text(encoding="utf-8"))
        mv = self.registry.register_dir(self.name, self.baked_dir, metrics=metadata_metrics(meta),
                                        params={"model_version": meta.get("version", ""),
                                                "sha256": meta.get("sha256", "")},
                                        tags={"origin": "bootstrap", "model_version": meta.get("version", "")},
                                        description=f"{self.name} (bootstrapped from the service image)")
        if not self.registry.aliases(self.name).get(CHAMPION):
            self.registry.set_alias(self.name, CHAMPION, mv["version"])
        log.warning("registry bootstrap: %s v%s from the baked model", self.name, mv["version"])

    def start(self, wait_seconds: float = 60.0) -> None:
        """Initial models: the registry's champion (bootstrapping if needed), else the baked model."""
        if self.registry is not None:
            deadline = time.time() + wait_seconds
            while time.time() < deadline and not self.registry.healthy():
                time.sleep(2)
            try:
                self.bootstrap()
                self._sync(initial=True)
            except Exception as ex:  # noqa: BLE001 - registry, download or a model refused by the loader
                self.last_error = f"registry: {ex}"[:300]
                log.error("registry unavailable at start, serving the baked model: %s", ex)
        if self.champion is None:
            self.champion = self.load_baked()
            self.source = "baked"

    def _sync(self, initial: bool = False) -> None:
        aliases = self.registry.aliases(self.name)
        tags = self.registry.tags(self.name)
        self.registry_ok = True
        self.polls += 1
        want_ch, want_cl = aliases.get(CHAMPION), aliases.get(CHALLENGER)
        change: dict = {}
        cur_ch = self.champion.version if self.champion else None
        cur_cl = self.challenger.version if self.challenger else None
        if want_ch and want_ch != cur_ch:
            change[CHAMPION] = self._load_version(CHAMPION, want_ch)
        # a challenger equal to the champion (just promoted, alias not yet moved) is no challenger
        desired_cl = want_cl if want_cl and want_cl != want_ch else None
        if desired_cl != cur_cl:
            change[CHALLENGER] = self._load_version(CHALLENGER, desired_cl) if desired_cl else False
        token = tags.get(DRIFT_RESET_TAG, "")
        if initial:
            if CHAMPION in change:
                self.champion = change[CHAMPION]
                self.source = "registry"
            if CHALLENGER in change:
                self.challenger = change[CHALLENGER] or None
            self.drift_token = token
            return
        with self.lock:
            if change:
                self.pending = {**(self.pending or {}), **change}
            if token != self.drift_token:
                self.pending_token = token

    def poll_once(self) -> None:
        if self.registry is None:
            return
        try:
            self._sync()
            self.last_error = ""
        except Exception as ex:  # noqa: BLE001 - a refused model (bad digest) must not stop the poller
            self.registry_ok = False
            self.last_error = f"registry: {ex}"[:300]
            log.error("model sync failed, keeping the current models: %s", ex)

    def poll_forever(self, running: Callable[[], bool]) -> None:
        while running():
            time.sleep(self.poll_seconds)
            self.poll_once()

    # ------------------------------------------------------------------ swap (service thread, between batches)
    def apply_pending(self) -> dict:
        """Swap staged models / drift token in. Returns what changed: {"champion": bool, "challenger": bool,
        "drift_token": str | None}."""
        with self.lock:
            pending, token = self.pending, self.pending_token
            self.pending, self.pending_token = None, None
        out = {"champion": False, "challenger": False, "drift_token": None}
        if pending:
            if CHAMPION in pending:
                self.champion, self.source = pending[CHAMPION], "registry"
                out["champion"] = True
                log.warning("champion is now %s", self.champion.label)
            if CHALLENGER in pending:
                self.challenger = pending[CHALLENGER] or None
                out["challenger"] = True
                log.warning("challenger is now %s", self.challenger.label if self.challenger else "none")
        if token is not None:
            self.drift_token = token
            out["drift_token"] = token
        return out

    def status(self) -> dict:
        def one(x: Loaded | None):
            return None if x is None else {"version": x.version, "label": x.label,
                                           "threshold": getattr(x.scorer, "threshold", None)}
        return {"name": self.name, "source": self.source, "registry_ok": self.registry_ok, "polls": self.polls,
                "champion": one(self.champion), "challenger": one(self.challenger),
                "drift_token": self.drift_token, "last_error": self.last_error}
