"""Model registry client (v2.5): the MLflow REST API, standard library only. (Not the Kafka schema registry:
that is nids_core/registry.py.)

Services stay free of the mlflow package (hundreds of MB of dependencies). They need only six things:
1. register a model directory as a new version (an MLflow run whose artifacts are the directory's files);
2. point an alias (`champion`, `challenger`) at a version;
3. resolve an alias;
4. download a version's files;
5. read and write registered-model tags (the drift-reference reset token lives there);
6. list versions.

A downloaded model is still checked by the scorer against its metadata digests, so the registry is trusted
only for which version to run, never for the bytes it serves.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CHAMPION, CHALLENGER = "champion", "challenger"
ALIASES = (CHAMPION, CHALLENGER)


class RegistryError(Exception):
    pass


class NotFound(RegistryError):
    pass


class Registry:
    def __init__(self, uri: str, timeout: float = 30):
        self.uri = uri.rstrip("/")
        self.timeout = timeout

    # ------------------------------------------------------------------ transport
    def _req(self, method: str, path: str, body: dict | None = None, params: dict | None = None,
             data: bytes | None = None, raw: bool = False):
        url = self.uri + path + ("?" + urllib.parse.urlencode(params) if params else "")
        headers = {}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        elif data is not None:
            headers["Content-Type"] = "application/octet-stream"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                payload = r.read()
        except urllib.error.HTTPError as ex:
            text = ex.read().decode(errors="replace")[:500]
            if ex.code == 404 or "RESOURCE_DOES_NOT_EXIST" in text:
                raise NotFound(f"{method} {path}: {text}") from None
            raise RegistryError(f"{method} {path}: HTTP {ex.code}: {text}") from None
        except (urllib.error.URLError, OSError) as ex:
            raise RegistryError(f"{method} {path}: {ex}") from None
        if raw:
            return payload
        return json.loads(payload) if payload else {}

    def api(self, method: str, endpoint: str, body: dict | None = None, params: dict | None = None) -> dict:
        return self._req(method, "/api/2.0/mlflow/" + endpoint, body=body, params=params)

    def healthy(self) -> bool:
        try:
            return self._req("GET", "/health", raw=True).strip() == b"OK"
        except RegistryError:
            return False

    # ------------------------------------------------------------------ registered models
    def ensure_model(self, name: str, description: str = "") -> dict:
        try:
            return self.api("GET", "registered-models/get", params={"name": name})["registered_model"]
        except NotFound:
            try:
                return self.api("POST", "registered-models/create",
                                {"name": name, "description": description})["registered_model"]
            except RegistryError as ex:          # created concurrently by another process
                if "RESOURCE_ALREADY_EXISTS" not in str(ex):
                    raise
                return self.api("GET", "registered-models/get", params={"name": name})["registered_model"]

    def model(self, name: str) -> dict | None:
        try:
            return self.api("GET", "registered-models/get", params={"name": name})["registered_model"]
        except NotFound:
            return None

    def tags(self, name: str) -> dict:
        m = self.model(name)
        return {t["key"]: t["value"] for t in (m or {}).get("tags", [])}

    def set_tag(self, name: str, key: str, value: str) -> None:
        self.api("POST", "registered-models/set-tag", {"name": name, "key": key, "value": value})

    def aliases(self, name: str) -> dict[str, str]:
        m = self.model(name)
        return {a["alias"]: str(a["version"]) for a in (m or {}).get("aliases", [])}

    def set_alias(self, name: str, alias: str, version: str | int) -> None:
        self.api("POST", "registered-models/alias", {"name": name, "alias": alias, "version": str(version)})

    def delete_alias(self, name: str, alias: str) -> None:
        try:
            self.api("DELETE", "registered-models/alias", {"name": name, "alias": alias})
        except NotFound:
            pass

    def by_alias(self, name: str, alias: str) -> dict | None:
        try:
            return self.api("GET", "registered-models/alias", params={"name": name, "alias": alias})["model_version"]
        except NotFound:
            return None
        except RegistryError as ex:                # unknown alias: INVALID_PARAMETER_VALUE on some versions
            if "INVALID_PARAMETER_VALUE" in str(ex) or "not found" in str(ex).lower():
                return None
            raise

    def versions(self, name: str) -> list[dict]:
        try:
            out = self.api("GET", "model-versions/search", params={"filter": f"name='{name}'", "max_results": 200})
        except NotFound:
            return []
        vs = out.get("model_versions", [])
        return sorted(vs, key=lambda v: int(v["version"]))

    def version(self, name: str, version: str | int) -> dict:
        return self.api("GET", "model-versions/get", params={"name": name, "version": str(version)})["model_version"]

    def run(self, run_id: str) -> dict:
        return self.api("GET", "runs/get", params={"run_id": run_id})["run"]

    # ------------------------------------------------------------------ register a directory
    def _experiment(self, name: str) -> str:
        try:
            return self.api("GET", "experiments/get-by-name", params={"experiment_name": name})["experiment"][
                "experiment_id"]
        except NotFound:
            try:
                return self.api("POST", "experiments/create", {"name": name})["experiment_id"]
            except RegistryError as ex:
                if "RESOURCE_ALREADY_EXISTS" not in str(ex):
                    raise
                return self.api("GET", "experiments/get-by-name", params={"experiment_name": name})["experiment"][
                    "experiment_id"]

    def register_dir(self, name: str, model_dir: Path, metrics: dict | None = None, params: dict | None = None,
                     tags: dict | None = None, description: str = "") -> dict:
        """One MLflow run (params, metrics, every file of model_dir as artifacts under `model/`), then a new
        version of registered model `name` from it. Returns the model version."""
        model_dir = Path(model_dir)
        files = sorted(p for p in model_dir.iterdir() if p.is_file())
        if not files:
            raise RegistryError(f"{model_dir} has no files")
        self.ensure_model(name, description)
        exp = self._experiment(f"nids-{name}")
        now = int(time.time() * 1000)
        run = self.api("POST", "runs/create", {"experiment_id": exp, "start_time": now,
                                               "run_name": f"{name}-{time.strftime('%Y%m%d-%H%M%S')}",
                                               "tags": [{"key": k, "value": str(v)} for k, v in (tags or {}).items()]})
        info = run["run"]["info"]
        run_id = info["run_id"]
        self.api("POST", "runs/log-batch", {
            "run_id": run_id,
            "params": [{"key": k, "value": str(v)[:6000]} for k, v in (params or {}).items()],
            "metrics": [{"key": k, "value": float(v), "timestamp": now, "step": 0}
                        for k, v in (metrics or {}).items() if isinstance(v, (int, float))]})
        base = self._artifact_path(info["artifact_uri"])
        for p in files:
            self._req("PUT", f"/api/2.0/mlflow-artifacts/artifacts/{base}/model/{urllib.parse.quote(p.name)}",
                      data=p.read_bytes())
        self.api("POST", "runs/update", {"run_id": run_id, "status": "FINISHED", "end_time": int(time.time() * 1000)})
        mv = self.api("POST", "model-versions/create", {
            "name": name, "source": f"{info['artifact_uri']}/model", "run_id": run_id,
            "tags": [{"key": k, "value": str(v)} for k, v in (tags or {}).items()],
            "description": description})["model_version"]
        return self._wait_ready(name, mv["version"])

    def _wait_ready(self, name: str, version: str, timeout: float = 60) -> dict:
        deadline = time.time() + timeout
        while True:
            mv = self.version(name, version)
            if mv.get("status", "READY") == "READY" or time.time() > deadline:
                return mv
            time.sleep(0.5)

    @staticmethod
    def _artifact_path(artifact_uri: str) -> str:
        """mlflow-artifacts:/<exp>/<run>/artifacts -> <exp>/<run>/artifacts (the proxied artifact store)."""
        if not artifact_uri.startswith("mlflow-artifacts:"):
            raise RegistryError(f"server does not proxy artifacts (run artifact uri {artifact_uri}); "
                                "start it with --serve-artifacts")
        path = artifact_uri.split(":", 1)[1]
        if path.startswith("//"):             # mlflow-artifacts://host:port/path
            path = path[2:].split("/", 1)[1] if "/" in path[2:] else ""
        return path.strip("/")

    # ------------------------------------------------------------------ download
    def download(self, name: str, version: str | int, dest: Path) -> Path:
        """Files of a model version into dest (created; written atomically per file). Returns dest."""
        mv = self.version(name, version)
        base = self._artifact_path(mv["source"])
        listing = self._req("GET", "/api/2.0/mlflow-artifacts/artifacts", params={"path": base})
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        got = 0
        for f in listing.get("files", []):
            if f.get("is_dir"):
                continue
            fname = os.path.basename(f["path"])
            data = self._req("GET", f"/api/2.0/mlflow-artifacts/artifacts/{base}/{urllib.parse.quote(fname)}", raw=True)
            tmp = dest / (fname + ".part")
            tmp.write_bytes(data)
            os.replace(tmp, dest / fname)
            got += 1
        if not got:
            raise RegistryError(f"{name} v{version}: no artifacts at {base}")
        return dest
