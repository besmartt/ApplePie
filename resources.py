"""Modular authorized device-maintenance resource management.

Only official Apple IPSW restore images are supported. Providers supply signed
and immutable resource specifications; the manager handles caching and integrity.
"""

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse
from urllib.request import Request, urlopen
import hashlib
import json
import os
import threading


@dataclass(frozen=True)
class ResourceSpec:
    resource_id: str
    kind: str
    model: str
    ios_version: str
    url: str
    sha256: str
    signed: bool = True

    def __post_init__(self):
        if self.kind != "official-ipsw":
            raise ValueError("Only official-ipsw resources are supported")

    def supports(self, model: str, ios_version: str) -> bool:
        return self.model == model and self.ios_version == ios_version

    def as_dict(self) -> dict:
        return asdict(self)


class OfficialAppleIPSWProvider:
    """IPSW.me's catalog of official Apple firmware, restricted to signed IPSWs."""

    def __init__(self, fetch_json: Callable[[str], dict] | None = None):
        self._fetch_json = fetch_json or self._get_json

    @staticmethod
    def _get_json(url: str) -> dict:
        with urlopen(url, timeout=30) as response:
            return json.load(response)

    def find(self, model: str, ios_version: str) -> list[ResourceSpec]:
        url = f"https://api.ipsw.me/v4/device/{model}?type=ipsw"
        firmwares = self._fetch_json(url).get("firmwares", [])
        resources = []
        for item in firmwares:
            if item.get("version") != ios_version or not item.get("signed"):
                continue
            checksum = item.get("sha256sum", "").lower()
            if len(checksum) != 64 or any(c not in "0123456789abcdef" for c in checksum):
                continue
            download_url = item.get("url", "")
            host = urlparse(download_url).hostname or ""
            if not download_url.startswith("https://") or host not in {
                "updates.apple.com", "updates.cdn-apple.com",
            }:
                continue
            resources.append(ResourceSpec(
                resource_id=f"official-ipsw:{model}:{ios_version}:{checksum}",
                kind="official-ipsw",
                model=model,
                ios_version=ios_version,
                url=download_url,
                sha256=checksum,
                signed=True,
            ))
        return resources


class ResourceManager:
    """Thread-safe cache that only exposes resources after SHA-256 verification."""

    def __init__(self, cache_dir: Path, chunk_size: int = 1024 * 1024, urlopen=urlopen):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.chunk_size = chunk_size
        self._urlopen = urlopen
        self._states = {}
        self._locks = {}
        self._lock = threading.Lock()

    def _set(self, resource_id: str, **changes):
        with self._lock:
            state = self._states.setdefault(resource_id, {
                "resource_id": resource_id,
                "state": "missing",
                "progress": 0,
                "path": None,
                "error": None,
            })
            state.update(changes)

    def mark_downloading(self, resource: ResourceSpec):
        self._set(resource.resource_id, state="downloading", error=None)

    def status(self, resource_id: str | ResourceSpec) -> dict:
        resource = resource_id if isinstance(resource_id, ResourceSpec) else None
        key = resource.resource_id if resource else resource_id
        with self._lock:
            status = dict(self._states.get(key, {
                "resource_id": key,
                "state": "missing",
                "progress": 0,
                "path": None,
                "error": None,
            }))
        if resource and status["state"] not in {"ready", "downloading"}:
            self.ensure(resource)
            with self._lock:
                status = dict(self._states[key])
        return status

    def _resource_lock(self, resource_id: str) -> threading.Lock:
        with self._lock:
            return self._locks.setdefault(resource_id, threading.Lock())

    def ensure(self, resource: ResourceSpec, downloader: Callable[[Path], None] | None = None) -> dict:
        with self._resource_lock(resource.resource_id):
            return self._ensure(resource, downloader)

    def _ensure(self, resource: ResourceSpec, downloader: Callable[[Path], None] | None = None) -> dict:
        destination = self.cache_dir / f"{hashlib.sha256(resource.resource_id.encode()).hexdigest()}.ipsw"
        partial = destination.with_suffix(".part")
        try:
            if destination.is_file():
                with destination.open("rb") as file:
                    digest = self._digest_file(file)
                if digest == resource.sha256:
                    self._set(resource.resource_id, state="ready", progress=100,
                              path=str(destination), error=None)
                    return self.status(resource.resource_id)
                destination.unlink()
            self._set(resource.resource_id, state="downloading", error=None)
            if downloader:
                downloader(partial)
            else:
                self._stream(resource, partial)
            if not partial.is_file():
                raise ValueError("Download did not produce a file")
            with partial.open("rb") as file:
                digest = self._digest_file(file)
            if digest != resource.sha256:
                raise ValueError("Resource checksum verification failed")
            os.replace(partial, destination)
            self._set(resource.resource_id, state="ready", progress=100,
                      path=str(destination), error=None)
        except Exception as error:
            self._set(resource.resource_id, state="error", error=str(error))
            raise
        return self.status(resource.resource_id)

    def _stream(self, resource: ResourceSpec, partial: Path):
        offset = partial.stat().st_size if partial.exists() else 0
        headers = {"Range": f"bytes={offset}-"} if offset else {}
        request = Request(resource.url, headers=headers)
        with self._urlopen(request, timeout=60) as response:
            status = getattr(response, "status", 200)
            if offset and status != 206:
                offset = 0
            total = int(response.headers.get("Content-Length", 0)) + offset
            mode = "ab" if offset else "wb"
            with partial.open(mode) as destination:
                for block in iter(lambda: response.read(self.chunk_size), b""):
                    destination.write(block)
                    offset += len(block)
                    progress = min(99, int(offset * 100 / total)) if total else 0
                    self._set(resource.resource_id, state="downloading",
                              progress=progress, downloaded_bytes=offset,
                              total_bytes=total or None)

    @staticmethod
    def _digest_file(file) -> str:
        digest = hashlib.sha256()
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest()


class ResourceCoordinator:
    """Coordinates pluggable providers, background downloads, and public status."""

    def __init__(self, provider, manager: ResourceManager):
        self.provider = provider
        self.manager = manager
        self._jobs = set()
        self._snapshots = {}
        self._lock = threading.Lock()

    def resolve(self, model: str, ios_version: str, download: bool = True) -> dict:
        key = f"{model}:{ios_version}"
        resources = self.provider.find(model, ios_version)
        if not resources:
            snapshot = {
                "model": model,
                "ios_version": ios_version,
                "state": "unavailable",
                "progress": 0,
                "resources": [],
                "error": "No compatible signed official IPSW is available for this model and iOS version.",
            }
            with self._lock:
                self._snapshots[key] = snapshot
            return snapshot
        statuses = []
        for resource in resources:
            if download:
                with self._lock:
                    already_running = resource.resource_id in self._jobs
                    if not already_running:
                        self._jobs.add(resource.resource_id)
                        self.manager.mark_downloading(resource)
                if not already_running:
                    threading.Thread(target=self._download, args=(resource,), daemon=True).start()
            status = self.manager.status(resource)
            status["resource"] = resource.as_dict()
            statuses.append(status)
        ready = all(item["state"] == "ready" for item in statuses)
        error = next((item["error"] for item in statuses if item["state"] == "error"), None)
        snapshot = {
            "model": model,
            "ios_version": ios_version,
            "state": "ready" if ready else "error" if error else "downloading",
            "progress": min(item["progress"] for item in statuses),
            "resources": statuses,
            "error": error,
        }
        with self._lock:
            self._snapshots[key] = snapshot
        return snapshot

    def _download(self, resource: ResourceSpec):
        try:
            self.manager.ensure(resource)
        except Exception:
            pass
        finally:
            with self._lock:
                self._jobs.discard(resource.resource_id)
