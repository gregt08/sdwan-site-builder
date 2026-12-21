"""Local-volume coordination shared by the web workers and CLI."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


class SiteConflict(ValueError):
    pass


def durable_replace(path: Path, content: str) -> None:
    """Persist an atomic replacement before publishing a lifecycle transition."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    tmp.replace(path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


@contextmanager
def guard(root: Path, code: str, *, lifecycle: bool = False,
          teardown: bool = False) -> Iterator[None]:
    """Lifecycle acquisition never waits, including inside a mutation.

    A lifecycle lease excludes competing builds/teardown through remote
    work. The short mutation lock still permits edits during provisioning.
    Never unlink lock files: manifest replacement must not change the lock inode.
    """
    if not re.fullmatch(r"[A-Za-z0-9_-]+", code):
        raise SiteConflict("invalid site code")
    directory = root / ".locks"
    directory.mkdir(parents=True, exist_ok=True)
    name = f"{code}.lifecycle" if lifecycle else f"{code}.write"
    with (directory / name).open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (fcntl.LOCK_NB if lifecycle else 0))
        except BlockingIOError:
            raise SiteConflict(f"a build or decommission is already running for {code}") from None
        if not teardown and not lifecycle:
            # Failed jobs are resumable. Only a completed teardown releases
            # this durable reservation, even after a worker dies.
            for path in (root / "decommissions").glob(f"{code}-*/teardown.json"):
                try:
                    job = json.loads(path.read_bytes())
                except (OSError, ValueError):
                    raise SiteConflict("unreadable decommission state") from None
                if not isinstance(job, dict) or job.get("status") != "done":
                    raise SiteConflict(f"decommission active for {code}")
        yield


@dataclass(frozen=True)
class Snapshot:
    root: Path
    code: str
    path: Path
    manifest: bytes
    instance: bytes | None

    @classmethod
    def read(cls, path: Path, code: str) -> Snapshot:
        """Called under the mutation lock for saved sites."""
        path = path.resolve()
        root = site_root(path)
        sidecar = root / "sites" / ".instances" / f"{code}.json"
        try:
            instance = sidecar.read_bytes()
        except FileNotFoundError:
            instance = None
        try:
            return cls(root, code, path, path.read_bytes(), instance)
        except FileNotFoundError:
            raise SiteConflict(f"site {code} was deleted") from None

    def validate(self) -> None:
        if self != Snapshot.read(self.path, self.code):
            raise SiteConflict(f"site {self.code} changed")


def site_root(path: Path) -> Path:
    if path.parent.name == "sites":
        return path.parent.parent
    # Standalone CLI manifests can also target a site in the configured volume.
    if "DATA_DIR" in os.environ or Path("/data").exists():
        return Path(os.environ.get("DATA_DIR", "/data"))
    # Coordinate standalone builds across output directories without writing
    # to the input mount. Preserve the original per-source-directory scope.
    source = hashlib.sha256(os.fsencode(path.parent.resolve())).hexdigest()
    return Path(tempfile.gettempdir()) / f"site-builder-{os.getuid()}" / source
