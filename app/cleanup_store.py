"""Durable per-instance EdgeConnect cleanup evidence."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from . import builds


def directory(root: Path, code: str, instance_id: str) -> Path:
    if not code or not all(c.isascii() and (c.isalnum() or c in "_-") for c in code):
        raise ValueError("invalid cleanup site code")
    digest = hashlib.sha256(instance_id.encode("utf-8")).hexdigest()
    return root / "edgeconnect-cleanup" / code / digest


def record_path(root: Path, code: str, instance_id: str, build_id: str) -> Path:
    if not instance_id or not builds.BUILD_ID_RE.fullmatch(build_id):
        raise ValueError("invalid cleanup identity")
    return directory(root, code, instance_id) / f"{build_id}.json"


def read(path: Path, root: Path, code: str, instance_id: str) -> dict[str, Any]:
    try:
        if any(part.is_symlink() for part in (path, path.parent, path.parent.parent,
                                               path.parent.parent.parent)):
            raise ValueError("symlink in cleanup record")
        record = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(record, dict) or type(record.get("schema_version")) is not int
                or record["schema_version"] != 1
                or record.get("code") != code or record.get("site_instance_id") != instance_id
                or record.get("build_id") != path.stem
                or path != record_path(root, code, instance_id, path.stem)
                or record.get("dry_run") is not False
                or not any(key in record for key in
                           ("pending_cleanup", "verified_cleanup", "cleanup_reconciliation"))):
            raise ValueError("invalid cleanup identity")
        return record
    except (OSError, ValueError, UnicodeError) as exc:
        raise ValueError("Unreadable or invalid scoped R9a cleanup evidence; manual reconciliation required.") from exc


def write(path: Path, record: dict[str, Any], root: Path) -> None:
    """Create and sync each directory before atomically replacing the record."""
    relative = path.parent.relative_to(root)
    parent = root
    for part in relative.parts:
        child = parent / part
        if child.is_symlink():
            raise ValueError("symlink in cleanup store")
        try:
            child.mkdir()
        except FileExistsError:
            if not child.is_dir():
                raise
        fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        parent = child
    builds._persist_cleanup_record(path, record)