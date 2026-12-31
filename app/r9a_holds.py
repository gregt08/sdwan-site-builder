"""Durable local manual-review holds for R9a discovery candidates."""
from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from . import instances, storage


def instance_id(snapshot: storage.Snapshot, manifest: dict[str, Any]) -> str | None:
    if snapshot.instance is None:
        return instances.legacy_instance_id(manifest.get("generated_utc"))
    try:
        value = json.loads(snapshot.instance)
    except (ValueError, UnicodeDecodeError):
        return None
    identity = value.get("instance_id") if isinstance(value, dict) else None
    return identity if isinstance(identity, str) and identity.strip() else None


def _path(root: Path, code: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", code):
        raise storage.SiteConflict("invalid site code")
    return root / ".r9a-holds" / f"{code}.json"


def _read(root: Path, code: str) -> list[dict[str, Any]]:
    path = _path(root, code)
    try:
        path.with_suffix(".pending").lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise storage.SiteConflict(f"R9a hold write state unreadable for site {code}: {exc}") from exc
    else:
        raise storage.SiteConflict(
            f"R9a hold write incomplete for site {code}; manual review required"
        )
    marker = path.with_suffix(".required")
    try:
        marker_text = marker.read_text(encoding="utf-8")
    except FileNotFoundError:
        marker_text = None
    except (OSError, UnicodeError) as exc:
        raise storage.SiteConflict(f"R9a hold evidence unreadable: {exc}") from exc
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        if marker_text is None:
            return []
        raise storage.SiteConflict("R9a hold evidence missing; manual review required") from None
    except (OSError, UnicodeError) as exc:
        raise storage.SiteConflict(f"R9a hold evidence unreadable: {exc}") from exc
    if marker_text != "r9a-holds-v1\n":
        raise storage.SiteConflict("R9a hold evidence marker missing or malformed")
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict) or set(payload) != {"version", "holds"}:
            raise ValueError
        if type(payload["version"]) is not int or payload["version"] != 1:
            raise ValueError
        holds = payload["holds"]
        if not isinstance(holds, list) or not holds:
            raise ValueError
        for hold in holds:
            if not isinstance(hold, dict) or set(hold) != {
                "instance_id", "appliance", "tag", "row_id", "status"
            }:
                raise ValueError
            identity = hold["instance_id"]
            if identity is not None and (not isinstance(identity, str) or not identity.strip()):
                raise ValueError
            if hold["appliance"] not in ("ec01", "ec02"):
                raise ValueError
            if not isinstance(hold["tag"], str) or not hold["tag"].strip():
                raise ValueError
            if hold["row_id"] is not None and not _safe_row_id(hold["row_id"]):
                raise ValueError
            if hold["status"] not in ("pending", "cleared"):
                raise ValueError
        return holds
    except (ValueError, TypeError, KeyError):
        raise storage.SiteConflict("R9a hold evidence malformed; manual review required") from None


def _safe_row_id(value: Any) -> bool:
    return (isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)))


def safe_row_id(value: Any) -> str | None:
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    return value if _safe_row_id(value) else None


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(root: Path, code: str, holds: list[dict[str, Any]], *,
           rerecord: bool = False) -> None:
    path = _path(root, code)
    pending = path.with_suffix(".pending") if rerecord else None
    tmp: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if pending is not None:
            with pending.open("xb") as handle:
                os.fsync(handle.fileno())
            _sync_directory(path.parent)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=f".{code}-", delete=False) as handle:
            tmp = handle.name
            json.dump({"version": 1, "holds": holds}, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        tmp = None
        _sync_directory(path.parent)
        if pending is not None:
            pending.unlink()
            _sync_directory(path.parent)
    except OSError as exc:
        raise storage.SiteConflict(f"R9a hold persistence failed: {exc}") from exc
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass


def _ensure_marker(root: Path, code: str) -> None:
    path = _path(root, code)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        marker = path.with_suffix(".required")
        if not marker.exists():
            with marker.open("x", encoding="utf-8") as handle:
                handle.write("r9a-holds-v1\n")
                handle.flush()
                os.fsync(handle.fileno())
            for directory in (path.parent, root):
                fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
    except OSError as exc:
        raise storage.SiteConflict(f"R9a hold persistence failed: {exc}") from exc


def _ambiguous(identity: str | None) -> bool:
    return identity is None or identity.startswith(instances.LEGACY_PREFIX)


def _message(hold: dict[str, Any]) -> str:
    row = (f"discovery row ID {hold['row_id']}" if hold["row_id"] is not None
           else "discovery row ID unavailable")
    return (f"R9a manual review required for {hold['appliance']}, tag {hold['tag']}, "
            f"{row}; reconcile the row, then explicitly clear the local hold "
            "as described in docs/execute-plan.md")


def check(root: Path, code: str, identity: str | None, appliances: list[str]) -> None:
    """Call under the site write lock, before any execute dispatch."""
    for hold in _read(root, code):
        if (hold["status"] == "pending" and hold["appliance"] in appliances
                and (hold["instance_id"] == identity or _ambiguous(identity)
                     or _ambiguous(hold["instance_id"]))):
            raise storage.SiteConflict(_message(hold))


def record(snapshot: storage.Snapshot | None, identity: str | None,
           candidates: list[tuple[list[str], str, Any]]) -> None:
    if snapshot is None:
        raise storage.SiteConflict("R9a hold persistence failed: site scope unavailable")
    with storage.guard(snapshot.root, snapshot.code):
        holds = _read(snapshot.root, snapshot.code)
        rerecord = bool(holds)
        _ensure_marker(snapshot.root, snapshot.code)
        for appliances, tag, row_id in candidates:
            for appliance in appliances:
                holds.append({"instance_id": identity, "appliance": appliance,
                              "tag": tag, "row_id": safe_row_id(row_id),
                              "status": "pending"})
        _write(snapshot.root, snapshot.code, holds, rerecord=rerecord)


def clear(root: Path, code: str, identity: str | None, appliance: str) -> None:
    """Clear only an exact site-instance/appliance scope after reconciliation."""
    if appliance not in ("ec01", "ec02"):
        raise storage.SiteConflict("invalid appliance role")
    with storage.guard(root, code):
        with storage.guard(root, code, lifecycle=True):
            holds = _read(root, code)
            matches = [hold for hold in holds if hold["instance_id"] == identity
                       and hold["appliance"] == appliance and hold["status"] == "pending"]
            if not matches:
                raise storage.SiteConflict("no pending R9a hold for that exact scope")
            for hold in matches:
                hold["status"] = "cleared"
            _write(root, code, holds)


def main() -> None:
    parser = argparse.ArgumentParser(description="Clear a reconciled local R9a hold")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--site", required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--instance", help="exact instance_id from the hold")
    group.add_argument("--unknown-instance", action="store_true",
                       help="select a null instance_id in the hold")
    parser.add_argument("--appliance", required=True, choices=("ec01", "ec02"))
    args = parser.parse_args()
    clear(args.root, args.site, None if args.unknown_instance else args.instance, args.appliance)
    print("R9a hold cleared for the specified scope")


if __name__ == "__main__":
    main()