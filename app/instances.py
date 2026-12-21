"""Immutable per-site-instance identity persisted across saved-site edits.

A saved site's ``generated_utc`` changes on every edit (``build_manifest``
stamps a fresh export time), so decommissioning cannot use that field as
the ownership boundary: editing a site would move the boundary past the
artifacts of an already-running build.  The instance identity lives in a
sidecar under ``$DATA_DIR/sites/.instances/<CODE>.json`` (never inside
the manifest, whose key contract is frozen).  It is created with the
site, preserved by edits, removed on delete, and bound into each build
registry record.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from . import storage

LEGACY_PREFIX = "legacy-utc:"


def _instance_path(data_root: Path | str, code: str) -> Path:
    return Path(data_root) / "sites" / ".instances" / f"{code}.json"


def legacy_instance_id(raw_generated_utc: Any) -> str | None:
    """Fallback identity for a pre-sidecar manifest."""
    if isinstance(raw_generated_utc, str) and raw_generated_utc.strip():
        return f"{LEGACY_PREFIX}{raw_generated_utc}"
    return None


def read_instance(data_root: Path | str, code: str) -> dict[str, Any] | None:
    try:
        value = json.loads(_instance_path(data_root, code).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    if not isinstance(value.get("instance_id"), str) or not value["instance_id"]:
        return None
    return value


def _write_instance(data_root: Path | str, code: str, record: dict[str, Any], *,
                    durable: bool = False) -> dict[str, Any]:
    path = _instance_path(data_root, code)
    path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(record, indent=2, sort_keys=True) + "\n"
    if durable:
        storage.durable_replace(path, content)
    else:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(path)
    return record


def create_instance(data_root: Path | str, code: str, *,
                    created_utc: str | None = None) -> dict[str, Any]:
    """Assign a brand-new identity (a genuine site creation/recreation)."""
    created = (created_utc if isinstance(created_utc, str) and created_utc.strip()
               else datetime.now(timezone.utc).isoformat())
    return _write_instance(data_root, code, {
        "instance_id": uuid.uuid4().hex,
        "created_utc": created,
    })


def ensure_instance(data_root: Path | str, code: str, *,
                    existing_manifest: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return the existing identity, or seed one from the prior manifest.

    For a pre-sidecar record the seed reuses the legacy fallback identity
    (``legacy-utc:<prior generated_utc>``) rather than a fresh UUID, so
    builds that already recorded that fallback keep matching this site
    instance and their artifacts stay within the decommission boundary.
    """
    current = read_instance(data_root, code)
    if current is not None:
        return current
    raw = (existing_manifest or {}).get("generated_utc")
    legacy = legacy_instance_id(raw)
    if legacy is not None:
        return _write_instance(data_root, code, {
            "instance_id": legacy,
            "created_utc": str(raw),
        })
    return create_instance(data_root, code,
                           created_utc=raw if isinstance(raw, str) else None)


def remove_instance(data_root: Path | str, code: str) -> None:
    """Drop the identity on site delete, so a re-create starts a new one."""
    try:
        _instance_path(data_root, code).unlink()
    except OSError:
        pass


def remember_devices(data_root: Path | str, code: str, instance_id: str,
                     devices: list[list[str]]) -> None:
    """Pin registrations from the edit's validation snapshot to that instance."""
    current = read_instance(data_root, code)
    if current and current["instance_id"] == instance_id and "deployed_devices" not in current:
        _write_instance(data_root, code, {**current, "deployed_devices": devices})


def remember_replacement_devices(data_root: Path | str, code: str,
                                 instance_id: str, build_id: str,
                                 devices: list[list[str]]) -> None:
    """Pin only a verified registration from a successful replacement build."""
    current = read_instance(data_root, code)
    if (current and current["instance_id"] == instance_id
            and current.get("retired_by") and build_id and devices):
        _write_instance(data_root, code, {
            **current,
            "deployed_devices": devices,
            "replacement_build_id": build_id,
        }, durable=True)


def _completed_retirement(root: Path, code: str) -> dict[str, Any] | None:
    instance = read_instance(root, code)
    if not instance:
        return None
    job_id = instance.get("retired_by")
    if not isinstance(job_id, str) or not job_id.startswith(f"{code}-") or "/" in job_id:
        return None
    try:
        job = json.loads((root / "decommissions" / job_id / "teardown.json").read_text())
    except (OSError, ValueError):
        return None
    retired_instance = (job.get("retirement") or {}).get("instance") if isinstance(job, dict) else None
    if (not isinstance(job, dict) or job.get("status") != "done"
            or job.get("final_verification") is not True
            or not isinstance(retired_instance, dict)
            or retired_instance.get("instance_id") != instance["instance_id"]
            or retired_instance.get("retired_by") != job_id):
        return None
    return instance


def _has_verified_replacement(instance: dict[str, Any]) -> bool:
    build_id = instance.get("replacement_build_id")
    devices = instance.get("deployed_devices")
    return (isinstance(build_id, str) and bool(build_id.strip())
            and isinstance(devices, list) and bool(devices))


def requires_rebuild_resource_admission(data_root: Path | str, code: str) -> bool:
    """Keep rechecking resources until this instance has a verified replacement."""
    instance = _completed_retirement(Path(data_root), code)
    return instance is not None and not _has_verified_replacement(instance)


def is_decommissioned(data_root: Path | str, code: str) -> bool:
    """A completed retirement releases reservations until an execute build."""
    root = Path(data_root)
    instance = _completed_retirement(root, code)
    if instance is None:
        return False
    for path in (root / "builds").glob("*.json"):
        try:
            record = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if (isinstance(record, dict) and record.get("build_id") == path.stem
                and record.get("code") == code and record.get("dry_run") is False
                and record.get("site_instance_id") == instance["instance_id"]):
            return False
    return True
