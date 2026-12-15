"""[2026-12-12, zero-touch MAC write-back] ``mist_site._persist_device_ids``.

Live provenance: both ORO1 EC-Vs were rebuilt in EVE and came back with new
vNIC MACs, so the saved site manifest's ``appliance_macs`` (``020001d1d7bb``
/ ``0200012d610b``) no longer matched the deviceIds the boxes report
themselves (``02-00-01-c8-2d-a2`` / ``02-00-01-82-c8-97``).  Every run then
opened on a stale record that only the live-deviceId rescue papered over.
These tests pin the correction: the SITE RECORD is fixed in place, atomically
and without touching any other field — and a build never fails over it.
"""
from __future__ import annotations

from app.storage import Snapshot

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from pipeline.stages import mist_site

SAVED = {
    "site": {"code": "ORO1", "name": "Orono-Taylor"},
    "lan": {"cidr": "192.168.25.0/24", "vlan": 25, "gateway": "192.168.25.1",
            "ec01_ip": "192.168.25.2", "ec02_ip": "192.168.25.3"},
    "appliance_macs": {"ec01": "02:00:01:D1:D7:BB",
                       "ec02": "02:00:01:2D:61:0B"},
    "unrelated": {"keep": "me"},
}


def _write(tmp_path: Path, data: dict[str, Any] | None = None) -> Path:
    path = tmp_path / "ORO1.json"
    path.write_text(json.dumps(data if data is not None else SAVED), "utf-8")
    return path


def _ctx(path: Path | None, manifest: dict[str, Any] | None = None) -> Any:
    return SimpleNamespace(manifest=manifest if manifest is not None else dict(SAVED),
                           manifest_path=path,
                           writeback_snapshot=Snapshot.read(path, "ORO1") if path else None)


def test_drifted_macs_are_written_back_and_other_fields_survive(
        tmp_path: Path) -> None:
    path = _write(tmp_path)
    ctx = _ctx(path)
    detail = mist_site._persist_device_ids(
        ctx,
        {"ec01": "020001c82da2", "ec02": "02000182c897"})

    assert detail["verified"] is True
    assert detail["updated"] == {"ec01": "020001c82da2",
                                 "ec02": "02000182c897"}
    stored = json.loads(path.read_text("utf-8"))
    assert stored["appliance_macs"] == {"ec01": "020001c82da2",
                                        "ec02": "02000182c897"}
    assert ctx.manifest["appliance_macs"] == stored["appliance_macs"]
    # every unrelated field survives the atomic rewrite untouched
    assert stored["site"] == SAVED["site"]
    assert stored["lan"] == SAVED["lan"]
    assert stored["unrelated"] == {"keep": "me"}
    # no temp file left behind
    assert not list(tmp_path.glob("*.tmp"))


def test_matching_macs_never_touch_the_file(tmp_path: Path) -> None:
    path = _write(tmp_path)
    before = path.read_bytes()
    detail = mist_site._persist_device_ids(
        _ctx(path), {"ec01": "020001d1d7bb", "ec02": "0200012d610b"})

    assert detail["updated"] == {}
    assert "already carries" in detail["skipped"]
    assert path.read_bytes() == before


def test_manifest_macs_are_normalised_before_compare(tmp_path: Path) -> None:
    """Hyphenated/dotted/upper-case spellings are the SAME MAC (``_mac12``)."""
    path = _write(tmp_path)
    detail = mist_site._persist_device_ids(
        _ctx(path), {"ec01": "02-00-01-D1-D7-BB", "ec02": "0200012d610b"})
    assert detail["updated"] == {}
    assert path.read_bytes() == json.dumps(SAVED).encode("utf-8")


def test_no_saved_path_is_a_recorded_skip_never_a_raise() -> None:
    detail = mist_site._persist_device_ids(
        _ctx(None), {"ec01": "020001c82da2", "ec02": "02000182c897"})
    assert detail["skipped"] == "no saved manifest path for this run"
    assert "verified" not in detail


def test_unreadable_manifest_is_a_recorded_skip(tmp_path: Path) -> None:
    path = tmp_path / "ORO1.json"
    path.write_text("{not json", "utf-8")
    detail = mist_site._persist_device_ids(
        _ctx(path), {"ec01": "020001c82da2", "ec02": "02000182c897"})
    assert "unreadable" in detail["skipped"]
    assert path.read_text("utf-8") == "{not json"     # left exactly as found


def test_write_failure_is_a_recorded_skip_never_a_raise(
        tmp_path: Path, monkeypatch: Any) -> None:
    """A failing atomic replace is booked as a skip and leaves the saved
    manifest exactly as it was (the build's own truth already drove the
    stage, so bookkeeping must never fail a green run)."""
    path = _write(tmp_path)
    before = path.read_bytes()

    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise OSError("disk full")

    monkeypatch.setattr(mist_site.tempfile, "mkstemp", _boom)
    detail = mist_site._persist_device_ids(
        _ctx(path), {"ec01": "020001c82da2", "ec02": "02000182c897"})

    assert "not writable" in detail["skipped"]
    assert "verified" not in detail
    assert path.read_bytes() == before


def test_missing_guard_and_failed_replace_preserve_disk_snapshot(tmp_path, monkeypatch):
    path = _write(tmp_path)
    before = path.read_bytes()
    ctx = _ctx(path)
    updates = {"ec01": "020001c82da2"}
    del ctx.writeback_snapshot
    assert "guard" in mist_site._persist_device_ids(ctx, updates)["skipped"]
    ctx = _ctx(path)

    def fail(*args):
        raise OSError("replace failed")

    monkeypatch.setattr(mist_site.os, "replace", fail)
    assert "not writable" in mist_site._persist_device_ids(ctx, updates)["skipped"]
    assert path.read_bytes() == before
    assert ctx.manifest["appliance_macs"]["ec01"] == updates["ec01"]
    assert not list(tmp_path.glob("*.tmp"))
