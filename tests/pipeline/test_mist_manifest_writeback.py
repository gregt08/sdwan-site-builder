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

import pytest

from pipeline.stages import ecv_register, mist_site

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


@pytest.fixture
def saved_ctx(tmp_path: Path) -> Any:
    sites = tmp_path / "sites"
    instances = sites / ".instances"
    instances.mkdir(parents=True)
    path = _write(sites)
    sidecar = instances / "ORO1.json"
    sidecar.write_text(json.dumps({
        "instance_id": "original-instance",
        "created_utc": "2026-12-18T00:00:00Z",
        "unrelated": {"keep": "me"},
    }), encoding="utf-8")
    ctx = _ctx(path)
    ctx.code = "ORO1"
    ctx.appliances = ["ec01", "ec02"]
    ctx.expected_tags = {"ec01": "ORO1-EC01", "ec02": "ORO1-EC02"}
    ctx.hostnames = {"ec01": "Orono-Taylor-EC01", "ec02": "Orono-Taylor-EC02"}
    ctx.mac_assigned_identities = {}
    ctx.mac_assigned_tags = set()
    ctx.mac_assignment_unverified_tags = {}
    return ctx


def _pin(ctx: Any) -> None:
    ecv_register._pin_instance_devices(
        ctx, ecv_register._read_instance_boundary(ctx), {
            "ec01": {
                "applianceInfo": {"site": "ORO1-EC01", "serial": "serial-01"},
                "discoveredTime": 1797552663,
                "nePk": "19.NE",
            },
        })


def test_pinned_sidecar_advances_snapshot_and_allows_manifest_writeback(
        saved_ctx: Any) -> None:
    before = saved_ctx.writeback_snapshot

    _pin(saved_ctx)

    advanced = saved_ctx.writeback_snapshot
    assert advanced.manifest == before.manifest
    assert advanced.instance != before.instance
    advanced.validate()
    sidecar = json.loads(advanced.instance)
    assert sidecar == {
        "instance_id": "original-instance",
        "created_utc": "2026-12-18T00:00:00Z",
        "unrelated": {"keep": "me"},
        "instance_devices": {"ec01": {"serial": "serial-01", "nePk": "19.NE"}},
    }

    updates = {"ec01": "020001c82da2", "ec02": "02000182c897"}
    detail = mist_site._persist_device_ids(saved_ctx, updates)

    assert detail["verified"] is True
    assert "skipped" not in detail
    assert json.loads(advanced.path.read_bytes())["appliance_macs"] == updates
    path = advanced.root / "sites" / ".instances" / "ORO1.json"
    assert path.read_bytes() == advanced.instance


def test_recovery_journal_writes_each_advance_snapshot(saved_ctx: Any) -> None:
    before = saved_ctx.writeback_snapshot
    identity = {"id": "91", "serial": "serial-01"}

    ecv_register.persist_mac_assignment_evidence(
        saved_ctx, "ORO1-EC01", [identity])
    persisted = saved_ctx.writeback_snapshot
    assert persisted.manifest == before.manifest
    assert json.loads(persisted.instance)["mac_assignment_recovery"] == {
        "ORO1-EC01": [identity]}
    persisted.validate()

    ecv_register.confirm_mac_assignment_evidence(saved_ctx, "oro1-ec01")
    confirmed = saved_ctx.writeback_snapshot
    assert json.loads(confirmed.instance)["mac_assignment_recovery"] == {
        "ORO1-EC01": [{**identity, "mac_change_confirmed": True}]}
    confirmed.validate()
    _pin(saved_ctx)
    pinned = saved_ctx.writeback_snapshot
    ecv_register.clear_mac_assignment_evidence(saved_ctx, "ORO1-EC01")
    cleared = saved_ctx.writeback_snapshot
    assert cleared.manifest == before.manifest
    record = json.loads(cleared.instance)
    assert "mac_assignment_recovery" not in record
    assert record["instance_devices"] == json.loads(pinned.instance)["instance_devices"]
    cleared.validate()
    assert mist_site._persist_device_ids(
        saved_ctx, {"ec01": "020001c82da2"})["verified"] is True


def test_recovery_confirmation_refuses_concurrent_sidecar_edit(saved_ctx: Any) -> None:
    identity = {"id": "91", "serial": "serial-01"}
    ecv_register.persist_mac_assignment_evidence(saved_ctx, "ORO1-EC01", [identity])
    snapshot = saved_ctx.writeback_snapshot
    path = snapshot.root / "sites" / ".instances" / "ORO1.json"
    path.write_bytes(path.read_bytes() + b"\n")
    changed = path.read_bytes()

    with pytest.raises(ValueError, match="concurrent instance-sidecar change"):
        ecv_register.confirm_mac_assignment_evidence(saved_ctx, "ORO1-EC01")
    assert path.read_bytes() == changed
    assert saved_ctx.writeback_snapshot is snapshot
    assert not saved_ctx.mac_assigned_tags and not saved_ctx.mac_assigned_identities


@pytest.mark.parametrize("changed", ["manifest", "instance-sidecar"])
def test_concurrent_edits_refuse_sidecar_write_and_snapshot_advance(
        saved_ctx: Any, changed: str) -> None:
    before = saved_ctx.writeback_snapshot
    sidecar = before.root / "sites" / ".instances" / "ORO1.json"
    path = before.path if changed == "manifest" else sidecar
    path.write_bytes(path.read_bytes() + b"\n")
    manifest_bytes = before.path.read_bytes()
    sidecar_bytes = sidecar.read_bytes()

    with pytest.raises(ValueError, match=f"concurrent {changed} change"):
        _pin(saved_ctx)

    assert sidecar.read_bytes() == sidecar_bytes
    assert before.path.read_bytes() == manifest_bytes
    assert saved_ctx.writeback_snapshot is before


def test_sidecar_replace_failure_does_not_advance_snapshot(
        saved_ctx: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    before = saved_ctx.writeback_snapshot

    def fail(*args: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(Path, "replace", fail)
    with pytest.raises(ValueError, match="cannot write site instance sidecar.*disk full"):
        _pin(saved_ctx)

    assert saved_ctx.writeback_snapshot is before
    before.validate()
    sidecars = before.root / "sites" / ".instances"
    assert list(sidecars.iterdir()) == [sidecars / "ORO1.json"]


def test_snapshot_refresh_failure_after_sidecar_write_is_explicit(
        saved_ctx: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    before = saved_ctx.writeback_snapshot
    read = Snapshot.read

    def fail_refresh(path: Path, code: str) -> Snapshot:
        current = read(path, code)
        if current.instance != before.instance:
            raise OSError("read failed")
        return current

    monkeypatch.setattr(Snapshot, "read", fail_refresh)
    with pytest.raises(ValueError, match="was written but cannot refresh.*read failed"):
        _pin(saved_ctx)

    assert saved_ctx.writeback_snapshot is before
    assert json.loads(read(before.path, before.code).instance)["instance_devices"]
