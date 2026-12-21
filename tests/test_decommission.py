"""Decommission acceptance tests: all external planes are in-memory fakes."""
from __future__ import annotations

import json
import base64
import ipaddress
import shutil
import subprocess
import threading
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.decommission import (ABSENT_VERIFIED, Adapters, DecommissionService,
                              HttpMistAdapter, HttpOrchAdapter,
                              MistInventoryOperationError, SshEveAdapter,
                              _eve_process_survivors)
from app import main
from pipeline.http import HttpError, NotFound
from pipeline.ctx import BuildContext
from pipeline.stages import StageIO, eve_lab


class Eve:
    def __init__(self, log, *, sticky=False, crash=False, survivors=None):
        self.log, self.sticky, self.crash = log, sticky, crash
        self.survivors = list(survivors or [])
        self.runtime = True
        self.mount_rows = []
        self.site_lab = None
        self.removed_file = None
        self.lab = {"file": "/opt/unetlab/labs/Lab/TST1.unl", "lab_uuid": "lab-u",
                    "nodes": [{"id": "1", "name": "Test-EC01", "uuid": "node-u"}]}

    def inspect(self, code, site_name=None, expected_lab_uuid=None):
        self.log.append("eve.read")
        if site_name and self.site_lab and self.lab:
            matches = [lab for lab in (self.site_lab, self.lab)
                       if expected_lab_uuid and lab["lab_uuid"] == expected_lab_uuid]
            if len(matches) != 1:
                raise ValueError("ambiguous EVE labs")
            return matches[0]
        if site_name and self.site_lab:
            return self.site_lab
        return self.lab

    def process_survivors(self, stem, lab_uuid, name_stem="", node_names=(),
                          previously_owned=()):
        self.log.append("eve.read-processes")
        return list(self.survivors)
    def process_identity(self, pid, starttime):
        if not isinstance(starttime, str) or not starttime.isdigit():
            raise ValueError("valid EVE process identity is required")
        return "same"

    def stop_node_process(self, pid, evidence=None):
        self.log.append(f"eve.stop:{pid}")
        if not self.sticky:
            self.survivors = [r for r in self.survivors if r["pid"] != pid]
    def mounts(self, lab_uuid): self.log.append("eve.read-mounts"); return list(self.mount_rows)
    def unmount_lab(self, lab_uuid): self.log.append("eve.unmount"); self.mount_rows = []

    def remove_lab(self, code, lab_uuid, lab_file, site_name=None):
        self.log.append("eve.remove")
        for attr in ("site_lab", "lab"):
            lab = getattr(self, attr)
            if lab and lab["file"] == lab_file:
                if lab["lab_uuid"] != lab_uuid:
                    raise RuntimeError("EVE lab UUID changed; refusing removal")
                if not self.sticky:
                    self.removed_file = lab_file
                    setattr(self, attr, None)
                break
        if self.crash:
            self.crash = False
            raise RuntimeError("simulated crash after remove")
    def remove_runtime(self, lab_uuid): self.log.append("eve.remove-runtime"); self.runtime = False
    def runtime_exists(self, lab_uuid): self.log.append("eve.read-runtime"); return self.runtime


class RuntimeProcessEve(Eve):
    def __init__(self, log, *, sticky=False, recheck_failure=None):
        super().__init__(log, sticky=sticky)
        self.rows = [
            {"pid": 201, "ppid": 1, "cwd": "/", "name": "python3",
             "argv": ["qemu_wrapper", "-t", "Test-EC01"]},
            {"pid": 202, "ppid": 201, "cwd": "/opt/unetlab/tmp/2/lab-u/1",
             "name": "qemu-system-x86_64", "argv": ["qemu-system-x86_64"]},
            {"pid": 203, "ppid": 1, "cwd": "/", "name": "python3",
             "argv": ["qemu_wrapper", "-t", "Test-EC01"]},
            {"pid": 204, "ppid": 203, "cwd": "/opt/unetlab/tmp/2/foreign/1",
             "name": "qemu-system-x86_64", "argv": ["qemu-system-x86_64"]},
        ]
        self.process_reads = 0
        self.recheck_failure = recheck_failure
        self.signaled = []
        self.node_name_reads = []

    def process_survivors(self, stem, lab_uuid, name_stem="", node_names=(),
                          previously_owned=()):
        self.log.append("eve.read-processes")
        self.process_reads += 1
        self.node_name_reads.append(node_names)
        if self.process_reads == 2 and self.recheck_failure == "disappeared":
            self.rows = [row for row in self.rows if row["pid"] != 202]
        elif self.process_reads == 2 and self.recheck_failure == "unreadable":
            raise RuntimeError("proc unreadable")
        return _eve_process_survivors(
            self.rows, stem, f"/opt/unetlab/tmp/2/{lab_uuid}", 999,
            (name_stem,) if name_stem else (), node_names, previously_owned)

    def stop_node_process(self, pid, evidence=None):
        self.log.append(f"eve.stop:{pid}")
        self.signaled.append(pid)
        if not self.sticky:
            self.rows = [row for row in self.rows if row["pid"] != pid]

    def process_identity(self, pid, starttime):
        super().process_identity(pid, starttime)
        row = next((row for row in self.rows if row["pid"] == pid), None)
        return "same" if row and row.get("starttime") == starttime else "exited"


class Mist:
    def __init__(self, log):
        self.log = log
        self.site_rows = [{"id": "mist-site", "name": "Test-Taylor"}]
        self.inv = [{"mac": "aa:bb:cc:dd:ee:01", "site_id": "mist-site"}]

    def sites(self): self.log.append("mist.read-sites"); return list(self.site_rows)
    def inventory(self, site_id=None):
        self.log.append("mist.read-inventory")
        rows = self.inv if site_id is None else [r for r in self.inv if r.get("site_id") == site_id]
        return list(rows)

    def unassign(self, site_id, macs):
        self.log.append("mist.unassign")
        for row in self.inv:
            if row["mac"].replace(":", "") in macs:
                row["site_id"] = ""
        return {"ok": True}

    def delete_inventory(self, macs):
        self.log.append("mist.delete-inventory")
        self.inv = [r for r in self.inv if r["mac"].replace(":", "") not in macs]
        return {"ok": True}

    def delete_site(self, site_id):
        self.log.append("mist.delete-site")
        self.site_rows = [r for r in self.site_rows if r["id"] != site_id]
        return {"ok": True}

    def templates(self): self.log.append("mist.read-templates"); return []
    def delete_template(self, template_id): self.log.append("mist.delete-template")


class Orch:
    def __init__(self, log, drains=None):
        self.log, self.drains = log, list(drains or [])
        self.apps = [{"name": "Test-EC01", "nePk": "22.NE",
                      "portalObjectId": "portal-1", "groupId": "22.Network"}]
        self.group_rows = [{"id": "22.Network", "name": "Test"}]
        self.preconfig_rows = []
        self.queued = set()
        self.discovered_rows = []
        self.denied_rows = []

    def appliances(self):
        self.log.append("orch.read-appliances")
        if self.queued:
            keep = self.drains.pop(0) if self.drains else 0
            if keep == 0:
                self.apps = [r for r in self.apps if r["portalObjectId"] not in self.queued]
                self.queued.clear()
        return list(self.apps)

    def groups(self): self.log.append("orch.read-groups"); return list(self.group_rows)
    def preconfigs(self):
        self.log.append("orch.read-preconfigs")
        return list(self.preconfig_rows)
    def discovered(self):
        self.log.append("orch.read-discovered")
        return list(self.discovered_rows)
    def denied(self):
        self.log.append("orch.read-denied")
        return list(self.denied_rows)
    def deny(self, row_id):
        self.log.append(f"orch.deny:{row_id}")
        rows = [row for row in self.discovered_rows
                if str(row.get("id") or "") == str(row_id)]
        self.discovered_rows = [row for row in self.discovered_rows
                                if str(row.get("id") or "") != str(row_id)]
        self.denied_rows.extend(rows)
        return {"ok": True}

    def delete_appliance(self, portal):
        self.log.append("orch.delete-appliance")
        self.queued.add(portal)
        return {"queued": True}

    def delete_group(self, group):
        self.log.append("orch.delete-group")
        self.group_rows = [r for r in self.group_rows if r["id"] != group]
        return {"ok": True}

    def delete_preconfig(self, preconfig_id):
        self.log.append(f"orch.delete-preconfig:{preconfig_id}")
        self.preconfig_rows = [r for r in self.preconfig_rows
                               if str(r.get("id")) != str(preconfig_id)]
        return {"ok": True}


class App:
    def __init__(self, log): self.log, self.present = log, True
    def exists(self, code): self.log.append("app.read"); return self.present
    def delete(self, code): self.log.append("app.delete"); self.present = False; return {"ok": True}


class RecordingHttp:
    def __init__(self, *, error=None):
        self.calls = []
        self.error = error

    def call(self, stage, provider, method, path, *, params=None, **kwargs):
        query = ""
        if params:
            query = "?" + "&".join(f"{key}={value}" for key, value in params.items())
        self.calls.append((method, path + query))
        if self.error:
            raise self.error
        return []


class MistOperationHttp:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def call(self, stage, provider, method, path, **kwargs):
        self.calls.append({"method": method, "path": path, **kwargs})
        return self.response


def ownership(group="22.Network"):
    return {
        "eve": {"lab_uuid": "lab-u", "nodes": [
            {"id": "1", "name": "Test-EC01", "uuid": "node-u"}]},
        "mist": {"site_id": "mist-site", "macs": ["aabbccddee01"]},
        "orchestrator": {"group_id": group, "appliances": [
            {"name": "Test-EC01", "nePk": "22.NE", "portal_object_id": "portal-1"}]},
    }


@pytest.mark.parametrize("live_serial", [
    "40e3e520f654c73024b2997a3bb09271",
    "40E3E520F654C73024B2997A3BB09271",
])
def test_mist_identity_accepts_opaque_live_serial_for_recorded_hardware_serial(
        live_serial):
    assert DecommissionService._mist_identity_error(
        {"kind": "ec-v", "name": "TST1-EC01", "serial": "00-1B-BC-46-34-25"},
        {"name": "TST1-EC01", "model": "ec-v", "type": "gateway",
         "serial": live_serial}) is None


def test_mist_identity_opaque_serial_does_not_override_name_mismatch():
    assert DecommissionService._mist_identity_error(
        {"kind": "ec-v", "name": "TST1-EC01", "serial": "001bbc463425"},
        {"name": "other", "model": "EC-V", "type": "gateway",
         "serial": "40e3e520f654c73024b2997a3bb09271"}) == (
            "unproven ownership: live device name disagrees with the build record")


@pytest.mark.parametrize(("live_serial", "expected"), [
    ("40e3e520f654c73024b2997a3bb09271", None),
    ("50e3e520f654c73024b2997a3bb09271",
     "unproven ownership: live device serial disagrees with the build record"),
    ("001bbc463426",
     "unproven ownership: live device serial disagrees with the build record"),
    ("",
     "unproven ownership: live device serial disagrees with the build record"),
])
def test_mist_identity_enforces_authorized_opaque_serial(live_serial, expected):
    assert DecommissionService._mist_identity_error(
        {"kind": "ec-v", "name": "TST1-EC01", "serial": "001bbc463425",
         "authorized_opaque_serial": "40E3E520-F654-C730-24B2-997A3BB09271"},
        {"name": "TST1-EC01", "model": "EC-V", "type": "gateway",
         "serial": live_serial}) == expected


@pytest.mark.parametrize(("model", "device_type"), [
    ("EX4100", "gateway"),
    ("EC-V", "switch"),
])
def test_mist_identity_rejects_authorized_serial_without_ecv_gateway_qualification(
        model, device_type):
    assert DecommissionService._mist_identity_error(
        {"kind": "ec-v", "name": "TST1-EC01", "serial": "001bbc463425",
         "authorized_opaque_serial": "40e3e520f654c73024b2997a3bb09271"},
        {"name": "TST1-EC01", "model": model, "type": device_type,
         "serial": "40e3e520f654c73024b2997a3bb09271"}) == (
            "unproven ownership: live device serial disagrees with the build record")


@pytest.mark.parametrize(("recorded", "live"), [
    ({"kind": "ec-v", "serial": "001bbc463425"},
     {"model": "EX4100", "type": "gateway",
      "serial": "40e3e520f654c73024b2997a3bb09271"}),
    ({"kind": "ec-v", "serial": "001bbc463425"},
     {"model": "EC-V", "type": "switch",
      "serial": "40e3e520f654c73024b2997a3bb09271"}),
    ({"kind": "ec-v", "serial": "001bbc463425"},
     {"model": "EC-V", "serial": "40e3e520f654c73024b2997a3bb09271"}),
    ({"serial": "001bbc463425"},
     {"model": "EC-V", "type": "gateway",
      "serial": "40e3e520f654c73024b2997a3bb09271"}),
    ({"kind": "switch", "serial": "001bbc463425"},
     {"model": "EC-V", "type": "gateway",
      "serial": "40e3e520f654c73024b2997a3bb09271"}),
    ({"kind": "ec-v", "serial": "40e3e520f654c73024b2997a3bb09271"},
     {"model": "EC-V", "type": "gateway",
      "serial": "50e3e520f654c73024b2997a3bb09271"}),
    ({"kind": "ec-v", "serial": "001bbc463425"},
     {"model": "EC-V", "type": "gateway", "serial": "001bbc463426"}),
])
def test_mist_identity_does_not_allow_unproven_opaque_serial_mismatch(
        recorded, live):
    assert DecommissionService._mist_identity_error(recorded, live) == (
        "unproven ownership: live device serial disagrees with the build record")


@pytest.mark.parametrize(("recorded_serial", "live_serial"), [
    ("001bbc463425", "001bbc463426"),
    ("40e3e520f654c73024b2997a3bb09271",
     "50e3e520f654c73024b2997a3bb09271"),
])
def test_mist_identity_refuses_real_serial_mismatches(recorded_serial, live_serial):
    assert DecommissionService._mist_identity_error(
        {"name": "TST1-EC01", "serial": recorded_serial},
        {"name": "TST1-EC01", "serial": live_serial}) == (
            "unproven ownership: live device serial disagrees with the build record")


def make(tmp_path: Path, *, name="Test-Taylor", evidence=None, eve=None,
         orch=None, clock=None, quiet=0.0, quiet_interval=1.0,
         quiet_budget=10.0):
    log = []
    sites = tmp_path / "sites"
    sites.mkdir()
    (sites / "TST1.json").write_text(json.dumps({
        "site": {"code": "TST1", "name": name},
        "generated_utc": "2026-01-01T00:00:00Z",
        **({"decommission_ownership": evidence} if evidence is not None else {}),
    }))
    eve = eve or Eve(log)
    mist, orch, app = Mist(log), (orch or Orch(log)), App(log)
    clock_state = {"t": 1000.0}
    now = clock or (lambda: clock_state["t"])
    sleep = ((lambda _: None) if clock else
             (lambda delay: clock_state.__setitem__("t", clock_state["t"] + delay)))
    service = DecommissionService(tmp_path, Adapters(eve, mist, orch, app),
                                  now=now, sleep=sleep,
                                  orch_poll_interval=0, orch_poll_budget=10,
                                  discovery_quiet_seconds=quiet,
                                  discovery_poll_interval=quiet_interval,
                                  discovery_poll_budget=quiet_budget)
    return service, log, eve, mist, orch, app


def partial_build_artifacts(tmp_path: Path, *, group_block="created",
                            eve=True) -> Path:
    """A build that died after ``preconfig_ztp`` (card t_28f33cac, site ACC1).

    Only ``preconfig-execute.json`` (and, when *eve*, the verified EVE artifacts)
    exist: ``orch_group`` / ``ecv_register`` never ran, so there is no group
    id, no appliance identity and no Mist evidence at all.  The group block
    the preconfig stage writes names the group from ``BuildContext.title``.
    """
    build = tmp_path / "builds" / "TST1-20260101T000000Z"
    build.mkdir(parents=True)
    if eve:
        (build / "identity-map.json").write_text(json.dumps({
            "code": "TST1", "lab_uuid": "lab-u",
            "changes": [{"node_id": "1", "old_name": "yoder-ecv01",
                         "new_name": "Test-EC01", "new_uuid": "node-u"}],
        }))
        (build / "eve-lab-execute.json").write_text('{"sha256_verified": true}')
    detail = {"appliances": [
        {"appliance": "ec01", "name": "TST1-EC01", "tag": "TST1-EC01",
         "action": "created", "preconfig_id": 96},
        {"appliance": "ec02", "name": "TST1-EC02", "tag": "TST1-EC02",
         "action": "created", "preconfig_id": 97},
    ]}
    if group_block != "absent":
        detail["group"] = {"name": "Test", "parent": "6.Network",
                           "existed": group_block == "existing"}
    (build / "preconfig-execute.json").write_text(json.dumps(detail))
    return build


@pytest.mark.parametrize("fast_path", [False, True])
def test_mist_artifacts_produce_exact_recorded_device_targets(tmp_path, fast_path):
    evidence = ownership()
    evidence.pop("mist")
    service, _, _, mist, *_ = make(tmp_path, evidence=evidence)
    build = tmp_path / "builds" / "TST1-20260101T000000Z"
    build.mkdir(parents=True)
    (build / "mist-site-execute.json").write_text(json.dumps({
        "site": {"name": "Test-Taylor", "site_id": "mist-site"},
        "mist_device_ids": [
            {"appliance": "ec01", "nePk": "83.NE", "live_device_id": "020001dfd927"},
            {"appliance": "ec02", "nePk": "84.NE", "live_device_id": "unavailable",
             "manifest_mac": "020001740347"},
        ],
        "ne_pk": {"appliances": [
            {"appliance": "ec01", "hostname": "TST1-EC01", "nePk": "83.NE"},
            {"appliance": "ec02", "hostname": "TST1-EC02", "nePk": "84.NE"},
        ]},
        "inventory": {"assigned_macs": ["020001740347", "020001dfd927"]},
    }))
    (build / "ecv-register-execute.json").write_text(json.dumps({"appliances": [
        {"appliance": "ec01", "nePk": "83.NE", "serial": "00-1B-BC-46-33-B5"},
        {"appliance": "ec02", "nePk": "84.NE", "serial": "00-1B-BC-46-33-B7"},
    ]}))
    vex = {"site": "TST1", "site_id": "mist-site", "target": "TST1-vEX",
           "mac": "020004668236",
           "adoption_proof": {"mist_device_id": "020004668236"}}
    if not fast_path:
        vex["console"] = {"device_id": "020004668236"}
    (build / "vex-adopt-execute.json").write_text(json.dumps(vex))
    mist.inv = [
        {"mac": "020001dfd927", "site_id": "mist-site", "name": "TST1-EC01",
         "serial": "00-1B-BC-46-33-B5"},
        {"mac": "020001740347", "site_id": "mist-site", "hostname": "TST1-EC02",
         "serial": "001BBC4633B7"},
        {"mac": "020004668236", "site_id": "mist-site", "name": "TST1-vEX"},
    ]

    preview = service.preview("TST1")

    assert preview["refusals"] == []
    assert preview["planes"]["mist"]["macs"] == [
        "020001740347", "020001dfd927", "020004668236"]
    assert [(row["kind"], row["name"], row["mac"])
            for row in preview["planes"]["mist"]["devices"]] == [
        ("ec-v", "TST1-EC02", "020001740347"),
        ("ec-v", "TST1-EC01", "020001dfd927"),
        ("vex", "TST1-vEX", "020004668236"),
    ]


def test_reused_code_does_not_inherit_old_vex_evidence(tmp_path):
    evidence = ownership()
    evidence.pop("mist")
    service, _, _, mist, *_ = make(tmp_path, evidence=evidence)
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["generated_utc"] = "2026-06-01T00:00:00Z"
    manifest_path.write_text(json.dumps(manifest))
    old = tmp_path / "builds" / "TST1-20250101T000000Z"
    new = tmp_path / "builds" / "TST1-20260601T000001Z"
    old.mkdir(parents=True)
    new.mkdir(parents=True)
    (old / "mist-site-execute.json").write_text(json.dumps({
        "site": {"site_id": "old-site"}}))
    (old / "vex-adopt-execute.json").write_text(json.dumps({
        "site_id": "old-site", "mac": "020004668236"}))
    (new / "mist-site-execute.json").write_text(json.dumps({
        "site": {"site_id": "mist-site"},
        "inventory": {"assigned_macs": ["aabbccddee01"]}}))
    mist.inv.append({"mac": "020004668236", "site_id": "mist-site",
                     "name": "new-vex"})

    preview = service.preview("TST1")

    assert "020004668236" not in preview["planes"]["mist"]["macs"]
    assert any("unreviewed device bound to the site" in row["reason"]
               for row in preview["refusals"])


@pytest.mark.parametrize(("generated_utc", "detail"), [
    (None, "generated_utc missing"),
    ("not-a-date", "generated_utc malformed"),
    ("2026-06-01T00:00:00", "generated_utc no timezone"),
])
def test_mist_artifacts_require_established_site_instance(
        tmp_path, generated_utc, detail):
    evidence = ownership()
    evidence.pop("mist")
    service, log, _, mist, *_ = make(tmp_path, evidence=evidence)
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    if generated_utc is None:
        manifest.pop("generated_utc")
    else:
        manifest["generated_utc"] = generated_utc
    manifest_path.write_text(json.dumps(manifest))
    old = tmp_path / "builds" / "TST1-20250101T000000Z"
    new = tmp_path / "builds" / "TST1-20260601T000001Z"
    old.mkdir(parents=True)
    new.mkdir(parents=True)
    (old / "vex-adopt-execute.json").write_text(json.dumps({
        "site_id": "old-site", "mac": "020004668236"}))
    (new / "mist-site-execute.json").write_text(json.dumps({
        "site": {"site_id": "mist-site"},
        "inventory": {"assigned_macs": ["aabbccddee01"]}}))
    mist.inv.append({"mac": "020004668236", "site_id": "mist-site",
                     "name": "old-vex"})

    preview = service.preview("TST1")

    assert any(
        f"ambiguous ownership evidence: site instance cannot be established ({detail})"
        in row["reason"] for row in preview["refusals"])
    assert "020004668236" not in preview["planes"]["mist"]["macs"]
    assert not any(row.get("mac") == "020004668236"
                   for row in preview["planes"]["mist"]["devices"])
    with pytest.raises(PermissionError, match="ambiguous ownership evidence"):
        service.start("TST1", "TST1", actor="tester", background=False)
    assert not {"mist.unassign", "mist.delete-inventory", "mist.delete-site"}.intersection(log)


def test_mismatched_in_instance_vex_site_id_is_ambiguous(tmp_path):
    evidence = ownership()
    evidence.pop("mist")
    service, *_ = make(tmp_path, evidence=evidence)
    build = tmp_path / "builds" / "TST1-20260101T000000Z"
    build.mkdir(parents=True)
    (build / "mist-site-execute.json").write_text(json.dumps({
        "site": {"site_id": "mist-site"},
        "inventory": {"assigned_macs": ["aabbccddee01"]}}))
    (build / "vex-adopt-execute.json").write_text(json.dumps({
        "site_id": "other-site", "mac": "020004668236"}))

    assert any("ambiguous ownership evidence" in row["reason"]
               for row in service.preview("TST1")["refusals"])


def test_explicit_mist_evidence_is_not_merged_with_artifacts(tmp_path):
    service, *_ = make(tmp_path, evidence=ownership())
    build = tmp_path / "builds" / "TST1-20260101T000000Z"
    build.mkdir(parents=True)
    (build / "mist-site-execute.json").write_text(json.dumps({
        "site": {"site_id": "other-site"}}))
    (build / "vex-adopt-execute.json").write_text(json.dumps({
        "site_id": "wrong", "mac": "020004668236"}))

    preview = service.preview("TST1")

    assert preview["refusals"] == []
    assert preview["planes"]["mist"]["macs"] == ["aabbccddee01"]


def run_confirmed(service):
    preview = service.preview("TST1", actor="tester")
    assert preview["refusals"] == []
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    return service.view(job["job_id"])


def test_verified_order_and_record_last(tmp_path):
    service, log, *_ = make(tmp_path, evidence=ownership(), orch=Orch([], drains=[1, 0]))
    # Use one shared log for the supplied queue-draining fake.
    service.adapters.orchestrator.log = log
    job = run_confirmed(service)
    assert job["status"] == "done"
    assert log.index("eve.remove") < log.index("orch.delete-appliance")
    assert log.index("orch.delete-appliance") < log.index("orch.delete-group")
    assert log.index("orch.delete-group") < log.index("mist.unassign")
    assert log.index("mist.unassign") < log.index("mist.delete-inventory")
    assert log.index("mist.delete-inventory") < log.index("mist.delete-site")
    assert log.index("mist.delete-site") < len(log) - 1 - log[::-1].index("app.read")
    assert "app.delete" not in log
    between = log[log.index("orch.delete-appliance") + 1:log.index("orch.delete-group")]
    assert between.count("orch.read-appliances") >= 2


def test_site_name_eve_lab_is_previewed_and_removed(tmp_path):
    eve = Eve([])
    eve.lab = None
    eve.site_lab = {
        "file": "/opt/unetlab/labs/Lab/Test-Taylor.unl",
        "lab_uuid": "lab-u",
        "nodes": [{"id": "1", "name": "Test-EC01", "uuid": "node-u"}],
    }
    service, _, *_ = make(tmp_path, evidence=ownership(), eve=eve)

    preview = service.preview("TST1")
    assert preview["refusals"] == []
    assert preview["planes"]["eve"]["lab_file"] == eve.site_lab["file"]

    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    assert service.view(job["job_id"])["status"] == "done"
    assert eve.removed_file == "/opt/unetlab/labs/Lab/Test-Taylor.unl"
    assert eve.site_lab is None


def test_legacy_eve_lab_is_found_and_removed_when_site_name_is_absent(tmp_path):
    service, _, eve, *_ = make(tmp_path, evidence=ownership())

    preview = service.preview("TST1")
    assert preview["refusals"] == []
    assert preview["planes"]["eve"]["lab_file"] == "/opt/unetlab/labs/Lab/TST1.unl"

    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    assert service.view(job["job_id"])["status"] == "done"
    assert eve.removed_file == "/opt/unetlab/labs/Lab/TST1.unl"
    assert eve.lab is None


def _eve_context():
    return BuildContext(
        manifest={}, code="TST1", name="Test-Taylor", slug="test-taylor",
        title="Test", lan_net=ipaddress.ip_network("192.168.248.0/24"),
        lan_vlan=248, gateway="192.168.248.1", ec01_ip="192.168.248.2",
        ec02_ip="192.168.248.3", deployment_type="edge_ha")


def test_verified_identity_survives_later_dry_run_and_decommissions(
        tmp_path, monkeypatch):
    evidence = ownership()
    del evidence["eve"]
    service, _, eve, *_ = make(tmp_path, evidence=evidence)
    build = tmp_path / "builds" / "TST1-20260102T000000Z"
    build.mkdir(parents=True)
    ctx = _eve_context()
    monkeypatch.setattr(eve_lab, "_execute", lambda *_: {
        "skipped": "running", "running_check": {"live_process_lines": 1}})
    result = eve_lab.run(ctx, StageIO(dry_run=False, out_dir=build))
    assert result.ok, result.summary
    identity_path = build / "identity-map.json"
    original = identity_path.read_bytes()
    identity = json.loads(original)
    eve.lab["lab_uuid"] = identity["lab_uuid"]
    eve.lab["nodes"] = [
        {"id": row["node_id"], "name": row["new_name"], "uuid": row.get("new_uuid")}
        for row in identity["changes"] if "node_id" in row]

    dry = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=build))
    assert dry.ok and dry.artifacts == [ctx.lab_filename, "identity-map.dry-run.json"]
    assert identity_path.read_bytes() == original
    assert (build / "identity-map.dry-run.json").is_file()
    assert run_confirmed(service)["status"] == "done"
    assert eve.lab is None


def test_failed_legacy_migration_keeps_decommission_ownership(tmp_path, monkeypatch):
    evidence = ownership()
    del evidence["eve"]
    service, _, eve, *_ = make(tmp_path, evidence=evidence)
    eve.lab["nodes"][0]["name"] = "Test-ecv01"
    build = tmp_path / "builds" / "TST1-20260102T000000Z"
    build.mkdir(parents=True)
    identity_path = build / "identity-map.json"
    original = json.dumps({
        "lab_uuid": "lab-u", "changes": [
            {"node_id": "1", "new_name": "Test-ecv01", "new_uuid": "node-u"}],
    }).encode()
    identity_path.write_bytes(original)
    (build / "eve-lab-execute.json").write_text('{"sha256_verified": true}')

    def refuse(*_):
        raise ValueError("remove/archive the legacy lab")

    monkeypatch.setattr(eve_lab, "_execute", refuse)
    result = eve_lab.run(_eve_context(), StageIO(dry_run=False, out_dir=build))
    assert not result.ok and "remove/archive the legacy lab" in result.summary
    assert identity_path.read_bytes() == original
    assert run_confirmed(service)["status"] == "done"
    assert eve.lab is None


@pytest.mark.parametrize("artifact", ["identity-map.json", "identity-map.dry-run.json"])
def test_unexecuted_identity_is_not_ownership_evidence(tmp_path, artifact):
    evidence = ownership()
    del evidence["eve"]
    service, log, *_ = make(tmp_path, evidence=evidence)
    build = tmp_path / "builds" / "TST1-20260102T000000Z"
    build.mkdir(parents=True)
    (build / artifact).write_text(json.dumps({
        "lab_uuid": "lab-u", "changes": [
            {"node_id": "1", "new_name": "Test-EC01", "new_uuid": "node-u"}],
    }))
    preview = service.preview("TST1")
    assert any("unproven ownership" in row["reason"] for row in preview["refusals"])
    with pytest.raises(PermissionError):
        service.start("TST1", "TST1", actor="tester", background=False)
    assert "eve.remove" not in log


def test_publish_recovery_artifacts_are_execute_backed_ownership(tmp_path):
    service, *_ = make(tmp_path, evidence={})
    build = tmp_path / "builds" / "TST1-20260102T000000Z"
    build.mkdir(parents=True)
    identity = {
        "lab_uuid": "recovery-u",
        "changes": [{"node_id": "1", "new_name": "Test-EC01",
                     "new_uuid": "node-recovery"}],
    }
    (build / "identity-map.json").write_text(json.dumps(identity))
    (build / "eve-lab-execute.json").write_text(json.dumps({
        "publish_recovery": True,
        "dest": "/opt/unetlab/labs/Lab/Test-Taylor.unl",
        "lab_uuid": "recovery-u",
        "error": "rollback failed",
        "sha256_verified": False,
    }))

    evidence = service._evidence("TST1", service._manifest("TST1"))

    assert evidence["eve"] == {
        "lab_uuid": "recovery-u",
        "nodes": [{"id": "1", "name": "Test-EC01",
                   "uuid": "node-recovery"}],
    }


def test_newer_unexecuted_identity_does_not_shadow_verified_build(tmp_path):
    evidence = ownership()
    del evidence["eve"]
    service, _, eve, *_ = make(tmp_path, evidence=evidence)
    old = partial_build_artifacts(tmp_path)
    newer = tmp_path / "builds" / "TST1-20260102T000000Z"
    newer.mkdir()
    (newer / "identity-map.json").write_text(json.dumps({
        "lab_uuid": "wrong", "changes": []}))
    assert (old / "eve-lab-execute.json").is_file()
    assert run_confirmed(service)["status"] == "done"
    assert eve.lab is None


def test_legacy_preview_for_unsafe_filename_site_name(tmp_path):
    service, _, eve, *_ = make(tmp_path, name="../West", evidence=ownership())
    preview = service.preview("TST1")
    assert preview["planes"]["eve"]["lab_file"] == "/opt/unetlab/labs/Lab/TST1.unl"
    assert preview["planes"]["eve"]["present"]
    eve.lab = None
    preview = service.preview("TST1")
    assert preview["planes"]["eve"]["lab_file"] is None


def test_spaced_manifest_name_uses_normalized_lab_path(tmp_path):
    from app.decommission import _eve_lab_path

    assert _eve_lab_path("/labs", "TST1", "West ") == "/labs/West.unl"
    assert _eve_lab_path("/labs", "TST1", "   ") == "/labs/TST1.unl"
    eve = Eve([])
    eve.lab = None
    service, _, *_ = make(tmp_path, name="West ", eve=eve)
    assert service.preview("TST1")["planes"]["eve"]["lab_file"] is None


def test_ambiguous_site_and_legacy_eve_labs_refuse_preview(tmp_path):
    class AmbiguousEve(Eve):
        def inspect(self, code, site_name=None, expected_lab_uuid=None):
            raise ValueError("ambiguous EVE labs: resolve before decommissioning")

    service, _, *_ = make(tmp_path, evidence=ownership(), eve=AmbiguousEve([]))
    preview = service.preview("TST1")
    assert any("ambiguous EVE labs" in str(r) for r in preview["refusals"])


def test_ssh_eve_inspects_and_removes_exact_spaced_or_legacy_path(tmp_path):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True, capture_output=True)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()
    adapter.LABS = str(tmp_path)
    site = tmp_path / "Spring Taylor.unl"
    legacy = tmp_path / "SPR1.unl"
    legacy.write_text('<lab id="expected"/>')
    inspected = adapter.inspect("SPR1", "Spring Taylor")
    assert inspected["file"] == str(legacy)
    site.write_text('<lab id="other"/>')
    adapter.remove_lab("SPR1", "expected", inspected["file"], "Spring Taylor")
    assert not legacy.exists()
    assert site.exists()
    inspected = adapter.inspect("SPR1", "Spring Taylor")
    assert inspected["file"] == str(site)
    site.write_text('<lab id="changed"/>')
    with pytest.raises(RuntimeError, match="UUID changed"):
        adapter.remove_lab("SPR1", "other", inspected["file"], "Spring Taylor")
    assert site.exists()
    legacy.write_text('<lab id="expected"/>')
    with pytest.raises(ValueError, match="ambiguous EVE labs"):
        adapter.inspect("SPR1", "Spring Taylor")
    assert adapter.inspect("SPR1", "Spring Taylor", "expected")["file"] == str(legacy)
    assert adapter.inspect("SPR1", "Spring Taylor", "changed")["file"] == str(site)
    assert adapter.inspect("SPR1", "Spring Taylor", "neither") is None
    site.write_text('<lab id="expected"/>')
    with pytest.raises(ValueError, match="ambiguous EVE labs"):
        adapter.inspect("SPR1", "Spring Taylor", "expected")
    legacy.unlink()
    (tmp_path / "O'Brien.unl").write_text('<lab id="ob"/>')
    assert adapter.inspect("SPR1", "O'Brien")["file"] == str(tmp_path / "O'Brien.unl")
    assert adapter.inspect("SPR1", "../Spring Taylor") is None
    with pytest.raises(ValueError, match="unsafe"):
        adapter.inspect("../SPR1", "Café West")
    with pytest.raises(ValueError, match="unsafe"):
        adapter.remove_lab("SPR1", "other", str(tmp_path / "other.unl"), "Spring Taylor")


@pytest.mark.parametrize("name", ["Québec", "R&D West"])
def test_ssh_eve_site_lab_with_unicode_or_ampersand(tmp_path, name):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True, capture_output=True)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()
    adapter.LABS = str(tmp_path)
    site = tmp_path / f"{name}.unl"
    site.write_text('<lab id="expected"/>')
    inspected = adapter.inspect("SPR1", name)
    assert inspected["file"] == str(site)
    with pytest.raises(ValueError, match="unsafe"):
        adapter.remove_lab("../SPR1", "expected", str(site), name)
    adapter.remove_lab("SPR1", "expected", inspected["file"], name)
    assert not site.exists()


def test_collision_preview_and_removal_keep_unrelated_legacy_lab(tmp_path):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True, capture_output=True)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()
    adapter.LABS = str(tmp_path)
    site = tmp_path / "West Campus.unl"
    legacy = tmp_path / "TST1.unl"
    site.write_text('<lab id="lab-u"><node id="1" name="Test-EC01" uuid="node-u"/></lab>')
    legacy.write_text('<lab id="other"/>')

    class FileEve(Eve):
        def __init__(self, log):
            super().__init__(log)
            self.proc_rows = [
                {"pid": 101, "ppid": 1, "cwd": "/", "name": "python3",
                 "argv": ["qemu_wrapper", "-t", "Test-EC01"]},
                {"pid": 103, "ppid": 101, "cwd": "/opt/unetlab/tmp/2/lab-u/1",
                 "name": "qemu-system-x86_64", "argv": ["qemu-system-x86_64"]},
                {"pid": 102, "ppid": 1, "cwd": "/", "name": "python3",
                 "argv": ["qemu_wrapper", "-t", "TST1-ec01"]},
            ]
            self.stem_calls = []

        def inspect(self, code, site_name=None, expected_lab_uuid=None):
            return adapter.inspect(code, site_name, expected_lab_uuid)

        def remove_lab(self, code, lab_uuid, lab_file, site_name=None):
            return adapter.remove_lab(code, lab_uuid, lab_file, site_name)

        def process_survivors(self, stem, lab_uuid, name_stem="", node_names=(),
                              previously_owned=()):
            self.stem_calls.append((stem, name_stem))
            return _eve_process_survivors(
                self.proc_rows, stem, f"/opt/unetlab/tmp/2/{lab_uuid}", 999,
                (name_stem,), node_names, previously_owned)

        def stop_node_process(self, pid, evidence=None):
            self.proc_rows = [row for row in self.proc_rows if row["pid"] != pid]

    eve = FileEve([])
    service, _, _, mist, *_ = make(tmp_path, name="West Campus", evidence=ownership(),
                                    eve=eve)
    mist.site_rows[0]["name"] = "West Campus"
    preview = service.preview("TST1")
    assert preview["refusals"] == []
    assert preview["planes"]["eve"]["lab_file"] == str(site)
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    assert service.view(job["job_id"])["status"] == "done"
    assert not site.exists()
    assert legacy.exists()
    assert eve.stem_calls and set(eve.stem_calls) == {("", "West Campus")}
    assert [row["pid"] for row in eve.proc_rows] == [102]


def test_missing_owned_site_lab_cleans_recorded_runtime_not_foreign_legacy(
        tmp_path):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True,
                                    capture_output=True)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()
    adapter.LABS = str(tmp_path / "labs")
    Path(adapter.LABS).mkdir()
    foreign = Path(adapter.LABS) / "TST1.unl"
    foreign_bytes = b'<lab id="foreign"><node id="99"/></lab>\n'
    foreign.write_bytes(foreign_bytes)

    class RuntimeEve(Eve):
        def __init__(self, log):
            super().__init__(log)
            self.proc_rows = [
                {"pid": 101, "ppid": 1,
                 "cwd": "/opt/unetlab/tmp/2/lab-u/1",
                 "name": "qemu_wrapper",
                 "argv": ["qemu_wrapper", "-t", "West Campus-ec01"]},
                {"pid": 102, "ppid": 1,
                 "cwd": "/opt/unetlab/tmp/2/foreign/1",
                 "name": "qemu_wrapper",
                 "argv": ["qemu_wrapper", "-t", "TST1-ec01"]},
                {"pid": 103, "ppid": 101,
                 "cwd": "/opt/unetlab/tmp/2/lab-u/1",
                 "name": "qemu-system-x86_64",
                 "argv": ["qemu-system-x86_64"]},
            ]
            self.mount_rows = ["/opt/unetlab/tmp/2/lab-u/1"]
            self.remove_lab_calls = []

        def inspect(self, code, site_name=None, expected_lab_uuid=None):
            self.log.append("eve.read")
            return adapter.inspect(code, site_name, expected_lab_uuid)

        def process_survivors(self, stem, lab_uuid, name_stem="", node_names=(),
                              previously_owned=()):
            self.log.append("eve.read-processes")
            return _eve_process_survivors(
                self.proc_rows, stem,
                f"/opt/unetlab/tmp/2/{lab_uuid}" if lab_uuid else "",
                999, (name_stem,) if name_stem else (), node_names, previously_owned)

        def stop_node_process(self, pid, evidence=None):
            self.log.append(f"eve.stop:{pid}")
            self.proc_rows = [row for row in self.proc_rows
                              if row["pid"] != pid]

        def remove_lab(self, code, lab_uuid, lab_file, site_name=None):
            self.remove_lab_calls.append(lab_file)
            return adapter.remove_lab(code, lab_uuid, lab_file, site_name)

    eve = RuntimeEve([])
    service, _, _, mist, *_ = make(
        tmp_path, name="West Campus", evidence=ownership(), eve=eve)
    mist.site_rows[0]["name"] = "West Campus"
    preview = service.preview("TST1")
    assert preview["refusals"] == []
    assert preview["planes"]["eve"]["present"] is False
    assert preview["planes"]["eve"]["lab_file"] is None

    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])

    assert service.view(job["job_id"])["status"] == "done"
    assert [row["pid"] for row in eve.proc_rows] == [102]
    assert "eve.stop:101" in eve.log
    assert "eve.stop:103" in eve.log
    assert "eve.stop:102" not in eve.log
    assert eve.runtime is False
    assert eve.mount_rows == []
    assert eve.remove_lab_calls == []
    assert foreign.read_bytes() == foreign_bytes


@pytest.mark.parametrize("runtime", [False, True])
def test_foreign_site_file_and_wrapper_are_never_removed(tmp_path, runtime):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True, capture_output=True)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()
    adapter.LABS = str(tmp_path / "labs")
    Path(adapter.LABS).mkdir()
    foreign = Path(adapter.LABS) / "West Campus.unl"
    original = b'<lab id="foreign"/>'
    foreign.write_bytes(original)

    class RuntimeEve(Eve):
        inspect = lambda self, *args: adapter.inspect(*args)
        inspect_with_foreign = lambda self, *args: adapter.inspect_with_foreign(*args)

        def __init__(self):
            super().__init__([])
            self.runtime = runtime
            self.rows = [{"pid": 102, "ppid": 1, "cwd": "/opt/unetlab/tmp/2/foreign/1",
                          "name": "foreign", "argv": ["qemu_wrapper", "-t", "West Campus-ec01"]}]
            if runtime:
                self.rows.append({"pid": 101, "ppid": 1, "cwd": "/opt/unetlab/tmp/2/lab-u/1",
                                  "name": "owned", "argv": ["qemu-system-x86_64"]})
            self.stopped = []
            self.removed = []

        def process_survivors(self, stem, lab_uuid, name_stem="", node_names=(),
                              previously_owned=()):
            return _eve_process_survivors(self.rows, stem,
                                          f"/opt/unetlab/tmp/2/{lab_uuid}", 999,
                                          (name_stem,), node_names, previously_owned)

        def stop_node_process(self, pid, evidence=None):
            self.stopped.append(pid)
            self.rows = [row for row in self.rows if row["pid"] != pid]

        def remove_lab(self, *args):
            self.removed.append(args)
            raise AssertionError("foreign file must not be removed")

    eve = RuntimeEve()
    service, _, _, mist, *_ = make(tmp_path, name="West Campus", evidence=ownership(), eve=eve)
    mist.site_rows[0]["name"] = "West Campus"
    preview = service.preview("TST1")
    assert preview["refusals"] == []
    assert preview["planes"]["eve"]["lab_file"] is None
    assert preview["planes"]["eve"]["foreign_lab_files"] == [str(foreign)]
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    result = service.view(job["job_id"])
    assert result["status"] == "done"
    assert result["planes"]["eve"]["verification_readback"]["foreign_lab_files"] == [str(foreign)]
    assert eve.stopped == ([101] if runtime else [])
    assert [row["pid"] for row in eve.rows] == [102]
    assert eve.removed == []
    assert foreign.read_bytes() == original


@pytest.mark.parametrize("failure", ["changed", "disappeared", "unreadable"])
def test_presignal_recheck_refuses_unconfirmed_process(tmp_path, failure):
    class ChangingEve(Eve):
        def __init__(self):
            super().__init__([], survivors=[{"pid": 101, "name": "owned"}])
            self.reads = 0

        def process_survivors(self, stem, lab_uuid, name_stem="", node_names=(),
                              previously_owned=()):
            self.reads += 1
            if self.reads == 2:
                if failure == "unreadable":
                    raise RuntimeError("proc unreadable")
                return []
            return list(self.survivors)

    eve = ChangingEve()
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log
    job = run_confirmed(service)
    state = job["planes"]["eve"]
    assert state["state"] == "failed"
    assert "eve.stop:101" not in log
    assert state["verification_readback"]["ownership_unconfirmed"][0]["pid"] == 101
    assert state["verification_readback"]["processes"] == [{"pid": 101, "name": "owned"}]


def test_remove_lab_waits_for_shared_lock_and_rechecks_uuid(tmp_path):
    import fcntl
    from concurrent.futures import ThreadPoolExecutor, TimeoutError

    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True, capture_output=True)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client, adapter.LABS = LocalClient(), str(tmp_path)
    path = tmp_path / "TST1.unl"
    path.write_text('<lab id="owned"/>')
    with ThreadPoolExecutor(max_workers=1) as pool:
        with (tmp_path / ".site-builder-upload.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            pending = pool.submit(adapter.remove_lab, "TST1", "owned", str(path))
            with pytest.raises(TimeoutError):
                pending.result(timeout=0.2)
            path.write_text('<lab id="foreign"/>')
            fcntl.flock(lock, fcntl.LOCK_UN)
        with pytest.raises(RuntimeError, match="UUID changed"):
            pending.result(timeout=5)
    assert path.read_text() == '<lab id="foreign"/>'
    path.write_text('<lab id="owned"/>')
    adapter.remove_lab("TST1", "owned", str(path))
    assert not path.exists()


def test_eve_uuid_changed_after_preview_refuses_teardown(tmp_path):
    service, log, eve, *_ = make(tmp_path, evidence=ownership())
    assert service.preview("TST1")["refusals"] == []
    job = service.start("TST1", "TST1", actor="tester", background=False)
    eve.lab["lab_uuid"] = "changed"
    service.run(job["job_id"])
    result = service.view(job["job_id"])
    assert result["planes"]["eve"]["state"] == "failed"
    assert "UUID changed" in result["planes"]["eve"]["error"]
    assert "eve.remove" not in log


def discovery(row_id="disc-1", serial="SERIAL-1", tag="TST1-EC01"):
    return {"id": row_id, "applianceInfo": {"serial": serial, "site": tag},
            "hostName": "silverpeak-deadbeef", "nePk": "22.NE"}


def test_resurrecting_discovered_row_is_denied_not_deleted(tmp_path):
    """The portal re-pushes a deleted registration with a NEW id, same serial.

    Live 2026-12-14 (ACC1/CYC7): ``DELETE /appliance/discovered/delete`` answers
    200 and the row reappears minutes later with a new row id and the same
    serial, so a delete loop can never converge.  The code must deny (the
    persistent wall) and must never chase the resurrection with more deletes.
    """

    class ResurrectingOrch(Orch):
        def __init__(self):
            super().__init__([])
            self.reappearances = 0

        def delete_appliance(self, portal):
            self.reappearances += 1
            self.discovered_rows.append(discovery(f"resurrected-{self.reappearances}"))
            return super().delete_appliance(portal)

    orch = ResurrectingOrch()
    orch.discovered_rows = [discovery()]
    service, log, *_ = make(tmp_path, evidence=ownership(), orch=orch)
    orch.log = log
    job = run_confirmed(service)
    assert job["status"] == "done"
    assert "orch.deny:disc-1" in log
    assert "orch.deny:resurrected-1" in log
    # One delete for the recorded managed appliance; the resurrection is
    # walled by a deny, never chased with another delete.
    assert log.count("orch.delete-appliance") == 1
    assert job["planes"]["orchestrator"]["verification_readback"]["discovered"] == []


def test_deny_happens_before_managed_appliance_delete_and_is_verified(tmp_path):
    orch = Orch([])
    orch.discovered_rows = [discovery()]
    service, log, *_ = make(tmp_path, evidence=ownership(), orch=orch)
    orch.log = log
    assert run_confirmed(service)["status"] == "done"
    deny = log.index("orch.deny:disc-1")
    assert deny < log.index("orch.read-discovered", deny) < log.index("orch.read-denied", deny)
    assert log.index("orch.read-denied", deny) < log.index("orch.delete-appliance")


def test_already_denied_row_is_left_alone(tmp_path):
    orch = Orch([])
    orch.denied_rows = [discovery()]
    service, log, *_ = make(tmp_path, evidence=ownership(), orch=orch)
    orch.log = log
    assert run_confirmed(service)["status"] == "done"
    assert not any(entry.startswith("orch.deny:") for entry in log)


def test_discovered_row_without_id_refuses_in_preview(tmp_path):
    orch = Orch([])
    orch.discovered_rows = [discovery(row_id="")]
    service, *_ = make(tmp_path, evidence=ownership(), orch=orch)
    reasons = [row["reason"] for row in service.preview("TST1")["refusals"]]
    assert "unproven ownership: discovered appliance 'SERIAL-1' carries no row id — the deny wall needs it" in reasons


def test_lowercase_eve_node_survivor_is_matched_by_name_stem():
    rows = [
        {"pid": 7, "ppid": 1, "cwd": "", "name": "qemu_wrapper",
         "argv": ["/opt/unetlab/bin/qemu_wrapper", "-t", "tst1-ecv01"]},
        {"pid": 8, "ppid": 1, "cwd": "", "name": "qemu_wrapper",
         "argv": ["/opt/unetlab/bin/qemu_wrapper", "-t", "tst10-ecv01"]},
        {"pid": 9, "ppid": 7, "cwd": "", "name": "qemu-system-x86_64",
         "argv": ["qemu-system-x86_64"]},
    ]
    assert _eve_process_survivors(rows, "TST1", "", 999,
                                  ("Test-Taylor",)) == [
        {"pid": 7, "name": "tst1-ecv01", "starttime": None,
         "kind": "wrapper", "target": "tst1-ecv01", "runtime_root": "", "cwd": ""},
        {"pid": 9, "name": "qemu-system-x86_64", "starttime": None,
         "kind": "qemu", "target": "", "runtime_root": "", "cwd": ""},
    ]


def test_report_contains_ordered_teardown_steps(tmp_path):
    service, *_ = make(tmp_path, evidence=ownership())
    job = run_confirmed(service)
    steps = job["teardown_steps"]
    assert [int(step["order"]) for step in steps] == sorted(int(step["order"]) for step in steps)
    by_id = {step["id"]: step for step in steps}
    assert int(by_id["eve-processes"]["order"]) < int(by_id["eve-runtime"]["order"])
    assert int(by_id["orch-deny"]["order"]) < int(by_id["orch-appliances"]["order"])
    # Every step reports an outcome; a step that ran is "done", a step whose
    # target was proven absent says so instead of claiming work.
    assert all(step["outcome"].startswith(("done", "skipped"))
               for step in steps)
    assert by_id["eve-processes"]["outcome"] == "done"
    assert by_id["orch-deny"]["outcome"] == "done"


def test_absent_plane_steps_are_reported_as_skipped(tmp_path):
    """A proven-absent plane must not claim its teardown steps ran."""
    service, log, _, _, _, _ = _partial_service(tmp_path)
    job = run_confirmed(service)
    outcomes = {step["id"]: step["outcome"] for step in job["teardown_steps"]}
    for step_id in ("mist-unassign", "mist-inventory", "mist-site",
                    "mist-templates", "orch-appliances", "orch-group"):
        assert outcomes[step_id] == "skipped: absent (verified live)", step_id
    assert outcomes["eve-processes"] == "done"      # EVE evidence exists


def test_quiet_window_needs_a_full_window_without_new_rows(tmp_path):
    class LateOrch(Orch):
        def __init__(self):
            super().__init__([])
            self.discovery_reads = 0
        def discovered(self):
            self.discovery_reads += 1
            if self.discovery_reads == 3:
                self.discovered_rows = [discovery("late-1")]
            return super().discovered()

    orch = LateOrch()
    service, log, *_ = make(tmp_path, evidence=ownership(), orch=orch,
                            quiet=2, quiet_interval=1, quiet_budget=10)
    orch.log = log
    job = run_confirmed(service)
    assert job["status"] == "done"
    assert "orch.deny:late-1" in log
    assert job["planes"]["orchestrator"]["late_denials"][0]["id"] == "late-1"


def test_quiet_window_budget_failure_names_recurring_row(tmp_path):
    class RecurringOrch(Orch):
        def __init__(self):
            super().__init__([])
            self.discovery_reads = 0
        def discovered(self):
            self.discovery_reads += 1
            if self.discovery_reads >= 3 and not self.discovered_rows:
                self.discovered_rows = [discovery(f"repeat-{self.discovery_reads}")]
            return super().discovered()

    orch = RecurringOrch()
    service, _, *_ = make(tmp_path, evidence=ownership(), orch=orch,
                           quiet=5, quiet_interval=1, quiet_budget=2)
    job = run_confirmed(service)
    assert job["status"] == "failed"
    assert "quiet window budget expired" in job["planes"]["orchestrator"]["error"]
    assert "repeat-" in job["planes"]["orchestrator"]["error"]


def test_protected_name_and_group_both_report_matching_rules(tmp_path):
    service, log, *_ = make(tmp_path, name="Yoder-Taylor",
                             evidence=ownership("5.Network"))
    service.adapters.orchestrator.apps[0]["groupId"] = "5.Network"
    service.adapters.orchestrator.group_rows[0]["id"] = "5.Network"
    preview = service.preview("TST1")
    reasons = [r["reason"] for r in preview["refusals"]]
    assert "protected site-name rule matched: Yoder-Taylor" in reasons
    assert "protected orchestrator-group rule matched: 5.Network" in reasons
    with pytest.raises(PermissionError, match="protected"):
        service.start("TST1", "TST1", actor="tester", background=False)
    assert not any(x in log for x in ("eve.remove", "mist.unassign", "orch.delete-appliance", "app.delete"))


@pytest.mark.parametrize("evidence", [None, {**ownership(), "mist": {"site_id": "wrong", "macs": ["aabbccddee01"]}}])
def test_unproven_missing_or_mismatched_ownership_refuses_all_writes(tmp_path, evidence):
    service, log, *_ = make(tmp_path, evidence=evidence)
    preview = service.preview("TST1")
    assert any("unproven ownership" in r["reason"] for r in preview["refusals"])
    with pytest.raises(PermissionError):
        service.start("TST1", "TST1", actor="tester", background=False)
    assert not any("delete" in x or x in ("eve.kill", "mist.unassign") for x in log)


def test_failed_postcondition_stops_before_next_plane(tmp_path):
    log = []
    sticky = Eve(log, sticky=True)
    service, shared, *_ = make(tmp_path, evidence=ownership(), eve=sticky)
    sticky.log = shared
    job = run_confirmed(service)
    assert job["planes"]["eve"]["state"] == "failed"
    assert job["planes"]["mist"]["state"] == "pending"
    assert "mist.unassign" not in shared


def test_idempotent_second_run_has_zero_destructive_calls(tmp_path):
    service, log, *_ = make(tmp_path, evidence=ownership())
    assert run_confirmed(service)["status"] == "done"
    destructive = {"eve.unmount", "eve.remove", "eve.remove-runtime", "mist.unassign",
                   "mist.delete-inventory", "mist.delete-template",
                   "mist.delete-site", "orch.delete-appliance", "orch.delete-group", "app.delete"}
    cut = len(log)
    assert run_confirmed(service)["status"] == "done"
    assert not destructive.intersection(log[cut:])


def test_resume_after_crash_reverifies_done_and_does_not_redelete(tmp_path):
    log = []
    crashing = Eve(log, crash=True)
    service, shared, *_ = make(tmp_path, evidence=ownership(), eve=crashing)
    crashing.log = shared
    first = run_confirmed(service)
    assert first["planes"]["eve"]["state"] == "failed"
    assert shared.count("eve.remove") == 1
    service.preview("TST1")
    resumed = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(resumed["job_id"])
    final = service.view(resumed["job_id"])
    assert final["status"] == "done"
    assert final.get("resumed_at")
    assert shared.count("eve.remove") == 1
    # A resumed plane that now succeeds must clear the previous attempt's
    # failure from the teardown report: no step left "failed: …" and no
    # stale plane error beside state "done".
    assert [s for s in final["teardown_steps"]
            if str(s.get("outcome") or "").startswith("failed:")] == []
    assert "error" not in final["planes"]["eve"]
    assert final["planes"]["eve"]["state"] == "done"


def test_same_job_resume_is_persisted_running_before_provider_work(tmp_path, monkeypatch):
    service, log, eve, mist, *_ = make(tmp_path, evidence=ownership())
    original_unassign = mist.unassign

    def fail_unassign(*args):
        raise RuntimeError("inventory temporarily unavailable")

    monkeypatch.setattr(mist, "unassign", fail_unassign)
    failed = run_confirmed(service)
    assert failed["status"] == "failed"
    assert failed["planes"]["eve"]["state"] == "done"
    checkpoints = failed["planes"]
    audit = Path(failed["audit_path"]).read_bytes()
    monkeypatch.setattr(mist, "unassign", original_unassign)
    service.preview("TST1")
    resumed = service.start("TST1", "TST1", actor="resume-tester", background=False)
    assert resumed["job_id"] == failed["job_id"]
    assert resumed["status"] == "running"
    assert resumed["updated_at"] > failed["updated_at"]
    assert resumed["resumed_at"] > failed["updated_at"]
    assert resumed["planes"] == checkpoints
    assert resumed["retain_definition"] is True
    assert resumed["events"][:len(failed["events"])] == failed["events"]
    assert Path(resumed["audit_path"]).read_bytes().startswith(audit)
    monkeypatch.setattr(main, "_decommission_service", lambda: service)
    client = TestClient(main.app)
    original_inspect = eve.inspect
    observed = []

    def inspect_running(*args):
        persisted = json.loads((Path(resumed["job_dir"]) / "teardown.json").read_text())
        assert persisted["status"] == "running"
        assert persisted["updated_at"] >= resumed["updated_at"]
        assert persisted["current_stage"].startswith("eve:")
        assert client.get(f"/api/decommission/{resumed['job_id']}").json()["status"] == "running"
        current = client.get("/api/sites/TST1/decommission").json()["job"]
        assert current["active"] is True
        assert current["job_id"] == failed["job_id"]
        observed.append(True)
        return original_inspect(*args)

    monkeypatch.setattr(eve, "inspect", inspect_running)
    service.run(resumed["job_id"])
    assert observed
    assert service.view(resumed["job_id"])["status"] == "done"
    assert log.count("eve.remove") == 1
    assert (tmp_path / "sites/TST1.json").exists()


def test_resume_reverification_failure_is_terminal_and_recoverable(tmp_path, monkeypatch):
    from app import storage

    service, _, eve, mist, *_ = make(tmp_path, evidence=ownership())
    original_unassign = mist.unassign
    def unavailable(*args):
        raise RuntimeError("Mist unavailable")

    monkeypatch.setattr(mist, "unassign", unavailable)
    first = run_confirmed(service)
    assert first["planes"]["eve"]["state"] == "done"
    monkeypatch.setattr(mist, "unassign", original_unassign)
    service.preview("TST1")
    resumed = service.start("TST1", "TST1", actor="tester", background=False)
    original_inspect = eve.inspect

    def unreadable(*args):
        raise RuntimeError("EVE readback unavailable")

    monkeypatch.setattr(eve, "inspect", unreadable)
    service.run(resumed["job_id"])
    failed = service.view(first["job_id"])
    assert failed["status"] == "failed"
    assert failed["current_stage"] == "eve: failed"
    assert "readback unavailable" in failed["planes"]["eve"]["error"]
    with storage.guard(tmp_path, "TST1", lifecycle=True):
        pass
    with pytest.raises(storage.SiteConflict, match="decommission active"):
        with storage.guard(tmp_path, "TST1"):
            pytest.fail("failed teardown lost its reservation")
    monkeypatch.setattr(eve, "inspect", original_inspect)
    final = run_confirmed(service)
    assert final["job_id"] == first["job_id"]
    assert final["status"] == "done"


def test_active_job_conflict_and_reload_do_not_execute_twice(tmp_path, monkeypatch):
    service, log, eve, *_ = make(tmp_path, evidence=ownership())
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr(main, "_decommission_service", lambda: service)
    client = TestClient(main.app)
    assert client.get("/api/sites/TST1/decommission/preview").status_code == 200
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    original_inspect = eve.inspect
    original_worker = service._run_reserved

    def blocked_inspect(*args):
        entered.set()
        assert release.wait(10), "test did not release provider"
        return original_inspect(*args)

    def worker(*args):
        try:
            original_worker(*args)
        finally:
            finished.set()

    monkeypatch.setattr(eve, "inspect", blocked_inspect)
    monkeypatch.setattr(service, "_run_reserved", worker)
    try:
        started = client.post("/api/sites/TST1/decommission", json={"confirm_code": "TST1"})
        assert started.status_code == 202
        job_id = started.json()["job_id"]
        assert entered.wait(5)
        for _ in range(2):
            conflict = client.post("/api/sites/TST1/decommission", json={"confirm_code": "TST1"})
            assert conflict.status_code == 409
            assert "already running" in conflict.json()["detail"]
            reloaded = TestClient(main.app)
            job = reloaded.get("/api/sites/TST1/decommission").json()["job"]
            assert job["job_id"] == job_id
            assert job["active"] is True
            assert job["status"] == "running"
            row = reloaded.get("/api/sites").json()["sites"][0]["decommission_job"]
            assert row == {key: job[key] for key in
                           ("job_id", "status", "active", "current_stage", "updated_at")}
            assert "eve:" in row["current_stage"]
        assert len(service.list()) == 1
    finally:
        release.set()
        assert finished.wait(10)
    final = client.get(f"/api/decommission/{job_id}").json()
    assert final["status"] == "done"
    assert log.count("eve.remove") == 1
    assert log.count("orch.delete-appliance") == 1
    assert (tmp_path / "sites/TST1.json").exists()


@pytest.mark.parametrize("status", [None, "done", "failed"])
def test_passive_site_job_read_does_not_reject_same_site_start(
        tmp_path, monkeypatch, status):
    from app import storage

    service, log, *_ = make(tmp_path, evidence=ownership())
    service.preview("TST1")
    if status is not None:
        old = service.start("TST1", "TST1", actor="tester", background=False)
        old["status"] = status
        service._save(old)
    latest = service._latest_job
    guard = storage.guard
    reading = False
    attempts = []
    started = []

    def tracked_guard(*args, **kwargs):
        attempts.append(kwargs)
        return guard(*args, **kwargs)

    def interleaved_latest(code):
        nonlocal reading
        job = latest(code)
        if not reading:
            reading = True
            # Pause the passive read after its snapshot, then admit a real start.
            started.append(service.start(code, code, actor="tester", background=False))
        return job

    monkeypatch.setattr(storage, "guard", tracked_guard)
    monkeypatch.setattr(service, "_latest_job", interleaved_latest)
    before = list(log)
    result = service.site_job("TST1")
    assert len(started) == 1
    assert started[0]["status"] == "running"
    assert service.view(started[0]["job_id"])["status"] == "running"
    assert attempts == [{"lifecycle": True}, {"teardown": True}]
    assert log == before
    if status is None:
        assert result is None
    else:
        assert result["status"] == status
        assert result["active"] is False


@pytest.mark.parametrize("busy", [False, True])
@pytest.mark.parametrize("rechecked_status", [None, "done", "failed", "running"])
def test_site_job_rechecks_running_state_before_reconciliation(
        tmp_path, monkeypatch, busy, rechecked_status):
    from app import storage

    service, log, *_ = make(tmp_path, evidence=ownership())
    service.preview("TST1")
    job = service.start("TST1", "TST1", actor="tester", background=False)
    path = Path(job["job_dir"]) / "teardown.json"
    audit = Path(job["audit_path"]).read_bytes()
    latest = service._latest_job
    guard = storage.guard
    held, reads, attempts = [], [], []
    expected = []

    @contextmanager
    def tracked_guard(*args, lifecycle=False, teardown=False):
        name = "lifecycle" if lifecycle else "teardown"
        attempts.append(name)
        with guard(*args, lifecycle=lifecycle, teardown=teardown):
            held.append(name)
            try:
                yield
            finally:
                held.pop()

    def changed_latest(code):
        current = latest(code)
        reads.append(list(held))
        if len(reads) == 1:
            # Another request finishes/removes the job before guard acquisition.
            if rechecked_status is None:
                path.unlink()
            else:
                changed = {**current, "status": rechecked_status}
                service._save(changed)
            expected.append(path.read_bytes() if path.exists() else None)
        return current

    before = list(log)
    with guard(tmp_path, "TST1", lifecycle=True) if busy else nullcontext():
        monkeypatch.setattr(storage, "guard", tracked_guard)
        monkeypatch.setattr(service, "_latest_job", changed_latest)
        result = service.site_job("TST1")
    assert reads == [[], [] if busy else ["lifecycle", "teardown"]]
    assert attempts == (["lifecycle"] if busy else ["lifecycle", "teardown"])
    assert log == before
    if rechecked_status == "running" and not busy:
        assert result["status"] == "failed"
        assert result["current_stage"] == "interrupted"
        assert result["active"] is False
        assert result["events"][-1]["event"] == "interrupted"
        assert result["planes"] == job["planes"]
        assert service.view(job["job_id"])["status"] == "failed"
    else:
        assert (path.read_bytes() if path.exists() else None) == expected[0]
        assert Path(job["audit_path"]).read_bytes() == audit
        if rechecked_status is None:
            assert result is None
        else:
            assert result["status"] == rechecked_status
            assert result["active"] is (rechecked_status == "running")


def test_reserved_worker_keeps_lifecycle_lease_before_execution(tmp_path, monkeypatch):
    service, *_ = make(tmp_path, evidence=ownership())
    service.preview("TST1")
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    original_worker = service._run_reserved

    def delayed_worker(*args):
        entered.set()
        try:
            assert release.wait(10)
            original_worker(*args)
        finally:
            finished.set()

    monkeypatch.setattr(service, "_run_reserved", delayed_worker)
    try:
        job = service.start("TST1", "TST1", actor="tester")
        assert entered.wait(5)
        assert service.site_job("TST1")["active"] is True
        with pytest.raises(PermissionError, match="already running"):
            service.start("TST1", "TST1", actor="duplicate")
        assert len(service.list()) == 1
    finally:
        release.set()
        assert finished.wait(10)
    assert service.view(job["job_id"])["status"] == "done"


def test_abandoned_running_job_is_failed_not_polled_forever(tmp_path, monkeypatch):
    service, *_ = make(tmp_path, evidence=ownership())
    service.preview("TST1")
    abandoned = service.start("TST1", "TST1", actor="tester", background=False)
    restarted = DecommissionService(tmp_path, service.adapters,
                                   discovery_quiet_seconds=0)
    monkeypatch.setattr(main, "_decommission_service", lambda: restarted)
    client = TestClient(main.app)
    failed = client.get(f"/api/decommission/{abandoned['job_id']}").json()
    assert failed["status"] == "failed"
    assert failed["current_stage"] == "interrupted"
    assert failed["events"][-1]["event"] == "interrupted"
    assert failed["planes"] == abandoned["planes"]
    assert restarted.site_job("TST1")["active"] is False
    assert run_confirmed(restarted)["job_id"] == abandoned["job_id"]
    assert restarted.view(abandoned["job_id"])["status"] == "done"


def test_busy_build_does_not_turn_old_failed_teardown_into_active_job(tmp_path, monkeypatch):
    from app import storage

    service, *_ = make(tmp_path, evidence=ownership())
    service.preview("TST1")
    old = service.start("TST1", "TST1", actor="tester", background=False)
    old["status"] = "failed"
    service._save(old)
    monkeypatch.setattr(main, "_decommission_service", lambda: service)
    with storage.guard(tmp_path, "TST1", lifecycle=True):
        job = TestClient(main.app).get("/api/sites/TST1/decommission").json()["job"]
        assert job["active"] is False
        assert job["status"] == "failed"


def test_decommission_ui_reconnect_reload_conflict_and_terminal_states():
    if shutil.which("node") is None:
        pytest.skip("node not available for the JS logic test")
    html = (Path(__file__).resolve().parents[1] / "app/static/index.html").read_text()
    script = html.split("<script>", 1)[1].split("</script>", 1)[0]
    syntax = subprocess.run(["node", "--check"], input=script, text=True,
                            capture_output=True, timeout=60)
    assert syntax.returncode == 0, syntax.stderr
    esc = html[html.index("function esc(v){"):html.index("function opts(")]
    post = html[html.index("async function postJSON("):html.index("function downloadBlob(")]
    decom = html[html.index("let decommissionTimer = null;"):
                  html.index("/* ----------------------------------------------------------- saved-sites UI */")]
    action = html[html.index("function decommissionAction("):html.index("async function refreshSaved(")]
    harness = """
const assert = require("node:assert/strict");
let panel = "", refreshes = 0, nextTimer = 0, posts = 0, previews = 0;
const timers = new Map(), calls = [];
const setTimeout = fn => { timers.set(++nextTimer, fn); return nextTimer; };
const clearTimeout = id => timers.delete(id);
const stopBuildPolling = () => {};
const showBody = (title, body) => { panel = body; };
const refreshSaved = () => { refreshes++; };
const window = {location:{hash:"", pathname:"/", search:""}, history:{
  replaceState(state, title, url) { window.location.hash = url.startsWith("#") ? url : ""; }
}};
const elements = {
  decomCode: {value:"TST1", disabled:false, addEventListener(){}},
  decomConfirm: {disabled:false, addEventListener(){}},
  decomMessage: {textContent:"", className:""}
};
const document = {getElementById: id => elements[id]};
const running = {code:"TST1", job_id:"TST1-existing", active:true, status:"running",
  current_stage:"orchestrator: poll-discovered-quiet <unsafe>",
  updated_at:"2026-12-21T13:34:37Z", planes:{}, preview:{planes:{}}, retain_definition:true};
let lookup = running, read = running, postMode = "conflict", readMode = "ok", lookupLost = false;
const reply = (data, status=200) => ({ok:status<400, status, json:async () => data});
const fetch = async (url, opts={}) => {
  calls.push(url);
  if (opts.method === "POST") {
    posts++;
    lookup = running;
    if (postMode === "lost") throw Error("Connection lost");
    if (postMode === "build") {
      lookup = {...running, status:"failed", active:false};
      return reply({detail:"a build or decommission is already running"}, 409);
    }
    return reply({detail:"a build or decommission is already running"}, 409);
  }
  if (url === "/api/sites/TST1/decommission") {
    if (lookupLost) throw Error("Disconnected");
    return reply({job:lookup});
  }
  if (url === "/api/sites/TST1/decommission/preview") {
    previews++; return reply({planes:{}, refusals:[]});
  }
  if (url === "/api/decommission/TST1-existing") {
    if (readMode === "lost") throw Error("Disconnected");
    if (readMode === "503") return reply({detail:"Unavailable"}, 503);
    if (readMode === "404") return reply({detail:"Not found"}, 404);
    return reply(read);
  }
  throw Error("Unexpected request: " + url);
};
const settle = () => new Promise(resolve => setImmediate(resolve));
const tick = async () => {
  assert.equal(timers.size, 1);
  const [id, fn] = timers.entries().next().value;
  timers.delete(id); await fn(); await settle();
};
"""
    scenarios = """
(async () => {
  // Duplicate click discovers the actual job, without preview or POST.
  await openDecommission("TST1"); await settle();
  assert.equal(posts, 0); assert.equal(previews, 0); assert.equal(timers.size, 1);
  assert.match(panel, /TST1-existing/);
  assert.match(panel, /orchestrator: poll-discovered-quiet &lt;unsafe&gt;/);
  assert.match(panel, /Last activity: 2026-12-21T13:34:37Z/);
  assert.equal(window.location.hash, "#decommission=TST1");
  const row = decommissionAction({code:"TST1", decommission_job:running});
  assert.match(row, /View decommission status \\(running\\)/);
  assert.match(row, /TST1-existing/); assert.match(row, /Last activity/);
  assert(!row.includes('data-act="decommission"'));

  // Reload restores the watched site even if initially disconnected.
  lookupLost = true;
  await restoreDecommissionProgress(); await settle();
  assert.equal(timers.size, 1); assert.match(panel, /reconnecting/);
  lookupLost = false; await tick();
  assert.match(panel, /TST1-existing/);
  assert.equal(posts, 0); assert.equal(timers.size, 1);
  readMode = "lost"; await tick(); assert.equal(timers.size, 1);
  readMode = "503"; await tick(); assert.equal(timers.size, 1);
  readMode = "ok"; read = {...running, status:"done", active:false};
  await tick(); assert.equal(timers.size, 0); assert.equal(refreshes, 1);
  assert.match(panel, /<strong>done<\\/strong>/);
  assert.match(panel, /saved definition is retained/);
  assert.equal(window.location.hash, "");
  const readsBeforeIdleReload = calls.length;
  await restoreDecommissionProgress();
  assert.equal(calls.length, readsBeforeIdleReload);

  // Another request wins the lifecycle lease after this preview.
  lookup = null; read = running;
  await openDecommission("TST1"); assert.equal(previews, 1);
  await confirmDecommission("TST1", "TST1", elements.decomConfirm); await settle();
  assert.equal(posts, 1); assert.equal(timers.size, 1);
  assert.match(panel, /TST1-existing/);

  // A lost POST response also reconnects without reposting.
  stopDecommissionPolling(); postMode = "lost";
  await confirmDecommission("TST1", "TST1", elements.decomConfirm); await settle();
  assert.equal(posts, 2); assert.equal(timers.size, 1);

  // An old failed row and a busy build are NOT an active teardown.
  stopDecommissionPolling(); postMode = "build";
  lookup = {...running, status:"failed", active:false};
  await openDecommission("TST1"); assert.equal(previews, 2);
  await confirmDecommission("TST1", "TST1", elements.decomConfirm); await settle();
  assert.equal(posts, 3); assert.equal(timers.size, 0);
  assert.match(elements.decomMessage.textContent, /already running/);
  assert(!calls.some(url => url.includes("/api/build")));

  // Genuine failure and not-found stop; closed in-flight reads cannot repaint.
  read = {...running, status:"failed", active:false};
  await pollDecommission(running.job_id); assert.equal(timers.size, 0);
  assert.match(panel, /<strong>failed<\\/strong>/);
  assert.match(panel, /Re-preview and confirm/);
  readMode = "404"; await pollDecommission(running.job_id);
  assert.equal(timers.size, 0); assert.match(panel, /not found \\(404\\)/);
  readMode = "ok"; read = running;
  const before = panel;
  const pending = pollDecommission(running.job_id);
  stopDecommissionPolling(); await pending;
  assert.equal(panel, before); assert.equal(timers.size, 0);
})().catch(err => { console.error(err); process.exitCode = 1; });
"""
    result = subprocess.run(["node", "-e", harness + esc + post + decom + action + scenarios],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert 'act === "decommission-status"' in script
    assert "viewDecommissionStatus(code)" in script
    assert "restoreDecommissionProgress();" in script


def test_resume_refuses_changed_mist_authorization_without_mutating_job(tmp_path):
    evidence = ownership()
    evidence["mist"]["devices"] = [
        {"kind": "ec-v", "mac": "aabbccddee01", "name": "edge-1",
         "serial": "01"}]
    service, log, _, mist, *_ = make(tmp_path, evidence=evidence)
    first = service.preview("TST1", actor="tester")
    job = service.start("TST1", "TST1", actor="tester", background=False)
    path = Path(job["job_dir"]) / "teardown.json"
    stored = json.loads(path.read_text())
    stored["status"] = "failed"
    path.write_text(json.dumps(stored, indent=2, sort_keys=True) + "\n")

    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["decommission_ownership"]["mist"]["macs"].append("aabbccddee02")
    manifest["decommission_ownership"]["mist"]["devices"].append(
        {"kind": "ec-v", "mac": "aabbccddee02", "name": "edge-2",
         "serial": "02"})
    manifest_path.write_text(json.dumps(manifest))
    mist.inv[0].update({"name": "edge-1", "serial": "01"})
    mist.inv.append({"mac": "aabbccddee02", "site_id": "mist-site",
                     "name": "edge-2", "serial": "02"})
    fresh = service.preview("TST1", actor="tester")
    assert first["refusals"] == fresh["refusals"] == []
    before = path.read_bytes()
    cut = len(log)

    with pytest.raises(PermissionError, match="mist macs"):
        service.start("TST1", "TST1", actor="tester", background=False)

    assert path.read_bytes() == before
    assert not any(call in log[cut:] for call in
                   ("mist.unassign", "mist.delete-inventory", "mist.delete-site"))


def test_resume_refuses_removed_effective_mist_mac_without_mutating_job(tmp_path):
    evidence = ownership()
    evidence["mist"]["macs"] = ["aa:bb:cc:dd:ee:01", "aa-bb-cc-dd-ee-02"]
    evidence["mist"]["devices"] = []
    service, log, _, mist, *_ = make(tmp_path, evidence=evidence)
    mist.inv.append({"mac": "aa:bb:cc:dd:ee:02", "site_id": "mist-site"})
    service.preview("TST1", actor="tester")
    job = service.start("TST1", "TST1", actor="tester", background=False)
    path = Path(job["job_dir"]) / "teardown.json"
    stored = json.loads(path.read_text())
    stored["status"] = "failed"
    path.write_text(json.dumps(stored, indent=2, sort_keys=True) + "\n")
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["decommission_ownership"]["mist"]["macs"] = ["aabbccddee01"]
    manifest_path.write_text(json.dumps(manifest))
    mist.inv = mist.inv[:1]
    service.preview("TST1", actor="tester")
    before = path.read_bytes()
    cut = len(log)

    with pytest.raises(PermissionError, match="mist macs"):
        service.start("TST1", "TST1", actor="tester", background=False)

    assert path.read_bytes() == before
    assert not {"mist.unassign", "mist.delete-inventory", "mist.delete-site"}.intersection(
        log[cut:])


def test_resume_refuses_changed_mist_template_without_mutating_job(tmp_path):
    evidence = ownership()
    evidence["mist"]["templates"] = [{"id": "tpl-old", "name": "TST1-vEX-Baseline"}]
    service, log, *_ = make(tmp_path, evidence=evidence)
    service.preview("TST1", actor="tester")
    job = service.start("TST1", "TST1", actor="tester", background=False)
    path = Path(job["job_dir"]) / "teardown.json"
    stored = json.loads(path.read_text())
    stored["status"] = "failed"
    path.write_text(json.dumps(stored, indent=2, sort_keys=True) + "\n")
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["decommission_ownership"]["mist"]["templates"] = [
        {"id": "tpl-new", "name": "TST1-vEX-Baseline"}]
    manifest_path.write_text(json.dumps(manifest))
    service.preview("TST1", actor="tester")
    before = path.read_bytes()
    cut = len(log)

    with pytest.raises(PermissionError, match="mist templates"):
        service.start("TST1", "TST1", actor="tester", background=False)

    assert path.read_bytes() == before
    assert not {"mist.unassign", "mist.delete-inventory", "mist.delete-site"}.intersection(
        log[cut:])


def test_preview_read_only_and_expiry_blocks_execution(tmp_path):
    now = [100.0]
    service, log, *_ = make(tmp_path, evidence=ownership(), clock=lambda: now[0])
    service.preview("TST1")
    assert not any(x.startswith("eve.stop:") or x in ("eve.remove", "mist.unassign",
                                      "mist.delete-site", "orch.delete-appliance",
                                      "orch.delete-group", "app.delete") for x in log)
    now[0] += 601
    with pytest.raises(PermissionError, match="10 minutes"):
        service.start("TST1", "TST1", actor="tester", background=False)


def test_orchestrator_adapter_uses_exact_appliance_and_group_paths():
    http = RecordingHttp()
    adapter = HttpOrchAdapter(http)

    adapter.appliances()
    adapter.delete_appliance("portal-1")
    adapter.groups()
    adapter.delete_group("22.Network")

    assert http.calls == [
        ("GET", "/appliance"),
        ("DELETE", "/appliance/discovered/delete?portalObjectId=portal-1"),
        ("GET", "/gms/group"),
        ("DELETE", "/gms/group?id=22.Network"),
    ]


def test_mist_inventory_operations_send_object_with_macs():
    http = MistOperationHttp({
        "op": "unassign", "success": ["aabb", "ccdd"],
        "error": [], "reason": [],
    })
    adapter = HttpMistAdapter(http, "org-1")

    adapter.unassign("site-1", ["aabb", "ccdd"])
    http.response["op"] = "delete"
    adapter.delete_inventory(["aabb", "ccdd"])

    assert [call["json"] for call in http.calls] == [
        {"op": "unassign", "macs": ["aabb", "ccdd"]},
        {"op": "delete", "macs": ["aabb", "ccdd"]},
    ]


def test_mist_inventory_all_empty_envelope_is_failure():
    envelope = {key: [] for key in (
        "added", "error", "duplicated", "inventory_added",
        "inventory_duplicated", "reason")}
    adapter = HttpMistAdapter(MistOperationHttp(envelope), "org-1")

    with pytest.raises(MistInventoryOperationError) as raised:
        adapter.unassign("site-1", ["aabb"])

    assert raised.value.envelope == envelope


@pytest.mark.parametrize("envelope", [
    {"op": "unassign", "success": ["aabb"], "error": ["ccdd"], "reason": []},
    {"op": "unassign", "success": ["aabb"], "error": [], "reason": []},
])
def test_mist_inventory_response_requires_every_mac_and_no_errors(envelope):
    adapter = HttpMistAdapter(MistOperationHttp(envelope), "org-1")

    with pytest.raises(MistInventoryOperationError) as raised:
        adapter.unassign("site-1", ["aabb", "ccdd"])

    assert raised.value.envelope == envelope


def test_mist_inventory_success_envelope_is_accepted():
    envelope = {"op": "unassign", "success": ["aabb"],
                "error": [], "reason": []}
    adapter = HttpMistAdapter(MistOperationHttp(envelope), "org-1")

    assert adapter.unassign("site-1", ["aabb"]) == envelope


def test_orchestrator_delete_route_404_raises():
    error = NotFound(404, "DELETE", "https://orch/gms/rest/bad-route", "HTTP 404 Not Found")
    adapter = HttpOrchAdapter(RecordingHttp(error=error))

    with pytest.raises(NotFound) as raised:
        adapter.delete_appliance("portal-1")

    assert raised.value.url == "https://orch/gms/rest/bad-route"


def test_orchestrator_delete_explicit_application_not_found_is_satisfied():
    error = HttpError(400, "DELETE", "https://orch/gms/rest/appliance/discovered/delete",
                      "Discovered Appliance not found in the database.")
    adapter = HttpOrchAdapter(RecordingHttp(error=error))

    assert adapter.delete_appliance("portal-1") == {
        "status": 400, "satisfied": "already absent",
    }


def test_orchestrator_group_delete_application_not_found_is_satisfied():
    error = NotFound(404, "DELETE", "https://orch/gms/rest/gms/group?id=22.Network",
                     "GMS Group with key: 22.Network not found in database.")
    adapter = HttpOrchAdapter(RecordingHttp(error=error))

    assert adapter.delete_group("22.Network") == {
        "status": 404, "satisfied": "already absent",
    }


def test_orchestrator_group_delete_bare_route_404_raises():
    error = NotFound(404, "DELETE", "https://orch/gms/rest/wrong-group-route",
                     "HTTP 404 Not Found")
    adapter = HttpOrchAdapter(RecordingHttp(error=error))

    with pytest.raises(NotFound) as raised:
        adapter.delete_group("22.Network")

    assert raised.value.url == "https://orch/gms/rest/wrong-group-route"


def test_api_preview_degrades_when_orchestrator_read_fails(monkeypatch, tmp_path):
    service, log, *_ = make(tmp_path, evidence=ownership())

    def fail_appliances():
        log.append("orch.read-appliances")
        raise RuntimeError("GET https://orch/gms/rest/appliance -> HTTP 503: unavailable")

    service.adapters.orchestrator.appliances = fail_appliances
    monkeypatch.setattr(main, "_decommission_service", lambda: service)

    response = TestClient(main.app).get("/api/sites/TST1/decommission/preview")

    assert response.status_code == 200
    preview = response.json()
    assert preview["planes"]["orchestrator"]["status"] == "unreadable"
    assert any(r["plane"] == "orchestrator" and "HTTP 503" in r["reason"]
               for r in preview["refusals"])
    assert not any("delete" in call or call in ("eve.kill", "eve.remove", "mist.unassign",
                                                 "app.delete") for call in log)


def test_happy_preview_has_zero_mutating_calls_on_all_planes(tmp_path):
    service, log, *_ = make(tmp_path, evidence=ownership())

    preview = service.preview("TST1")

    assert preview["refusals"] == []
    assert {plane["status"] for plane in preview["planes"].values()} == {"readable"}
    assert not any("delete" in call or call.startswith("eve.stop:") or call in ("eve.unmount", "eve.remove",
                                                 "mist.unassign", "app.delete") for call in log)


def test_confirmation_wrong_code_and_no_fresh_preview(tmp_path):
    service, *_ = make(tmp_path, evidence=ownership())
    with pytest.raises(PermissionError, match="exactly match"):
        service.start("TST1", "NOPE", actor="tester", background=False)
    with pytest.raises(PermissionError, match="preview"):
        service.start("TST1", "TST1", actor="tester", background=False)


def test_audit_is_retained_and_contains_preview_confirmation_calls_and_final(tmp_path):
    service, *_ = make(tmp_path, evidence=ownership())
    job = run_confirmed(service)
    events = [json.loads(line)["event"] for line in Path(job["audit_path"]).read_text().splitlines()]
    assert events[0:2] == ["preview", "confirmation"]
    assert "call" in events
    assert events[-1] == "final_verification"


def test_api_preview_confirmation_status_and_list(monkeypatch, tmp_path):
    service, *_ = make(tmp_path, evidence=ownership())
    monkeypatch.setattr(main, "_decommission_service", lambda: service)
    client = TestClient(main.app)
    preview = client.get("/api/sites/TST1/decommission/preview")
    assert preview.status_code == 200
    wrong = client.post("/api/sites/TST1/decommission", json={"confirm_code": "NOPE"})
    assert wrong.status_code == 409
    started = client.post("/api/sites/TST1/decommission", json={"confirm_code": "TST1"})
    assert started.status_code == 202
    job_id = started.json()["job_id"]
    status = client.get(f"/api/decommission/{job_id}")
    assert status.status_code == 200
    assert client.get("/api/decommissions").json()["jobs"][0]["job_id"] == job_id


def test_api_confirmation_without_preview_is_refused(monkeypatch, tmp_path):
    service, *_ = make(tmp_path, evidence=ownership())
    monkeypatch.setattr(main, "_decommission_service", lambda: service)
    client = TestClient(main.app)
    response = client.post("/api/sites/TST1/decommission", json={"confirm_code": "TST1"})
    assert response.status_code == 409
    assert "preview" in response.json()["detail"]


def test_direct_delete_cannot_bypass_protected_decommission(monkeypatch, tmp_path):
    from app import instances

    service, log, *_ = make(tmp_path, name="Yoder-Taylor", evidence=ownership())
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr(main, "_decommission_service", lambda: service)
    instances.create_instance(tmp_path, "TST1")
    manifest = tmp_path / "sites/TST1.json"
    instance = tmp_path / "sites/.instances/TST1.json"
    before = manifest.read_bytes(), instance.read_bytes()
    client = TestClient(main.app)
    response = client.delete("/api/sites/TST1")
    assert response.status_code == 409
    assert "Protected" in response.json()["detail"]
    assert "decommission" in response.json()["detail"]
    assert (manifest.read_bytes(), instance.read_bytes()) == before
    preview = client.get("/api/sites/TST1/decommission/preview")
    assert preview.status_code == 200
    assert any("protected" in row["reason"] for row in preview.json()["refusals"])
    response = client.post("/api/sites/TST1/decommission", json={"confirm_code": "TST1"})
    assert response.status_code == 409
    assert (manifest.read_bytes(), instance.read_bytes()) == before
    assert not any("delete" in call for call in log)


# --------------------------------------------------------------------------
# [Card t_61afb1c0] ownership evidence comes from the BUILD RECORD
# --------------------------------------------------------------------------
def build_artifacts(tmp_path: Path, *, portal_identity: bool) -> Path:
    """A build directory shaped like a REAL pipeline run (live lab, CYC5).

    ``portal_identity=False`` reproduces the defective record verbatim:
    ``ecv-register-execute.json`` carried only the orchestrator queue ids
    (``approved_id: 97``) plus a convergence block carrying ``nePk`` — no
    ``portalObjectId`` anywhere, so no recorded id could ever match a live
    row and every group member looked foreign.
    """
    build = tmp_path / "builds" / "TST1-20260101T000000Z"
    build.mkdir(parents=True)
    (build / "identity-map.json").write_text(json.dumps({
        "code": "TST1", "lab_uuid": "lab-u",
        "changes": [{"node_id": "1", "old_name": "yoder-ecv01",
                     "new_name": "Test-EC01", "new_uuid": "node-u"}],
    }))
    (build / "eve-lab-execute.json").write_text('{"sha256_verified": true}')
    (build / "mist-site-execute.json").write_text(json.dumps({
        "site": {"name": "Test-Taylor", "site_id": "mist-site"},
        "inventory": {"site_id": "mist-site", "assigned": ["aabbccddee01"]},
    }))
    (build / "group-execute.json").write_text(json.dumps({
        "lane": "preconfig_ztp",
        "group": {"name": "Test", "parentId": "6.Network", "id": "22.Network"},
    }))
    entry = {"appliance": "ec01", "hostname": "Test-EC01", "tag": "Test-EC01",
             "already_registered": True, "skip_reason": "tag present",
             "discovery_id": None, "approved_id": 97,
             "serial": "001BBC463399"}
    convergence = {"appliance": "ec01", "hostname": "Test-EC01",
                   "nePk": "22.NE", "staged_row_id": 90, "taskstatus": 2,
                   "completionstatus": True}
    if portal_identity:
        entry.update({"nePk": "22.NE", "portalObjectId": "portal-1",
                      "groupId": "22.Network"})
        convergence.update({"portalObjectId": "portal-1",
                            "groupId": "22.Network"})
    (build / "ecv-register-execute.json").write_text(json.dumps({
        "code": "TST1", "appliances": [entry],
        "preconfig_convergence": {"appliances": [convergence]},
    }))
    return build


def test_build_record_without_portal_identity_refuses_honestly(tmp_path):
    """The defective record shape refuses for the RIGHT reason.

    Before the fix the queue id (``97``) was treated as the appliance's
    portal identity: it matched no live row, every group member looked
    foreign, and the gate reported a phantom "shared group" instead of
    naming the real gap.
    """
    build_artifacts(tmp_path, portal_identity=False)
    service, log, *_ = make(tmp_path)
    preview = service.preview("TST1")
    reasons = [row["reason"] for row in preview["refusals"]]
    assert "unproven ownership: portal object id or nePk is missing" in reasons
    assert not any("shared group" in reason for reason in reasons)
    with pytest.raises(PermissionError):
        service.start("TST1", "TST1", actor="tester", background=False)
    assert not any("delete" in entry or entry == "eve.kill" for entry in log)


def test_recorded_portal_identity_makes_preview_readable_and_decommission_run(tmp_path):
    """AC1/AC2/AC3: the artifact the pipeline now writes proves ownership.

    Every plane reports readable, the target list is exactly the site's
    appliance, and the run proceeds to completion.
    """
    build_artifacts(tmp_path, portal_identity=True)
    service, log, *_ = make(tmp_path, orch=Orch([], drains=[1, 0]))
    service.adapters.orchestrator.log = log

    preview = service.preview("TST1")
    assert preview["refusals"] == []
    assert {name: plane["status"]
            for name, plane in preview["planes"].items()} == {
        "eve": "readable", "mist": "readable",
        "orchestrator": "readable", "site_builder": "readable"}
    assert preview["planes"]["orchestrator"]["appliances"] == [
        {"name": "ec01", "nePk": "22.NE", "portal_object_id": "portal-1",
         "serial": "001BBC463399", "tag": "Test-EC01",
         "group_id": "22.Network"}]

    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    final = service.view(job["job_id"])
    assert final["status"] == "done"
    assert log.count("orch.delete-appliance") == 1
    assert "app.delete" not in log
    assert (tmp_path / "sites/TST1.json").is_file()


@pytest.mark.parametrize("vex_artifact", [
    {"site": "TST1", "site_id": "mist-site", "target": "TST1-vEX",
     "mac": "02:00:04:66:82:36",
     "adoption_proof": {"mist_device_id": "020004668236"},
     "console": {"device_id": "020004668236"}},
    {"site": "TST1", "site_id": "mist-site", "target": "TST1-vEX",
     "mac": "02-00-04-66-82-36", "writes": [], "mode": "fast-path",
     "adoption_proof": {"mist_device_id": "020004668236"}},
])
def test_preview_includes_vex_mac_from_adoption_artifact(tmp_path, vex_artifact):
    build = build_artifacts(tmp_path, portal_identity=True)
    (build / "vex-adopt-execute.json").write_text(json.dumps(vex_artifact))
    service, *_ = make(tmp_path)

    preview = service.preview("TST1")

    assert preview["planes"]["mist"]["macs"] == [
        "020004668236", "aabbccddee01"]


def test_shared_group_refusal_names_the_foreign_appliances(tmp_path):
    """AC3's negative half: the gate is not loosened.

    A live appliance in the same group that the build record does not own
    still refuses — the ownership property, not merely the match key.
    """
    build_artifacts(tmp_path, portal_identity=True)
    service, log, *_ = make(tmp_path)
    service.adapters.orchestrator.apps.append(
        {"name": "Foreign-EC01", "nePk": "23.NE",
         "portalObjectId": "portal-foreign", "groupId": "22.Network"})

    preview = service.preview("TST1")
    reasons = [row["reason"] for row in preview["refusals"]]
    reason = next(reason for reason in reasons if reason.startswith(
        "shared group: live group contains appliances not recorded for this site"))
    assert "23.NE" in reason and "Foreign-EC01" in reason
    with pytest.raises(PermissionError):
        service.start("TST1", "TST1", actor="tester", background=False)
    assert not any("delete" in entry for entry in log)


def test_eve_survivor_is_stopped_and_zero_survivors_recorded(tmp_path):
    eve = Eve([], survivors=[{"pid": 123, "name": "TST1-EC01"}])
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log

    job = run_confirmed(service)

    assert job["status"] == "done"
    assert "eve.stop:123" in log
    assert job["planes"]["eve"]["processes_before"] == [
        {"pid": 123, "name": "TST1-EC01"}]
    assert job["planes"]["eve"]["processes_after"] == []


def test_eve_survivor_that_will_not_die_fails_closed(tmp_path):
    eve = Eve([], sticky=True, survivors=[{"pid": 123, "name": "TST1-EC01"}])
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log

    job = run_confirmed(service)

    assert job["planes"]["eve"]["state"] == "failed"
    assert "still alive" in job["planes"]["eve"]["error"]
    assert "orch.delete-appliance" not in log


def test_owned_wrapper_is_rechecked_and_foreign_wrapper_is_never_signaled(tmp_path):
    eve = RuntimeProcessEve([])
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log

    job = run_confirmed(service)

    state = job["planes"]["eve"]
    assert job["status"] == "done"
    assert state["processes_before"] == [
        {"pid": 201, "name": "Test-EC01", "starttime": None,
         "kind": "wrapper", "target": "Test-EC01",
         "runtime_root": "/opt/unetlab/tmp/2/lab-u", "cwd": "/"},
        {"pid": 202, "name": "qemu-system-x86_64", "starttime": None,
         "kind": "qemu", "target": "",
         "runtime_root": "/opt/unetlab/tmp/2/lab-u",
         "cwd": "/opt/unetlab/tmp/2/lab-u/1"},
    ]
    assert eve.signaled == [201, 202]
    assert ("Test-EC01",) in eve.node_name_reads
    assert not {203, 204}.intersection(eve.signaled)
    assert state["processes_after"] == []


def test_wrapper_stop_cascade_confirms_six_original_exits(tmp_path):
    class CascadeEve(RuntimeProcessEve):
        def __init__(self):
            super().__init__([])
            root = "/opt/unetlab/tmp/2/lab-u/1"
            self.rows = []
            for pid in (201, 202, 211, 212, 213, 214, 221, 222):
                child = pid in (214, 222)
                self.rows.append({
                    "pid": pid, "ppid": 201 if pid == 214 else 202 if child else 1,
                    "starttime": str(pid * 10), "cwd": root,
                    "name": "qemu-system-x86_64" if child else "qemu_wrapper",
                    "argv": (["qemu-system-x86_64"] if child else
                             ["qemu_wrapper", "-t", "Test-EC01"]),
                })
            self.identities = []

        def stop_node_process(self, pid, evidence=None):
            self.signaled.append(pid)
            exited = {pid, *(range(211, 215) if pid == 201 else range(221, 223))}
            self.rows = [row for row in self.rows if row["pid"] not in exited]

        def process_identity(self, pid, starttime):
            self.identities.append(pid)
            return super().process_identity(pid, starttime)

    eve = CascadeEve()
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log
    job = run_confirmed(service)

    assert job["status"] == "done"
    assert eve.signaled == [201, 202]
    assert eve.identities == [211, 212, 213, 214, 221, 222]
    assert len(job["planes"]["eve"]["processes_before"]) == 8
    assert job["planes"]["eve"]["ownership_unconfirmed"] == []
    assert job["planes"]["eve"]["processes_after"] == []
    assert json.loads((tmp_path / "sites" / "TST1.json").read_text())["site"]["code"] == "TST1"


def test_owned_qemu_orphan_surviving_wrapper_stop_fails_final_sweep(tmp_path):
    class OrphanEve(RuntimeProcessEve):
        def stop_node_process(self, pid, evidence=None):
            self.signaled.append(pid)
            if pid == 201:
                self.rows = [row for row in self.rows if row["pid"] != pid]

    eve = OrphanEve([])
    for row in eve.rows:
        row["starttime"] = str(row["pid"] * 10)
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log
    job = run_confirmed(service)

    assert job["status"] == "failed"
    assert eve.signaled == [201, 202]
    assert [row["pid"] for row in job["planes"]["eve"]["processes_after"]] == [202]
    assert "still alive" in job["planes"]["eve"]["error"]
    assert "eve.remove" not in log and "orch.delete-appliance" not in log


def test_unavailable_final_process_sweep_refuses_teardown(tmp_path):
    class FailedSweepEve(RuntimeProcessEve):
        def process_survivors(self, *args, **kwargs):
            if kwargs.get("previously_owned"):
                raise RuntimeError("final scan unavailable")
            return super().process_survivors(*args, **kwargs)

    eve = FailedSweepEve([])
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log
    job = run_confirmed(service)

    assert job["status"] == "failed"
    assert job["planes"]["eve"]["verification_readback"]["processes"] == "unreadable"
    assert "eve.remove" not in log and "orch.delete-appliance" not in log


@pytest.mark.parametrize("failure", ["lost-ownership", "identity-unreadable", "scan-unreadable", "reused"])
def test_missing_filtered_process_requires_identity_confirmation(tmp_path, failure):
    class ChangingEve(RuntimeProcessEve):
        def __init__(self):
            super().__init__([])
            self.rows = [self.rows[1]]
            self.rows[0]["starttime"] = "2020"
            self.identities = []

        def process_survivors(self, *args, **kwargs):
            if self.process_reads == 1:
                if failure == "scan-unreadable":
                    self.process_reads += 1
                    raise RuntimeError("proc scan unavailable")
                if failure == "reused":
                    self.rows[0]["starttime"] = "9999"
                self.rows[0]["cwd"] = "/foreign"
            return super().process_survivors(*args, **kwargs)

        def process_identity(self, pid, starttime):
            self.identities.append((pid, starttime))
            if failure == "identity-unreadable":
                raise RuntimeError("proc identity unavailable")
            return super().process_identity(pid, starttime)

    eve = ChangingEve()
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log
    job = run_confirmed(service)
    state = job["planes"]["eve"]

    assert eve.signaled == []
    assert eve.rows[0]["pid"] == 202
    if failure == "reused":
        assert job["status"] == "done"
        assert eve.rows[0]["starttime"] == "9999"
        assert state["ownership_unconfirmed"] == []
    else:
        assert job["status"] == "failed"
        assert state["verification_readback"]["ownership_unconfirmed"][0]["pid"] == 202
        assert "eve.remove" not in log and "eve.remove-runtime" not in log
        assert "orch.delete-appliance" not in log
    assert bool(eve.identities) == (failure != "scan-unreadable")

    if failure == "lost-ownership":
        eve.rows[0]["cwd"] = "/opt/unetlab/tmp/2/lab-u/1"
        service.preview("TST1")
        resumed = service.start("TST1", "TST1", actor="tester", background=False)
        assert resumed["job_id"] == job["job_id"]
        service.run(resumed["job_id"])
        assert service.view(job["job_id"])["status"] == "done"
        assert eve.signaled == [202]
        assert (tmp_path / "sites" / "TST1.json").is_file()


@pytest.mark.parametrize("failure", ["disappeared", "unreadable"])
def test_wrapper_without_fresh_owned_child_is_left_unconfirmed(tmp_path, failure):
    eve = RuntimeProcessEve([], recheck_failure=failure)
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log

    job = run_confirmed(service)

    state = job["planes"]["eve"]
    unconfirmed_pids = {
        row["pid"] for row in state["verification_readback"]["ownership_unconfirmed"]
    }
    assert job["status"] == "failed"
    assert 201 not in eve.signaled
    assert 201 in unconfirmed_pids
    assert not {203, 204}.intersection(eve.signaled)


def test_surviving_owned_wrapper_is_in_final_readback_and_fails_job(tmp_path):
    eve = RuntimeProcessEve([], sticky=True)
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log

    job = run_confirmed(service)

    state = job["planes"]["eve"]
    assert job["status"] == "failed"
    assert state["state"] == "failed"
    assert 201 in {row["pid"] for row in state["processes_after"]}
    assert 201 in {
        row["pid"] for row in state["verification_readback"]["processes"]
    }
    assert job.get("final_verification") is not True


@pytest.mark.parametrize("child_exits_during_wrapper_stop", [False, True])
def test_wrapper_remains_after_owned_child_exits(tmp_path, child_exits_during_wrapper_stop):
    class ChildExitEve(RuntimeProcessEve):
        def stop_node_process(self, pid, evidence=None):
            self.signaled.append(pid)
            if pid == 202 or (pid == 201 and child_exits_during_wrapper_stop):
                self.rows = [row for row in self.rows if row["pid"] != 202]

    eve = ChildExitEve([])
    for row in eve.rows:
        row["starttime"] = str(row["pid"] * 10)
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log

    job = run_confirmed(service)
    state = job["planes"]["eve"]
    assert job["status"] == "failed"
    assert 201 in {row["pid"] for row in state["processes_after"]}
    assert 201 in {row["pid"] for row in state["verification_readback"]["processes"]}
    assert "still alive" in state["error"]
    if child_exits_during_wrapper_stop:
        assert state["ownership_unconfirmed"] == []
    assert not {203, 204}.intersection(eve.signaled)


@pytest.mark.parametrize("sticky", [False, True])
def test_rooted_orphan_wrapper_is_stopped_and_sticky_is_reported(tmp_path, sticky):
    eve = RuntimeProcessEve([], sticky=sticky)
    eve.rows[0]["cwd"] = "/opt/unetlab/tmp/2/lab-u/1"
    eve.rows = [row for row in eve.rows if row["pid"] != 202]
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log

    job = run_confirmed(service)
    state = job["planes"]["eve"]
    assert eve.signaled == [201]
    assert not {203, 204}.intersection(eve.signaled)
    assert job["status"] == ("failed" if sticky else "done")
    if sticky:
        assert 201 in {row["pid"] for row in state["processes_after"]}
        assert "still alive" in state["error"]


@pytest.mark.parametrize("foreign_lab", [False, True])
def test_final_verification_remembers_wrapper_after_child_exits(tmp_path, foreign_lab):
    class ReappearingEve(RuntimeProcessEve):
        def __init__(self):
            super().__init__([])
            for row in self.rows:
                row["starttime"] = str(row["pid"] * 10)
            self.wrapper = dict(self.rows[0])

        def inspect(self, code, site_name=None, expected_lab_uuid=None):
            if self.lab is None and foreign_lab:
                return {"file": "/opt/unetlab/labs/Lab/foreign.unl",
                        "lab_uuid": "foreign", "nodes": [{"name": "Foreign-node"}]}
            return super().inspect(code, site_name, expected_lab_uuid)

        def process_survivors(self, stem, lab_uuid, name_stem="", node_names=(),
                              previously_owned=()):
            if self.lab is None:
                self.rows.insert(0, self.wrapper)
            return super().process_survivors(stem, lab_uuid, name_stem,
                                             node_names, previously_owned)

    eve = ReappearingEve()
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log
    job = run_confirmed(service)
    state = job["planes"]["eve"]
    assert job["status"] == "failed"
    assert state["processes_after"] == []
    assert 201 in {row["pid"] for row in state["verification_readback"]["processes"]}
    assert "leftover" in state["error"] and "still alive" in state["error"]
    assert not {203, 204}.intersection(eve.signaled)


@pytest.mark.parametrize(("source", "pid"), [
    ("wrapper-child", 124),
    ("qemu-cwd", 125),
])
def test_eve_child_only_and_plain_qemu_survivors_are_killed_by_pid(
        tmp_path, source, pid):
    eve = Eve([], survivors=[{"pid": pid, "name": "qemu-system-x86_64",
                              "source": source}])
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log
    job = run_confirmed(service)
    assert job["status"] == "done"
    assert f"eve.stop:{pid}" in log
    assert job["planes"]["eve"]["process_count_after"] == 0


def test_eve_clean_process_sweep_records_zero(tmp_path):
    service, *_ = make(tmp_path, evidence=ownership())

    job = run_confirmed(service)

    assert job["planes"]["eve"]["processes_before"] == []
    assert job["planes"]["eve"]["processes_after"] == []


def test_inventory_is_unassigned_then_deleted_and_readbacks_recorded(tmp_path):
    service, log, *_ = make(tmp_path, evidence=ownership())

    job = run_confirmed(service)

    assert log.index("mist.unassign") < log.index("mist.delete-inventory")
    assert job["planes"]["mist"]["inventory_unassign_readback"] == [
        {"mac": "aa:bb:cc:dd:ee:01", "site_id": ""}]
    assert job["planes"]["mist"]["inventory_delete_readback"] == []


@pytest.mark.parametrize("released_site_id", [None, "", "absent"])
def test_inventory_null_empty_or_absent_site_id_is_released(
        tmp_path, released_site_id):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())

    def unassign(site_id, macs):
        log.append("mist.unassign")
        if released_site_id == "absent":
            mist.inv[0].pop("site_id")
        else:
            mist.inv[0]["site_id"] = released_site_id
        return {"ok": True}

    mist.unassign = unassign

    job = run_confirmed(service)

    assert job["status"] == "done"
    assert "inventory_release_delete_result" not in job["planes"]["mist"]


def test_inventory_orphan_left_after_delete_is_failure(tmp_path):
    service, _, _, mist, *_ = make(tmp_path, evidence=ownership())
    mist.delete_inventory = lambda macs: {"ignored": True}

    job = run_confirmed(service)

    assert job["planes"]["mist"]["state"] == "failed"
    assert "remain after delete" in job["planes"]["mist"]["error"]


def test_inventory_still_bound_after_unassign_escalates_to_delete(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    mist.unassign = lambda site_id, macs: {"ignored": True}

    job = run_confirmed(service)

    assert job["status"] == "done"
    assert "mist.delete-inventory" in log
    assert job["planes"]["mist"]["inventory_release_readback"] == []


def test_inventory_release_refusal_names_mac_and_envelope(tmp_path):
    service, _, _, mist, *_ = make(tmp_path, evidence=ownership())
    mist.unassign = lambda site_id, macs: {"ignored": True}
    mist.delete_inventory = lambda macs: {"ignored": True}

    job = run_confirmed(service)

    assert job["planes"]["mist"]["state"] == "failed"
    assert "aabbccddee01" in job["planes"]["mist"]["error"]
    assert 'envelope={"ignored": true}' in job["planes"]["mist"]["error"]


def test_inventory_device_bound_elsewhere_refuses_in_preview(tmp_path):
    service, _, _, mist, *_ = make(tmp_path, evidence=ownership())
    mist.inv[0]["site_id"] = "other-site"

    preview = service.preview("TST1")

    assert any("inventory site binding disagrees" in r["reason"]
               for r in preview["refusals"])


def test_unrecorded_same_site_device_refuses_preview_and_stops_stale_job(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    preview = service.preview("TST1", actor="tester")
    assert preview["refusals"] == []
    mist.inv.append({"mac": "02:00:04:66:82:36", "site_id": "mist-site",
                     "name": "human-switch"})

    fresh = service.preview("TST1")
    assert any("unreviewed device bound to the site" in row["reason"] and
               row["resource"] == "020004668236" for row in fresh["refusals"])

    # Restore the authorizing preview to model a device appearing after review.
    service._previews["TST1"]["preview"] = preview
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    job = service.view(job["job_id"])

    assert job["status"] == "failed"
    assert "020004668236" in job["planes"]["mist"]["error"]
    assert not any(call in log for call in
                   ("mist.unassign", "mist.delete-inventory", "mist.delete-site"))


def test_recorded_device_moved_after_preview_stops_before_mist_mutation(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    preview = service.preview("TST1", actor="tester")
    assert preview["refusals"] == []
    mist.inv[0]["site_id"] = "other-site"

    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    job = service.view(job["job_id"])

    assert job["status"] == "failed"
    assert "aabbccddee01 -> other-site" in job["planes"]["mist"]["error"]
    assert not any(call in log for call in
                   ("mist.unassign", "mist.delete-inventory", "mist.delete-site"))


def test_recorded_device_moved_during_unassign_is_not_deleted(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    deleted = []

    def move_on_unassign(site_id, macs):
        log.append("mist.unassign")
        mist.inv[0]["site_id"] = "racing-site"
        return {"ok": True}

    mist.unassign = move_on_unassign
    mist.delete_inventory = lambda macs: deleted.extend(macs)
    job = run_confirmed(service)

    assert job["status"] == "failed"
    assert "aabbccddee01 -> racing-site" in job["planes"]["mist"]["error"]
    assert "aabbccddee01" not in deleted


def test_recorded_device_moved_between_unassign_readback_and_delete_stops(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    deleted = []
    original_delete = mist.delete_inventory
    original_inventory = mist.inventory
    state = {"armed": False, "reads": 0}

    def armed_inventory(site_id=None):
        rows = original_inventory(site_id)
        if state["armed"]:
            state["reads"] += 1
            # Read 1 is verify-unassign; read 2 is read-inventory-before-delete.
            if state["reads"] == 2:
                mist.inv[0]["site_id"] = "racing-site"
                rows = original_inventory(site_id)
        return rows

    def armed_unassign(site_id, macs):
        state["armed"] = True
        return Mist.unassign(mist, site_id, macs)

    def record_delete(macs):
        deleted.extend(macs)
        return original_delete(macs)

    mist.inventory = armed_inventory
    mist.unassign = armed_unassign
    mist.delete_inventory = record_delete
    job = run_confirmed(service)

    assert job["status"] == "failed"
    assert "aabbccddee01 -> racing-site" in job["planes"]["mist"]["error"]
    assert deleted == []
    assert "mist.delete-site" not in log


@pytest.mark.parametrize("still_bound", [True, False])
def test_identity_change_during_unassign_stops_before_inventory_delete(
        tmp_path, still_bound):
    evidence = ownership()
    evidence["mist"]["devices"] = [
        {"kind": "ec-v", "mac": "aabbccddee01", "name": "edge-1",
         "serial": "0011"}]
    service, log, _, mist, *_ = make(tmp_path, evidence=evidence)
    mist.inv[0].update({"name": "edge-1", "serial": "0011"})

    def mutate_on_unassign(site_id, macs):
        log.append("mist.unassign")
        mist.inv[0]["name" if not still_bound else "serial"] = (
            "changed" if not still_bound else "0022")
        if not still_bound:
            mist.inv[0]["site_id"] = ""
        return {"ok": True}

    mist.unassign = mutate_on_unassign
    job = run_confirmed(service)

    assert job["status"] == "failed"
    assert "disagrees" in job["planes"]["mist"]["error"]
    assert "review required" in job["planes"]["mist"]["error"]
    assert "mist.delete-inventory" not in log
    assert "mist.delete-site" not in log


def test_identity_change_on_pre_delete_read_stops_without_delete(tmp_path):
    evidence = ownership()
    evidence["mist"]["devices"] = [
        {"kind": "ec-v", "mac": "aabbccddee01", "name": "edge-1",
         "serial": "0011"}]
    service, log, _, mist, *_ = make(tmp_path, evidence=evidence)
    mist.inv[0].update({"name": "edge-1", "serial": "0011"})
    original_inventory = mist.inventory
    state = {"armed": False, "reads": 0}

    def inventory(site_id=None):
        if state["armed"]:
            state["reads"] += 1
            if state["reads"] == 2:
                mist.inv[0]["name"] = "changed"
        return original_inventory(site_id)

    def unassign(site_id, macs):
        state["armed"] = True
        log.append("mist.unassign")
        mist.inv[0]["site_id"] = ""
        return {"ok": True}

    mist.inventory = inventory
    mist.unassign = unassign
    job = run_confirmed(service)

    assert job["status"] == "failed"
    assert "disagrees" in job["planes"]["mist"]["error"]
    assert "review required" in job["planes"]["mist"]["error"]
    assert "mist.delete-inventory" not in log
    assert "mist.delete-site" not in log


def test_unrecorded_unassigned_inventory_row_is_preserved(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    mist.inv.append({"mac": "02:00:04:66:82:36", "site_id": "", "name": "spare"})
    deleted = []
    original_delete = mist.delete_inventory

    def record_delete(macs):
        deleted.extend(macs)
        return original_delete(macs)

    mist.delete_inventory = record_delete
    job = run_confirmed(service)

    assert job["status"] == "done"
    assert "020004668236" not in deleted
    assert any(row["mac"].replace(":", "") == "020004668236" for row in mist.inv)
    assert "mist.delete-site" in log


def test_recorded_ecvs_and_vex_complete_but_mixed_unrecorded_switch_stops(tmp_path):
    evidence = ownership()
    evidence["mist"] = {
        "site_id": "mist-site",
        "macs": ["020001dfd927", "020001740347", "020004668236"],
        "devices": [
            {"kind": "ec-v", "mac": "020001dfd927", "name": "TST1-EC01",
             "serial": "001bbc4633b5", "nePk": "83.NE", "source": "mist-site-execute.json"},
            {"kind": "ec-v", "mac": "020001740347", "name": "TST1-EC02",
             "serial": "001bbc4633b7", "nePk": "84.NE", "source": "mist-site-execute.json"},
            {"kind": "vex", "mac": "020004668236", "name": "TST1-vEX",
             "serial": "", "nePk": "", "source": "vex-adopt-execute.json"},
        ],
    }

    def inventory_rows():
        return [
            {"mac": "020001dfd927", "site_id": "mist-site", "name": "TST1-EC01",
             "serial": "00-1B-BC-46-33-B5"},
            {"mac": "020001740347", "site_id": "mist-site", "name": "TST1-EC02",
             "serial": "00-1B-BC-46-33-B7"},
            {"mac": "020004668236", "site_id": "mist-site", "name": "TST1-vEX"},
        ]

    (tmp_path / "clean").mkdir()
    service, _, _, mist, *_ = make(tmp_path / "clean", evidence=evidence)
    mist.inv = inventory_rows()
    assert run_confirmed(service)["status"] == "done"

    (tmp_path / "mixed").mkdir()
    service, log, _, mist, *_ = make(tmp_path / "mixed", evidence=evidence)
    mist.inv = inventory_rows() + [
        {"mac": "020009999999", "site_id": "mist-site", "model": "EX4100"}]
    preview = service.preview("TST1", actor="tester")
    assert any(row["resource"] == "020009999999" for row in preview["refusals"])
    preview["refusals"] = []  # exercise a stored preview predating the switch
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    job = service.view(job["job_id"])
    assert job["status"] == "failed"
    assert "020009999999" in job["planes"]["mist"]["error"]
    assert not any(call in log for call in
                   ("mist.unassign", "mist.delete-inventory", "mist.delete-site"))
    assert mist.inv == inventory_rows() + [
        {"mac": "020009999999", "site_id": "mist-site", "model": "EX4100"}]


def opaque_mist_service(tmp_path):
    evidence = ownership()
    evidence["mist"] = {
        "site_id": "mist-site",
        "macs": ["aabbccddee01"],
        "devices": [{
            "kind": "ec-v", "mac": "aabbccddee01", "name": "TST1-EC01",
            "serial": "001bbc4633b5", "nePk": "83.NE",
            "source": "mist-site-execute.json",
        }],
    }
    service, log, _, mist, *_ = make(tmp_path, evidence=evidence)
    mist.inv = [{
        "mac": "aa:bb:cc:dd:ee:01", "site_id": "mist-site",
        "name": "TST1-EC01", "model": "EC-V", "type": "gateway",
        "serial": "40E3E520-F654-C730-24B2-997A3BB09271",
    }]
    return service, log, mist, evidence


def test_opaque_mist_ecv_serial_passes_preview_and_execution_revalidation(tmp_path):
    service, _, _, evidence = opaque_mist_service(tmp_path)
    service._evidence = lambda code, manifest: evidence

    preview = service.preview("TST1", actor="tester")

    assert preview["refusals"] == []
    assert preview["planes"]["mist"]["devices"][0]["authorized_opaque_serial"] == \
        "40e3e520f654c73024b2997a3bb09271"
    assert "authorized_opaque_serial" not in evidence["mist"]["devices"][0]
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    job = service.view(job["job_id"])
    assert job["status"] == "done"


def test_opaque_mist_serial_drift_after_preview_stops_before_mist_writes(tmp_path):
    service, log, mist, _ = opaque_mist_service(tmp_path)
    preview = service.preview("TST1", actor="tester")
    assert preview["refusals"] == []
    mist.inv[0]["serial"] = "50e3e520f654c73024b2997a3bb09271"

    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    job = service.view(job["job_id"])

    assert job["status"] == "failed"
    assert "disagrees" in job["planes"]["mist"]["error"]
    assert "review required" in job["planes"]["mist"]["error"]
    assert not any(call in log for call in
                   ("mist.unassign", "mist.delete-inventory", "mist.delete-site"))


def test_opaque_mist_qualification_drift_after_preview_stops_before_mist_writes(
        tmp_path):
    service, log, mist, _ = opaque_mist_service(tmp_path)
    preview = service.preview("TST1", actor="tester")
    assert preview["refusals"] == []
    mist.inv[0].update({"model": "EX4100", "type": "switch"})

    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    job = service.view(job["job_id"])

    assert job["status"] == "failed"
    assert "disagrees" in job["planes"]["mist"]["error"]
    assert "review required" in job["planes"]["mist"]["error"]
    assert not any(call in log for call in
                   ("mist.unassign", "mist.delete-inventory", "mist.delete-site"))


def test_opaque_mist_serial_drift_during_unassign_stops_before_delete(tmp_path):
    service, log, mist, _ = opaque_mist_service(tmp_path)

    def unassign(site_id, macs):
        result = Mist.unassign(mist, site_id, macs)
        mist.inv[0]["serial"] = "50e3e520f654c73024b2997a3bb09271"
        return result

    mist.unassign = unassign
    job = run_confirmed(service)
    assert job["status"] == "failed"
    assert "disagrees" in job["planes"]["mist"]["error"]
    assert "review required" in job["planes"]["mist"]["error"]
    assert "mist.delete-inventory" not in log
    assert "mist.delete-site" not in log


def test_opaque_mist_qualification_drift_during_unassign_stops_before_delete(
        tmp_path):
    service, log, mist, _ = opaque_mist_service(tmp_path)

    def unassign(site_id, macs):
        result = Mist.unassign(mist, site_id, macs)
        mist.inv[0].update({"model": "EX4100", "type": "switch"})
        return result

    mist.unassign = unassign
    job = run_confirmed(service)
    assert job["status"] == "failed"
    assert "disagrees" in job["planes"]["mist"]["error"]
    assert "review required" in job["planes"]["mist"]["error"]
    assert "mist.unassign" in log
    assert "mist.delete-inventory" not in log
    assert "mist.delete-site" not in log


def test_opaque_mist_blank_serial_during_unassign_stops_before_delete(tmp_path):
    service, log, mist, _ = opaque_mist_service(tmp_path)

    def unassign(site_id, macs):
        result = Mist.unassign(mist, site_id, macs)
        mist.inv[0]["serial"] = ""
        return result

    mist.unassign = unassign
    job = run_confirmed(service)
    assert job["status"] == "failed"
    assert "disagrees" in job["planes"]["mist"]["error"]
    assert "review required" in job["planes"]["mist"]["error"]
    assert "mist.unassign" in log
    assert "mist.delete-inventory" not in log
    assert "mist.delete-site" not in log


def test_resume_refuses_changed_authorized_opaque_mist_serial(tmp_path):
    service, log, mist, _ = opaque_mist_service(tmp_path)
    first = service.preview("TST1", actor="tester")
    job = service.start("TST1", "TST1", actor="tester", background=False)
    path = Path(job["job_dir"]) / "teardown.json"
    stored = json.loads(path.read_text())
    stored["status"] = "failed"
    path.write_text(json.dumps(stored, indent=2, sort_keys=True) + "\n")
    mist.inv[0]["serial"] = "50e3e520f654c73024b2997a3bb09271"
    fresh = service.preview("TST1", actor="tester")
    assert first["refusals"] == fresh["refusals"] == []
    before = path.read_bytes()
    cut = len(log)

    with pytest.raises(PermissionError, match="mist devices.*review required"):
        service.start("TST1", "TST1", actor="tester", background=False)

    assert path.read_bytes() == before
    assert not any(call in log[cut:] for call in
                   ("mist.unassign", "mist.delete-inventory", "mist.delete-site"))


def test_owned_template_deleted_shared_template_preserved(tmp_path):
    evidence = ownership()
    evidence["mist"]["templates"] = [{"id": "tpl-site", "name": "TST1-vEX-Baseline"}]
    service, log, _, mist, *_ = make(tmp_path, evidence=evidence)
    rows = [
        {"id": "tpl-site", "name": "TST1-vEX-Baseline"},
        {"id": "tpl-shared", "name": "Client-Site-Switch-Baseline"},
    ]
    mist.templates = lambda: list(rows)

    def delete_template(template_id):
        log.append(f"mist.delete-template:{template_id}")
        rows[:] = [r for r in rows if r["id"] != template_id]

    mist.delete_template = delete_template
    job = run_confirmed(service)

    assert job["status"] == "done"
    assert job["planes"]["mist"]["deleted_template_ids"] == ["tpl-site"]
    assert job["planes"]["mist"]["template_results"][0]["delete_outcome"] == \
        "deleted_confirmed"
    assert "mist.delete-template:tpl-site" in log
    assert "mist.delete-template:tpl-shared" not in log
    assert rows == [{"id": "tpl-shared", "name": "Client-Site-Switch-Baseline"}]


def test_pattern_template_without_build_evidence_refuses(tmp_path):
    service, _, _, mist, *_ = make(tmp_path, evidence=ownership())
    mist.templates = lambda: [{"id": "orphan", "name": "TST1-vEX-Baseline"}]

    preview = service.preview("TST1")

    assert any("without build evidence" in r["reason"] for r in preview["refusals"])


def test_template_bound_to_other_site_refuses(tmp_path):
    evidence = ownership()
    evidence["mist"]["templates"] = [{"id": "tpl-site", "name": "TST1-vEX-Baseline"}]
    service, _, _, mist, *_ = make(tmp_path, evidence=evidence)
    mist.templates = lambda: [{"id": "tpl-site", "name": "TST1-vEX-Baseline"}]
    mist.site_rows.append({"id": "other", "name": "Other",
                           "networktemplate_id": "tpl-site"})

    preview = service.preview("TST1")

    assert any("bound to another live site" in r["reason"]
               for r in preview["refusals"])


def _owned_template_service(tmp_path):
    evidence = ownership()
    evidence["mist"]["templates"] = [
        {"id": "tpl-site", "name": "TST1-vEX-Baseline"}]
    return make(tmp_path, evidence=evidence)


def test_template_bound_between_preview_and_execute_refuses_without_delete(tmp_path):
    service, log, _, mist, *_ = _owned_template_service(tmp_path)
    rows = [{"id": "tpl-site", "name": "TST1-vEX-Baseline"}]
    mist.templates = lambda: list(rows)
    preview = service.preview("TST1")
    assert preview["refusals"] == []
    mist.site_rows.append({"id": "racing-site", "name": "Racing",
                           "networktemplate_id": "tpl-site"})
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    final = service.view(job["job_id"])
    assert final["planes"]["mist"]["state"] == "failed"
    assert final["planes"]["mist"]["template_results"][0]["delete_outcome"] == \
        "refused_live_binding"
    assert "mist.delete-template" not in log


def test_template_renamed_after_preview_refuses_without_delete(tmp_path):
    service, log, _, mist, *_ = _owned_template_service(tmp_path)
    rows = [{"id": "tpl-site", "name": "TST1-vEX-Baseline"}]
    mist.templates = lambda: list(rows)
    service.preview("TST1")
    rows[0]["name"] = "renamed"
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    final = service.view(job["job_id"])
    assert final["planes"]["mist"]["state"] == "failed"
    assert final["planes"]["mist"]["template_results"][0]["delete_outcome"] == \
        "refused_name_mismatch"
    assert "mist.delete-template" not in log


def test_template_absent_at_execute_is_verified_already_gone(tmp_path):
    service, _, _, mist, *_ = _owned_template_service(tmp_path)
    rows = [{"id": "tpl-site", "name": "TST1-vEX-Baseline"}]
    mist.templates = lambda: list(rows)
    service.preview("TST1")
    rows.clear()
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    final = service.view(job["job_id"])
    assert final["status"] == "done"
    assert final["planes"]["mist"]["template_results"] == [{
        "id": "tpl-site", "name": "TST1-vEX-Baseline",
        "binding_recheck": {"bound": False, "site_ids": []},
        "delete_outcome": "already_absent_verified"}]


def test_mount_unmount_failure_stops_before_runtime_removal(tmp_path):
    eve = Eve([])
    eve.mount_rows = ["/opt/unetlab/tmp/2/lab-u/node"]
    def fail_unmount(lab_uuid):
        eve.log.append("eve.unmount")
        raise RuntimeError("umount failed")
    eve.unmount_lab = fail_unmount
    service, log, *_ = make(tmp_path, evidence=ownership(), eve=eve)
    eve.log = log
    job = run_confirmed(service)
    assert job["planes"]["eve"]["state"] == "failed"
    assert "eve.remove-runtime" not in log
    assert eve.runtime is True


def test_survivor_discovery_unions_wrapper_children_and_qemu_cwd():
    adapter = object.__new__(SshEveAdapter)
    commands = []
    def encoded(pid, ppid, cwd, argv, name, starttime="9876"):
        encode = lambda value: base64.b64encode(value).decode()
        return (f"{pid}\t{ppid}\t{starttime}\t{encode(cwd.encode())}\t"
                f"{encode(b''.join(arg.encode() + bytes([0]) for arg in argv))}\t"
                f"{encode(name.encode())}")
    adapter._exec = lambda command: commands.append(command) or \
        "\n".join(["SELF\t999",
                    encoded(101, 1, "/", ["qemu_wrapper", "-t", "TST1-node"], "python3"),
                    encoded(102, 101, "/opt/unetlab/tmp/2/lab-u/1", ["qemu-system-x86_64"], "qemu-system-x86_64"),
                    encoded(103, 1, "/", ["qemu_wrapper", "-t", "TST1-node"], "python3"),
                    encoded(104, 103, "/opt/unetlab/tmp/2/foreign/1", ["qemu-system-x86_64"], "qemu-system-x86_64")])
    rows = adapter.process_survivors("TST1", "lab-u")
    assert [row["pid"] for row in rows] == [101, 102]
    assert rows[0] == {
        "pid": 101, "name": "TST1-node", "starttime": "9876",
        "kind": "wrapper", "target": "TST1-node",
        "runtime_root": "/opt/unetlab/tmp/2/lab-u", "cwd": "/",
    }
    command = commands[0]
    assert "PPid:" in command
    assert 'readlink "/proc/$pid/cwd"' in command
    assert "case \"$cwd\"" in command
    assert adapter.process_survivors("", "lab-u", "West Campus") == [{
        "pid": 102, "name": "qemu-system-x86_64", "starttime": "9876",
        "kind": "qemu", "target": "",
        "runtime_root": "/opt/unetlab/tmp/2/lab-u",
        "cwd": "/opt/unetlab/tmp/2/lab-u/1",
    }]


def test_survivor_filter_excludes_checker_ancestry_and_shell_text_match():
    rows = [
        {"pid": 40, "ppid": 1, "cwd": "/", "argv": ["sshd"], "name": "sshd"},
        {"pid": 41, "ppid": 40, "cwd": "/", "argv": ["sh", "-c", "scan"], "name": "sh"},
        {"pid": 42, "ppid": 41, "cwd": "/", "argv": ["sh", "-c", "qemu_wrapper -t TST1-ec01"], "name": "sh"},
        {"pid": 50, "ppid": 1, "cwd": "/", "argv": ["sh", "-c", "*qemu_wrapper*\" -t TST1-\"*)"], "name": "sh"},
    ]
    assert _eve_process_survivors(rows, "TST1", "/opt/unetlab/tmp/2/lab-u", 42) == []


def test_survivor_filter_keeps_genuine_wrapper_qemu_and_wrapper_child():
    rows = [
        {"pid": 101, "ppid": 1, "cwd": "/", "argv": ["/opt/unetlab/wrappers/qemu_wrapper", "-t", "TST1-ec01", "-C", "57981"], "name": "python3"},
        {"pid": 102, "ppid": 101, "cwd": "/opt/unetlab/tmp/2/lab-u/1",
         "argv": ["qemu-system-x86_64"], "name": "qemu"},
        {"pid": 104, "ppid": 101, "cwd": "/", "argv": ["helper"], "name": "helper"},
        {"pid": 103, "ppid": 1, "cwd": "/opt/unetlab/tmp/2/lab-u/1", "argv": ["/usr/bin/qemu-system-x86_64"], "name": "qemu-system-x86"},
    ]
    assert _eve_process_survivors(rows, "TST1", "/opt/unetlab/tmp/2/lab-u", 999) == [
        {"pid": 101, "name": "TST1-ec01", "starttime": None,
         "kind": "wrapper", "target": "TST1-ec01",
         "runtime_root": "/opt/unetlab/tmp/2/lab-u", "cwd": "/"},
        {"pid": 102, "name": "qemu", "starttime": None,
         "kind": "qemu", "target": "",
         "runtime_root": "/opt/unetlab/tmp/2/lab-u",
         "cwd": "/opt/unetlab/tmp/2/lab-u/1"},
        {"pid": 103, "name": "qemu-system-x86", "starttime": None,
         "kind": "qemu", "target": "",
         "runtime_root": "/opt/unetlab/tmp/2/lab-u",
         "cwd": "/opt/unetlab/tmp/2/lab-u/1"},
    ]


def test_rooted_non_qemu_and_helpers_are_never_selected():
    root = "/opt/unetlab/tmp/2/lab-u"
    rows = [
        {"pid": 1, "ppid": 10, "cwd": f"{root}/1", "argv": ["/bin/sleep", "30"],
         "name": "sleep"},
        {"pid": 2, "ppid": 10, "cwd": f"{root}/1", "argv": ["sh", "-c", "helper"],
         "name": "sh"},
        {"pid": 3, "ppid": 10, "cwd": f"{root}/1",
         "argv": ["qemu-system-x86_64"], "name": "qemu-system-x86_64"},
    ]
    assert [row["pid"] for row in _eve_process_survivors(rows, "TST1", root, 999)] == [3]


def test_rooted_orphan_wrappers_require_exact_target_and_root_boundary():
    root = "/opt/unetlab/tmp/2/lab-u"
    rows = [
        {"pid": pid, "ppid": 1, "cwd": cwd,
         "argv": ["qemu_wrapper", "-t", target], "name": "python3"}
        for pid, cwd, target in [
            (1, root, "TST1-node"), (2, root + "/1", "tst1-NODE"),
            (3, "/", "TST1-node"), (4, root + "-foreign/1", "TST1-node"),
            (5, "/opt/unetlab/tmp/2/foreign/1", "TST1-node"),
            (6, root + "/1", "TST1-node-extra"),
        ]
    ]
    assert [r["pid"] for r in _eve_process_survivors(
        rows, "TST1", root, 999, node_names=("TST1-node",))] == [1, 2]
    assert _eve_process_survivors(rows, "TST1", "", 999,
                                  node_names=("TST1-node",)) == []


def test_previously_owned_wrapper_requires_same_complete_identity():
    root = "/opt/unetlab/tmp/2/lab-u"
    wrapper = {"pid": 101, "ppid": 1, "cwd": "/", "starttime": "123",
               "argv": ["qemu_wrapper", "-t", "TST1-node"], "name": "python3"}
    child = {"pid": 102, "ppid": 101, "cwd": root + "/1", "starttime": "124",
             "argv": ["qemu-system-x86_64"], "name": "qemu"}
    prior = _eve_process_survivors([wrapper, child], "TST1", root, 999,
                                   node_names=("TST1-node",))
    select = lambda row, previous=prior, checker=999: _eve_process_survivors(
        [row], "TST1", root, checker, node_names=("TST1-node",),
        previously_owned=previous)
    assert [r["pid"] for r in select(wrapper)] == [101]
    for changed in (
        {"pid": 103}, {"starttime": "125"}, {"starttime": None}, {"starttime": ""},
        {"cwd": "/foreign"}, {"argv": ["qemu_wrapper", "-t", "tst1-NODE"]},
        {"argv": ["other", "-t", "TST1-node"]},
    ):
        assert select({**wrapper, **changed}) == []
    assert select(wrapper, checker=101) == []
    assert select(wrapper, [{**prior[0], "starttime": None}]) == []
    assert select({**wrapper, "starttime": None}, [{**prior[0], "starttime": None}]) == []
    assert select({**wrapper, "starttime": ""}, [{**prior[0], "starttime": ""}]) == []
    assert select(wrapper, [{**prior[0], "kind": "qemu"}]) == []
    assert select(wrapper, [prior[1]]) == []


def test_wrapper_target_uses_exact_live_node_name_when_available():
    root = "/opt/unetlab/tmp/2/lab-u"
    rows = [
        {"pid": 11, "ppid": 1, "cwd": "/", "argv": ["qemu_wrapper", "-t", "TST1-node"],
         "name": "python3"},
        {"pid": 12, "ppid": 11, "cwd": f"{root}/1",
         "argv": ["qemu-system-x86_64"], "name": "qemu-system-x86_64"},
        {"pid": 13, "ppid": 1, "cwd": "/", "argv": ["qemu_wrapper", "-t", "TST1-node-extra"],
         "name": "python3"},
        {"pid": 14, "ppid": 13, "cwd": f"{root}/2",
         "argv": ["qemu-system-x86_64"], "name": "qemu-system-x86_64"},
    ]
    rows_out = _eve_process_survivors(
        rows, "TST1", root, 999, node_names=("tst1-NODE",))
    assert [row["pid"] for row in rows_out] == [11, 12, 14]


def _partial_service(tmp_path, *, group_block="created", eve_evidence=True):
    partial_build_artifacts(tmp_path, group_block=group_block, eve=eve_evidence)
    service, log, eve, mist, orch, app = make(tmp_path)
    if not eve_evidence:
        eve.lab = None
        eve.runtime = False
    mist.site_rows = []
    mist.inv = []
    orch.apps = []
    orch.group_rows = []
    orch.preconfig_rows = [{"id": "96", "name": "TST1-EC01"},
                           {"id": "97", "name": "TST1-EC02"}]
    return service, log, eve, mist, orch, app


def test_partial_build_preview_lists_preconfigs_and_verifies_absent_planes(tmp_path):
    """AC1: preconfig+eve evidence only — the absent planes are PROVEN empty.

    Mist and the orchestrator group/appliance strands were never reached by the
    build, so the record carries no evidence for them.  Live state confirms
    nothing exists, so they are "nothing to remove" instead of refusals, and
    the two leaked preconfig rows are part of the teardown footprint.
    """
    service, log, _, _, orch, _ = _partial_service(tmp_path)
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest.pop("generated_utc")
    manifest_path.write_text(json.dumps(manifest))
    preview = service.preview("TST1")
    assert preview["refusals"] == []
    assert preview["planes"]["mist"]["absence"] == ABSENT_VERIFIED
    assert preview["planes"]["mist"]["absence_readback"]["matching_site_ids"] == []
    assert preview["planes"]["eve"]["absence"] is None      # eve evidence exists
    target = preview["planes"]["orchestrator"]
    assert target["group_absence"] == ABSENT_VERIFIED
    assert target["appliances_absence"] == ABSENT_VERIFIED
    assert target["preconfigs"] == [
        {"id": "96", "name": "TST1-EC01", "live_id": "96", "present": True},
        {"id": "97", "name": "TST1-EC02", "live_id": "97", "present": True},
    ]
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    assert service.view(job["job_id"])["status"] == "done"
    assert orch.preconfig_rows == []
    assert "orch.delete-preconfig:96" in log
    assert "orch.delete-preconfig:97" in log
    assert "eve.remove" in log                              # recorded lab removed
    assert not {"mist.unassign", "mist.delete-site", "orch.delete-appliance",
                "orch.delete-group"}.intersection(log)


def test_partial_build_refuses_when_same_named_mist_site_exists_live(tmp_path):
    service, _, _, mist, *_ = _partial_service(tmp_path)
    mist.site_rows = [{"id": "unexpected", "name": "Test-Taylor"}]
    assert any("live Mist site 'Test-Taylor' exists" in row["reason"]
               for row in service.preview("TST1")["refusals"])


def test_partial_build_refuses_when_group_exists_live(tmp_path):
    # No group evidence at all, but the group this site's build would have
    # created (`ctx.title` = "Test") is live: ambiguous, never "nothing to remove".
    service, _, _, _, orch, _ = _partial_service(tmp_path, group_block="absent")
    orch.group_rows = [{"id": "44.Network", "name": "Test",
                       "parentId": "6.Network"}]
    assert any("live orchestrator group 'Test' exists without build evidence"
               in row["reason"] for row in service.preview("TST1")["refusals"])


def test_partial_build_refuses_when_site_tagged_appliance_exists_live(tmp_path):
    service, _, _, _, orch, _ = _partial_service(tmp_path)
    orch.apps = [{"name": "box", "applianceInfo": {"site": "TST1-EC01"}}]
    assert any("live orchestrator appliance 'TST1-EC01'" in row["reason"]
               for row in service.preview("TST1")["refusals"])


def test_partial_build_refuses_when_unrecorded_tagged_preconfig_exists_live(tmp_path):
    service, _, _, _, orch, _ = _partial_service(tmp_path)
    orch.preconfig_rows.append({"id": "98", "name": "TST1-EC03"})
    assert any("live preconfig 'TST1-EC03'" in row["reason"]
               for row in service.preview("TST1")["refusals"])


def test_preconfig_stage_created_group_is_owned_and_deleted(tmp_path):
    # preconfig_ztp ENSURES the group before its first validate POST and records
    # `existed: false`, so the live group is build-attested even without an id
    # (orch_group, which records the id, never ran).
    service, log, _, _, orch, _ = _partial_service(tmp_path)
    orch.group_rows = [{"id": "44.Network", "name": "Test",
                       "parentId": "6.Network"}]
    job = run_confirmed(service)
    assert job["status"] == "done"
    assert log.count("orch.delete-group") == 1
    assert orch.group_rows == []


def test_preconfig_stage_group_that_predates_the_build_refuses(tmp_path):
    # `existed: true` means the group was there before this build: not ours.
    service, _, _, _, orch, _ = _partial_service(tmp_path, group_block="existing")
    orch.group_rows = [{"id": "44.Network", "name": "Test",
                       "parentId": "6.Network"}]
    assert any("is not attested as created by this build" in row["reason"]
               for row in service.preview("TST1")["refusals"])


def test_preconfig_remains_after_delete_is_a_plane_failure(tmp_path):
    service, _, _, _, orch, _ = _partial_service(tmp_path)
    orch.delete_preconfig = lambda preconfig_id: {"ignored": True}
    job = run_confirmed(service)
    assert job["planes"]["orchestrator"]["state"] == "failed"
    assert "preconfig 96 remained after delete" in job["planes"]["orchestrator"]["error"]


def test_absent_plane_appearing_after_preview_fails_closed(tmp_path):
    service, log, _, mist, *_ = _partial_service(tmp_path)
    assert service.preview("TST1")["refusals"] == []
    mist.site_rows.append({"id": "late", "name": "Test-Taylor"})
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    final = service.view(job["job_id"])
    assert final["planes"]["mist"]["state"] == "failed"
    assert not any(call.startswith("mist.") and "read" not in call for call in log)


def test_orchestrator_adapter_uses_exact_preconfig_paths():
    http = RecordingHttp()
    adapter = HttpOrchAdapter(http)
    adapter.preconfigs()
    adapter.delete_preconfig("96")
    assert http.calls == [
        ("GET", "/gms/appliance/preconfiguration"),
        ("DELETE", "/gms/appliance/preconfiguration?preconfigId=96"),
    ]


def test_partial_build_without_eve_evidence_verifies_lab_absent(tmp_path):
    service, log, *_ = _partial_service(tmp_path, eve_evidence=False)
    preview = service.preview("TST1")
    assert preview["planes"]["eve"]["absence"] == ABSENT_VERIFIED
    assert preview["planes"]["eve"]["lab_file"] is None
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    assert service.view(job["job_id"])["status"] == "done"
    assert "eve.remove" not in log
    assert "eve.remove-runtime" not in log


def test_stem_only_survivor_sweep_omits_runtime_cwd_match():
    adapter = object.__new__(SshEveAdapter)
    commands = []
    adapter._exec = lambda command: commands.append(command) or ""
    assert adapter.process_survivors("TST1", "") == []
    assert "readlink" not in commands[0]


@pytest.mark.parametrize(("scenario", "expected"), [
    ("same", "same"),
    ("reused", "exited"),
    ("absent", "exited"),
    ("hidden", None),
    ("pidfd-unavailable", None),
    ("missing-stat", None),
    ("malformed", None),
    ("unavailable", None),
])
def test_process_identity_requires_definitive_proc_evidence(tmp_path, monkeypatch, scenario, expected):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True,
                                    capture_output=True, timeout=timeout)
            return result.returncode, result.stdout, result.stderr

    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self" / "stat").write_text("available")
    if scenario not in ("absent", "hidden", "pidfd-unavailable", "unavailable"):
        (proc / "123").mkdir()
    if scenario in ("same", "reused", "malformed"):
        start = "456" if scenario == "same" else "789"
        stat = "123 (name with ) parens) " + " ".join(["S"] + ["0"] * 18 + [start])
        (proc / "123" / "stat").write_text("bad stat" if scenario == "malformed" else stat)
    if scenario == "unavailable":
        (proc / "self" / "stat").unlink()
    script = SshEveAdapter._process_identity_script().replace("/proc/", str(proc) + "/")
    if scenario == "absent":
        script = script.replace("pidfd = os.pidfd_open(int(pid))", "raise ProcessLookupError()")
    elif scenario == "hidden":
        script = script.replace("os.pidfd_open(int(pid))", 'os.open(os.devnull, os.O_RDONLY)')
    elif scenario == "pidfd-unavailable":
        script = script.replace("pidfd = os.pidfd_open(int(pid))", "raise OSError('unavailable')")
    monkeypatch.setattr(SshEveAdapter, "_process_identity_script", staticmethod(lambda: script))
    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()

    if expected is None:
        with pytest.raises(RuntimeError):
            adapter.process_identity(123, "456")
    else:
        assert adapter.process_identity(123, "456") == expected


def test_process_identity_rejects_ambiguous_readback():
    adapter = object.__new__(SshEveAdapter)
    adapter._exec = lambda command: ""
    with pytest.raises(RuntimeError, match="invalid EVE process identity readback"):
        adapter.process_identity(123, "456")
    with pytest.raises(ValueError, match="valid EVE process identity"):
        adapter.process_identity(123, None)


def test_stop_node_process_revalidates_starttime_and_terminates_only_match(tmp_path):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True,
                                    capture_output=True, timeout=timeout)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()
    runtime_root = tmp_path / "runtime"
    runtime_root.mkdir()

    def start_qemu():
        process = subprocess.Popen(
            ["qemu-system-x86_64", "30"], executable="/bin/sleep",
            cwd=runtime_root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                stat = Path(f"/proc/{process.pid}/stat").read_text()
                starttime = stat[stat.rfind(")") + 2:].split()[19]
                break
            except (FileNotFoundError, IndexError):
                time.sleep(0.01)
        else:
            process.kill()
            process.wait()
            pytest.fail("subprocess did not become visible in /proc")
        return process, {
            "pid": process.pid, "name": "qemu-system-x86_64",
            "starttime": starttime, "kind": "qemu", "target": "",
            "runtime_root": str(runtime_root), "cwd": str(runtime_root),
        }

    process, evidence = start_qemu()
    try:
        stale = {**evidence, "starttime": str(int(evidence["starttime"]) + 1)}
        with pytest.raises(RuntimeError, match="start time changed"):
            adapter.stop_node_process(process.pid, stale)
        assert process.poll() is None

        adapter.stop_node_process(process.pid, evidence)
        process.wait(timeout=3)
        assert process.returncode is not None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


@pytest.mark.parametrize("rooted", [False, True])
def test_stop_node_process_requires_rooted_cwd_for_childless_wrapper(tmp_path, rooted):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True,
                                    capture_output=True, timeout=timeout)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()
    root = tmp_path / "runtime"
    root.mkdir()
    wrapper = tmp_path / "qemu_wrapper"
    wrapper.write_text("import time\ntime.sleep(30)\n")
    cwd = root if rooted else tmp_path
    process = subprocess.Popen(
        ["python3", str(wrapper), "-t", "TST1-node"], cwd=cwd,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        stat = Path(f"/proc/{process.pid}/stat").read_text()
        evidence = {
            "pid": process.pid, "starttime": stat[stat.rfind(")") + 2:].split()[19],
            "kind": "wrapper", "target": "TST1-node",
            "runtime_root": str(root), "cwd": str(cwd),
        }
        with pytest.raises(RuntimeError, match="wrapper target changed"):
            adapter.stop_node_process(process.pid, {**evidence, "target": "TST1-other"})
        if rooted:
            adapter.stop_node_process(process.pid, evidence)
            process.wait(timeout=3)
            assert process.returncode is not None
        else:
            with pytest.raises(RuntimeError, match="wrapper has no QEMU child"):
                adapter.stop_node_process(process.pid, evidence)
            assert process.poll() is None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


@pytest.fixture
def local_wrapper(tmp_path):
    class LocalClient:
        def exec(self, command, timeout):
            result = subprocess.run(command, shell=True, text=True,
                                    capture_output=True, timeout=timeout)
            return result.returncode, result.stdout, result.stderr

    adapter = object.__new__(SshEveAdapter)
    adapter.client = LocalClient()
    root = tmp_path / "runtime"
    root.mkdir()
    wrapper = tmp_path / "qemu_wrapper"
    wrapper.write_text(
        "import signal, sys, time\n"
        "if sys.argv[3] == 'ignore': signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print('ready', flush=True)\n"
        "time.sleep(30)\n"
    )
    processes = []

    def start(ignore_term=True):
        process = subprocess.Popen(
            ["python3", str(wrapper), "-t", "TST1-node",
             "ignore" if ignore_term else "default"],
            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        processes.append(process)
        assert process.stdout.readline().strip() == "ready"
        stat = Path(f"/proc/{process.pid}/stat").read_text()
        evidence = {
            "pid": process.pid, "starttime": stat[stat.rfind(")") + 2:].split()[19],
            "kind": "wrapper", "target": "TST1-node",
            "runtime_root": str(root), "cwd": str(root),
        }
        return adapter, process, evidence

    yield start
    for process in processes:
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()


def _unreadable_after_validation_script(monkeypatch):
    script = SshEveAdapter._stop_node_process_script()
    original = "def read_process():\n"
    assert script.count(original) == 1
    script = script.replace(
        original,
        "read_count = 0\n"
        "def read_process():\n"
        "    global read_count\n"
        "    read_count += 1\n"
        "    if read_count > 1: raise OSError('injected /proc failure')\n",
    )
    monkeypatch.setattr(SshEveAdapter, "_stop_node_process_script",
                        staticmethod(lambda: script))
    return script


@pytest.mark.parametrize("ignore_term", [False, True])
def test_stop_node_process_confirms_exit_when_proc_unreadable(
        local_wrapper, monkeypatch, ignore_term):
    adapter, process, evidence = local_wrapper(ignore_term)
    _unreadable_after_validation_script(monkeypatch)

    adapter.stop_node_process(process.pid, evidence)
    process.wait(timeout=3)
    assert process.returncode == (-9 if ignore_term else -15)


def test_stop_node_process_fails_when_exit_unconfirmed(local_wrapper, monkeypatch):
    adapter, process, evidence = local_wrapper()
    script = _unreadable_after_validation_script(monkeypatch)
    assert script.count("send_signal(signal.SIGKILL)") == 1
    script = script.replace("send_signal(signal.SIGKILL)", "pass")
    monkeypatch.setattr(SshEveAdapter, "_stop_node_process_script",
                        staticmethod(lambda: script))

    with pytest.raises(RuntimeError, match="could not confirm process exit"):
        adapter.stop_node_process(process.pid, evidence)
    assert process.poll() is None


@pytest.mark.parametrize("poll_result", [
    "raise OSError('injected poll failure')",
    "events = [(pidfd, select.POLLERR)]",
    "events = [(pidfd, select.POLLNVAL)]",
])
def test_stop_node_process_fails_on_pidfd_poll_error(
        local_wrapper, monkeypatch, poll_result):
    adapter, process, evidence = local_wrapper()
    script = _unreadable_after_validation_script(monkeypatch)
    original = "events = poller.poll(max(1, int(remaining * 1000)))"
    assert script.count(original) == 1
    script = script.replace(original, poll_result)
    monkeypatch.setattr(SshEveAdapter, "_stop_node_process_script",
                        staticmethod(lambda: script))

    with pytest.raises(RuntimeError, match="pidfd poll error"):
        adapter.stop_node_process(process.pid, evidence)
    assert process.poll() is None


# ---------------------------------------------------------------------------
# Issue #241 review regressions (all offline).

def _write_registry_record(tmp_path: Path, *, build_id: str, code: str,
                           out_dir: Path, started_utc: str,
                           site_instance_id: str | None = None) -> Path:
    builds_dir = tmp_path / "builds"
    builds_dir.mkdir(parents=True, exist_ok=True)
    record: dict[str, object] = {
        "build_id": build_id, "code": code, "lane": "preconfig_ztp",
        "status": "ok", "dry_run": False, "started_utc": started_utc,
        "finished_utc": started_utc, "stages": [], "artifacts": [],
        "error": None, "out_dir": str(out_dir),
    }
    if site_instance_id is not None:
        record["site_instance_id"] = site_instance_id
    path = builds_dir / f"{build_id}.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return path


def _write_mist_artifact(build: Path, site_id: str = "mist-site",
                         macs: list[str] | None = None) -> None:
    build.mkdir(parents=True, exist_ok=True)
    (build / "mist-site-execute.json").write_text(json.dumps({
        "site": {"name": "Test-Taylor", "site_id": site_id},
        "inventory": {"site_id": site_id,
                      "assigned_macs": list(macs or ["aabbccddee01"])},
    }), encoding="utf-8")


def _write_registration_artifact(build: Path, *, nepk: str = "22.NE",
                                 portal: str = "portal-1",
                                 serial: str = "0011",
                                 tag: str = "TST1-EC01",
                                 appliance: str = "ec01") -> None:
    build.mkdir(parents=True, exist_ok=True)
    (build / "ecv-register-execute.json").write_text(json.dumps({
        "code": "TST1",
        "appliances": [{
            "appliance": appliance, "name": f"TST1-{appliance.upper()}",
            "hostname": "Test-EC01", "tag": tag, "nePk": nepk,
            "portalObjectId": portal, "groupId": "22.Network",
            "serial": serial,
        }],
    }), encoding="utf-8")


def _write_group_artifact(build: Path, group_id: str = "22.Network") -> None:
    build.mkdir(parents=True, exist_ok=True)
    (build / "group-execute.json").write_text(json.dumps({
        "lane": "preconfig_ztp",
        "group": {"name": "Test", "parentId": "6.Network",
                  "id": group_id, "existing": False},
        "approvals": [],
    }), encoding="utf-8")


_DESTRUCTIVE = {
    "eve.unmount", "eve.remove", "eve.remove-runtime", "mist.unassign",
    "mist.delete-inventory", "mist.delete-template", "mist.delete-site",
    "orch.delete-appliance", "orch.delete-group", "orch.deny:disc-old",
    "orch.delete-preconfig:96", "orch.delete-preconfig:97",
    "app.delete",
}


# --- P0-1: conflicting duplicate inventory rows -----------------------------
def _conflicting_inventory_rows():
    return [
        {"mac": "aa:bb:cc:dd:ee:01", "site_id": "mist-site",
         "name": "edge-1", "serial": "0011"},
        {"mac": "aa-bb-cc-dd-ee-01", "site_id": "other-site",
         "name": "edge-1", "serial": "0011"},
        {"mac": "aabbccddee01", "site_id": "mist-site",
         "name": "edge-1", "serial": "0011"},
    ]


def test_conflicting_duplicate_inventory_rows_refuse_preview_without_writes(
        tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    mist.inv = _conflicting_inventory_rows()

    preview = service.preview("TST1")
    reasons = [row["reason"] for row in preview["refusals"]]

    assert any("conflicting duplicate inventory rows" in reason
               and "aabbccddee01" in reason and "other-site" in reason
               for reason in reasons), reasons
    with pytest.raises(PermissionError):
        service.start("TST1", "TST1", actor="tester", background=False)
    assert not _DESTRUCTIVE.intersection(log)


def test_conflicting_duplicate_inventory_rows_stop_at_preflight(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    assert service.preview("TST1")["refusals"] == []
    mist.inv = _conflicting_inventory_rows()

    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    final = service.view(job["job_id"])

    assert final["planes"]["mist"]["state"] == "failed"
    error = final["planes"]["mist"]["error"]
    assert "conflicting duplicate inventory rows" in error
    assert "aabbccddee01" in error and "other-site" in error
    assert not {"mist.unassign", "mist.delete-inventory",
                "mist.delete-site"}.intersection(log)


def test_conflicting_duplicate_inventory_rows_before_bound_delete(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    assert service.preview("TST1")["refusals"] == []

    def unassign(site_id, macs):
        log.append("mist.unassign")
        mist.inv.extend([
            {"mac": "aa:bb:cc:dd:ee:01", "site_id": "other-site",
             "name": "edge-1", "serial": "0011"},
        ])
        return {"ok": True}

    mist.unassign = unassign
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    final = service.view(job["job_id"])

    assert final["planes"]["mist"]["state"] == "failed"
    assert "conflicting duplicate inventory rows" in final["planes"]["mist"]["error"]
    assert "mist.delete-inventory" not in log
    assert "mist.delete-site" not in log


def test_conflicting_duplicate_inventory_rows_before_remaining_delete(tmp_path):
    service, log, _, mist, *_ = make(tmp_path, evidence=ownership())
    assert service.preview("TST1")["refusals"] == []
    original_inventory = mist.inventory
    state = {"armed": False, "reads": 0}

    def inventory(site_id=None):
        if state["armed"]:
            state["reads"] += 1
            # 1 = verify-unassign, 2 = pre-delete readback.
            if state["reads"] == 2:
                mist.inv = [
                    {"mac": "aa:bb:cc:dd:ee:01", "site_id": "",
                     "name": "edge-1", "serial": "0011"},
                    {"mac": "aabbccddee01", "site_id": "other-site",
                     "name": "edge-1", "serial": "0011"},
                ]
        return original_inventory(site_id)

    original_unassign = mist.unassign

    def unassign(site_id, macs):
        state["armed"] = True
        return original_unassign(site_id, macs)

    mist.inventory = inventory
    mist.unassign = unassign
    job = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(job["job_id"])
    final = service.view(job["job_id"])

    assert final["planes"]["mist"]["state"] == "failed"
    assert "conflicting duplicate inventory rows" in final["planes"]["mist"]["error"]
    assert "mist.delete-inventory" not in log
    assert "mist.delete-site" not in log


# --- P0-2: registration evidence independent of Mist ------------------------
@pytest.mark.parametrize("explicit_mist", [False, True])
def test_registration_evidence_survives_without_mist_artifacts(
        tmp_path, explicit_mist):
    evidence = None
    if explicit_mist:
        evidence = {"mist": {
            "site_id": "mist-site", "macs": ["aabbccddee01"],
            "devices": [{"kind": "ec-v", "mac": "aabbccddee01",
                         "name": "TST1-EC01", "serial": "0011"}],
        }}
    service, log, eve, mist, orch, _ = make(tmp_path, evidence=evidence)
    eve.lab = None
    eve.runtime = False
    build = tmp_path / "builds" / "TST1-20260101T000000Z"
    _write_registration_artifact(build)
    _write_group_artifact(build)
    if explicit_mist:
        mist.site_rows = [{"id": "mist-site", "name": "Test-Taylor"}]
        mist.inv = [{"mac": "aabbccddee01", "site_id": "mist-site",
                     "name": "TST1-EC01", "serial": "0011"}]
    else:
        mist.site_rows = []
        mist.inv = []

    preview = service.preview("TST1")

    assert preview["refusals"] == []
    assert preview["planes"]["orchestrator"]["appliances"] == [{
        "name": "ec01", "nePk": "22.NE", "portal_object_id": "portal-1",
        "serial": "0011", "tag": "TST1-EC01", "group_id": "22.Network",
    }]
    job = run_confirmed(service)
    assert job["status"] == "done"
    assert "orch.delete-appliance" in log


def test_newer_partial_build_registration_is_not_replaced_by_old_snapshot(
        tmp_path):
    service, log, eve, mist, orch, _ = make(
        tmp_path,
        evidence={"mist": {
            "site_id": "mist-site", "macs": ["aabbccddee01"],
            "devices": [{"kind": "ec-v", "mac": "aabbccddee01",
                         "name": "TST1-EC01", "serial": "0011"}],
        }},
    )
    eve.lab = None
    eve.runtime = False
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["generated_utc"] = "2026-06-01T00:00:00Z"
    manifest_path.write_text(json.dumps(manifest))

    old = tmp_path / "builds" / "TST1-20260601T000001Z"
    _write_mist_artifact(old)
    _write_registration_artifact(old, nepk="83.NE", portal="portal-old",
                                 serial="0011")
    new = tmp_path / "builds" / "TST1-20260601T000002Z"
    _write_registration_artifact(new, nepk="99.NE", portal="portal-new",
                                 serial="0022")
    _write_group_artifact(new)

    orch.apps = [{"name": "TST1-EC01", "nePk": "99.NE",
                  "portalObjectId": "portal-new", "groupId": "22.Network"}]
    orch.group_rows = [{"id": "22.Network", "name": "Test"}]
    mist.site_rows = [{"id": "mist-site", "name": "Test-Taylor"}]
    mist.inv = [{"mac": "aabbccddee01", "site_id": "mist-site",
                 "name": "TST1-EC01", "serial": "0011"}]

    preview = service.preview("TST1")

    assert preview["refusals"] == []
    assert [row["portal_object_id"] for row in
            preview["planes"]["orchestrator"]["appliances"]] == ["portal-new"]
    assert [row.get("serial") for row in
            preview["planes"]["mist"]["devices"]] == ["0011"]


# --- P0-3: resume authorization covers tags and preconfig identities --------
def _create_failed_job(service) -> Path:
    preview = service.preview("TST1", actor="tester")
    assert preview["refusals"] == []
    job = service.start("TST1", "TST1", actor="tester", background=False)
    path = Path(job["job_dir"]) / "teardown.json"
    stored = json.loads(path.read_text())
    stored["status"] = "failed"
    path.write_text(json.dumps(stored, indent=2, sort_keys=True) + "\n")
    return path


def test_resume_refuses_appliance_tag_change_without_mutating_job(tmp_path):
    evidence = ownership()
    evidence["orchestrator"]["appliances"][0].update({
        "tag": "OLD-EC01", "serial": "0011"})
    service, log, _, mist, orch, *_ = make(tmp_path, evidence=evidence)
    path = _create_failed_job(service)

    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["decommission_ownership"]["orchestrator"]["appliances"][0]["tag"] = (
        "NEW-EC01")
    manifest_path.write_text(json.dumps(manifest))
    orch.discovered_rows = [{
        "id": "disc-old", "applianceInfo": {"serial": "ZZZ", "site": "OLD-EC01"},
        "hostName": "oldbox", "nePk": "999.NE",
    }]

    fresh = service.preview("TST1", actor="tester")
    assert fresh["refusals"] == []
    assert fresh["planes"]["orchestrator"]["discovered"] == []
    before = path.read_bytes()
    cut = len(log)

    with pytest.raises(PermissionError, match="orchestrator appliances"):
        service.start("TST1", "TST1", actor="tester", background=False)

    assert path.read_bytes() == before
    assert not any(call.startswith("orch.deny:")
                   for call in log[cut:])
    assert not _DESTRUCTIVE.intersection(log[cut:])


@pytest.mark.parametrize("new_preconfig", [
    {"id": "97", "name": "TST1-EC01"},
    {"id": "96", "name": "TST1-EC02"},
    {"id": "97", "name": "TST1-EC02"},
])
def test_resume_refuses_preconfig_identity_change_without_mutating_job(
        tmp_path, new_preconfig):
    evidence = ownership()
    evidence["preconfigs"] = [{"id": "96", "name": "TST1-EC01"}]
    service, log, _, mist, orch, *_ = make(tmp_path, evidence=evidence)
    orch.preconfig_rows = [{"id": "96", "name": "TST1-EC01"}]
    path = _create_failed_job(service)

    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["decommission_ownership"]["preconfigs"] = [new_preconfig]
    manifest_path.write_text(json.dumps(manifest))
    orch.preconfig_rows = [new_preconfig]

    fresh = service.preview("TST1", actor="tester")
    assert fresh["refusals"] == []
    before = path.read_bytes()
    cut = len(log)

    with pytest.raises(PermissionError, match="orchestrator preconfigs"):
        service.start("TST1", "TST1", actor="tester", background=False)

    assert path.read_bytes() == before
    assert not _DESTRUCTIVE.intersection(log[cut:])


# --- P1-4: build registry instance membership and collision dirs ------------
def test_registry_full_precision_includes_truncated_build_directory(tmp_path):
    evidence = ownership()
    evidence.pop("mist")
    service, log, eve, mist, orch, _ = make(tmp_path, evidence=evidence)
    eve.lab = None
    eve.runtime = False
    orch.apps = []
    orch.group_rows = []
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["generated_utc"] = "2026-06-01T12:00:00.500000+00:00"
    manifest_path.write_text(json.dumps(manifest))
    build = tmp_path / "builds" / "TST1-20260601T120000Z"
    _write_mist_artifact(build)
    _write_registry_record(
        tmp_path, build_id="build001", code="TST1", out_dir=build,
        started_utc="2026-06-01T12:00:00.800000+00:00")

    preview = service.preview("TST1")

    assert preview["refusals"] == []
    assert preview["planes"]["mist"]["macs"] == ["aabbccddee01"]


@pytest.mark.parametrize("with_registry", [False, True])
def test_collision_suffixed_build_directory_is_included(
        tmp_path, with_registry):
    evidence = ownership()
    evidence.pop("mist")
    service, log, eve, mist, orch, _ = make(tmp_path, evidence=evidence)
    eve.lab = None
    eve.runtime = False
    orch.apps = []
    orch.group_rows = []
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["generated_utc"] = (
        "2026-06-01T12:00:01.200000+00:00" if with_registry
        else "2026-06-01T12:00:01Z")
    manifest_path.write_text(json.dumps(manifest))
    build = tmp_path / "builds" / "TST1-20260601T120001Z-1234abcd"
    _write_mist_artifact(build)
    if with_registry:
        _write_registry_record(
            tmp_path, build_id="build002", code="TST1", out_dir=build,
            started_utc="2026-06-01T12:00:01.800000+00:00")

    preview = service.preview("TST1")

    assert preview["refusals"] == []
    assert preview["planes"]["mist"]["macs"] == ["aabbccddee01"]


def test_ambiguous_timestamp_precision_fails_closed(tmp_path):
    evidence = ownership()
    evidence.pop("mist")
    service, log, eve, mist, orch, _ = make(tmp_path, evidence=evidence)
    eve.lab = None
    eve.runtime = False
    orch.apps = []
    orch.group_rows = []
    manifest_path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["generated_utc"] = "2026-06-01T12:00:00.500000+00:00"
    manifest_path.write_text(json.dumps(manifest))
    build = tmp_path / "builds" / "TST1-20260601T120000Z"
    _write_mist_artifact(build)

    preview = service.preview("TST1")
    reasons = [row["reason"] for row in preview["refusals"]]

    assert any("ambiguous ownership evidence" in reason
               and "site instance cannot be established" in reason
               for reason in reasons), reasons
    assert preview["planes"]["mist"]["macs"] == []
    assert not _DESTRUCTIVE.intersection(log)
    with pytest.raises(PermissionError):
        service.start("TST1", "TST1", actor="tester", background=False)
    assert not _DESTRUCTIVE.intersection(log)


# --- P1-5: saved-site edit preserves the site instance ----------------------
def _api_site_payload(**overrides):
    base = {
        "name": "Riverbend", "code": "RVB1",
        "address": "42 Canal Rd, Riverbend, OH", "country_code": "US",
        "timezone": "America/New_York", "lat": 39.5, "lng": -84.2,
        "notes": "", "lan_cidr": "192.168.40.0/24", "vlan": 40,
        "edge_ha": True, "hpe_sse": True, "mist_onboarding": True,
        "ids_mode": "ips_lookaside", "advanced_security_license": True,
        "template_groups": ["Default Template Group", "SEC",
                            "PEER-PRIORITY"],
        "region": "NorthAmerica", "base_license_tier": "Unlimited",
        "wan_labels": {"ec01": "18,19", "ec02": "19,18"},
        "vrrp": {"instances": [
            {"side": "lan", "vlan": 40, "vip": "192.168.40.1"}]},
    }
    base.update(overrides)
    return base


def _decommission_service_for(tmp_path, log):
    eve = Eve(log)
    eve.lab = None
    eve.runtime = False
    mist = Mist(log)
    mist.site_rows = [{"id": "mist-site", "name": "Riverbend"}]
    mist.inv = [{"mac": "aa:bb:cc:dd:ee:01", "site_id": "mist-site"}]
    orch = Orch(log)
    orch.apps = []
    orch.group_rows = []
    orch.preconfig_rows = []
    orch.discovered_rows = []
    orch.denied_rows = []
    app = App(log)
    return DecommissionService(
        tmp_path, Adapters(eve, mist, orch, app),
        now=lambda: 1000.0, sleep=lambda _: None,
        orch_poll_interval=0, orch_poll_budget=10,
        discovery_quiet_seconds=0.0, discovery_poll_interval=0.0,
        discovery_poll_budget=10,
    )


def test_saved_site_edit_preserves_instance_and_recreation_excludes_old(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    from app import builds

    class DummyThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            pass

    monkeypatch.setattr(builds.threading, "Thread", DummyThread)
    builds._BUILDS.clear()

    with TestClient(main.app) as client:
        assert client.post("/api/sites", json={
            "sites": [_api_site_payload()]}).status_code == 200
        first = client.post("/api/build", json={"code": "RVB1"})
        assert first.status_code == 200, first.text
        first_id = first.json()["build_id"]
        registry = tmp_path / "builds" / f"{first_id}.json"
        record = json.loads(registry.read_text())
        instance_id = record.get("site_instance_id")
        assert instance_id
        out_dir = Path(record["out_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)
        # Start time far in the future so timestamp filtering alone would
        # always include old artifacts; membership must be identity-bound.
        record["started_utc"] = "2099-01-01T00:00:00+00:00"
        registry.write_text(json.dumps(record, indent=2) + "\n")
        (out_dir / "mist-site-execute.json").write_text(json.dumps({
            "site": {"name": "Riverbend", "site_id": "mist-site"},
            "inventory": {"site_id": "mist-site",
                          "assigned_macs": ["aabbccddee01"]},
        }))

        service = _decommission_service_for(tmp_path, [])
        before = service.preview("RVB1")
        assert before["refusals"] == []
        assert before["planes"]["mist"]["macs"] == ["aabbccddee01"]

        edit = client.put("/api/sites/RVB1", json={
            "sites": [_api_site_payload(notes="edited")]})
        assert edit.status_code == 200, edit.text
        builds._BUILDS[first_id]["status"] = "ok"
        second = client.post("/api/build", json={"code": "RVB1"})
        assert second.status_code == 200, second.text
        second_record = json.loads(
            (tmp_path / "builds" / f"{second.json()['build_id']}.json").read_text())
        assert second_record.get("site_instance_id") == instance_id

        after = service.preview("RVB1")
        assert after["refusals"] == []
        assert after["planes"]["mist"]["macs"] == ["aabbccddee01"]
        assert after["planes"]["mist"]["site"]["id"] == "mist-site"
        job = service.start("RVB1", "RVB1", actor="tester", background=False)
        service.run(job["job_id"])
        assert service.view(job["job_id"])["status"] == "done"

        assert client.delete("/api/sites/RVB1").status_code == 200
        assert client.post("/api/sites", json={
            "sites": [_api_site_payload(notes="recreated")]}).status_code == 200
        builds._BUILDS[second.json()["build_id"]]["status"] = "ok"
        third = client.post("/api/build", json={"code": "RVB1"})
        assert third.status_code == 200, third.text
        third_record = json.loads(
            (tmp_path / "builds" / f"{third.json()['build_id']}.json").read_text())
        assert third_record.get("site_instance_id")
        assert third_record["site_instance_id"] != instance_id

        # The old instance's artifacts still exist on disk with a future
        # timestamp; the live Mist site must not be claimed by them.
        service.adapters.mist.site_rows = [
            {"id": "mist-site", "name": "Riverbend"}]
        recreated = service.preview("RVB1")
        reasons = [row["reason"] for row in recreated["refusals"]]
        assert recreated["planes"]["mist"]["macs"] == []
        assert any("live Mist site 'Riverbend' exists without build evidence"
                   in reason for reason in reasons), reasons
    builds._BUILDS.clear()


def test_presidecar_build_survives_first_edit(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch):
    """A pre-sidecar site's legacy identity survives the first edit.

    Regression for the Codex P2 finding on PR #243: a build started before
    any save/edit seeds its registry record with the legacy fallback
    identity (``legacy-utc:<generated_utc>``); the first subsequent edit
    must seed the sidecar with that same identity, not a fresh UUID, or
    the build's artifacts fall outside the instance boundary and the
    live resources cannot be decommissioned.
    """
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    from app import builds, instances

    class DummyThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            pass

    monkeypatch.setattr(builds.threading, "Thread", DummyThread)
    builds._BUILDS.clear()

    with TestClient(main.app) as client:
        assert client.post("/api/sites", json={
            "sites": [_api_site_payload()]}).status_code == 200
        # Simulate a pre-upgrade record: the manifest predates sidecars.
        sidecar = tmp_path / "sites" / ".instances" / "RVB1.json"
        assert sidecar.is_file()
        sidecar.unlink()
        manifest = json.loads(
            (tmp_path / "sites" / "RVB1.json").read_text())
        legacy_id = f"legacy-utc:{manifest['generated_utc']}"

        first = client.post("/api/build", json={"code": "RVB1"})
        assert first.status_code == 200, first.text
        first_record = json.loads(
            (tmp_path / "builds" / f"{first.json()['build_id']}.json").read_text())
        assert first_record.get("site_instance_id") == legacy_id
        assert instances.read_instance(tmp_path, "RVB1") is None

        edit = client.put("/api/sites/RVB1", json={
            "sites": [_api_site_payload(notes="first edit")]})
        assert edit.status_code == 200, edit.text
        seeded = instances.read_instance(tmp_path, "RVB1")
        assert seeded is not None
        assert seeded["instance_id"] == legacy_id

        builds._BUILDS[first.json()["build_id"]]["status"] = "ok"
        # Distinct second-precision out_dir stamps: a same-second second
        # build would collide with the first build's directory.
        time.sleep(1.2)
        second = client.post("/api/build", json={"code": "RVB1"})
        assert second.status_code == 200, second.text
        second_record = json.loads(
            (tmp_path / "builds" / f"{second.json()['build_id']}.json").read_text())
        assert second_record.get("site_instance_id") == legacy_id

        out_dir = Path(first_record["out_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "mist-site-execute.json").write_text(json.dumps({
            "site": {"name": "Riverbend", "site_id": "mist-site"},
            "inventory": {"site_id": "mist-site",
                          "assigned_macs": ["aabbccddee01"]},
        }))
        service = _decommission_service_for(tmp_path, [])
        after = service.preview("RVB1")
        assert after["refusals"] == [], after["refusals"]
        assert after["planes"]["mist"]["macs"] == ["aabbccddee01"]
    builds._BUILDS.clear()


def test_teardown_and_build_share_admission_and_durable_reservation(tmp_path):
    from app import storage

    service, *_ = make(tmp_path, evidence=ownership())
    assert not service.preview("TST1")["refusals"]
    with storage.guard(tmp_path, "TST1", lifecycle=True):
        with pytest.raises(PermissionError, match="already running"):
            service.start("TST1", "TST1", actor="tester", background=False)
    assert not service.list()
    job = service.start("TST1", "TST1", actor="tester", background=False)
    with pytest.raises(storage.SiteConflict, match="decommission active"):
        with storage.guard(tmp_path, "TST1"):
            pytest.fail("reserved site admitted a writer")
    service.run(job["job_id"])
    assert service.view(job["job_id"])["status"] == "done"
    with storage.guard(tmp_path, "TST1"):
        pass


@pytest.mark.parametrize("fresh", [False, True])
@pytest.mark.parametrize("legacy", [False, True])
def test_resume_after_record_unlink(tmp_path, fresh, legacy):
    from app import instances
    from app.decommission import FileAppAdapter

    service, *_ = make(tmp_path, evidence=ownership())
    instances.create_instance(tmp_path, "TST1")

    class InterruptedDelete(FileAppAdapter):
        def delete(self, code):
            super().delete(code)
            raise RuntimeError("interrupted after unlink")

    service.adapters.app = InterruptedDelete(tmp_path / "sites")
    service.preview("TST1")
    job = service.start("TST1", "TST1", actor="tester", background=False)
    job.pop("retain_definition")
    if legacy:
        digest = job.pop("instance_digest")
    service._save(job)
    first = run_confirmed(service)
    assert not (tmp_path / "sites/TST1.json").exists()
    assert instances.read_instance(tmp_path, "TST1") is not None
    if legacy:
        assert first["job_id"] == job["job_id"]
        assert first["instance_digest"] == digest
    assert first["planes"]["site_builder"]["state"] == "failed"
    if fresh:
        service._previews.clear()
        assert not service.preview("TST1")["planes"]["site_builder"]["present"]
    resumed = service.start("TST1", "TST1", actor="tester", background=False)
    assert resumed["job_id"] == first["job_id"]
    service.run(resumed["job_id"])
    assert service.view(first["job_id"])["status"] == "done"
    assert instances.read_instance(tmp_path, "TST1") is None


def test_teardown_resume_rejects_replacement_instance(tmp_path):
    from app import instances

    service, *_ = make(tmp_path, evidence=ownership())
    instances.create_instance(tmp_path, "TST1")
    service.preview("TST1")
    service.start("TST1", "TST1", actor="tester", background=False)
    instances.create_instance(tmp_path, "TST1")
    service.preview("TST1")
    with pytest.raises(PermissionError, match="changed"):
        service.start("TST1", "TST1", actor="tester", background=False)


def test_deleted_manifest_cannot_authorize_new_teardown(tmp_path):
    service, *_ = make(tmp_path, evidence=ownership())
    service.preview("TST1")
    (tmp_path / "sites/TST1.json").unlink()
    with pytest.raises(PermissionError, match="deleted"):
        service.start("TST1", "TST1", actor="tester", background=False)
    with pytest.raises(LookupError):
        service.preview("TST1")
    assert not service.list()


def test_verified_teardown_keeps_saved_definition_and_rotates_instance(tmp_path, monkeypatch):
    from app import instances
    from app.decommission import FileAppAdapter

    service, log, *_ = make(tmp_path, evidence=ownership())
    service.adapters.app = FileAppAdapter(tmp_path / "sites")
    old = instances.create_instance(tmp_path, "TST1")
    path = tmp_path / "sites" / "TST1.json"
    manifest = json.loads(path.read_text())
    manifest["appliance_macs"] = {"ec01": "aabbccddee01"}
    path.write_text(json.dumps(manifest))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr(main, "_decommission_service", lambda: service)

    job = run_confirmed(service)

    assert job["status"] == "done"
    assert path.is_file()
    saved = json.loads(path.read_text())
    assert saved["site"] == manifest["site"]
    assert "appliance_macs" not in saved
    assert "decommission_ownership" not in saved
    assert instances.read_instance(tmp_path, "TST1")["instance_id"] != old["instance_id"]
    assert "app.delete" not in log
    client = TestClient(main.app)
    assert client.get("/api/sites").json()["sites"][0]["status"] == "decommissioned"
    assert client.delete("/api/sites/TST1").status_code == 200
    assert service.view(job["job_id"])["status"] == "done"


@pytest.mark.parametrize("after_write", [False, True])
def test_retirement_recovers_interrupted_local_transition(tmp_path, monkeypatch, after_write):
    from app import instances, storage, validate

    service, *_ = make(tmp_path, evidence=ownership())
    instances.create_instance(tmp_path, "TST1")
    path = tmp_path / "sites/TST1.json"
    manifest = json.loads(path.read_text())
    manifest["lan"] = {"cidr": "192.168.40.0/24", "vlan": 40}
    path.write_text(json.dumps(manifest))
    write = instances._write_instance

    def interrupted(*args, **kwargs):
        if after_write:
            write(*args, **kwargs)
        raise OSError("interrupted local transition")

    monkeypatch.setattr(instances, "_write_instance", interrupted)
    failed = run_confirmed(service)
    assert failed["status"] == "failed"
    assert not instances.is_decommissioned(tmp_path, "TST1")
    assert validate.load_saved_index(tmp_path)[0]["cidr"] == "192.168.40.0/24"
    with pytest.raises(storage.SiteConflict, match="decommission active"):
        with storage.guard(tmp_path, "TST1"):
            pass
    monkeypatch.setattr(instances, "_write_instance", write)
    service._previews.clear()
    assert service.preview("TST1")["resume_id"] == failed["job_id"]
    resumed = service.start("TST1", "TST1", actor="tester", background=False)
    service.run(resumed["job_id"])
    assert service.view(resumed["job_id"])["status"] == "done"
    assert instances.is_decommissioned(tmp_path, "TST1")
    assert validate.load_saved_index(tmp_path)[0]["cidr"] is None


def test_failed_teardown_preserves_definition_and_reservations(tmp_path):
    from app import instances, validate

    service, *_ = make(tmp_path, evidence=ownership(), eve=Eve([], sticky=True))
    path = tmp_path / "sites/TST1.json"
    manifest = json.loads(path.read_text())
    manifest["lan"] = {"cidr": "192.168.40.0/24", "vlan": 40}
    path.write_text(json.dumps(manifest))
    before = path.read_bytes()
    job = run_confirmed(service)
    assert job["status"] == "failed"
    assert path.read_bytes() == before
    assert not instances.is_decommissioned(tmp_path, "TST1")
    assert validate.load_saved_index(tmp_path)[0]["vlan"] == 40


def test_interrupted_retirement_never_restores_deleted_manifest(tmp_path, monkeypatch):
    from app import instances

    service, *_ = make(tmp_path, evidence=ownership())
    instances.create_instance(tmp_path, "TST1")
    def interrupted(*args, **kwargs):
        raise OSError("interrupted")
    monkeypatch.setattr(instances, "_write_instance", interrupted)
    job = run_confirmed(service)
    assert job["status"] == "failed"
    path = tmp_path / "sites/TST1.json"
    path.unlink()
    service.run(job["job_id"])
    assert service.view(job["job_id"])["status"] == "failed"
    assert not path.exists()


def test_retired_instance_does_not_bootstrap_old_orchestrator_registration(tmp_path):
    from app.options import OptionsService
    from app import instances

    service, *_ = make(tmp_path, evidence=ownership())
    instances.create_instance(tmp_path, "TST1")
    path = tmp_path / "sites/TST1.json"
    manifest = json.loads(path.read_text())
    manifest["lan"] = {"cidr": "192.168.40.0/24", "vlan": 40}
    path.write_text(json.dumps(manifest))
    assert run_confirmed(service)["status"] == "done"
    claim = {"source": "orchestrator", "site_code": "TST1",
             "label": "Test-Taylor-EC01", "cidr": "192.168.40.0/24",
             "registration": ["22.NE", "old-serial", "test-taylor-ec01"]}
    states = {"unifi": {"status": "live", "data": {"networks": []}},
              "lans": {"status": "live", "data": {
                  "claims": [claim], "codes": [claim], "complete": True}}}
    evidence = OptionsService().lan_evidence(tmp_path, states, include_code_registration=True)
    assert "owner_code" not in evidence["code_claims"][0]
    assert not evidence["verified"]


def test_rebuild_uses_fresh_admission_and_old_evidence_cannot_authorize_delete(
        tmp_path, monkeypatch):
    from app import builds, instances, validate

    service, *_ = make(tmp_path, evidence=ownership())
    old = instances.create_instance(tmp_path, "TST1")
    path = tmp_path / "sites/TST1.json"
    manifest = json.loads(path.read_text())
    manifest["lan"] = {"cidr": "192.168.40.0/24", "vlan": 40}
    path.write_text(json.dumps(manifest))
    directory = tmp_path / "builds/TST1-20260101T000001Z"
    directory.mkdir(parents=True)
    (directory / "mist-site-execute.json").write_text(json.dumps(
        {"site": {"site_id": "mist-site"}}))
    (tmp_path / "builds/old.json").write_text(json.dumps({
        "build_id": "old", "code": "TST1", "site_instance_id": old["instance_id"],
        "dry_run": False, "status": "ok", "started_utc": "2026-01-01T00:00:01Z",
        "out_dir": str(directory)}))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr(main, "_decommission_service", lambda: service)
    job = run_confirmed(service)
    assert job["status"] == "done"
    assert validate.load_saved_index(tmp_path)[0]["cidr"] is None
    assert builds.instance_mist_site_ids("TST1") == set()
    assert builds.latest_build("TST1") is None
    assert builds.build_status("old") is not None
    assert service._evidence("TST1", json.loads(path.read_text())).get("eve") is None

    class Inventory:
        collision = False
        occupied = []

        def snapshot(self, *args, **kwargs):
            return {"identity_complete": True, "code_inventory_complete": True,
                    "options": {"mist_codes": ["TST1"] if self.collision else [],
                                "orchestrator_codes": [],
                                "mist_sites": [{"code": "TST1", "id": "mist-site"}]}}

        def lan_evidence(self, *args, **kwargs):
            return {"lan_complete": True, "occupied": self.occupied}

    inventory = Inventory()
    monkeypatch.setattr(main, "OPTIONS", inventory)
    monkeypatch.setattr(main, "_execute_env_check", lambda: None)
    captured = {}
    def start_build(**kwargs):
        captured.update(kwargs)
        return {"build_id": "new", "status": "running"}
    monkeypatch.setattr(builds, "start_build", start_build)
    client = TestClient(main.app)
    inventory.collision = True
    assert client.post("/api/build", json={"code": "TST1", "execute": True}).status_code == 409
    inventory.collision = False
    inventory.occupied = [{"source": "saved", "label": "OTHER", "cidr": "192.168.40.0/24"}]
    assert client.post("/api/build", json={"code": "TST1", "execute": True}).status_code == 409
    inventory.occupied = []
    assert client.post("/api/build", json={"code": "TST1", "execute": True}).status_code == 200
    assert captured["admitted_mist_site_id"] is None
    assert captured["owned_mist_site_ids"] == []
    inventory.occupied = [{"source": "unifi", "cidr": "192.168.40.0/24"}]
    with pytest.raises(ValueError, match="revalidation failed"):
        captured["revalidate_resources"](
            "TST1", json.loads(path.read_text()))
    new = instances.read_instance(tmp_path, "TST1")
    (tmp_path / "builds/new.json").write_text(json.dumps({
        "build_id": "new", "code": "TST1", "site_instance_id": new["instance_id"],
        "dry_run": False, "status": "failed", "started_utc": "2026-12-20T00:00:00Z"}))
    assert not instances.is_decommissioned(tmp_path, "TST1")
    assert instances.requires_rebuild_resource_admission(tmp_path, "TST1")
    assert validate.load_saved_index(tmp_path)[0]["cidr"] == "192.168.40.0/24"
    assert client.delete("/api/sites/TST1").status_code == 409
    inventory.occupied = []
    assert client.post("/api/build", json={"code": "TST1", "execute": True}).status_code == 200
    assert captured["revalidate_resources"] is not None
