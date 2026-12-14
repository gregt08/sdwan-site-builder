"""Decommission acceptance tests: all external planes are in-memory fakes."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.decommission import Adapters, DecommissionService, HttpOrchAdapter
from app import main
from pipeline.http import HttpError, NotFound


class Eve:
    def __init__(self, log, *, sticky=False, crash=False):
        self.log, self.sticky, self.crash = log, sticky, crash
        self.lab = {"file": "/opt/unetlab/labs/Lab/TST1.unl", "lab_uuid": "lab-u",
                    "nodes": [{"id": "1", "name": "Test-EC01", "uuid": "node-u"}]}

    def inspect(self, code):
        self.log.append("eve.read")
        return self.lab

    def kill_node_processes(self, lab_uuid, names): self.log.append("eve.kill")
    def unmount_lab(self, lab_uuid): self.log.append("eve.unmount")

    def remove_lab(self, code, lab_uuid):
        self.log.append("eve.remove")
        if not self.sticky:
            self.lab = None
        if self.crash:
            self.crash = False
            raise RuntimeError("simulated crash after remove")


class Mist:
    def __init__(self, log):
        self.log = log
        self.site_rows = [{"id": "mist-site", "name": "Test-Taylor"}]
        self.inv = [{"mac": "aa:bb:cc:dd:ee:01", "site_id": "mist-site"}]

    def sites(self): self.log.append("mist.read-sites"); return list(self.site_rows)
    def inventory(self): self.log.append("mist.read-inventory"); return list(self.inv)

    def unassign(self, site_id, macs):
        self.log.append("mist.unassign")
        for row in self.inv:
            if row["mac"].replace(":", "") in macs:
                row["site_id"] = ""
        return {"ok": True}

    def delete_site(self, site_id):
        self.log.append("mist.delete-site")
        self.site_rows = [r for r in self.site_rows if r["id"] != site_id]
        return {"ok": True}


class Orch:
    def __init__(self, log, drains=None):
        self.log, self.drains = log, list(drains or [])
        self.apps = [{"name": "Test-EC01", "nePk": "22.NE",
                      "portalObjectId": "portal-1", "groupId": "22.Network"}]
        self.group_rows = [{"id": "22.Network", "name": "Test"}]
        self.queued = set()

    def appliances(self):
        self.log.append("orch.read-appliances")
        if self.queued:
            keep = self.drains.pop(0) if self.drains else 0
            if keep == 0:
                self.apps = [r for r in self.apps if r["portalObjectId"] not in self.queued]
                self.queued.clear()
        return list(self.apps)

    def groups(self): self.log.append("orch.read-groups"); return list(self.group_rows)

    def delete_appliance(self, portal):
        self.log.append("orch.delete-appliance")
        self.queued.add(portal)
        return {"queued": True}

    def delete_group(self, group):
        self.log.append("orch.delete-group")
        self.group_rows = [r for r in self.group_rows if r["id"] != group]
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


def ownership(group="22.Network"):
    return {
        "eve": {"lab_uuid": "lab-u", "nodes": [
            {"id": "1", "name": "Test-EC01", "uuid": "node-u"}]},
        "mist": {"site_id": "mist-site", "macs": ["aabbccddee01"]},
        "orchestrator": {"group_id": group, "appliances": [
            {"name": "Test-EC01", "nePk": "22.NE", "portal_object_id": "portal-1"}]},
    }


def make(tmp_path: Path, *, name="Test-Taylor", evidence=None, eve=None,
         orch=None, clock=None):
    log = []
    sites = tmp_path / "sites"
    sites.mkdir()
    (sites / "TST1.json").write_text(json.dumps({
        "site": {"code": "TST1", "name": name},
        **({"decommission_ownership": evidence} if evidence is not None else {}),
    }))
    eve = eve or Eve(log)
    mist, orch, app = Mist(log), (orch or Orch(log)), App(log)
    now = clock or (lambda: 1000.0)
    service = DecommissionService(tmp_path, Adapters(eve, mist, orch, app),
                                  now=now, sleep=lambda _: None,
                                  orch_poll_interval=0, orch_poll_budget=10)
    return service, log, eve, mist, orch, app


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
    assert log.index("eve.remove") < log.index("mist.unassign")
    assert log.index("mist.unassign") < log.index("mist.delete-site")
    assert log.index("mist.delete-site") < log.index("orch.delete-appliance")
    assert log.index("orch.delete-appliance") < log.index("orch.delete-group")
    assert log.index("orch.delete-group") < log.index("app.delete")
    between = log[log.index("orch.delete-appliance") + 1:log.index("orch.delete-group")]
    assert between.count("orch.read-appliances") >= 2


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
    destructive = {"eve.kill", "eve.unmount", "eve.remove", "mist.unassign",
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
    assert shared.count("eve.remove") == 1


def test_preview_read_only_and_expiry_blocks_execution(tmp_path):
    now = [100.0]
    service, log, *_ = make(tmp_path, evidence=ownership(), clock=lambda: now[0])
    service.preview("TST1")
    assert not any(x in log for x in ("eve.kill", "eve.remove", "mist.unassign",
                                      "mist.delete-site", "orch.delete-appliance",
                                      "orch.delete-group", "app.delete"))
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
    assert not any("delete" in call or call in ("eve.kill", "eve.unmount", "eve.remove",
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
