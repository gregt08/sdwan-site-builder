"""Issue #31 — Build button backend: /api/build wiring, status, scrubbing.
Issue #33 chunk 10 — execute mode: same endpoint, dry_run=False.

Stage functions are mocked (monkeypatched ``build_site.load_stage``) so
endpoint wiring, stop-on-failure propagation, the status shape and the
secret-free response contract are proven deterministically; one test
runs the REAL dry-run pipeline end to end through the endpoint.  The
default request is the dry run (nothing here can reach the network);
execute tests fake the provider env and keep the stage seams mocked, so
no live call is ever dispatched.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import builds  # module-global registry + scrub(), used throughout

PROJECT_ROOT = Path(__file__).resolve().parents[1]

#: The exact whitelist GET /api/build/{id} must answer with — anything
#: more (an out_dir path, an env value, a payload) fails the test.
STATUS_KEYS = {
    "build_id", "code", "lane", "status", "dry_run",
    "started_utc", "finished_utc", "stages", "artifacts", "error",
}
STAGE_KEYS = {"name", "status", "ok", "summary", "artifacts"}

WIZARD_STAGES = [
    "eve_lab", "eve_start", "ecv_register", "orch_group", "orch_deploy",
    "orch_extras", "mist_site", "console_plan", "verify",
]

#: [2026-12-10] "All should use the same lane" — the zero-touch ZTP lane
#: is THE default everywhere (wizard stays an explicit opt-in).
#: [2026-12-11, Greg] preconfig-only lane: mac_assign IMMEDIATELY after
#: eve_start and BEFORE ecv_register (MACs in place before the
#: registration/gate phase), orch_group still ahead of ecv_register
#: (group create only), orch_deploy / orch_extras OUT.
ZTP_STAGES = [
    "preconfig_ztp", "eve_lab", "eve_start", "mac_assign", "orch_group",
    "ecv_register", "swg_enable", "mist_site", "mist_switch_template",
    "console_plan", "vex_console_apply", "vpc_e2e", "verify",
]


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    seed_src = PROJECT_ROOT / "data" / "seed.json"
    if seed_src.is_file():
        shutil.copy(seed_src, tmp_path / "seed.json")
    from app import builds
    from app.main import app

    builds._BUILDS.clear()  # module-global registry: never leak between tests
    with TestClient(app) as test_client:
        yield test_client
    builds._BUILDS.clear()


def site(**overrides: Any) -> dict[str, Any]:
    """A valid baseline site (unique code/lan/vlan unless overridden)."""
    base = {
        "name": "Riverbend",
        "code": "RVB1",
        "address": "42 Canal Rd, Riverbend, OH",
        "country_code": "US",
        "timezone": "America/New_York",
        "lat": 39.5,
        "lng": -84.2,
        "notes": "",
        "lan_cidr": "192.168.40.0/24",
        "vlan": 40,
        "edge_ha": True,
        "hpe_sse": True,
        "mist_onboarding": True,
        "ids_mode": "ips_lookaside",
        "advanced_security_license": True,
        "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
        "region": "NorthAmerica",
        "base_license_tier": "Unlimited",
        # WAN label NAMES (issue #10) — the legacy "18,19" id form makes
        # ctx.label_id() raise in orch_deploy, failing the real dry run.
        # Documented form is the LIST of names (see SiteSubmission).
        "wan_labels": {"ec01": ["LOCAL_INET", "LOCAL_INET2"],
                       "ec02": ["LOCAL_INET2", "LOCAL_INET"]},
        "vrrp": {"instances": [{"side": "lan", "vlan": 40,
                                "vip": "192.168.40.1"}]},
    }
    base.update(overrides)
    return base


def save(client: TestClient, *sites: dict[str, Any]) -> None:
    resp = client.post("/api/sites", json={"sites": list(sites)})
    assert resp.status_code == 200, resp.text


def wait_build(client: TestClient, build_id: str,
               timeout: float = 15.0) -> dict[str, Any]:
    """Poll GET /api/build/{id} until the build leaves ``running``."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"/api/build/{build_id}")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        if data["status"] != "running":
            return data
        time.sleep(0.02)
    raise AssertionError(f"build {build_id} still running after {timeout}s")


def install_stages(monkeypatch: pytest.MonkeyPatch,
                   plan: dict[str, Any] | None = None) -> list[str]:
    """Replace ``build_site.load_stage`` with fakes.

    ``plan`` maps a stage name to either a ``run(ctx, io)`` callable or
    an Exception instance to raise.  Unplanned stages get a default ok
    stage that writes one artifact.  Returns the list of stage names the
    pipeline actually loaded (in order) — the stop-on-failure proof.
    """
    from pipeline import build_site
    from pipeline.stages import StageResult

    plan = plan or {}
    loaded: list[str] = []

    def default_run(name: str):
        def run(ctx: Any, io: Any) -> StageResult:
            io.write_json(f"{name}.json", {"stage": name})
            return StageResult(name, True, [f"{name}.json"], f"{name} done")
        return run

    def fake_load(name: str) -> SimpleNamespace:
        loaded.append(name)
        spec = plan.get(name, default_run(name))
        if isinstance(spec, BaseException):
            error = spec

            def boom(ctx: Any, io: Any) -> Any:
                raise error
            return SimpleNamespace(run=boom)
        return SimpleNamespace(run=spec)

    monkeypatch.setattr(build_site, "load_stage", fake_load)
    return loaded


# ----------------------------------------------------- happy path, real run
def test_build_runs_real_pipeline_dry_run(client: TestClient,
                                          tmp_path: Path) -> None:
    """End to end: saved site -> POST /api/build -> artifacts + report."""
    save(client, site())
    resp = client.post("/api/build", json={"code": "RVB1"})
    assert resp.status_code == 200, resp.text
    started = resp.json()
    # POST answers BEFORE the thread runs: deterministic initial snapshot
    assert started["status"] == "running"
    assert started["dry_run"] is True
    assert started["finished_utc"] is None
    assert [s["status"] for s in started["stages"]] == ["pending"] * len(ZTP_STAGES)

    final = wait_build(client, started["build_id"])
    assert final["status"] == "ok", final
    # [2026-12-10] the DEFAULT lane is the zero-touch ZTP lane
    assert [s["name"] for s in final["stages"]] == ZTP_STAGES
    assert all(s["ok"] is True for s in final["stages"])
    assert all(s["status"] == "ok" for s in final["stages"])
    assert "plan.json" in final["artifacts"]
    assert final["error"] is None
    assert final["finished_utc"]

    out_dirs = [p for p in (tmp_path / "builds").iterdir() if p.is_dir()]
    assert len(out_dirs) == 1, out_dirs
    assert out_dirs[0].name.startswith("RVB1-")  # <code>-<timestamp>/
    report = json.loads((out_dirs[0] / "report.json").read_text(encoding="utf-8"))
    assert report["ok"] is True
    assert report["dry_run"] is True  # artifacts only, no execution
    # registry persisted next to the artifact dirs
    assert (tmp_path / "builds" / f"{started['build_id']}.json").is_file()


def test_build_by_index_and_lane_override(client: TestClient,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    """{index} resolves like GET /api/sites; lane selects the stage set."""
    save(client, site(), site(code="RVB2", name="Riverbend Two",
                              lan_cidr="192.168.41.0/24", vlan=41,
                              vrrp={"instances": [{"side": "lan", "vlan": 41,
                                                   "vip": "192.168.41.1"}]}))
    loaded = install_stages(monkeypatch)
    resp = client.post("/api/build", json={"index": 1, "lane": "preconfig_ztp"})
    assert resp.status_code == 200, resp.text
    final = wait_build(client, resp.json()["build_id"])
    assert final["status"] == "ok", final
    assert final["lane"] == "preconfig_ztp"
    # preconfig_ztp lane = the EXPLICIT preconfig-only tuple (12 stages;
    # preconfig stages FIRST — Greg 2026-12-09: "first build out the
    # preconfig, then create the eve lab, then start it, then apply
    # preconfig upon discovery"; orch_group ahead of ecv_register and
    # mac_assign added — Greg 2026-12-11)
    names = [s["name"] for s in final["stages"]]
    assert names == ZTP_STAGES
    assert loaded == names  # every stage really went through load_stage
    # index 1 in code-sorted order = RVB2
    assert final["code"] == "RVB2"


def test_status_shape_while_running(client: TestClient,
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """Whitelist keys, live first-stage progress, pending after it."""
    save(client, site())
    release = threading.Event()

    def blocker(ctx: Any, io: Any) -> Any:
        from pipeline.stages import StageResult
        assert release.wait(timeout=10), "test never released the stage"
        return StageResult("preconfig_ztp", True,
                           ["preconfig-ec01.yaml"], "preconfig_ztp done")

    # [2026-12-10 ztp-default] block the FIRST stage (preconfig_ztp) so
    # the running-window the test polls is deterministic — blocking a
    # later stage leaves stage 0 free to finish mid-poll (CI race).
    install_stages(monkeypatch, {"preconfig_ztp": blocker})
    resp = client.post("/api/build", json={"code": "RVB1"})
    assert resp.status_code == 200, resp.text
    build_id = resp.json()["build_id"]

    # wait until the thread has marked stage 0 live (deterministic),
    # while the blocker still holds the run open
    deadline = time.monotonic() + 10
    mid: dict[str, Any] = {}
    while time.monotonic() < deadline:
        mid = client.get(f"/api/build/{build_id}").json()
        if mid["stages"][0]["status"] == "running":
            break
        time.sleep(0.01)
    assert mid["status"] == "running"
    assert set(mid) == STATUS_KEYS
    assert mid["dry_run"] is True
    assert mid["started_utc"] and mid["finished_utc"] is None
    assert mid["error"] is None and mid["artifacts"] == []
    first, *rest = mid["stages"]
    assert first["status"] == "running" and first["ok"] is None
    assert all(s["status"] == "pending" for s in rest)
    assert all(set(s) == STAGE_KEYS for s in mid["stages"])

    release.set()
    final = wait_build(client, build_id)
    assert final["status"] == "ok"
    assert set(final) == STATUS_KEYS
    assert final["finished_utc"]
    # [2026-12-10] the ztp lane runs preconfig FIRST — the first stage
    # to complete reports the staged preconfig, not the lab clone.
    assert final["stages"][0]["summary"].startswith("preconfig_ztp")
    assert final["artifacts"][0] == "plan.json"


def test_failed_stage_stops_run(client: TestClient,
                                monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed stage stops the run and is reported by name."""
    save(client, site())

    def boom(ctx: Any, io: Any) -> Any:
        raise RuntimeError("kaput in orch_group")

    loaded = install_stages(monkeypatch, {"orch_group": boom})
    resp = client.post("/api/build", json={"code": "RVB1"})
    assert resp.status_code == 200, resp.text
    final = wait_build(client, resp.json()["build_id"])

    assert final["status"] == "failed"
    by_name = {s["name"]: s for s in final["stages"]}
    assert by_name["eve_lab"]["status"] == "ok"
    assert by_name["eve_lab"]["ok"] is True
    assert by_name["orch_group"]["status"] == "failed"
    assert by_name["orch_group"]["ok"] is False
    assert "kaput in orch_group" in by_name["orch_group"]["summary"]
    assert by_name["orch_group"]["summary"].startswith("RuntimeError:")
    # the failure stops the run: later stages reported, never executed
    # (ztp default lane: preconfig_ztp -> eve_lab -> eve_start ->
    # mac_assign -> orch_group; orch_deploy / orch_extras are OUT of the
    # lane now)
    assert "orch_deploy" not in by_name
    assert "orch_extras" not in by_name
    assert by_name["verify"]["status"] == "skipped"
    assert loaded == ["preconfig_ztp", "eve_lab", "eve_start",
                      "mac_assign", "orch_group"]
    # top-level scrubbed error names the failed stage's text
    assert final["error"] and "kaput in orch_group" in final["error"]
    # artifacts: plan + the stages that succeeded only
    assert "plan.json" in final["artifacts"]
    assert "eve_lab.json" in final["artifacts"]
    assert "orch_deploy.json" not in final["artifacts"]
    # report.json on disk agrees the run failed and stopped
    from app import builds
    out_dirs = [p for p in builds.builds_dir().iterdir() if p.is_dir()]
    assert len(out_dirs) == 1, out_dirs
    report = json.loads((out_dirs[0] / "report.json").read_text(encoding="utf-8"))
    assert report["ok"] is False
    assert report["dry_run"] is True
    assert report["stages_run"] == ["preconfig_ztp", "eve_lab", "eve_start",
                                    "mac_assign", "orch_group"]
    assert report["stages_skipped"] == [
        "ecv_register", "swg_enable", "mist_site",
        "mist_switch_template", "console_plan", "vex_console_apply",
        "vpc_e2e",
        "verify"]


def test_response_never_contains_env_values(client: TestClient,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """No env value, bearer token or API payload can reach a response."""
    monkeypatch.setenv("ORCH_API_KEY", "orch-super-secret-9f2a")
    monkeypatch.setenv("MIST_TOKEN", "mist-token-4471beef")
    save(client, site())

    def leaky(ctx: Any, io: Any) -> Any:
        raise RuntimeError(
            "orch login failed for " + os.environ["ORCH_API_KEY"]
            + " with authorization: Bearer eyJhbGciOiJIUzI1NiJ9.c2ln"
            + " and token=hunter2secretvalue, mist token "
            + os.environ["MIST_TOKEN"]
        )

    install_stages(monkeypatch, {"orch_group": leaky})
    resp = client.post("/api/build", json={"code": "RVB1"})
    assert resp.status_code == 200, resp.text
    final = wait_build(client, resp.json()["build_id"])

    assert final["status"] == "failed"
    text = json.dumps(final)
    # the configured env values are blanked by name...
    assert "orch-super-secret-9f2a" not in text
    assert "mist-token-4471beef" not in text
    assert "<ORCH_API_KEY>" in text
    assert "<MIST_TOKEN>" in text
    # ...and token-shaped fragments are replaced, wherever they came from
    assert "eyJhbGciOiJIUzI1NiJ9.c2ln" not in text
    assert "hunter2secretvalue" not in text
    assert "authorization: ***" in text
    assert "token=***" in text
    # the internal artifact path is never projected (whitelist, not a denylist)
    assert str(builds.data_dir()) not in text
    assert "out_dir" not in final
    assert set(final) == STATUS_KEYS
    # stage summaries are scrubbed on the way into the record, not just at
    # the top level
    by_name = {s["name"]: s for s in final["stages"]}
    assert "orch-super-secret-9f2a" not in by_name["orch_group"]["summary"]
    # artifacts stay bare filenames — no absolute paths anywhere
    assert all("/" not in a for a in final["artifacts"])


def test_preflight_manifest_rejection(client: TestClient,
                                      tmp_path: Path,
                                      monkeypatch: pytest.MonkeyPatch) -> None:
    """A manifest that fails schema validation dies BEFORE any stage runs."""
    sites = tmp_path / "sites"
    sites.mkdir(exist_ok=True)
    # written straight to disk: /api/sites would never accept this document
    (sites / "BAD1.json").write_text(
        json.dumps({"site": {"code": "BAD1"}}), encoding="utf-8")

    loaded = install_stages(monkeypatch)
    resp = client.post("/api/build", json={"code": "BAD1"})
    assert resp.status_code == 200, resp.text
    final = wait_build(client, resp.json()["build_id"])

    assert final["status"] == "failed"
    assert final["error"] and final["error"].startswith("manifest rejected:")
    assert loaded == []                    # no stage was ever loaded
    assert final["artifacts"] == []        # plan.json is written after pre-flight
    assert all(s["status"] == "skipped" for s in final["stages"])
    assert all(s["ok"] is None for s in final["stages"])
    # the out dir/report never materialise either — pre-flight raised first
    assert [p for p in builds.builds_dir().iterdir() if p.is_dir()] == []
    # the record itself was persisted for the status lookup
    assert (tmp_path / "builds" / f"{final['build_id']}.json").is_file()


def test_validation_and_404s(client: TestClient) -> None:
    """Selector/lane validation and every 404 — none of them start a build."""
    # no selector at all (handler-level check, before any thread)
    resp = client.post("/api/build", json={})
    assert resp.status_code == 422, resp.text
    assert "code or index is required" in resp.text
    # no body at all (pydantic-level check)
    assert client.post("/api/build").status_code == 422
    # unknown site code / bad code shape
    resp = client.post("/api/build", json={"code": "ZZZ9"})
    assert resp.status_code == 404, resp.text
    assert "site 'ZZZ9' not found" in resp.text
    assert client.post("/api/build", json={"code": "../etc"}).status_code == 404
    # index out of range — the listing is empty here
    for index in (0, 3, -1):
        resp = client.post("/api/build", json={"index": index})
        assert resp.status_code == 404, resp.text
        assert "not found" in resp.text
    # an unknown lane is rejected by pydantic before a thread is spawned
    resp = client.post("/api/build", json={"code": "RVB1", "lane": "nope"})
    assert resp.status_code == 422, resp.text
    # status lookups: unknown id, malformed id (never a path), missing id
    assert client.get("/api/build/no-such-build").status_code == 404
    assert client.get("/api/build/not a valid id").status_code == 404
    assert client.get("/api/build/..%2F..%2Fetc%2Fpasswd").status_code == 404
    # trailing-slash with no id: method/pattern mismatch, still never a build
    assert client.get("/api/build/").status_code == 405
    # nothing above launched a build or wrote a byte
    assert list(builds.builds_dir().iterdir()) == []


def test_second_build_for_same_site_conflicts(client: TestClient,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """Double-click protection: 409 while one runs, allowed once it ends."""
    save(client, site())
    release = threading.Event()

    def blocker(ctx: Any, io: Any) -> Any:
        from pipeline.stages import StageResult
        assert release.wait(timeout=10), "test never released the stage"
        return StageResult("eve_lab", True, ["eve_lab.json"], "lab cloned")

    install_stages(monkeypatch, {"eve_lab": blocker})
    first = client.post("/api/build", json={"code": "RVB1"})
    assert first.status_code == 200, first.text

    conflict = client.post("/api/build", json={"code": "RVB1"})
    assert conflict.status_code == 409, conflict.text
    assert "already running" in conflict.json()["detail"]
    # the same conflict resolves through {index} too
    assert client.post("/api/build", json={"index": 0}).status_code == 409
    # the rejected attempts never registered a record or a thread
    assert len(builds._BUILDS) == 1

    release.set()
    final = wait_build(client, first.json()["build_id"])
    assert final["status"] == "ok"

    # finished -> the site is buildable again
    again = client.post("/api/build", json={"code": "RVB1"})
    assert again.status_code == 200, again.text
    assert wait_build(client, again.json()["build_id"])["status"] == "ok"


def test_build_status_survives_restart(client: TestClient,
                                       tmp_path: Path) -> None:
    """A finished build answers from disk after the registry is wiped."""
    save(client, site())
    resp = client.post("/api/build", json={"code": "RVB1"})
    assert resp.status_code == 200, resp.text
    build_id = resp.json()["build_id"]
    final = wait_build(client, build_id)
    assert final["status"] == "ok"

    registry = tmp_path / "builds" / f"{build_id}.json"
    assert registry.is_file()
    raw = json.loads(registry.read_text(encoding="utf-8"))
    # the file keeps the internal path; the API never shows it
    assert raw["out_dir"].startswith(str(tmp_path / "builds"))

    builds._BUILDS.clear()          # simulate a process restart
    after = client.get(f"/api/build/{build_id}")
    assert after.status_code == 200, after.text
    view = after.json()
    assert set(view) == STATUS_KEYS
    assert view == final             # disk fallback answers identically
    assert "out_dir" not in view
    assert str(tmp_path) not in after.text
    # an id that was never persisted still 404s after the restart
    assert client.get("/api/build/deadbeef").status_code == 404


# --------------------------------------- latest-build lookup ("View status")
#: The exact whitelist GET /api/builds/latest/{code} must answer with.
LATEST_KEYS = {"build_id", "status", "execute", "dry_run", "started"}


def test_latest_build_running_in_memory(client: TestClient,
                                        monkeypatch: pytest.MonkeyPatch,
                                        collision_free_inventory) -> None:
    """A live run answers from the in-memory registry, in both modes."""
    save(client, site())
    release = threading.Event()

    def blocker(ctx: Any, io: Any) -> Any:
        from pipeline.stages import StageResult
        assert release.wait(timeout=10), "test never released the stage"
        return StageResult("eve_lab", True, ["eve_lab.json"], "lab cloned")

    install_stages(monkeypatch, {"eve_lab": blocker})
    dry_id = client.post("/api/build", json={"code": "RVB1"}).json()["build_id"]

    resp = client.get("/api/builds/latest/RVB1")
    assert resp.status_code == 200, resp.text
    view = resp.json()
    assert set(view) == LATEST_KEYS
    assert view["build_id"] == dry_id
    assert view["status"] == "running"
    assert view["dry_run"] is True and view["execute"] is False
    assert view["started"]

    release.set()
    assert wait_build(client, dry_id)["status"] == "ok"

    # an execute run answers the same lookup with its mode flipped
    _fake_execute_env(monkeypatch)
    release2 = threading.Event()

    def blocker2(ctx: Any, io: Any) -> Any:
        from pipeline.stages import StageResult
        assert release2.wait(timeout=10), "test never released the stage"
        return StageResult("eve_lab", True, ["eve_lab.json"], "lab cloned")

    install_stages(monkeypatch, {"eve_lab": blocker2})
    ex_id = client.post("/api/build", json={"code": "RVB1",
                                            "execute": True}).json()["build_id"]
    resp = client.get("/api/builds/latest/RVB1")
    assert resp.status_code == 200, resp.text
    view = resp.json()
    assert set(view) == LATEST_KEYS
    assert view["build_id"] == ex_id
    assert view["status"] == "running"
    assert view["dry_run"] is False and view["execute"] is True

    release2.set()
    assert wait_build(client, ex_id)["status"] == "ok"


def test_latest_build_finished_from_disk(client: TestClient,
                                         tmp_path: Path) -> None:
    """After a restart the NEWEST persisted record wins — and corrupt,
    foreign/mismatched or older planted files never answer."""
    save(client, site())
    first = client.post("/api/build", json={"code": "RVB1"}).json()
    assert wait_build(client, first["build_id"])["status"] == "ok"
    second = client.post("/api/build", json={"code": "RVB1"}).json()
    assert wait_build(client, second["build_id"])["status"] == "ok"

    builds_dir = tmp_path / "builds"
    # an OLDER planted record for the same code must never win
    (builds_dir / "deadbeef00.json").write_text(json.dumps({
        "build_id": "deadbeef00", "code": "RVB1", "status": "failed",
        "dry_run": True, "started_utc": "2020-01-01T00:00:00+00:00",
        "finished_utc": "2020-01-01T00:00:01+00:00",
        "stages": [], "artifacts": [], "error": None,
    }), encoding="utf-8")
    # a corrupt file and a build_id/filename mismatch are never served
    (builds_dir / "corrupt0.json").write_text("{not json", encoding="utf-8")
    (builds_dir / "mismatch0.json").write_text(json.dumps({
        "build_id": "someother", "code": "RVB1", "status": "ok",
        "dry_run": True, "started_utc": "2099-01-01T00:00:00+00:00",
    }), encoding="utf-8")
    # a record for a DIFFERENT site is never answered for this one
    (builds_dir / "othercode.json").write_text(json.dumps({
        "build_id": "othercode", "code": "OTH1", "status": "ok",
        "dry_run": True, "started_utc": "2099-01-01T00:00:00+00:00",
    }), encoding="utf-8")

    builds._BUILDS.clear()          # simulate a process restart
    resp = client.get("/api/builds/latest/RVB1")
    assert resp.status_code == 200, resp.text
    view = resp.json()
    assert set(view) == LATEST_KEYS
    assert view["build_id"] == second["build_id"]   # newest real build
    assert view["started"] == second["started_utc"]
    assert view["status"] == "ok"
    assert view["dry_run"] is True and view["execute"] is False


def test_latest_build_none_is_404(client: TestClient) -> None:
    """A site with no builds answers 404, whatever the code shape."""
    save(client, site())
    resp = client.get("/api/builds/latest/RVB1")
    assert resp.status_code == 404, resp.text
    assert resp.json()["detail"] == "no builds for site 'RVB1'"
    # unknown site / traversal-shaped code: just "no builds", no file reads
    assert client.get("/api/builds/latest/ZZZ9").status_code == 404
    assert client.get("/api/builds/latest/..%2Fetc").status_code == 404
    # nothing above launched a build or wrote a byte
    assert list(builds.builds_dir().iterdir()) == []


def test_latest_build_view_is_scrubbed(client: TestClient,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    """The view is a fixed five-key list — no env value can ever ride it."""
    monkeypatch.setenv("ORCH_API_KEY", "orch-super-secret-9f2a")
    save(client, site())

    def leaky(ctx: Any, io: Any) -> Any:
        raise RuntimeError(
            "orch login failed for " + os.environ["ORCH_API_KEY"])

    install_stages(monkeypatch, {"orch_group": leaky})
    build_id = client.post("/api/build", json={"code": "RVB1"}).json()["build_id"]
    final = wait_build(client, build_id)
    assert final["status"] == "failed"
    assert "orch login failed" in final["error"]   # the record holds it…

    builds._BUILDS.clear()          # force the disk path
    resp = client.get("/api/builds/latest/RVB1")
    assert resp.status_code == 200, resp.text
    assert set(resp.json()) == LATEST_KEYS
    text = resp.text
    # …but the latest view never carries summaries, errors or secrets
    assert "orch-super-secret-9f2a" not in text
    assert "orch login failed" not in text
    assert str(builds.data_dir()) not in text


# ------------------------------------------- execute mode (#33 chunk 10)
#: Faked provider env — the pre-flight accepts it (names only, no values
#: ever leave), and the mocked stages below never dispatch a call.
FAKE_EXECUTE_ENV = {
    "ORCH_HOST": "https://orch.example.invalid",
    "ORCH_API_KEY": "orch-key-fake-4471",
    "MIST_TOKEN": "mist-token-fake-4471",
    "MIST_ORG_ID": "mist-org-fake-4471",
    "EVE_HOST": "eve.example.invalid",
    "EVE_SSH_USER": "root",
    "EVE_SSH_KEY": "/keys/fake-ed25519",
    "EVE_API_USER": "eve-api-user-fake-4471",
    "EVE_API_PASS": "eve-api-pass-fake-4471",
}

#: Every execute-shaped env var the pre-flight can name (EVE_USER/EVE_PASS
#: are legacy names kept in SECRET_ENV — clearing them too is harmless).
_EXECUTE_ENV_NAMES = tuple(FAKE_EXECUTE_ENV) + ("EVE_USER", "EVE_PASS")


def _fake_execute_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in FAKE_EXECUTE_ENV.items():
        monkeypatch.setenv(name, value)


def _clear_execute_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _EXECUTE_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)


def _clean_unifi():
    return [{"ip_subnet": "10.1.0.1/24"}]


def _unowned_lans():
    def read(path):
        if path == "/appliance":
            return [{"nePk": "1.NE", "site": "OTH1"}]
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "10.2.0.2", "mask": 24}]}]}
    return read


@pytest.fixture
def collision_free_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import main

    snapshot = main.OPTIONS.snapshot

    def fake_snapshot(*args, **kwargs):
        if not kwargs.get("refresh_code_inventory"):
            return snapshot(*args, **kwargs)
        return {
            "identity_complete": True, "code_inventory_complete": True,
            "code_claims": [],
            "options": {"mist_codes": [], "orchestrator_codes": []},
        }

    monkeypatch.setattr(main.OPTIONS, "snapshot", fake_snapshot)


def test_execute_rejects_manifest_filename_mismatch_before_admission(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app import main

    save(client, site())
    path = tmp_path / "sites" / "RVB1.json"
    manifest = json.loads(path.read_text())
    manifest["site"]["code"] = "OTH1"
    path.write_text(json.dumps(manifest))
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)

    def unexpected(*args, **kwargs):
        pytest.fail("mismatched identity reached admission or build")

    monkeypatch.setattr(main.OPTIONS, "snapshot", unexpected)
    monkeypatch.setattr(builds, "start_build", unexpected)
    response = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert response.status_code == 409
    assert "filename" in response.json()["detail"].lower()
    assert not loaded and not builds._BUILDS


@pytest.mark.parametrize("code", ["SPR1", "SUN1", "RVB1"])
@pytest.mark.parametrize("by_index", [False, True])
def test_stale_code_live_launch_requires_complete_collision_free_inventory(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        code: str, by_index: bool) -> None:
    """Stale code reservations are removed, not reserved subnets; live reuse needs both inventories."""
    from app import main

    save(client, site(code=code))
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)
    calls = []

    def snapshot(root, *, validation=False, refresh_code_inventory=False):
        calls.append((root, validation, refresh_code_inventory))
        return {"identity_complete": True, "code_inventory_complete": True,
                "code_claims": [],
                "options": {"mist_codes": [], "orchestrator_codes": []}}

    monkeypatch.setattr(main.OPTIONS, "snapshot", snapshot)
    start_build = builds.start_build
    launches = []

    def record_start(*args, **kwargs):
        launches.append(kwargs)
        return start_build(*args, **kwargs)

    monkeypatch.setattr(builds, "start_build", record_start)
    request = {"index": 0} if by_index else {"code": code}
    response = client.post("/api/build", json={**request, "execute": True})
    assert response.status_code == 200, response.text
    assert wait_build(client, response.json()["build_id"])["status"] == "ok"
    assert loaded == ZTP_STAGES
    assert calls == [(tmp_path, True, True)] * 2
    assert launches[0]["admitted_mist_site_id"] is None
    assert launches[0]["owned_mist_site_ids"] == []
    record = builds._BUILDS[response.json()["build_id"]]
    assert record["admitted_mist_site_id"] is None
    assert record["owned_mist_site_ids"] == []
    assert record["expected_orchestrator_claims"] == []


@pytest.mark.parametrize("code", ["SPR1", "SUN1", "RVB1"])
@pytest.mark.parametrize("collision", [False, True])
def test_owned_mist_admission_reaches_build_context(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        code: str, collision: bool) -> None:
    from app import main
    from pipeline.stages import StageResult

    save(client, site(code=code))
    _fake_execute_env(monkeypatch)
    monkeypatch.setattr(builds, "instance_mist_site_ids",
                        lambda value: {"site-1", "site-0"})
    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True, "code_inventory_complete": True,
        "options": {
            "mist_codes": [code.lower()] if collision else [],
            "mist_sites": [{"id": "site-1", "code": code.lower()}] if collision else [],
            "orchestrator_codes": [],
        },
        "code_claims": [],
    })
    admitted_id = "site-1" if collision else None
    assert main._execute_code_inventory_check(code) == admitted_id
    contexts = []

    def capture_context(ctx, io):
        contexts.append((ctx.admitted_mist_site_id, ctx.owned_mist_site_ids))
        return StageResult("preconfig_ztp", True, [], "captured")

    install_stages(monkeypatch, {"preconfig_ztp": capture_context})
    start_build = builds.start_build
    launches = []

    def record_start(*args, **kwargs):
        launches.append(kwargs)
        return start_build(*args, **kwargs)

    monkeypatch.setattr(builds, "start_build", record_start)
    response = client.post("/api/build", json={"code": code, "execute": True})

    assert response.status_code == 200, response.text
    started = response.json()
    final = wait_build(client, started["build_id"])
    assert final["status"] == "ok", final
    assert launches[0]["admitted_mist_site_id"] == admitted_id
    assert launches[0]["owned_mist_site_ids"] == ["site-0", "site-1"]
    assert contexts == [(admitted_id, ("site-0", "site-1"))]
    record_path = tmp_path / "builds" / f"{started['build_id']}.json"
    record = json.loads(record_path.read_text())
    assert record.get("admitted_mist_site_id") == admitted_id
    assert record["owned_mist_site_ids"] == ["site-0", "site-1"]
    assert set(started) == set(final) == STATUS_KEYS
    builds._BUILDS.clear()
    persisted_view = client.get(f"/api/build/{started['build_id']}").json()
    assert set(persisted_view) == STATUS_KEYS


@pytest.mark.parametrize("collision", [
    "none", "owned", "unowned", "multiple", "missing_id", "foreign_orchestrator",
])
def test_mist_inventory_admission_returns_only_verified_id(
        monkeypatch: pytest.MonkeyPatch, collision: str) -> None:
    from app import main

    sites = [{"id": "site-1", "code": "SPR1"}]
    if collision == "none":
        sites = []
    elif collision == "multiple":
        sites.append({"id": "site-2", "code": "SPR1"})
    elif collision == "missing_id":
        sites[0].pop("id")
    monkeypatch.setattr(builds, "instance_mist_site_ids",
                        lambda code: set() if collision == "unowned"
                        else {"site-1", "site-2"})
    foreign_orchestrator = collision == "foreign_orchestrator"
    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True, "code_inventory_complete": True,
        "options": {
            "mist_codes": [row["code"] for row in sites], "mist_sites": sites,
            "orchestrator_codes": ["SPR1"] if foreign_orchestrator else [],
        },
        "code_claims": [{"source": "orchestrator", "site_code": "SPR1",
                         "owner_code": "OTHER"}] if foreign_orchestrator else [],
    })

    if collision in ("none", "owned"):
        assert main._execute_code_inventory_check("SPR1") == (
            "site-1" if collision == "owned" else None)
    else:
        with pytest.raises(HTTPException) as exc:
            main._execute_code_inventory_check("SPR1")
        assert exc.value.status_code == 409


@pytest.mark.parametrize("code", ["SPR1", "SUN1"])
@pytest.mark.parametrize("deployment", ["failure", "wan_only"])
def test_stale_code_live_launch_with_incomplete_lan_inventory(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        code: str, deployment: str) -> None:
    from app import main
    from app.options import OptionsService

    save(client, site(code=code))
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)

    def read(path):
        if path == "/appliance":
            return [{"nePk": "1.NE", "site": "OTH1"}]
        assert path == "/deployment?nePk=1.NE"
        if deployment == "failure":
            raise RuntimeError("deployment unavailable")
        return {"modeIfs": [{"ifName": "wan0", "applianceIPs": [
            {"ip": "", "mask": "", "dhcp": True, "intf_mode": "dhcpv4"}]}]}

    service = OptionsService(fetchers={"mist": lambda: [{"name": "Other"}],
                                      "lans": lambda: read,
                                      "unifi": lambda: [{"ip_subnet": "10.1.0.1/24"}]})
    monkeypatch.setattr(main, "OPTIONS", service)
    evidence = service.snapshot(tmp_path, validation=True)
    assert evidence["code_inventory_complete"] and not evidence["lan_complete"]
    assert evidence["options"]["orchestrator_codes"] == ["OTH1"]
    response = client.post("/api/build", json={"code": code, "execute": True})
    assert response.status_code == 200, response.text
    final = wait_build(client, response.json()["build_id"])
    assert final["status"] == "ok", final
    assert loaded == ZTP_STAGES


@pytest.mark.parametrize("code", ["SPR1", "SUN1", "RVB1"])
@pytest.mark.parametrize("failure", ["mist", "orchestrator", "identity",
                                     "incomplete", "missing", "unreadable",
                                     "unavailable", "empty"])
def test_stale_code_live_launch_refuses_before_start(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        code: str, failure: str) -> None:
    from app import main

    save(client, site(code=code))
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)
    evidence = {"identity_complete": True, "code_inventory_complete": True,
                "code_claims": [],
                "options": {"mist_codes": [], "orchestrator_codes": []},
                "occupied": []}
    if failure == "mist":
        evidence["options"]["mist_codes"] = [code.lower()]
        evidence["options"]["mist_sites"] = [{"id": "foreign", "code": code}]
        monkeypatch.setattr(builds, "instance_mist_site_ids", lambda value: set())
    elif failure == "orchestrator":
        evidence["options"]["orchestrator_codes"] = [code.lower()]
        evidence["code_claims"] = [{"source": "orchestrator", "site_code": code,
                                    "owner_code": "OTHER"}]
    elif failure == "identity":
        evidence["identity_complete"] = False
    elif failure == "incomplete":
        evidence["code_inventory_complete"] = False
    elif failure == "missing":
        del evidence["options"]["orchestrator_codes"]
    elif failure == "unreadable":
        evidence["options"]["orchestrator_codes"] = [None]

    def snapshot(root, *, validation=False, refresh_code_inventory=False):
        assert root == tmp_path and validation and refresh_code_inventory
        if failure == "unavailable":
            raise RuntimeError("offline")
        if failure == "empty":
            return None
        return evidence

    def no_start(*args, **kwargs):
        pytest.fail("build started before inventory verification")

    monkeypatch.setattr(main.OPTIONS, "snapshot", snapshot)
    monkeypatch.setattr(builds, "start_build", no_start)
    response = client.post("/api/build", json={"code": code, "execute": True})
    assert response.status_code == 409
    assert ("occupied" if failure in ("mist", "orchestrator") else "verify") in response.json()["detail"].lower()
    assert not builds._BUILDS and not list((tmp_path / "builds").iterdir())
    assert not loaded


@pytest.mark.parametrize("identity", [
    {"site": "SPR1"}, {"site": "bad-code"}, {"site": None}, {"site": 123},
    {"site": "SPR1", "applianceInfo": {"site": "OTH1"}},
])
def test_stale_code_appliance_identity_without_lan_blocks_before_start(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        identity: dict[str, Any]) -> None:
    from app import main
    from app.options import OptionsService

    save(client, site(code="SPR1"))
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)

    def read(path):
        if path == "/appliance":
            return [{"nePk": "1.NE", "hostName": "Foreign", "serial": "123", **identity}]
        if identity.get("site") != "SPR1":
            return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
                {"ip": "192.168.41.2", "mask": 24}]}]}
        return {"modeIfs": [{"ifName": "wan0", "applianceIPs": [
            {"ip": "", "mask": "", "dhcp": True, "intf_mode": "dhcpv4"}]}]}

    service = OptionsService(fetchers={"mist": lambda: [{"name": "Other"}],
                                      "lans": lambda: read,
                                      "unifi": _clean_unifi})
    monkeypatch.setattr(main, "OPTIONS", service)
    evidence = service.snapshot(tmp_path, validation=True)
    if identity == {"site": "SPR1"}:
        assert evidence["code_inventory_complete"]
        assert evidence["options"]["orchestrator_codes"] == ["SPR1"]
        assert evidence["code_claims"][0]["site_code"] == "SPR1"
        assert not any(e.get("source") == "orchestrator" for e in evidence["occupied"])
    else:
        assert not evidence["code_inventory_complete"]

    def no_start(*args, **kwargs):
        pytest.fail("build started before inventory verification")

    monkeypatch.setattr(builds, "start_build", no_start)
    before = set((tmp_path / "builds").iterdir())
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 409, response.text
    assert set((tmp_path / "builds").iterdir()) == before
    assert not builds._BUILDS and not loaded


@pytest.mark.parametrize("identity", [
    {}, {"site": ""}, {"site": "  "}, {"applianceInfo": {"site": ""}},
])
def test_unassigned_appliance_allows_execute_admission(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        identity: dict[str, Any]) -> None:
    from app import main
    from app.options import OptionsService

    save(client, site(code="SPR1"))
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)

    def read(path):
        if path == "/appliance":
            return [{"nePk": "1.NE", **identity}]
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "192.168.41.2", "mask": 24}]}]}

    service = OptionsService(fetchers={"mist": lambda: [{"name": "Other"}],
                                      "lans": lambda: read,
                                      "unifi": _clean_unifi})
    monkeypatch.setattr(main, "OPTIONS", service)
    evidence = service.snapshot(tmp_path, validation=True)
    assert evidence["code_inventory_complete"]
    assert evidence["code_claims"] == evidence["options"]["orchestrator_codes"] == []
    assert any(entry["source"] == "orchestrator" for entry in evidence["occupied"])
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 200, response.text
    final = wait_build(client, response.json()["build_id"])
    assert final["status"] == "ok", final
    assert loaded == ZTP_STAGES


def test_r9a_hold_blocks_web_admission_before_ownership_reads(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app import instances, main, r9a_holds, storage

    save(client, site())
    _fake_execute_env(monkeypatch)
    identity = instances.read_instance(tmp_path, "RVB1")["instance_id"]
    snapshot = storage.Snapshot.read(tmp_path / "sites" / "RVB1.json", "RVB1")
    r9a_holds.record(snapshot, identity, [(["ec01"], "RVB1-EC01", 91)])
    def no_admission(*args: Any, **kwargs: Any) -> None:
        pytest.fail("ownership admission must not run while a hold is pending")
    monkeypatch.setattr(main, "_execute_code_admission", no_admission)
    response = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert response.status_code == 409
    assert all(value in response.json()["detail"] for value in ("ec01", "RVB1-EC01", "91"))
    assert not builds._BUILDS


@pytest.mark.parametrize("change", [
    "unchanged", "reordered", "foreign_added", "foreign_replaced", "removed",
    "owned_added", "relabeled", "registration_changed", "duplicate", "invalid_row",
    "malformed_code", "orch_offline", "mist_offline", "mist_foreign",
    "mist_owned_changed", "mist_removed", "mist_duplicate", "mist_new_owned",
    "mist_new_foreign",
])
def test_execute_worker_revalidates_bound_ownership_before_dispatch(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        change: str) -> None:
    from app import instances, main
    from app.options import OptionsService
    from pipeline import build_site
    from pipeline.http import ExecuteHttp

    save(client, site(code="SPR1"))
    _fake_execute_env(monkeypatch)
    instance = instances.read_instance(tmp_path, "SPR1")
    assert instance
    instances.remember_devices(tmp_path, "SPR1", instance["instance_id"],
                               [["1.NE", "123", "edge"], ["2.NE", "456", "edge-2"]])
    monkeypatch.setattr(builds, "instance_mist_site_ids",
                        lambda code: {"site-1", "site-2"})
    tree = [{"nePk": "1.NE", "site": "SPR1", "hostName": "Edge", "serial": "123"}]
    if change == "reordered":
        tree.append({"nePk": "2.NE", "site": "SPR1",
                     "hostName": "Edge-2", "serial": "456"})
    mist_sites = ([{"name": "Other"}] if change.startswith("mist_new") else
                  [{"id": "site-1", "name": "Riverbend", "code": "SPR1"}])
    changed = False
    reads = {"mist": 0, "lans": 0}

    def read(path):
        if path == "/appliance":
            reads["lans"] += 1
            if changed and change == "orch_offline":
                raise RuntimeError("offline")
            return tree
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "10.2.0.2", "mask": 24}]}]}

    def mist():
        reads["mist"] += 1
        if changed and change == "mist_offline":
            raise RuntimeError("offline")
        return mist_sites

    service = OptionsService(fetchers={"mist": mist, "lans": lambda: read,
                                      "unifi": _clean_unifi},
                             clock=lambda: 100.0)
    monkeypatch.setattr(main, "OPTIONS", service)
    loaded = install_stages(monkeypatch)
    live_calls = []

    def no_live_calls(*args, **kwargs):
        live_calls.append((args, kwargs))
        raise AssertionError("ownership test attempted a live call")

    monkeypatch.setattr(ExecuteHttp, "call", no_live_calls)
    run_build = build_site.run_build

    def mutate_before_worker_dispatch(*args, **kwargs):
        nonlocal changed
        changed = True
        if change == "foreign_added":
            tree.append({"nePk": "3.NE", "site": "SPR1",
                         "hostName": "Foreign", "serial": "789"})
        elif change == "foreign_replaced":
            tree[0]["serial"] = "789"
        elif change == "removed":
            tree[0]["site"] = ""
        elif change == "owned_added":
            tree.append({"nePk": "2.NE", "site": "SPR1",
                         "hostName": "Edge-2", "serial": "456"})
        elif change == "relabeled":
            tree[0]["hostName"] = "Renamed"
        elif change == "registration_changed":
            tree[0]["nePk"] = "2.NE"
            tree[0]["serial"] = "456"
        elif change == "duplicate":
            tree.append(dict(tree[0]))
        elif change == "invalid_row":
            tree.append(None)
        elif change == "malformed_code":
            tree[0]["site"] = "bad-code"
        elif change in ("mist_foreign", "mist_new_foreign"):
            mist_sites[:] = [{"id": "foreign", "name": "Foreign", "code": "SPR1"}]
        elif change in ("mist_owned_changed", "mist_new_owned"):
            mist_sites[:] = [{"id": "site-2", "name": "Riverbend", "code": "SPR1"}]
        elif change == "mist_removed":
            mist_sites[:] = [{"name": "Other"}]
        elif change == "mist_duplicate":
            mist_sites.append(dict(mist_sites[0]))
        elif change == "reordered":
            tree.reverse()
        return run_build(*args, **kwargs)

    monkeypatch.setattr(build_site, "run_build", mutate_before_worker_dispatch)
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 200, response.text
    build_id = response.json()["build_id"]
    final = wait_build(client, build_id)
    assert reads == {"mist": 2, "lans": 2}
    assert not live_calls
    if change in ("unchanged", "reordered"):
        assert final["status"] == "ok", final
        assert loaded == ZTP_STAGES
    else:
        assert final["status"] == "failed", final
        assert "ownership revalidation failed" in final["error"]
        assert not loaded
        assert all(stage["status"] == "skipped" for stage in final["stages"])
    record = json.loads((tmp_path / "builds" / f"{build_id}.json").read_text())
    assert record["admitted_mist_site_id"] == (None if change.startswith("mist_new") else "site-1")
    assert record["owned_mist_site_ids"] == ["site-1", "site-2"]
    expected_claims = [{
        "site_code": "SPR1", "label": "Edge", "owner_code": "SPR1",
        "registration": ["1.NE", "123", "edge"],
    }]
    if change == "reordered":
        expected_claims.append({
            "site_code": "SPR1", "label": "Edge-2", "owner_code": "SPR1",
            "registration": ["2.NE", "456", "edge-2"],
        })
    expected_claims.sort(key=lambda claim: json.dumps(claim, sort_keys=True))
    assert record["expected_orchestrator_claims"] == expected_claims
    assert set(response.json()) == set(final) == STATUS_KEYS
    builds._BUILDS.clear()
    assert set(client.get(f"/api/build/{build_id}").json()) == STATUS_KEYS


@pytest.mark.parametrize(("codes", "claims", "allowed"), [
    (["SPR1"], [{"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"}], True),
    (["SPR1"], [], False),
    (["SPR1"], None, False),
    ([], [{"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"}], False),
    (["SPR1"], [{"source": "orchestrator", "site_code": "SPR1"}], False),
    (["SPR1", "SPR1"], [{"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"}], False),
    (["SPR1", "SPR1"], [{"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"}] * 2, False),
    (["SPR1", "SPR1"], [
        {"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"},
        {"source": "orchestrator", "site_code": "SPR1"},
    ], False),
    (["SPR1", "SPR1"], [
        {"source": "orchestrator", "site_code": "SPR1", "owner_code": "SPR1"},
    ] * 3, False),
    (["SPR1"], [{"source": "orchestrator", "site_code": "SPR1", "owner_code": "OTHER"}], False),
])
def test_stale_code_requires_matching_owned_appliance_evidence(
        monkeypatch: pytest.MonkeyPatch, codes, claims, allowed) -> None:
    from app import main

    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True, "code_inventory_complete": True,
        "options": {"mist_codes": [], "orchestrator_codes": codes},
        "code_claims": claims,
    })
    if allowed:
        main._execute_code_inventory_check("SPR1")
    else:
        with pytest.raises(HTTPException) as exc:
            main._execute_code_inventory_check("SPR1")
        assert exc.value.status_code == 409


def test_stale_code_rejects_missing_claims(monkeypatch: pytest.MonkeyPatch) -> None:
    from app import main

    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True, "code_inventory_complete": True,
        "options": {"mist_codes": [], "orchestrator_codes": ["SPR1"]},
    })
    with pytest.raises(HTTPException) as exc:
        main._execute_code_inventory_check("SPR1")
    assert exc.value.status_code == 409


@pytest.mark.parametrize("change", ["mist", "lans", "mist_failure", "lans_failure"])
def test_stale_code_execute_refreshes_cached_inventory_before_start(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        change: str) -> None:
    from app import main
    from app.options import OptionsService

    save(client, site(code="SPR1"))
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)
    calls = {"mist": 0, "lans": 0}
    upstream = {"change": False}

    def mist():
        calls["mist"] += 1
        if upstream["change"] and change == "mist_failure":
            raise RuntimeError("Mist unavailable")
        if upstream["change"] and change == "mist":
            return [{"id": "foreign", "name": "Other", "code": "SPR1"}]
        return [{"name": "Existing"}]

    def read(path):
        if path == "/appliance":
            if upstream["change"] and change == "lans_failure":
                raise RuntimeError("Orchestrator unavailable")
            if upstream["change"] and change == "lans":
                return [{"nePk": "1.NE", "applianceInfo": {"site": "SPR1"}}]
            return [{"nePk": "1.NE", "applianceInfo": {"site": "OTH1"}}]
        assert path == "/deployment?nePk=1.NE"
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "192.168.41.2", "mask": 24}]}]}

    def lans():
        calls["lans"] += 1
        return read

    service = OptionsService(fetchers={"mist": mist, "lans": lans,
                                      "orchestrator": lambda: {},
                                      "unifi": lambda: [{"ip_subnet": "10.1.0.1/24"}]},
                             clock=lambda: 100.0)
    monkeypatch.setattr(main, "OPTIONS", service)
    initial = service.snapshot(tmp_path, validation=True)
    assert initial["code_inventory_complete"]
    assert initial["options"]["mist_codes"] == []
    assert initial["options"]["orchestrator_codes"] == ["OTH1"]
    assert calls == {"mist": 1, "lans": 1}
    upstream["change"] = True

    def no_start(*args, **kwargs):
        pytest.fail("build started before inventory verification")

    monkeypatch.setattr(builds, "start_build", no_start)
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 409, response.text
    expected = {"mist": "Mist", "lans": "Orchestrator"}.get(change, "verify")
    assert expected.lower() in response.json()["detail"].lower()
    assert calls == {"mist": 2, "lans": 2}
    assert not builds._BUILDS and not list((tmp_path / "builds").iterdir())
    assert not loaded


@pytest.mark.parametrize(("code", "execute"), [
    ("SPR1", False), ("SUN1", False), ("RVB1", False),
])
def test_dry_runs_do_not_check_code_inventory(
        client: TestClient, monkeypatch: pytest.MonkeyPatch, code: str,
        execute: bool) -> None:
    from app import main

    save(client, site(code=code))
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)

    def unexpected_snapshot(*args, **kwargs):
        pytest.fail("unrelated launch requested inventory")

    monkeypatch.setattr(main.OPTIONS, "snapshot", unexpected_snapshot)
    monkeypatch.setattr(builds, "instance_mist_site_ids", unexpected_snapshot)
    start_build = builds.start_build
    launches = []

    def record_start(*args, **kwargs):
        launches.append(kwargs)
        return start_build(*args, **kwargs)

    monkeypatch.setattr(builds, "start_build", record_start)
    for _ in range(2):
        response = client.post("/api/build", json={"code": code, "execute": execute})
        assert response.status_code == 200, response.text
        assert wait_build(client, response.json()["build_id"])["status"] == "ok"
        assert "admitted_mist_site_id" not in builds._BUILDS[response.json()["build_id"]]
        assert "owned_mist_site_ids" not in builds._BUILDS[response.json()["build_id"]]
    assert loaded == ZTP_STAGES * 2
    assert [launch["admitted_mist_site_id"] for launch in launches] == [None, None]
    assert [launch["owned_mist_site_ids"] for launch in launches] == [None, None]


def test_stale_code_rerun_excludes_only_verified_instance_owners(
        client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app import main, instances
    from app.options import OptionsService
    from pipeline.stages import StageResult

    save(client, site(code="SPR1"))
    _fake_execute_env(monkeypatch)
    instance = instances.read_instance(tmp_path, "SPR1")
    assert instance
    directory = tmp_path / "builds" / "SPR1-20260101T000000Z"
    directory.mkdir()
    (directory / "mist-site-execute.json").write_text(json.dumps({
        "site": {"site_id": "own-site"}}))
    (tmp_path / "builds" / "old.json").write_text(json.dumps({
        "build_id": "old", "code": "SPR1", "site_instance_id": instance["instance_id"],
        "dry_run": False, "out_dir": str(directory)}))
    tree = [{"nePk": "1.NE", "hostName": "Riverbend-EC01", "serial": "123456",
             "applianceInfo": {"site": "SPR1"}}]
    mist = [{"id": "own-site", "name": "Riverbend", "code": "SPR1"}]

    def read(path):
        if path == "/appliance":
            return tree
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "192.168.40.2", "mask": 24}]}]}

    def service():
        return OptionsService(fetchers={"mist": lambda: mist, "lans": lambda: read,
                                        "unifi": _clean_unifi})

    monkeypatch.setattr(main, "OPTIONS", service())
    contexts = []

    def capture_context(ctx, io):
        contexts.append(ctx.owned_mist_site_ids)
        return StageResult("preconfig_ztp", True, [], "captured")

    install_stages(monkeypatch, {"preconfig_ztp": capture_context})
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 200, response.text
    assert wait_build(client, response.json()["build_id"])["status"] == "ok"
    assert builds._BUILDS[response.json()["build_id"]]["owned_mist_site_ids"] == ["own-site"]

    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 200, response.text
    assert wait_build(client, response.json()["build_id"])["status"] == "ok"
    assert contexts == [("own-site",), ("own-site",)]

    tree.append({"nePk": "2.NE", "hostName": "Other-EC01", "serial": "654321",
                 "applianceInfo": {"site": "SPR1"}})
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 409 and "Orchestrator" in response.json()["detail"]

    tree.pop()
    mist[0]["id"] = "foreign-site"
    mist[0]["name"] = "Foreign site"
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 409 and "Mist" in response.json()["detail"]

    mist[0]["id"] = "own-site"
    mist[0]["name"] = "Riverbend"
    mist[0]["address"] = "Unrelated address"
    record_path = tmp_path / "builds" / "old.json"
    record = json.loads(record_path.read_text())
    record["site_instance_id"] = "previous-instance"
    record_path.write_text(json.dumps(record))
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 409 and "Mist" in response.json()["detail"]


@pytest.mark.parametrize(("live_ids", "admitted"), [
    (["replacement-site"], True),
    (["foreign-site"], False),
    (["old-site", "replacement-site"], False),
    (["replacement-site", "foreign-site"], False),
    ([""], False),
])
@pytest.mark.parametrize("provisional", [False, True])
def test_stale_code_retry_accepts_durable_mist_identity(
        client: TestClient, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, live_ids: list[str],
        admitted: bool, provisional: bool) -> None:
    """Only a sole live site owned by this instance admits a retry."""
    from app import instances, main
    from app.options import OptionsService

    save(client, site(code="SPR1"))
    _fake_execute_env(monkeypatch)
    instance = instances.read_instance(tmp_path, "SPR1")
    assert instance

    for index, site_id in enumerate(("old-site", "replacement-site")):
        directory = tmp_path / "builds" / f"SPR1-20261218T00000{index}Z"
        directory.mkdir(parents=True)
        (directory / "mist-site-identity.json").write_text(json.dumps({
            "schema_version": 1, "code": "SPR1",
            "name": "Riverbend", "site_id": site_id,
            **({"provisional": True} if provisional else {}),
        }))
        (tmp_path / "builds" / f"failed-build-{index}.json").write_text(json.dumps({
            "build_id": f"failed-build-{index}", "code": "SPR1",
            "site_instance_id": instance["instance_id"],
            "dry_run": False, "out_dir": str(directory),
        }))
    assert builds.instance_mist_site_ids("SPR1") == {"old-site", "replacement-site"}

    calls = {"mist": 0, "lans": 0}
    live = ["old-site"]

    def mist():
        calls["mist"] += 1
        return [{"id": site_id,
                 "name": "Foreign site" if site_id == "foreign-site" else "Riverbend",
                 "code": "SPR1"}
                for site_id in live]

    def read(path):
        if path == "/appliance":
            return [{"nePk": "1.NE", "applianceInfo": {"site": "OTH1"}}]
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "10.2.0.2", "mask": 24}]}]}

    def lans():
        calls["lans"] += 1
        return read

    service = OptionsService(
        fetchers={"mist": mist, "lans": lans,
                  "orchestrator": lambda: {},
                  "unifi": lambda: [{"ip_subnet": "10.1.0.1/24"}]},
        clock=lambda: 100.0)
    monkeypatch.setattr(main, "OPTIONS", service)
    service.snapshot(tmp_path, validation=True)
    live[:] = live_ids
    loaded = install_stages(monkeypatch)

    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    if admitted:
        assert response.status_code == 200, response.text
        final = wait_build(client, response.json()["build_id"])
        assert final["status"] == "ok", final
        assert builds._BUILDS[response.json()["build_id"]]["admitted_mist_site_id"] == live_ids[0]
        assert loaded == ZTP_STAGES
    else:
        assert response.status_code == 409, response.text
        assert "Mist" in response.json()["detail"]
        assert not builds._BUILDS and not loaded
    assert calls == {"mist": 3 if admitted else 2,
                     "lans": 3 if admitted else 2}


def test_stale_code_retry_rejects_multiple_matching_mist_code_entries(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from app import main

    monkeypatch.setattr(builds, "instance_mist_site_ids",
                        lambda code: {"old-site", "replacement-site"})
    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True,
        "code_inventory_complete": True,
        "options": {
            "mist_codes": ["SPR1", "spr1"],
            "mist_sites": [{"id": "replacement-site", "code": "SPR1"}],
            "orchestrator_codes": [],
        },
    })
    with pytest.raises(HTTPException) as exc:
        main._execute_code_inventory_check("SPR1")
    assert exc.value.status_code == 409
    assert "Mist" in exc.value.detail


@pytest.mark.parametrize("minimal", [False, True])
def test_mist_admission_requires_current_instance_artifact(
        client, tmp_path, monkeypatch, minimal):
    from app import instances, main
    from app.options import OptionsService

    save(client, site(code="SPR1", notes="Saved notes"))
    manifest = json.loads((tmp_path / "sites/SPR1.json").read_text())
    saved = manifest["site"]
    row = {"id": "recovered-site", "code": "spr1", "name": " riverbend "}
    if not minimal:
        row.update({key: saved[key] for key in ("address", "notes")})
        row.update(country_code=" us ", timezone=" america/new_york ",
                   latlng={key: saved[key] for key in ("lat", "lng")})
    monkeypatch.setattr(main, "OPTIONS", OptionsService(fetchers={
        "mist": lambda: [row],
        "lans": lambda: _unowned_lans(),
        "unifi": _clean_unifi,
    }))
    instance_path = tmp_path / "sites/.instances/SPR1.json"
    before = instance_path.read_bytes()
    instance = instances.read_instance(tmp_path, "SPR1")
    assert builds.instance_mist_site_ids("SPR1") == set()
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 409, response.text
    assert not loaded and instance_path.read_bytes() == before

    directory = tmp_path / "builds/SPR1-failed"
    directory.mkdir(parents=True)
    (directory / "mist-site-identity.json").write_text(json.dumps({
        "schema_version": 1, "code": "SPR1", "name": saved["name"],
        "site_id": "recovered-site", "provisional": True,
    }))
    (directory.parent / "failed.json").write_text(json.dumps({
        "build_id": "failed", "code": "SPR1", "site_instance_id": instance["instance_id"],
        "dry_run": False, "status": "failed", "out_dir": str(directory),
    }))
    assert builds.instance_mist_site_ids("SPR1") == {"recovered-site"}
    assert main._execute_code_inventory_check("SPR1") == "recovered-site"
    main._execute_code_revalidation("SPR1", "recovered-site", [])
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 200, response.text
    final = wait_build(client, response.json()["build_id"])
    assert final["status"] == "ok", final
    assert loaded == ZTP_STAGES
    assert builds._BUILDS[response.json()["build_id"]]["admitted_mist_site_id"] == "recovered-site"
    assert instance_path.read_bytes() == before


@pytest.mark.parametrize("history", ["provisional", "mixed", "verified"])
@pytest.mark.parametrize("live_site", ["absent", "missing_code"])
@pytest.mark.parametrize("entrypoint", ["web", "standalone"])
def test_absent_provisional_mist_identity_safe_stops_before_launch(
        client, tmp_path, monkeypatch, capsys, history, live_site, entrypoint):
    from app import instances, main
    from app.options import OptionsService
    from pipeline import build_site
    from pipeline.stages import StageResult

    save(client, site())
    _fake_execute_env(monkeypatch)
    instance = instances.read_instance(tmp_path, "RVB1")
    identities = [("posted-site", history != "verified")]
    if history == "mixed":
        identities.append(("historical-site", False))
    for index, (site_id, provisional) in enumerate(identities):
        directory = tmp_path / "builds" / f"RVB1-previous-{index}"
        directory.mkdir(parents=True)
        (directory / "mist-site-identity.json").write_text(json.dumps({
            "schema_version": 1, "code": "RVB1", "name": "Riverbend",
            "site_id": site_id, "provisional": provisional,
        }))
        (directory.parent / f"previous-{index}.json").write_text(json.dumps({
            "build_id": f"previous-{index}", "code": "RVB1",
            "site_instance_id": instance["instance_id"],
            "dry_run": False, "out_dir": str(directory),
        }))
    assert builds.instance_provisional_mist_site_ids("RVB1") == (
        set() if history == "verified" else {"posted-site"})
    assert builds.instance_mist_site_ids("RVB1") == {value for value, _ in identities}

    rows = [{"id": "posted-site", "name": "Riverbend", "code": "RVB1"}]
    reads = []

    def mist():
        reads.append(True)
        return rows

    service = OptionsService(fetchers={
        "mist": mist,
        "lans": lambda: _unowned_lans(),
        "unifi": _clean_unifi,
    }, clock=lambda: 100.0)
    monkeypatch.setattr(main, "OPTIONS", service)
    service.snapshot(tmp_path, validation=True)
    rows[:] = ([{"id": "other-site", "name": "Other", "code": "OTH1"}]
               if live_site == "absent" else [{"id": "posted-site", "name": "Riverbend"}])
    before = set((tmp_path / "builds").iterdir())
    starts = []
    start_build = builds.start_build

    def record_start(*args, **kwargs):
        starts.append(kwargs)
        return start_build(*args, **kwargs)

    monkeypatch.setattr(builds, "start_build", record_start)
    contexts = []

    def capture_context(ctx, io):
        contexts.append((ctx.admitted_mist_site_id, ctx.owned_mist_site_ids))
        return StageResult("eve_lab", True, [], "captured")

    loaded = install_stages(monkeypatch, {"eve_lab": capture_context})
    if entrypoint == "web":
        response = client.post("/api/build", json={"code": "RVB1", "execute": True})
        if history == "verified":
            assert response.status_code == 200, response.text
            assert wait_build(client, response.json()["build_id"])["status"] == "ok"
        else:
            assert response.status_code == 409, response.text
            detail = response.json()["detail"]
    else:
        result = build_site.main(_cli_args(tmp_path) + ["--execute"])
        assert result == (0 if history == "verified" else 2)
        detail = capsys.readouterr().err
    if history == "verified":
        assert loaded == (ZTP_STAGES if entrypoint == "web" else ["eve_lab"])
        assert contexts == [(None, ("posted-site",))]
        assert len(reads) == 3
    else:
        assert all(text in detail.lower() for text in
                   ("provisional", "safe stop", "fresh mist inventory", "reconcile", "rerun admission"))
        assert not starts and not loaded and not contexts and not builds._BUILDS
        assert set((tmp_path / "builds").iterdir()) == before
        assert not _cli_out(tmp_path).exists()
        assert len(reads) == 2


@pytest.mark.parametrize("entrypoint", ["web", "standalone"])
def test_provisional_mist_disappearing_before_dispatch_safe_stops(
        client, tmp_path, monkeypatch, capsys, entrypoint):
    from app import instances, main
    from app.options import OptionsService
    from pipeline import build_site

    save(client, site())
    _fake_execute_env(monkeypatch)
    instance = instances.read_instance(tmp_path, "RVB1")
    directory = tmp_path / "builds/RVB1-failed"
    directory.mkdir(parents=True)
    (directory / "mist-site-identity.json").write_text(json.dumps({
        "schema_version": 1, "code": "RVB1", "name": "Riverbend",
        "site_id": "posted-site", "provisional": True,
    }))
    (directory.parent / "failed.json").write_text(json.dumps({
        "build_id": "failed", "code": "RVB1",
        "site_instance_id": instance["instance_id"],
        "dry_run": False, "out_dir": str(directory),
    }))
    reads = []

    def mist():
        reads.append(True)
        return ([{"id": "posted-site", "code": "RVB1", "name": "Riverbend"}]
                if len(reads) == 1 else [{"id": "other-site", "name": "Other", "code": "OTH1"}])

    monkeypatch.setattr(main, "OPTIONS", OptionsService(fetchers={
        "mist": mist,
        "lans": lambda: _unowned_lans(),
        "unifi": _clean_unifi,
    }, clock=lambda: 100.0))
    loaded = install_stages(monkeypatch)
    if entrypoint == "web":
        response = client.post("/api/build", json={"code": "RVB1", "execute": True})
        assert response.status_code == 200, response.text
        final = wait_build(client, response.json()["build_id"])
        assert final["status"] == "failed", final
        assert all(stage["status"] == "skipped" for stage in final["stages"])
        detail = final["error"]
    else:
        assert build_site.main(_cli_args(tmp_path) + ["--execute"]) == 2
        detail = capsys.readouterr().err
    assert all(text in detail.lower() for text in
               ("ownership revalidation failed", "provisional", "safe stop", "reconcile"))
    assert len(reads) == 2 and not loaded


@pytest.mark.parametrize("intent_state", ["current", "old", "malformed"])
@pytest.mark.parametrize("live_site", ["matching", "absent", "same_name_no_code"])
def test_mist_diagnostic_intent_never_authorizes_or_blocks_admission(
        client, tmp_path, monkeypatch, intent_state, live_site):
    from app import instances, main
    from app.options import OptionsService
    from pipeline.ctx import BuildContext
    from pipeline.stages.mist_site import build_site_create

    save(client, site(code="SPR1"))
    _fake_execute_env(monkeypatch)
    instance = instances.read_instance(tmp_path, "SPR1")
    manifest = json.loads((tmp_path / "sites/SPR1.json").read_text())
    ctx = BuildContext.from_manifest(manifest)
    body = build_site_create(ctx)["body"]
    intent = {"schema_version": 1, "code": "SPR1", "name": ctx.name,
              "site_instance_id": instance["instance_id"], "body": body}
    rows = [{"id": "unowned-site", "code": "SPR1", **body}]
    if live_site == "absent":
        rows = [{"id": "other-site", "name": "Other", "code": "OTH1"}]
    elif live_site == "same_name_no_code":
        rows = [{"id": "unowned-site", "name": ctx.name}]
    directory = tmp_path / "builds/SPR1-failed"
    directory.mkdir(parents=True)
    if intent_state == "old":
        intent["site_instance_id"] = "old-instance"
    elif intent_state == "malformed":
        del intent["body"]["address"]
    intent_path = directory / "mist-site-create-intent.json"
    intent_path.write_text(json.dumps(intent))
    record = {"build_id": "failed", "code": "SPR1",
              "site_instance_id": instance["instance_id"],
              "dry_run": False, "status": "failed", "out_dir": str(directory)}
    record_path = directory.parent / "failed.json"
    record_path.write_text(json.dumps(record))
    monkeypatch.setattr(main, "OPTIONS", OptionsService(fetchers={
        "mist": lambda: rows,
        "lans": lambda: _unowned_lans(),
        "unifi": _clean_unifi,
    }))
    loaded = install_stages(monkeypatch)
    identity_path = directory / "mist-site-identity.json"
    instance_path = tmp_path / "sites/.instances/SPR1.json"
    before = instance_path.read_bytes()
    assert builds.instance_mist_site_ids("SPR1") == set()
    with pytest.raises(ValueError, match="revalidation failed"):
        main._execute_code_revalidation("SPR1", "unowned-site", [])
    assert not identity_path.exists()

    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    if live_site != "matching":
        assert response.status_code == 200, response.text
        assert wait_build(client, response.json()["build_id"])["status"] == "ok"
        assert loaded == ZTP_STAGES
        assert builds._BUILDS[response.json()["build_id"]]["admitted_mist_site_id"] is None
    else:
        assert response.status_code == 409, response.text
        assert "occupied in Mist" in response.json()["detail"]
        assert "manually remove or reconcile" in response.json()["detail"]
        assert not loaded
    assert not identity_path.exists()
    assert builds.instance_mist_site_ids("SPR1") == set()
    assert instance_path.read_bytes() == before
    assert json.loads(record_path.read_text()) == record
    assert json.loads(intent_path.read_text()) == intent


@pytest.mark.parametrize("conflict", [
    "no_record", "no_artifact", "sidecar_only", "other_id",
    "other_instance", "other_code", "dry_run", "duplicate",
])
def test_mist_admission_rejects_unlinked_or_conflicting_evidence(
        client, tmp_path, monkeypatch, conflict):
    from app import instances, main
    from app.options import OptionsService

    save(client, site(code="SPR1"))
    saved = json.loads((tmp_path / "sites/SPR1.json").read_text())["site"]
    row = {"id": "recovered-site", "code": "SPR1", "name": saved["name"],
           **{key: saved[key] for key in ("address", "country_code", "timezone", "notes")},
           "latlng": {key: saved[key] for key in ("lat", "lng")}}
    rows = [row]
    if conflict == "duplicate":
        rows.append(dict(row, id="duplicate-site"))
    instance_path = tmp_path / "sites/.instances/SPR1.json"
    instance = instances.read_instance(tmp_path, "SPR1")
    if conflict == "sidecar_only":
        instance_path.write_text(json.dumps({**instance, "provisional_mist_site_ids": ["recovered-site"]}))
    directory = tmp_path / "builds/SPR1-failed"
    directory.mkdir(parents=True)
    if conflict not in ("no_artifact", "sidecar_only"):
        (directory / "mist-site-identity.json").write_text(json.dumps({
            "schema_version": 1, "code": "SPR1", "name": saved["name"],
            "site_id": "foreign-site" if conflict == "other_id" else "recovered-site",
            "provisional": True,
        }))
    if conflict not in ("no_record", "sidecar_only"):
        (directory.parent / "failed.json").write_text(json.dumps({
            "build_id": "failed", "code": "SUN1" if conflict == "other_code" else "SPR1",
            "site_instance_id": "other-instance" if conflict == "other_instance" else instance["instance_id"],
            "dry_run": conflict == "dry_run", "status": "failed", "out_dir": str(directory),
        }))
    monkeypatch.setattr(main, "OPTIONS", OptionsService(fetchers={
        "mist": lambda: rows,
        "lans": lambda: _unowned_lans(),
        "unifi": _clean_unifi,
    }))
    before = instance_path.read_bytes()
    with pytest.raises(HTTPException) as exc:
        main._execute_code_inventory_check("SPR1")
    assert exc.value.status_code == 409
    with pytest.raises(ValueError, match="revalidation failed"):
        main._execute_code_revalidation("SPR1", None, [])
    assert instance_path.read_bytes() == before


@pytest.mark.parametrize("provisional", [False, True])
@pytest.mark.parametrize("identity", [
    {"schema_version": 2, "code": "SPR1", "name": "Riverbend",
     "site_id": "site"},
    {"schema_version": 1, "code": "SUN1", "name": "Riverbend",
     "site_id": "site"},
    {"schema_version": 1, "code": "SPR1", "name": " ",
     "site_id": "site"},
    {"schema_version": 1, "code": "SPR1", "name": "Riverbend",
     "site_id": " "},
])
def test_malformed_or_unrelated_mist_identity_is_not_owned(
        client: TestClient, tmp_path: Path,
        identity: dict[str, Any], provisional: bool) -> None:
    from app import instances

    save(client, site(code="SPR1"))
    instance = instances.read_instance(tmp_path, "SPR1")
    assert instance
    directory = tmp_path / "builds" / "SPR1-20261218T000000Z"
    directory.mkdir(parents=True)
    (directory / "mist-site-identity.json").write_text(json.dumps({
        **identity, **({"provisional": True} if provisional else {}),
    }))
    (tmp_path / "builds" / "failed-build.json").write_text(json.dumps({
        "build_id": "failed-build", "code": "SPR1",
        "site_instance_id": instance["instance_id"],
        "dry_run": False, "out_dir": str(directory),
    }))

    assert builds.instance_mist_site_ids("SPR1") == set()
    assert builds.instance_provisional_mist_site_ids("SPR1") == set()


@pytest.mark.parametrize("foreign_field", ["site_instance_id", "code"])
def test_provisional_mist_identity_rejects_foreign_build(
        client: TestClient, tmp_path: Path, foreign_field: str) -> None:
    from app import instances

    save(client, site(code="SPR1"))
    instance = instances.read_instance(tmp_path, "SPR1")
    assert instance
    directory = tmp_path / "builds" / "SPR1-20261218T000000Z"
    directory.mkdir(parents=True)
    (directory / "mist-site-identity.json").write_text(json.dumps({
        "schema_version": 1, "code": "SPR1", "name": "Riverbend",
        "site_id": "provisional-site", "provisional": True,
    }))
    record = {
        "build_id": "failed-build", "code": "SPR1",
        "site_instance_id": instance["instance_id"],
        "dry_run": False, "out_dir": str(directory),
    }
    record[foreign_field] = "foreign-instance" if foreign_field == "site_instance_id" else "SUN1"
    (tmp_path / "builds" / "failed-build.json").write_text(json.dumps(record))

    assert builds.instance_mist_site_ids("SPR1") == set()
    assert builds.instance_mist_site_ids("SUN1") == set()
    assert builds.instance_provisional_mist_site_ids("SPR1") == set()
    assert builds.instance_provisional_mist_site_ids("SUN1") == set()


@pytest.mark.parametrize("ignored", [
    "foreign_code", "previous_instance", "dry_run", "mismatched_build_id",
    "no_record", "sidecar_only", "execute_only", "malformed_record",
    "malformed_json", "malformed_identity", "boolean_schema", "nonstring_name",
    "nonstring_id", "provisional_string", "provisional_integer",
    "identity_symlink", "record_symlink", "directory_symlink", "foreign_directory",
    "builds_symlink",
])
def test_ignored_provisional_mist_artifacts_do_not_block_new_create(
        client, tmp_path, monkeypatch, ignored):
    from app import instances, main

    save(client, site(code="SPR1"))
    _fake_execute_env(monkeypatch)
    instance = instances.read_instance(tmp_path, "SPR1")
    root = tmp_path / "builds"
    directory = root / "SPR1-failed"
    directory.mkdir(parents=True)
    identity_path = directory / "mist-site-identity.json"
    identity = {
        "schema_version": 1, "code": "SPR1", "name": "Riverbend",
        "site_id": "posted-site", "provisional": True,
    }
    if ignored == "malformed_identity":
        identity["site_id"] = " "
    elif ignored == "boolean_schema":
        identity["schema_version"] = True
    elif ignored == "nonstring_name":
        identity["name"] = ["Riverbend"]
    elif ignored == "nonstring_id":
        identity["site_id"] = ["posted-site"]
    elif ignored == "provisional_string":
        identity["provisional"] = "true"
    elif ignored == "provisional_integer":
        identity["provisional"] = 1
    identity_path.write_text(json.dumps(identity))
    record_path = root / "failed.json"
    record = {
        "build_id": "failed", "code": "SPR1",
        "site_instance_id": instance["instance_id"],
        "dry_run": False, "out_dir": str(directory),
    }
    if ignored == "foreign_code":
        record["code"] = "SUN1"
    elif ignored == "previous_instance":
        record["site_instance_id"] = "previous-instance"
    elif ignored == "dry_run":
        record["dry_run"] = True
    elif ignored == "mismatched_build_id":
        record["build_id"] = "foreign"
    elif ignored == "foreign_directory":
        foreign = tmp_path / "SPR1-foreign"
        directory.rename(foreign)
        record["out_dir"] = str(foreign)
    record_path.write_text(json.dumps(record))
    if ignored == "no_record":
        record_path.unlink()
    elif ignored in ("sidecar_only", "execute_only"):
        identity_path.unlink()
        if ignored == "sidecar_only":
            (tmp_path / "sites/.instances/SPR1.json").write_text(json.dumps({
                **instance, "provisional_mist_site_ids": ["posted-site"],
            }))
        else:
            (directory / "mist-site-execute.json").write_text(json.dumps({
                "site": {"site_id": "posted-site", "provisional": True},
            }))
    elif ignored == "malformed_record":
        record_path.write_text("{")
    elif ignored == "malformed_json":
        identity_path.write_text("{")
    elif ignored in ("identity_symlink", "record_symlink", "directory_symlink"):
        path = {"identity_symlink": identity_path, "record_symlink": record_path,
                "directory_symlink": directory}[ignored]
        target = path.with_name(path.name + "-target")
        path.rename(target)
        path.symlink_to(target, target_is_directory=ignored == "directory_symlink")
    elif ignored == "builds_symlink":
        target = tmp_path / "linked-builds"
        root.rename(target)
        root.symlink_to(target, target_is_directory=True)

    assert builds.instance_provisional_mist_site_ids("SPR1") == set()
    assert main._execute_code_inventory_check("SPR1") is None
    loaded = install_stages(monkeypatch)
    response = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert response.status_code == 200, response.text
    assert wait_build(client, response.json()["build_id"])["status"] == "ok"
    assert loaded == ZTP_STAGES
    assert builds._BUILDS[response.json()["build_id"]]["admitted_mist_site_id"] is None


def test_execute_build_runs_pipeline_with_mocked_stages(
        client: TestClient, monkeypatch: pytest.MonkeyPatch,
        collision_free_inventory) -> None:
    """{execute:true} + faked env + mocked stages -> dry_run False end to end.

    The report gains the execute-only ledger keys (chunk 2); the response
    keeps the exact dry-run whitelist shape with ``dry_run: false``.
    """
    _fake_execute_env(monkeypatch)
    # the chunk-3 tag contract is now a pre-flight: an execute build of a
    # saved site carries both appliances' Cloud Portal tags
    save(client, site(appliance_tags={"ec01": "RVB1-EC01", "ec02": "RVB1-EC02"}))
    loaded = install_stages(monkeypatch)
    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 200, resp.text
    started = resp.json()
    assert started["status"] == "running"
    assert started["dry_run"] is False

    final = wait_build(client, started["build_id"])
    assert final["status"] == "ok", final
    assert final["dry_run"] is False
    assert set(final) == STATUS_KEYS
    assert all(s["status"] == "ok" for s in final["stages"])
    # every stage really loaded, in the default (ztp) lane order
    assert loaded == ZTP_STAGES

    out_dirs = [p for p in builds.builds_dir().iterdir() if p.is_dir()]
    assert len(out_dirs) == 1, out_dirs
    report = json.loads((out_dirs[0] / "report.json").read_text(encoding="utf-8"))
    assert report["dry_run"] is False
    assert report["ok"] is True
    # execute-only report keys exist; mocked stages dispatch nothing,
    # so the ledger is empty-but-present with zero landed calls
    assert report["calls"] == []
    assert report["landed_calls"] == 0
    assert report["failed_calls"] == 0
    assert "plan.json" in report["artifacts"]


def test_execute_stop_on_failure_skips_later_stages(
        client: TestClient, monkeypatch: pytest.MonkeyPatch,
        collision_free_inventory) -> None:
    """Execute stops at the first failed stage; later stages never load."""
    _fake_execute_env(monkeypatch)
    save(client, site(appliance_tags={"ec01": "RVB1-EC01", "ec02": "RVB1-EC02"}))

    def boom(ctx: Any, io: Any) -> Any:
        raise RuntimeError("kaput in orch_group")

    loaded = install_stages(monkeypatch, {"orch_group": boom})
    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 200, resp.text
    final = wait_build(client, resp.json()["build_id"])

    assert final["status"] == "failed"
    assert final["dry_run"] is False
    by_name = {s["name"]: s for s in final["stages"]}
    assert by_name["eve_lab"]["status"] == "ok"
    assert by_name["orch_group"]["status"] == "failed"
    assert "kaput in orch_group" in final["error"]
    # the failure stops the run: later stages reported, never dispatched
    # (orch_deploy / orch_extras are OUT of the ztp lane — they never load)
    assert "orch_deploy" not in by_name
    assert "orch_extras" not in by_name
    assert by_name["verify"]["status"] == "skipped"
    assert loaded == ["preconfig_ztp", "eve_lab", "eve_start",
                      "mac_assign", "orch_group"]

    out_dirs = [p for p in builds.builds_dir().iterdir() if p.is_dir()]
    report = json.loads((out_dirs[0] / "report.json").read_text(encoding="utf-8"))
    assert report["dry_run"] is False
    assert report["ok"] is False
    assert report["stages_skipped"] == [
        "ecv_register", "swg_enable", "mist_site",
        "mist_switch_template", "console_plan", "vex_console_apply",
        "vpc_e2e",
        "verify"]
    assert report["failed_calls"] == 0


def test_execute_missing_env_is_422_before_any_dispatch(
        client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """{execute:true} with missing env -> legible 422 per provider, in the
    same order run_build would have failed, and NOTHING dispatches: no
    build record, no artifact dir, no stage ever loaded."""
    _clear_execute_env(monkeypatch)
    save(client, site())
    loaded = install_stages(monkeypatch)

    # orch first: its two vars are named, legibly, with no values
    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert "config-missing" in detail and "'orch'" in detail, detail
    for name in ("ORCH_HOST", "ORCH_API_KEY"):
        assert name in detail, detail
    # then mist
    monkeypatch.setenv("ORCH_HOST", "https://orch.example.invalid")
    monkeypatch.setenv("ORCH_API_KEY", "orch-key-fake-4471")
    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert "config-missing" in detail and "'mist'" in detail, detail
    for name in ("MIST_TOKEN", "MIST_ORG_ID"):
        assert name in detail, detail
    # then the eve SSH gate (first stage in both lanes)
    monkeypatch.setenv("MIST_TOKEN", "mist-token-fake-4471")
    monkeypatch.setenv("MIST_ORG_ID", "mist-org-fake-4471")
    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert "config-missing" in detail and "'eve'" in detail, detail
    for name in ("EVE_HOST", "EVE_SSH_USER", "EVE_SSH_KEY"):
        assert name in detail, detail
    # then the EVE web-API gate (eve_start, the lab-boot stage)
    monkeypatch.setenv("EVE_HOST", "eve.example.invalid")
    monkeypatch.setenv("EVE_SSH_USER", "root")
    monkeypatch.setenv("EVE_SSH_KEY", "/keys/fake-ed25519")
    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert "config-missing" in detail and "'eve_api'" in detail, detail
    for name in ("EVE_API_USER", "EVE_API_PASS"):
        assert name in detail, detail
    assert "EVE_HOST" not in detail  # already satisfied above

    # zero dispatches across all four refusals
    assert loaded == []
    assert builds._BUILDS == {}
    assert [p for p in builds.builds_dir().iterdir() if p.is_dir()] == []
    assert list(builds.builds_dir().glob("*.json")) == []

    # mode-awareness: the SAME request without execute never touches env
    resp = client.post("/api/build", json={"code": "RVB1"})
    assert resp.status_code == 200, resp.text
    assert wait_build(client, resp.json()["build_id"])["status"] == "ok"


def test_execute_env_values_never_reach_the_422_detail(
        client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """A configured value can never ride along in the missing-env detail
    (the detail is scrubbed on its way out, same as every other field)."""
    monkeypatch.setenv("ORCH_HOST", "https://orch.example.invalid")
    monkeypatch.setenv("ORCH_API_KEY", "orch-key-fake-4471")
    save(client, site())
    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 422, resp.text
    text = resp.text
    assert "orch.example.invalid" not in text
    assert "orch-key-fake-4471" not in text


# --------------------------------------- tag pre-flight (chunk-3 contract)
def test_execute_tagless_site_derives_default_tags_and_builds(
        client: TestClient, monkeypatch: pytest.MonkeyPatch,
        collision_free_inventory) -> None:
    """[Amended 2026-12-07 per Greg: no manual tag entry] {execute:true}
    with a tagless saved site DERIVES the CODE-ECn tags from the site
    code and builds — no 422, no manual entry. The dry run is untouched:
    tags gate nothing on that path."""
    _fake_execute_env(monkeypatch)
    save(client, site())  # no appliance_tags at all
    loaded = install_stages(monkeypatch)

    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 200, resp.text
    assert wait_build(client, resp.json()["build_id"])["status"] == "ok"
    assert loaded == ZTP_STAGES

    # dry-run mode: the same request never touches the tag gate
    resp = client.post("/api/build", json={"code": "RVB1"})
    assert resp.status_code == 200, resp.text
    assert wait_build(client, resp.json()["build_id"])["status"] == "ok"


def test_execute_partial_tags_derive_the_missing_one(
        client: TestClient, monkeypatch: pytest.MonkeyPatch,
        collision_free_inventory) -> None:
    """One explicit tag, one missing: the missing appliance DERIVES its
    CODE-ECn default and the build proceeds. A blank-but-present value
    is treated as missing (stringly empty tags never pass as-is) and
    derives the same way."""
    _fake_execute_env(monkeypatch)
    save(client, site(appliance_tags={"ec01": "RVB1-EC01"}))
    loaded = install_stages(monkeypatch)

    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 200, resp.text
    assert wait_build(client, resp.json()["build_id"])["status"] == "ok"

    # blank-but-present derives too (stringly empty never passes as-is)
    save(client, site(
        code="RVB2", lan_cidr="192.168.41.0/24", vlan=41,
        vrrp={"instances": [{"side": "lan", "vlan": 41, "vip": "192.168.41.1"}]},
        appliance_tags={"ec01": "RVB2-EC01", "ec02": "   "}))
    resp = client.post("/api/build", json={"code": "RVB2", "execute": True})
    assert resp.status_code == 200, resp.text
    assert wait_build(client, resp.json()["build_id"])["status"] == "ok"
    # two full execute builds ran (RVB1 + RVB2), default ztp lane each time
    assert len(loaded) == 2 * len(ZTP_STAGES)
    assert loaded[-len(ZTP_STAGES):] == ZTP_STAGES


def test_execute_standalone_needs_only_ec01_tag(
        client: TestClient, monkeypatch: pytest.MonkeyPatch,
        collision_free_inventory) -> None:
    """Standalone drops EC02: a saved ec02 tag is ignored (never
    emitted, never demanded), and a tagless standalone site DERIVES its
    ec01 default and builds."""
    _fake_execute_env(monkeypatch)
    save(client, site(deployment_type="standalone",
                      appliance_tags={"ec01": "RVB1-EC01", "ec02": "RVB1-EC02"}))
    loaded = install_stages(monkeypatch)

    resp = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert resp.status_code == 200, resp.text
    assert wait_build(client, resp.json()["build_id"])["status"] == "ok"

    save(client, site(code="STN1", lan_cidr="192.168.41.0/24", vlan=41,
                      deployment_type="standalone"))
    resp = client.post("/api/build", json={"code": "STN1", "execute": True})
    assert resp.status_code == 200, resp.text
    assert wait_build(client, resp.json()["build_id"])["status"] == "ok"
    # both builds ran: the explicit-tag RVB1 (full ztp lane) and the
    # tagless STN1 (standalone site, still the ztp lane)
    assert len(loaded) == 2 * len(ZTP_STAGES)
    assert loaded[-len(ZTP_STAGES):] == ZTP_STAGES


def test_execute_tags_check_falls_back_for_v1_manifests() -> None:
    """v1 saved manifests predate deployment_type: the pre-flight falls
    back to the edge_ha boolean, exactly like summarize / normalize."""
    from app.main import _execute_tags_check

    # v1 HA manifest: both appliances demanded, ec02 missing
    with pytest.raises(HTTPException) as exc:
        _execute_tags_check({"edge_ha": True, "appliance_tags": {"ec01": "T"}})
    assert exc.value.status_code == 422
    assert "ec02" in str(exc.value.detail)
    assert "ec01" not in str(exc.value.detail)

    # v1 standalone manifest: ec01 only
    with pytest.raises(HTTPException) as exc:
        _execute_tags_check({"edge_ha": False, "appliance_tags": {}})
    assert "ec01" in str(exc.value.detail)
    assert "ec02" not in str(exc.value.detail)

    # fully tagged: no refusal at all (no HTTPException escapes)
    _execute_tags_check({"deployment_type": "edge_ha",
                         "appliance_tags": {"ec01": "T1", "ec02": "T2"}})
    _execute_tags_check({"deployment_type": "standalone",
                         "appliance_tags": {"ec01": "T1"}})


def test_appliance_tags_ui_contract() -> None:
    """Chunk-3 app follow-up UI: a text input per appliance (EC02 hidden
    for standalone, following the ha-only pattern), payload emission only
    when set, edit round-trip from the manifest, and the saved-card line
    rendered only when tags exist."""
    script = _script_source()

    card = _function_source(script, "cardHTML")
    assert "EC01 Cloud Portal tag" in card
    assert "EC02 Cloud Portal tag" in card
    assert 'data-field="ec01_tag"' in card
    assert 'data-field="ec02_tag"' in card
    # both tag values escape through esc() like every other user input
    # (empty values prefill the derived CODE-ECn default first)
    assert "esc(s.tag1" in card and "esc(s.tag2" in card
    assert "s.code + \"-EC01\"" in card and "s.code + \"-EC02\"" in card
    # EC02 input is ha-only (gone for standalone); EC01 is always shown
    ec02_at = card.index('data-field="ec02_tag"')
    assert '"ha-only"' in card[ec02_at:ec02_at + 400]
    ec01_at = card.index('data-field="ec01_tag"')
    assert '"ha-only"' not in card[ec01_at:ec01_at + 400]

    payload_fn = _function_source(script, "payloadOf")
    assert "out.appliance_tags = tags" in payload_fn
    assert 'String(s.tag1 || "")' in payload_fn
    # ec02 tag only rides for non-standalone — same appliance set the
    # manifest builder and the pipeline approve
    assert 's.deployment_type !== "standalone" && String(s.tag2' in payload_fn

    m2s = _function_source(script, "manifestToSite")
    assert "m.appliance_tags" in m2s
    assert "mTags.ec01" in m2s and "mTags.ec02" in m2s

    tagline = _function_source(script, "savedTagLine")
    assert "r.appliance_tags" in tagline
    assert "portal tags" in tagline


def test_view_status_ui_contract() -> None:
    """"View status" per saved row: the button renders next to the build
    buttons, the handler routes to viewBuildStatus, a running build
    re-attaches the EXISTING poll loop, a finished one renders the final
    panel directly, 404 answers an inline note, and a running build
    relabels the row button on render."""
    script = _script_source()

    # the saved-row actions render the button right after the builds
    saved = _function_source(script, "refreshSaved")
    assert 'data-act="status"' in saved
    assert ">View status</button>" in saved
    build_at = saved.index('data-act="build"')
    exec_at = saved.index('data-act="build-exec"')
    status_at = saved.index('data-act="status"')
    assert build_at < exec_at < status_at

    # the table handler routes act === "status" to viewBuildStatus
    handler_at = script.index('act === "status"')
    assert "viewBuildStatus(code, btn)" in script[handler_at:handler_at + 120]

    fn = _function_source(script, "viewBuildStatus")
    # the lookup is server-side: the button works after reload/navigation
    assert '"/api/builds/latest/"' in fn
    # a superseded panel's poll never paints over the reopened one
    assert "stopBuildPolling()" in fn
    # running -> the EXISTING poll loop re-attaches (no second system)
    # …with the RESUME budget: a reopened execute run polls for up to an
    # hour (cold-boot budget alone is 30 min), not the 2-minute default.
    assert "pollBuild(code, String(latest.build_id), 1, execute," in fn
    assert "BUILD_POLL_RESUME_MAX" in fn
    # finished -> final panel rendered from GET /api/build/{id} directly
    assert '"/api/build/"' in fn
    assert "buildPanelHTML" in fn
    assert fn.index('"/api/builds/latest/"') < fn.index("pollBuild(")
    # 404 -> an inline note by the button, never a modal
    assert "markNoBuildsYet(btn, code)" in fn
    note = _function_source(script, "markNoBuildsYet")
    assert 'textContent = "no builds yet for " + code' in note
    assert "innerHTML" not in note          # textContent only, no escaping
    # latest.build_id escapes into the one template it reaches
    assert "esc(latest.build_id)" in fn

    # optional row hint: a running build relabels the row button
    hint = _function_source(script, "markRunningBuildButtons")
    assert '"View status (running)"' in hint
    assert '"/api/builds/latest/"' in hint
    assert "markRunningBuildButtons()" in saved   # wired into the render


def _script_source() -> str:
    """The page's single inline <script> block (the whole app)."""
    html = (PROJECT_ROOT / "app" / "static" / "index.html").read_text(
        encoding="utf-8")
    match = re.search(r"<script>(.*)</script>", html, re.S)
    assert match, "index.html has no inline <script> block"
    return match.group(1)


def _function_source(script: str, name: str) -> str:
    """Source of ``function name(...) {...}``, inclusive (brace-matched)."""
    start = script.index(f"function {name}(")
    open_brace = script.index("{", start)
    depth = 0
    for index in range(open_brace, len(script)):
        if script[index] == "{":
            depth += 1
        elif script[index] == "}":
            depth -= 1
            if depth == 0:
                return script[start:index + 1]
    raise AssertionError(f"unterminated function {name}")


def test_standalone_lan_ui_derivation_and_edit_roundtrip() -> None:
    if shutil.which("node") is None:
        pytest.skip("node not available")
    script = _script_source()
    functions = "\n".join(_function_source(script, name) for name in (
        "parseLan", "defaultVlan", "suggestCode", "derivedGw",
        "derivedEc01", "newInstanceFor", "defaultInstances",
        "refreshDerived", "manifestToSite", "handleFieldEvent", "payloadOf",
        "ipField"))
    harness = """
const assert = require("assert");
const sites = [];
const controls = {
  gateway_ip: {value: ""}, ec01_ip: {value: ""},
  ec01Override: {checked: false, disabled: false}
};
const card = {
  dataset: {idx: "0"},
  querySelector(selector) {
    if (selector === '[data-field="gateway_ip"]') return controls.gateway_ip;
    if (selector === '[data-field="ec01_ip"]') return controls.ec01_ip;
    if (selector === '[data-ovr="ec01"]') return controls.ec01Override;
    return null;
  },
  classList: {toggle() {}}
};
const cardsEl = {querySelector: () => card};
function setField(i, field, value) {
  if (i === 0 && controls[field]) controls[field].value = String(value);
}
function clearMsg() {}
function isMultiField() { return false; }
function validateLan() {}
function renderCards() {}
function esc(v) { return String(v); }
function numOrNull(v) {
  if (v === "" || v === null || v === undefined) return null;
  const n = Number(v); return Number.isFinite(n) ? n : null;
}
function intOrNull(v) {
  const n = numOrNull(v); return n === null ? null : Math.trunc(n);
}
function toArray(v) { return Array.isArray(v) ? v : []; }
""" + functions + """
function manifest(dep, ec1, gw = "192.168.40.1") {
  return {deployment_type: dep, site: {name: "Test", code: "TST1"},
    lan: {cidr: "192.168.40.0/24", vlan: 40, gateway: gw,
          ec01_ip: ec1, ec02_ip: dep === "standalone" ? null : "192.168.40.3"}};
}
const standaloneField = ipField("ec01_ip", "EC01 IP", "192.168.40.9", true, "single-lan", true);
assert.match(standaloneField, /data-ovr="ec01"[^>]* disabled/);
assert.match(standaloneField, /data-field="ec01_ip"[^>]* readonly/);
const haField = ipField("ec01_ip", "EC01 IP", "192.168.40.2", true, "single-lan", false);
assert.match(haField, /data-ovr="ec01" checked/);
assert.doesNotMatch(haField, /data-ovr="ec01"[^>]* disabled/);
for (const old of ["192.168.40.1", "192.168.40.2"]) {
  const s = manifestToSite(manifest("standalone", old, "192.168.40.9"));
  assert.equal(s.ec1, "192.168.40.9");
  assert.equal(s.ipOverride.ec01, false);
}
const ha = manifestToSite(manifest("edge_ha", "192.168.40.2"));
assert.equal(ha.ec1, "192.168.40.2");
assert.equal(ha.ipOverride.ec01, false);
for (const dep of ["standalone", "edge_ha"]) {
  const s = manifestToSite(manifest(dep, "192.168.40.2"));
  s.ec1 = ""; sites[0] = s; refreshDerived(0);
  assert.equal(s.ec1, dep === "standalone" ? "192.168.40.1" : "192.168.40.2");
  s.gw = "192.168.40.9"; s.ipOverride.gateway = true; refreshDerived(0);
  assert.equal(s.ec1, dep === "standalone" ? "192.168.40.9" : "192.168.40.2");
}
const s = manifestToSite(manifest("standalone", "192.168.40.2"));
sites[0] = s;
function edit(field, value) {
  handleFieldEvent({dataset: {field}, value, closest: () => card});
}
edit("lan_cidr", "192.168.41.0/24");
assert.equal(s.ec1, "192.168.41.1");
assert.equal(controls.ec01_ip.value, "192.168.41.1");
edit("gateway_ip", "192.168.41.9");
assert.equal(s.ec1, "192.168.41.9");
assert.equal(controls.ec01_ip.value, "192.168.41.9");
// A stale/programmatic EC01 edit or override cannot diverge from standalone GW.
edit("ec01_ip", "192.168.41.8");
assert.equal(s.ec1, "192.168.41.9");
assert.equal(controls.ec01_ip.value, "192.168.41.9");
controls.ec01Override.checked = true;
handleFieldEvent({dataset: {ovr: "ec01"}, checked: true, closest: () => card});
assert.equal(s.ipOverride.ec01, false);

// An HA override is discarded on standalone; EC01 follows the live gateway
// and the standalone payload never submits an EC01 override.
const switched = manifestToSite(manifest("edge_ha", "192.168.40.2", "192.168.40.9"));
switched.ec1 = "192.168.40.2";
switched.ipOverride.ec01 = true;
sites[0] = switched;
controls.gateway_ip.value = switched.gw;
controls.ec01_ip.value = switched.ec1;
controls.ec01Override.checked = true;
function deploy(type) {
  handleFieldEvent({dataset: {field: "deployment_type"}, value: type, closest: () => card});
}
deploy("standalone");
assert.equal(switched.ipOverride.ec01, false);
assert.equal(switched.ec1, "192.168.40.9");
assert.equal(controls.ec01_ip.value, "192.168.40.9");
assert.equal(controls.ec01Override.disabled, true);
assert.equal(payloadOf(switched).ec01_ip, null);
edit("gateway_ip", "192.168.40.10");
assert.equal(switched.ec1, "192.168.40.10");
assert.equal(controls.ec01_ip.value, "192.168.40.10");
deploy("edge_ha");
assert.equal(switched.ec1, "192.168.40.2");
assert.equal(switched.ipOverride.ec01, false);
assert.equal(controls.ec01Override.disabled, false);
assert.equal(payloadOf(switched).ec01_ip, null);

// The HA override payload itself remains independently overridable.
switched.ipOverride.ec01 = true;
switched.ec1 = "192.168.40.2";
assert.equal(payloadOf(switched).ec01_ip, "192.168.40.2");
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr


def _skip_string(src: str, i: int) -> int:
    quote = src[i]
    i += 1
    while i < len(src):
        if src[i] == "\\":
            i += 2
            continue
        if src[i] == quote:
            return i + 1
        i += 1
    raise AssertionError("unterminated string literal")


def _skip_template(src: str, i: int) -> int:
    i += 1
    while i < len(src):
        if src[i] == "\\":
            i += 2
            continue
        if src[i] == "`":
            return i + 1
        if src.startswith("${", i):
            i = _match_brace(src, i + 1) + 1
            continue
        i += 1
    raise AssertionError("unterminated template literal")


def _match_brace(src: str, i: int) -> int:
    """Index of the ``}`` closing the ``{`` at ``i`` (string/template aware)."""
    depth = 0
    while i < len(src):
        char = src[i]
        if char in "'\"":
            i = _skip_string(src, i)
            continue
        if char == "`":
            i = _skip_template(src, i)
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise AssertionError("unbalanced braces")


def _interpolations(src: str) -> list[str]:
    """Inner expression of every ``${...}`` in ``src``, nesting aware."""
    out: list[str] = []
    i = 0
    while i < len(src):
        if src.startswith("${", i):
            end = _match_brace(src, i + 1)
            out.append(src[i + 2:end])
            i = end + 1
        else:
            i += 1
    return out


#: Locals buildPanelHTML composes from already-escaped leaves.  Anything
#: else interpolated without esc() is an injection risk and fails below.
_SAFE_LOCALS = {"head", "rows", "stagesBlock", "artifactList", "errorBlock",
                "statusCls", "modeNote", "cls", "summary", "stageArts"}


def test_build_panel_escapes_all_dynamic_values() -> None:
    """buildPanelHTML: static esc() guard on every interpolation + node run."""
    script = _script_source()
    panel = _function_source(script, "buildPanelHTML")
    esc_src = _function_source(script, "esc")

    # esc() must entity-escape the markup metacharacters (quotes included:
    # every attribute this panel emits is double-quoted)
    for needle in ("&amp;", "&lt;", "&gt;", "&quot;"):
        assert needle in esc_src, needle

    # every ${...} is either esc(...) or a locally composed safe string —
    # a raw ${b.error} / ${s.summary} / ${a} would fail here
    expressions = _interpolations(panel)
    assert expressions, "buildPanelHTML interpolates nothing?"
    for expr in expressions:
        if "esc(" in expr:
            continue
        name = expr.strip()
        assert name in _SAFE_LOCALS, f"unescaped interpolation: ${{{expr}}}"

    # the page ships both mode-aware buttons, the execute-only confirm,
    # and the 1s / 120-try poll contract the panel relies on
    assert "Build (dry run)" in script
    assert 'data-act="build-exec"' in script
    assert "Build &amp; execute" in script
    assert "window.confirm(" in script
    assert "BUILD_POLL_MS = 1000" in script
    assert "BUILD_POLL_MAX = 120" in script
    for fn in ("async function doBuild(code, execute)",
               "async function pollBuild(code, buildId, tries, execute, maxTries)",
               "function stopBuildPolling(", "function buildPanelHTML(",
               "function buildTitle(code, execute)"):
        assert fn in script, fn

    # behavioural proof when node is on PATH (it is: node --check gates CI)
    if shutil.which("node") is None:
        return
    harness = "\n".join([
        esc_src,
        _function_source(script, "buildStageClass"),
        panel,
        """
const hostile = {
  status: "ok",
  code: "<script>alert(1)</script>",
  lane: 'wiz" onload="alert(2)',
  dry_run: true,
  started_utc: "2026-01-01T00:00:00+00:00",
  finished_utc: "2026-01-01T00:00:05+00:00",
  stages: [
    { name: "eve_lab</div><img src=x onerror=alert(3)>", status: "ok",
      ok: true, summary: '<b>bold</b> "quoted"',
      artifacts: ["plan.json\\"><script>alert(4)</script>"] },
    { name: "orch_group", status: "failed", ok: false,
      summary: "RuntimeError: kaput", artifacts: [] },
  ],
  artifacts: ["plan.json", "</code><script>alert(5)</script>"],
  error: "manifest rejected: kaput <script>alert(6)</script>",
};
const html = buildPanelHTML(hostile);
const bad = [];
if (/<script/i.test(html)) bad.push("raw <script tag");
if (/<img/i.test(html)) bad.push("raw <img tag");
if (html.includes('wiz" onload="')) bad.push("unescaped double quote");
if (!html.includes("&lt;b&gt;bold&lt;/b&gt;")) bad.push("summary not escaped");
if (!html.includes("eve_lab&lt;/div&gt;&lt;img")) bad.push("stage name not escaped");
if (!html.includes("plan.json&quot;&gt;&lt;script&gt;")) bad.push("artifact not escaped");
if (!html.includes("manifest rejected: kaput &lt;script&gt;")) bad.push("error not escaped");
if (!html.includes("RuntimeError: kaput")) bad.push("stage summary missing");
if (!html.includes("plan.json")) bad.push("artifact list missing");
console.log(JSON.stringify({ bad: bad, html: html }));
""",
    ])
    proc = subprocess.run(["node", "-e", harness], capture_output=True,
                          text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert result["bad"] == [], result["bad"]


def test_execute_confirm_and_mode_labels() -> None:
    """Chunk 10 UI contract: an execute-only confirm naming every live
    target, mode-aware titles/notes, and the Test-run flow fully gone."""
    script = _script_source()

    # the confirm lives INSIDE the execute branch and names every target
    do_build = _function_source(script, "doBuild")
    assert "window.confirm(" in do_build
    assert "EXECUTE build for " in do_build
    assert "REAL changes" in do_build
    assert "NOT a dry run" in do_build
    for target in ("Orchestrator", "Mist", "EVE-NG"):
        assert target in do_build, target
    assert do_build.index("if (execute){") < do_build.index("window.confirm(")

    # the dry-run branch dispatches with NO confirm (mode-aware)
    exec_block_end = do_build.index("stopBuildPolling();")
    confirm_block = do_build[do_build.index("if (execute){"):exec_block_end]
    assert "window.confirm(" in confirm_block
    assert do_build.count("window.confirm(") == 1

    # mode-aware panel titles: both literals, chosen by the execute flag
    title = _function_source(script, "buildTitle")
    assert '"execute"' in title and '"dry run"' in title

    # mode-aware panel note: dry_run:false -> execute note, else dry-run
    panel = _function_source(script, "buildPanelHTML")
    assert "b.dry_run === false" in panel
    assert "execute</strong> (live API calls" in panel
    assert "dry run</strong> (artifacts only" in panel

    # the button POSTs the flag
    assert "{ code: code, execute: !!execute }" in do_build

    # the Test-run flow is gone everywhere: button, handlers, endpoints
    html = (PROJECT_ROOT / "app" / "static" / "index.html").read_text(
        encoding="utf-8")
    for gone in ("Test run", "doTestRun", "pollTestRun", "checksPanelHTML",
                 "checkStatusClass", "/api/testruns", "/testrun",
                 "testRunTimer", "stopTestRunPolling"):
        assert gone not in html, f"test-run remnant: {gone}"
    # both build buttons ship
    assert 'data-act="build"' in html and 'data-act="build-exec"' in html


def test_scrub_replaces_absolute_server_paths(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """A ManifestError carrying a real filesystem path must not leak it."""
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    from app import builds  # fresh env binding for data_dir()
    raw = f"manifest rejected: file not found: {tmp_path}/sites/RVB1.json"
    scrubbed = builds.scrub(raw)
    assert str(tmp_path) not in scrubbed
    assert "DATA_DIR-REDACTED" in scrubbed
    assert "sites/RVB1.json" in scrubbed  # the tail survives, the root does not


def test_index_with_body_code_bad_shape_is_404(client: TestClient) -> None:
    """{index} must CODE_RE-gate the manifest BODY's code (review finding 2)."""
    from app.main import sites_dir
    # hand-planted site whose FILENAME passes CODE_RE but whose stored
    # code is traversal-ish — exactly the reviewer's repro
    (sites_dir() / "EVIL.json").write_text(
        json.dumps({"site": {"code": "../probe_evil"}}) + "\n",
        encoding="utf-8")
    resp = client.post("/api/build", json={"index": 0})
    assert resp.status_code == 404, resp.text
    assert "site at index 0 not found" in resp.text
    # rejected before any thread or byte: no build record exists
    assert list(builds.builds_dir().glob("*.json")) == []


def test_stale_running_build_is_failed_on_restart(client: TestClient,
                                                  tmp_path: Path) -> None:
    """A persisted 'running' record is a lie after a restart (finding 5)."""
    from app.main import app
    record = {
        "build_id": "b20261206T000000-stale",
        "code": "RVB1", "lane": "wizard", "dry_run": True,
        "status": "running", "started_utc": "2026-12-06T00:00:00Z",
        "finished_utc": None,
        "stages": [{"name": "eve_lab", "status": "running", "ok": None,
                    "summary": "", "artifacts": []},
                   {"name": "orch_group", "status": "pending", "ok": None,
                    "summary": "", "artifacts": []}],
        "artifacts": [], "error": None,
    }
    path = builds.builds_dir() / f"{record['build_id']}.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")

    # a fresh app lifespan (simulated restart) sweeps the stale record
    from fastapi.testclient import TestClient as _TC
    with _TC(app):
        resp = client.get(f"/api/build/{record['build_id']}")
    assert resp.status_code == 200, resp.text
    view = resp.json()
    assert view["status"] == "failed"
    assert "interrupted by restart" in view["error"]
    assert [s["status"] for s in view["stages"]] == ["skipped", "skipped"]
    assert view["finished_utc"]
    # the file on disk was rewritten too, not just the served view
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["status"] == "failed"


def test_network_fence_is_active_in_this_module() -> None:
    """The suite-root autouse fence covers this module too (finding 1)."""
    import socket
    with pytest.raises(AssertionError, match="network"):
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(AssertionError, match="network"):
        socket.create_connection(("example.com", 443), timeout=0.1)
    # AF_UNIX stays allowed: ASGI self-pipe IPC, not network
    family = getattr(socket, "AF_UNIX", None)
    if family is not None:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.close()


def test_index_served_no_cache(client: TestClient) -> None:
    """[Greg 2026-12-09] a stale tab survived a deploy (old banner text
    kept firing); the form doc must revalidate every load."""
    res = client.get("/")
    assert res.status_code == 200
    assert res.headers["cache-control"] == "no-cache"


def _cli_out(root):
    return root / "builds/RVB1-cli"


def _cli_args(root):
    return ["--manifest", str(root / "sites/RVB1.json"), "--seed", "none",
            "--out", str(_cli_out(root)), "--stages", "eve_lab"]


def _retired_cli_site(client, root):
    from app import instances

    save(client, site())
    old = instances.read_instance(root, "RVB1")
    old_dir = root / "builds/RVB1-old"
    old_dir.mkdir(parents=True, exist_ok=True)
    (old_dir / "mist-site-execute.json").write_text(json.dumps({
        "site": {"site_id": "old-site"}}))
    (old_dir.parent / "old.json").write_text(json.dumps({
        "build_id": "old", "code": "RVB1", "dry_run": False,
        "site_instance_id": old["instance_id"], "out_dir": str(old_dir),
        "started_utc": "2020-01-01T00:00:00+00:00",
    }))
    current = instances.create_instance(root, "RVB1")
    current["retired_by"] = "RVB1-retirement"
    instances._write_instance(root, "RVB1", current)
    job = root / "decommissions/RVB1-retirement/teardown.json"
    job.parent.mkdir(parents=True)
    job.write_text(json.dumps({
        "status": "done", "final_verification": True,
        "retirement": {"instance": current},
    }))
    assert instances.is_decommissioned(root, "RVB1")
    return old, current


@pytest.mark.parametrize("partial", [False, True])
def test_standalone_retired_build_registers_before_dispatch_and_preserves_evidence(
        client, tmp_path, monkeypatch, partial):
    from app import instances, storage, validate
    from app.decommission import DecommissionService
    from pipeline import build_site
    from pipeline.http import ExecuteHttp, Provider
    from pipeline.stages import StageResult

    old, current = _retired_cli_site(client, tmp_path)
    dispatches = []
    durable_writes = []
    durable_replace = storage.durable_replace

    def persist(path, content):
        durable_replace(path, content)
        if path.parent == tmp_path / "builds":
            durable_writes.append(path)

    monkeypatch.setattr(storage, "durable_replace", persist)

    def transport(request, timeout):
        records = [json.loads(p.read_text()) for p in (tmp_path / "builds").glob("*.json")
                   if p.stem != "old"]
        assert len(records) == 1
        record = records[0]
        assert durable_writes == [tmp_path / "builds" / f"{record['build_id']}.json"]
        assert record["site_instance_id"] == current["instance_id"] != old["instance_id"]
        assert record["dry_run"] is False and record["status"] == "running"
        assert Path(record["out_dir"]) == _cli_out(tmp_path).resolve()
        assert not instances.is_decommissioned(tmp_path, "RVB1")
        saved = validate.load_saved_index(tmp_path)[0]
        assert saved["cidr"] == "192.168.40.0/24" and saved["vlan"] == 40
        assert client.get("/api/sites").json()["sites"][0]["status"] == "saved"
        dispatches.append(request.get_method())
        return 200, b'{}'

    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(
        lambda cls, ledger: cls({"orch": Provider("orch", "https://fake.invalid", {})},
                                ledger, transport=transport)))

    def register(ctx, io):
        io.call("ecv_register", "orch", "POST", "/fake", json={})
        artifact = io.write_json("ecv-register-execute.json", {
            "code": "RVB1", "appliances": [{
                "appliance": "ec01", "hostname": "Riverbend-EC01",
                "nePk": "1.NE", "serial": "123",
                "registered": True, "tag_matches": True,
            }]})
        io.write_json("group-execute.json", {"group": {"id": "42.Network"}})
        io.write_json("mist-site-execute.json", {"site": {"site_id": "new-site"}})
        return StageResult("ecv_register", True, [artifact], "registered")

    def finish(ctx, io):
        return StageResult("swg_enable", not partial, [], "partial" if partial else "ok")

    install_stages(monkeypatch, {"ecv_register": register, "swg_enable": finish})
    args = _cli_args(tmp_path)
    args[args.index("eve_lab")] = "ecv_register,swg_enable"
    assert build_site.main(args + ["--execute"]) == (1 if partial else 0)
    assert dispatches == ["POST"]
    records = [json.loads(p.read_text()) for p in (tmp_path / "builds").glob("*.json")
               if p.stem != "old"]
    assert len(records) == 1
    record = records[0]
    assert builds.build_status(record["build_id"])["status"] == ("failed" if partial else "ok")
    assert record["finished_utc"] and record["stages"][0]["status"] == "ok"
    assert builds.instance_mist_site_ids("RVB1") == {"new-site"}
    manifest = json.loads((tmp_path / "sites/RVB1.json").read_text())
    service = DecommissionService(tmp_path, None)
    directories, error = service._instance_build_dirs("RVB1", manifest)
    assert error is None and directories == [_cli_out(tmp_path)]
    evidence = service._evidence("RVB1", manifest)
    assert evidence["mist"]["site_id"] == "new-site"
    assert evidence["orchestrator"]["appliances"][0]["nePk"] == "1.NE"
    assert client.delete("/api/sites/RVB1").status_code == 409
    pinned = instances.read_instance(tmp_path, "RVB1")
    if partial:
        assert "replacement_build_id" not in pinned
        assert instances.requires_rebuild_resource_admission(tmp_path, "RVB1")
        assert not instances.is_decommissioned(tmp_path, "RVB1")
    else:
        assert pinned["replacement_build_id"] == record["build_id"]
        assert pinned["deployed_devices"] == [["1.NE", "123", "riverbend-ec01"]]
        assert not instances.is_decommissioned(tmp_path, "RVB1")
        assert not instances.requires_rebuild_resource_admission(tmp_path, "RVB1")


@pytest.mark.parametrize("failure", [
    "dry_run", "admission", "revalidation", "changed_instance", "persistence", "outside",
    "existing", "registered_output", "symlink",
])
def test_standalone_retired_build_fails_closed_before_mutation(
        client, tmp_path, monkeypatch, capsys, failure):
    from app import instances, main, storage
    from pipeline import build_site
    from pipeline.http import ExecuteHttp, Provider
    from pipeline.stages import StageResult

    _retired_cli_site(client, tmp_path)
    dispatches = []
    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(
        lambda cls, ledger: cls({"orch": Provider("orch", "https://fake.invalid", {})},
                                ledger, transport=lambda *args: dispatches.append(args))))

    def stage(ctx, io):
        io.call("eve_lab", "orch", "POST", "/fake")
        return StageResult("eve_lab", True, [], "ok")

    install_stages(monkeypatch, {"eve_lab": stage})
    if failure == "admission":
        monkeypatch.setattr(main, "_execute_code_admission", lambda code: (_ for _ in ()).throw(
            HTTPException(status_code=409, detail="occupied")))
    elif failure == "revalidation":
        monkeypatch.setattr(main, "_execute_code_revalidation", lambda *args: (_ for _ in ()).throw(
            ValueError("ownership revalidation failed")))
    elif failure == "changed_instance":
        monkeypatch.setattr(main, "_execute_code_revalidation", lambda *args:
                            instances.create_instance(tmp_path, "RVB1"))
    elif failure == "persistence":
        monkeypatch.setattr(storage, "durable_replace", lambda *args, **kwargs: (_ for _ in ()).throw(
            OSError("disk unavailable")))
    elif failure == "existing":
        _cli_out(tmp_path).mkdir()
        (_cli_out(tmp_path) / "old-evidence.json").write_text("{}")
    elif failure == "registered_output":
        (tmp_path / "builds/stale.json").write_text(json.dumps({
            "out_dir": str(_cli_out(tmp_path))}))
    elif failure == "symlink":
        target = tmp_path / "other"
        target.mkdir()
        _cli_out(tmp_path).symlink_to(target, target_is_directory=True)
    before = {p.name: p.read_bytes() for p in (tmp_path / "builds").glob("*.json")}
    args = _cli_args(tmp_path)
    if failure == "outside":
        args[args.index(str(_cli_out(tmp_path)))] = str(tmp_path / "outside")
    if failure == "dry_run":
        install_stages(monkeypatch)
    assert build_site.main(args + ([] if failure == "dry_run" else ["--execute"])) == (
        0 if failure == "dry_run" else 2)
    assert not dispatches
    assert {p.name: p.read_bytes() for p in (tmp_path / "builds").glob("*.json")} == before
    if failure != "changed_instance":
        assert instances.is_decommissioned(tmp_path, "RVB1")
    if failure in {"outside", "existing", "registered_output", "symlink"}:
        assert "DATA_DIR/builds" in capsys.readouterr().err
    if failure == "existing":
        assert (_cli_out(tmp_path) / "old-evidence.json").read_text() == "{}"


def test_web_execute_registers_once_with_standalone_support(client, tmp_path, monkeypatch):
    save(client, site())
    _fake_execute_env(monkeypatch)
    install_stages(monkeypatch)
    response = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert response.status_code == 200
    assert wait_build(client, response.json()["build_id"])["status"] == "ok"
    assert [path.stem for path in (tmp_path / "builds").glob("*.json")] == [
        response.json()["build_id"]]


def test_standalone_callback_failure_preserves_completed_stage_evidence(
        client, tmp_path, monkeypatch):
    from pipeline import build_site
    from pipeline.http import ExecuteHttp, Provider
    from pipeline.stages import StageResult

    _retired_cli_site(client, tmp_path)
    calls = []

    def transport(*args):
        calls.append(True)
        return 200, b'{}'

    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(
        lambda cls, ledger: cls({"orch": Provider("orch", "https://fake.invalid", {})},
                                ledger, transport=transport)))

    def stage(ctx, io):
        io.call("eve_lab", "orch", "POST", "/fake")
        artifact = io.write_json("eve-lab-execute.json", {"created": True})
        return StageResult("eve_lab", True, [artifact], "created")

    install_stages(monkeypatch, {"eve_lab": stage})

    def failed_callback(result):
        raise RuntimeError("callback failed")

    with pytest.raises(RuntimeError, match="callback failed"):
        build_site.run_build(
            tmp_path / "sites/RVB1.json", _cli_out(tmp_path),
            dry_run=False, stages="eve_lab,eve_start", seed_path="none",
            standalone_entry=True, on_stage=failed_callback, echo=False)
    assert calls == [True]
    record = next(json.loads(p.read_text()) for p in (tmp_path / "builds").glob("*.json")
                  if p.stem != "old")
    assert record["status"] == "failed" and record["finished_utc"]
    assert [stage["status"] for stage in record["stages"]] == ["ok", "skipped"]
    assert "eve-lab-execute.json" in record["artifacts"]
    assert (_cli_out(tmp_path) / "eve-lab-execute.json").is_file()


def _ordinary_rerun_inventory(client, tmp_path, monkeypatch, condition):
    from app import instances, main
    from app.options import OptionsService

    save(client, site())
    _fake_execute_env(monkeypatch)
    instance = instances.read_instance(tmp_path, "RVB1")
    assert instance
    instances.remember_devices(tmp_path, "RVB1", instance["instance_id"],
                               [["1.NE", "123", "edge"]])
    directory = tmp_path / "builds" / "RVB1-previous"
    directory.mkdir()
    (directory / "mist-site-execute.json").write_text(json.dumps({
        "site": {"site_id": "own-site"}}))
    (tmp_path / "builds" / "old.json").write_text(json.dumps({
        "build_id": "old", "code": "RVB1", "site_instance_id": instance["instance_id"],
        "dry_run": False, "out_dir": str(directory)}))
    calls = {"mist": 0, "orchestrator": 0}

    def mist():
        calls["mist"] += 1
        if condition == "mist unavailable":
            raise RuntimeError("Mist unavailable")
        return [{"id": "foreign" if condition == "identity mismatch" else "own-site",
                 "name": "Riverbend", "code": "RVB1"}]

    def read(path):
        if path == "/appliance":
            calls["orchestrator"] += 1
            if condition == "orchestrator unavailable":
                raise RuntimeError("Orchestrator unavailable")
            if condition == "incomplete":
                return [None]
            return [{"nePk": "1.NE", "site": "RVB1",
                     "hostName": "Edge", "serial": "123"}]
        if condition == "lan incomplete":
            raise RuntimeError("deployment unavailable")
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "192.168.40.2", "mask": 24}]}]}

    monkeypatch.setattr(main, "OPTIONS", OptionsService(
        fetchers={"mist": mist, "lans": lambda: read,
                  "unifi": _clean_unifi}))
    return calls


@pytest.mark.parametrize("condition", [
    "healthy", "mist unavailable", "orchestrator unavailable", "lan incomplete",
])
def test_ordinary_existing_site_web_rerun_requires_both_sources(
        client, tmp_path, monkeypatch, condition):
    _ordinary_rerun_inventory(client, tmp_path, monkeypatch, condition)
    before = set((tmp_path / "builds").iterdir())
    loaded = install_stages(monkeypatch)

    response = client.post("/api/build", json={"code": "RVB1", "execute": True})
    if condition in {"healthy", "lan incomplete"}:
        assert response.status_code == 200, response.text
        assert wait_build(client, response.json()["build_id"])["status"] == "ok"
        assert loaded == ZTP_STAGES
    else:
        assert response.status_code == 409, response.text
        assert "verify" in response.json()["detail"].lower()
        assert not builds._BUILDS and not loaded
        assert set((tmp_path / "builds").iterdir()) == before


@pytest.mark.parametrize("entry", ["web", "cli"])
def test_ordinary_site_wizard_execute_remains_supported(
        client, tmp_path, monkeypatch, capsys, entry):
    _ordinary_rerun_inventory(client, tmp_path, monkeypatch, "healthy")
    loaded = install_stages(monkeypatch)
    if entry == "web":
        response = client.post("/api/build", json={
            "code": "RVB1", "lane": "wizard", "execute": True,
        })
        assert response.status_code == 200, response.text
        final = wait_build(client, response.json()["build_id"])
        assert final["status"] == "ok" and final["lane"] == "wizard"
        assert [stage["name"] for stage in final["stages"]] == WIZARD_STAGES
        assert loaded == WIZARD_STAGES
    else:
        from pipeline import build_site

        assert build_site.main(
            _cli_args(tmp_path) + ["--lane", "wizard", "--execute"]) == 0
        assert "FAILED" not in capsys.readouterr().out
        records = [
            json.loads(path.read_text())
            for path in (tmp_path / "builds").glob("*.json")
            if path.stem != "old"
        ]
        assert len(records) == 1
        assert records[0]["status"] == "ok" and records[0]["lane"] == "wizard"
        assert loaded == ["eve_lab"]


@pytest.mark.parametrize("condition", [
    "healthy", "mist unavailable", "orchestrator unavailable", "incomplete", "identity mismatch",
])
def test_ordinary_existing_site_standalone_rerun_requires_verified_ownership(
        client, tmp_path, monkeypatch, capsys, condition):
    from app import main
    from pipeline import build_site
    from pipeline.stages import StageResult

    calls = _ordinary_rerun_inventory(client, tmp_path, monkeypatch, condition)
    before = set((tmp_path / "builds").iterdir())
    contexts = []
    revalidations = []
    revalidate = main._execute_code_revalidation

    def capture_revalidation(code, admitted, claims):
        revalidations.append((code, admitted, claims))
        revalidate(code, admitted, claims)

    def capture_context(ctx, io):
        contexts.append((ctx.admitted_mist_site_id, ctx.owned_mist_site_ids))
        return StageResult("eve_lab", True, [], "captured")

    monkeypatch.setattr(main, "_execute_code_revalidation", capture_revalidation)
    loaded = install_stages(monkeypatch, {"eve_lab": capture_context})
    result = build_site.main(_cli_args(tmp_path) + ["--execute"])
    if condition == "healthy":
        assert result == 0
        assert calls == {"mist": 2, "orchestrator": 2}
        assert loaded == ["eve_lab"] and contexts == [("own-site", ("own-site",))]
        assert revalidations == [("RVB1", "own-site", [{
            "site_code": "RVB1", "owner_code": "RVB1", "label": "Edge",
            "registration": ["1.NE", "123", "edge"],
        }])]
    else:
        assert result == 2
        error = capsys.readouterr().err
        assert ("Mist" if condition == "identity mismatch" else "verify") in error
        assert not loaded and not contexts and not revalidations
        assert not _cli_out(tmp_path).exists()
    assert not builds._BUILDS
    if condition == "healthy":
        assert len(set((tmp_path / "builds").iterdir()) - before) == 2
    else:
        assert set((tmp_path / "builds").iterdir()) == before


def test_ordinary_standalone_execute_ignores_unrelated_incomplete_lan(
        client, tmp_path, monkeypatch):
    from pipeline import build_site
    from pipeline.http import ExecuteHttp, Provider

    _ordinary_rerun_inventory(client, tmp_path, monkeypatch, "lan incomplete")
    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(
        lambda cls, ledger: cls(
            {"orch": Provider("orch", "https://fake.invalid", {})},
            ledger, transport=lambda *args: (200, b"{}"))))
    callbacks = []
    loaded = install_stages(monkeypatch)

    exit_code, report = build_site.run_build(
        tmp_path / "sites/RVB1.json", _cli_out(tmp_path),
        stages="eve_lab", dry_run=False, seed_path="none",
        standalone_entry=True,
        revalidate_resources=lambda manifest: callbacks.append(manifest["site"]["code"]),
    )
    assert exit_code == 0 and report["ok"]
    assert loaded == ["eve_lab"]
    assert callbacks == ["RVB1"]


def _retired_execute_inventory(client, tmp_path, monkeypatch):
    from app import main
    from app.options import OptionsService

    _retired_cli_site(client, tmp_path)
    _fake_execute_env(monkeypatch)

    def read(path):
        if path == "/appliance":
            return [{"nePk": "1.NE", "site": "OTH1",
                     "hostName": "Other", "serial": "999"}]
        assert path == "/deployment?nePk=1.NE"
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "10.2.0.2", "mask": 24}]}]}

    service = OptionsService(fetchers={
        "mist": lambda: [{"name": "Other"}],
        "lans": lambda: read,
        "unifi": _clean_unifi,
    })
    monkeypatch.setattr(main, "OPTIONS", service)
    return service


def test_standalone_retained_wizard_execute_refuses_before_mutation(
        client, tmp_path, monkeypatch, capsys):
    from app import instances
    from pipeline import build_site
    from pipeline.http import ExecuteHttp

    _retired_execute_inventory(client, tmp_path, monkeypatch)
    instance_path = tmp_path / "sites/.instances/RVB1.json"
    instance_before = instance_path.read_bytes()
    registry_before = {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    }
    loaded = install_stages(monkeypatch)
    provider_writes = []
    provider_setup = []
    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(
        lambda cls, ledger: provider_setup.append(True)))
    monkeypatch.setattr(ExecuteHttp, "call",
                        lambda *args, **kwargs: provider_writes.append(True))

    assert build_site.main(
        _cli_args(tmp_path) + ["--lane", "wizard", "--execute"]) == 2
    error = capsys.readouterr().err
    assert "preconfig/ZTP" in error and "--lane preconfig_ztp" in error
    assert not loaded and not provider_setup and not provider_writes
    assert instance_path.read_bytes() == instance_before
    assert {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    } == registry_before
    assert not _cli_out(tmp_path).exists()
    assert instances.is_decommissioned(tmp_path, "RVB1")


def test_standalone_failed_retained_attempt_cannot_retry_with_wizard(
        client, tmp_path, monkeypatch, capsys):
    from app import instances
    from pipeline import build_site
    from pipeline.http import ExecuteHttp, Provider
    from pipeline.stages import StageResult

    _retired_execute_inventory(client, tmp_path, monkeypatch)
    provider_writes = []

    def transport(request, timeout):
        provider_writes.append(request.get_method())
        return 200, b"{}"

    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(
        lambda cls, ledger: cls(
            {"orch": Provider("orch", "https://fake.invalid", {})},
            ledger, transport=transport)))

    def failed_stage(ctx, io):
        io.call("eve_lab", "orch", "POST", "/fake", json={})
        return StageResult("eve_lab", False, [], "failed safely")

    loaded = install_stages(monkeypatch, {"eve_lab": failed_stage})
    args = _cli_args(tmp_path) + ["--lane", "preconfig_ztp", "--execute"]
    assert build_site.main(args) == 1
    assert loaded == ["eve_lab"] and provider_writes == ["POST"]
    assert not instances.is_decommissioned(tmp_path, "RVB1")
    assert instances.requires_rebuild_resource_admission(tmp_path, "RVB1")

    instance_path = tmp_path / "sites/.instances/RVB1.json"
    instance_before = instance_path.read_bytes()
    registry_before = {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    }
    loaded.clear()
    provider_writes.clear()
    assert build_site.main(
        _cli_args(tmp_path) + ["--lane", "wizard", "--execute"]) == 2
    error = capsys.readouterr().err
    assert "preconfig/ZTP" in error and "--lane preconfig_ztp" in error
    assert not loaded and not provider_writes
    assert instance_path.read_bytes() == instance_before
    assert {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    } == registry_before


@pytest.mark.parametrize("condition", [
    "clean", "conflict", "vlan_conflict", "incomplete",
])
def test_standalone_execute_lan_admission_is_fail_closed(
        client, tmp_path, monkeypatch, capsys, condition):
    from pipeline import build_site
    from pipeline.http import ExecuteHttp

    service = _retired_execute_inventory(client, tmp_path, monkeypatch)
    if condition == "conflict":
        service.fetchers["unifi"] = lambda: [{"ip_subnet": "192.168.40.1/24"}]
    elif condition == "vlan_conflict":
        service.fetchers["unifi"] = lambda: [{
            "name": "occupied VLAN", "ip_subnet": "10.1.0.1/24",
            "vlan_id": 40,
        }]
    elif condition == "incomplete":
        service.fetchers["unifi"] = lambda: None
    live_calls = []
    monkeypatch.setattr(ExecuteHttp, "call",
                        lambda *args, **kwargs: live_calls.append((args, kwargs)))
    loaded = install_stages(monkeypatch)

    result = build_site.main(_cli_args(tmp_path) + ["--execute"])
    assert not live_calls
    if condition == "clean":
        assert result == 0
        assert loaded == ["eve_lab"]
    else:
        assert result == 2
        error = capsys.readouterr().err
        assert ("incomplete" if condition == "incomplete" else "occupied") in error
        assert not loaded
        assert not _cli_out(tmp_path).exists()


@pytest.mark.parametrize("condition", ["conflict", "vlan_conflict", "incomplete"])
def test_web_retained_execute_lan_admission_fails_before_dispatch(
        client, tmp_path, monkeypatch, condition):
    from pipeline.http import ExecuteHttp

    service = _retired_execute_inventory(client, tmp_path, monkeypatch)
    if condition == "conflict":
        service.fetchers["unifi"] = lambda: [{"ip_subnet": "192.168.40.1/24"}]
    elif condition == "vlan_conflict":
        service.fetchers["unifi"] = lambda: [{
            "name": "occupied VLAN", "ip_subnet": "10.1.0.1/24",
            "vlan_id": 40,
        }]
    else:
        service.fetchers["unifi"] = lambda: None
    live_calls = []
    monkeypatch.setattr(ExecuteHttp, "call",
                        lambda *args, **kwargs: live_calls.append((args, kwargs)))
    loaded = install_stages(monkeypatch)

    response = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert response.status_code == 409, response.text
    assert (
        "incomplete" if condition == "incomplete" else "occupied"
    ) in response.json()["detail"]
    assert not builds._BUILDS and not live_calls and not loaded


def test_web_retained_wizard_execute_refuses_before_mutation(
        client, tmp_path, monkeypatch):
    from pipeline.http import ExecuteHttp

    _retired_execute_inventory(client, tmp_path, monkeypatch)
    instance_path = tmp_path / "sites/.instances/RVB1.json"
    instance_before = instance_path.read_bytes()
    registry_before = {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    }
    loaded = install_stages(monkeypatch)
    provider_writes = []
    monkeypatch.setattr(ExecuteHttp, "call",
                        lambda *args, **kwargs: provider_writes.append(True))

    response = client.post("/api/build", json={
        "code": "RVB1", "lane": "wizard", "execute": True,
    })
    assert response.status_code == 422, response.text
    assert "preconfig/ZTP" in response.json()["detail"]
    assert "preconfig_ztp" in response.json()["detail"]
    assert not builds._BUILDS and not loaded and not provider_writes
    assert instance_path.read_bytes() == instance_before
    assert {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    } == registry_before


def test_standalone_execute_rechecks_lan_before_dispatch(
        client, tmp_path, monkeypatch, capsys):
    from pipeline import build_site
    from pipeline.http import ExecuteHttp

    service = _retired_execute_inventory(client, tmp_path, monkeypatch)
    reads = 0

    def unifi():
        nonlocal reads
        reads += 1
        subnet = "10.1.0.1/24" if reads < 3 else "192.168.40.1/24"
        return [{"ip_subnet": subnet}]

    service.fetchers["unifi"] = unifi
    live_calls = []
    monkeypatch.setattr(ExecuteHttp, "call",
                        lambda *args, **kwargs: live_calls.append((args, kwargs)))
    loaded = install_stages(monkeypatch)

    assert build_site.main(_cli_args(tmp_path) + ["--execute"]) == 2
    assert "resource revalidation failed" in capsys.readouterr().err
    assert reads >= 3
    assert not live_calls and not loaded


def test_web_execute_rechecks_lan_before_dispatch(
        client, tmp_path, monkeypatch):
    from pipeline.http import ExecuteHttp

    service = _retired_execute_inventory(client, tmp_path, monkeypatch)
    reads = 0

    def unifi():
        nonlocal reads
        reads += 1
        subnet = "10.1.0.1/24" if reads < 3 else "192.168.40.1/24"
        return [{"ip_subnet": subnet}]

    service.fetchers["unifi"] = unifi
    live_calls = []
    monkeypatch.setattr(ExecuteHttp, "call",
                        lambda *args, **kwargs: live_calls.append((args, kwargs)))
    loaded = install_stages(monkeypatch)

    response = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert response.status_code == 200, response.text
    final = wait_build(client, response.json()["build_id"])
    assert final["status"] == "failed", final
    assert "resource revalidation failed" in final["error"]
    assert reads >= 3
    assert not live_calls and not loaded


@pytest.mark.parametrize("condition", ["conflict", "vlan_conflict"])
def test_web_retained_execute_retry_rechecks_resources_until_replacement(
        client, tmp_path, monkeypatch, condition):
    from app import instances, validate
    from pipeline.http import ExecuteHttp, Provider
    from pipeline.stages import StageResult

    service = _retired_execute_inventory(client, tmp_path, monkeypatch)
    conflict = (
        [{"ip_subnet": "192.168.40.1/24"}]
        if condition == "conflict" else [{
            "name": "occupied VLAN", "ip_subnet": "10.1.0.1/24",
            "vlan_id": 40,
        }]
    )
    state = {"conflict": True, "reads": 0}

    def unifi():
        state["reads"] += 1
        if state["conflict"] and state["reads"] >= 3:
            return conflict
        return _clean_unifi()

    service.fetchers["unifi"] = unifi
    transports = []

    def transport(request, timeout):
        transports.append((request.get_method(), request.full_url))
        return 200, b"{}"

    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(
        lambda cls, ledger: cls(
            {"orch": Provider("orch", "https://fake.invalid", {})},
            ledger, transport=transport)))

    def dispatch(ctx, io):
        io.call("eve_lab", "orch", "POST", "/fake", json={})
        return StageResult("eve_lab", True, [], "dispatched")

    loaded = install_stages(monkeypatch, {"eve_lab": dispatch})

    first = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert first.status_code == 200, first.text
    first_result = wait_build(client, first.json()["build_id"])
    assert first_result["status"] == "failed"
    assert "resource revalidation failed" in first_result["error"]
    assert state["reads"] >= 3
    assert not loaded and not transports

    # A failed pre-dispatch registry row restores reservations but cannot
    # release the retained-instance resource-admission guard.
    failed_record = json.loads(
        (tmp_path / "builds" / f"{first_result['build_id']}.json").read_text())
    assert failed_record["dry_run"] is False
    assert failed_record["status"] == "failed"
    assert failed_record["site_instance_id"] == instances.read_instance(
        tmp_path, "RVB1")["instance_id"]
    assert not instances.is_decommissioned(tmp_path, "RVB1")
    assert validate.load_saved_index(tmp_path)[0]["cidr"] == "192.168.40.0/24"

    # A failed execute record changes the lifecycle display but cannot
    # authorize the legacy lane for this still-retained instance.
    before_wizard_registry = {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    }
    before_wizard_instance = (
        tmp_path / "sites/.instances/RVB1.json").read_bytes()
    refused = client.post("/api/build", json={
        "code": "RVB1", "lane": "wizard", "execute": True,
    })
    assert refused.status_code == 422, refused.text
    assert "preconfig/ZTP" in refused.json()["detail"]
    assert not loaded and not transports
    assert {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    } == before_wizard_registry
    assert (tmp_path / "sites/.instances/RVB1.json").read_bytes() == before_wizard_instance

    # Registry persistence and a worker restart must not release the guard.
    builds._BUILDS.clear()
    assert instances.requires_rebuild_resource_admission(tmp_path, "RVB1")
    retry = client.post("/api/build", json={"code": "RVB1", "execute": True})
    assert retry.status_code == 409, retry.text
    assert "occupied" in retry.json()["detail"]
    assert not loaded and not transports

    # Once the conflict clears, the retry continues through a real fake
    # provider transport rather than being blocked by the retained guard.
    state["conflict"] = False
    continued = client.post("/api/build", json={
        "code": "RVB1", "execute": True, "lane": "preconfig_ztp",
    })
    assert continued.status_code == 200, continued.text
    assert wait_build(client, continued.json()["build_id"])["status"] == "ok"
    assert loaded == ZTP_STAGES
    assert transports and transports[0][0] == "POST"


@pytest.mark.parametrize("condition", ["conflict", "vlan_conflict"])
def test_standalone_retained_execute_retry_rechecks_resources_until_replacement(
        client, tmp_path, monkeypatch, capsys, condition):
    from app import instances
    from pipeline import build_site
    from pipeline.http import ExecuteHttp, Provider
    from pipeline.stages import StageResult

    service = _retired_execute_inventory(client, tmp_path, monkeypatch)
    conflict = (
        [{"ip_subnet": "192.168.40.1/24"}]
        if condition == "conflict" else [{
            "name": "occupied VLAN", "ip_subnet": "10.1.0.1/24",
            "vlan_id": 40,
        }]
    )
    state = {"conflict": True, "reads": 0}

    def unifi():
        state["reads"] += 1
        if state["conflict"] and state["reads"] >= 2:
            return conflict
        return _clean_unifi()

    service.fetchers["unifi"] = unifi
    transports = []

    def transport(request, timeout):
        transports.append((request.get_method(), request.full_url))
        return 200, b"{}"

    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(
        lambda cls, ledger: cls(
            {"orch": Provider("orch", "https://fake.invalid", {})},
            ledger, transport=transport)))

    def dispatch(ctx, io):
        io.call("eve_lab", "orch", "POST", "/fake", json={})
        return StageResult("eve_lab", True, [], "dispatched")

    loaded = install_stages(monkeypatch, {"eve_lab": dispatch})
    args = _cli_args(tmp_path) + ["--execute"]

    assert build_site.main(args) == 2
    assert "occupied" in capsys.readouterr().err
    assert state["reads"] >= 2
    assert not loaded and not transports
    assert not _cli_out(tmp_path).exists()
    assert instances.requires_rebuild_resource_admission(tmp_path, "RVB1")

    before_retry = {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    }
    assert build_site.main(args) == 2
    assert "occupied" in capsys.readouterr().err
    assert not loaded and not transports
    assert {
        path.name: path.read_bytes()
        for path in (tmp_path / "builds").glob("*.json")
    } == before_retry
    assert instances.requires_rebuild_resource_admission(tmp_path, "RVB1")

    state["conflict"] = False
    assert build_site.main(args) == 0
    assert loaded == ["eve_lab"]
    assert transports and transports[0][0] == "POST"
    assert instances.requires_rebuild_resource_admission(tmp_path, "RVB1")


def test_successful_replacement_registration_allows_execute_and_edit(
        client, tmp_path, monkeypatch):
    from app import instances, main
    from app.options import OptionsService
    from pipeline.stages import StageResult

    save(client, site(code="SPR1"))
    instance = instances.read_instance(tmp_path, "SPR1")
    assert instance
    instance["retired_by"] = "SPR1-retirement"
    instances._write_instance(tmp_path, "SPR1", instance)
    _fake_execute_env(monkeypatch)
    tree = [{"nePk": "9.NE", "site": "OTH1", "hostName": "Other-EC01",
             "serial": "900"}]

    def read(path):
        if path == "/appliance":
            return tree
        return {"modeIfs": [{"ifName": "lan0", "applianceIPs": [
            {"ip": "10.2.0.2", "mask": 24}]}]}

    service = OptionsService(fetchers={
        "mist": lambda: [{"id": "other-site", "name": "Other"}],
        "lans": lambda: read,
        "unifi": _clean_unifi,
    })
    monkeypatch.setattr(main, "OPTIONS", service)

    def replacement_registration(ctx, io):
        if not any(row.get("site") == "SPR1" for row in tree):
            tree.append({"nePk": "1.NE", "site": "SPR1",
                         "hostName": "Riverbend-EC01", "serial": "123"})
        artifact = io.write_json("ecv-register-execute.json", {
            "code": "SPR1",
            "appliances": [{
                "appliance": "ec01", "hostname": "Riverbend-EC01",
                "nePk": "1.NE", "serial": "123",
                "registered": True, "tag_matches": True,
            }],
        })
        return StageResult("ecv_register", True, [artifact], "registered")

    install_stages(monkeypatch, {"ecv_register": replacement_registration})
    first = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert first.status_code == 200, first.text
    first_final = wait_build(client, first.json()["build_id"])
    assert first_final["status"] == "ok", first_final
    pinned = instances.read_instance(tmp_path, "SPR1")
    assert pinned
    assert pinned["retired_by"] == "SPR1-retirement"
    assert pinned["replacement_build_id"] == first.json()["build_id"]
    assert pinned["deployed_devices"] == [["1.NE", "123", "riverbend-ec01"]]

    rerun = client.post("/api/build", json={"code": "SPR1", "execute": True})
    assert rerun.status_code == 200, rerun.text
    assert wait_build(client, rerun.json()["build_id"])["status"] == "ok"
    edited = client.put("/api/sites/SPR1", json={"sites": [site(code="SPR1")]})
    assert edited.status_code == 200, edited.text
    after_edit = instances.read_instance(tmp_path, "SPR1")
    assert after_edit["retired_by"] == "SPR1-retirement"
    assert after_edit["deployed_devices"] == pinned["deployed_devices"]


@pytest.mark.parametrize("failure", [
    "stale_instance", "foreign_code", "failed_build", "incomplete_stage",
])
def test_replacement_registration_requires_current_successful_evidence(
        client, tmp_path, monkeypatch, failure):
    from app import instances

    save(client, site(code="SPR1"))
    instance = instances.read_instance(tmp_path, "SPR1")
    assert instance
    instance["retired_by"] = "SPR1-retirement"
    instances._write_instance(tmp_path, "SPR1", instance)
    directory = tmp_path / "builds/SPR1-replacement"
    directory.mkdir()
    (directory / "ecv-register-execute.json").write_text(json.dumps({
        "code": "OTHER" if failure == "foreign_code" else "SPR1",
        "appliances": [{
            "appliance": "ec01", "hostname": "Riverbend-EC01",
            "nePk": "1.NE", "serial": "123",
            "registered": True, "tag_matches": True,
        }],
    }))
    record = {
        "build_id": "replacement", "code": "SPR1",
        "site_instance_id": ("previous-instance" if failure == "stale_instance"
                             else instance["instance_id"]),
        "dry_run": False, "out_dir": str(directory),
        "stages": [{
            "name": "ecv_register",
            "status": "failed" if failure == "incomplete_stage" else "ok",
            "ok": failure != "incomplete_stage",
            "artifacts": ["ecv-register-execute.json"],
        }],
    }
    report = {
        "ok": failure != "failed_build",
        "stages": [{
            "name": "ecv_register", "ok": True,
            "artifacts": ["ecv-register-execute.json"],
        }],
    }
    assert builds._replacement_build_devices(record, report) == []
    assert "deployed_devices" not in instances.read_instance(tmp_path, "SPR1")


@pytest.mark.parametrize("change", ["mist", "orchestrator"])
def test_standalone_revalidates_ownership_before_stage_dispatch(
        client, tmp_path, monkeypatch, capsys, change):
    from app import main
    from pipeline import build_site

    _ordinary_rerun_inventory(client, tmp_path, monkeypatch, "healthy")
    snapshot = main.OPTIONS.snapshot
    calls = 0

    def changed_snapshot(*args, **kwargs):
        nonlocal calls
        calls += 1
        evidence = snapshot(*args, **kwargs)
        if calls == 2:
            if change == "mist":
                evidence["options"]["mist_sites"][0]["id"] = "foreign"
            else:
                evidence["code_claims"][0]["label"] = "changed"
        return evidence

    monkeypatch.setattr(main.OPTIONS, "snapshot", changed_snapshot)
    loaded = install_stages(monkeypatch)
    assert build_site.main(_cli_args(tmp_path) + ["--execute"]) == 2
    assert "ownership revalidation failed" in capsys.readouterr().err
    assert calls == 2 and not loaded and not builds._BUILDS


def test_standalone_dry_run_never_reads_inventory(client, tmp_path, monkeypatch):
    from app import main
    from pipeline import build_site

    save(client, site())
    loaded = install_stages(monkeypatch)

    def unexpected(*args, **kwargs):
        pytest.fail("dry run requested ownership inventory")

    monkeypatch.setattr(main.OPTIONS, "snapshot", unexpected)
    monkeypatch.setattr(builds, "instance_mist_site_ids", unexpected)
    assert build_site.main(_cli_args(tmp_path)) == 0
    assert loaded == ["eve_lab"]


def test_standalone_unexpected_admission_error_refuses_before_output(
        client, tmp_path, monkeypatch, capsys):
    from app import main
    from pipeline import build_site

    save(client, site())
    _fake_execute_env(monkeypatch)
    loaded = install_stages(monkeypatch)

    def broken(*args, **kwargs):
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(main, "_execute_code_admission", broken)
    assert build_site.main(_cli_args(tmp_path) + ["--execute"]) == 2
    assert "ownership admission unavailable" in capsys.readouterr().err
    assert not loaded and not _cli_out(tmp_path).exists()


def test_standalone_chains_before_dispatch(client, tmp_path, monkeypatch):
    from pipeline import build_site

    calls = _ordinary_rerun_inventory(client, tmp_path, monkeypatch, "healthy")
    loaded = install_stages(monkeypatch)
    callbacks = []
    result, _ = build_site.run_build(
        tmp_path / "sites/RVB1.json", _cli_out(tmp_path), stages="eve_lab",
        dry_run=False, seed_path="none", echo=False, standalone_entry=True,
        before_dispatch=lambda: callbacks.append((calls.copy(), list(loaded))))
    assert result == 0
    assert callbacks == [({"mist": 2, "orchestrator": 2}, [])]
    assert loaded == ["eve_lab"]


@pytest.mark.parametrize("code", ["SPR1", "SUN1"])
def test_standalone_execute_refuses_reclaimed_code_before_http_or_stages(
        client, tmp_path, monkeypatch, capsys, code):
    from pipeline import build_site
    from pipeline.http import ExecuteHttp

    save(client, site(code=code))
    loaded = install_stages(monkeypatch)

    def unexpected_http(*args, **kwargs):
        pytest.fail("HTTP setup must not run")

    monkeypatch.setattr(ExecuteHttp, "from_env", unexpected_http)
    args = ["--manifest", str(tmp_path / f"sites/{code}.json"), "--seed", "none",
            "--out", str(tmp_path / "cli"), "--stages", "eve_lab"]
    assert build_site.main(args + ["--execute"]) == 2
    assert "cannot verify reclaimed-code ownership" in capsys.readouterr().err
    assert not loaded and not (tmp_path / "cli").exists()
    if code == "SPR1":
        assert build_site.main(args) == 0
        assert loaded == ["eve_lab"]


@pytest.mark.parametrize("status", ["running", "failed"])
def test_unfinished_decommission_blocks_builds_and_delete(
        client, tmp_path, monkeypatch, status):
    from pipeline import build_site

    save(client, site())
    loaded = install_stages(monkeypatch)
    job = tmp_path / "decommissions/RVB1-old/teardown.json"
    job.parent.mkdir(parents=True)
    job.write_text(json.dumps({"status": status}))
    for payload in ({"code": "RVB1", "execute": True}, {"index": 0}):
        assert client.post("/api/build", json=payload).status_code == 409
    assert client.delete("/api/sites/RVB1").status_code == 409
    assert build_site.main(_cli_args(tmp_path) + ["--execute"]) == 2
    assert not loaded and not builds._BUILDS
    assert not _cli_out(tmp_path).exists()


def test_delete_blocked_until_cli_build_releases_lease(client, tmp_path, monkeypatch):
    from pipeline import build_site
    from pipeline.stages import StageResult

    save(client, site())
    manifest = tmp_path / "sites/RVB1.json"
    instance = tmp_path / "sites/.instances/RVB1.json"
    before = manifest.read_bytes(), instance.read_bytes()
    responses = []

    def stage(ctx, io):
        responses.append(client.delete("/api/sites/RVB1"))
        return StageResult("eve_lab", True, [], "ok")

    install_stages(monkeypatch, {"eve_lab": stage})
    assert build_site.main(_cli_args(tmp_path)) == 0
    assert [response.status_code for response in responses] == [409]
    assert (manifest.read_bytes(), instance.read_bytes()) == before

    response = client.delete("/api/sites/RVB1")
    assert response.status_code == 200
    assert response.json() == {"deleted": "RVB1", "status": "removed"}
    assert not manifest.exists()
    assert not instance.exists()


@pytest.mark.parametrize("via_api", [True, False])
def test_build_excludes_other_worker_during_stage(
        client, tmp_path, monkeypatch, via_api):
    import sys
    from pipeline import build_site
    from pipeline.stages import StageResult, mist_site

    save(client, site())
    checked = []

    def stage(ctx, io):
        # A fresh interpreter opens the same volume, without inherited locks.
        result = subprocess.run([sys.executable, "-c", """
from app import storage
from pathlib import Path
import os
try:
    with storage.guard(Path(os.environ["DATA_DIR"]), "RVB1", lifecycle=True):
        raise SystemExit(1)
except storage.SiteConflict:
    pass
"""], timeout=10)
        assert result.returncode == 0
        checked.append(mist_site._persist_device_ids(ctx, {"ec01": "020001c82da2"}))
        return StageResult("eve_lab", True, [], "ok")

    install_stages(monkeypatch, {"eve_lab": stage})
    if via_api:
        response = client.post("/api/build", json={"code": "RVB1"})
        assert wait_build(client, response.json()["build_id"])["status"] == "ok"
    else:
        assert build_site.main(_cli_args(tmp_path)) == 0
    assert checked[0]["verified"]
    assert json.loads((tmp_path / "sites/RVB1.json").read_bytes())[
        "appliance_macs"]["ec01"] == "020001c82da2"


@pytest.mark.parametrize("change", ["delete", "edit", "recreate", "decommission"])
def test_cli_stale_writeback(client, tmp_path, monkeypatch, change):
    from pipeline import build_site
    from pipeline.stages import StageResult, mist_site

    save(client, site())
    path = tmp_path / "sites/RVB1.json"
    contexts = []

    def capture(ctx, io):
        contexts.append(ctx)
        return StageResult("eve_lab", True, [], "ok")

    install_stages(monkeypatch, {"eve_lab": capture})
    assert build_site.main(_cli_args(tmp_path)) == 0
    original = path.read_bytes()
    if change in ("delete", "recreate"):
        assert client.delete("/api/sites/RVB1").status_code == 200
        if change == "recreate":
            save(client, site())
            path.write_bytes(original)  # only the instance differs
    elif change == "edit":
        assert client.put("/api/sites/RVB1", json={
            "sites": [site(name="Updated")]}).status_code == 200
    else:
        job = tmp_path / "decommissions/RVB1-old/teardown.json"
        job.parent.mkdir(parents=True)
        job.write_text('{"status":"running"}')
    before = path.read_bytes() if path.exists() else None
    result = mist_site._persist_device_ids(contexts[0], {"ec01": "020001c82da2"})
    assert "skipped" in result and "verified" not in result
    assert (path.read_bytes() if path.exists() else None) == before


def test_cli_writeback_holds_mutation_lock_through_replace(
        client, tmp_path, monkeypatch):
    import sys
    from pipeline import build_site
    from pipeline.stages import StageResult, mist_site

    save(client, site())
    path = tmp_path / "sites/RVB1.json"
    replace = os.replace
    probes = []

    def check_replace(src, dst):
        if Path(dst) == path:
            # The competing worker probes the same inode as API DELETE.
            probe = subprocess.run([sys.executable, "-c", """
import fcntl, sys
with open(sys.argv[1], 'a') as handle:
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit(0)
    raise SystemExit(1)
""", str(tmp_path / ".locks/RVB1.write")], timeout=10)
            probes.append(probe.returncode)
        return replace(src, dst)

    def stage(ctx, io):
        detail = mist_site._persist_device_ids(ctx, {"ec01": "020001c82da2"})
        return StageResult("eve_lab", detail.get("verified", False), [], "writeback")

    monkeypatch.setattr(os, "replace", check_replace)
    install_stages(monkeypatch, {"eve_lab": stage})
    assert build_site.main(_cli_args(tmp_path)) == 0
    assert probes == [0]


def test_queued_build_rechecks_instance_before_dispatch(client, tmp_path, monkeypatch):
    from app import instances

    save(client, site())
    loaded = install_stages(monkeypatch)
    run = builds._run_build

    def replace_instance(*args):
        instances.create_instance(tmp_path, "RVB1")
        run(*args)

    monkeypatch.setattr(builds, "_run_build", replace_instance)
    response = client.post("/api/build", json={"code": "RVB1"})
    final = wait_build(client, response.json()["build_id"])
    assert final["status"] == "failed" and "changed" in final["error"]
    assert not loaded


def test_standalone_build_keeps_locks_off_input_mount(client, tmp_path, monkeypatch):
    from pipeline import build_site

    save(client, site())
    source = tmp_path / "readonly"
    source.mkdir()
    path = source / "export.json"
    shutil.copyfile(tmp_path / "sites/RVB1.json", path)
    monkeypatch.delenv("DATA_DIR", raising=False)
    exists = Path.exists
    monkeypatch.setattr(Path, "exists", lambda p: p != Path("/data") and exists(p))
    install_stages(monkeypatch)
    status, _ = build_site.run_build(path, tmp_path / "output", stages="eve_lab",
                                     dry_run=True, seed_path=None)
    assert status == 0
    assert list(source.iterdir()) == [path]
