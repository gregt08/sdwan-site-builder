"""Issue #33 chunk 2 — ledger plumbing: StageIO/StageResult calls +
incremental report.json.  Mocked transport only: the autouse socket
fence in tests/conftest.py stays untouched (no test here constructs a
real socket — the transport is faked at the pipeline.http seam).

Dry-run parity is asserted directly (report key sets, stage dicts) and
by the existing golden suite staying green; execute-only keys
(``calls`` / ``landed_calls`` / ``failed_calls``) never appear in a
dry-run report.  No env VALUE is ever printed; fake tokens are obvious
placeholders.
"""
from __future__ import annotations

import email.message
import io
import json
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from pipeline import build_site
from pipeline import http as http_module
from pipeline.http import (
    CallLedger,
    ConfigMissingError,
    ExecuteHttp,
    NotFound,
    Provider,
    ServerError,
)
from pipeline.stages import NetworkDisabled, StageIO, StageResult

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk2",
    "MIST_TOKEN": "fake-mist-token-chunk2",
    "MIST_ORG_ID": "org-uuid-chunk2",
}

#: The exact key set a dry-run report has had since before issue #33 —
#: anything new here (calls, landed_calls, ...) breaks dry-run parity.
DRY_RUN_REPORT_KEYS = {
    "site", "name", "deployment_type", "deployment_lane", "dry_run",
    "stages_run", "stages", "stages_skipped", "artifacts", "ok",
}
EXECUTE_REPORT_KEYS = DRY_RUN_REPORT_KEYS | {
    "calls", "landed_calls", "failed_calls",
}

#: wizard lane (an explicit opt-in since 2026-12-10).
WIZARD_STAGES = [
    "eve_lab", "eve_start", "ecv_register", "orch_group", "orch_deploy",
    "orch_extras", "mist_site", "console_plan", "verify",
]

#: [2026-12-10] "All should use the same lane" — the zero-touch ZTP
#: lane is THE default everywhere.
#: [2026-12-11, Greg] preconfig-only: mac_assign IMMEDIATELY after
#: eve_start and BEFORE ecv_register, orch_group still ahead of
#: ecv_register, orch_deploy / orch_extras OUT.
ZTP_STAGES = [
    "preconfig_ztp", "eve_lab", "eve_start", "mac_assign", "orch_group",
    "ecv_register", "swg_enable", "mist_site", "mist_switch_template",
    "console_plan", "vex_console_apply", "vpc_e2e", "verify",
]


def spring_manifest() -> dict[str, Any]:
    """Spring-Taylor shaped manifest (same as the golden replay spec)."""
    return {
        "schema_version": 2,
        "generated_utc": "2026-12-05T20:00:00Z",
        "site": {
            "name": "Spring-Taylor",
            "code": "SPR1",
            "address": "1701 E Mossy Oaks Rd, Spring, TX 77389",
            "country_code": "US",
            "timezone": "America/Chicago",
            "lat": 30.0927438,
            "lng": -95.4546079,
            "geocode_needed": False,
            "notes": "",
        },
        "lan": {
            "cidr": "192.168.248.0/24",
            "vlan": 248,
            "gateway": "192.168.248.1",
            "ec01_ip": "192.168.248.2",
            "ec02_ip": "192.168.248.3",
        },
        "edge_ha": True,
        "deployment_type": "edge_ha",
        "vrrp": {
            "instances": [
                {"side": "lan", "vlan": 248, "vip": "192.168.248.1",
                 "group": 248},
            ],
            "ec01_priority": 200,
            "ec02_priority": 128,
        },
        "wan_labels": {
            "ec01": ["LOCAL_INET", "LOCAL_INET2"],
            "ec02": ["LOCAL_INET2", "LOCAL_INET"],
        },
        "region": "NorthAmerica",
        "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
        "base_license_tier": {"display": "Unlimited",
                               "bandwidth": 1000000000},
        "advanced_security_license": True,
        "ids_mode": "ips_lookaside",
        "hpe_sse": True,
        "mist_onboarding": True,
    }


def write_manifest(tmp_path: Path, *, code: str = "SPR1") -> Path:
    path = tmp_path / "manifest.json"
    manifest = spring_manifest()
    manifest["site"]["code"] = code
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays outcomes.

    Each outcome is ``("return", status, body_bytes)`` or an exception
    instance to raise — mirroring chunk 1's test seam.
    """

    def __init__(self) -> None:
        self.seen: list[dict] = []
        self.outcomes: list = []

    def add(self, *outcomes) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    def __call__(self, request, timeout):
        headers = {key.lower(): value for key, value in request.header_items()}
        self.seen.append({
            "method": request.get_method(),
            "url": request.full_url,
            "headers": headers,
            "body": request.data,
            "timeout": timeout,
        })
        if not self.outcomes:
            return 200, b"{}"
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        _tag, status, body = outcome
        return status, body


def http_error(code: int, body: bytes = b"") -> urllib.error.HTTPError:
    """A REAL HTTPError (fp-backed) — the type call() must map."""
    return urllib.error.HTTPError(
        "https://orch.example/gms/rest/x", code, f"HTTP {code}",
        email.message.Message(), io.BytesIO(body),
    )


@pytest.fixture()
def execute_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fake provider credentials — required for from_env to build."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)


@pytest.fixture()
def no_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarantee NO provider env regardless of the host's ambient shell."""
    for key in ENV:
        monkeypatch.delenv(key, raising=False)


def install_stages(monkeypatch: pytest.MonkeyPatch,
                   plan: dict[str, Any] | None = None) -> list[str]:
    """Replace ``build_site.load_stage`` with fakes (as test_build.py).

    ``plan`` maps stage name -> ``run(ctx, io)`` callable.  Unplanned
    stages get a default ok stage that writes one artifact.
    """
    plan = plan or {}
    loaded: list[str] = []

    def default_run(name: str):
        def run(ctx: Any, io: Any) -> StageResult:
            io.write_json(f"{name}.json", {"stage": name})
            return StageResult(name, True, [f"{name}.json"], f"{name} done")
        return run

    def fake_load(name: str) -> SimpleNamespace:
        loaded.append(name)
        return SimpleNamespace(run=plan.get(name, default_run(name)))

    monkeypatch.setattr(build_site, "load_stage", fake_load)
    return loaded


def calling_stage(name: str, *specs: dict[str, Any]) -> Callable:
    """A stage that makes the given io.call(...)s and returns ok.

    Each spec: {provider, method, path, params?, json?, form?,
    timeout?, id_field?}.  Errors propagate (run_build turns them into
    the stage failure) — exactly how chunks 3-9 will consume the seam.
    """
    def run(ctx: Any, io: Any) -> StageResult:
        for spec in specs:
            io.call(name, spec["provider"], spec["method"], spec["path"],
                    params=spec.get("params"), json=spec.get("json"),
                    form=spec.get("form"), timeout=spec.get("timeout"),
                    id_field=spec.get("id_field"))
        io.write_json(f"{name}.json", {"stage": name})
        return StageResult(name, True, [f"{name}.json"], f"{name} done")
    return run


def fake_execute_transport(monkeypatch: pytest.MonkeyPatch,
                           *outcomes) -> FakeTransport:
    """Fake the transport at the pipeline.http seam run_build uses."""
    fake = FakeTransport().add(*outcomes)
    monkeypatch.setattr(http_module, "urllib_transport", fake)
    return fake


# ---------------------------------------------------------- dry-run parity
def test_dry_run_report_keys_unchanged(tmp_path: Path,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    """AC1: a dry-run report keeps the exact pre-execute key set."""
    install_stages(monkeypatch)
    exit_code, report = build_site.run_build(
        write_manifest(tmp_path), tmp_path / "out",
        seed_path="none", echo=False, stop_on_failure=True)
    assert exit_code == 0 and report["ok"] is True
    assert set(report) == DRY_RUN_REPORT_KEYS
    # no stage dict grows a "calls" key in dry-run
    for stage in report["stages"]:
        assert set(stage) == {"name", "ok", "artifacts", "summary"}


def test_dry_run_stage_cannot_call(tmp_path: Path,
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """io.call refuses in dry-run; the failure is reported, never a call."""
    def leaky(ctx: Any, io: Any) -> StageResult:
        io.call("eve_lab", "orch", "GET", "/regions")  # must refuse
        raise AssertionError("dry-run io.call did not refuse")

    install_stages(monkeypatch, {"eve_lab": leaky})
    _exit, report = build_site.run_build(
        write_manifest(tmp_path), tmp_path / "out",
        seed_path="none", echo=False)
    assert report["ok"] is False
    by_name = {s["name"]: s for s in report["stages"]}
    stage = by_name["eve_lab"]  # [2026-12-10] preconfig_ztp runs first now
    assert stage["ok"] is False
    assert "NetworkDisabled" in stage["summary"]
    # still no execute keys anywhere — the refusal left no record
    assert set(report) == DRY_RUN_REPORT_KEYS
    assert "calls" not in stage


def test_stage_result_calls_export_parity() -> None:
    """as_dict: "calls" only when non-empty (dry-run stages stay bare)."""
    bare = StageResult("x", True, [], "s")
    assert set(bare.as_dict()) == {"name", "ok", "artifacts", "summary"}
    recorded = StageResult("y", True, [], "s", calls=[{"seq": 1}])
    assert recorded.as_dict()["calls"] == [{"seq": 1}]


# -------------------------------------------------------- StageIO contract
def test_stageio_http_override_and_record_adoption(tmp_path: Path) -> None:
    """Direct StageIO seam: injected ExecuteHttp + fake transport."""
    ledger = CallLedger()
    fake = FakeTransport().add(("return", 200, b'{"groupId": 13}'))
    providers = {"orch": Provider(name="orch",
                                  base="https://orch.example/gms/rest",
                                  headers={"X-Auth-Token": "fake"})}
    io = StageIO(dry_run=False, out_dir=tmp_path / "direct",
                 http=ExecuteHttp(providers, ledger, transport=fake))

    response = io.call("eve_lab", "orch", "POST", "/group/new",
                       json={"name": "Spring"}, id_field="groupId")
    assert response == {"groupId": 13}
    assert len(io.calls) == 1
    assert io.calls[0] is ledger.records[0]      # adopted, not rebuilt
    assert io.calls[0]["response_id"] == 13 and io.calls[0]["ok"] is True

    # a failed call is adopted too, and the typed error propagates
    fake.add(http_error(404, b"nope"))
    with pytest.raises(NotFound):
        io.call("orch_group", "orch", "GET", "/group")
    assert len(io.calls) == 2
    assert io.calls[1]["ok"] is False
    assert "HTTP 404" in str(io.calls[1]["error"])


def test_stageio_call_needs_injected_transport(tmp_path: Path) -> None:
    """dry_run=False without an injected ExecuteHttp fails legibly."""
    io = StageIO(dry_run=False, out_dir=tmp_path / "bare")
    # no http= override -> the classic shim is still the default front-door
    from pipeline.stages import HttpShim
    assert isinstance(io.http, HttpShim)
    with pytest.raises(RuntimeError, match="execute transport not injected"):
        io.call("eve_lab", "orch", "GET", "/regions")
    assert io.calls == []


# ------------------------------------------------------------- execute runs
def test_execute_happy_path_records_calls(tmp_path: Path,
                                          monkeypatch: pytest.MonkeyPatch,
                                          execute_env: None) -> None:
    """AC2: calls recorded per stage, flattened in order, counts correct."""
    fake = fake_execute_transport(
        monkeypatch,
        ("return", 200, b'{"groupId": 13}'),
        ("return", 200, b'{"id": "site-uuid-1"}'),
        ("return", 200, b"{}"),  # form call
    )
    install_stages(monkeypatch, {
        "eve_lab": calling_stage(
            "eve_lab",
            {"provider": "orch", "method": "POST", "path": "/group/new",
             "json": {"name": "Spring"}, "id_field": "groupId"}),
        "orch_group": calling_stage(
            "orch_group",
            {"provider": "mist", "method": "POST",
             "path": "/orgs/org-uuid-chunk2/sites",
             "json": {"name": "Spring"}, "id_field": "id"},
            {"provider": "orch", "method": "POST",
             "path": "/gms/appliance/preconfiguration",
             "form": {"name": "ec01", "configData": "eC50"}}),
    })

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path), tmp_path / "out",
        dry_run=False, seed_path="none", echo=False)

    assert exit_code == 0 and report["ok"] is True
    assert report["dry_run"] is False
    assert set(report) == EXECUTE_REPORT_KEYS

    calls = report["calls"]
    assert [c["seq"] for c in calls] == [1, 2, 3]         # flattened order
    assert [c["stage"] for c in calls] == ["eve_lab", "orch_group",
                                           "orch_group"]
    assert [c["provider"] for c in calls] == ["orch", "mist", "orch"]
    assert calls[0]["response_id"] == 13
    assert calls[1]["response_id"] == "site-uuid-1"
    assert all(c["ok"] is True for c in calls)
    assert report["landed_calls"] == 3
    assert report["failed_calls"] == 0

    # per-stage attribution: each result carries only its own calls
    by_name = {s["name"]: s for s in report["stages"]}
    assert [c["seq"] for c in by_name["eve_lab"]["calls"]] == [1]
    assert [c["seq"] for c in by_name["orch_group"]["calls"]] == [2, 3]
    assert "calls" not in by_name["console_plan"]  # no calls -> no key

    # the transport really dispatched through the env-built providers
    assert fake.seen[0]["url"] == "https://orch.example/gms/rest/group/new"
    assert fake.seen[0]["headers"]["x-auth-token"] == ENV["ORCH_API_KEY"]
    assert (fake.seen[1]["url"]
            == "https://api.mistsys.com/api/v1/orgs/org-uuid-chunk2/sites")
    assert fake.seen[1]["headers"]["authorization"] == \
        f"Token {ENV['MIST_TOKEN']}"
    assert fake.seen[2]["headers"]["content-type"] == \
        "application/x-www-form-urlencoded"

    # no secret VALUE ever reaches the report (chunk 1 scrub rules)
    text = json.dumps(report)
    assert ENV["ORCH_API_KEY"] not in text
    assert ENV["MIST_TOKEN"] not in text


def test_execute_failure_skips_later_stages(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch,
                                            execute_env: None) -> None:
    """AC3: failing call -> stage ok False, later stages skipped,
    landed/failed counts exact — even though stop_on_failure was NOT
    passed (execute implies it)."""
    fake = fake_execute_transport(
        monkeypatch,
        ("return", 200, b'{"groupId": 13}'),
        http_error(500, b"orch exploded"),   # the failing call
    )
    install_stages(monkeypatch, {
        "eve_lab": calling_stage(
            "eve_lab",
            {"provider": "orch", "method": "GET", "path": "/regions"}),
        "orch_group": calling_stage(
            "orch_group",
            {"provider": "orch", "method": "POST", "path": "/gms/group/new",
             "json": {"name": "Spring"}}),
    })

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path), tmp_path / "out",
        dry_run=False, seed_path="none", echo=False)  # no stop_on_failure!

    assert exit_code == 1 and report["ok"] is False
    by_name = {s["name"]: s for s in report["stages"]}
    assert by_name["eve_lab"]["ok"] is True
    assert by_name["orch_group"]["ok"] is False
    assert by_name["orch_group"]["summary"].startswith("ServerError:")
    assert "HTTP 500" in by_name["orch_group"]["summary"]
    # orch_group is index 4 now (mac_assign moved to index 3, Greg
    # 2026-12-11): everything from ecv_register on is skipped
    assert report["stages_skipped"] == ZTP_STAGES[5:]

    calls = report["calls"]
    assert len(calls) == 2
    assert calls[0]["ok"] is True
    assert calls[1]["ok"] is False and calls[1]["status"] == "500"
    assert "orch exploded" in str(calls[1]["error"])
    assert report["landed_calls"] == 1
    assert report["failed_calls"] == 1
    # the failed call is attributed to its stage's result too
    assert [c["ok"] for c in by_name["orch_group"]["calls"]] == [False]
    # the third transport outcome was never reached
    assert fake.outcomes == []


def test_report_json_is_incremental(tmp_path: Path,
                                    monkeypatch: pytest.MonkeyPatch,
                                    execute_env: None) -> None:
    """Incremental write: stage 2 reads report.json and sees stage 1."""
    fake_execute_transport(monkeypatch,
                           ("return", 200, b'{"groupId": 13}'))
    observed: dict[str, Any] = {}

    def snooper(ctx: Any, io: Any) -> StageResult:
        # on main this file does not exist until the run ENDS
        report = io.read_json("report.json")
        observed["stages_run"] = report["stages_run"]
        observed["calls"] = [c["seq"] for c in report["calls"]]
        observed["landed"] = report["landed_calls"]
        return StageResult("orch_group", True, ["orch_group.json"], "snooped")

    install_stages(monkeypatch, {
        "eve_lab": calling_stage(
            "eve_lab",
            {"provider": "orch", "method": "GET", "path": "/regions"}),
        "orch_group": snooper,
    })

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path), tmp_path / "out",
        dry_run=False, seed_path="none", echo=False)
    assert exit_code == 0
    # stage 5 (orch_group's snooper) saw stages 1-4 fully persisted:
    # results AND stage 1's landed call (eve_start's default fake
    # dispatches nothing; mac_assign's default fake too)
    assert observed["stages_run"] == ["preconfig_ztp", "eve_lab",
                                      "eve_start", "mac_assign"]
    assert observed["calls"] == [1]
    assert observed["landed"] == 1
    # and the final report is complete on disk
    on_disk = json.loads((tmp_path / "out" / "report.json")
                         .read_text(encoding="utf-8"))
    assert on_disk == report
    assert on_disk["landed_calls"] == 1


# ------------------------------------------------------- execute pre-flight
def test_execute_requires_provider_env(tmp_path: Path,
                                       monkeypatch: pytest.MonkeyPatch,
                                       no_env: None) -> None:
    """Missing credentials: named config-missing error, nothing written."""
    out = tmp_path / "out"
    with pytest.raises(ConfigMissingError) as excinfo:
        build_site.run_build(write_manifest(tmp_path), out,
                             dry_run=False, seed_path="none", echo=False)
    assert "config-missing" in str(excinfo.value)
    assert "ORCH_HOST" in str(excinfo.value)
    assert "ORCH_API_KEY" in str(excinfo.value)
    assert not out.exists()  # failed before a single byte was written


def test_cli_execute_maps_missing_env_to_exit_2(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_env: None,
        capsys: pytest.CaptureFixture) -> None:
    """``--execute`` without env: exit 2, names the VARS, never a value."""
    exit_code = build_site.main([
        "--manifest", str(write_manifest(tmp_path, code="RVB1")),
        "--out", str(tmp_path / "out"),
        "--execute", "--seed", "none",
    ])
    assert exit_code == 2
    err = capsys.readouterr().err
    assert "execute mode unavailable" in err
    assert "config-missing" in err
    for value in ENV.values():
        assert value not in err
    assert not (tmp_path / "out").exists()


def test_cli_execute_implies_stop_on_failure(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        execute_env: None) -> None:
    """The CLI --execute path drives the same forced stop-on-failure."""
    fake_execute_transport(monkeypatch,
                           ("return", 200, b'{"groupId": 13}'),
                           http_error(500, b"boom"))
    install_stages(monkeypatch, {
        "eve_lab": calling_stage(
            "eve_lab",
            {"provider": "orch", "method": "GET", "path": "/regions"}),
        "orch_group": calling_stage(
            "orch_group",
            {"provider": "orch", "method": "POST", "path": "/gms/group/new",
             "json": {"name": "Spring"}}),
    })
    manifest_path = write_manifest(tmp_path, code="RVB1")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["lan"].update(cidr="192.168.40.0/24", vlan=40,
                           gateway="192.168.40.1", ec01_ip="192.168.40.2",
                           ec02_ip="192.168.40.3")
    manifest["vrrp"]["instances"][0].update(vlan=40, vip="192.168.40.1",
                                            group=40)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    exit_code = build_site.main([
        "--manifest", str(manifest_path),
        "--out", str(tmp_path / "out"),
        "--execute", "--seed", "none",
    ])
    assert exit_code == 1
    report = json.loads((tmp_path / "out" / "report.json")
                        .read_text(encoding="utf-8"))
    assert report["stages_run"] == ["preconfig_ztp", "eve_lab", "eve_start",
                                    "mac_assign", "orch_group"]
    assert report["stages_skipped"] == ZTP_STAGES[5:]
    assert report["failed_calls"] == 1
