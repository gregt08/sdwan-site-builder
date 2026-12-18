"""Issue #33 chunk 9 — eve_lab execute: paramiko upload with
skip-when-running (amended 2026-12-07 per Greg: a running lab is never
overwritten and never refuses — the upload is skipped so the chain can
proceed against the live lab), server-side backup, tmp+atomic-mv
install, and sha256 readback.  Mocked seam only: the module-level
``ssh_connect`` is monkeypatched, so NO test ever opens a socket and the
autouse conftest fence stays untouched and untripped.

Covers the chunk-9 acceptance criteria:

1. happy path — env check -> running-check -> backup -> SFTP tmp +
   locked atomic replacement -> chown/chmod -> sha256 readback; EXACT server-command /
   sftp sequence asserted; detail carries the backup path + verified
   sha256;
2. running lab — upload SKIPPED (stage ok True, zero writes, the skip
   recorded in the execute artifact);
3. backup ordering — ``cp`` happens before ANY upload command; absent
   file -> no backup attempt, skip reason recorded;
4. readback mismatch — stage fails, summary names the mismatch, no
   "verified" flag; unreadable readback output refuses loudly too;
5. missing env — legible ``ConfigMissingError`` naming the vars BEFORE
   any connection attempt (missing key FILE refuses the same way);
6. failure at call N — prior server interactions recorded, stage
   ``ok: False``, later stages skipped (build level);
7. dry-run parity — deterministic plan artifacts/summary, no calls, no
   connection attempt (even with EVE env unset);
8. no secrets in records — EVE_HOST value and the key file CONTENT
   never reach a record, summary, or artifact.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from pipeline import build_site
from pipeline import http as http_module
from pipeline.ctx import BuildContext
from pipeline.stages import StageIO
from pipeline.stages import eve_lab, orch_deploy, orch_extras
from pipeline.stages import vex_console_apply as vca
from pipeline.eve_xml import parse_lab, write_lab
from xml.etree.ElementTree import ElementTree

#: Obviously-fake credentials — never real values, never printed.
EVE_ENV: dict[str, str] = {
    "EVE_HOST": "eve-host-fake-chunk9",
    "EVE_SSH_USER": "root",
    "EVE_SSH_KEY": "",   # filled per-test with a tmp path (a PATH, not a value)
}
#: Content of the fake key file — the VALUE must never reach a record.
FAKE_KEY_TEXT = "FAKE-KEY-VALUE-chunk9-never-recorded"

#: Execute-mode env for the HTTP providers (run_build builds the
#: registry before any stage runs; no HTTP call is ever dispatched here).
PROVIDER_ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk9",
    "MIST_TOKEN": "fake-mist-token-chunk9",
    "MIST_ORG_ID": "org-uuid-chunk9",
}

LABS_DIR = "/opt/unetlab/labs/Lab"
LAB_FILENAME = "Spring-Taylor.unl"
REMOTE = f"{LABS_DIR}/{LAB_FILENAME}"

#: wizard-order stages after this one: skipped when the stage fails.
def _blob(ctx: BuildContext, appliance: str = "ec01") -> str:
    """BASE64 preconfig YAML, RENDERED by the stage that writes it.

    Hand-written fixture bodies are how the verifier drifted from the
    template in the first place (top-level ``dhcpInfo``); rendering the
    real thing makes that impossible.
    """
    import base64 as _b64

    from pipeline.stages import preconfig_ztp
    return _b64.b64encode(
        preconfig_ztp.render_preconfig(ctx, appliance).encode()).decode()


STAGES_AFTER_EVE = ["console_plan", "verify"]

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE_LAB = REPO_ROOT / "tests" / "fixtures" / "spr1" / "Yoder-Taylor.unl"

STAMP_RE = re.compile(r"\d{8}T\d{6}Z")


def _readable(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _readable(SOURCE_LAB), reason="source lab fixture missing",
)


# ------------------------------------------------------ adoption proof (#214)
def _render_generation(tmp_path: Path) -> tuple[BuildContext, StageIO]:
    ctx = make_ctx()
    io = StageIO(dry_run=True, out_dir=tmp_path)
    result = eve_lab.run(ctx, io)
    assert result.ok
    return ctx, io


def test_adoption_proof_records_exact_generation_and_mist_id(tmp_path: Path) -> None:
    ctx, io = _render_generation(tmp_path)
    generation = eve_lab.vex_node_evidence(ctx, tmp_path)
    proof = vca._write_adoption_proof(
        ctx, io, generation, site_id="site-214", mac="020004000214")
    saved = json.loads(eve_lab.adoption_proof_path(ctx, tmp_path).read_text())
    assert saved == proof
    assert saved["mist_device_id"] == "020004000214"
    assert saved["node_uuid"] == ctx.new_uuid(saved["node_id"])
    assert set(saved["trunk_neighbours"]) == {"ge-0/0/0", "ge-0/0/1"}


def test_stale_generation_refuses_before_any_provider_call(tmp_path: Path) -> None:
    ctx, io = _render_generation(tmp_path)
    generation = eve_lab.vex_node_evidence(ctx, tmp_path)
    vca._write_adoption_proof(
        ctx, io, generation, site_id="site-214", mac="020004000214")
    tree = ElementTree(parse_lab(tmp_path / ctx.lab_filename))
    vex = next(node for node in tree.getroot().iter("node")
               if node.get("name") == ctx.vex_hostname)
    vex.set("uuid", "stale-generation")
    write_lab(tree, tmp_path / ctx.lab_filename)

    class NeverCall:
        out_dir = tmp_path
        calls = 0
        def call(self, *args, **kwargs):
            self.calls += 1
            raise AssertionError("provider call must not happen")

    never = NeverCall()
    with pytest.raises(ValueError, match="stale lab generation.*expected uuid"):
        vca._execute(ctx, never)
    assert never.calls == 0
    assert not eve_lab.adoption_proof_path(ctx, tmp_path).exists()
    marker = json.loads(
        eve_lab.adoption_proof_invalidated_path(ctx, tmp_path).read_text())
    assert "uuid changed" in marker["reason"]


def test_missing_adoption_proof_requests_console_reproof(tmp_path: Path) -> None:
    ctx, io = _render_generation(tmp_path)
    generation = eve_lab.vex_node_evidence(ctx, tmp_path)
    assert vca._read_adoption_proof(
        ctx, io, generation, site_id="site-214", mac="020004000214") is None


def test_invalidation_helper_removes_proof_and_names_reason(tmp_path: Path) -> None:
    ctx = make_ctx()
    proof = eve_lab.adoption_proof_path(ctx, tmp_path)
    proof.parent.mkdir(parents=True)
    proof.write_text("{}\n")
    assert eve_lab.invalidate_adoption_proof(ctx, tmp_path, "generation changed")
    assert not proof.exists()
    invalidated = json.loads(
        eve_lab.adoption_proof_invalidated_path(ctx, tmp_path).read_text())
    assert invalidated["reason"] == "generation changed"


def test_trunk_neighbour_cross_check_refuses_named_evidence(tmp_path: Path) -> None:
    ctx, _io = _render_generation(tmp_path)
    tree = ElementTree(parse_lab(tmp_path / ctx.lab_filename))
    vex = next(node for node in tree.getroot().iter("node")
               if node.get("name") == ctx.vex_hostname)
    trunk = next(interface for interface in vex.iter("interface")
                 if interface.get("name") == "ge-0/0/0")
    trunk.set("network_id", "4")
    write_lab(tree, tmp_path / ctx.lab_filename)
    with pytest.raises(ValueError, match="trunk-neighbour evidence refused.*ge-0/0/0"):
        eve_lab.vex_node_evidence(ctx, tmp_path)


@pytest.mark.parametrize("old_names", [False, True])
def test_trunk_neighbour_role_is_a_suffix(tmp_path: Path, old_names: bool) -> None:
    manifest = spring_manifest()
    manifest["site"]["name"] = "EC02-West"
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert result.ok, result.summary
    # This fixture uses ecvNN; also exercise the new template's ecNN names.
    if not old_names:
        tree = ElementTree(parse_lab(tmp_path / ctx.lab_filename))
        for node in tree.getroot().iter("node"):
            node.set("name", (node.get("name") or "").replace("-ecv", "-ec"))
        write_lab(tree, tmp_path / ctx.lab_filename)
        plan = ctx.identity_plan()
        for row in plan["nodes"]:
            row["new_name"] = row["new_name"].replace("-ecv", "-ec")
        ctx.identity_plan = lambda: plan
    evidence = eve_lab.vex_node_evidence(ctx, tmp_path)
    suffix = "ecv" if old_names else "ec"
    assert evidence["trunk_neighbours"] == {
        "ge-0/0/0": f"ec02-west-{suffix}01",
        "ge-0/0/1": f"ec02-west-{suffix}02",
    }


@pytest.mark.parametrize("placement", ["before", "after", "underscore", "no-prefix"])
def test_trunk_neighbour_accepts_override_names(tmp_path: Path, placement: str) -> None:
    manifest = spring_manifest()
    if placement == "no-prefix":
        manifest["site"]["name"] = "EC02-West"
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    assert eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path)).ok
    names = {role: (f"access-ecv{role[-2:]}-primary" if placement == "no-prefix"
                    else f"Spring-Taylor-primary-ecv{role[-2:]}" if placement == "before"
                    else f"Spring-Taylor-ecv{role[-2:]}{'_backup' if placement == 'underscore' else '-primary'}")
             for role in ("ec01", "ec02")}
    plan = ctx.identity_plan()
    tree = ElementTree(parse_lab(tmp_path / ctx.lab_filename))
    for row in plan["nodes"]:
        for role, new in names.items():
            if row["new_name"].casefold().endswith(role.replace("ec", "ecv")):
                for node in tree.getroot().iter("node"):
                    if node.get("name") == row["new_name"]:
                        node.set("name", new)
                row["new_name"] = new
    write_lab(tree, tmp_path / ctx.lab_filename)
    ctx.identity_plan = lambda: plan
    evidence = eve_lab.vex_node_evidence(ctx, tmp_path)
    assert evidence["trunk_neighbours"] == {
        "ge-0/0/0": names["ec01"], "ge-0/0/1": names["ec02"]}


@pytest.mark.parametrize("symlink", [False, True])
def test_source_lab_cannot_be_destination(tmp_path: Path, symlink: bool) -> None:
    out = tmp_path / "out"
    out.mkdir()
    destination = out / LAB_FILENAME
    destination.write_bytes(SOURCE_LAB.read_bytes())
    source = destination
    if symlink:
        source = tmp_path / "source.unl"
        source.symlink_to(destination)
    before = destination.read_bytes()
    ctx = BuildContext.from_manifest(spring_manifest(), source_lab=source)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=out))
    assert not result.ok
    assert "source lab is the destination" in result.summary
    assert destination.read_bytes() == before


@pytest.mark.parametrize("template_name", [
    "EdgeHA Site", "Single Appliance Site", "Traditional HA Site",
])
def test_vendored_template_cannot_be_destination(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, template_name: str) -> None:
    templates = {name: tmp_path / f"{name}.unl" for name in (
        "EdgeHA Site", "Single Appliance Site", "Traditional HA Site")}
    for path in templates.values():
        path.write_bytes(b"untouched template")
    monkeypatch.setattr(eve_lab, "LAB_TEMPLATES", templates)
    manifest = spring_manifest()
    manifest["site"]["name"] = template_name
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert not result.ok
    assert "vendored lab template" in result.summary
    assert all(path.read_bytes() == b"untouched template" for path in templates.values())


@pytest.mark.parametrize("linked_to", ["source", "template"])
def test_hardlinked_destination_is_refused(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linked_to: str) -> None:
    source = tmp_path / "source.unl"
    source.write_bytes(SOURCE_LAB.read_bytes())
    template = tmp_path / "template.unl"
    template.write_bytes(b"untouched template")
    monkeypatch.setattr(eve_lab, "LAB_TEMPLATES", {"test": template})
    out = tmp_path / "out"
    out.mkdir()
    os.link(source if linked_to == "source" else template, out / LAB_FILENAME)
    before = (source.read_bytes(), template.read_bytes())
    ctx = BuildContext.from_manifest(spring_manifest(), source_lab=source)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=out))
    assert not result.ok
    assert ("source lab is the destination" if linked_to == "source"
            else "vendored lab template") in result.summary
    assert (source.read_bytes(), template.read_bytes()) == before


def test_destination_hardlink_created_during_render_is_not_truncated(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "source.unl"
    source.write_bytes(SOURCE_LAB.read_bytes())
    before = source.read_bytes()
    out = tmp_path / "out"
    ctx = BuildContext.from_manifest(spring_manifest(), source_lab=source)
    original_write = eve_lab.write_lab

    def link_then_write(tree, path):
        os.link(source, out / LAB_FILENAME)
        original_write(tree, path)

    monkeypatch.setattr(eve_lab, "write_lab", link_then_write)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=out))
    assert result.ok, result.summary
    assert source.read_bytes() == before
    assert not os.path.samefile(source, out / LAB_FILENAME)


class _FastPathIO:
    def __init__(self, out_dir: Path, ctx: BuildContext,
                 mac: str = "020004000214") -> None:
        self.out_dir = out_dir
        self.ctx = ctx
        self.mac = mac
        self.calls: list[tuple[str, str]] = []

    def call(self, stage, provider, method, path, **kwargs):
        self.calls.append((method, path))
        if method != "GET":
            raise AssertionError(f"unexpected inventory write: {method} {path}")
        if path.endswith("/sites"):
            return [{"name": self.ctx.name, "id": "site-214"}]
        assert path.endswith("/inventory")
        return [{"model": "VJUNOS", "mac": self.mac,
                 "site_id": "site-214", "name": self.ctx.vex_hostname,
                 "connected": True, "managed": True}]


def _fast_path_seams(monkeypatch, observed="020004000214") -> None:
    monkeypatch.setattr(vca, "_ensure_managed", lambda *args: False)
    monkeypatch.setattr(vca, "_ensure_root_ssh",
                        lambda *args: {"root_ssh": "already-enabled"})
    monkeypatch.setattr(vca, "_discover_port", lambda ctx: 214)
    monkeypatch.setattr(eve_lab, "_ssh_env", lambda: ("fake-eve", "root", "key"))
    if isinstance(observed, Exception):
        def drive(*args, **kwargs):
            raise observed
    else:
        def drive(*args, **kwargs):
            return {"device_id": observed}
    monkeypatch.setattr(vca, "_drive_console", drive)


def _expected_fast_reads(ctx: BuildContext) -> list[tuple[str, str]]:
    return [
        ("GET", vca._org_path(ctx, "/sites")),
        ("GET", vca._org_path(ctx, "/inventory")),
    ]


def test_new_build_directory_uses_site_proof_zero_writes(
        tmp_path: Path, monkeypatch) -> None:
    first = tmp_path / "builds" / "build-one"
    second = tmp_path / "builds" / "build-two"
    ctx, first_io = _render_generation(first)
    generation = eve_lab.vex_node_evidence(ctx, first)
    vca._write_adoption_proof(
        ctx, first_io, generation, site_id="site-214", mac="020004000214")
    second_io = StageIO(dry_run=True, out_dir=second)
    assert eve_lab.run(ctx, second_io).ok
    _fast_path_seams(monkeypatch, AssertionError("console must not be read"))
    io = _FastPathIO(second, ctx)

    result = vca._execute(ctx, io)

    assert result["mode"] == "fast-path"
    assert result["writes"] == []
    assert io.calls == _expected_fast_reads(ctx)
    assert eve_lab.adoption_proof_path(ctx, first) == \
        eve_lab.adoption_proof_path(ctx, second)


def test_missing_proof_console_match_reproves_with_zero_writes(
        tmp_path: Path, monkeypatch) -> None:
    build = tmp_path / "builds" / "build-two"
    ctx, _ = _render_generation(build)
    _fast_path_seams(monkeypatch)
    io = _FastPathIO(build, ctx)

    result = vca._execute(ctx, io)

    assert result["writes"] == []
    assert io.calls == _expected_fast_reads(ctx)
    saved = json.loads(eve_lab.adoption_proof_path(ctx, build).read_text())
    assert saved["mist_device_id"] == "020004000214"


def test_missing_proof_unreadable_console_refuses_with_zero_writes(
        tmp_path: Path, monkeypatch) -> None:
    build = tmp_path / "builds" / "build-two"
    ctx, _ = _render_generation(build)
    _fast_path_seams(monkeypatch, OSError("fake console unavailable"))
    io = _FastPathIO(build, ctx)

    with pytest.raises(ValueError, match="console unreadable.*zero writes"):
        vca._execute(ctx, io)
    assert io.calls == _expected_fast_reads(ctx)


def test_missing_proof_different_console_id_names_expected_and_observed(
        tmp_path: Path, monkeypatch) -> None:
    build = tmp_path / "builds" / "build-two"
    ctx, _ = _render_generation(build)
    _fast_path_seams(monkeypatch, "020004999999")
    io = _FastPathIO(build, ctx)

    with pytest.raises(
            ValueError,
            match="expected 020004000214, observed 020004999999.*zero writes"):
        vca._execute(ctx, io)
    assert io.calls == _expected_fast_reads(ctx)


# ------------------------------------------------------------- fixtures
def spring_manifest() -> dict[str, Any]:
    """Spring-Taylor shaped manifest (the proven SPR1 build spec)."""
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


def make_ctx() -> BuildContext:
    return BuildContext.from_manifest(spring_manifest(), source_lab=SOURCE_LAB)


def set_eve_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Fake EVE env + a dummy key file; returns the key PATH."""
    key_path = tmp_path / "fake_ed25519"
    key_path.write_text(FAKE_KEY_TEXT + "\n", encoding="utf-8")
    for name, value in EVE_ENV.items():
        monkeypatch.setenv(name, str(key_path) if name == "EVE_SSH_KEY"
                           else value)
    return key_path


class FakeEve:
    """The ssh seam fake: records connects/execs/puts, scripts a world.

    The sha256sum answer hashes the local file the stage actually SFTP'd
    (a faithful readback) unless ``sha`` overrides it — the mismatch and
    garbage-output refusals ride that override.
    """

    def __init__(self, *, running: int = 0, exists: bool = True,
                 sha: str | None = None, reap_ok: bool = True,
                 remote_id: str | None = None,
                 local_lab: Path | None = None,
                 extra_processes: list[dict[str, Any]] | None = None,
                 transaction_result: dict[str, Any] | None = None,
                 fail: dict[str, tuple[int, str, str]] | None = None,
                 ctx: BuildContext | None = None) -> None:
        plan = (ctx or make_ctx()).identity_plan()
        self.processes = [
            {"pid": 900000 + i, "ppid": 1, "starttime": 100 + i,
             "cwd": f'/opt/unetlab/tmp/2/{plan["lab_uuid"]}',
             "argv": ["qemu_wrapper", "-t", plan["nodes"][i]["new_name"]],
             "name": "qemu_wrapper"}
            for i in range(running)
        ] + (extra_processes or [])
        self.exists = exists
        self.published = False
        self.reap_ok = reap_ok
        self.remote_id = remote_id or plan["lab_uuid"]
        self.sha = sha
        self.local_lab = local_lab
        self.fail = fail or {}
        self.transaction_result = transaction_result
        self.connects: list[tuple[str, str, str]] = []
        self.execs: list[tuple[str, int, str]] = []
        self.puts: list[tuple[str, str]] = []
        self.closed = 0

    def __call__(self, host: str, user: str, key_path: str, *,
                 timeout: float = 30.0) -> "_FakeSession":
        self.connects.append((host, user, key_path))
        return _FakeSession(self)


class _FakeSession:
    def __init__(self, eve: FakeEve) -> None:
        self._eve = eve

    def exec(self, command: str, *, timeout: float = 90.0
             ) -> tuple[int, str, str]:
        eve = self._eve
        for prefix, outcome in eve.fail.items():
            if command.startswith(prefix):
                status, out, err = outcome
                break
        else:
            status, out, err = self._answer(command)
        eve.execs.append((command, status, out))
        return status, out, err

    def _answer(self, command: str) -> tuple[int, str, str]:
        eve = self._eve
        if command == eve_lab._PROC_PROBE_COMMAND:
            checker = {"pid": 999999, "ppid": 1, "starttime": 1,
                       "cwd": "/", "argv": ["python3"], "name": "python3"}
            return 0, json.dumps({"checker_pid": checker["pid"],
                                  "rows": [checker, *eve.processes]}), ""
        args = shlex.split(command)
        if len(args) > 2 and args[0:2] == ["python3", "-c"] and args[2] == eve_lab._REAP_SCRIPT:
            selected = json.loads(args[5])
            pids = [row["pid"] for row in selected]
            if eve.reap_ok:
                eve.processes = [row for row in eve.processes if row["pid"] not in pids]
            return 0, json.dumps({"pids": pids, "count": len(pids),
                                  "remaining": 0 if eve.reap_ok else len(pids)}), ""
        if command.startswith("python3 -c "):
            args = shlex.split(command)
            digest = hashlib.sha256(Path(eve.puts[-1][0]).read_bytes()).hexdigest()
            result = eve.transaction_result
            if result is None:
                if eve.sha is not None and eve.sha != digest:
                    result = {"ok": False, "rolled_back": True,
                              "error": f"sha256 readback MISMATCH for {args[-6]}: {digest} {eve.sha}"}
                else:
                    result = {"ok": True, "sha256": digest,
                              "backup": ({"performed": True, "path": args[-3]}
                                         if eve.exists else {"performed": False})}
            eve.published = result["ok"] or result.get("recovery_needed", False)
            return 0, json.dumps(result), ""
        if command.startswith("rm -f -- "):
            eve.published = False
            return 0, "", ""
        if command.startswith("test -f"):
            return (0, "", "") if eve.exists or eve.published else (1, "", "")
        if command.startswith("cat "):
            return 0, f'<lab id="{eve.remote_id}" name="x"/>', ""
        if command.startswith("sha256sum"):
            if eve.sha is not None:
                digest = eve.sha
            else:
                local = (Path(eve.puts[-1][0]) if eve.puts
                         else eve.local_lab)
                assert local is not None
                digest = hashlib.sha256(
                    local.read_bytes()).hexdigest()
            return 0, f"{digest}  {REMOTE}\n", ""
        return 0, "", ""

    def sftp_put(self, local_path: Path, remote_tmp: str) -> None:
        self._eve.puts.append((str(local_path), remote_tmp))

    def close(self) -> None:
        self._eve.closed += 1


def no_stamp(text: str) -> str:
    """Normalize the UTC stamp so sequences are exactly assertable."""
    return STAMP_RE.sub("<STAMP>", text)


def execute_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads(
        (tmp_path / "out" / "eve-lab-execute.json").read_text(
            encoding="utf-8"))


def local_sha(out_dir: Path) -> str:
    return hashlib.sha256((out_dir / LAB_FILENAME).read_bytes()).hexdigest()


def test_upload_temporary_names_are_unique_with_same_timestamp(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 16, tzinfo=timezone.utc)

    monkeypatch.setattr(eve_lab, "datetime", FixedDatetime)
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    for _ in range(2):
        result = eve_lab.run(make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))
        assert result.ok, result.summary
        assert result.artifacts == [
            LAB_FILENAME, "identity-map.json", "eve-lab-execute.json",
        ]
    identity = json.loads(
        (tmp_path / "out" / "identity-map.json").read_text(encoding="utf-8"))
    assert identity["site"] == make_ctx().name
    assert identity["lab_uuid"] == make_ctx().identity_plan()["lab_uuid"]
    assert {change["new_name"] for change in identity["changes"]
            if "node_id" in change} == {
        entry["new_name"] for entry in make_ctx().identity_plan()["nodes"]
    }
    assert fake.puts[0][1] != fake.puts[1][1]
    assert all(".tmp-20261216T000000Z-" in path for _, path in fake.puts)


def test_locked_publish_serializes_and_refuses_competing_lab(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    monkeypatch.setattr(eve_lab, "LABS_DIR", str(tmp_path))
    destination = tmp_path / "West.unl"
    first = tmp_path / "first.tmp"
    second = tmp_path / "second.tmp"
    first.write_text('<lab id="first"/>')
    second.write_text('<lab id="second"/>')
    monkeypatch.setattr(eve_lab, "_PUBLISH_SCRIPT", eve_lab._PUBLISH_SCRIPT.replace(
        'shutil.chown(destination, user="www-data", group="www-data")', "pass"))
    commands = [
        shlex.split(eve_lab._publish_command(
            str(path), str(destination), lab_id,
            hashlib.sha256(path.read_bytes()).hexdigest(), str(path) + ".bak", "WEST", "West"))
        for path, lab_id in ((first, "first"), (second, "second"))
    ]
    with (tmp_path / ".site-builder-upload.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        processes = [subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      text=True) for cmd in commands]
        try:
            for proc in processes:
                with pytest.raises(subprocess.TimeoutExpired):
                    proc.wait(timeout=0.2)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            results = [proc.communicate(timeout=10) for proc in processes]
    assert all(proc.returncode == 0 for proc in processes)
    outcomes = [json.loads(result[0]) for result in results]
    winner = next(i for i, result in enumerate(outcomes) if result["ok"])
    loser = 1 - winner
    assert "site-name collision" in outcomes[loser]["error"]
    assert not outcomes[loser]["recovery_needed"]
    assert destination.read_text() == ('<lab id="first"/>' if winner == 0
                                       else '<lab id="second"/>')
    assert not first.exists() and not second.exists()


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("process_kind", ["unrelated", "owned", "prefix", "foreign_root"])
def test_locked_publish_rechecks_processes_after_upload(tmp_path, monkeypatch, existing, process_kind):
    import shutil
    import sys
    import time

    set_eve_env(monkeypatch, tmp_path)
    labs = tmp_path / "labs"
    labs.mkdir()
    runtime_base = tmp_path / "runtime"
    plan = make_ctx().identity_plan()
    runtime = runtime_base / (plan["lab_uuid"] if process_kind != "foreign_root" else "foreign")
    runtime.mkdir(parents=True)
    monkeypatch.setattr(eve_lab, "LABS_DIR", str(labs))
    script = eve_lab._PUBLISH_SCRIPT.replace("/opt/unetlab/tmp/2", str(runtime_base))
    script = script.replace('shutil.chown(destination, user="www-data", group="www-data")', "pass")
    monkeypatch.setattr(eve_lab, "_PUBLISH_SCRIPT", script)
    destination = labs / LAB_FILENAME
    original = f'<lab id="{make_ctx().identity_plan()["lab_uuid"]}" name="old"/>'
    if existing:
        destination.write_text(original)
    marker = tmp_path / "helper-ready"
    helper = None

    class LocalSession(_FakeSession):
        def _answer(self, command):
            if command.startswith("python3 -c "):
                result = subprocess.run(shlex.split(command), text=True, capture_output=True)
                return result.returncode, result.stdout, result.stderr
            return super()._answer(command)

        def sftp_put(self, local_path, remote_tmp):
            nonlocal helper
            super().sftp_put(local_path, remote_tmp)
            shutil.copyfile(local_path, remote_tmp)
            node_name = plan["nodes"][0]["new_name"]
            helper = subprocess.Popen(
                ["unrelated" if process_kind == "unrelated" else "qemu_wrapper", "-c",
                 f"open({str(marker)!r}, 'w').close(); import time; time.sleep(60)",
                 "-t", node_name + "-foreign" if process_kind == "prefix" else node_name],
                executable=sys.executable, cwd=runtime)
            deadline = time.monotonic() + 5
            while not marker.exists() and helper.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            assert marker.exists()

    fake = FakeEve(exists=existing)
    monkeypatch.setattr(eve_lab, "ssh_connect", lambda *args: LocalSession(fake))
    try:
        result = eve_lab.run(make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))
        assert fake.execs[0][0] == eve_lab._PROC_PROBE_COMMAND
        rows, checker = eve_lab._parse_process_probe(fake.execs[0][2])
        assert not eve_lab._select_site_processes(
            rows, plan["lab_uuid"], {node["new_name"] for node in plan["nodes"]}, checker)
        assert len(fake.puts) == 1
        assert not Path(fake.puts[0][1]).exists()
        if process_kind == "owned":
            assert not result.ok
            assert "running lab" in result.summary and "refusing to replace" in result.summary
            if existing:
                assert destination.read_text() == original
            else:
                assert not destination.exists()
            assert not list(labs.glob("*.bak-*"))
        else:
            assert result.ok, result.summary
            assert destination.read_text() != original
    finally:
        if helper is not None:
            helper.terminate()
            helper.wait(timeout=5)


@pytest.mark.parametrize("probe,error", [
    ('raise OSError("probe unreadable")', "probe unreadable"),
    ('print("{}")', "invalid process probe"),
])
def test_locked_publish_probe_failure_leaves_files_untouched(tmp_path, monkeypatch, probe, error):
    monkeypatch.setattr(eve_lab, "LABS_DIR", str(tmp_path))
    script = eve_lab._PUBLISH_SCRIPT.replace(
        f"exec({eve_lab._PROC_PROBE_SCRIPT!r})", probe)
    monkeypatch.setattr(eve_lab, "_PUBLISH_SCRIPT", script)
    destination, upload, backup = (tmp_path / name for name in ("lab", "upload", "backup"))
    destination.write_text('<lab id="owned"/>')
    upload.write_text('<lab id="owned" name="new"/>')
    command = eve_lab._publish_command(
        str(upload), str(destination), "owned", hashlib.sha256(upload.read_bytes()).hexdigest(),
        str(backup), "SPR1", "Spring-Taylor")
    result = subprocess.run(shlex.split(command), text=True, capture_output=True, check=True)
    response = json.loads(result.stdout)
    assert not response["ok"] and error in response["error"]
    assert not response["recovery_needed"]
    assert destination.read_text() == '<lab id="owned"/>'
    assert not upload.exists() and not backup.exists()


def test_locked_publish_rejects_invalid_expected_id_and_cleans_temp(tmp_path, monkeypatch):
    monkeypatch.setattr(eve_lab, "LABS_DIR", str(tmp_path))
    destination, upload, backup = (tmp_path / name for name in ("lab", "upload", "backup"))
    upload.write_text('<lab id="../foreign"/>')
    command = eve_lab._publish_command(
        str(upload), str(destination), "../foreign",
        hashlib.sha256(upload.read_bytes()).hexdigest(), str(backup))
    result = subprocess.run(shlex.split(command), text=True, capture_output=True, check=True)
    response = json.loads(result.stdout)
    assert not response["ok"] and "valid expected UUID" in response["error"]
    assert not upload.exists() and not destination.exists() and not backup.exists()


def test_locked_publish_reports_temp_cleanup_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(eve_lab, "LABS_DIR", str(tmp_path))
    script = eve_lab._PUBLISH_SCRIPT.replace(
        f"exec({eve_lab._PROC_PROBE_SCRIPT!r})", 'print("{}")')
    script = script.replace(
        "os.unlink(temp_path)", 'raise OSError("forced temp unlink failure")')
    monkeypatch.setattr(eve_lab, "_PUBLISH_SCRIPT", script)
    destination, upload, backup = (tmp_path / name for name in ("lab", "upload", "backup"))
    destination.write_text('<lab id="owned"/>')
    upload.write_text('<lab id="owned" name="new"/>')
    command = eve_lab._publish_command(
        str(upload), str(destination), "owned", hashlib.sha256(upload.read_bytes()).hexdigest(),
        str(backup), "SPR1", "Spring-Taylor")
    result = subprocess.run(shlex.split(command), text=True, capture_output=True, check=True)
    response = json.loads(result.stdout)
    assert not response["ok"] and response["recovery_needed"]
    assert "invalid process probe" in response["error"]
    assert "temp cleanup failed: forced temp unlink failure" in response["error"]
    assert upload.exists() and not backup.exists()
    assert destination.read_text() == '<lab id="owned"/>'


def test_unreadable_process_cwd_is_skipped_during_publish(tmp_path, monkeypatch):
    proc = tmp_path / "proc"
    proc.mkdir()
    for pid, argv in (
        (999, ["python3"]),
        (101, ["qemu_wrapper", "-t", "SPR1-ecv01"]),
        (102, ["qemu_wrapper", "-t", "SPR1-ecv01"]),
    ):
        row = proc / str(pid)
        row.mkdir()
        (row / "stat").write_text(f"{pid} (process) S 1 " + "0 " * 17 + "42")
        (row / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in argv) + b"\0")
        (row / "comm").write_text(argv[0])
        (row / "cwd").symlink_to("/tmp")
    unreadable = str(proc / "101" / "cwd")
    probe = eve_lab._PROC_PROBE_SCRIPT.replace(
        "rows = []", f"""\
def readlink(path):
    if path == {unreadable!r}:
        raise PermissionError("forced cwd denial")
    return os.readlink(path)
rows = []""")
    probe = probe.replace('os.listdir("/proc")', f"os.listdir({str(proc)!r})")
    probe = probe.replace('path = "/proc/" + entry', f"path = {str(proc)!r} + '/' + entry")
    probe = probe.replace('os.readlink(path + "/cwd")', 'readlink(path + "/cwd")')
    probe = probe.replace("os.getpid()", "999")
    result = subprocess.run(["python3", "-c", probe], text=True, capture_output=True, check=True)
    rows, checker = eve_lab._parse_process_probe(result.stdout)
    assert {row["pid"] for row in rows} == {999, 102}
    assert not eve_lab._select_site_processes(rows, "owned", {"SPR1-ecv01"}, checker)

    monkeypatch.setattr(eve_lab, "LABS_DIR", str(tmp_path))
    script = eve_lab._PUBLISH_SCRIPT.replace(
        f"exec({eve_lab._PROC_PROBE_SCRIPT!r})", f"exec({probe!r})")
    script = script.replace('shutil.chown(destination, user="www-data", group="www-data")', "pass")
    monkeypatch.setattr(eve_lab, "_PUBLISH_SCRIPT", script)
    destination, upload, backup = (tmp_path / name for name in ("lab", "upload", "backup"))
    upload.write_text('<lab id="owned"/>')
    command = eve_lab._publish_command(
        str(upload), str(destination), "owned", hashlib.sha256(upload.read_bytes()).hexdigest(),
        str(backup), "SPR1", "Spring-Taylor")
    result = subprocess.run(shlex.split(command), text=True, capture_output=True, check=True)
    assert json.loads(result.stdout)["ok"]
    assert destination.read_text() == '<lab id="owned"/>'
    assert not upload.exists() and not backup.exists()


@pytest.mark.parametrize("existing", [False, True])
def test_rollback_holds_lock_until_original_state_restored(tmp_path, monkeypatch, existing):
    import fcntl
    import time

    monkeypatch.setattr(eve_lab, "LABS_DIR", str(tmp_path))
    destination, upload = tmp_path / "West.unl", tmp_path / "upload.tmp"
    backup, marker, release = tmp_path / "backup", tmp_path / "entered", tmp_path / "release"
    original = '<lab id="owned" name="old"/>'
    if existing:
        destination.write_text(original)
    upload.write_text('<lab id="owned" name="new"/>')
    script = eve_lab._PUBLISH_SCRIPT.replace(
        'shutil.chown(destination, user="www-data", group="www-data")',
        'raise OSError("forced chown failure")')
    hook = (f"open({str(marker)!r}, 'w').close()\n"
            f"                while not os.path.exists({str(release)!r}):\n"
            "                    __import__('time').sleep(0.01)\n"
            "                ")
    script = script.replace("if (installed_identity is None", hook + "if (installed_identity is None")
    monkeypatch.setattr(eve_lab, "_PUBLISH_SCRIPT", script)
    cmd = shlex.split(eve_lab._publish_command(
        str(upload), str(destination), "owned",
        hashlib.sha256(upload.read_bytes()).hexdigest(), str(backup), "WEST", "West"))
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 5
        while not marker.exists() and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert marker.exists()
        with (tmp_path / ".site-builder-upload.lock").open("a") as lock:
            with pytest.raises(BlockingIOError):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            release.touch()
            out, err = proc.communicate(timeout=5)
            assert proc.returncode == 0, err
            result = json.loads(out)
            assert not result["ok"] and result["rolled_back"]
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if existing:
            assert destination.read_text() == original
            assert backup.read_text() == original
        else:
            assert not destination.exists()
    finally:
        release.touch()
        if proc.poll() is None:
            proc.terminate()
            proc.communicate(timeout=5)


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("replacement_id", ["newer", "owned"])
def test_rollback_refuses_replaced_destination(tmp_path, monkeypatch, existing, replacement_id):
    monkeypatch.setattr(eve_lab, "LABS_DIR", str(tmp_path))
    destination, upload = tmp_path / "West.unl", tmp_path / "upload.tmp"
    replacement, backup = tmp_path / "replacement", tmp_path / "backup"
    if existing:
        destination.write_text('<lab id="owned" name="old"/>')
    upload.write_text('<lab id="owned" name="new"/>')
    replacement_bytes = f'<lab id="{replacement_id}" name="newer"/>'
    replacement.write_text(replacement_bytes)
    injection = (f"os.replace({str(replacement)!r}, destination)\n"
                 '        raise OSError("forced failure")')
    monkeypatch.setattr(eve_lab, "_PUBLISH_SCRIPT", eve_lab._PUBLISH_SCRIPT.replace(
        'shutil.chown(destination, user="www-data", group="www-data")', injection))
    command = eve_lab._publish_command(str(upload), str(destination), "owned",
                                      hashlib.sha256(upload.read_bytes()).hexdigest(), str(backup),
                                      "WEST", "West")
    result = subprocess.run(shlex.split(command), text=True, capture_output=True, check=True)
    response = json.loads(result.stdout)
    assert response["recovery_needed"] and not response["ok"]
    assert "expected UUID owned" in response["error"]
    assert destination.read_text() == replacement_bytes
    if existing:
        assert backup.read_text() == '<lab id="owned" name="old"/>'


@pytest.mark.parametrize("same_uuid", [False, True])
def test_actual_replaced_publish_writes_exact_recovery_record(tmp_path, monkeypatch, same_uuid):
    import shutil

    set_eve_env(monkeypatch, tmp_path)
    labs = tmp_path / "labs"
    labs.mkdir()
    monkeypatch.setattr(eve_lab, "LABS_DIR", str(labs))
    expected = make_ctx().identity_plan()["lab_uuid"]
    replacement = labs / "replacement"
    replacement.write_text(f'<lab id="{expected if same_uuid else "foreign"}" name="newer"/>')
    replacement_bytes = replacement.read_bytes()
    injection = (f"os.replace({str(replacement)!r}, destination)\n"
                 '        raise OSError("forced failure")')
    monkeypatch.setattr(eve_lab, "_PUBLISH_SCRIPT", eve_lab._PUBLISH_SCRIPT.replace(
        'shutil.chown(destination, user="www-data", group="www-data")', injection))

    class LocalSession(_FakeSession):
        def _answer(self, command):
            if command.startswith("python3 -c "):
                result = subprocess.run(shlex.split(command), text=True, capture_output=True)
                return result.returncode, result.stdout, result.stderr
            return super()._answer(command)

        def sftp_put(self, local_path, remote_tmp):
            super().sftp_put(local_path, remote_tmp)
            shutil.copyfile(local_path, remote_tmp)

    fake = FakeEve(exists=False)
    monkeypatch.setattr(eve_lab, "ssh_connect", lambda *args: LocalSession(fake))
    result = eve_lab.run(make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert not result.ok
    recovery = execute_detail(tmp_path)
    assert recovery["publish_recovery"] and not recovery["sha256_verified"]
    assert recovery["lab_uuid"] == expected
    assert json.loads((tmp_path / "out" / "identity-map.json").read_text())["lab_uuid"] == expected
    assert (labs / LAB_FILENAME).read_bytes() == replacement_bytes


def test_publish_refusal_is_reported_in_ledger(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(fail={"python3 -c ": (1, "", "site-name collision")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)
    assert not result.ok
    assert "site-name collision" in result.summary
    assert len(fake.puts) == 1
    assert io.calls[-1]["ok"] is False
    assert not any(cmd.startswith(("chown ", "chmod ", "sha256sum "))
                   for cmd, _, _ in fake.execs)


@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_sftp_failure_cleans_exact_partial_temp_file(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cleanup_fails: bool) -> None:
    set_eve_env(monkeypatch, tmp_path)
    labs = tmp_path / "labs with spaces"
    labs.mkdir()
    monkeypatch.setattr(eve_lab, "LABS_DIR", str(labs))
    fake = FakeEve(exists=False)

    class PartialSession(_FakeSession):
        def sftp_put(self, local_path, remote_tmp):
            super().sftp_put(local_path, remote_tmp)
            Path(remote_tmp).write_text("partial")
            raise OSError("upload interrupted")

        def _answer(self, command):
            if command.startswith("rm -f -- "):
                if cleanup_fails:
                    return 1, "", "permission denied"
                args = shlex.split(command)
                assert args[:3] == ["rm", "-f", "--"]
                Path(args[3]).unlink()
                return 0, "", ""
            return super()._answer(command)

    monkeypatch.setattr(eve_lab, "ssh_connect", lambda *args: PartialSession(fake))
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)
    temp = fake.puts[0][1]
    assert not result.ok
    assert "sftp upload failed: upload interrupted" in result.summary
    assert ("temp cleanup failed" in result.summary) == cleanup_fails
    if cleanup_fails:
        assert "permission denied" in result.summary
    assert Path(temp).exists() == cleanup_fails
    assert fake.execs[-1][0] == f"rm -f -- {shlex.quote(temp)}"
    assert io.calls[-2]["ok"] is False
    assert io.calls[-1]["ok"] is not cleanup_fails


# ------------------------------------------------------------ happy path
def test_execute_happy_path_exact_sequence(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC1: env check -> running-check -> backup -> upload(tmp+mv) ->
    chown/chmod -> sha256 readback; EXACT sequence; backup path +
    verified sha256 in the detail; no secret VALUE anywhere."""
    key_path = set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(running=0, exists=True)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok, result.summary
    # one connection, exactly the env-carried triple, closed afterwards
    assert fake.connects == [(EVE_ENV["EVE_HOST"], "root", str(key_path))]
    assert fake.closed == 1

    # ---- EXACT server-command sequence (stamps normalized) -------------
    exec_cmds = [no_stamp(cmd) for cmd, _status, _out in fake.execs]
    detail = execute_detail(tmp_path)
    publish = no_stamp(eve_lab._publish_command(
        fake.puts[0][1], REMOTE, make_ctx().identity_plan()["lab_uuid"],
        local_sha(tmp_path / "out"), detail["backup"]["path"],
        make_ctx().code, make_ctx().name))
    assert exec_cmds == [
        eve_lab._PROC_PROBE_COMMAND,
        f"test -f {REMOTE}",
        f"cat {REMOTE}",
        publish,
    ]
    # one SFTP interaction: the local artifact to a tmp remote name
    assert len(fake.puts) == 1
    put_local, tmp_name = fake.puts[0]
    assert put_local == str(tmp_path / "out" / LAB_FILENAME)
    assert re.fullmatch(re.escape(REMOTE) + r"\.tmp-\d{8}T\d{6}Z-[0-9a-f]{32}",
                        tmp_name)

    # ---- ledger: same record shape as the HTTP stages ------------------
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 6))
    assert [call["method"] for call in calls] == [
        "SSH-EXEC", "SSH-EXEC", "SSH-EXEC", "SFTP-PUT", "SSH-EXEC",
    ]
    assert [call["status"] for call in calls] == [
        "exit 0", "exit 0", "exit 0", "uploaded", "exit 0",
    ]
    assert all(call["ok"] is True for call in calls)
    assert all(call["stage"] == "eve_lab" for call in calls)
    assert all(call["provider"] == "eve" for call in calls)

    # ---- execute-only artifact -----------------------------------------
    assert detail["code"] == "SPR1"
    assert detail["dest"] == REMOTE
    assert detail["bytes"] == (tmp_path / "out" / LAB_FILENAME).stat().st_size
    assert detail["sha256"] == local_sha(tmp_path / "out")
    assert detail["sha256_verified"] is True
    assert re.fullmatch(re.escape(REMOTE) + r"\.bak-\d{8}T\d{6}Z",
                        detail["backup"]["path"])
    assert detail["backup"]["performed"] is True
    assert detail["running_check"] == {"live_process_lines": 0}
    assert detail["upload"]["via"] == "sftp tmp + locked atomic replace"
    assert detail["owner"] == "www-data:www-data"
    assert detail["mode"] == "644"

    # ---- summary --------------------------------------------------------
    assert result.summary.startswith("transformed ")
    assert "; uploaded " in result.summary
    assert f"uploaded {detail['bytes']} B to {REMOTE}" in result.summary
    assert "sha256 verified" in result.summary
    assert no_stamp(result.summary).endswith(
        f"backup {REMOTE}.bak-<STAMP>)")
    assert result.artifacts[-1] == "eve-lab-execute.json"

    # ---- AC8: no secret VALUE reaches any record or artifact -----------
    for text in (json.dumps(io.calls), result.summary, json.dumps(detail)):
        assert EVE_ENV["EVE_HOST"] not in text
        assert FAKE_KEY_TEXT not in text
    for path in (tmp_path / "out").glob("*.json"):
        assert EVE_ENV["EVE_HOST"] not in path.read_text(encoding="utf-8")
        assert FAKE_KEY_TEXT not in path.read_text(encoding="utf-8")


# ------------------------------------------------- running-lab = skip
def test_execute_running_lab_skips_upload_zero_writes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC2 (amended 2026-12-07 per Greg: skip, never refuse): the
    running-check reports live -> stage ok True, the upload is SKIPPED
    (a running lab is never overwritten), zero writes, the summary says
    skipped, the execute artifact records the skip — and the chain
    proceeds against the live lab."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(running=3, local_lab=tmp_path / "out" / LAB_FILENAME)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is True, result.summary
    assert "upload SKIPPED" in result.summary
    assert "RUNNING" in result.summary
    assert "3 live process line" in result.summary
    assert "never overwritten" in result.summary
    # All probes, including ownership verification, are read-only.
    assert [no_stamp(cmd) for cmd, _s, _o in fake.execs] == [
        eve_lab._PROC_PROBE_COMMAND,
        f"test -f {REMOTE}",
        f"cat {REMOTE}",
        f"sha256sum {REMOTE}",
    ]
    assert fake.puts == []
    assert fake.closed == 1
    assert len(io.calls) == 4 and all(c["ok"] is True for c in io.calls)
    # the skip is recorded in the execute artifact
    detail = execute_detail(tmp_path)
    assert detail["skipped"] == "running"
    assert detail["running_check"] == {"live_process_lines": 3}
    assert detail["sha256"] == local_sha(tmp_path / "out")
    assert detail["sha256_verified"] is True
    assert "upload skipped, a running lab is never overwritten" \
        in detail["reason"]
    # dry-run-style artifacts stay on disk
    assert (tmp_path / "out" / LAB_FILENAME).exists()
    assert (tmp_path / "out" / "identity-map.json").exists()


def test_execute_running_lab_with_stale_generation_refuses_without_writes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(running=3, sha="ab" * 32)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(
        make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))

    assert not result.ok
    assert "running lab" in result.summary
    assert "differs from this generation" in result.summary
    assert "stop and remove it before rebuilding" in result.summary
    assert fake.puts == []
    assert fake.closed == 1
    assert [command for command, _, _ in fake.execs] == [
        eve_lab._PROC_PROBE_COMMAND,
        f"test -f {REMOTE}",
        f"cat {REMOTE}",
        f"sha256sum {REMOTE}",
    ]
    assert not any(command.startswith(("kill ", "cp ", "chown ", "chmod ",
                                       "python3 -c "))
                   for command, _, _ in fake.execs)


def test_execute_unreadable_running_check_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Loud-refusal: an unreadable running-check is NEVER read as 'not
    running' — that would write into a live lab."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(fail={eve_lab._PROC_PROBE_COMMAND: (0, "garbage\n", "")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "unrecognized running-check output" in result.summary
    assert fake.puts == []
    assert len(fake.execs) == 1


# --------------------------------------------------------------- backup
def test_execute_absent_file_no_backup_skip_reason(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC3 (absent half): no existing lab -> no cp attempt, skip reason
    recorded in the detail, summary says no backup."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(exists=False)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok, result.summary
    assert not any(cmd.startswith("cp ")
                   for cmd, _s, _o in fake.execs)
    detail = execute_detail(tmp_path)
    assert detail["backup"] == {
        "performed": False,
        "skip_reason": f"no existing lab at {REMOTE} — first upload, "
                       "no backup taken",
    }
    assert "no prior lab file (no backup)" in result.summary
    # the upload itself still ran, sequence intact
    assert any(cmd.startswith("python3 -c ")
               for cmd, _s, _o in fake.execs)
    assert fake.closed == 1


# ------------------------------------------------------------- readback
def test_execute_readback_mismatch_fails(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A first upload with a bad checksum is removed only after UUID readback."""
    set_eve_env(monkeypatch, tmp_path)
    wrong = "ab" * 32
    fake = FakeEve(exists=False, sha=wrong)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "sha256 readback MISMATCH" in result.summary
    assert REMOTE in result.summary
    assert wrong in result.summary
    assert local_sha(tmp_path / "out") in result.summary
    assert "installed lab was rolled back" in result.summary
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()
    assert not (tmp_path / "out" / "identity-map.json").exists()
    assert sum(command.startswith("python3 -c ") for command, _, _ in fake.execs) == 1
    assert io.calls[-1]["ok"] is False


def test_execute_first_upload_chown_failure_rolls_back_after_uuid_check(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(exists=False, transaction_result={
        "ok": False, "rolled_back": True, "error": "permission denied"})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")

    result = eve_lab.run(make_ctx(), io)

    assert not result.ok
    assert "permission denied" in result.summary
    assert "installed lab was rolled back" in result.summary
    assert result.artifacts == [LAB_FILENAME]
    assert fake.published is False
    assert sum(command.startswith("python3 -c ") for command, _, _ in fake.execs) == 1
    assert not (tmp_path / "out" / "identity-map.json").exists()
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()


@pytest.mark.parametrize("restore_fails", [False, True])
def test_execute_existing_lab_postpublish_failure_restores_backup(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        restore_fails: bool) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(transaction_result={
        "ok": False, "rolled_back": not restore_fails,
        "recovery_needed": restore_fails,
        "error": "permission denied" + ("; rollback failed: restore failed" if restore_fails else "")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(
        make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))

    commands = [command for command, _, _ in fake.execs]
    assert sum(command.startswith("python3 -c ") for command in commands) == 1
    assert not any(command.startswith("rm -f") for command in commands)
    assert not result.ok
    if restore_fails:
        assert "recovery record written for lab UUID " + \
            make_ctx().identity_plan()["lab_uuid"] in result.summary
        assert execute_detail(tmp_path)["sha256_verified"] is False
    else:
        assert "installed lab was rolled back" in result.summary
        assert result.artifacts == [LAB_FILENAME]
        assert not (tmp_path / "out" / "eve-lab-execute.json").exists()


def test_execute_first_upload_uuid_mismatch_refuses_rollback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(exists=False, transaction_result={
        "ok": False, "recovery_needed": True,
        "error": "rollback failed: destination UUID or identity changed"})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(
        make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))

    assert not result.ok
    assert "destination UUID or identity changed" in result.summary
    assert "recovery record written for lab UUID " + \
        make_ctx().identity_plan()["lab_uuid"] in result.summary
    commands = [command for command, _, _ in fake.execs]
    assert not any(command.startswith("rm -f") for command in commands)
    assert fake.published is True
    recovery = execute_detail(tmp_path)
    assert recovery["lab_uuid"] == make_ctx().identity_plan()["lab_uuid"]
    assert recovery["sha256_verified"] is False


def test_execute_failed_first_upload_rollback_writes_exact_uuid_recovery(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(exists=False, transaction_result={
        "ok": False, "recovery_needed": True,
        "error": "permission denied; rollback failed: read-only"})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(
        make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))

    local_id = make_ctx().identity_plan()["lab_uuid"]
    assert not result.ok
    assert "recovery record written for lab UUID " + local_id in result.summary
    assert result.artifacts == [
        LAB_FILENAME, "identity-map.json", "eve-lab-execute.json"]
    identity = json.loads(
        (tmp_path / "out" / "identity-map.json").read_text())
    execute = execute_detail(tmp_path)
    assert identity["lab_uuid"] == local_id
    assert identity["changes"]
    assert execute == {
        "publish_recovery": True,
        "dest": REMOTE,
        "lab_uuid": local_id,
        "error": execute["error"],
        "sha256_verified": False,
    }
    assert "rollback failed" in execute["error"]
    assert fake.published is True


def test_execute_readback_unreadable_output_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Loud-refusal: garbage sha256sum output never counts as verified."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(fail={"python3 -c ": (0, "garbage\n", "")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("PublishRecoveryError:")
    assert "outcome unknown" in result.summary
    assert execute_detail(tmp_path)["sha256_verified"] is False


# ---------------------------------------------------------- env failures
def test_execute_missing_env_all_vars_before_any_connection(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC5: no EVE_* env -> legible ConfigMissingError naming the vars,
    BEFORE any connection attempt (the installed fake is never called)."""
    for name in eve_lab.EVE_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ConfigMissingError:")
    assert "config-missing" in result.summary
    for name in eve_lab.EVE_ENV_VARS:
        assert name in result.summary
    assert fake.connects == []      # zero connection attempts
    assert fake.execs == [] and fake.puts == []
    assert io.calls == []


def test_execute_missing_single_env_var_names_only_it(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC5 (single-var half): only EVE_SSH_KEY missing -> the error names
    just that var."""
    key_path = set_eve_env(monkeypatch, tmp_path)
    monkeypatch.delenv("EVE_SSH_KEY")
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ConfigMissingError:")
    assert "EVE_SSH_KEY" in result.summary
    assert "EVE_HOST" not in result.summary
    assert fake.connects == []
    assert key_path.exists()   # untouched — nothing happened at all


def test_execute_missing_key_file_refuses_before_connection(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A key PATH that does not exist refuses legibly — the key VALUE is
    never read and no connection is attempted."""
    monkeypatch.setenv("EVE_HOST", EVE_ENV["EVE_HOST"])
    monkeypatch.setenv("EVE_SSH_USER", "root")
    monkeypatch.setenv("EVE_SSH_KEY", str(tmp_path / "not-there"))
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "EVE_SSH_KEY points at" in result.summary
    assert str(tmp_path / "not-there") in result.summary
    assert fake.connects == []


# ------------------------------------------------- failure at call N
def test_execute_failure_at_call_n_records_prior_interactions(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC6 (stage level): the backup cp fails -> ok False, prior server
    interactions recorded (running-check + test -f landed), the failed
    call marked, no upload attempted, no execute artifact."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(transaction_result={
        "ok": False, "error": "Read-only file system"})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "Read-only file system" in result.summary
    assert len(fake.puts) == 1
    assert fake.closed == 1
    calls = io.calls
    assert [call["ok"] for call in calls] == [True, True, True, True, False]
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()
    assert (tmp_path / "out" / LAB_FILENAME).exists()   # dry-run artifacts


# ------------------------------------------------- build-level (run_build)
def test_execute_build_happy_path_report(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Build level: run_build execute with the seam faked -> report ok,
    the 8 landed eve ssh calls + chunk-11's read-only verify GETs, no
    skipped stages, no EVE secret VALUE anywhere."""
    set_eve_env(monkeypatch, tmp_path)
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)

    # chunk 11: verify now dispatches its read-only GETs — script the
    # post-build world (the transport seam is faked at pipeline.http).
    ctx = BuildContext.from_manifest(spring_manifest())
    site = ctx.manifest.get("site") or {}
    site_match: dict[str, Any] = {
        "id": "site-spr1", "name": ctx.name,
        "address": site.get("address") or "",
        "country_code": site.get("country_code") or "",
        "timezone": site.get("timezone") or "",
        "latlng": {"lat": site.get("lat"), "lng": site.get("lng")},
        "notes": ctx.site_notes,
    }
    payloads = {app: orch_deploy.build_deployment(ctx, app)
                for app in ctx.appliances}
    for payload in payloads.values():
        assert payload is not None
        for modeif in payload["modeIfs"]:
            for row in modeif["applianceIPs"]:
                if row.get("wanSide") is True and str(row.get("vlan")) == "92":
                    row.update(dhcp=True, intf_mode="dhcpv4")

    def ok(payload: Any) -> Any:
        return ("return", 200, json.dumps(payload).encode("utf-8"))

    outcomes: list[Any] = [
        ok([{"nePk": ctx.ne_pk(app), "uuid": f"uuid-{app}",
             "applianceInfo": {"hostname": ctx.hostnames[app]}}
            for app in ctx.appliances]),                       # approved
        ok([{"nePk": ctx.ne_pk(app), "hostName": ctx.hostnames[app]}
            for app in ctx.appliances]),            # GET /appliance tree join
        ok([{"id": "6.Network", "name": "Network", "parentId": "0.Network"},
            {"id": "16.Network", "name": ctx.title,
             "parentId": "6.Network"}]),                       # group tree
        ok({pk: {"regionId": 1, "regionName": "NorthAmerica"}
            for pk in ctx.ne_pks}),                            # regions
        ok({ctx.code: {"clusterName": ctx.code, "inSync": True,
                       "members": list(ctx.ne_pks)}}),         # cluster
        # [Greg 2026-12-11] NO vrrp readback outcomes: verify dropped
        # the VRRP check with the preconfig-only lane
        ok({oid: list(ctx.ne_pks)
            for oid in orch_extras.OVERLAY_IDS}),              # overlays
        ok({"nePks": ["3.NE"] + ctx.ne_pks, "ids": [],
            "disabled": ["3.NE"], "ips_lookaside": list(ctx.ne_pks),
            "ips_inline": []}),                                # ids
        ok([{"nePk": ctx.ne_pk(app),
             "licenseRequest": orch_extras.build_license_desired_fx(
                 ctx, app)}
            for app in ctx.appliances]),                       # license
        ok({"enabled": [                                   # hpe sse
            {"nePk": pk, "priority": 1, "lastUpdateTime": 1700000000000}
            for pk in ctx.ne_pks]}),
        ok([{"id": "site-yoder", "name": "Yoder-Taylor"}, site_match]),  # sites
        ok([{"name": ctx.vex_hostname, "site_id": "site-spr1",
             "mac": "02:00:04:aa:bb:cc"}]),                    # inventory
        # verify's 2026-12-13 section readbacks: preconfig sections,
        # AppExpress association, switch-template trunk
        ok([{"id": 60, "tag": f"{ctx.code}-EC01", "configData": _blob(ctx, "ec01")},
            {"id": 61, "tag": f"{ctx.code}-EC02", "configData": _blob(ctx, "ec02")}]),
        ok([{"nePk": pk, "appExpressGroupName": group}
            for pk in ctx.ne_pks
            for group in ("common", "criticalapps",
                          "videoconferencing", "email")]),
        ok([{"id": "tmpl-1", "name": f"{ctx.code}-vEX-Baseline",
             "port_usages": {"trunk": {"mode": "trunk",
                                       "networks": ["LAB-CORE", ctx.code],
                                       "stp_edge": False}}}]),
        *[ok(payloads[app]) for app in ctx.appliances],
    ]

    def fake_transport(request: Any, timeout: float) -> Any:
        _tag, status, body = outcomes.pop(0)
        return status, body

    monkeypatch.setattr(http_module, "urllib_transport", fake_transport)

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(spring_manifest()),
                             encoding="utf-8")
    exit_code, report = build_site.run_build(
        manifest_path, tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB,
        stages=f"eve_lab,{','.join(STAGES_AFTER_EVE)}",
    )

    assert exit_code == 0 and report["ok"] is True
    assert report["stages_run"] == ["eve_lab"] + STAGES_AFTER_EVE
    assert report["stages_skipped"] == []
    assert report["dry_run"] is False
    # 8 eve ssh interactions + the read-only verify GETs (the ecv
    # check skips: the chunk-9 manifest carries no appliance_macs;
    # -2: the VRRP reads verify no longer makes)
    assert report["landed_calls"] == 21
    assert report["failed_calls"] == 0
    assert [call["stage"] for call in report["calls"]] == \
        ["eve_lab"] * 5 + ["verify"] * 16
    assert all(call["method"] == "GET" for call in report["calls"][5:])
    stage = report["stages"][0]
    assert stage["ok"] is True
    assert stage["artifacts"] == [LAB_FILENAME, "identity-map.json",
                                  "eve-lab-execute.json"]
    assert "sha256 verified" in stage["summary"]
    assert "eve-lab-execute.json" in report["artifacts"]
    verify_stage = report["stages"][2]
    assert verify_stage["ok"] is True
    assert "16 check(s): 14 pass, 0 fail, 2 skipped" in verify_stage["summary"]
    assert "verify-execute.json" in report["artifacts"]
    # console_plan stays runbook-only: no calls of its own
    assert len(fake.execs) == 4 and len(fake.puts) == 1
    # AC8: no EVE host VALUE, no key CONTENT in the report
    report_text = json.dumps(report)
    assert EVE_ENV["EVE_HOST"] not in report_text
    assert FAKE_KEY_TEXT not in report_text
    for path in (tmp_path / "out").glob("*.json"):
        assert EVE_ENV["EVE_HOST"] not in path.read_text(encoding="utf-8")


def test_execute_build_failure_skips_later_stages(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC6 (build level): the cp fails -> stage ok False in report.json,
    prior interactions in landed_calls, the failed call counted, later
    stages skipped (execute implies stop-on-failure)."""
    set_eve_env(monkeypatch, tmp_path)
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    fake = FakeEve(transaction_result={"ok": False, "error": "Read-only file system"})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(spring_manifest()),
                             encoding="utf-8")
    exit_code, report = build_site.run_build(
        manifest_path, tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        source_lab=SOURCE_LAB,
        stages=f"eve_lab,{','.join(STAGES_AFTER_EVE)}",
    )

    assert exit_code == 1 and report["ok"] is False
    stage = report["stages"][0]
    assert stage["ok"] is False
    assert stage["summary"].startswith("ValueError:")
    assert report["landed_calls"] == 4
    assert report["failed_calls"] == 1
    assert report["stages_skipped"] == STAGES_AFTER_EVE
    assert [call["seq"] for call in report["calls"]] == [1, 2, 3, 4, 5]
    assert [call["ok"] for call in report["calls"]] == [True, True, True, True, False]
    report_text = json.dumps(report)
    assert EVE_ENV["EVE_HOST"] not in report_text


# -------------------------------------------------------- dry-run parity
def test_dry_run_output_unchanged_no_connection(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dry-run produces plan artifacts and the summary, no
    calls, no execute artifact — and makes NO connection attempt even
    though a live-looking seam is installed and EVE env is UNSET."""
    for name in eve_lab.EVE_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == [LAB_FILENAME, "identity-map.dry-run.json"]
    assert result.summary.startswith("transformed ")
    assert f"-> {LAB_FILENAME} (no bridge adds, no id remap)" in result.summary
    assert io.calls == []
    assert fake.connects == [] and fake.execs == [] and fake.puts == []
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()
    assert not (tmp_path / "out" / "identity-map.json").exists()


def test_dry_run_with_env_set_still_never_connects(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dry-run never reads EVE env — a fully-set execute env changes
    nothing on the dry-run path (env access is execute-block only)."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok, result.summary
    assert io.calls == []
    assert fake.connects == []


# ------------------------------------------------------------ helpers
# ------------------------------------------------- orphan-lab reaping
def test_orphan_processes_of_a_deleted_lab_are_reaped_then_uploaded(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[2026-12-12 live ALP1] Matched node processes + NO lab file means
    the lab was DELETED and its strays are holding this lab's taps and
    console ports.  They are reaped and the upload proceeds — the old
    behaviour (declare RUNNING, skip) left eve_start to 404 with
    'Lab does not exist' and blocked every later run."""
    set_eve_env(monkeypatch, tmp_path)
    unrelated = _process(12345, 1, "/tmp", "sleep", "Spring-Taylor-worker")
    fake = FakeEve(running=2, exists=False, extra_processes=[unrelated])
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is True, result.summary
    assert "reaped 2 orphan node process(es)" in result.summary
    assert "no prior lab file" in result.summary
    exec_cmds = [no_stamp(cmd) for cmd, _s, _o in fake.execs]
    assert exec_cmds[0] == eve_lab._PROC_PROBE_COMMAND
    assert exec_cmds[1] == f"test -f {REMOTE}"
    assert exec_cmds[2] == f"test -f {LABS_DIR}/SPR1.unl"
    assert shlex.split(fake.execs[3][0])[2] == eve_lab._REAP_SCRIPT
    assert not any(cmd.startswith(("kill -TERM ", "kill -KILL ")) for cmd in exec_cmds)
    # upload path: probe(absent) -> locked publish -> perms -> sha readback
    assert any(cmd.startswith("python3 -c ") for cmd in exec_cmds)
    assert len(fake.puts) == 1
    detail = execute_detail(tmp_path)
    assert detail["orphan_nodes_reaped"] == {
        "pids": [900000, 900001], "count": 2, "remaining": 0}
    assert detail["sha256_verified"] is True
    assert "skipped" not in detail


def test_legacy_lab_without_site_lab_refuses_before_reap_or_upload(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(running=2, exists=False,
                   fail={f"test -f {LABS_DIR}/SPR1.unl": (0, "", "")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert result.ok is False
    assert "remove/archive the legacy lab" in result.summary
    assert not any("kill " in cmd or cmd.startswith(("mv ", "P=$("))
                   for cmd, _, _ in fake.execs)
    assert fake.puts == []


def test_failed_migration_preserves_existing_identity_map(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    manifest = spring_manifest()
    manifest["site"].update(code="WEST", name="New-West")
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    legacy_map = {
        "site": "West",
        "code": "WEST",
        "lab_uuid": ctx.identity_plan()["lab_uuid"],
        "changes": [
            {"node_id": "1", "new_name": "ecv01"},
            {"node_id": "2", "new_name": "ecv02"},
        ],
    }
    identity_path = out_dir / "identity-map.json"
    original_bytes = (json.dumps(legacy_map, indent=2) + "\n").encode()
    identity_path.write_bytes(original_bytes)
    (out_dir / "eve-lab-execute.json").write_text('{"sha256_verified": true}')
    fake = FakeEve(
        running=0, exists=False, remote_id=ctx.identity_plan()["lab_uuid"],
        fail={f"test -f {LABS_DIR}/WEST.unl": (0, "", "")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)

    result = eve_lab.run(ctx, StageIO(dry_run=False, out_dir=out_dir))

    assert not result.ok
    assert "remove/archive the legacy lab" in result.summary
    assert identity_path.read_bytes() == original_bytes
    assert not (out_dir / "identity-map.dry-run.json").exists()
    # Ownership consumers still see the prior generation's appliance names.
    preserved = json.loads(identity_path.read_text(encoding="utf-8"))
    assert [change["new_name"] for change in preserved["changes"]] == [
        "ecv01", "ecv02",
    ]
    rendered = parse_lab(out_dir / ctx.lab_filename)
    generated_names = {
        entry["new_name"] for entry in ctx.identity_plan()["nodes"]
        if entry["id"] in {"1", "2"}
    }
    assert generated_names <= {
        node.get("name") for node in rendered.iter("node")}
    assert fake.puts == []


def test_foreign_legacy_lab_with_running_processes_refuses_reaping(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(running=2, exists=False, remote_id="another-site",
                   fail={f"test -f {LABS_DIR}/SPR1.unl": (0, "", "")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert not result.ok
    assert "foreign legacy EVE lab" in result.summary
    assert "refusing to reap" in result.summary
    assert not any("kill " in cmd or cmd.startswith("P=$(")
                   for cmd, _, _ in fake.execs)
    assert fake.puts == []


def test_unrelated_code_named_lab_does_not_block_upload(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    manifest = spring_manifest()
    manifest["site"].update(code="WEST", name="West Campus")
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    fake = FakeEve(exists=False, remote_id="another-site",
                   fail={f"test -f {LABS_DIR}/WEST.unl": (0, "", "")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(ctx, StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert result.ok, result.summary
    assert len(fake.puts) == 1
    assert any(cmd == f"cat {LABS_DIR}/WEST.unl" for cmd, _, _ in fake.execs)


def test_long_filename_uses_safe_length_remote_auxiliary_paths(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    manifest = spring_manifest()
    manifest["site"]["name"] = "é" * 125
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(ctx, StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert result.ok, result.summary
    detail = execute_detail(tmp_path)
    assert len(Path(detail["backup"]["path"]).name.encode()) <= 255
    assert len(Path(fake.puts[0][1]).name.encode()) <= 255


@pytest.mark.parametrize("running", [0, 3])
def test_other_sites_lab_at_target_refuses_without_backup(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, running: int) -> None:
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(running=running, remote_id="00000000-0000-0000-0000-000000000000")
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert result.ok is False
    assert "site-name collision" in result.summary
    assert "SKIPPED" not in result.summary
    assert [cmd for cmd, _, _ in fake.execs] == [
        eve_lab._PROC_PROBE_COMMAND,
        f"test -f {REMOTE}", f"cat {REMOTE}"]
    assert not any(cmd.startswith(("cp ", "mv ")) for cmd, _, _ in fake.execs)
    assert fake.puts == []
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()


def test_unreapable_orphans_refuse_the_upload(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A stray that survives SIGTERM+SIGKILL is a loud failure: uploading
    over it would boot into a tap/port collision and fail later, deeper."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(running=3, exists=False, reap_ok=False)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert "refusing to upload" in result.summary
    assert fake.puts == []                     # nothing was written
    assert not any(cmd.startswith("mv ") for cmd, _s, _o in fake.execs)
    assert any(shlex.split(cmd)[2:3] == [eve_lab._REAP_SCRIPT] for cmd, _, _ in fake.execs)
    assert not any(cmd.startswith(("kill -TERM ", "kill -KILL ")) for cmd, _, _ in fake.execs)


def _process(pid: int, ppid: int, cwd: str, *argv: str) -> dict[str, Any]:
    return {"pid": pid, "ppid": ppid, "cwd": cwd, "argv": list(argv),
            "name": argv[0] if argv else "", "starttime": pid}


def test_select_site_processes_requires_structural_ownership() -> None:
    root = "/opt/unetlab/tmp/2/lab-uuid"
    rows = [
        _process(10, 1, "/", "bash", "-c", "Spring-Taylor-worker SPR1"),
        _process(11, 10, "/tmp", "Spring-Taylor-worker", "600"),
        _process(12, 1, "/tmp", "qemu_wrapper", "-t", "SPR1-ecv01"),
        _process(13, 1, root, "qemu_wrapper", "-t", "SPR10-ecv01"),
        _process(14, 1, root, "qemu_wrapper", "-t", "SPR1-"),
        _process(15, 1, root + " (deleted)", "/bin/sh", "/opt/qemu_wrapper",
                 "-t", "spring-taylor-ecv01"),
        _process(16, 15, root + "/1", "/usr/bin/qemu-system-x86_64"),
        _process(17, 1, root + "/2", "qemu"),
        _process(18, 1, root, "bash", "SPR1"),
        _process(19, 1, "/tmp", "qemu-system-x86_64", "SPR1"),
        _process(20, 1, "/opt/unetlab/tmp/2/../other", "qemu_wrapper",
                 "-t", "SPR1-ecv01"),
        _process(21, 1, "/opt/unetlab/tmp/2", "qemu_wrapper",
                 "-t", "SPR1-ecv01"),
        _process(22, 1, root, "qemu_wrapper", "-t", "SPR1-ecv02"),
        _process(23, 22, root, "python3"),
        _process(24, 1, "/opt/unetlab/tmp/2/foreign", "qemu_wrapper",
                 "-t", "West-East-ec01"),
        _process(25, 24, "/opt/unetlab/tmp/2/foreign/1", "qemu-system-x86_64"),
        _process(26, 1, "/opt/unetlab/tmp/2/foreign", "qemu_wrapper",
                 "-t", "Spring-Taylor-ecv01"),
        _process(27, 1, root, "qemu_wrapper", "-t", "West-East-ec01"),
        _process(28, 15, "/elsewhere", "qemu"),
        _process(29, 1, root, "sleep", "qemu-system-x86_64"),
    ]
    names = {"Spring-Taylor-ecv01", "West-ec01", "SPR1-ecv02"}
    selected = eve_lab._select_site_processes(rows, "lab-uuid", names, 23)
    assert [row["pid"] for row in selected] == [15, 16, 17, 28]


@pytest.mark.parametrize("lab_uuid", [None, "", ".", "..", "lab/other", "lab (deleted)"])
def test_select_site_processes_rejects_invalid_lab_uuid(lab_uuid) -> None:
    rows = [_process(10, 1, "/opt/unetlab/tmp/2/lab", "qemu")]
    assert not eve_lab._select_site_processes(rows, lab_uuid, {"West-ec01"}, 999,
                                              previous={(10, 10)})


def test_select_site_processes_previous_requires_same_starttime() -> None:
    rows = [_process(10, 1, "/elsewhere", "qemu"),
            _process(11, 1, "/elsewhere", "qemu-system-x86_64"),
            _process(12, 1, "/elsewhere", "sleep")]
    selected = eve_lab._select_site_processes(
        rows, "lab-uuid", set(), 999, previous={(10, 10), (11, 99), (12, 12)})
    assert [row["pid"] for row in selected] == [10]


def test_unrelated_site_named_process_does_not_prevent_upload_or_get_killed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    unrelated = _process(12345, 1, "/tmp", "bash", "-c",
                         "exec -a Spring-Taylor-worker sleep 600")
    fake = FakeEve(exists=False, extra_processes=[unrelated])
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    result = eve_lab.run(make_ctx(), StageIO(dry_run=False, out_dir=tmp_path / "out"))
    assert result.ok, result.summary
    assert len(fake.puts) == 1
    assert not any(cmd.startswith("kill ") for cmd, _, _ in fake.execs)


def test_wrapperless_qemu_in_expected_root_is_reaped(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    ctx = make_ctx()
    root = f'/opt/unetlab/tmp/2/{ctx.identity_plan()["lab_uuid"]}'
    qemu = _process(12345, 1, root + "/1", "/usr/bin/qemu-system-x86_64")
    fake = FakeEve(exists=False, extra_processes=[qemu], ctx=ctx)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)

    result = eve_lab.run(ctx, StageIO(dry_run=False, out_dir=tmp_path / "out"))

    assert result.ok, result.summary
    assert execute_detail(tmp_path)["orphan_nodes_reaped"]["pids"] == [12345]
    assert any(shlex.split(cmd)[2:3] == [eve_lab._REAP_SCRIPT] for cmd, _, _ in fake.execs)


def test_preflight_uses_node_names_from_local_lab(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    ctx, _ = _render_generation(tmp_path / "out")
    local_lab = tmp_path / "out" / ctx.lab_filename
    tree = ElementTree(parse_lab(local_lab))
    node = next(tree.getroot().iter("node"))
    node.set("name", "custom-node-name")
    write_lab(tree, local_lab)
    root = f'/opt/unetlab/tmp/2/{ctx.identity_plan()["lab_uuid"]}'
    wrapper = _process(12345, 1, root, "qemu_wrapper", "-t", "custom-node-name")
    fake = FakeEve(exists=False, extra_processes=[wrapper], ctx=ctx)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)

    detail = eve_lab._execute(ctx, StageIO(dry_run=False, out_dir=tmp_path / "out"), local_lab)

    assert detail["orphan_nodes_reaped"]["pids"] == [12345]
    assert any(shlex.split(cmd)[2:3] == [eve_lab._REAP_SCRIPT] for cmd, _, _ in fake.execs)


def test_overlapping_site_in_foreign_root_is_not_reaped(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_eve_env(monkeypatch, tmp_path)
    manifest = spring_manifest()
    manifest["site"].update(code="WEST", name="West")
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    foreign_root = "/opt/unetlab/tmp/2/foreign-lab"
    wrapper = _process(12345, 1, foreign_root, "qemu_wrapper", "-t", "West-East-ec01")
    qemu = _process(12346, 12345, foreign_root + "/1", "qemu")
    fake = FakeEve(exists=False, extra_processes=[wrapper, qemu], ctx=ctx)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)

    result = eve_lab.run(ctx, StageIO(dry_run=False, out_dir=tmp_path / "out"))

    assert result.ok, result.summary
    assert len(fake.puts) == 1
    assert not any(cmd.startswith("kill ") for cmd, _, _ in fake.execs)


def _run_reaper_with_snapshots(tmp_path: Path, selected: list[dict[str, Any]],
                               snapshots: list[list[dict[str, Any]]], *,
                               open_fails: bool = False
                               ) -> tuple[subprocess.CompletedProcess, list[list[int]]]:
    checker = _process(999, 1, "/", "python3")
    probe = (
        "global probe_index\n"
        f"snapshots = {snapshots!r}\n"
        f"checker = {checker!r}\n"
        "rows = snapshots[min(probe_index, len(snapshots) - 1)]\n"
        "probe_index += 1\n"
        "print(json.dumps({'checker_pid': 999, 'rows': [checker, *rows]}))\n"
    )
    events = tmp_path / "signals.jsonl"
    injection = (
        "probe_index = 0\n"
        "def fake_open(pid):\n"
        f"    if {open_fails!r}:\n"
        "        raise ProcessLookupError('gone')\n"
        "    return pid\n"
        "def fake_signal(pid, sig):\n"
        f"    with open({str(events)!r}, 'a') as f:\n"
        "        print(json.dumps([pid, int(sig)]), file=f)\n"
    )
    script = eve_lab._REAP_SCRIPT.replace(repr(eve_lab._PROC_PROBE_SCRIPT), repr(probe))
    script = script.replace("def snapshot():", injection + "def snapshot():")
    script = script.replace('os.pidfd_open(row["pid"])', 'fake_open(row["pid"])')
    script = script.replace("signal.pidfd_send_signal(pidfd, sig)", "fake_signal(pidfd, sig)")
    script = script.replace("time.sleep(delay)", "pass")
    script = script.replace("os.close(pidfd)", "pass")
    result = subprocess.run(
        ["python3", "-c", script, "lab-uuid", json.dumps(["SPR1-ecv01"]),
         json.dumps(selected)], text=True, capture_output=True)
    signals = [json.loads(line) for line in events.read_text().splitlines()] if events.exists() else []
    return result, signals


def test_reap_tracks_qemu_after_wrapper_exits(tmp_path: Path) -> None:
    import signal

    root = "/opt/unetlab/tmp/2/lab-uuid"
    wrapper = _process(101, 1, root, "qemu_wrapper", "-t", "SPR1-ecv01")
    qemu = _process(102, 101, "/elsewhere", "qemu-system-x86_64")
    result, signals = _run_reaper_with_snapshots(
        tmp_path, [wrapper, qemu], [[wrapper, qemu], [qemu], [qemu], [qemu], []])
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"pids": [101, 102], "count": 2, "remaining": 0}
    assert signals == [[101, signal.SIGTERM], [102, signal.SIGTERM], [102, signal.SIGKILL]]


@pytest.mark.parametrize("fresh", ["reused", "gone", "foreign"])
def test_reap_never_signals_reused_or_unverified_pid(tmp_path: Path, fresh: str) -> None:
    wrapper = _process(101, 1, "/opt/unetlab/tmp/2/lab-uuid",
                       "qemu_wrapper", "-t", "SPR1-ecv01")
    changed = dict(wrapper)
    if fresh == "reused":
        changed["starttime"] += 1
    elif fresh == "foreign":
        changed["cwd"] = "/tmp"
    rows = [] if fresh == "gone" else [changed]
    result, signals = _run_reaper_with_snapshots(tmp_path, [wrapper], [rows])
    assert result.returncode == 0, result.stderr
    assert not signals
    assert json.loads(result.stdout)["remaining"] == (1 if fresh == "reused" else 0)


def test_reap_rechecks_identity_before_kill(tmp_path: Path) -> None:
    import signal

    wrapper = _process(101, 1, "/opt/unetlab/tmp/2/lab-uuid",
                       "qemu_wrapper", "-t", "SPR1-ecv01")
    reused = dict(wrapper, starttime=wrapper["starttime"] + 1)
    result, signals = _run_reaper_with_snapshots(
        tmp_path, [wrapper], [[wrapper], [reused], [reused]])
    assert result.returncode == 0, result.stderr
    assert signals == [[101, signal.SIGTERM]]
    assert json.loads(result.stdout)["remaining"] == 1


def test_reap_skips_pidfd_open_failure_and_reports_survivor(tmp_path: Path) -> None:
    wrapper = _process(101, 1, "/opt/unetlab/tmp/2/lab-uuid",
                       "qemu_wrapper", "-t", "SPR1-ecv01")
    result, signals = _run_reaper_with_snapshots(
        tmp_path, [wrapper], [[wrapper]], open_fails=True)
    assert result.returncode == 0, result.stderr
    assert signals == []
    assert json.loads(result.stdout)["remaining"] == 1


def test_reap_refuses_malformed_response() -> None:
    wrapper = _process(101, 1, "/opt/unetlab/tmp/2/lab-uuid",
                       "qemu_wrapper", "-t", "SPR1-ecv01")
    with pytest.raises(ValueError, match="unrecognized orphan-reap output.*refusing to upload"):
        eve_lab._reap_orphan_nodes(
            make_ctx(), lambda *args, **kwargs: (0, "garbage"),
            "lab-uuid", {"SPR1-ecv01"}, [wrapper])


@pytest.mark.parametrize("output", ["", "garbage", "0", "{}", '{"checker_pid": 123, "rows": []}',
                                   '{"checker_pid": 123, "rows": [{}]}'])
def test_malformed_process_probe_refuses(output: str) -> None:
    with pytest.raises(ValueError, match="unrecognized running-check.*refusing to write"):
        eve_lab._parse_process_probe(output)


def test_sha256_from_shapes() -> None:
    """A sha256sum line parses; anything else refuses loudly."""
    digest = "ab" * 32
    assert eve_lab._sha256_from(f"{digest}  {REMOTE}\n") == digest
    assert eve_lab._sha256_from(f"{digest.upper()}  x\n") == digest
    with pytest.raises(ValueError, match="unrecognized sha256sum"):
        eve_lab._sha256_from("garbage\n")
    with pytest.raises(ValueError, match="unrecognized sha256sum"):
        eve_lab._sha256_from("")


def test_ssh_env_shapes() -> None:
    """The env gate names every missing var; a full env passes through
    (PATH rides env — the VALUE is never read here)."""
    from pipeline.http import ConfigMissingError

    with pytest.raises(ConfigMissingError, match="EVE_HOST.*EVE_SSH_USER"
                                                 ".*EVE_SSH_KEY"):
        eve_lab._ssh_env({})
    with pytest.raises(ConfigMissingError) as excinfo:
        eve_lab._ssh_env({"EVE_HOST": "h", "EVE_SSH_USER": "root"})
    assert excinfo.value.missing == ("EVE_SSH_KEY",)
    assert eve_lab._ssh_env({"EVE_HOST": " h ", "EVE_SSH_USER": "root",
                             "EVE_SSH_KEY": "/keys/id_ed"}) == \
        ("h", "root", "/keys/id_ed")


def test_lab_filename_rule_shared_with_decommission_and_rejects_slash() -> None:
    from app.decommission import _eve_lab_path
    from pipeline.ctx import validate_lab_name
    manifest = spring_manifest()
    for name in ("O'Brien", "Spring Taylor", "Québec", "R&D West"):
        manifest["site"]["name"] = name
        assert BuildContext.from_manifest(
            manifest, source_lab=SOURCE_LAB).lab_filename == f"{name}.unl"
        assert _eve_lab_path("/labs", "SPR1", name) == f"/labs/{name}.unl"
    manifest["site"]["name"] = "West "
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    assert ctx.lab_filename == _eve_lab_path("", "SPR1", "West ").lstrip("/")
    ctx.name = "West "
    assert ctx.lab_filename == "West.unl"
    manifest["site"]["name"] = "../evil/x"
    with pytest.raises(ValueError, match="unsafe site name"):
        BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB).lab_filename
    for name in (".", "..", "a\\b", "a\x00b", "a\nb", "é" * 126):
        with pytest.raises(ValueError, match="unsafe site name"):
            validate_lab_name(name)
    assert len((validate_lab_name("é" * 125) + ".unl").encode()) == 254


def test_site_named_like_placeholder_passes_token_guard(tmp_path: Path) -> None:
    manifest = spring_manifest()
    manifest["site"]["name"] = "sitename-west"
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert result.ok, result.summary
