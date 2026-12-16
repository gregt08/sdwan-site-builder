"""Issue #33 chunk 9 — eve_lab execute: paramiko upload with
skip-when-running (amended 2026-12-07 per Greg: a running lab is never
overwritten and never refuses — the upload is skipped so the chain can
proceed against the live lab), server-side backup, tmp+atomic-mv
install, and sha256 readback.  Mocked seam only: the module-level
``ssh_connect`` is monkeypatched, so NO test ever opens a socket and the
autouse conftest fence stays untouched and untripped.

Covers the chunk-9 acceptance criteria:

1. happy path — env check -> running-check -> backup -> SFTP tmp +
   atomic mv -> chown/chmod -> sha256 readback; EXACT server-command /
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
7. dry-run parity — byte-identical artifacts/summary, no calls, no
   connection attempt (even with EVE env unset);
8. no secrets in records — EVE_HOST value and the key file CONTENT
   never reach a record, summary, or artifact.
"""
from __future__ import annotations

import hashlib
import json
import re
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
REMOTE = f"{LABS_DIR}/SPR1.unl"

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


def test_adoption_proof_requires_matching_trunk_neighbours(tmp_path: Path) -> None:
    ha_ctx = make_ctx()
    io = StageIO(dry_run=True, out_dir=tmp_path)
    result = eve_lab.run(ha_ctx, io)
    assert result.ok, result.summary
    ha_generation = eve_lab.vex_node_evidence(ha_ctx, tmp_path)
    proof = vca._write_adoption_proof(
        ha_ctx, io, ha_generation, site_id="site-214", mac="020004000214")
    assert set(proof["trunk_neighbours"]) == {"ge-0/0/0", "ge-0/0/1"}
    assert vca._read_adoption_proof(
        ha_ctx, io, ha_generation, site_id="site-214", mac="020004000214") == proof

    changed_neighbour = {
        **ha_generation,
        "trunk_neighbours": {
            **ha_generation["trunk_neighbours"],
            "ge-0/0/0": "different-neighbour",
        },
    }
    assert vca._read_adoption_proof(
        ha_ctx, io, changed_neighbour, site_id="site-214",
        mac="020004000214") is None

    manifest = spring_manifest()
    manifest.update(deployment_type="standalone", edge_ha=False, vrrp=None)
    manifest["lan"]["ec02_ip"] = None
    standalone_ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    result = eve_lab.run(standalone_ctx, io)
    assert result.ok, result.summary
    standalone_generation = eve_lab.vex_node_evidence(standalone_ctx, tmp_path)
    assert {
        key: ha_generation[key]
        for key in ("node_id", "node_uuid", "node_firstmac")
    } == {
        key: standalone_generation[key]
        for key in ("node_id", "node_uuid", "node_firstmac")
    }
    assert vca._read_adoption_proof(
        standalone_ctx, io, standalone_generation, site_id="site-214",
        mac="020004000214") is None


def test_stale_generation_refuses_before_any_provider_call(tmp_path: Path) -> None:
    ctx, io = _render_generation(tmp_path)
    generation = eve_lab.vex_node_evidence(ctx, tmp_path)
    vca._write_adoption_proof(
        ctx, io, generation, site_id="site-214", mac="020004000214")
    tree = ElementTree(parse_lab(tmp_path / f"{ctx.code}.unl"))
    vex = next(node for node in tree.getroot().iter("node")
               if node.get("name") == ctx.vex_hostname)
    vex.set("uuid", "stale-generation")
    write_lab(tree, tmp_path / f"{ctx.code}.unl")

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
    tree = ElementTree(parse_lab(tmp_path / f"{ctx.code}.unl"))
    vex = next(node for node in tree.getroot().iter("node")
               if node.get("name") == ctx.vex_hostname)
    trunk = next(interface for interface in vex.iter("interface")
                 if interface.get("name") == "ge-0/0/0")
    trunk.set("network_id", "4")
    write_lab(tree, tmp_path / f"{ctx.code}.unl")
    with pytest.raises(ValueError, match="trunk-neighbour evidence refused.*ge-0/0/0"):
        eve_lab.vex_node_evidence(ctx, tmp_path)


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


def test_standalone_lab_omits_ec02_but_preserves_topology(tmp_path: Path) -> None:
    manifest = spring_manifest()
    manifest["deployment_type"] = "standalone"
    manifest["edge_ha"] = False
    manifest["lan"]["ec02_ip"] = None
    manifest["vrrp"] = None
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    ha_ctx = make_ctx()
    plan = ctx.identity_plan()
    ha_plan = ha_ctx.identity_plan()
    assert plan["nodes"] == [
        row for row in ha_plan["nodes"] if not re.search(r"ecv?02", row["old_name"], re.I)
    ]
    assert any(re.search(r"ecv?01", row["new_name"], re.I) for row in plan["nodes"])
    assert plan["networks"] == ha_plan["networks"]

    io = StageIO(dry_run=True, out_dir=tmp_path)
    result = eve_lab.run(ctx, io)
    assert result.ok, result.summary
    source = parse_lab(SOURCE_LAB)
    output = parse_lab(tmp_path / f"{ctx.code}.unl")
    nodes = list(output.iter("node"))
    names = [node.get("name") or "" for node in nodes]
    assert not any(re.search(r"ecv?02", name, re.I) for name in names)
    assert any(re.search(r"ecv?01", name, re.I) for name in names)
    for role in ("vex", "vpc", "docker", "firefox"):
        assert any(role in name.casefold() for name in names)
    assert len(nodes) == len(list(source.iter("node"))) - 1
    source_networks = list(source.iter("network"))
    output_networks = list(output.iter("network"))
    assert [n.get("id") for n in output_networks] == [n.get("id") for n in source_networks]
    assert any("LAB-CORE" in (n.get("name") or "") for n in output_networks)
    source_nodes = {node.get("id"): node for node in source.iter("node")}
    for node in nodes:
        assert [i.attrib for i in node.iter("interface")] == [
            i.attrib for i in source_nodes[node.get("id")].iter("interface")
        ]
    changes = json.loads((tmp_path / "identity-map.json").read_text())["changes"]
    assert {change["node_id"] for change in changes if "node_id" in change} == {
        node.get("id") for node in nodes
    }
    assert set(eve_lab.vex_node_evidence(ctx, tmp_path)["trunk_neighbours"]) == {"ge-0/0/0"}


def test_standalone_evidence_rejects_lab_containing_ec02(tmp_path: Path) -> None:
    ha_ctx = make_ctx()
    result = eve_lab.run(ha_ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert result.ok, result.summary

    manifest = spring_manifest()
    manifest.update(deployment_type="standalone", edge_ha=False, vrrp=None)
    manifest["lan"]["ec02_ip"] = None
    standalone_ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)

    with pytest.raises(ValueError, match="unexpected EC02"):
        eve_lab.vex_node_evidence(standalone_ctx, tmp_path)


@pytest.mark.parametrize("deployment_type", ["edge_ha", "traditional_ha"])
def test_ha_lab_retains_both_ecs_and_trunks(tmp_path: Path, deployment_type: str) -> None:
    manifest = spring_manifest()
    manifest["deployment_type"] = deployment_type
    manifest["edge_ha"] = deployment_type == "edge_ha"
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert result.ok, result.summary
    names = [node.get("name") or "" for node in parse_lab(tmp_path / f"{ctx.code}.unl").iter("node")]
    for role in ("01", "02"):
        assert any(re.search(rf"ecv?{role}", name, re.I) for name in names)
    assert set(eve_lab.vex_node_evidence(ctx, tmp_path)["trunk_neighbours"]) == {
        "ge-0/0/0", "ge-0/0/1",
    }


@pytest.mark.parametrize("name", ["Yoder-Taylor-ECV02", "Yoder-Taylor-EC02"])
def test_standalone_omits_ec02_by_name_not_id_and_ignores_its_collisions(
    tmp_path: Path, name: str,
) -> None:
    tree = ElementTree(parse_lab(SOURCE_LAB))
    ec02 = next(node for node in tree.getroot().iter("node")
                if "ecv02" in (node.get("name") or "").casefold())
    ec02.set("id", "42")
    ec02.set("name", name)
    source = tmp_path / "source.unl"
    write_lab(tree, source)
    manifest = spring_manifest()
    manifest.update(deployment_type="standalone", edge_ha=False, vrrp=None)
    manifest["lan"]["ec02_ip"] = None
    ctx = BuildContext.from_manifest(manifest, source_lab=source)
    (tmp_path / "sibling.unl").write_text(
        f'{ec02.get("uuid")} {ec02.get("firstmac")} '
        f'{ctx.new_uuid("42")} {ctx.new_firstmac(ec02.get("firstmac") or "")}'
    )
    out = tmp_path / "out"
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=out))
    assert result.ok, result.summary
    assert all(node.get("id") != "42" for node in parse_lab(out / f"{ctx.code}.unl").iter("node"))
    assert all(row["id"] != "42" for row in ctx.identity_plan()["nodes"])


def test_standalone_retains_ec02_text_in_non_ec02_node_name(tmp_path: Path) -> None:
    tree = ElementTree(parse_lab(SOURCE_LAB))
    ec02 = next(node for node in tree.getroot().iter("node")
                if "ecv02" in (node.get("name") or "").casefold())
    ec02.set("name", "EC02-Lab-ECV01")
    source = tmp_path / "source.unl"
    write_lab(tree, source)
    manifest = spring_manifest()
    manifest.update(deployment_type="standalone", edge_ha=False, vrrp=None)
    manifest["lan"]["ec02_ip"] = None
    ctx = BuildContext.from_manifest(manifest, source_lab=source)

    assert any(row["id"] == ec02.get("id") for row in ctx.identity_plan()["nodes"])
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path / "out"))
    assert result.ok, result.summary
    assert any(node.get("id") == ec02.get("id")
               for node in parse_lab(tmp_path / "out" / f"{ctx.code}.unl").iter("node"))


def test_standalone_still_rejects_unexpected_nodes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = spring_manifest()
    manifest.update(deployment_type="standalone", edge_ha=False, vrrp=None)
    manifest["lan"]["ec02_ip"] = None
    ctx = BuildContext.from_manifest(manifest, source_lab=SOURCE_LAB)
    plan = ctx.identity_plan()
    plan["nodes"] = [row for row in plan["nodes"] if row["old_name"] != "VPC"]
    monkeypatch.setattr(ctx, "identity_plan", lambda: plan)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert not result.ok
    assert "identity drift: unexpected node id" in result.summary


def test_standalone_still_checks_retained_identity_collisions(tmp_path: Path) -> None:
    source = tmp_path / "source.unl"
    source.write_bytes(SOURCE_LAB.read_bytes())
    manifest = spring_manifest()
    manifest.update(deployment_type="standalone", edge_ha=False, vrrp=None)
    manifest["lan"]["ec02_ip"] = None
    ctx = BuildContext.from_manifest(manifest, source_lab=source)
    ec01 = next(row for row in ctx.identity_plan()["nodes"] if "ecv01" in row["old_name"])
    (tmp_path / "sibling.unl").write_text(ec01["new_uuid"])
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path / "out"))
    assert not result.ok
    assert "identity collision" in result.summary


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
                 fail: dict[str, tuple[int, str, str]] | None = None) -> None:
        self.running = running
        self.exists = exists
        self.reap_ok = reap_ok
        self.sha = sha
        self.fail = fail or {}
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
        if command.startswith("ps aux"):
            return 0, f"{eve.running}\n", ""
        if command.startswith("P=$("):
            # orphan reaper: first line = pids killed, last = remainder
            pids = " ".join(str(900000 + i) for i in range(eve.running))
            rest = 0 if eve.reap_ok else eve.running
            return 0, f"{pids} \n{rest}\n", ""
        if command.startswith("test -f"):
            return (0, "", "") if eve.exists else (1, "", "")
        if command.startswith("sha256sum"):
            if eve.sha is not None:
                digest = eve.sha
            else:
                local = Path(eve.puts[-1][0])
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
    return hashlib.sha256((out_dir / "SPR1.unl").read_bytes()).hexdigest()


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
    assert exec_cmds == [
        # running-check greps the STEM: running nodes carry '<stem>-<node>'
        # process names, never the .unl path (empirical EVE probe 2026-12-07)
        "ps aux | grep -iF -e SPR1 -e Spring-Taylor "
        "| grep -v grep | wc -l",
        f"test -f {REMOTE}",
        f"cp -p {REMOTE} {REMOTE}.bak-<STAMP>",
        f"mv {REMOTE}.tmp-<STAMP> {REMOTE}",
        f"chown www-data:www-data {REMOTE}",
        f"chmod 644 {REMOTE}",
        f"sha256sum {REMOTE}",
    ]
    # AC3 ordering: the backup cp precedes ANY upload interaction
    cp_index = exec_cmds.index(f"cp -p {REMOTE} {REMOTE}.bak-<STAMP>")
    mv_index = exec_cmds.index(f"mv {REMOTE}.tmp-<STAMP> {REMOTE}")
    assert cp_index < mv_index
    # one SFTP interaction: the local artifact to a tmp remote name
    assert len(fake.puts) == 1
    put_local, tmp_name = fake.puts[0]
    assert put_local == str(tmp_path / "out" / "SPR1.unl")
    assert re.fullmatch(re.escape(REMOTE) + r"\.tmp-\d{8}T\d{6}Z",
                        tmp_name)

    # ---- ledger: same record shape as the HTTP stages ------------------
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 9))
    assert [call["method"] for call in calls] == [
        "SSH-EXEC", "SSH-EXEC", "SSH-EXEC", "SFTP-PUT",
        "SSH-EXEC", "SSH-EXEC", "SSH-EXEC", "SSH-EXEC",
    ]
    assert [call["status"] for call in calls] == [
        "exit 0", "exit 0", "exit 0", "uploaded",
        "exit 0", "exit 0", "exit 0", "exit 0",
    ]
    assert all(call["ok"] is True for call in calls)
    assert all(call["stage"] == "eve_lab" for call in calls)
    assert all(call["provider"] == "eve" for call in calls)
    assert no_stamp(calls[2]["path"]) == \
        f"cp -p {REMOTE} {REMOTE}.bak-<STAMP>"

    # ---- execute-only artifact -----------------------------------------
    detail = execute_detail(tmp_path)
    assert detail["code"] == "SPR1"
    assert detail["dest"] == REMOTE
    assert detail["bytes"] == (tmp_path / "out" / "SPR1.unl").stat().st_size
    assert detail["sha256"] == local_sha(tmp_path / "out")
    assert detail["sha256_verified"] is True
    assert re.fullmatch(re.escape(REMOTE) + r"\.bak-\d{8}T\d{6}Z",
                        detail["backup"]["path"])
    assert detail["backup"]["performed"] is True
    assert detail["running_check"] == {"live_process_lines": 0}
    assert detail["upload"]["via"] == "sftp tmp + server-side atomic mv"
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
    fake = FakeEve(running=3)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is True, result.summary
    assert "upload SKIPPED" in result.summary
    assert "RUNNING" in result.summary
    assert "3 live process line" in result.summary
    assert "never overwritten" in result.summary
    # zero writes: the read-only running check + the file corroboration
    # (a missing .unl would make the matched lines ORPHANS, not a lab)
    assert [no_stamp(cmd) for cmd, _s, _o in fake.execs] == [
        "ps aux | grep -iF -e SPR1 -e Spring-Taylor "
        "| grep -v grep | wc -l",
        f"test -f {REMOTE}",
    ]
    assert fake.puts == []
    assert fake.closed == 1
    # two read-only probes recorded (stem count + file corroboration)
    assert len(io.calls) == 2 and all(c["ok"] is True for c in io.calls)
    # the skip is recorded in the execute artifact
    detail = execute_detail(tmp_path)
    assert detail["skipped"] == "running"
    assert detail["running_check"] == {"live_process_lines": 3}
    assert "upload skipped, a running lab is never overwritten" \
        in detail["reason"]
    # dry-run-style artifacts stay on disk
    assert (tmp_path / "out" / "SPR1.unl").exists()
    assert (tmp_path / "out" / "identity-map.json").exists()


def test_execute_unreadable_running_check_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Loud-refusal: an unreadable running-check is NEVER read as 'not
    running' — that would write into a live lab."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(fail={"ps aux": (0, "garbage\n", "")})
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
    assert any(cmd.startswith(f"mv {REMOTE}.tmp-")
               for cmd, _s, _o in fake.execs)
    assert fake.closed == 1


# ------------------------------------------------------------- readback
def test_execute_readback_mismatch_fails(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC4: sha256 readback mismatch -> stage fails, summary names the
    mismatch; no 'verified' flag (no execute artifact at all)."""
    set_eve_env(monkeypatch, tmp_path)
    wrong = "ab" * 32
    fake = FakeEve(sha=wrong)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "sha256 readback MISMATCH" in result.summary
    assert REMOTE in result.summary
    assert wrong in result.summary
    assert local_sha(tmp_path / "out") in result.summary
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()
    # every server interaction itself succeeded — the comparison failed
    assert [call["ok"] for call in io.calls] == [True] * 8


def test_execute_readback_unreadable_output_refuses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Loud-refusal: garbage sha256sum output never counts as verified."""
    set_eve_env(monkeypatch, tmp_path)
    fake = FakeEve(fail={"sha256sum": (0, "garbage\n", "")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "unrecognized sha256sum output" in result.summary
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()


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
    fake = FakeEve(fail={"cp -p": (1, "", "Read-only file system")})
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "ssh command failed (exit 1)" in result.summary
    assert "cp -p" in result.summary
    assert "Read-only file system" in result.summary
    assert fake.puts == []            # the upload never happened
    assert fake.closed == 1
    calls = io.calls
    assert [call["ok"] for call in calls] == [True, True, False]
    assert calls[2]["status"] == "exit 1"
    assert calls[2]["error"] == "Read-only file system"
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()
    assert (tmp_path / "out" / "SPR1.unl").exists()   # dry-run artifacts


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
    assert report["landed_calls"] == 22
    assert report["failed_calls"] == 0
    assert [call["stage"] for call in report["calls"]] == \
        ["eve_lab"] * 8 + ["verify"] * 14   # incl. the section readbacks
    assert all(call["method"] == "GET" for call in report["calls"][8:])
    stage = report["stages"][0]
    assert stage["ok"] is True
    assert stage["artifacts"] == ["SPR1.unl", "identity-map.json",
                                  "eve-lab-execute.json"]
    assert "sha256 verified" in stage["summary"]
    assert "eve-lab-execute.json" in report["artifacts"]
    verify_stage = report["stages"][2]
    assert verify_stage["ok"] is True
    assert "15 check(s): 13 pass, 0 fail, 2 skipped" in verify_stage["summary"]
    assert "verify-execute.json" in report["artifacts"]
    # console_plan stays runbook-only: no calls of its own
    assert len(fake.execs) == 7 and len(fake.puts) == 1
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
    fake = FakeEve(fail={"cp -p": (1, "", "Read-only file system")})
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
    assert report["landed_calls"] == 2
    assert report["failed_calls"] == 1
    assert report["stages_skipped"] == STAGES_AFTER_EVE
    assert [call["seq"] for call in report["calls"]] == [1, 2, 3]
    assert [call["ok"] for call in report["calls"]] == [True, True, False]
    report_text = json.dumps(report)
    assert EVE_ENV["EVE_HOST"] not in report_text


# -------------------------------------------------------- dry-run parity
def test_dry_run_output_unchanged_no_connection(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC7: dry-run keeps the exact historical artifacts and summary, no
    calls, no execute artifact — and makes NO connection attempt even
    though a live-looking seam is installed and EVE env is UNSET."""
    for name in eve_lab.EVE_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    fake = FakeEve()
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == ["SPR1.unl", "identity-map.json"]
    assert result.summary.startswith("transformed ")
    assert "-> SPR1.unl (no bridge adds, no id remap)" in result.summary
    assert io.calls == []
    assert fake.connects == [] and fake.execs == [] and fake.puts == []
    assert not (tmp_path / "out" / "eve-lab-execute.json").exists()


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
    fake = FakeEve(running=2, exists=False)
    monkeypatch.setattr(eve_lab, "ssh_connect", fake)
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = eve_lab.run(make_ctx(), io)

    assert result.ok is True, result.summary
    assert "reaped 2 orphan node process(es)" in result.summary
    assert "no prior lab file" in result.summary
    exec_cmds = [no_stamp(cmd) for cmd, _s, _o in fake.execs]
    # the reaper runs BEFORE the backup probe / upload, and both grep the
    # SAME stem as the running check (nothing outside this site is touched)
    assert exec_cmds[0].startswith(
        "ps aux | grep -iF -e SPR1 -e Spring-Taylor | grep -v grep | wc -l")
    assert exec_cmds[1] == f"test -f {REMOTE}"
    reaper = exec_cmds[2]
    assert reaper.startswith("P=$(")
    assert "kill -TERM $P" in reaper and "kill -9 $Q" in reaper
    assert "-e SPR1 -e Spring-Taylor" in reaper
    # upload path unchanged: probe(absent) -> mv -> perms -> sha readback
    assert f"test -f {REMOTE}" in exec_cmds[3:]
    assert f"mv {REMOTE}.tmp-<STAMP> {REMOTE}" in exec_cmds
    assert f"sha256sum {REMOTE}" in exec_cmds
    assert len(fake.puts) == 1
    detail = execute_detail(tmp_path)
    assert detail["orphan_nodes_reaped"] == {
        "pids": [900000, 900001], "count": 2, "remaining": 0}
    assert detail["sha256_verified"] is True
    assert "skipped" not in detail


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


def test_running_count_shapes() -> None:
    """Only a legible integer line counts; garbage refuses (never read
    as 'not running')."""
    assert eve_lab._running_count("0\n") == 0
    assert eve_lab._running_count("12\n") == 12
    assert eve_lab._running_count("  3") == 3
    with pytest.raises(ValueError, match="unrecognized running-check"):
        eve_lab._running_count("garbage\n")
    with pytest.raises(ValueError, match="unrecognized running-check"):
        eve_lab._running_count("")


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
