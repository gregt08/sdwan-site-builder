"""Golden + variant + dry-run tests for the manifest-driven build pipeline.

Reference payloads are read from the REAL proven builds in scratch
(``/root/.hermes/cache/scratch/spr1``) through fixtures and the tests skip
cleanly when they are absent.  No network, no credentials: dry-run only.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline import build_site  # noqa: E402
from pipeline.ctx import (  # noqa: E402
    BuildContext,
    LAB_TEMPLATES,
)
from pipeline.eve_xml import parse_lab  # noqa: E402
from pipeline.manifest import (  # noqa: E402
    ManifestError,
    load_manifest,
    validate_manifest,
)
from pipeline.stages import (  # noqa: E402
    StageIO,
    console_plan,
    eve_lab,
    mist_site,
    orch_deploy,
)

# Reference payloads from the REAL Spring-Taylor build, committed as
# fixtures (they are non-secret deployment JSON/XML) so CI — and any
# machine without the volatile scratch dir — runs the golden tests.
# Scratch takes precedence when present, so locally-verified fresher
# references win over the frozen copies.
REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "spr1"
SCRATCH = Path("/root/.hermes/cache/scratch/spr1")


def _ref(name: str) -> Path:
    """Freshest available reference: scratch (proven build output) if
    readable, else the committed fixture copy."""
    scratch = SCRATCH / name
    try:
        if scratch.is_file():
            return scratch
    except OSError:
        pass
    return FIXTURES / name


REF_EC01 = _ref("payload-ec01.json")
REF_EC02 = _ref("payload-ec02.json")
SRC_EC01 = _ref("src-deployment-yoder-ec01.json")
SRC_EC02 = _ref("src-deployment-yoder-ec02.json")
SOURCE_LAB = _ref("Yoder-Taylor.unl")


def _readable(path: Path) -> bool:
    """is_file() that never raises — pathlib can propagate EACCES (e.g.
    a CI runner probing another user's /root), which would otherwise
    abort test collection instead of skipping."""
    try:
        return path.is_file()
    except OSError:
        return False


needs_payloads = pytest.mark.skipif(
    not (_readable(REF_EC01) and _readable(REF_EC02)
         and _readable(SRC_EC01) and _readable(SRC_EC02)),
    reason="reference payloads missing (neither scratch nor fixtures)",
)
needs_source_lab = pytest.mark.skipif(
    not _readable(SOURCE_LAB), reason="source lab missing"
)


def spring_manifest(deployment_type: str = "edge_ha", **overrides: Any) -> dict[str, Any]:
    """Spring-Taylor shaped manifest (the proven SPR1 build spec)."""
    manifest: dict[str, Any] = {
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
        "edge_ha": deployment_type == "edge_ha",
        "deployment_type": deployment_type,
        "vrrp": {
            "instances": [
                {"side": "lan", "vlan": 248, "vip": "192.168.248.1", "group": 248},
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
        "base_license_tier": {"display": "Unlimited", "bandwidth": 1000000000},
        "advanced_security_license": True,
        "ids_mode": "ips_lookaside",
        "hpe_sse": True,
        "mist_onboarding": True,
    }
    if deployment_type == "traditional_ha":
        # PITT1-shaped: VRRP on the shared WAN VLANs, not the LAN.
        manifest["vrrp"] = {
            "instances": [
                {"side": "wan", "vlan": 10, "vip": "10.254.0.1", "group": 10},
                {"side": "wan", "vlan": 11, "vip": "10.254.0.10", "group": 11},
            ],
            "ec01_priority": 200,
            "ec02_priority": 128,
        }
    elif deployment_type == "standalone":
        manifest["vrrp"] = None
        manifest["lan"]["ec02_ip"] = None
    manifest.update(overrides)
    # [2026-12-10] pinned to the explicit wizard lane — the product
    # default is now the ztp lane; these mechanics tests were written
    # against the wizard world.
    manifest["deployment_lane"] = "wizard"
    return manifest


def make_ctx(manifest: dict[str, Any], **kwargs: Any) -> BuildContext:
    return BuildContext.from_manifest(
        manifest, source_lab=SOURCE_LAB, **kwargs
    )


def load_spring(tmp_path: Path, deployment_type: str = "edge_ha") -> dict[str, Any]:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(spring_manifest(deployment_type)), encoding="utf-8")
    return load_manifest(path)


# ------------------------------------------------------------------ manifest
def test_app_export_accepted(tmp_path: Path) -> None:
    """The app's own build_manifest() export must load unchanged."""
    from app.schemas import SiteInput, build_manifest

    site = SiteInput(
        name="Spring-Taylor",
        code="SPR1",
        address="1701 E Mossy Oaks Rd, Spring, TX 77389",
        lan_cidr="192.168.248.0/24",
        vlan=248,
        gateway_ip="192.168.248.1",
        ec01_ip="192.168.248.2",
        ec02_ip="192.168.248.3",
        deployment_type="edge_ha",
        vrrp={"instances": [
            {"side": "lan", "vlan": 248, "vip": "192.168.248.1", "group": 248},
        ]},
    )
    exported = build_manifest(site, generated_utc="2026-12-05T20:00:00Z")
    path = tmp_path / "app-export.json"
    path.write_text(json.dumps(exported), encoding="utf-8")
    loaded = load_manifest(path)
    assert loaded["deployment_type"] == "edge_ha"
    assert loaded["edge_ha"] is True
    assert loaded["wan_labels"]["ec01"] == ["LOCAL_INET", "LOCAL_INET2"]


@pytest.mark.parametrize(
    "mutate,field",
    [
        (lambda m: m.pop("schema_version"), "schema_version"),
        (lambda m: m.update(deployment_type="hybrid"), "deployment_type"),
        (lambda m: m.update(edge_ha=False), "edge_ha"),
        (lambda m: m.update(vrrp={"instances": []}), "vrrp.instances"),
        (lambda m: m["lan"].update(cidr="10.0.0.0/25"), "lan.cidr"),
        (lambda m: m["wan_labels"].update(ec01=["bad label!"]), "wan_labels.ec01"),
        (
            lambda m: m["vrrp"]["instances"][0].update(vip="10.9.9.9"),
            "vrrp.instances[0].vip",
        ),
        (lambda m: m.update(ids_mode="turbo"), "ids_mode"),
        (lambda m: m.update(region="Mars"), "region"),
        (lambda m: m.update(template_groups=[]), "template_groups"),
    ],
)
def test_bad_manifests_rejected(
    tmp_path: Path, mutate: Any, field: str
) -> None:
    manifest = spring_manifest()
    mutate(manifest)
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ManifestError) as excinfo:
        load_manifest(path)
    assert field in excinfo.value.errors


def test_standalone_rejects_ec02_ip(tmp_path: Path) -> None:
    manifest = spring_manifest("standalone")
    manifest["lan"]["ec02_ip"] = "192.168.248.3"  # must be null when standalone
    errors, _ = validate_manifest(manifest)
    assert "lan.ec02_ip" in errors


@pytest.mark.parametrize("deployment_type", [
    "edge_ha", "standalone", "traditional_ha",
])
def test_deployment_type_selects_its_default_template(
        deployment_type: str) -> None:
    ctx = BuildContext.from_manifest(spring_manifest(deployment_type))
    assert ctx.source_lab == LAB_TEMPLATES[deployment_type]
    assert ctx.lab_filename == "Spring-Taylor.unl"


@pytest.mark.parametrize("name", ["Site", "sitename-west", "Québec", "R&D West"])
def test_template_substitutes_placeholder_for_site_name(tmp_path: Path, name: str) -> None:
    manifest = spring_manifest("standalone")
    manifest["site"]["name"] = name
    ctx = BuildContext.from_manifest(manifest)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert result.ok, result.summary
    assert any(node.get("name") == f"{name}-ec01"
               for node in parse_lab(tmp_path / ctx.lab_filename).iter("node"))


@pytest.mark.parametrize("override", [False, True])
def test_site_name_containing_placeholder_is_substituted_once(
        tmp_path: Path, override: bool) -> None:
    manifest = spring_manifest()
    manifest["site"]["name"] = "sitename-West"
    ctx = BuildContext.from_manifest(
        manifest, **({"source_lab": SOURCE_LAB} if override else {}))
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert result.ok, result.summary
    names = {node.get("name") for node in parse_lab(tmp_path / ctx.lab_filename).iter("node")}
    assert "sitename-West-vEX" in names
    assert ("sitename-west-ecv01" if override else "sitename-West-ec01") in names
    assert eve_lab.vex_node_evidence(ctx, tmp_path)["trunk_neighbours"]


def test_sitename_placeholder_prefers_exact_site_name_deterministically() -> None:
    tokens = BuildContext.token_map("Sitename", "New-West")
    assert tokens.count(("sitename", "New-West")) == 1
    assert ("sitename", "new-west") not in tokens
    assert BuildContext.apply_tokens("sitename-vEX", tokens) == "New-West-vEX"
    assert BuildContext.apply_tokens(
        "sitename-vEX",
        [("sitename", "new-west"), ("sitename", "New-West")],
    ) == "New-West-vEX"


def test_template_rejects_missing_sitename_substitution(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = spring_manifest("standalone")
    manifest["site"]["name"] = "Site"
    ctx = BuildContext.from_manifest(manifest)
    plan = ctx.identity_plan()
    plan["tokens"] = [pair for pair in plan["tokens"] if pair[0] != "sitename"]
    for entry in plan["nodes"] + plan["networks"]:
        entry["new_name"] = ctx.apply_tokens(entry["old_name"] or "", plan["tokens"])
    monkeypatch.setattr(ctx, "identity_plan", lambda: plan)
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert not result.ok
    assert "source token 'sitename'" in result.summary


@pytest.mark.parametrize(
    "deployment_type,expected_network_ids",
    [
        ("standalone", {"1", "2", "3", "4", "5", "6"}),
        ("traditional_ha", {"1", "2", "3", "4", "5", "6", "8"}),
        ("edge_ha", {"1", "2", "3", "4", "5", "6", "7", "8"}),
    ],
)
def test_default_templates_render_without_identity_or_topology_drift(
        tmp_path: Path, deployment_type: str,
        expected_network_ids: set[str]) -> None:
    ctx = BuildContext.from_manifest(spring_manifest(deployment_type))
    source_bytes = ctx.source_lab.read_bytes()
    source_uuid = parse_lab(ctx.source_lab).get("id")
    io = StageIO(dry_run=True, out_dir=tmp_path)
    result = eve_lab.run(ctx, io)
    assert result.ok, result.summary

    lab_path = tmp_path / ctx.lab_filename
    root = parse_lab(lab_path)
    nodes = list(root.iter("node"))
    networks = list(root.iter("network"))
    expected_names = {
        f"{ctx.name}-ec01", f"{ctx.name}-vEX", f"{ctx.name}-Docker",
        f"{ctx.name}-VPC", f"{ctx.name}-Firefox",
    }
    if not ctx.is_standalone:
        expected_names.add(f"{ctx.name}-ec02")
    assert {node.get("name") for node in nodes} == expected_names
    assert len(nodes) == (5 if ctx.is_standalone else 6)
    assert {network.get("id") for network in networks} == expected_network_ids
    assert len(networks) == len(expected_network_ids)
    assert all("sitename" not in (node.get("name") or "").casefold()
               for node in nodes)
    assert all("sitename" not in (network.get("name") or "").casefold()
               for network in networks)
    assert all(
        not ((network.get("name") or "").startswith("Net-")
             and "Spring-Taylor" not in (network.get("name") or ""))
        for network in networks
    )
    assert root.get("name") == ctx.name
    assert "Single Appliance Site" not in lab_path.read_text(encoding="utf-8")
    assert "Traditional HA Site" not in lab_path.read_text(encoding="utf-8")
    assert "EdgeHA Site" not in lab_path.read_text(encoding="utf-8")
    assert ctx.source_lab.read_bytes() == source_bytes

    evidence = eve_lab.vex_node_evidence(ctx, tmp_path)
    expected_trunks = {"ge-0/0/0"}
    expected_neighbours = {"ge-0/0/0": f"{ctx.name}-ec01"}
    if not ctx.is_standalone:
        expected_trunks.add("ge-0/0/1")
        expected_neighbours["ge-0/0/1"] = f"{ctx.name}-ec02"
    assert set(evidence["trunk_neighbours"]) == expected_trunks
    assert evidence["trunk_neighbours"] == expected_neighbours

    plan = ctx.identity_plan()
    assert root.get("id") == plan["lab_uuid"]
    assert root.get("id") != source_uuid
    for node in nodes:
        planned = next(row for row in plan["nodes"]
                       if row["id"] == node.get("id"))
        if "new_uuid" in planned:
            assert node.get("uuid") == planned["new_uuid"]
            assert node.get("uuid") != planned["old_uuid"]
        if "new_firstmac" in planned:
            assert node.get("firstmac") == planned["new_firstmac"]
            assert node.get("firstmac") != planned["old_firstmac"]


def test_site_mac_tokens_are_nonzero_distinct_and_deterministic() -> None:
    tokens = set()
    for code in ("TST130", "TST140", "ZERO69489"):
        manifest = spring_manifest()
        manifest["site"]["code"] = code
        ctx = BuildContext.from_manifest(manifest)
        plan = ctx.identity_plan()
        assert plan == ctx.identity_plan()
        macs = [row["new_firstmac"] for row in plan["nodes"]
                if "new_firstmac" in row]
        assert len(macs) == 3
        assert len(set(macs)) == len(macs)
        assert {mac.split(":")[3] for mac in macs} == {"01", "02", "05"}
        site_tokens = {f"{mac.split(':')[2]}:{mac.split(':')[4]}" for mac in macs}
        assert len(site_tokens) == 1
        token = site_tokens.pop()
        assert token != "00:00"
        assert all(mac.endswith(":00") for mac in macs)
        assert all(row["new_firstmac"] != row["old_firstmac"]
                   for row in plan["nodes"] if "new_firstmac" in row)
        if code == "ZERO69489":
            assert token == "00:01"
        else:
            tokens.add(token)
    assert len(tokens) == 2


@pytest.mark.parametrize("deployment_type", list(LAB_TEMPLATES))
def test_adjacent_site_tokens_have_disjoint_interface_pools(
        deployment_type: str) -> None:
    templates = [parse_lab(path) for path in LAB_TEMPLATES.values()]
    source_macs = {node.get("firstmac").lower()
                   for root in templates for node in root.iter("node")
                   if node.get("firstmac")}
    pool_size = max(int(node.get("ethernet") or 0)
                    for root in templates for node in root.iter("node")) + 1
    assert pool_size < 256
    used = set()
    for code, expected in (("AHQ", "19:77"), ("ANB", "19:78")):
        digest = hashlib.sha256(code.encode()).hexdigest()
        assert f"{digest[:2]}:{digest[2:4]}" == expected
        manifest = spring_manifest(deployment_type)
        manifest["site"]["code"] = code
        ctx = BuildContext.from_manifest(manifest)
        assert ctx.site_mac_token == expected
        for row in ctx.identity_plan()["nodes"]:
            if "new_firstmac" not in row:
                continue
            base = row["new_firstmac"]
            assert base.endswith(":00") and base not in source_macs
            prefix = base[:-2]
            pool = {f"{prefix}{offset:02x}" for offset in range(pool_size)}
            assert not used.intersection(pool)
            used.update(pool)


def test_rerender_preserves_generated_identities(tmp_path: Path) -> None:
    ctx = BuildContext.from_manifest(spring_manifest())
    io = StageIO(dry_run=True, out_dir=tmp_path)
    assert eve_lab.run(ctx, io).ok
    paths = [tmp_path / ctx.lab_filename, tmp_path / "identity-map.dry-run.json"]
    first = [path.read_bytes() for path in paths]
    assert eve_lab.run(ctx, io).ok
    assert [path.read_bytes() for path in paths] == first


@pytest.mark.parametrize("override", [False, True])
def test_unicode_site_name_has_correct_vex_trunk_evidence(
        tmp_path: Path, override: bool) -> None:
    manifest = spring_manifest()
    manifest["site"]["name"] = "Straße-Taylor"
    ctx = BuildContext.from_manifest(
        manifest, **({"source_lab": SOURCE_LAB} if override else {}))
    result = eve_lab.run(ctx, StageIO(dry_run=True, out_dir=tmp_path))
    assert result.ok, result.summary
    trunks = eve_lab.vex_node_evidence(ctx, tmp_path)["trunk_neighbours"]
    expected = "straße-taylor-ecv" if override else "straße-taylor-ec"
    assert {port: name.casefold() for port, name in trunks.items()} == {
        "ge-0/0/0": f"{expected}01".casefold(),
        "ge-0/0/1": f"{expected}02".casefold(),
    }


def test_explicit_source_lab_override_is_preserved() -> None:
    ctx = BuildContext.from_manifest(
        spring_manifest("standalone"), source_lab=SOURCE_LAB)
    assert ctx.source_lab == SOURCE_LAB


# ------------------------------------------------------- golden payload parity
@needs_payloads
def test_edge_ha_ec01_matches_reference_payload(tmp_path: Path) -> None:
    """Deep-equal structural parity with spr1/payload-ec01.json."""
    ctx = make_ctx(load_spring(tmp_path))
    generated = orch_deploy.build_deployment(ctx, "ec01")
    reference = json.loads(REF_EC01.read_text(encoding="utf-8"))
    assert generated == reference


@needs_payloads
def test_edge_ha_ec02_matches_reference_payload(tmp_path: Path) -> None:
    """Deep-equal structural parity with spr1/payload-ec02.json."""
    ctx = make_ctx(load_spring(tmp_path))
    generated = orch_deploy.build_deployment(ctx, "ec02")
    reference = json.loads(REF_EC02.read_text(encoding="utf-8"))
    assert generated == reference


def test_edge_ha_structure(tmp_path: Path) -> None:
    ctx = make_ctx(load_spring(tmp_path))
    payload = orch_deploy.build_deployment(ctx, "ec01")
    assert payload is not None
    assert [m["devNum"] for m in payload["modeIfs"]] == [
        "rtr1", "rtr2", "rtr3", "rtr4",
    ]
    lan = payload["modeIfs"][0]["applianceIPs"][0]
    assert (lan["ip"], lan["vlan"], lan["mask"]) == ("192.168.248.2", 248, 24)
    wan = payload["modeIfs"][1]["applianceIPs"][0]
    assert wan["label"] == "18"          # LOCAL_INET
    assert wan["vlan"] == 92 and wan["ip"] == "192.168.92.30"
    ha_wan = payload["modeIfs"][2]["applianceIPs"][0]
    ha_lan = payload["modeIfs"][3]["applianceIPs"][0]
    # [live 2026-12-08, run 77f7ac20] the HA-link cross-connects carry NO
    # label — a label there collides at the Edge HA group create
    # (400: Duplicate wan label); the recipe clears rtr3/rtr4 only.
    assert (ha_wan["ip"], ha_wan["vlan"], ha_wan["label"]) == (
        "169.254.1.1", 100, "",
    )
    assert (ha_lan["ip"], ha_lan["vlan"], ha_lan["label"]) == (
        "169.254.1.6", 101, "",
    )
    assert payload["dhcpFailover"]["lan0"]["role"] == "primary"
    # VRRP lan-side instance lands on lan0.<vlan>
    rows = orch_deploy.build_vrrp(ctx, "ec01", payload)
    assert rows and rows[0]["interface"] == "lan0.248"
    assert rows[0]["priority"] == 200 and rows[0]["vipaddr"] == "192.168.248.1"


def test_traditional_ha_variant(tmp_path: Path) -> None:
    """No HA-link rtrs, each box its own WAN, wan-side VRRP."""
    ctx = make_ctx(load_spring(tmp_path, "traditional_ha"))
    payload = orch_deploy.build_deployment(ctx, "ec01")
    assert payload is not None
    devnums = [m["devNum"] for m in payload["modeIfs"]]
    assert devnums == ["rtr1", "rtr2"], "traditional_ha must not carry HA-link rtrs"
    addresses = payload["modeIfs"][1]["applianceIPs"]
    assert [a["ip"] for a in addresses][:1] == ["192.168.92.30"]
    assert [a["vlan"] for a in addresses] == [92, 93]  # one address per label

    other = orch_deploy.build_deployment(ctx, "ec02")
    assert other is not None
    assert [(a["vlan"], a["label"], a["ip"])
            for a in other["modeIfs"][1]["applianceIPs"]] == [
        (93, "19", "192.168.93.31"), (92, "18", "192.168.92.31")]
    assert other["dhcpFailover"]["lan0"]["role"] == "secondary"

    rows = orch_deploy.build_vrrp(ctx, "ec01", payload)
    assert rows is not None
    assert [r["interface"] for r in rows] == ["wan0.10", "wan0.11"]
    assert [r["vipaddr"] for r in rows] == ["10.254.0.1", "10.254.0.10"]
    assert rows[0]["priority"] == 200
    backup = orch_deploy.build_vrrp(ctx, "ec02", other)
    assert backup is not None and backup[0]["priority"] == 128
    # no cluster init for traditional HA
    assert orch_deploy.build_cluster_init(ctx) is None


def test_standalone_drops_ec02(tmp_path: Path) -> None:
    ctx = make_ctx(load_spring(tmp_path, "standalone"))
    assert ctx.appliances == ["ec01"]
    assert orch_deploy.build_deployment(ctx, "ec02") is None
    payload = orch_deploy.build_deployment(ctx, "ec01")
    assert payload is not None
    assert [m["devNum"] for m in payload["modeIfs"]] == ["rtr1", "rtr2"]
    assert payload["dhcpFailover"] == {}
    assert payload["modeIfs"][0]["applianceIPs"][0]["dhcpd"]["server"]["failover"] is False
    assert orch_deploy.build_vrrp(ctx, "ec01", payload) is None
    assert orch_deploy.build_cluster_init(ctx) is None


# ------------------------------------------------------------- vEX adoption
def test_vex_adoption_artifacts(tmp_path: Path) -> None:
    """Fresh blob, purge-first order, disable_auto_config assign (Greg's recipe)."""
    ctx = make_ctx(spring_manifest())
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = mist_site.run(ctx, io)
    assert result.ok, result.summary

    adoption = json.loads((io.out_dir / "vex-console-apply.json").read_text())
    steps = adoption["steps"]
    assert steps[0]["kind"] == "fetch_fresh_blob"
    assert "outbound_ssh_cmd" in steps[0]["path"]
    purge = steps[1]
    assert purge["kind"] == "console_purge_first"
    assert purge["commands"] == [
        "delete system services outbound-ssh client mist",
        "delete system login user mist",
        "delete system authentication-order password",
    ]
    assert steps[1]["order"] < steps[2]["order"], "purge must precede the blob"
    assert steps[2]["kind"] == "console_apply_fresh_blob"

    fetch = json.loads((io.out_dir / "vex-outbound-fetch.json").read_text())
    assert fetch["per_generation"] is True
    assert "fresh" in fetch["note"].lower()
    assert fetch["headers"]["Authorization"] == "Token <MIST_TOKEN>"

    assign = json.loads((io.out_dir / "vex-inventory-assign.json").read_text())
    body = assign["body"]
    assert body["op"] == "assign"
    assert body["disable_auto_config"] is True
    assert body["site_id"] and body["macs"]

    rename = json.loads((io.out_dir / "vex-device-rename.json").read_text())
    assert rename["body"]["name"] == "Spring-Taylor-vEX"
    assert "1000-<mac12>" in rename["device_id_pattern"]


def test_console_runbook_long_lines_separate_sessions(tmp_path: Path) -> None:
    """21-command vEX base + long key lines staged last, each own session."""
    ctx = make_ctx(spring_manifest())
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = console_plan.run(ctx, io)
    assert result.ok, result.summary
    runbook = json.loads((io.out_dir / "console-runbook.json").read_text())

    base = next(s for s in runbook["sessions"] if s["session"] == "vex-base")
    assert base["command_count"] == 21
    assert base["commands"][0]["command"] == "configure"
    assert base["commands"][-1]["command"] == "commit"
    joined = " ".join(c["command"] for c in base["commands"])
    assert "set vlans LAB-CORE vlan-id 254" in joined
    assert "set vlans SPR1 vlan-id 248" in joined
    assert "native-vlan-id 254" in joined

    long_sessions = [s for s in runbook["sessions"] if s.get("separate_session")]
    assert len(long_sessions) == 3  # encrypted-password, ssh-rsa, secret
    assert all(s["staged_last"] for s in long_sessions)
    assert all(len(s["commands"]) == 1 for s in long_sessions)
    order = [s["session"] for s in runbook["sessions"]]
    assert order.index("blob-short") < order.index(long_sessions[0]["session"])
    assert "vex-mist-commit" in order

    assert runbook["rate_model"]["short_line_cps"] == 25
    assert any("device-id" in p for p in runbook["quoting_pitfalls"])
    assert "60s peer-close redial loop" in runbook["fresh_blob_rule"]
    # no secrets materialized in the runbook
    text = json.dumps(runbook)
    assert "<MIST_TOKEN>" in text
    assert "outbound-ssh client mist secret <OUTBOUND_SSH_SECRET>" in text


def test_http_shim_refuses_network_in_dry_run() -> None:
    """The stage HTTP shim must raise before any socket is opened."""
    from pipeline.stages import HttpShim, NetworkDisabled

    shim = HttpShim(dry_run=True)
    with pytest.raises(NetworkDisabled):
        shim.request("GET", "https://example.invalid/")


# ------------------------------------------------------------------ dry run
@needs_payloads
@needs_source_lab
def test_dry_run_end_to_end_produces_all_artifacts(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(spring_manifest()), encoding="utf-8")
    out = tmp_path / "out"
    exit_code = build_site.main([
        "--manifest", str(manifest_path),
        "--source-lab", str(SOURCE_LAB),
        "--out", str(out),
        "--dry-run",
        "--seed", "none",  # golden replay
    ])
    assert exit_code == 0

    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["ok"] is True
    assert report["dry_run"] is True
    assert report["stages_run"] == [
        "eve_lab", "eve_start", "ecv_register", "orch_group", "orch_deploy",
        "orch_extras", "mist_site", "console_plan", "verify",
    ]
    expected = {
        "plan.json",
        "report.json",
        "Spring-Taylor.unl",
        "identity-map.dry-run.json",
        "eve-start-plan.json",
        "ecv-register-plan.json",
        "group-create.json",
        "appliance-approve.json",
        "site-code.json",
        "region-assign.json",
        "deploy-ec01.json",
        "deploy-ec02.json",
        "wizard-ec01.json",
        "wizard-ec02.json",
        "vrrp-ec01.json",
        "vrrp-ec02.json",
        "cluster-init.json",
        "overlay-association.json",
        "ids-state.json",
        "hpe-sse-association.json",
        "appexpress-association.json",
        "template-groups.json",
        "license-grant-ec01.json",
        "license-grant-ec02.json",
        "mist-site-create.json",
        "ecv-mist-enable.json",
        "ecv-registration-fetch.json",
        "ecv-registration-apply.json",
        "inventory-assign.json",
        "vex-outbound-fetch.json",
        "vex-console-apply.json",
        "vex-inventory-assign.json",
        "vex-device-rename.json",
        "vex-blob-lines.json",
        "console-runbook.json",
        "verify-checklist.json",
    }
    produced = {p.name for p in out.iterdir()}
    assert expected <= produced, f"missing: {sorted(expected - produced)}"

    plan = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    assert plan["site"]["code"] == "SPR1"
    assert plan["deployment_type"] == "edge_ha"
    assert plan["identity"]["available"] is True
    assert plan["ne_pks"] == {"ec01": "19.NE", "ec02": "20.NE"}

    lab_text = (out / "Spring-Taylor.unl").read_text(encoding="utf-8")
    assert "Yoder" not in lab_text and "yoder" not in lab_text
    assert lab_text.count("<network ") == 8  # no bridge adds


def test_dry_run_stage_filter(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(spring_manifest()), encoding="utf-8")
    out = tmp_path / "out"
    exit_code = build_site.main([
        "--manifest", str(manifest_path),
        "--out", str(out),
        "--stages", "orch_deploy,verify",
        "--seed", "none",  # golden replay
    ])
    assert exit_code == 0
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["stages_run"] == ["orch_deploy", "verify"]
    assert (out / "deploy-ec01.json").is_file()
    assert not (out / "Spring-Taylor.unl").exists()


def test_bad_manifest_cli_rejected(tmp_path: Path) -> None:
    bad = spring_manifest()
    bad["deployment_type"] = "hybrid"
    manifest_path = tmp_path / "bad.json"
    manifest_path.write_text(json.dumps(bad), encoding="utf-8")
    exit_code = build_site.main([
        "--manifest", str(manifest_path),
        "--out", str(tmp_path / "out"),
    ])
    assert exit_code == 2


# ------------------------------------------------------- review-fix regressions
@pytest.mark.parametrize(
    "field_a,field_b",
    [("gateway", "ec01_ip"), ("gateway", "ec02_ip"), ("ec01_ip", "ec02_ip")],
)
def test_duplicate_lan_ips_rejected(field_a: str, field_b: str,
                                     tmp_path: Path) -> None:
    """PR #13 review MAJOR: gw==ec01 / gw==ec02 / ec01==ec02 must fail.

    Guards the seen-dict fix (the original stored the field NAME, so the
    duplicate check could never fire).
    """
    clash = spring_manifest()
    clash["lan"][field_b] = clash["lan"][field_a]
    path = tmp_path / "dup.json"
    path.write_text(json.dumps(clash), encoding="utf-8")
    with pytest.raises(ManifestError) as excinfo:
        load_manifest(path)
    assert "conflicts with" in str(excinfo.value)


def test_seed_guard_blocks_occupied_subnet(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """CLI guard mirrors the app's save-time business rules (PR #13 review)."""
    manifest_path = tmp_path / "spr.json"
    manifest = spring_manifest()
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    exit_code = build_site.main([
        "--manifest", str(manifest_path),
        "--out", str(tmp_path / "out"),
        "--seed", "none",  # prove the replay path still works
    ])
    assert exit_code == 0

    seed_path = tmp_path / "seed.json"
    seed_path.write_text(json.dumps({
        "subnets": [{"cidr": manifest["lan"]["cidr"], "label": "Occupied"}],
        "taken_codes": [],
    }), encoding="utf-8")
    with_occupied_seed = build_site.main([
        "--manifest", str(manifest_path),
        "--out", str(tmp_path / "out2"),
        "--seed", str(seed_path),
    ])
    assert with_occupied_seed == 2
    assert (
        "lan.cidr: 192.168.248.0/24 overlaps 192.168.248.0/24 (Occupied)"
        in capsys.readouterr().err
    )


def test_seed_guard_passes_spring_with_default_seed(tmp_path: Path) -> None:
    manifest_path = tmp_path / "spr.json"
    manifest_path.write_text(json.dumps(spring_manifest()), encoding="utf-8")
    exit_code = build_site.main([
        "--manifest", str(manifest_path),
        "--out", str(tmp_path / "out"),
    ])
    assert exit_code == 0


def test_seed_guard_passes_free_code_and_subnet(tmp_path: Path) -> None:
    manifest = spring_manifest()
    manifest["site"]["code"] = "GLD1"
    manifest["lan"] = {
        "cidr": "192.168.247.0/24", "vlan": 247,
        "gateway": "192.168.247.1",
        "ec01_ip": "192.168.247.2", "ec02_ip": "192.168.247.3",
    }
    # keep the VRRP instance consistent with the swapped LAN identity
    manifest["vrrp"]["instances"] = [
        {"side": "lan", "vlan": 247, "vip": "192.168.247.1", "group": 247},
    ]
    manifest_path = tmp_path / "free.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    exit_code = build_site.main([
        "--manifest", str(manifest_path),
        "--out", str(tmp_path / "out"),
        "--stages", "orch_group,verify",
    ])
    assert exit_code == 0
