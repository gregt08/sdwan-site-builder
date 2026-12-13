"""Issue #20 — Mist switch template stage: payload, site vars, assign note.

The API path that replaces the 19-command vEX console sequence.  Payloads
are pure functions of the manifest (no network: the autouse socket guard in
``tests/pipeline/conftest.py`` blocks any attempt).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.ctx import BuildContext  # noqa: E402
from pipeline.stages import StageIO, console_plan, mist_switch_template  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_LAB = REPO_ROOT / "tests" / "fixtures" / "spr1" / "Yoder-Taylor.unl"

EXPECTED_STAGES = [
    "mist-switch-template.json",
    "mist-site-vars.json",
    "mist-switch-template-assign.json",
]


def fixture_manifest(**overrides: Any) -> dict[str, Any]:
    """Spring-shaped fixture site (the proven SPR1 build spec)."""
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
        "base_license_tier": {"display": "Unlimited", "bandwidth": 1000000000},
        "advanced_security_license": True,
        "ids_mode": "ips_lookaside",
        "hpe_sse": True,
        "mist_onboarding": True,
    }
    manifest.update(overrides)
    return manifest


def make_ctx(**overrides: Any) -> BuildContext:
    return BuildContext.from_manifest(fixture_manifest(**overrides),
                                      source_lab=FIXTURE_LAB)


def test_networktemplates_payload_shape() -> None:
    """POST /orgs/{org}/networktemplates — name, networks, port_usages."""
    ctx = make_ctx()
    payload = mist_switch_template.build_switch_template(ctx)
    assert payload["method"] == "POST"
    assert payload["base"] == ctx.mist_base
    assert payload["path"] == f"/orgs/{ctx.mist_org_id}/networktemplates"
    assert payload["path"].endswith("/networktemplates")  # NOT /templates

    # [Live 2026-12-09, run a2cede1c] the create body is FLAT — the
    # nested network_template envelope 400s "name cannot be empty".
    template = payload["body"]
    assert template["name"] == "SPR1-vEX-Baseline"  # CODE-vEX-Baseline

    # [Live 2026-12-10, Orono] BOTH vlan ids are literals: a
    # "{{site_vlan}}" var in networks.<name>.vlan_id silently failed to
    # render (the site network was dropped from the push); the literal
    # landed within a minute.  The template is per-site anyway.
    networks = template["networks"]
    assert set(networks) == {"LAB-CORE", "SPR1"}
    assert networks["LAB-CORE"] == {"vlan_id": 254}
    assert networks["SPR1"] == {"vlan_id": ctx.lan_vlan}
    assert isinstance(networks["SPR1"]["vlan_id"], int)

    usages = template["port_usages"]
    assert set(usages) == {"trunk", "trunk-native-labcore", "access-spr1"}
    # [Live 2026-12-13, ALP1] the EC-facing ports must be an EXPLICIT trunk
    # carrying the site VLAN: `all_networks` alone pushed a trunk with no
    # member VLANs and the EC-Vs' tagged frames were dropped at the switch.
    assert usages["trunk"] == {"mode": "trunk",
                              "networks": ["LAB-CORE", "SPR1"],
                              "stp_edge": False}
    assert usages["trunk-native-labcore"] == {"mode": "trunk",
                                              "networks": ["all"],
                                              "port_network": "LAB-CORE",
                                              "stp_edge": False}
    assert usages["access-spr1"] == {"mode": "access",
                                     "port_network": "SPR1",
                                     "stp_edge": True}

    # survives the JSON round trip into an artifact byte-for-byte
    assert json.loads(json.dumps(payload))["body"][
        "networks"]["SPR1"]["vlan_id"] == ctx.lan_vlan


def test_site_vars_get_merge_put_artifact() -> None:
    """PUT /orgs/{org}/sites/<SITE_ID> — GET-then-PUT merge of vars."""
    ctx = make_ctx()
    artifact = mist_switch_template.build_site_vars(ctx)
    assert artifact["method"] == "PUT"
    assert artifact["mode"] == "get-merge-put"
    # [Live 2026-12-09, run 0710d815] site-detail endpoints are
    # top-level — org-scoped 404s.
    assert artifact["path"] == "/sites/<SITE_ID>"
    assert artifact["body"] == {"vars": {"site_vlan": "248"}}  # lan vlan as str
    assert "MERGE" in artifact["note"]           # never overwrite other vars
    assert "{{site_vlan}}" in artifact["note"]   # ties it to the template


def test_assign_note_steps_and_bindings() -> None:
    """Template -> site vars -> per-port bindings, console kept as fallback."""
    ctx = make_ctx()
    note = mist_switch_template.build_assign_note(ctx)
    assert note["kind"] == "note"
    assert note["template"] == "SPR1-vEX-Baseline"
    assert note["site"] == {"code": "SPR1", "name": "Spring-Taylor"}
    steps = note["steps"]
    assert len(steps) == 3
    assert "mist-switch-template.json" in steps[0]
    assert "mist-site-vars.json" in steps[1]
    assert "site_vlan=248" in steps[1]
    assert "assign the template" in steps[2]
    assert note["fallback"].startswith("the 21-command console")
    assert "console-runbook.json" in note["fallback"]
    assert [b["usage"] for b in note["port_bindings"]] == [
        "trunk", "access-spr1", "trunk-native-labcore",
    ]
    ports = {b["usage"]: b["ports"] for b in note["port_bindings"]}
    assert ports["trunk"] == ["ge-0/0/0", "ge-0/0/1"]
    assert ports["access-spr1"] == ["ge-0/0/2", "ge-0/0/3", "ge-0/0/4"]
    assert ports["trunk-native-labcore"] == ["ge-0/0/9"]
    assert all("console" in b for b in note["port_bindings"])


def test_run_writes_three_artifacts(tmp_path: Path) -> None:
    ctx = make_ctx()
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = mist_switch_template.run(ctx, io)
    assert result.ok, result.summary
    assert result.artifacts == EXPECTED_STAGES
    for name in EXPECTED_STAGES:
        assert (io.out_dir / name).is_file()
    assert "{{site_vlan}}" in result.summary
    assert "254" in result.summary and "fallback" in result.summary


def test_run_skips_when_mist_onboarding_false(tmp_path: Path) -> None:
    """mist_onboarding=false → no artifacts, stage still ok."""
    ctx = make_ctx(mist_onboarding=False)
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = mist_switch_template.run(ctx, io)
    assert result.ok is True
    assert result.artifacts == []
    assert "skipped" in result.summary
    assert list(io.out_dir.iterdir()) == []


def test_console_vex_base_is_labelled_fallback(tmp_path: Path) -> None:
    """console_plan keeps the 21-command vex-base session as the fallback
    (labelled only in the preconfig_ztp lane, where the Mist switch
    template is the primary path — the wizard lane stays unannotated)."""
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = console_plan.run(ctx, io)
    assert result.ok, result.summary
    runbook = json.loads((io.out_dir / "console-runbook.json").read_text(
        encoding="utf-8"))
    base = next(s for s in runbook["sessions"] if s["session"] == "vex-base")
    assert base["command_count"] == 21  # both EC ports trunk + members all
    assert len(base["commands"]) == 21
    assert base["label"] == "fallback"
    assert base["fallback_for"] == "mist_switch_template"
