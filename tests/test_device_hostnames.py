"""Keep display names distinct from device labels throughout a CYC1 build."""

import pytest
import yaml

from pipeline.ctx import BuildContext
from pipeline.stages.preconfig_ztp import render_preconfig


def context(name, code="CYC1"):
    return BuildContext.from_manifest({
        "site": {"name": name, "code": code},
        "deployment_type": "edge_ha",
        "wan_labels": {"ec01": ["LOCAL_INET", "LOCAL_INET2"],
                       "ec02": ["LOCAL_INET2", "LOCAL_INET"]},
        "lan": {"cidr": "192.168.121.0/24", "vlan": 121,
                "gateway": "192.168.121.1", "ec01_ip": "192.168.121.2",
                "ec02_ip": "192.168.121.3"},
    })


def test_display_name_survives_but_ha_peers_use_valid_labels():
    ctx = context("Cycle One")
    for role, peer in (("ec01", "ec02"), ("ec02", "ec01")):
        doc = yaml.safe_load(render_preconfig(ctx, role))
        assert doc["applianceInfo"]["hostname"] == f"CYC1-{role.upper()}"
        ha = doc["deploymentInfo"]["haConfig"]
        assert ha["haPeerHostname"] == f"CYC1-{peer.upper()}"
    assert ctx.name == ctx.manifest["site"]["name"] == "Cycle One"
    assert ctx.title == "Cycle One"


@pytest.mark.parametrize("name", ["A_B", "A.B", "École", "-East", "West-", "x" * 59])
def test_invalid_label_uses_site_code(name):
    assert context(name).hostnames["ec01"] == "CYC1-EC01"
    assert context(name, "CYC2").vex_hostname == "CYC2-vEX"


@pytest.mark.parametrize("name", ["CycleOne", "Spring-Taylor", "A", "x" * 58])
def test_valid_identity_is_unchanged(name):
    ctx = context(name)
    assert ctx.hostnames == {"ec01": f"{name}-EC01", "ec02": f"{name}-EC02"}
    assert ctx.vex_hostname == f"{name}-vEX"


def test_eve_matches_console_and_switch_identity(tmp_path):
    ctx = context("Cycle One")
    ctx.source_lab = tmp_path / "source.unl"
    ctx.source_lab.write_text(
        '<lab name="Yoder-Taylor"><topology><nodes>'
        '<node id="1" name="yoder-taylor-ecv01"/>'
        '<node id="2" name="Yoder-Taylor-vEX"/>'
        '</nodes></topology></lab>'
    )
    nodes = ctx.identity_plan()["nodes"]
    assert nodes[0]["new_name"] == "cyc1-ecv01"
    assert nodes[1]["new_name"] == ctx.vex_hostname == "CYC1-vEX"
    assert ctx.matches_console_site(nodes[0]["new_name"])
    assert not ctx.matches_console_site("othercyc1-ecv01")
    assert not ctx.matches_console_site("cyc1-other-ecv01")
