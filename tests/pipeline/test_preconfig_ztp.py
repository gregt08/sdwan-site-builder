"""Issue #19 — preconfig ZTP lane: YAML render, form data, lane gating.

Everything here is the dry-run artifact a live stage would POST: the
rendered YAML is validated with PyYAML, the base64 ``configData`` is
asserted to round-trip, and the lane gating (wizard vs ``preconfig_ztp``)
is exercised through the real CLI.  No network, no secrets — the autouse
socket guard in ``tests/pipeline/conftest.py`` enforces the first.
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline import build_site  # noqa: E402
from pipeline.ctx import Appliance, BuildContext  # noqa: E402
from pipeline.manifest import LANES, load_manifest  # noqa: E402
from pipeline.stages import (  # noqa: E402
    DECLARATIVE_STAGES,
    OPT_IN_STAGES,
    STAGE_ORDER,
    StageIO,
    ZTP_LANE_STAGES,
    preconfig_ztp,
    stages_for_lane,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_LAB = REPO_ROOT / "tests" / "fixtures" / "spr1" / "Yoder-Taylor.unl"

#: The wizard lane's proven run order — eve_start + ecv_register joined it
#: with the scripted EC-V activation work (#33 real-world follow-up).
WIZARD_STAGES: list[str] = [
    "eve_lab", "eve_start", "ecv_register", "orch_group", "orch_deploy",
    "orch_extras", "mist_site", "console_plan", "verify",
]


def fixture_manifest(deployment_type: str = "edge_ha",
                     **overrides: Any) -> dict[str, Any]:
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
        "edge_ha": deployment_type == "edge_ha",
        "deployment_type": deployment_type,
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
    if deployment_type == "traditional_ha":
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
    return manifest


def make_ctx(deployment_type: str = "edge_ha", **overrides: Any) -> BuildContext:
    return BuildContext.from_manifest(
        fixture_manifest(deployment_type, **overrides), source_lab=FIXTURE_LAB
    )


def write_manifest(tmp_path: Path, manifest: dict[str, Any],
                   name: str = "manifest.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


# ------------------------------------------------------------- lane contract
def test_stages_for_lane_contract() -> None:
    """Wizard keeps its 9 stages; preconfig_ztp is the EXPLICIT
    preconfig-only tuple (orch_group ahead of ecv_register, mac_assign
    added, orch_deploy / orch_extras out, upgrade opt-in out)."""
    assert list(stages_for_lane("wizard")) == WIZARD_STAGES
    assert set(stages_for_lane("wizard")).isdisjoint(DECLARATIVE_STAGES)
    # [ZTP preconfig-only lane, Greg 2026-12-11] the default lane is an
    # explicit tuple: preconfig does everything except MAC assignment,
    # Mist and SSE, so orch_deploy / orch_extras left it and mac_assign
    # joined it — IMMEDIATELY after eve_start, before ecv_register.
    ztp = list(stages_for_lane("preconfig_ztp"))
    assert ztp == list(ZTP_LANE_STAGES)
    assert ztp.index("orch_group") == ztp.index("ecv_register") - 1
    assert ztp.index("mac_assign") == ztp.index("eve_start") + 1
    assert ztp.index("mac_assign") < ztp.index("ecv_register")
    assert "orch_deploy" not in ztp and "orch_extras" not in ztp
    # [ZTP lane redesign v2, Greg 2026-12-09: "first build out the
    # preconfig, then create the eve lab, then start it, then apply
    # preconfig upon discovery"] the staged rows exist BEFORE the lab
    # boots; with autoApply=true the orch applies them at discovery
    assert ztp[0] == "preconfig_ztp"
    assert ztp.index("preconfig_ztp") < ztp.index("eve_lab")
    assert ztp.index("preconfig_ztp") < ztp.index("orch_group")
    assert "appliance_upgrade" not in ztp  # Greg 2026-12-13: the preconfig
    # YAML owns the upgrade; the stage stays OPT_IN as the recovery tool
    assert "appliance_upgrade" not in stages_for_lane("wizard")
    # unknown/absent lane -> wizard set (historical manifests keep building)
    assert list(stages_for_lane(None)) == WIZARD_STAGES
    assert list(stages_for_lane("nonsense")) == WIZARD_STAGES


def test_ctx_lane_defaults_to_ztp_and_lands_in_plan(tmp_path: Path) -> None:
    # [Greg 2026-12-10] "All should use the same lane" — the zero-touch
    # ZTP lane is THE default everywhere (wizard stays an explicit
    # opt-in only).
    default_ctx = BuildContext.from_manifest(fixture_manifest(),
                                             source_lab=FIXTURE_LAB)
    assert default_ctx.lane == "preconfig_ztp"
    assert default_ctx.to_plan()["deployment_lane"] == "preconfig_ztp"

    wizard_ctx = make_ctx(deployment_lane="wizard")
    assert wizard_ctx.lane == "wizard"
    assert wizard_ctx.to_plan()["deployment_lane"] == "wizard"

    # an invalid value never reaches the stages: falls back to ztp
    odd = BuildContext.from_manifest(fixture_manifest(deployment_lane="hybrid"),
                                     source_lab=FIXTURE_LAB)
    assert odd.lane == "preconfig_ztp"
    assert set(LANES) == {"wizard", "preconfig_ztp"}


# ------------------------------------------------------------- YAML rendering
#: Interface names per deployment type / appliance (orch_deploy naming).
#: [2026-12-09 edge_ha reshape] the preconfig render stages NO manual HA
#: cross-connect interfaces — haConfig owns them (live probe battery J:
#: cross-connect labels in a haConfig YAML draw 400 "Interface Label of
#: HA Peer must be specified"; the doc shape validates 200).
EXPECTED_INTERFACES: dict[tuple[str, str], list[str]] = {
    ("edge_ha", "ec01"): ["lan0.248", "wan0.92"],
    ("edge_ha", "ec02"): ["lan0.248", "wan0.92"],
    ("traditional_ha", "ec01"): ["lan0.248", "wan0.92", "wan0.93"],
    ("traditional_ha", "ec02"): ["lan0.248", "wan0.92", "wan0.93"],
    ("standalone", "ec01"): ["lan0.248", "wan0.92"],
}

_INTERFACE_KEYS = {
    "interfaceName", "interfaceType", "interfaceComment", "interfaceLabel",
    "ipAddressMask", "nextHop", "segment", "zone", "firewallMode",
    "behindNat", "inboundMaxBandwidth", "outboundMaxBandwidth",
    "addressingMode",
}


def test_rendered_wan_dhcp_shape(tmp_path) -> None:
    """[Live calibration 2026-12-08, Greg directive] the lab WAN bridge
    is SHARED across site labs — a DHCP wan link renders the
    documented preconfig spelling: ``addressingMode: dhcpv4`` with no
    static mask or next hop.
    [2026-12-09 edge_ha reshape] the render carries NO wan1 cross-connect
    entries at all (haConfig owns the HA links)."""
    from pipeline.ctx import WanLink
    ctx = make_ctx(deployment_type="edge_ha",
                  deployment_lane="preconfig_ztp")
    ctx.wan_links = (WanLink(name="LOCAL_INET", vlan=92,
                             subnet="192.168.92.0/24",
                             ec01_ip="192.168.92.30",
                             ec02_ip="192.168.92.31",
                             nexthop="192.168.92.1", dhcp=True),)
    text = preconfig_ztp.render_preconfig(ctx, "ec01")
    doc = yaml.safe_load(text)
    interfaces = doc["deploymentInfo"]["deploymentInterfaces"]
    entry = next(e for e in interfaces if e["interfaceName"] == "wan0.92")
    # [Greg 2026-12-13, EC01 row 55 green] both keys must be PRESENT and
    # EMPTY (null) on a DHCP WAN — the HA apply indexes them
    assert entry["ipAddressMask"] is None
    assert entry["nextHop"] is None
    assert entry["addressingMode"] == "dhcpv4"
    # no manual HA cross-connects — haConfig owns them
    assert not [e for e in interfaces if e["interfaceName"].startswith("wan1.")]


def test_wan_is_always_dhcp_even_when_the_manifest_says_static() -> None:
    """TST1 2026-12-13: preconfig rendered a STATIC WAN on a shared bridge.

    A manifest (or site record) declaring static WAN addressing must not
    be able to produce one: the lab bridge is shared, so this lane always
    DHCPs.  The regression is expressed at the renderer, where the
    decision actually belongs.
    """
    from pipeline.ctx import WanLink
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.wan_links = (WanLink(name="LOCAL_INET", vlan=92,
                             subnet="192.168.92.0/24",
                             ec01_ip="192.168.92.30",
                             ec02_ip="192.168.92.31",
                             nexthop="192.168.92.1", dhcp=False),)
    entry = next(
        intf for intf in yaml.safe_load(
            preconfig_ztp.render_preconfig(ctx, "ec01")
        )["deploymentInfo"]["deploymentInterfaces"]
        if intf["interfaceName"] == "wan0.92"
    )
    assert entry["addressingMode"] == "dhcpv4", entry
    assert entry["ipAddressMask"] is None
    assert entry["nextHop"] is None


def test_manifest_without_interface_rows_renders_a_dhcp_wan() -> None:
    """The UI submits no ``interfaces`` rows — the lane still DHCPs."""
    from pipeline.ctx import DEFAULT_WAN_LINKS
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest.pop("interfaces", None)
    ctx.wan_links = DEFAULT_WAN_LINKS
    entry = next(
        intf for intf in yaml.safe_load(
            preconfig_ztp.render_preconfig(ctx, "ec01")
        )["deploymentInfo"]["deploymentInterfaces"]
        if intf["interfaceName"] == "wan0.92"
    )
    assert entry["addressingMode"] == "dhcpv4", entry
    assert entry["ipAddressMask"] is None


@pytest.mark.parametrize(
    "deployment_type,appliance",
    [
        ("edge_ha", "ec01"), ("edge_ha", "ec02"),
        ("traditional_ha", "ec01"), ("traditional_ha", "ec02"),
        ("standalone", "ec01"),
    ],
)
def test_rendered_yaml_is_valid_and_shaped(
    deployment_type: str, appliance: Appliance,
) -> None:
    """Both appliances, standalone and traditional_ha: valid YAML, right shape."""
    ctx = make_ctx(deployment_type, deployment_lane="preconfig_ztp")
    text = preconfig_ztp.render_preconfig(ctx, appliance)
    doc = yaml.safe_load(text)  # must parse as YAML
    assert isinstance(doc, dict)
    # overlays ARE part of the template (VSG: no overlays -> no tunnels)
    assert (doc.get("businessIntentOverlays") or {}).get("overlays")

    # ------------------------------------------------------ applianceInfo
    info = doc["applianceInfo"]
    assert info["hostname"] == f"Spring-Taylor-{appliance.upper()}"
    assert info["group"] == "Spring"            # group-create.json name
    # [Greg 2026-12-09] applianceInfo.site is the CODE, matching the
    # fleet's orch rows (YOD1/SPR1/SUN1/TOW1) — never the long name.
    assert info["site"] == "SPR1"
    assert info["networkRole"] == "non-hub"
    assert info["region"] == "NorthAmerica"
    loc = info["location"]
    assert loc["address"] == "1701 E Mossy Oaks Rd, Spring, TX 77389"
    assert loc["country"] == "US"
    assert isinstance(loc["latitude"], float) and isinstance(loc["longitude"], float)
    assert set(info["contact"]) == {"name", "email", "phoneNumber"}

    # --------------------------------------------------- deploymentInfo
    deployment = doc["deploymentInfo"]
    # [live 2026-12-08] the validator accepts only inline-router
    # [live probe 2026-12-11, both ORO1 renders] and still REFUSES
    # shapeInboundTraffic — HTTP 400 "YAML invalid, Unrecognized field:
    # \"shapeInboundTraffic\"" — so the VSG's field stays deliberately
    # unrendered on this orch (the same verdict as the 2026-12-08
    # calibration).
    assert deployment["deploymentMode"] == "inline-router"
    assert "shapeInboundTraffic" not in deployment
    # [VSG 085 + orch field reference] the IPsec UDP port must be UNIQUE
    # per Edge HA peer — both ORO1 boxes defaulted to 12000 in the
    # 2026-12-11 run and the UI showed duplicate ports (finding #2).
    # [live probe 2026-12-11] the field validates 200 on this orch.
    assert deployment["ipsecUdpPort"] == preconfig_ztp.IPSEC_UDP_PORTS[appliance]
    interfaces = deployment["deploymentInterfaces"]
    assert [i["interfaceName"] for i in interfaces] == EXPECTED_INTERFACES[
        (deployment_type, appliance)
    ]
    for intf in interfaces:
        assert set(intf) <= _INTERFACE_KEYS, set(intf) - _INTERFACE_KEYS
        assert intf["behindNat"] == "none"
        # a DHCP WAN carries the mask KEY empty (present, None) by design —
        # it must never carry a static address on the shared bridge
        if intf.get("addressingMode") == "dhcpv4":
            assert intf["ipAddressMask"] is None
        else:
            assert intf["ipAddressMask"]
        if intf["interfaceType"] == "lan":
            assert intf["zone"] == "Trusted"
            assert intf["segment"] == "Default"
            assert "inboundMaxBandwidth" not in intf  # LAN is not shaped
            assert "nextHop" not in intf
        else:
            assert intf["zone"] == "Untrusted"
            # [Greg finding #1, VSG 085] WAN firewallMode is
            # statefulSNAT — never 'all' (the applied ORO1 result
            # showed the wrong mode).
            assert intf["firewallMode"] == "statefulSNAT"
    with_bw = [i for i in interfaces if "inboundMaxBandwidth" in i]
    assert all(i["inboundMaxBandwidth"] == 500000 for i in with_bw)
    assert all(i["outboundMaxBandwidth"] == 100000 for i in with_bw)
    # [live 2026-12-09, ship validation] the edge_ha totals count ONLY
    # the real WAN — the HA cross-connects are haConfig-owned now (the
    # validator rejects cross-connect labels in a haConfig YAML), so
    # edge_ha shapes exactly like standalone: one shaped wan0 entry.
    if deployment_type == "standalone":
        counted = 1
        assert len(with_bw) == 1
    elif deployment_type == "traditional_ha":
        counted = 2
        assert len(with_bw) == 2  # one per WAN label
    else:
        counted = 1
        assert len(with_bw) == 1  # the real WAN only — no cross-connects
    assert deployment["totalInboundBandwidth"] == 500000 * counted
    assert deployment["totalOutboundBandwidth"] == 100000 * counted

    # ------------------------------------------ template groups / routes / licensing
    assert doc["templateGroups"]["groups"] == [
        "Default Template Group", "SEC", "PEER-PRIORITY",
    ]
    # [Live 2026-12-10, ORO1 rows 11/12] NO local-routes section at
    # all: this orch's preconfig apply path cannot express a local
    # route for a directly-connected subnet (every form fails the
    # routes section — see _local_route_entries); only the ABSENT
    # section applies green, and the working Spring reference carries
    # zero configured local routes.
    assert "segmentLocalRoutes" not in doc
    assert "localRoutes" not in doc  # top-level form deliberately unused
    licensing = doc["ecLicensing"]
    assert licensing == {
        "useDefaultAccount": True,
        "bandwidthLevel": "unlimited",
        "boost": 0,
        "ecFeatureLicenses": [
            {"featureKey": "adv_sec_unlimited", "featureEnable": True},
        ],
    }


@pytest.mark.parametrize(
    "bandwidth,expected",
    [(50_000, 50_000), (200_000, 200_000), (500_000, 500_000),
     (1_000_000, 1_000_000), (2_000_000, 2_000_000),
     (1_000_000_000, "unlimited"), (190_000, 200_000)],
)
def test_license_bandwidth_uses_closest_documented_value(
    bandwidth: int, expected: int | str,
) -> None:
    ctx = make_ctx(base_license_tier={"display": "Advanced",
                                      "bandwidth": bandwidth})
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    assert doc["ecLicensing"]["bandwidthLevel"] == expected


@pytest.mark.parametrize(
    "enabled,expected",
    [
        (True, [{"featureKey": "adv_sec_unlimited", "featureEnable": True}]),
        (False, None),
    ],
)
def test_advanced_security_feature_license_render(
    enabled: bool, expected: list[dict[str, Any]] | None,
) -> None:
    ctx = make_ctx(advanced_security_license=enabled)
    licensing = yaml.safe_load(
        preconfig_ztp.render_preconfig(ctx, "ec01")
    )["ecLicensing"]
    assert licensing["ecFeatureLicenses"] == expected


# ------------------------------------------- Edge HA haConfig (2026-12-09)
def test_vsg_alignment_sections_render() -> None:
    """[Greg 2026-12-11 live UI review + VSG 085 pre-configuration] the
    render halves of his findings: a UNIQUE ``ipsecUdpPort`` per Edge HA
    peer (12010/12020 — the VSG HA rule), ``idsIpsConfig`` carrying the
    manifest's ``ids_mode`` in the orch's own enum, and
    ``appExpressGroups`` carrying orch_extras' four groups.  The
    proven omissions stay omitted: management IP is DHCP and the
    loopback is auto-assigned (Greg's directives), so neither section
    is ever rendered.  [live probe 2026-12-11] both ORO1 renders of this
    exact content answered HTTP 200 on
    ``POST /gms/appliance/preconfiguration/validate``."""
    from pipeline.stages.orch_extras import APPEXPRESS_GROUPS

    ctx = make_ctx("edge_ha", deployment_lane="preconfig_ztp")
    docs = {app: yaml.safe_load(preconfig_ztp.render_preconfig(ctx, app))
            for app in ("ec01", "ec02")}
    ports = {app: docs[app]["deploymentInfo"]["ipsecUdpPort"] for app in docs}
    assert ports == {"ec01": 12010, "ec02": 12020}   # VSG Chicago ECE-1/2
    assert len(set(ports.values())) == 2             # unique per peer
    for doc in docs.values():
        # the orch's own section shape (default template, live 2026-12-11)
        assert doc["idsIpsConfig"] == {
            "mode": "IPS-Performant", "profile": "Default",
        }
        assert doc["appExpressGroups"] == list(APPEXPRESS_GROUPS)
        # Greg: management IP is DHCP (NEVER a static managementIp
        # section) and the loopback is assigned automatically
        assert "managementIp" not in doc
        assert "loopbackInterface" not in doc
    # the mode FOLLOWS the manifest bucket — every documented enum value
    for bucket, label in preconfig_ztp.IDS_MODE_LABELS.items():
        ctx_b = make_ctx("edge_ha", deployment_lane="preconfig_ztp",
                         ids_mode=bucket)
        ids = yaml.safe_load(
            preconfig_ztp.render_preconfig(ctx_b, "ec01"))["idsIpsConfig"]
        assert ids["mode"] == label and ids["profile"] == "Default"


def test_edge_ha_renders_ha_config() -> None:
    """[Live-validated 2026-12-09, ship probe SHIP-ec01/ec02 -> 200]
    the edge_ha YAML nests deploymentInfo.haConfig: peered by
    HOSTNAME (an EC-V serial is portal-assigned, never stageable), the
    four NOTE fields identical on both peers, and haPeerInterfaceInfo
    carrying the PEER's own WAN label alone."""
    ctx = make_ctx("edge_ha", deployment_lane="preconfig_ztp")
    docs = {app: yaml.safe_load(preconfig_ztp.render_preconfig(ctx, app))
            for app in ("ec01", "ec02")}
    for app, doc in docs.items():
        ha = doc["deploymentInfo"]["haConfig"]
        peer = "ec02" if app == "ec01" else "ec01"
        assert ha["haPeerHostname"] == ctx.hostnames[peer]
        assert "haPeerSerial" not in ha  # EC-V: serial is portal-assigned
        assert ha["haIpPool"] == "169.254.1.0/24"
        assert ha["haSubnetMask"] == 30
        assert ha["haVlanStart"] == 100
        assert ha["haInterface"] == "wan1"
        # peer-owns model: the PEER's primary WAN label alone
        peer_primary = ctx.wan_labels(peer)[0]
        assert [e["interfaceLabel"] for e in ha["haPeerInterfaceInfo"]] == [
            peer_primary]
        entry = ha["haPeerInterfaceInfo"][0]
        assert entry["outbound"] == 100000
        assert entry["inbound"] == 500000
        assert entry["segment"] == "Default"
    # the four NOTE fields must read IDENTICALLY on both peers
    for field in ("haIpPool", "haSubnetMask", "haVlanStart", "haInterface",
                  "haInterfaceOrder"):
        assert (docs["ec01"]["deploymentInfo"]["haConfig"][field]
                == docs["ec02"]["deploymentInfo"]["haConfig"][field])
    assert docs["ec01"]["deploymentInfo"]["haConfig"]["haInterfaceOrder"] \
        == "LOCAL_INET,LOCAL_INET2"
    # and the peer hostnames cross
    assert (docs["ec01"]["deploymentInfo"]["haConfig"]["haPeerHostname"]
            != docs["ec02"]["deploymentInfo"]["haConfig"]["haPeerHostname"])


def test_edge_ha_same_order_labels_still_render_two_distinct() -> None:
    """[Live 2026-12-10, ALP1 build 0a88d399] both appliances' label
    lists saved in the SAME order must not degenerate haInterfaceOrder
    to one label — the orch validator refuses a peer-less order
    ("Interface Label of HA Peer must be specified").  The render picks
    each side's first label NOT already taken, and the peer-info label
    is that same pick."""
    manifest = fixture_manifest()
    manifest["wan_labels"]["ec02"] = ["LOCAL_INET", "LOCAL_INET2"]
    ctx = make_ctx(**{})
    for key, value in manifest.items():
        ctx.manifest[key] = value
    ctx.manifest["wan_labels"] = manifest["wan_labels"]
    from pipeline.stages import preconfig_ztp as stage
    ha = stage._ha_config(ctx, "ec01")
    assert ha is not None
    assert ha["ha_interface_order"] == "LOCAL_INET,LOCAL_INET2"
    assert ha["ha_peer_interface_info"][0]["interface_label"] == \
        "LOCAL_INET2"
    # identical on both sides (NOTE-field contract)
    ha2 = stage._ha_config(ctx, "ec02")
    assert ha2["ha_interface_order"] == ha["ha_interface_order"]


def test_edge_ha_single_shared_label_refuses_loudly() -> None:
    """A pair with literally ONE shared label cannot form an HA order —
    refuse locally with the fix in the message, never render-and-400."""
    manifest = fixture_manifest()
    manifest["wan_labels"]["ec01"] = ["LOCAL_INET"]
    manifest["wan_labels"]["ec02"] = ["LOCAL_INET"]
    ctx = make_ctx(**{})
    for key, value in manifest.items():
        ctx.manifest[key] = value
    from pipeline.stages import preconfig_ztp as stage
    with pytest.raises(ValueError) as excinfo:
        stage._ha_config(ctx, "ec01")
    assert "DISTINCT WAN labels" in str(excinfo.value)


def test_edge_ha_single_wan_order_names_only_that_wan() -> None:
    """One WAN interface per box -> haInterfaceOrder holds exactly one label.

    [Live 2026-12-12, clean cold run rows 53/54 -> 51.NE/52.NE] the HA engine
    indexes haInterfaceOrder against THIS appliance's deploymentInterfaces
    WAN list: the pair-canonical "LOCAL_INET,LOCAL_INET2" on a single-WAN box
    died with `Failed to apply deployment : Index 1 out of bounds for
    length 1`.  The order must never be longer than the box's own WAN list.
    """
    manifest = fixture_manifest()
    manifest["wan_labels"]["ec01"] = ["LOCAL_INET"]
    manifest["wan_labels"]["ec02"] = ["LOCAL_INET2"]
    ctx = make_ctx(**{})
    for key, value in manifest.items():
        ctx.manifest[key] = value
    from pipeline.stages import preconfig_ztp as stage

    ec01 = stage._ha_config(ctx, "ec01")
    ec02 = stage._ha_config(ctx, "ec02")
    assert ec01 is not None and ec02 is not None
    assert ec01["ha_interface_order"] == "LOCAL_INET,LOCAL_INET2"
    assert ec02["ha_interface_order"] == "LOCAL_INET,LOCAL_INET2"
    # the peer still rides haPeerInterfaceInfo, one entry, the OTHER box's label
    assert [i["interface_label"] for i in ec01["ha_peer_interface_info"]] == ["LOCAL_INET2"]
    assert [i["interface_label"] for i in ec02["ha_peer_interface_info"]] == ["LOCAL_INET"]


@pytest.mark.parametrize("deployment_type", ["traditional_ha", "standalone"])
def test_non_edge_ha_has_no_ha_config(deployment_type: str) -> None:
    """haConfig is the Edge HA section — traditional_ha and standalone
    renders must not carry it (and keep no cross-connect entries)."""
    ctx = make_ctx(deployment_type, deployment_lane="preconfig_ztp")
    for appliance in ctx.appliances:
        doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, appliance))
        assert "haConfig" not in doc["deploymentInfo"]
        assert not [e for e in doc["deploymentInfo"]["deploymentInterfaces"]
                    if e["interfaceName"].startswith("wan1.")]


def test_manifest_overlays_render_when_present() -> None:
    """[Live 2026-12-09, control variant A -> 200] a manifest carrying
    business_intent_overlays renders the businessIntentOverlays section
    (the VSG: without overlays the gateway builds NO tunnels)."""
    ctx = make_ctx("edge_ha", deployment_lane="preconfig_ztp",
                   business_intent_overlays=[
                       "RealTime", "CriticalApps", "BulkApps", "DefaultOverlay"])
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    assert doc["businessIntentOverlays"]["overlays"] == [
        "RealTime", "CriticalApps", "BulkApps", "DefaultOverlay"]


def test_manifest_lan_dhcp_renders_dhcpinfo_with_failover() -> None:
    """[Live 2026-12-13, rows 56/57 applied GREEN on both peers]

    ``manifest.lan_dhcp`` renders ``deploymentInfo.dhcpInfo`` — a SIBLING of
    ``haConfig``, not a child of an interface entry — and an Edge HA pair
    carries ``dhcpHA`` with mirrored roles and the SAME foRelationshipName.
    """
    ctx = make_ctx("edge_ha", deployment_lane="preconfig_ztp", lan_dhcp={
        "enabled": True,
        "interface": "lan0.248",
        "network": "192.168.248.0/24",
        "start": "192.168.248.100",
        "end": "192.168.248.200",
        "dns": ["1.1.1.1", "8.8.8.8"],
        "default_lease": 3600,
        "maximum_lease": 7200,
        "ha_failover": True,
    }, vrrp={
        "instances": [{"side": "lan", "vlan": 248,
                       "vip": "192.168.248.1", "group": 248}],
        "ec01_priority": 200, "ec02_priority": 128,
    })
    ec01 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    ec02 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
    d1 = ec01["deploymentInfo"]
    d2 = ec02["deploymentInfo"]
    assert "dhcpInfo" in d1, "dhcpInfo must be a sibling of deploymentInterfaces/haConfig"
    entry1, entry2 = d1["dhcpInfo"][0], d2["dhcpInfo"][0]
    assert entry1["dhcpInterfaceName"] == "lan0.248"
    assert entry1["dhcpType"] == "server"
    assert entry1["startIpAddress"] == "192.168.248.100"
    assert entry1["endIpAddress"] == "192.168.248.200"
    assert entry1["dnsServers"] == ["1.1.1.1", "8.8.8.8"]
    assert entry1["dhcpHA"]["dhcpFailoverRole"] == "primary"
    assert entry2["dhcpHA"]["dhcpFailoverRole"] == "secondary"
    # mirrored peer addresses + one shared relationship name
    # with VRRP in the manifest the DHCP gateway is the SHARED VIP on both
    # peers, so the failover peer addresses are the members' own IPs
    assert entry1["gatewayIpAddress"] == entry2["gatewayIpAddress"] == "192.168.248.1"
    assert entry1["dhcpHA"]["ipAddress"] != entry2["dhcpHA"]["ipAddress"]
    assert entry1["dhcpHA"]["peerIpAddress"] == entry2["dhcpHA"]["ipAddress"]
    assert entry2["dhcpHA"]["peerIpAddress"] == entry1["dhcpHA"]["ipAddress"]
    assert entry1["dhcpHA"]["foRelationshipName"] == entry2["dhcpHA"]["foRelationshipName"]


def test_no_lan_dhcp_manifest_key_still_renders_dhcpinfo() -> None:
    """INVERTED 2026-12-13 (TST1/ORO1): absence used to mean "no LAN DHCP".

    Every site built from the Site Builder carries no ``lan_dhcp`` key, so
    the old behaviour shipped sites whose LAN handed out nothing.  Absence
    now means enabled-with-defaults; only ``enabled: false`` opts out.
    """
    ctx = make_ctx("edge_ha", deployment_lane="preconfig_ztp")
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    assert doc["deploymentInfo"]["dhcpInfo"]


# -------------------------------------------------- form data / base64 round-trip
@pytest.mark.parametrize(
    "deployment_type,appliance",
    [
        ("edge_ha", "ec01"), ("edge_ha", "ec02"),
        ("traditional_ha", "ec01"), ("standalone", "ec01"),
    ],
)
def test_config_data_base64_round_trips(
    deployment_type: str, appliance: Appliance,
) -> None:
    """configData decodes byte-for-byte back to the rendered YAML text."""
    ctx = make_ctx(deployment_type, deployment_lane="preconfig_ztp")
    text = preconfig_ztp.render_preconfig(ctx, appliance)

    validate = preconfig_ztp.build_validate_artifact(ctx, appliance, text)
    create = preconfig_ztp.build_create_artifact(ctx, appliance, text)
    assert validate["method"] == create["method"] == "POST"
    assert validate["path"] == "/gms/appliance/preconfiguration/validate"
    assert create["path"] == "/gms/appliance/preconfiguration"
    assert validate["content_type"] == create["content_type"] == (
        "application/json"
    )
    assert validate["yaml_artifact"] == create["yaml_artifact"] == (
        f"preconfig-{appliance}.yaml"
    )

    for artifact in (validate, create):
        form = artifact["data"]
        assert set(form) == set(preconfig_ztp.FORM_FIELDS)
        decoded = base64.b64decode(form["configData"]).decode("utf-8")
        assert decoded == text
        assert yaml.safe_load(decoded) == yaml.safe_load(text)
        # [2026-12-09 zero-touch] autoApply=true: the orch applies the
        # tag-matched row at discovery (Greg: "apply preconfig upon
        # discovery") — live evidence: false rows were never applied
        # by approval alone (build c0844a20 readbacks).
        assert form["autoApply"] is True
        assert form["name"] == ctx.hostnames[appliance]
        assert form["serialNum"] == "" and form["tag"] == ""
        assert f"lane={ctx.lane}" in form["comment"]
    assert "autoApply=true" in create["note"]


def test_preconfig_stage_writes_yaml_and_form_artifacts(tmp_path: Path) -> None:
    ctx = make_ctx("edge_ha", deployment_lane="preconfig_ztp")
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = preconfig_ztp.run(ctx, io)
    assert result.ok, result.summary
    assert "WARNING:" in result.summary
    assert "base_license_tier.display='Unlimited'" in result.summary
    assert result.artifacts == [
        "preconfig-ec01.yaml", "preconfig-validate-ec01.json",
        "preconfig-create-ec01.json",
        "preconfig-ec02.yaml", "preconfig-validate-ec02.json",
        "preconfig-create-ec02.json",
    ]
    for name in result.artifacts:
        assert (io.out_dir / name).is_file()
    text = (io.out_dir / "preconfig-ec01.yaml").read_text(encoding="utf-8")
    assert yaml.safe_load(text)["applianceInfo"]["hostname"] == "Spring-Taylor-EC01"
    # dhcpInfo is LIVE-REJECTED by the orch validator (run 3395986f),
    # and [Greg 2026-12-11 — "the preconfig doesn't need a VRRP ipsla"]
    # the vrrp: / ipSlaRule: sections are OUT of the YAML entirely
    # (checked on the PARSED doc: the comments explain the removal).
    assert "dhcpInfo:" in text
    doc = yaml.safe_load(text)
    # [Greg 2026-12-13: "the edge connects are missing vrrp config"] VRRP is a
    # supported top-level section again and renders whenever the manifest
    # carries instances; ipSlaRule stays out (the preconfig needs no ipsla).
    manifest = fixture_manifest()
    vrrp_cfg = manifest.get("vrrp") or {}
    if vrrp_cfg.get("instances"):
        entries = doc["vrrp"]["vrrpEntries"]
        assert entries and entries[0]["groupId"]
        assert entries[0]["interfaceName"].startswith(("lan0", "wan0"))
    else:
        assert "vrrp" not in doc
    assert "ipSlaRule" not in doc
    artifact = json.loads(
        (io.out_dir / "preconfig-create-ec01.json").read_text(encoding="utf-8")
    )
    assert artifact["base_license_tier"] == {
        "display": "Unlimited", "bandwidthLevel": "unlimited",
    }


# ------------------------------------------------------------------ CLI lanes
def _run_cli(tmp_path: Path, manifest: dict[str, Any], *extra: str,
             out_name: str = "out") -> tuple[int, dict[str, Any], set[str]]:
    manifest_path = write_manifest(tmp_path, manifest, f"{out_name}.json")
    out = tmp_path / out_name
    code = build_site.main([
        "--manifest", str(manifest_path),
        "--out", str(out),
        "--seed", "none",  # SPR1/248 are in the live seed (golden replay)
        *extra,
    ])
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    produced = {p.name for p in out.iterdir()}
    return code, report, produced


def test_default_wizard_run_stages_unchanged(tmp_path: Path) -> None:
    """The EXPLICIT wizard run must keep the exact wizard-lane stages +
    artifacts (the 9-stage golden run: the pre-#19 stages plus
    eve_start + ecv_register, which joined the lane with #33).
    [2026-12-10] the wizard lane is no longer the default — this guard
    pins its contract as an explicit opt-in."""
    code, report, produced = _run_cli(tmp_path, fixture_manifest(),
                                      "--lane", "wizard")
    assert code == 0, report
    assert report["ok"] is True
    assert report["deployment_lane"] == "wizard"
    assert report["stages_run"] == WIZARD_STAGES
    # wizard lane: no preconfig artifacts, no Mist switch template artifacts,
    # but the wizard envelopes are still written
    assert not [n for n in produced if n.startswith("preconfig-")]
    assert not [n for n in produced if n.startswith("mist-switch-template")]
    assert not [n for n in produced if n.startswith("mist-site-vars")]
    assert {"wizard-ec01.json", "wizard-ec02.json", "deploy-ec01.json",
            "deploy-ec02.json", "vrrp-ec01.json", "vrrp-ec02.json",
            "cluster-init.json"} <= produced
    plan = json.loads((tmp_path / "out" / "plan.json").read_text(encoding="utf-8"))
    assert plan["deployment_lane"] == "wizard"


def test_wizard_run_console_runbook_matches_golden(tmp_path: Path) -> None:
    """Review MINOR-3: byte-pin the EXPLICIT wizard lane's console runbook
    against a committed golden so lane-conditional annotations (issue #20
    fallback label) can never silently leak into the proven output.
    [2026-12-10] pinned to the explicit wizard lane (the ztp lane is the
    default now and its runbook carries the fallback annotation)."""
    import base64

    _, _, produced = _run_cli(tmp_path, fixture_manifest(), "--lane", "wizard")
    assert "console-runbook.json" in produced
    golden = Path(__file__).parents[1] / "fixtures" / "spr1" / \
        "console-runbook-wizard.json"
    runbook = (tmp_path / "out" / "console-runbook.json").read_text(
        encoding="utf-8")
    assert runbook == golden.read_text(encoding="utf-8"), \
        "default wizard console-runbook.json drifted from golden"
    # the fallback annotation belongs to the preconfig lane only
    assert "fallback_for" not in runbook


def test_preconfig_artifact_files_round_trip(tmp_path: Path) -> None:
    """Review MINOR-4: the WRITTEN validate/create artifacts must carry
    configData that base64-decodes to the WRITTEN YAML bytes — verified
    at file level for every appliance and deployment type."""
    import base64

    for deployment_type in ("edge_ha", "traditional_ha"):
        for appliance in ("ec01", "ec02"):
            out = tmp_path / f"{deployment_type}-{appliance}"
            _run_cli(tmp_path, fixture_manifest(deployment_type),
                     "--lane", "preconfig_ztp", out_name=out.name)
            yaml_bytes = (out / f"preconfig-{appliance}.yaml").read_bytes()
            for kind in ("validate", "create"):
                art = json.loads(
                    (out / f"preconfig-{kind}-{appliance}.json").read_text(
                        encoding="utf-8"))
                data = art["data"]["configData"]
                assert base64.b64decode(data) == yaml_bytes, \
                    f"{kind}/{deployment_type}/{appliance}: configData " \
                    "does not decode to the written YAML"
                assert art["data"]["autoApply"] is True  # zero-touch apply


def test_preconfig_lane_run_artifacts(tmp_path: Path) -> None:
    """preconfig_ztp lane: all stages, YAML staged, wizard-*.json omitted."""
    manifest = fixture_manifest(deployment_lane="preconfig_ztp")
    code, report, produced = _run_cli(tmp_path, manifest, out_name="ztp")
    assert code == 0, report
    assert report["ok"] is True
    assert report["deployment_lane"] == "preconfig_ztp"
    # the lane is the EXPLICIT preconfig-only tuple (orch_deploy /
    # orch_extras are out; mac_assign is in)
    assert report["stages_run"] == list(ZTP_LANE_STAGES)

    # declarative artifacts present
    assert {"preconfig-ec01.yaml", "preconfig-ec02.yaml",
            "preconfig-validate-ec01.json", "preconfig-create-ec01.json",
            "preconfig-validate-ec02.json", "preconfig-create-ec02.json",
            "mist-switch-template.json", "mist-site-vars.json",
            "mist-switch-template-assign.json"} <= produced
    # wizard envelopes omitted; everything else shared stays
    assert "wizard-ec01.json" not in produced
    assert "wizard-ec02.json" not in produced
    assert {"mac-assign.json", "console-runbook.json",
            "mist-switch-template.json"} <= produced
    # [ZTP preconfig-only lane] orch_deploy is OUT of the lane: no
    # deployment / vrrp / cluster envelopes, and the wizard envelopes
    # (also orch_deploy's) never appear either.
    for gone in ("deploy-ec01.json", "deploy-ec02.json",
                 "vrrp-ec01.json", "vrrp-ec02.json", "cluster-init.json"):
        assert gone not in produced


def test_lane_cli_override_wins_over_manifest(tmp_path: Path) -> None:
    """--lane flips a wizard manifest to preconfig_ztp and back."""
    code, report, produced = _run_cli(
        tmp_path, fixture_manifest(), "--lane", "preconfig_ztp",
        out_name="forced-ztp",
    )
    assert code == 0, report
    assert report["deployment_lane"] == "preconfig_ztp"
    assert report["stages_run"] == list(ZTP_LANE_STAGES)
    assert "preconfig-ec01.yaml" in produced and "wizard-ec01.json" not in produced

    code, report, produced = _run_cli(
        tmp_path, fixture_manifest(deployment_lane="preconfig_ztp"),
        "--lane", "wizard", out_name="forced-wizard",
    )
    assert code == 0, report
    assert report["deployment_lane"] == "wizard"
    assert report["stages_run"] == WIZARD_STAGES
    assert "wizard-ec01.json" in produced
    assert not [n for n in produced if n.startswith("preconfig-")]


def test_bad_lane_rejected(tmp_path: Path) -> None:
    """--lane validates against LANES (exit 2, like a bad manifest)."""
    manifest_path = write_manifest(tmp_path, fixture_manifest())
    out = tmp_path / "out"
    assert build_site.main([
        "--manifest", str(manifest_path), "--out", str(out),
        "--lane", "turbo", "--seed", "none",
    ]) == 2
    # an invalid manifest lane is rejected by validation, not silently used
    bad = fixture_manifest(deployment_lane="turbo")
    bad_path = write_manifest(tmp_path, bad, "bad-lane.json")
    from pipeline.manifest import ManifestError
    with pytest.raises(ManifestError) as excinfo:
        load_manifest(bad_path)
    assert "deployment_lane" in excinfo.value.errors


def test_stages_filter_selects_declarative_stages_in_wizard_lane(
    tmp_path: Path,
) -> None:
    """Ratified #19 design: --stages may pick the new stages in ANY lane.
    [2026-12-10] pinned to the explicit wizard lane (the default is ztp)."""
    code, report, produced = _run_cli(
        tmp_path, fixture_manifest(),
        "--lane", "wizard",
        "--stages", "preconfig_ztp,mist_switch_template",
        out_name="filtered",
    )
    assert code == 0, report
    assert report["deployment_lane"] == "wizard"
    assert report["stages_run"] == ["preconfig_ztp", "mist_switch_template"]
    assert {"preconfig-ec01.yaml", "mist-switch-template.json"} <= produced
    assert "SPR1.unl" not in produced  # not the default set


def test_manifest_defaults_give_every_site_vrrp_and_appexpress() -> None:
    """[2026-12-13] a NEW site must not need hand-edited JSON to get the two
    sections Greg called out ("missing vrrp config", "still no appexpress"):
    an edge_ha manifest with no vrrp block derives the LAN VIP from
    lan.gateway, and every site gets the canonical AppExpress groups."""
    from pipeline.manifest import normalize

    raw = {
        "schema_version": 2,
        "site": {"name": "Test-Taylor", "code": "TST1"},
        "lan": {"cidr": "192.168.249.0/24", "vlan": 249,
                "gateway": "192.168.249.1",
                "ec01_ip": "192.168.249.2", "ec02_ip": "192.168.249.3"},
        "deployment_type": "edge_ha",
        "appliance_tags": {"ec01": "TST1-EC01", "ec02": "TST1-EC02"},
    }
    out = normalize(raw)
    instances = out["vrrp"]["instances"]
    assert instances == [{"side": "lan", "vlan": 249,
                          "vip": "192.168.249.1", "group": 249}]
    assert out["vrrp"]["ec01_priority"] == 200
    assert out["vrrp"]["ec02_priority"] == 128
    assert out["app_express_groups"] == [
        "common", "criticalapps", "videoconferencing", "email"]

    # an explicit block always wins over the derived default
    explicit = normalize({**raw, "vrrp": {"instances": [
        {"side": "wan", "vlan": 100, "vip": "10.0.0.1", "group": 4}]},
        "app_express_groups": ["common"]})
    assert explicit["vrrp"]["instances"][0]["vip"] == "10.0.0.1"
    assert explicit["app_express_groups"] == ["common"]


def test_lan_dhcp_is_present_without_a_manifest_block() -> None:
    """TST1/ORO1 2026-12-13: no `lan_dhcp` key meant NO LAN DHCP at all.

    A site's LAN hands out addresses as part of the standard; absence of
    the block must mean "use the defaults", never "off".
    """
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest.pop("lan_dhcp", None)
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    entries = (doc.get("deploymentInfo") or {}).get("dhcpInfo") or []
    assert entries, doc.get("deploymentInfo")
    entry = entries[0]
    assert entry["dhcpInterfaceName"] == f"lan0.{ctx.lan_vlan}"
    assert entry["startIpAddress"].endswith(".100")
    assert entry["endIpAddress"].endswith(".200")
    assert entry["dhcpType"] == "server"


def test_lan_dhcp_defaults_to_the_two_site_dns_servers() -> None:
    """[Greg 2026-12-16] a site with no ``lan_dhcp`` block (BER1's saved
    manifest) hands out the shared lab DNS servers — in order."""
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest.pop("lan_dhcp", None)
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    entry = ((doc.get("deploymentInfo") or {}).get("dhcpInfo") or [])[0]
    assert entry["dnsServers"] == ["192.168.254.2", "192.168.254.1"]


def test_lan_dhcp_explicit_empty_dns_list_stays_empty() -> None:
    """An explicit ``lan_dhcp.dns: []`` must NOT fall through to the
    default: the baseline rendered no dnsServers for that manifest."""
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest["lan_dhcp"] = {"dns": []}
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    entry = ((doc.get("deploymentInfo") or {}).get("dhcpInfo") or [])[0]
    assert "dnsServers" not in entry


def test_lan_dhcp_explicit_null_or_false_dns_stays_empty() -> None:
    """Explicit null / false behave like the baseline: no dnsServers —
    only an ABSENT ``dns`` key takes the LAN_DNS default."""
    for value in (None, False):
        ctx = make_ctx(deployment_lane="preconfig_ztp")
        ctx.manifest["lan_dhcp"] = {"dns": value}
        doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
        entry = ((doc.get("deploymentInfo") or {}).get("dhcpInfo") or [])[0]
        assert "dnsServers" not in entry


def test_lan_dhcp_block_without_dns_key_takes_the_default_on_both_peers() -> None:
    """A present ``lan_dhcp`` block with no ``dns`` key takes the default —
    on both peers of an HA pair and on a traditional HA site too."""
    edge = make_ctx(deployment_lane="preconfig_ztp")
    edge.manifest["lan_dhcp"] = {"start": "192.168.248.110"}
    for appliance in ("ec01", "ec02"):
        doc = yaml.safe_load(preconfig_ztp.render_preconfig(edge, appliance))
        entry = ((doc.get("deploymentInfo") or {}).get("dhcpInfo") or [])[0]
        assert entry["dnsServers"] == ["192.168.254.2", "192.168.254.1"]
    trad = make_ctx("traditional_ha", deployment_lane="preconfig_ztp")
    trad.manifest.pop("lan_dhcp", None)
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(trad, "ec01"))
    entry = ((doc.get("deploymentInfo") or {}).get("dhcpInfo") or [])[0]
    assert entry["dnsServers"] == ["192.168.254.2", "192.168.254.1"]


def test_lan_dhcp_dns_defaults_on_a_standalone_site_too() -> None:
    """BER1 is standalone: same DHCP DNS default, no failover block."""
    ctx = make_ctx("standalone", deployment_lane="preconfig_ztp")
    ctx.manifest.pop("lan_dhcp", None)
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    entry = ((doc.get("deploymentInfo") or {}).get("dhcpInfo") or [])[0]
    assert entry["dnsServers"] == ["192.168.254.2", "192.168.254.1"]
    assert "dhcpHA" not in entry


def _san1_like_ctx(deployment_type: str = "traditional_ha", **overrides: Any):
    """SAN1-shaped traditional HA site: one shared LAN VIP (.1) with own
    addresses .2/.3, VLAN 250."""
    lan = {"cidr": "192.168.250.0/24", "vlan": 250,
           "gateway": "192.168.250.1", "ec01_ip": "192.168.250.2",
           "ec02_ip": "192.168.250.3"}
    vrrp = {"instances": [{"side": "lan", "vlan": 250,
                           "vip": "192.168.250.1", "group": 250}],
            "ec01_priority": 200, "ec02_priority": 128}
    kwargs: dict[str, Any] = {"deployment_lane": "preconfig_ztp",
                              "lan": lan, "vrrp": vrrp}
    kwargs.update(overrides)
    return make_ctx(deployment_type, **kwargs)


def test_traditional_ha_gets_mirrored_dhcp_failover_by_default() -> None:
    """[Greg 2026-12-16] a traditional HA pair (SAN1) shares the pool with
    a mirrored dhcpHA failover pair by default — same pool, reciprocal
    peer addresses, one shared foRelationshipName, shared VIP gateway."""
    ctx = _san1_like_ctx()
    ctx.manifest.pop("lan_dhcp", None)
    ec01 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    ec02 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
    e1 = ec01["deploymentInfo"]["dhcpInfo"][0]
    e2 = ec02["deploymentInfo"]["dhcpInfo"][0]
    for e in (e1, e2):
        assert e["dhcpInterfaceName"] == "lan0.250"
        assert e["startIpAddress"] == "192.168.250.100"
        assert e["endIpAddress"] == "192.168.250.200"
        assert e["gatewayIpAddress"] == "192.168.250.1"
        assert e["dnsServers"] == ["192.168.254.2", "192.168.254.1"]
    assert e1["dhcpHA"]["dhcpFailoverRole"] == "primary"
    assert e2["dhcpHA"]["dhcpFailoverRole"] == "secondary"
    assert e1["dhcpHA"]["ipAddress"] == "192.168.250.2"
    assert e1["dhcpHA"]["peerIpAddress"] == "192.168.250.3"
    assert e2["dhcpHA"]["ipAddress"] == "192.168.250.3"
    assert e2["dhcpHA"]["peerIpAddress"] == "192.168.250.2"
    assert (e1["dhcpHA"]["foRelationshipName"]
            == e2["dhcpHA"]["foRelationshipName"]
            == "dhcp-failover-lan0-250")


def test_edge_ha_gets_dhcp_failover_by_default_without_manifest_flag() -> None:
    """[Greg 2026-12-16] DHCP/VRRP behave the same in edge HA and traditional
    HA — the models differ only in WAN sharing.  Edge HA therefore also gets
    mirrored dhcpHA failover by default without an ha_failover key."""
    ctx = make_ctx("edge_ha", deployment_lane="preconfig_ztp")
    ctx.manifest.pop("lan_dhcp", None)
    e1 = yaml.safe_load(
        preconfig_ztp.render_preconfig(ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    e2 = yaml.safe_load(
        preconfig_ztp.render_preconfig(ctx, "ec02"))["deploymentInfo"]["dhcpInfo"][0]
    assert e1["dhcpHA"]["dhcpFailoverRole"] == "primary"
    assert e2["dhcpHA"]["dhcpFailoverRole"] == "secondary"
    assert e1["dhcpHA"]["foRelationshipName"] == e2["dhcpHA"]["foRelationshipName"]


@pytest.mark.parametrize("deployment_type", ["edge_ha", "traditional_ha"])
def test_ha_failover_false_opts_out_to_a_single_server(deployment_type: str) -> None:
    """``ha_failover: false`` leaves EC01 as the only DHCP server: no dhcpHA
    on EC01 and no dhcpInfo at all on EC02 (no duplicate leases)."""
    ctx = (_san1_like_ctx() if deployment_type == "traditional_ha"
           else make_ctx("edge_ha", deployment_lane="preconfig_ztp"))
    ctx.manifest["lan_dhcp"] = {"ha_failover": False}
    e1 = yaml.safe_load(
        preconfig_ztp.render_preconfig(ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    doc2 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
    assert "dhcpHA" not in e1
    assert "dhcpInfo" not in (doc2.get("deploymentInfo") or {})


def test_failover_requires_a_shared_lan_vip() -> None:
    """No LAN VIP -> no coordinated pair: EC01 serves alone (own IP as
    gateway, no dhcpHA) and EC02 renders no DHCP server."""
    ctx = make_ctx("traditional_ha", deployment_lane="preconfig_ztp")
    ctx.manifest.pop("lan_dhcp", None)
    e1 = yaml.safe_load(
        preconfig_ztp.render_preconfig(ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    doc2 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
    assert "dhcpHA" not in e1
    assert e1["gatewayIpAddress"] == ctx.ec01_ip
    assert "dhcpInfo" not in (doc2.get("deploymentInfo") or {})


def test_failover_requires_the_vip_to_be_a_third_address() -> None:
    """A VIP equal to a peer's own LAN IP is not a shared address: it
    neither forms a failover pair nor becomes the advertised gateway."""
    for vip in ("192.168.250.2", "192.168.250.3"):
        ctx = _san1_like_ctx(
            vrrp={"instances": [{"side": "lan", "vlan": 250,
                                 "vip": vip, "group": 250}]})
        ctx.manifest.pop("lan_dhcp", None)
        e1 = yaml.safe_load(
            preconfig_ztp.render_preconfig(ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
        doc2 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
        assert "dhcpHA" not in e1
        assert e1["gatewayIpAddress"] == "192.168.250.2"
        assert "dhcpInfo" not in (doc2.get("deploymentInfo") or {})


def test_other_interface_vip_is_ignored_in_favour_of_the_dhcp_vlan_vip() -> None:
    """A LAN VIP on another VLAN listed FIRST must not be adopted: the
    DHCP interface's own VLAN VIP is chosen (and enables failover on it)."""
    ctx = _san1_like_ctx(
        vrrp={"instances": [
            {"side": "lan", "vlan": 251, "vip": "192.168.250.4", "group": 251},
            {"side": "lan", "vlan": 250, "vip": "192.168.250.1", "group": 250},
        ]})
    ctx.manifest.pop("lan_dhcp", None)
    for appliance in ("ec01", "ec02"):
        e = yaml.safe_load(preconfig_ztp.render_preconfig(
            ctx, appliance))["deploymentInfo"]["dhcpInfo"][0]
        assert e["gatewayIpAddress"] == "192.168.250.1"
        assert e["dhcpHA"]["dhcpFailoverRole"] == (
            "primary" if appliance == "ec01" else "secondary")
    assert preconfig_ztp.lan_dhcp_gateway(ctx) == "192.168.250.1"


def test_shared_vip_inside_the_lease_pool_is_not_eligible() -> None:
    """A VIP inside the dynamic pool (default .100-.200) is not a usable
    shared gateway: it neither enables failover nor becomes the advertised
    gateway; EC01 serves alone."""
    ctx = _san1_like_ctx(
        vrrp={"instances": [{"side": "lan", "vlan": 250,
                             "vip": "192.168.250.150", "group": 250}]})
    ctx.manifest.pop("lan_dhcp", None)
    e1 = yaml.safe_load(preconfig_ztp.render_preconfig(
        ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    doc2 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
    assert "dhcpHA" not in e1
    assert e1["gatewayIpAddress"] == "192.168.250.2"
    assert "dhcpInfo" not in (doc2.get("deploymentInfo") or {})


def test_failover_not_enabled_when_dhcp_interface_is_not_the_lan_interface() -> None:
    """dhcpHA binds the peers' LAN addresses, which live on lan0.<vlan>.
    An overridden DHCP interface (lan0.251 while lan.vlan is 250) cannot
    carry failover: no dhcpHA, EC01 serves alone, EC02 renders no DHCP."""
    ctx = _san1_like_ctx()
    ctx.manifest["lan_dhcp"] = {"interface": "lan0.251"}
    e1 = yaml.safe_load(preconfig_ztp.render_preconfig(
        ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    doc2 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
    assert e1["dhcpInterfaceName"] == "lan0.251"
    assert "dhcpHA" not in e1
    assert "dhcpInfo" not in (doc2.get("deploymentInfo") or {})


def test_shared_vip_must_be_a_usable_host_address() -> None:
    """A VIP with surrounding whitespace equal to a peer's IP, the network
    address or the broadcast address is not an eligible shared gateway:
    no failover pair forms and the address is never advertised."""
    for vip in ("192.168.250.3 ", "192.168.250.0", "192.168.250.255"):
        ctx = _san1_like_ctx(
            vrrp={"instances": [{"side": "lan", "vlan": 250,
                                 "vip": vip, "group": 250}]})
        ctx.manifest.pop("lan_dhcp", None)
        e1 = yaml.safe_load(preconfig_ztp.render_preconfig(
            ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
        doc2 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
        assert "dhcpHA" not in e1
        assert e1["gatewayIpAddress"] == "192.168.250.2"
        assert "dhcpInfo" not in (doc2.get("deploymentInfo") or {})


def test_vlan_vrrp_instance_does_not_match_a_plain_lan0_dhcp_server() -> None:
    """VLAN 250's VRRP renders on lan0.250, so an explicit DHCP server on
    plain lan0 must not adopt its VIP nor enable failover on it."""
    ctx = _san1_like_ctx()
    ctx.manifest["lan_dhcp"] = {"interface": "lan0"}
    e1 = yaml.safe_load(preconfig_ztp.render_preconfig(
        ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    doc2 = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec02"))
    assert e1["dhcpInterfaceName"] == "lan0"
    assert "dhcpHA" not in e1
    assert e1["gatewayIpAddress"] == "192.168.250.2"
    assert "dhcpInfo" not in (doc2.get("deploymentInfo") or {})


def test_ineligible_vip_does_not_shadow_a_later_eligible_match() -> None:
    """An interface-matching VRRP instance holding a peer's own LAN IP is
    skipped in favour of a later eligible VIP on the same interface."""
    ctx = _san1_like_ctx(
        vrrp={"instances": [
            {"side": "lan", "vlan": 250, "vip": "192.168.250.2", "group": 230},
            {"side": "lan", "vlan": 250, "vip": "192.168.250.10", "group": 250},
        ]})
    ctx.manifest.pop("lan_dhcp", None)
    for appliance in ("ec01", "ec02"):
        e = yaml.safe_load(preconfig_ztp.render_preconfig(
            ctx, appliance))["deploymentInfo"]["dhcpInfo"][0]
        assert e["gatewayIpAddress"] == "192.168.250.10"
        assert e["dhcpHA"]["dhcpFailoverRole"] == (
            "primary" if appliance == "ec01" else "secondary")
    assert preconfig_ztp.lan_dhcp_gateway(ctx) == "192.168.250.10"


def test_bare_lan_vrrp_instance_does_not_match_a_vlan_dhcp_server() -> None:
    """A bare LAN VRRP instance (no interface, no vlan) renders on lan0 in
    _vrrp_entries, so it cannot serve a DHCP server on lan0.250 — and it
    must not shadow a later instance explicitly bound to that VLAN."""
    bare_only = _san1_like_ctx(
        vrrp={"instances": [{"side": "lan", "vip": "192.168.250.1", "group": 250}]})
    bare_only.manifest.pop("lan_dhcp", None)
    e1 = yaml.safe_load(preconfig_ztp.render_preconfig(
        bare_only, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    doc2 = yaml.safe_load(preconfig_ztp.render_preconfig(bare_only, "ec02"))
    assert "dhcpHA" not in e1
    assert e1["gatewayIpAddress"] == "192.168.250.2"
    assert "dhcpInfo" not in (doc2.get("deploymentInfo") or {})

    shadowed = _san1_like_ctx(
        vrrp={"instances": [
            {"side": "lan", "vip": "192.168.250.1", "group": 250},
            {"side": "lan", "vlan": 250, "vip": "192.168.250.9", "group": 250},
        ]})
    shadowed.manifest.pop("lan_dhcp", None)
    e = yaml.safe_load(preconfig_ztp.render_preconfig(
        shadowed, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    assert e["gatewayIpAddress"] == "192.168.250.9"
    assert e["dhcpHA"]["dhcpFailoverRole"] == "primary"


def test_vpc_e2e_expected_gateway_matches_rendered_dhcp_gateway() -> None:
    """vpc_e2e's expected gateway must equal the renderer's dhcpInfo
    gateway for every shape — including a bare LAN VRRP instance that
    does not match a lan0.250 DHCP server (clients get EC01's own IP)."""
    from pipeline.stages import vpc_e2e
    cases = [_san1_like_ctx(), _san1_like_ctx()]
    cases[1] = _san1_like_ctx(
        vrrp={"instances": [{"side": "lan", "vip": "192.168.250.1", "group": 250}]})
    for ctx in cases:
        ctx.manifest.pop("lan_dhcp", None)
        rendered = yaml.safe_load(preconfig_ztp.render_preconfig(
            ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]["gatewayIpAddress"]
        assert vpc_e2e.lan_gateway(ctx) == rendered


def test_vpc_e2e_ping_target_stays_independent_of_the_dhcp_gateway() -> None:
    """The reachability probe keeps the baseline target (LAN VIP, else
    lan.gateway) even when DHCP advertises EC01's own IP."""
    from pipeline.stages import vpc_e2e
    ctx = _san1_like_ctx(
        vrrp={"instances": [{"side": "lan", "vip": "192.168.250.1", "group": 250}]})
    ctx.manifest.pop("lan_dhcp", None)
    assert vpc_e2e.lan_gateway(ctx) == "192.168.250.2"
    assert vpc_e2e.ping_target(ctx) == "192.168.250.1"


def test_standalone_keeps_the_baseline_first_lan_vip_selection() -> None:
    """Non-HA sites are unchanged by the HA VIP matching rules."""
    ctx = make_ctx("standalone", deployment_lane="preconfig_ztp")
    ctx.manifest["vrrp"] = {"instances": [
        {"side": "lan", "vlan": 999, "vip": "192.168.248.1", "group": 999}]}
    e = yaml.safe_load(preconfig_ztp.render_preconfig(
        ctx, "ec01"))["deploymentInfo"]["dhcpInfo"][0]
    assert e["gatewayIpAddress"] == "192.168.248.1"
    assert "dhcpHA" not in e


def test_lan_dhcp_hands_clients_the_vrrp_vip_as_gateway() -> None:
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest.pop("lan_dhcp", None)
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    entry = ((doc.get("deploymentInfo") or {}).get("dhcpInfo") or [])[0]
    assert entry["gatewayIpAddress"] == "192.168.248.1"   # the LAN VIP


def test_lan_dhcp_can_still_be_turned_off_explicitly() -> None:
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest["lan_dhcp"] = {"enabled": False}
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    assert not ((doc.get("deploymentInfo") or {}).get("dhcpInfo") or [])


def test_overlays_are_present_without_a_manifest_key() -> None:
    """TST1 2026-12-13: no overlays in the template -> NO tunnels at all.

    The VSG is explicit: "If the overlays are missing from the template,
    the gateway does NOT build tunnels to its peers."  A site built from
    the Site Builder carries no overlay list, so absence must mean the
    standard four, never an empty section.
    """
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest.pop("business_intent_overlays", None)
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    names = [str(o.get("name")) if isinstance(o, dict) else str(o)
             for o in (doc.get("businessIntentOverlays") or {}).get("overlays") or []]
    assert names == ["RealTime", "CriticalApps", "BulkApps",
                     "DefaultOverlay"]


def test_overlays_can_still_be_overridden_by_the_manifest() -> None:
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest["business_intent_overlays"] = ["OnlyThis"]
    doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, "ec01"))
    names = [str(o.get("name")) if isinstance(o, dict) else str(o)
             for o in (doc.get("businessIntentOverlays") or {}).get("overlays") or []]
    assert names == ["OnlyThis"]


def test_a_site_without_a_resolved_location_never_renders() -> None:
    """TST1 2026-12-13: an ungeocoded site must fail, not build at 0,0.

    The orchestrator geocodes the address; with no coordinates the
    appliance is approved on the wrong continent.  The save path now
    geocodes, so this guard covers sites stored before that gate (or
    hand-edited manifests).
    """
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest["site"] = dict(ctx.manifest.get("site") or {},
                                lat=None, lng=None)
    with pytest.raises(ValueError, match="no resolved location"):
        preconfig_ztp.require_site_location(ctx)


def test_a_site_with_coordinates_passes_the_location_guard() -> None:
    ctx = make_ctx(deployment_lane="preconfig_ztp")
    ctx.manifest["site"] = dict(ctx.manifest.get("site") or {},
                                lat=39.59, lng=-75.17)
    preconfig_ztp.require_site_location(ctx)      # does not raise
