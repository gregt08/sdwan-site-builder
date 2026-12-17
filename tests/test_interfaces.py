"""Issue #15: multi-interface mode — schema, validation, pipeline, frontend.

Four layers, one file:

1. the FROZEN legacy oracle (base commit ``5171747``) proving the legacy
   single-LAN path still emits a byte-identical manifest;
2. interface-mode manifest shape (derived LAN/WAN addresses, VRRP toggles);
3. that manifest driven through ``BuildContext`` -> ``build_deployment`` /
   ``build_vrrp`` with the values verified by the end-to-end smoke probe;
4. every interface-mode rejection, all keyed ``interfaces``, plus the
   frontend controls.

No network, no secrets: validation runs against an empty tmp DATA_DIR.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.schemas import SiteInput, build_manifest  # noqa: E402
from app.validate import validate_submission  # noqa: E402
from pipeline.ctx import BuildContext  # noqa: E402
from pipeline.stages import orch_deploy  # noqa: E402

GENERATED = "2026-12-05T20:00:00Z"

#: Frozen manifest dumped by the BASE commit (5171747) worktree's own
#: ``app.schemas`` — the legacy path must keep producing exactly this.
ORACLE = Path(__file__).resolve().parent / "fixtures" / "legacy_oracle_5171747.json"
#: The same dump, kept in scratch by the generator script; compared when
#: present so the pinned fixture can never silently drift from the source.
SCRATCH_ORACLE = Path("/root/.hermes/cache/scratch/legacy_oracle_5171747.json")

#: Standard legacy site: the tests/test_api.py ``site()`` baseline payload.
LEGACY_PAYLOAD: dict = {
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
    "gateway_ip": "192.168.40.1",
    "ec01_ip": "192.168.40.2",
    "ec02_ip": "192.168.40.3",
    "edge_ha": True,
    "hpe_sse": True,
    "mist_onboarding": True,
    "ids_mode": "ips_lookaside",
    "advanced_security_license": True,
    "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
    "region": "NorthAmerica",
    "base_license_tier": "Unlimited",
    "wan_labels": {"ec01": "18,19", "ec02": "19,18"},
    "vrrp": {"instances": [{"side": "lan", "vlan": 40, "vip": "192.168.40.1"}]},
}

#: Multi-LAN + multi-WAN site (the values below are the ones verified by
#: the end-to-end smoke probe: 2 LANs, 2 WANs, VRRP on lan0.40 + wan0.93,
#: run pre-#30 when neither WAN row carried a name).  With issue #30 the
#: blank rows RESOLVE to lan0/lan1/wan0/wan2 — wan1 is RESERVED for the
#: edge_ha HA link, so the second WAN row's VRRP instance lands on
#: wan2.93 (wan1.93 is legal only under traditional_ha, covered separately).
INTERFACES: list[dict] = [
    {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24", "vrrp": True},
    {"role": "lan", "vlan": 41, "cidr": "192.168.41.0/24"},
    {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24", "label": "LOCAL_INET"},
    {"role": "wan", "vlan": 93, "cidr": "192.168.93.0/24", "label": "LOCAL_INET2",
     "vrrp": True, "vip": "192.168.93.100"},
]

IFACE_SITE: dict = {
    "name": "Multi-Test",
    "code": "MLT1",
    "address": "1 Test Way, Testville, OH",
    "country_code": "US",
    "timezone": "America/New_York",
    "lat": 39.5,
    "lng": -84.2,
    "notes": "",
    # legacy single-LAN fields left blank — the rows carry everything
    "lan_cidr": "",
    "vlan": None,
    "interfaces": INTERFACES,
    "deployment_type": "edge_ha",
    "vrrp": {"instances": []},
    "template_groups": ["Default Template Group", "SEC", "PEER-PRIORITY"],
    "region": "NorthAmerica",
    "base_license_tier": "Unlimited",
    "ids_mode": "ips_lookaside",
    "hpe_sse": True,
    "mist_onboarding": True,
    "advanced_security_license": True,
}


def iface_site(**overrides) -> SiteInput:
    """Interface-mode baseline site (deep-copied rows so edits never leak)."""
    payload = dict(IFACE_SITE)
    payload["interfaces"] = [dict(row) for row in INTERFACES]
    payload.update(overrides)
    return SiteInput(**payload)


def iface_errors(site: SiteInput, data_dir: Path) -> dict[str, list[str]]:
    """``{field: messages}`` for site 0 against an empty DATA_DIR."""
    errors, _warnings = validate_submission(
        [site], data_dir, options=None, occupied=None
    )
    return errors.get("0") or {}


def assert_iface_keyed(errs: dict[str, list[str]]) -> None:
    """Interface-mode failures live under `interfaces`, never the legacy keys."""
    assert "interfaces" in errs, f"expected an interfaces error, got {list(errs)}"
    for legacy in ("lan_cidr", "vlan", "vrrp", "gateway_ip", "ec01_ip",
                   "ec02_ip", "wan_labels"):
        assert legacy not in errs, f"{legacy} must stay silent in interface mode: {errs}"


# ------------------------------------------------- (a) frozen legacy oracle
def test_legacy_manifest_matches_frozen_base_5171747() -> None:
    """The legacy path is byte-frozen against the base commit's own builder.

    The oracle JSON was produced by importing ``app.schemas`` from a
    worktree at 5171747 (pre-issue-#15) and running ``build_manifest`` on
    the standard legacy site below.  A regression that changes ANY legacy
    manifest field — value, type or key order — fails here.
    """
    oracle = json.loads(ORACLE.read_text(encoding="utf-8"))
    try:
        # CI portability (cf. pipeline/ctx.py _ref): on hosted runners
        # /root is unreadable — Path.is_file() PROPAGATES that Permission
        # Error, so probe inside try/except and treat as absent.
        scratch_present = SCRATCH_ORACLE.is_file()
        scratch_text = (SCRATCH_ORACLE.read_text(encoding="utf-8")
                        if scratch_present else None)
    except OSError:
        scratch_present, scratch_text = False, None
    if scratch_present and scratch_text is not None:
        # same dump the generator wrote to scratch — the pinned copy is the
        # byte-identical snapshot of it
        assert json.loads(scratch_text) == oracle

    site = SiteInput(**LEGACY_PAYLOAD)
    assert site.interfaces is None, "legacy site must not enter interface mode"

    current = build_manifest(site, generated_utc=GENERATED)
    assert current == oracle            # deep-equal, every field
    assert list(current) == list(oracle)  # and the key ORDER is frozen too
    assert "interfaces" not in current  # legacy mode never emits the key


def test_legacy_site_with_no_interfaces_key_stays_legacy(tmp_path: Path) -> None:
    """Omitting `interfaces` entirely (the UI's legacy payload) validates
    and builds through the historic field names."""
    site = SiteInput(**LEGACY_PAYLOAD)
    errors, _ = validate_submission([site], tmp_path, options=None, occupied=None)
    assert errors == {}
    manifest = build_manifest(site, generated_utc=GENERATED)
    assert "interfaces" not in manifest
    assert manifest["lan"]["cidr"] == "192.168.40.0/24"


# ------------------------------------------- (b) interface-mode manifest
def test_interface_mode_manifest_shape(tmp_path: Path) -> None:
    """Blank legacy fields + rows -> `interfaces` right after `lan`, with
    every appliance address derived (LAN .1/.2/.3, WAN .1/.30/.31)."""
    site = iface_site()
    assert site.lan_cidr == "" and site.vlan is None  # legacy block is blank

    assert iface_errors(site, tmp_path) == {}  # the smoke site is clean

    manifest = build_manifest(site, generated_utc=GENERATED)
    keys = list(manifest)
    assert keys.index("interfaces") == keys.index("lan") + 1
    assert keys == [
        "schema_version", "generated_utc", "site", "lan", "interfaces",
        "edge_ha", "deployment_type", "vrrp", "wan_labels", "region",
        "template_groups", "base_license_tier", "advanced_security_license",
        "ids_mode", "hpe_sse", "mist_onboarding",
    ]

    # legacy `lan` block derived from the FIRST LAN row (blank fields ignored)
    assert manifest["lan"] == {
        "cidr": "192.168.40.0/24",
        "vlan": 40,
        "gateway": "192.168.40.1",
        "ec01_ip": "192.168.40.2",
        "ec02_ip": "192.168.40.3",
    }

    lan0, lan1, wan0, wan1 = manifest["interfaces"]
    assert (lan0["role"], lan0["vlan"], lan0["cidr"], lan0["dhcp"]) == (
        "lan", 40, "192.168.40.0/24", False)
    assert (lan0["gateway"], lan0["ec01_ip"], lan0["ec02_ip"]) == (
        "192.168.40.1", "192.168.40.2", "192.168.40.3")
    assert (lan0["vip"], lan0["vrrp"]) == ("192.168.40.1", True)  # LAN vip = gw
    assert (lan1["vip"], lan1["vrrp"]) == ("", False)
    assert (lan1["gateway"], lan1["ec01_ip"], lan1["ec02_ip"]) == (
        "192.168.41.1", "192.168.41.2", "192.168.41.3")

    assert (wan0["role"], wan0["label"], wan0["nexthop"]) == (
        "wan", "LOCAL_INET", "192.168.92.1")
    assert (wan0["ec01_ip"], wan0["ec02_ip"], wan0["vip"]) == (
        "192.168.92.30", "192.168.92.31", "")
    assert (wan1["nexthop"], wan1["ec01_ip"], wan1["ec02_ip"]) == (
        "192.168.93.1", "192.168.93.30", "192.168.93.31")
    assert (wan1["vip"], wan1["vrrp"]) == ("192.168.93.100", True)  # explicit

    # VRRP derived from the toggles: LAN vip = gateway, WAN vip = row vip
    assert manifest["vrrp"] == {
        "instances": [
            {"side": "lan", "vlan": 40, "vip": "192.168.40.1", "group": 40},
            {"side": "wan", "vlan": 93, "vip": "192.168.93.100", "group": 93},
        ],
        "ec01_priority": 200,
        "ec02_priority": 128,
    }
    assert manifest["edge_ha"] is True
    assert manifest["wan_labels"] == {
        "ec01": ["LOCAL_INET", "LOCAL_INET2"],
        "ec02": ["LOCAL_INET2", "LOCAL_INET"],
    }


def test_interface_mode_ignores_poisoned_legacy_fields() -> None:
    """Even legacy values that ARE filled in never reach the manifest —
    the rows are the single source of truth in interface mode."""
    site = iface_site(lan_cidr="192.168.99.0/24", vlan=99,
                      gateway_ip="192.168.99.1", ec01_ip="192.168.99.2")
    manifest = build_manifest(site, generated_utc=GENERATED)
    assert manifest["lan"] == {
        "cidr": "192.168.40.0/24", "vlan": 40, "gateway": "192.168.40.1",
        "ec01_ip": "192.168.40.2", "ec02_ip": "192.168.40.3",
    }


def test_standalone_interface_gateway_and_wizard(tmp_path: Path) -> None:
    rows = [dict(row) for row in INTERFACES]
    rows[0]["gateway"] = "192.168.40.9"
    rows[1]["gateway"] = "192.168.41.8"
    site = iface_site(deployment_type="standalone", interfaces=rows)
    assert iface_errors(site, tmp_path) == {}
    manifest = build_manifest(site, generated_utc=GENERATED)
    assert manifest["lan"]["ec01_ip"] == "192.168.40.9"
    for row, gateway in zip(manifest["interfaces"][:2],
                            ("192.168.40.9", "192.168.41.8")):
        assert (row["gateway"], row["ec01_ip"], row["ec02_ip"]) == (gateway, gateway, None)
        row["ec01_ip"] = row["gateway"].rsplit(".", 1)[0] + ".2"
        row["ec02_ip"] = "192.168.40.3"
    ctx = BuildContext.from_manifest(manifest)
    assert [row["ec01_ip"] for row in ctx.manifest["interfaces"][:2]] == [
        "192.168.40.9", "192.168.41.8"]
    assert all(row["ec02_ip"] is None for row in ctx.manifest["interfaces"][:2])
    payload = orch_deploy.build_deployment(ctx, "ec01")
    assert _addrs(payload, "rtr1")[0]["ip"] == "192.168.40.9"
    assert _addrs(payload, "rtr5")[0]["ip"] == "192.168.41.8"
    row = dict(ctx.manifest["interfaces"][0])
    row.pop("ec01_ip")
    assert orch_deploy._interface_lan_address(
        ctx, "ec01", _addrs(payload, "rtr1")[0], row)["ip"] == "192.168.40.9"
    row.pop("gateway")
    assert orch_deploy._interface_lan_address(
        ctx, "ec01", _addrs(payload, "rtr1")[0], row)["ip"] == "192.168.40.1"


def test_standalone_interface_real_duplicate_still_rejected(tmp_path: Path) -> None:
    rows = [dict(row) for row in INTERFACES]
    rows[1]["cidr"] = rows[0]["cidr"]
    site = iface_site(deployment_type="standalone", interfaces=rows)
    assert any("duplicate address" in msg for msg in iface_errors(site, tmp_path)["interfaces"])


# ------------------------------------- (c) multi-LAN + multi-WAN pipeline
def _addrs(payload: dict, devnum: str) -> list[dict]:
    entry = next(e for e in payload["modeIfs"] if e["devNum"] == devnum)
    return entry["applianceIPs"]


def _tuples(payload: dict, devnum: str) -> list[tuple]:
    return [
        (a["ip"], a["mask"], a["vlan"], a["label"], a["wanNexthop"])
        for a in _addrs(payload, devnum)
    ]


@pytest.fixture()
def built(tmp_path: Path) -> tuple[dict, dict]:
    """Validated interface site -> manifest -> BuildContext -> payloads."""
    site = iface_site()
    assert iface_errors(site, tmp_path) == {}
    manifest = build_manifest(site, generated_utc=GENERATED)
    ctx = BuildContext.from_manifest(manifest)
    return manifest, ctx


def test_multi_lan_multi_wan_builds(built: tuple[dict, dict]) -> None:
    """2 LANs + 2 WANs through build_deployment/build_vrrp — the values
    verified by the end-to-end smoke probe, now rendered PER ROW (issue #30):
    one modeIfs entry per manifest row, rtr5+ for the later rows."""
    _manifest, ctx = built

    ec01 = orch_deploy.build_deployment(ctx, "ec01")
    assert ec01 is not None
    # first LAN -> rtr1, first WAN -> rtr2, later rows -> rtr5/rtr6 in
    # manifest order, extras appended BEFORE edge_ha's rtr3/rtr4
    assert [e["devNum"] for e in ec01["modeIfs"]] == [
        "rtr1", "rtr2", "rtr5", "rtr6", "rtr3", "rtr4"]
    assert [e["ifName"] for e in ec01["modeIfs"]] == [
        "lan0", "wan0", "lan1", "wan2", "wan1", "wan1"]
    # every per-row entry carries EXACTLY one address
    assert all(
        len(e["applianceIPs"]) == 1
        for e in ec01["modeIfs"]
        if e["devNum"] in ("rtr1", "rtr2", "rtr5", "rtr6")
    )

    # rtr1/lan0: the first LAN row only, LAN label id 8, no nexthop
    assert _tuples(ec01, "rtr1") == [
        ("192.168.40.2", 24, 40, "8", "0.0.0.0")]
    assert _tuples(ec01, "rtr5") == [
        ("192.168.41.2", 24, 41, "8", "0.0.0.0")]
    # rtr2/rtr6: one WAN row each, derived .30 + nexthop .1, label NAME ->
    # id (LOCAL_INET=18, LOCAL_INET2=19) on ec01
    assert _tuples(ec01, "rtr2") == [
        ("192.168.92.30", 24, 92, "18", "192.168.92.1")]
    assert _tuples(ec01, "rtr6") == [
        ("192.168.93.30", 24, 93, "19", "192.168.93.1")]
    assert all(a["intf_mode"] == "static" for a in _addrs(ec01, "rtr2"))
    # edge-HA cross-connects unchanged
    # [live 2026-12-08] the HA-link cross-connects carry NO label —
    # a label there collides at the Edge HA group create (400 duplicate)
    assert _tuples(ec01, "rtr3") == [
        ("169.254.1.1", 30, 100, "", "169.254.1.2")]
    assert _tuples(ec01, "rtr4") == [
        ("169.254.1.6", 30, 101, "", "0.0.0.0")]

    # DHCP failover intact (primary on ec01, derived LAN addrs)
    fo = ec01["dhcpFailover"]["lan0"]
    assert fo["role"] == "primary"
    assert (fo["my_ip"], fo["peer_ip"]) == ("192.168.40.2", "192.168.40.3")
    assert fo["dhcp_fo_rel_name"] == "dhcp-failover-lan0"
    assert (fo["my_port"], fo["peer_port"], fo["split"]) == (647, 647, 128)

    rows = orch_deploy.build_vrrp(ctx, "ec01", ec01)
    assert rows is not None
    assert [(r["interface"], r["groupId"], r["vipaddr"], r["priority"])
            for r in rows] == [
        # name-driven (issue #30): blank rows under edge_ha resolve
        # lan0/lan1/wan0/wan2 (wan1 is the HA link), so the vlan-93 VRRP
        # lands on wan2.93 — pre-#30 the payload lookup said wan0.93.
        ("lan0.40", "40", "192.168.40.1", 200),
        ("wan2.93", "93", "192.168.93.100", 200),
    ]

    # ---- ec02: peer swap (18/19 -> 19/18), .31/.5 addresses, priority 128
    ec02 = orch_deploy.build_deployment(ctx, "ec02")
    assert ec02 is not None
    assert _tuples(ec02, "rtr1") == [
        ("192.168.40.3", 24, 40, "8", "0.0.0.0")]
    assert _tuples(ec02, "rtr5") == [
        ("192.168.41.3", 24, 41, "8", "0.0.0.0")]
    assert _tuples(ec02, "rtr2") == [
        ("192.168.92.31", 24, 92, "19", "192.168.92.1")]
    assert _tuples(ec02, "rtr6") == [
        ("192.168.93.31", 24, 93, "18", "192.168.93.1")]
    assert _tuples(ec02, "rtr3") == [
        ("169.254.1.5", 30, 101, "", "169.254.1.6")]
    assert _tuples(ec02, "rtr4") == [
        ("169.254.1.2", 30, 100, "", "0.0.0.0")]

    fo2 = ec02["dhcpFailover"]["lan0"]
    assert fo2["role"] == "secondary"
    assert (fo2["my_ip"], fo2["peer_ip"]) == ("192.168.40.3", "192.168.40.2")

    rows2 = orch_deploy.build_vrrp(ctx, "ec02", ec02)
    assert rows2 is not None
    assert [(r["interface"], r["vipaddr"], r["priority"]) for r in rows2] == [
        ("lan0.40", "192.168.40.1", 128),
        ("wan2.93", "192.168.93.100", 128),
    ]


# ------------------------------------------------------- (d) rejections
def test_reject_dhcp_plus_vrrp(tmp_path: Path) -> None:
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24",
         "dhcp": True, "vrrp": True},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("DHCP and VRRP cannot be combined" in m
               for m in errs["interfaces"])


def test_dhcp_wan_without_subnet_is_valid(tmp_path: Path) -> None:
    """[Greg 2026-12-09] a DHCP WAN needs NO subnet — the lease learns
    its addressing, so a blank cidr on a dhcp:true WAN row validates.
    The WAN label check still applies (tunnels need the label)."""
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24",
         "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "", "dhcp": True,
         "label": "LOCAL_INET"},
    ])
    errs = iface_errors(site, tmp_path)
    assert errs == {}, f"DHCP WAN without a subnet must validate: {errs}"


def test_dhcp_wan_with_garbage_cidr_still_fails(tmp_path: Path) -> None:
    """A PROVIDED cidr is validated even with dhcp:true — garbage is
    garbage; only the blank-cidr case is optional."""
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24",
         "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "not-a-cidr", "dhcp": True,
         "label": "LOCAL_INET"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("is not a valid IPv4 network" in m
               for m in errs["interfaces"])


def test_plain_wan_still_requires_subnet(tmp_path: Path) -> None:
    """The other direction of the contract: without dhcp:true the WAN
    subnet stays required (nothing relearned it from a lease)."""
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24",
         "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "", "label": "LOCAL_INET"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("WAN subnet is required" in m
               for m in errs["interfaces"])


def test_reject_duplicate_ip_within_site(tmp_path: Path) -> None:
    # two LAN rows on the SAME subnet -> derived .1/.2/.3 collide twice
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "lan", "vlan": 41, "cidr": "192.168.40.0/24"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any(m.startswith("duplicate address 192.168.40.")
               for m in errs["interfaces"])


def test_reject_duplicate_vlan_in_site(tmp_path: Path) -> None:
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "wan", "vlan": 40, "cidr": "192.168.93.0/24",
         "label": "LOCAL_INET"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("VLAN 40 is used by more than one interface of this site" in m
               for m in errs["interfaces"])


def test_reject_teleport_overlap_on_lan_row(tmp_path: Path) -> None:
    """192.168.2.0/24 is UniFi Teleport — reserved for LANs (issue #24)."""
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 2, "cidr": "192.168.2.0/24", "vrrp": True},
        {"role": "wan", "vlan": 93, "cidr": "192.168.93.0/24",
         "label": "LOCAL_INET"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("UniFi Teleport" in m for m in errs["interfaces"])


def test_reject_empty_interfaces_list(tmp_path: Path) -> None:
    site = iface_site(interfaces=[])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert "at least one interface is required" in errs["interfaces"]


def test_reject_ha_without_vrrp_toggles(tmp_path: Path) -> None:
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24"},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24",
         "label": "LOCAL_INET"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("edge_ha requires at least one VRRP-enabled interface" in m
               for m in errs["interfaces"])


def test_reject_first_lan_dhcp(tmp_path: Path) -> None:
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24", "dhcp": True},
        {"role": "lan", "vlan": 41, "cidr": "192.168.41.0/24"},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24",
         "label": "LOCAL_INET", "vrrp": True, "vip": "192.168.92.100"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("the first LAN interface must be static" in m
               for m in errs["interfaces"])


def test_reject_bad_wan_label_format(tmp_path: Path) -> None:
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24",
         "label": "local inet"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("'local inet' is invalid" in m
               for m in errs["interfaces"])


def test_reject_missing_wan_label(tmp_path: Path) -> None:
    site = iface_site(interfaces=[
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24", "label": ""},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert "interface 2 (wan): WAN label is required" in errs["interfaces"]


def test_wan_rows_accept_reserved_lab_subnets(tmp_path: Path) -> None:
    """The reserved list is LAN-only: lab WANs live in 192.168.92/93.0/24."""
    site = iface_site()  # WAN rows are .92/.93 — reserved, yet accepted
    assert iface_errors(site, tmp_path) == {}


def test_interface_errors_surface_through_the_api(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch
                                                  ) -> None:
    """The `interfaces` key survives the HTTP layer (400 + errors bag)."""
    from fastapi.testclient import TestClient

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    from app.main import app

    with TestClient(app) as client:
        resp = client.post("/api/sites", json={"sites": [iface_site(
            interfaces=[
                {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24",
                 "vrrp": True},
                {"role": "lan", "vlan": 40, "cidr": "192.168.41.0/24"},
            ]).model_dump()]})
    assert resp.status_code == 400
    errs = resp.json()["errors"]["0"]
    assert_iface_keyed(errs)
    assert any("VLAN 40 is used by more than one interface" in m
               for m in errs["interfaces"])
    assert not list((tmp_path / "sites").glob("*.json"))  # nothing persisted


# ------------------------------------------------------- (e) frontend
def test_frontend_interface_controls_present() -> None:
    html = (PROJECT_ROOT / "app" / "static" / "index.html").read_text(
        encoding="utf-8")

    # the Interfaces section (label + error slot + rows container)
    assert "<label>Interfaces" in html
    assert 'data-f="interfaces"' in html
    assert 'data-msg="interfaces"' in html
    assert "ifaceSectionHTML" in html and "ifaceRowHTML" in html

    # add / remove row controls
    assert "data-iface-add" in html
    assert "data-iface-del" in html

    # >=1 row switches the card into `.multi`, hiding the legacy blocks
    assert ".multi .single-lan{display:none}" in html
    assert ".multi .legacy-vrrp{display:none}" in html
    assert '${multi ? " multi" : ""}' in html

    # payload: multi mode blanks the legacy fields and sends only the rows
    assert 'lan_cidr: multi ? "" : String(s.lan).trim()' in html
    assert "vlan: multi ? null : intOrNull(s.vlan)" in html
    assert "if (multi) out.interfaces = ifaces.map" in html


# ----------------------------------- (f) interface names + LAN picker (#29/#30)
def test_named_lan_row_round_trips_to_ifname_and_vrrp(tmp_path: Path) -> None:
    """A row picked as ``lan1`` survives manifest -> BuildContext -> payloads.

    The manifest resolves and stores the name, ``rtr1``'s ``ifName``
    follows the FIRST LAN row, and the row's VRRP instance renders on
    ``lan1.40`` — the whole #30 chain in one pass.
    """
    site = iface_site(interfaces=[
        {"role": "lan", "name": "lan1", "vlan": 40,
         "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "lan", "vlan": 41, "cidr": "192.168.41.0/24"},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24",
         "label": "LOCAL_INET"},
    ])
    assert iface_errors(site, tmp_path) == {}  # the pick itself is clean

    manifest = build_manifest(site, generated_utc=GENERATED)
    # explicit pick wins; blank rows take the first free name of their role
    assert [row["name"] for row in manifest["interfaces"]] == [
        "lan1", "lan0", "wan0"]

    ctx = BuildContext.from_manifest(manifest)
    ec01 = orch_deploy.build_deployment(ctx, "ec01")
    assert ec01 is not None
    ifnames = {e["devNum"]: e["ifName"] for e in ec01["modeIfs"]}
    assert ifnames["rtr1"] == "lan1"
    assert ifnames["rtr2"] == "wan0"

    rows = orch_deploy.build_vrrp(ctx, "ec01", ec01)
    assert rows is not None
    assert [(r["interface"], r["groupId"]) for r in rows] == [("lan1.40", "40")]


def test_absent_names_render_positional_defaults(tmp_path: Path) -> None:
    """Pre-#30 rows carry no ``name`` — they still resolve positionally
    (lan0/lan1, then wan0/wan2 because edge_ha reserves wan1 for the HA
    link) and render byte-compatible with the fixture behavior of #15."""
    assert all("name" not in row for row in INTERFACES)  # the old shape
    site = iface_site()
    assert iface_errors(site, tmp_path) == {}

    manifest = build_manifest(site, generated_utc=GENERATED)
    assert [row["name"] for row in manifest["interfaces"]] == [
        "lan0", "lan1", "wan0", "wan2"]  # positional, wan1 reserved

    ctx = BuildContext.from_manifest(manifest)
    ec01 = orch_deploy.build_deployment(ctx, "ec01")
    assert ec01 is not None
    ifnames = {e["devNum"]: e["ifName"] for e in ec01["modeIfs"]}
    assert ifnames["rtr1"] == "lan0"     # the pre-#30 roster
    assert ifnames["rtr2"] == "wan0"

    rows = orch_deploy.build_vrrp(ctx, "ec01", ec01)
    assert rows is not None
    assert rows[0]["interface"] == "lan0.40"   # positional lan side


def test_reject_duplicate_interface_name(tmp_path: Path) -> None:
    """EVERY row sharing a name is flagged (Counter, like duplicate VLANs)."""
    site = iface_site(interfaces=[
        {"role": "lan", "name": "lan0", "vlan": 40,
         "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "lan", "name": "lan0", "vlan": 41,
         "cidr": "192.168.41.0/24"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    dup = ("interface name 'lan0' is used by more than one interface "
           "of this site")
    flagged = [m for m in errs["interfaces"] if dup in m]
    assert len(flagged) == 2, errs["interfaces"]   # both rows, not just one
    assert any(m.startswith("interface 1 (lan):") for m in flagged)
    assert any(m.startswith("interface 2 (lan):") for m in flagged)


def test_reject_interface_name_prefix_role_mismatch(tmp_path: Path) -> None:
    """``wan0`` on a LAN row contradicts the role the name's prefix says."""
    site = iface_site(interfaces=[
        {"role": "lan", "name": "wan0", "vlan": 40,
         "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24",
         "label": "LOCAL_INET"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("interface name 'wan0' does not match role 'lan'" in m
               for m in errs["interfaces"])


def test_reject_interface_name_format(tmp_path: Path) -> None:
    """Anything outside the lan*/wan* + digits form the picker offers."""
    site = iface_site(interfaces=[
        {"role": "lan", "name": "eth0", "vlan": 40,
         "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24",
         "label": "LOCAL_INET"},
    ])
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("interface name 'eth0' must look like lan0 or wan1" in m
               for m in errs["interfaces"])


def test_frontend_name_picker_and_lan_cidr_select() -> None:
    """#29/#30 in the UI: name select (role from its prefix), LAN rows pick
    their /24 from the live free list, WAN rows stay free text, and the
    payload sends the picked ``name``."""
    html = (PROJECT_ROOT / "app" / "static" / "index.html").read_text(
        encoding="utf-8")

    # the role select is gone: rows pick a NAME, the role follows its prefix
    assert '<select data-field="iface_name_${n}" title="Interface name">' in html
    assert "function ifaceRole(name)" in html
    assert "row.role = ifaceRole(row.name)" in html
    assert "const INTERFACE_NAMES = " in html

    # LAN row: a <select> of the server's next-free /24s (freeSubnetOptions)
    lan_select = (
        '<select data-field="iface_cidr_${n}" aria-label="LAN subnet">'
        '<option value=""${cur ? "" : " selected"}>'
        '&mdash; pick a free /24 &mdash;</option>${freeSubnetOptsHTML(cur)}'
        '</select>'
    )
    assert lan_select in html
    # WAN row: free text by design — reserved lab uplinks are never free
    assert "const cidr = wan" in html
    assert ('<input type="text" data-field="iface_cidr_${n}" '
            'value="${esc(row.cidr)}" placeholder="192.168.x.0/24"') in html

    # payload() carries the name on every row
    assert 'const name = String(row.name || "").trim()' in html
    assert "return {\n        name: name," in html
    assert 'const wan = (name ? ifaceRole(name) : row.role) === "wan";' in html


# ------------------------------- review-fix contracts: HA reservation + parity
def test_blank_rows_do_not_shadow_explicit_names() -> None:
    """A blank row resolves around an explicit name, never over it."""
    from app.schemas import InterfaceInput, effective_interface_names

    rows = [
        InterfaceInput(role="lan", vlan=40, cidr="192.168.40.0/24"),
        InterfaceInput(role="lan", vlan=41, cidr="192.168.41.0/24",
                       name="lan1"),
    ]
    assert effective_interface_names(rows, "edge_ha") == ["lan0", "lan1"]

    # blank WAN row skips BOTH the reserved wan1 and the explicit wan2
    rows = [
        InterfaceInput(role="wan", vlan=92, cidr="192.168.92.0/24",
                       label="LOCAL_INET"),
        InterfaceInput(role="wan", vlan=93, cidr="192.168.93.0/24",
                       label="LOCAL_INET2", name="wan2"),
    ]
    assert effective_interface_names(rows, "edge_ha") == ["wan0", "wan2"]


def test_reject_explicit_ha_reserved_name(tmp_path: Path) -> None:
    """wan1 is the edge_ha HA link: explicit use is rejected, but legal
    under traditional_ha (the per-row shape covers it there instead)."""
    rows = [
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24",
         "label": "LOCAL_INET"},
        {"role": "wan", "vlan": 93, "cidr": "192.168.93.0/24",
         "label": "LOCAL_INET2", "vrrp": True, "vip": "192.168.93.100",
         "name": "wan1"},
    ]
    errs = iface_errors(iface_site(interfaces=rows), tmp_path)
    assert_iface_keyed(errs)
    assert any("reserved for the edge_ha HA link" in m
               for m in errs["interfaces"])

    # the same rows are valid under traditional_ha
    assert iface_errors(
        iface_site(deployment_type="traditional_ha", interfaces=rows),
        tmp_path) == {}


def test_reserved_name_error_surfaces_through_the_api(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The reserved-name rejection rides the HTTP layer keyed `interfaces`."""
    from fastapi.testclient import TestClient

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    from app.main import app

    with TestClient(app) as client:
        resp = client.post("/api/sites", json={"sites": [iface_site(
            interfaces=[
                {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24",
                 "vrrp": True},
                {"role": "wan", "vlan": 93, "cidr": "192.168.93.0/24",
                 "label": "LOCAL_INET2", "vrrp": True,
                 "vip": "192.168.93.100", "name": "wan1"},
            ]).model_dump()]})
    assert resp.status_code == 400
    errs = resp.json()["errors"]["0"]
    assert_iface_keyed(errs)
    assert any("reserved for the edge_ha HA link" in m
               for m in errs["interfaces"])


def test_traditional_ha_wan1_per_row_address_matches_vrrp(
        tmp_path: Path) -> None:
    """The reviewer's core contract: the vlan-93 address lives on its own
    rtr entry and its VRRP interface names the SAME interface (wan1.93)."""
    rows = [
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24", "vrrp": True},
        {"role": "wan", "vlan": 92, "cidr": "192.168.92.0/24",
         "label": "LOCAL_INET", "name": "wan0"},
        {"role": "wan", "vlan": 93, "cidr": "192.168.93.0/24",
         "label": "LOCAL_INET2", "vrrp": True, "vip": "192.168.93.100",
         "name": "wan1"},
    ]
    site = iface_site(deployment_type="traditional_ha", interfaces=rows)
    assert iface_errors(site, tmp_path) == {}
    manifest = build_manifest(site, generated_utc=GENERATED)
    ctx = BuildContext.from_manifest(manifest)
    ec01 = orch_deploy.build_deployment(ctx, "ec01")
    assert [(e["devNum"], e["ifName"]) for e in ec01["modeIfs"]] == [
        ("rtr1", "lan0"), ("rtr2", "wan0"), ("rtr5", "wan1")]
    # one address per entry; the vlan-93 row's address is on ITS entry
    assert all(len(e["applianceIPs"]) == 1 for e in ec01["modeIfs"])
    assert _tuples(ec01, "rtr5") == [
        ("192.168.93.30", 24, 93, "19", "192.168.93.1")]
    rows_vrrp = orch_deploy.build_vrrp(ctx, "ec01", ec01)
    interfaces = [r["interface"] for r in rows_vrrp]
    assert "wan1.93" in interfaces
    # the VRRP interface agrees with the entry that carries the address
    assert "wan1.93" == next(
        f"{e['ifName']}.{a['vlan']}"
        for e in ec01["modeIfs"] for a in e["applianceIPs"]
        if a["vlan"] == 93)


def test_nameless_manifest_falls_back_to_stacked(
        built: tuple[dict, dict]) -> None:
    """A pre-#30 saved manifest (no `name` keys) replays stacked, exactly
    like origin/main — per-row rendering is gated on FULLY named rows."""
    manifest, _ = built
    stripped = json.loads(json.dumps(manifest))
    for row in stripped["interfaces"]:
        row.pop("name", None)
    ctx = BuildContext.from_manifest(stripped)
    ec01 = orch_deploy.build_deployment(ctx, "ec01")
    # historic roster: stacked addresses, HA entries last
    assert [(e["devNum"], e["ifName"], len(e["applianceIPs"]))
            for e in ec01["modeIfs"]] == [
        ("rtr1", "lan0", 2), ("rtr2", "wan0", 2),
        ("rtr3", "wan1", 1), ("rtr4", "wan1", 1)]
    rows = orch_deploy.build_vrrp(ctx, "ec01", ec01)
    # positional VRRP derivation — wan1 is the HA link, so wan0.93
    assert [r["interface"] for r in rows] == ["lan0.40", "wan0.93"]


def test_format_and_duplicate_name_errors_both_report(
        tmp_path: Path) -> None:
    """A malformed name duplicated across rows reports BOTH problems —
    the checks are independent, no elif swallow."""
    rows = [
        {"role": "lan", "vlan": 40, "cidr": "192.168.40.0/24",
         "vrrp": True, "name": "eth0"},
        {"role": "lan", "vlan": 41, "cidr": "192.168.41.0/24",
         "name": "eth0"},
    ]
    errs = iface_errors(iface_site(interfaces=rows), tmp_path)
    assert_iface_keyed(errs)
    msgs = " | ".join(errs["interfaces"])
    assert "must look like lan0 or wan1" in msgs
    assert "is used by more than one interface of this site" in msgs


def test_free_subnet_options_keeps_current_value() -> None:
    """The LAN-row picker keeps a non-free current value visible (logic)."""
    import shutil
    import subprocess

    html = (PROJECT_ROOT / "app" / "static" / "index.html").read_text(
        encoding="utf-8")
    start = html.index("function freeSubnetOptions(cur){")
    open_brace = html.index("{", start)
    depth = 0
    end = open_brace
    for index in range(open_brace, len(html)):
        if html[index] == "{":
            depth += 1
        elif html[index] == "}":
            depth -= 1
            if depth == 0:
                end = index + 1
                break
    source = html[start:end]

    node = shutil.which("node") or "/root/.hermes/node/bin/node"
    if not Path(node).is_file():
        pytest.skip("node not available for the JS logic test")
    harness = (
        "const OPT = {next_free: ['192.168.250.0/24',"
        " '192.168.251.0/24']};\n"
        + source + "\n"
        + "console.log(JSON.stringify(["
        "freeSubnetOptions('192.168.99.0/24'),"
        " freeSubnetOptions(''),"
        " freeSubnetOptions('192.168.250.0/24')]));")
    proc = subprocess.run([node, "-e", harness], capture_output=True,
                          text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    kept, empty, already = json.loads(proc.stdout)
    assert kept == ["192.168.99.0/24", "192.168.250.0/24",
                    "192.168.251.0/24"]
    assert empty == ["192.168.250.0/24", "192.168.251.0/24"]
    assert already == ["192.168.250.0/24", "192.168.251.0/24"]


# ------------------------------------------------- origin/main parity oracle
ORIGIN_MAIN_ORACLE = (Path(__file__).resolve().parent / "fixtures"
                      / "origin_main_artifacts_oracle.json")

#: Legacy payload with WAN label NAMES (the id form is pinned by the frozen
#: manifest oracle; ctx.label_id() resolves names on the artifact path).
LEGACY_LABEL_NAMES: dict = dict(LEGACY_PAYLOAD, wan_labels={
    "ec01": "LOCAL_INET,LOCAL_INET2", "ec02": "LOCAL_INET2,LOCAL_INET"})


def test_branch_artifacts_match_origin_main_oracle(
        built: tuple[dict, dict]) -> None:
    """Byte-parity with origin/main for everything the name feature did
    not intentionally change: the legacy single-LAN site, and a pre-#30
    (name-less) interface manifest replayed through the new code."""
    oracle = json.loads(ORIGIN_MAIN_ORACLE.read_text(encoding="utf-8"))

    # case 1: legacy single-LAN site (label names) — unchanged path
    legacy = build_manifest(SiteInput(**LEGACY_LABEL_NAMES),
                            generated_utc=GENERATED)
    ctx = BuildContext.from_manifest(legacy)
    deploy = orch_deploy.build_deployment(ctx, "ec01")
    vrrp = orch_deploy.build_vrrp(ctx, "ec01", deploy)
    assert deploy == oracle["legacy_single_lan"]["deploy"]
    assert vrrp == oracle["legacy_single_lan"]["vrrp"]

    # case 2: name-less (pre-#30) interface manifest — stacked fallback
    manifest, _ = built
    stripped = json.loads(json.dumps(manifest))
    for row in stripped["interfaces"]:
        row.pop("name", None)
    ctx = BuildContext.from_manifest(stripped)
    deploy = orch_deploy.build_deployment(ctx, "ec01")
    vrrp = orch_deploy.build_vrrp(ctx, "ec01", deploy)
    assert deploy == oracle["nameless_multi_interface"]["deploy"]
    assert vrrp == oracle["nameless_multi_interface"]["vrrp"]


# ------------------------------------------------- (h) WAN VLAN exemptions
# [Greg 2026-12-09] "Vlan 92 is already used ... I want the wan interface
# to be on that Vlan" — WAN rows deliberately ride shared house VLANs
# (the UniFi LAB-DMZ transit feeds every site's WAN).  VLAN uniqueness is
# a LAN-segment invariant; the WAN checks keep only the own-site-LAN
# collision, which is a genuine misconfiguration.

def _occupied_unifi(vlan: int, label: str) -> dict:
    return {"source": "unifi", "vlan": vlan, "label": label}


def test_wan_row_on_unifi_vlan_is_allowed(tmp_path: Path) -> None:
    """The exact case from the live form: DHCP WAN on VLAN 92 while
    UniFi owns 92 as LAB-DMZ-INET_LOCAL — must validate clean."""
    errors, _warnings = validate_submission(
        [iface_site()], tmp_path, options=None,
        occupied=[_occupied_unifi(92, "LAB-DMZ-INET_LOCAL")],
    )
    errs = errors.get("0") or {}
    assert "interfaces" not in errs, errs


def test_lan_row_on_unifi_vlan_still_rejected(tmp_path: Path) -> None:
    rows = [dict(r) for r in INTERFACES]
    rows[0]["vlan"] = 92                      # a LAN on the shared transit
    site = iface_site(interfaces=rows)
    errors, _warnings = validate_submission(
        [site], tmp_path, options=None,
        occupied=[_occupied_unifi(92, "LAB-DMZ-INET_LOCAL")],
    )
    errs = errors.get("0") or {}
    assert "interfaces" in errs, errs
    assert any("UniFi network LAB-DMZ-INET_LOCAL" in m
               for m in errs["interfaces"]), errs["interfaces"]


def test_two_wan_rows_share_one_vlan(tmp_path: Path) -> None:
    """edge_ha: both WANs ride the same house VLAN — no collision."""
    rows = [dict(r) for r in INTERFACES]
    rows[3]["vlan"] = 92                      # second WAN joins the first
    site = iface_site(interfaces=rows)
    errs = iface_errors(site, tmp_path)
    assert "interfaces" not in errs, errs


def test_wan_plus_lan_same_vlan_still_rejected(tmp_path: Path) -> None:
    """A WAN sharing the site's OWN LAN VLAN is broken and stays flagged."""
    rows = [dict(r) for r in INTERFACES]
    rows[2]["vlan"] = 40                      # WAN onto the LAN vlan
    site = iface_site(interfaces=rows)
    errs = iface_errors(site, tmp_path)
    assert_iface_keyed(errs)
    assert any("VLAN 40 is used by more than one interface" in m
               for m in errs["interfaces"]), errs["interfaces"]


def test_two_sites_wans_share_one_vlan(tmp_path: Path) -> None:
    """Every site's WAN plugs the same transit — not a cross-site clash."""
    rows = [dict(r) for r in INTERFACES]
    rows[3]["vlan"] = 92
    other = iface_site(interfaces=rows)
    # the second site keeps its OWN LAN segments; only the WAN matches
    other_rows = []
    for row in rows:
        row = dict(row)
        if row["role"] == "lan":
            v = row["vlan"] + 100
            row["vlan"] = v
            row["cidr"] = f"192.168.{v}.0/24"
        other_rows.append(row)
    other = iface_site(interfaces=other_rows)
    other = other.model_copy(update={"code": "MLT2", "name": "Multi-Too"})
    errors, _warnings = validate_submission(
        [iface_site(), other], tmp_path, options=None, occupied=None,
    )
    for idx in ("0", "1"):
        errs = errors.get(idx) or {}
        assert "interfaces" not in errs, (idx, errs)


def test_two_sites_lans_share_one_vlan_rejected(tmp_path: Path) -> None:
    """Two sites claiming the SAME LAN segment is still a hard error."""
    rows = [dict(r) for r in INTERFACES]
    rows[1]["vlan"] = 40                      # second LAN onto the first
    site = iface_site(interfaces=rows)
    other = site.model_copy(update={"code": "MLT2", "name": "Multi-Too"})
    errors, _warnings = validate_submission(
        [site, other], tmp_path, options=None, occupied=None,
    )
    for idx in ("0", "1"):
        errs = errors.get(idx) or {}
        assert "interfaces" in errs, (idx, errs)
        assert any("more than one site" in m for m in errs["interfaces"]), (
            idx, errs["interfaces"])


def test_frontend_blank_cards_never_block_a_save() -> None:
    """[Greg 2026-12-09] "Not saved — fix the validation errors below"
    with NO visible errors: the failures sat on untouched BLANK cards the
    stepper left behind.  The form must skip blanks and name the cards."""
    html = (PROJECT_ROOT / "app" / "static" / "index.html").read_text(
        encoding="utf-8")

    # per-site payload split so a submission can pick specific cards
    assert "function payloadOf(s)" in html
    assert "return sites.map(payloadOf);" in html

    # blank-card detection + the submitted-card index map
    assert "function blankSite(s)" in html
    assert "function submittedCards()" in html
    assert "!(sites.length > 1 && blankSite(sites[i]))" in html

    # both flows submit the live cards only and map results back by index
    assert "{ sites: idx.map(i => payloadOf(sites[i])) }" in html
    assert html.count("applyResult(data, idx);") == 2

    # applyResult understands the card-index map and clears skipped cards
    assert "function applyResult(data, idx)" in html
    assert "idx.forEach((cardIndex, k) =>" in html
    assert "if (idx.indexOf(i) === -1){ s.errors = {}; s.warnings = {}; }" in html

    # the banners NAME the failing/blank cards instead of a blind "below"
    assert "blank card(s) skipped." in html
    assert "validation errors on " in html
    assert "Not saved — fix the validation errors below." not in html


def test_lan_only_interface_mode_is_rejected(tmp_path: Path) -> None:
    """[ALP1 2026-12-09, run 5a51fd91] interface mode with ONLY a LAN
    row: the orch refuses the deployment body ("Must provide both LAN
    side and WAN side interfaces for inline router mode") — the spec
    must fail validation BEFORE any live call."""
    rows = [dict(r) for r in INTERFACES if r["role"] == "lan"]
    site = iface_site(interfaces=rows)
    errs = iface_errors(site, tmp_path)
    assert "interfaces" in errs, errs
    assert any("at least one WAN interface is required" in m
               for m in errs["interfaces"]), errs["interfaces"]


def test_wan_row_present_passes_the_router_mode_gate(
        tmp_path: Path) -> None:
    """The baseline (LAN + WAN rows) never trips the new gate."""
    errs = iface_errors(iface_site(), tmp_path)
    assert "interfaces" not in errs, errs
