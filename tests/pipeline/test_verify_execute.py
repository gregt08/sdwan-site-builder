"""Issue #33 chunk 11 — verify execute: READ-ONLY GET checks with
per-check pass/fail detail, loud refusals on unreadable readbacks, the
stages_skipped semantics for the preconfig_ztp lane ordering, and the
console_plan runbook-only note.  Mocked transport only: the autouse
socket fence stays untouched — every HTTP attempt is faked at the
pipeline.http transport seam, so no test constructs a real socket.

Covers the chunk-11 acceptance criteria:

1. happy path — the EXACT read-only dispatch list (GET and nothing
   else) with per-check observed/expected in ``verify-execute.json``;
   a source-level AST gate asserts the stage source dispatches no
   method other than GET;
2. a failing check (live state != expected) is RECORDED per-check and
   the stage collects every check before reporting (not a crash);
   an unreadable readback is a loud refusal (chunk 6-8 pattern) with
   no execute artifact;
3. ``stages_skipped`` semantics across both lanes AND both modes:
   wizard lane excludes preconfig_ztp/mist_switch_template,
   preconfig_ztp lane runs every canonical stage EXCEPT the
   out-of-lane opt-ins (2026-12-09 redesign: preconfig staged at
   discovery between ecv_register and orch_group, upgrade opt-in gone;
   mist_switch_template before console_plan) — skipped lists carry
   exactly the remaining stages of the lane's own set;
4. console_plan execute keeps ``calls: []`` (no calls key) and its
   summary says "runbook only";
5. dry-run parity — checklist artifact + summary byte-identical to the
   pre-execute era, zero calls, no verify-execute.json;
6. the overlay-association SETTLE (live 2026-12-12, ORO1 db8f1479):
   an incomplete first read followed by a complete one passes after N
   polls (interval neutralized by an autouse fixture), and a read that
   never completes fails only on BUDGET EXPIRY, naming the overlay ids
   and nePks still missing.

No env VALUE is ever printed; fake tokens are obvious placeholders.
"""
from __future__ import annotations

from app.storage import Snapshot

import base64

import yaml

import ast
import email.message
import io as _io
import json
import pathlib
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from pipeline import build_site
from pipeline import http as http_module
from pipeline.ctx import BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import (OPT_IN_STAGES, StageIO, stages_for_lane,
                             STAGE_ORDER, ZTP_LANE_STAGES)
from pipeline.stages import console_plan, eve_lab, orch_deploy, orch_extras
from pipeline.stages import mist_site, verify
from test_eve_execute import FakeEve, set_eve_env  # the chunk-9 ssh seam

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk11",
    "MIST_TOKEN": "fake-mist-token-chunk11",
    "MIST_ORG_ID": "org-uuid-chunk11",
}

ORCH_BASE = "https://orch.example/gms/rest"
MIST_BASE = "https://api.mistsys.com/api/v1"
MIST_ORG = "org-uuid-chunk11"

APPROVED_URL = ORCH_BASE + "/appliance/approved"
GROUP_TREE_URL = ORCH_BASE + "/gms/group"
REGIONS_URL = ORCH_BASE + "/regions/appliances"
CLUSTER_URL = ORCH_BASE + "/cluster?cached=false"
OVERLAY_URL = ORCH_BASE + "/gms/overlays/association"
IDS_URL = ORCH_BASE + "/ids/state"
LICENSE_URL = ORCH_BASE + "/license/portal/appliance"
SSE_URL = ORCH_BASE + "/thirdPartyServices/axis/applianceAssociation"
SITES_URL = MIST_BASE + f"/orgs/{MIST_ORG}/sites"
INVENTORY_URL = MIST_BASE + f"/orgs/{MIST_ORG}/inventory"


PRECONFIG_URL = ORCH_BASE + "/gms/appliance/preconfiguration"
APPEXPRESS_URL = ORCH_BASE + "/applicationDefinition/appExpressGroup/association"
NETWORKTEMPLATES_URL = MIST_BASE + f"/orgs/{MIST_ORG}/networktemplates"

SITE_ID = "f21a1c72-0000-4000-8000-00000000c701"
MAC01, MAC02 = "5c5c45dd0001", "5c5c45dd0002"


# ------------------------------------------------------------- fixtures
@pytest.fixture(autouse=True)
def _no_real_overlay_settle_sleep(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Neutralize verify's overlay-settle cadence for THIS module.

    ``OVERLAY_SETTLE_INTERVAL_S`` is the 25 s re-read gap the live lane
    uses between association polls; every test here scripts the replies,
    so no test ever needs to wait real seconds for a poll.  Tests that
    care about the cadence restore the real constant themselves (against
    a fake clock) before reading it back.
    """
    monkeypatch.setattr(verify, "OVERLAY_SETTLE_INTERVAL_S", 0.0)


@pytest.fixture(autouse=True)
def _section_readback_routes() -> None:
    """Serve the section readbacks verify added on 2026-12-13.

    They run on every live build; the fake answers them from canned SPR1
    data (this module's only site code) so scripted tests don't need three
    more outcomes each.
    """
    groups = ("common", "criticalapps", "videoconferencing", "email")
    # rendered per peer by the template that writes them (P0-1 regression:
    # a fixture that inventories the YAML by hand tests only itself)
    try:
        rows = _rows_for(make_ctx())
    except Exception:                      # pragma: no cover - defensive
        rows = []
    FakeTransport.FALLBACKS = {
        "/gms/appliance/preconfiguration": rows,
        "/applicationDefinition/appExpressGroup/association": [
            {"nePk": pk, "appExpressGroupName": group}
            for pk in ("19.NE", "20.NE") for group in groups
        ],
        "/networktemplates": [
            {"id": "tmpl-1", "name": "SPR1-vEX-Baseline",
             "port_usages": {"trunk": {"mode": "trunk",
                                       "networks": ["LAB-CORE", "SPR1"],
                                       "stp_edge": False}}},
        ],
    }
    yield
    FakeTransport.FALLBACKS = {}


def _rows_for(ctx, overrides: dict | None = None,
              tags: dict | None = None) -> list[dict]:
    """Preconfig rows RENDERED per appliance, as the orch would hold them.

    The contract is per peer (with no VRRP each box hands out its own
    address), so one blob can never serve both rows -- the same mistake
    the verifier itself made.
    """
    import base64 as _b64

    from pipeline.stages import preconfig_ztp

    out = []
    for index, appliance in enumerate(ctx.appliances):
        doc = yaml.safe_load(preconfig_ztp.render_preconfig(ctx, appliance))
        if overrides:
            doc.update(overrides)
        tag = (tags or {}).get(appliance, ctx.expected_tags[appliance])
        out.append({"id": 60 + index, "tag": tag,
                    "configData": _b64.b64encode(
                        yaml.safe_dump(doc).encode()).decode()})
    return out


def test_preconfig_sections_passes_on_the_rendered_contract() -> None:
    """HA pair, both rows exactly as the template renders them."""
    ctx = make_ctx()
    status, obs = verify.preconfig_sections_verdict(
        ctx, _rows_for(ctx))
    assert status == "pass", obs


def test_preconfig_sections_names_the_missing_peer() -> None:
    """A lone EC01 row must not pass: the tag match is exact per appliance."""
    ctx = make_ctx()
    rows = _rows_for(ctx)
    rows = [r for r in rows if r["tag"] == "SPR1-EC01"]
    status, obs = verify.preconfig_sections_verdict(ctx, rows)
    assert status == "fail"
    assert "SPR1-EC02" in json.dumps(obs)
    assert "peer missing" in json.dumps(obs)


def test_preconfig_sections_reports_field_path_and_values() -> None:
    """A changed DHCP gateway is reported with path + expected + observed."""
    ctx = make_ctx()
    rows = _rows_for(ctx)
    doc = yaml.safe_load(base64.b64decode(rows[0]["configData"]))
    doc["deploymentInfo"]["dhcpInfo"][0]["gatewayIpAddress"] = "10.0.0.1"
    rows[0]["configData"] = base64.b64encode(yaml.safe_dump(doc).encode()).decode()
    status, obs = verify.preconfig_sections_verdict(ctx, rows)
    assert status == "fail"
    detail = json.dumps(obs)
    assert "deploymentInfo.dhcpInfo" in detail
    assert "expected" in detail and "observed" in detail


def test_preconfig_sections_passes_standalone_without_vrrp() -> None:
    """No vrrp in the manifest -> the section is not required at all."""
    ctx = make_ctx()
    ctx.manifest["vrrp"] = None
    ctx.manifest.pop("lan_dhcp", None)
    status, obs = verify.preconfig_sections_verdict(
        ctx, _rows_for(ctx))
    assert status == "pass", obs


def test_preconfig_sections_reports_a_wrong_vip_and_custom_groups() -> None:
    ctx = make_ctx()
    status, obs = verify.preconfig_sections_verdict(ctx, _rows_for(
        ctx, overrides={"appExpressGroups": ["custom-one", "custom-two"],
                        "vrrp": {"vrrpEntries": [
                            {"groupId": 248,
                             "virtualIpAddress": "192.168.248.99"}]}}))
    detail = json.dumps(obs)
    assert status == "fail"
    assert "vrrp.vrrpEntries.virtualIpAddress" in detail
    assert "custom-one" in detail or "appExpressGroups" in detail


def test_preconfig_sections_calls_unreadable_evidence_unknown() -> None:
    """Undecodable evidence is unknown, never a pass and never a device fault."""
    ctx = make_ctx()
    rows = [{"id": 60, "tag": "SPR1-EC01", "configData": "!!notbase64!!"},
            {"id": 61, "tag": "SPR1-EC02", "configData": "!!notbase64!!"}]
    status, obs = verify.preconfig_sections_verdict(ctx, rows)
    assert status == "unknown", obs


def test_traditional_preconfig_contract_passes_with_cluster_and_failover() -> None:
    ctx = traditional_ctx()
    status, obs = verify.preconfig_sections_verdict(ctx, _rows_for(ctx))
    assert status == "pass", obs
    contract = verify.expected_preconfig_contract(ctx)
    assert contract["cluster_profile"] == "Traditional-HA"
    assert contract["lan_label"] == "Cluster"
    assert contract["dhcp"]["ec01"]["role"] == "primary"
    assert contract["dhcp"]["ec02"]["role"] == "secondary"


def test_preconfig_contract_rejects_stale_dhcp_failover_without_role() -> None:
    ctx = traditional_ctx()
    ctx.manifest["lan_dhcp"] = {"ha_failover": False}
    rows = _rows_for(ctx)
    status, obs = verify.preconfig_sections_verdict(ctx, rows)
    assert status == "pass", obs

    doc = yaml.safe_load(base64.b64decode(rows[0]["configData"]))
    doc["deploymentInfo"]["dhcpInfo"][0]["dhcpHA"] = {}
    rows[0]["configData"] = base64.b64encode(
        yaml.safe_dump(doc).encode()).decode()
    status, obs = verify.preconfig_sections_verdict(ctx, rows)
    assert status == "fail"
    assert "dhcpHA: expected absent" in json.dumps(obs)


@pytest.mark.parametrize(("path", "value", "expected_field"), [
    ("clusterProfile", None, "applianceInfo.clusterProfile"),
    ("clusterProfile", "EdgeHA", "applianceInfo.clusterProfile"),
    ("lanLabel", None, "interfaceLabel"),
    ("dhcpRole", "secondary", "dhcpFailoverRole"),
    ("dhcpRelationship", "wrong-relationship", "foRelationshipName"),
])
def test_traditional_preconfig_contract_rejects_drift(
        path: str, value: str | None, expected_field: str) -> None:
    ctx = traditional_ctx()
    rows = _rows_for(ctx)
    doc = yaml.safe_load(base64.b64decode(rows[0]["configData"]))
    if path == "clusterProfile":
        if value is None:
            doc["applianceInfo"].pop("clusterProfile")
        else:
            doc["applianceInfo"]["clusterProfile"] = value
    elif path == "lanLabel":
        lan = next(row for row in
                   doc["deploymentInfo"]["deploymentInterfaces"]
                   if row["interfaceType"] == "lan")
        lan.pop("interfaceLabel")
    elif path == "dhcpRole":
        doc["deploymentInfo"]["dhcpInfo"][0]["dhcpHA"][
            "dhcpFailoverRole"] = value
    else:
        doc["deploymentInfo"]["dhcpInfo"][0]["dhcpHA"][
            "foRelationshipName"] = value
    rows[0]["configData"] = base64.b64encode(
        yaml.safe_dump(doc).encode()).decode()
    status, obs = verify.preconfig_sections_verdict(ctx, rows)
    assert status == "fail"
    assert expected_field in json.dumps(obs)


class FakeSettleClock:
    """Stand-in for the ``time`` module inside verify's overlay settle.

    ``monotonic()`` only advances when the loop sleeps, so a 600 s
    budget at a 25 s cadence costs ZERO real seconds — the budget
    arithmetic and the poll count stay exactly what the live lane runs.
    """

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += float(seconds)


def spring_manifest(**overrides: Any) -> dict[str, Any]:
    """Spring-Taylor shaped manifest (the chunk-4/6/7 spec) + the
    execute-only mappings verify's Mist checks consume."""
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
        "base_license_tier": {"display": "Unlimited",
                              "bandwidth": 1000000000},
        "advanced_security_license": True,
        "ids_mode": "ips_lookaside",
        "hpe_sse": True,
        "mist_onboarding": True,
        "appliance_tags": {"ec01": "SPR1-EC01", "ec02": "SPR1-EC02"},
        "appliance_mgmt_ips": {"ec01": "192.168.254.11",
                               "ec02": "192.168.254.12"},
        "appliance_macs": {"ec01": MAC01, "ec02": MAC02.upper()},
    }
    manifest.update(overrides)
    # [2026-12-10] pinned to the explicit wizard lane — the product
    # default is now the ztp lane; these mechanics tests were written
    # against the wizard world.
    manifest["deployment_lane"] = "wizard"
    return manifest


def write_manifest(tmp_path: pathlib.Path, manifest: dict[str, Any]
                   ) -> pathlib.Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays scripted
    outcomes — the same seam every chunk-3..9 suite fakes."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self.outcomes: list[Any] = []

    def add(self, *outcomes: Any) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    #: URL-substring -> canned payload; consulted BEFORE the scripted
    #: outcomes so the always-on section readbacks never consume them.
    FALLBACKS: dict[str, Any] = {}

    def _fallback(self, method: str, url: str) -> Any | None:
        path = url.split("?", 1)[0]
        if method.upper() != "GET":
            return None
        for needle, payload in self.FALLBACKS.items():
            if path.endswith(needle):
                return (200, json.dumps(payload).encode("utf-8"))
        return None

    def __call__(self, request: Any, timeout: float) -> Any:
        headers = {key.lower(): value for key, value in request.header_items()}
        self.seen.append({
            "method": request.get_method(),
            "url": request.full_url,
            "headers": headers,
            "body": request.data,
            "timeout": timeout,
        })
        url = str(getattr(request, "full_url", "") or "")
        fallback = self._fallback(request.get_method(), url)
        if fallback is not None:
            return fallback
        if not self.outcomes:
            return 200, b"{}"
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        _tag, status, body = outcome
        return status, body


def http_error(code: int, body: bytes = b"") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://orch.example/gms/rest/x", code, f"HTTP {code}",
        email.message.Message(), _io.BytesIO(body),
    )


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def make_io(tmp_path: pathlib.Path, fake: FakeTransport) -> StageIO:
    """Direct StageIO seam: BOTH providers registered (verify reads
    orchestrator state and Mist sites/inventory)."""
    ledger = CallLedger()
    providers = {
        "orch": Provider(name="orch", base=ORCH_BASE,
                         headers={"X-Auth-Token": ENV["ORCH_API_KEY"]}),
        "mist": Provider(name="mist", base=MIST_BASE,
                         headers={"Authorization":
                                  f"Token {ENV['MIST_TOKEN']}"},
                         org_id=MIST_ORG),
    }
    return StageIO(dry_run=False, out_dir=tmp_path / "out",
                   http=ExecuteHttp(providers, ledger, transport=fake))


def make_ctx(**overrides: Any) -> BuildContext:
    ctx = BuildContext.from_manifest(spring_manifest(**overrides))
    # org id rides in ctx (execute env is injected once by run_build);
    # stage tests pin it directly so no env coupling is needed.
    ctx.mist_org_id = MIST_ORG
    return ctx


def traditional_ctx() -> BuildContext:
    manifest = spring_manifest(deployment_type="traditional_ha",
                               edge_ha=False)
    manifest["site"]["code"] = "SPR01"
    manifest["lan"] = {
        "cidr": "192.168.245.0/24", "vlan": 245,
        "gateway": "192.168.245.1", "ec01_ip": "192.168.245.2",
        "ec02_ip": "192.168.245.3",
    }
    manifest["vrrp"] = {
        "instances": [{"side": "lan", "vlan": 245,
                       "vip": "192.168.245.1", "group": 245}],
        "ec01_priority": 200, "ec02_priority": 128,
    }
    manifest["wan_labels"] = {
        "ec01": ["LOCAL_INET", "LOCAL_INET2"],
        "ec02": ["LOCAL_INET", "LOCAL_INET2"],
    }
    manifest["deployment_lane"] = "preconfig_ztp"
    return BuildContext.from_manifest(manifest)


def preconfig_edge_ha_ctx() -> BuildContext:
    ctx = BuildContext.from_manifest({
        **spring_manifest(), "deployment_lane": "preconfig_ztp"})
    ctx.mist_org_id = MIST_ORG
    return ctx


# ------------------------------------------------------- scripted worlds
def approved_rows(ec01_pk: str = "19.NE",
                  ec02_pk: str = "20.NE") -> list[dict[str, Any]]:
    """Verified shape: rows nest applianceInfo with the hostname."""
    return [
        {"nePk": ec01_pk, "uuid": "uuid-ec01", "publicIp": "203.0.113.10",
         "applianceInfo": {"hostname": "Spring-Taylor-EC01"}},
        {"nePk": ec02_pk, "uuid": "uuid-ec02", "publicIp": "203.0.113.11",
         "applianceInfo": {"hostname": "Spring-Taylor-EC02"}},
    ]


GROUP_TREE: list[dict[str, Any]] = [
    {"id": "0.Network", "name": "Root", "parentId": ""},
    {"id": "6.Network", "name": "Network", "parentId": "0.Network"},
    {"id": "13.Network", "name": "Orlando", "parentId": "6.Network"},
    {"id": "16.Network", "name": "Spring", "parentId": "6.Network"},
]

YODER_ROW: dict[str, Any] = {
    "id": "site-yoder", "name": "Yoder-Taylor",
    "address": "500 Yoder Rd", "country_code": "US",
    "timezone": "America/New_York",
    "latlng": {"lat": 39.9, "lng": -75.3},
}


def site_row(ctx: BuildContext, **overrides: Any) -> dict[str, Any]:
    """A site row matching EVERY requested create field (the readback
    gate's happy world)."""
    site = ctx.manifest.get("site") or {}
    row: dict[str, Any] = {
        "id": SITE_ID,
        "name": ctx.name,
        "address": site.get("address") or "",
        "country_code": site.get("country_code") or "",
        "timezone": site.get("timezone") or "",
        "latlng": {"lat": site.get("lat"), "lng": site.get("lng")},
        "notes": ctx.site_notes,
        "org_id": MIST_ORG,
    }
    row.update(overrides)
    return row


def staged_license_rows(ctx: BuildContext) -> list[dict[str, Any]]:
    """License readback rows whose licenseRequest mirrors the manifest
    (tier + adv_sec) — the staged/granted world."""
    return [
        {"nePk": ctx.ne_pk(appliance),
         "licenseRequest": orch_extras.build_license_desired_fx(
             ctx, appliance)}
        for appliance in ctx.appliances
    ]


def inventory_rows(ctx: BuildContext) -> list[dict[str, Any]]:
    """Live inventory: both site MACs assigned to the site + the vEX row
    by name (plus a foreign row the checks must ignore)."""
    macs = ctx.manifest.get("appliance_macs") or {}
    rows: list[dict[str, Any]] = [
        {"mac": "5C5C45DD0099", "site_id": "site-yoder", "model": "ECV"},
        {"name": ctx.vex_hostname, "mac": "02:00:04:5c:5c:45:dd:aa",
         "site_id": SITE_ID, "model": "vJUNOS"},
    ]
    for appliance in ctx.appliances:
        rows.append({"mac": str(macs.get(appliance) or ""),
                     "site_id": SITE_ID, "model": "ECV"})
    return rows


def verify_outcomes(ctx: BuildContext) -> list[Any]:
    """The full post-build world every check passes against — the same
    ordering the execute block dispatches (exact list asserted)."""
    from pipeline.stages import preconfig_ztp

    outcomes = [
        ok(approved_rows()),                     # 1 reconcile + appliance-state
        ok(approved_rows()),   # 2 GET /appliance tree join (verify join)
        ok(GROUP_TREE),                          # 3 group tree
        ok({pk: {"regionId": 1, "regionName": "NorthAmerica"}
            for pk in ctx.ne_pks}),              # 3 regions readback
    ]
    if ctx.is_edge_ha or ctx.is_traditional_ha:
        outcomes.append(ok({ctx.code: {"clusterName": ctx.code,
                                       "inSync": True,
                                       "members": list(ctx.ne_pks)}})
                          )  # 4 cluster
    # [Greg 2026-12-11] no VRRP readback outcomes: the check is gone
    outcomes.extend([
        ok({oid: list(ctx.ne_pks) + ["10.NE"]
            for oid in orch_extras.OVERLAY_IDS}),             # overlays
        ok({"nePks": ["3.NE"] + ctx.ne_pks, "ids": [],
            "disabled": ["3.NE"], "ips_lookaside": list(ctx.ne_pks),
            "ips_inline": []}),                                # ids state
        ok(staged_license_rows(ctx)),                          # license
        ok({"enabled": [                                       # hpe sse
            {"nePk": pk, "priority": 1, "lastUpdateTime": 1700000000000}
            for pk in ctx.ne_pks]}),
    ])
    if ctx.manifest.get("mist_onboarding", True):
        outcomes.append(ok([YODER_ROW, site_row(ctx)]))        # sites
        outcomes.append(ok(inventory_rows(ctx)))               # inventory
    for app in ctx.appliances:
        payload = orch_deploy.build_deployment(ctx, app)
        assert payload is not None
        rows = [row for modeif in payload["modeIfs"]
                for row in modeif["applianceIPs"]]
        if ctx.lane == "preconfig_ztp":
            vlans = {row["name"].rsplit(".", 1)[-1]
                     for row in preconfig_ztp.interface_plan(ctx, app)
                     if row.get("type") == "wan"
                     and row.get("addressing_mode") == "dhcpv4"
                     and row.get("dhcp") is True}
            for row in rows:
                if row.get("wanSide") is True and str(row.get("vlan")) in vlans:
                    row.update(dhcp=True, intf_mode="dhcpv4")
            has_dhcp = bool(vlans)
        else:
            has_dhcp = any(row.get("dhcp") is True
                           and row.get("intf_mode") == "dhcpv4"
                           for row in rows)
        if has_dhcp:
            outcomes.append(ok(payload))
    return outcomes


def verify_detail(tmp_path: pathlib.Path) -> dict[str, Any]:
    return json.loads((tmp_path / "out" / "verify-execute.json")
                      .read_text(encoding="utf-8"))


def edge_ha_dispatch(ctx: BuildContext) -> list[str]:
    """The exact expected dispatch list (edge_ha + mist onboarding)."""
    return [
        APPROVED_URL,
        ORCH_BASE + "/appliance",   # tree nePk join (new)
        GROUP_TREE_URL,
        REGIONS_URL,
        CLUSTER_URL,
        OVERLAY_URL,
        IDS_URL,
        LICENSE_URL,
        SSE_URL,
        SITES_URL,
        INVENTORY_URL,
        PRECONFIG_URL,
        APPEXPRESS_URL,
        NETWORKTEMPLATES_URL,
        *([ORCH_BASE + f"/appliance/rest?nePk={ctx.ne_pk(app)}&url=deployment"
           for app in ctx.appliances] if ctx.lane == "preconfig_ztp" else []),
    ]


# ------------------------------------------------------------ happy path
def test_execute_happy_path_exact_get_dispatch_list(tmp_path: Path) -> None:
    """AC1: the EXACT read-only dispatch list (every call a GET, in
    check order), all checks pass, per-check detail with expected from
    the checklist and observed from the live readback."""
    ctx = make_ctx()
    fake = FakeTransport().add(*verify_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", url) for url in edge_ha_dispatch(ctx)
    ]

    # ---- ledger: 14 GETs, reconcile reads unstamped, rest stamped
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 15))
    assert all(call["ok"] for call in calls)
    assert all(call["method"] == "GET" for call in calls)
    assert "nePk_source" not in calls[0]          # the reconciliation reads
    assert "nePk_source" not in calls[1]           # (approved list + tree)
    # orch records carry the stamp: aggregate for site-level checks;
    # the Mist calls carry no nePk.
    # orch records carry the stamp (the mist reads do not), and the two
    # section readbacks reuse the aggregate nePk
    stamped = [c for c in calls if c.get("nePk_source") == "allocated"]
    assert len(stamped) == 9
    assert "nePk_source" not in calls[9]            # mist sites
    assert "nePk_source" not in calls[10]           # mist inventory

    # ---- per-check detail --------------------------------------------
    detail = verify_detail(tmp_path)
    assert detail["get_only"] is True
    assert detail["site"] == "SPR1"
    assert detail["ne_pk"]["match_field"] == "hostname"
    assert [entry["nePk_source"] for entry in detail["ne_pk"]["appliances"]] \
        == ["allocated", "allocated"]
    checks = detail["checks"]
    assert [c["id"] for c in checks] == [
        "orch-appliance-state", "orch-group-region", "orch-cluster",
        "orch-tunnels", "orch-ids-state", "orch-license",
        "orch-sse", "mist-site-readback", "mist-ecv-connected",
        "mist-vex-connected",
        "preconfig-sections", "orch-idsips", "orch-appexpress",
        "mist-switch-trunk",
        "orch-wan-leases",
        "lab-identity",
    ]
    assert all(c["status"] == "pass" for c in checks[:-2])
    assert checks[-2]["status"] == "skipped"
    assert checks[-1]["status"] == "skipped"
    assert "read-only GET" in checks[-1]["reason"]
    # expected rides verbatim from the checklist item
    checklist = json.loads((tmp_path / "out" / "verify-checklist.json")
                           .read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in checklist["checks"]}
    for check in checks:
        assert check["expected"] == by_id[check["id"]]["expected"]
    # observed values are the live readbacks, never guesses
    assert checks[2]["observed"] == \
        "cluster 'SPR1' carries both pair nePks in GET /cluster?cached=false"
    assert checks[2]["inSync"] is True
    assert checks[3]["observed"]["site_pks_associated_per_overlay"] == \
        {oid: 2 for oid in ("1", "2", "3", "4", "5")}
    assert checks[4]["observed"]["nePks_union_matches"] is True
    assert checks[4]["observed"]["site_pks_buckets"] == \
        {"19.NE": "ips_lookaside", "20.NE": "ips_lookaside"}
    assert checks[5]["observed"] == {
        "19.NE": "staged (tier + adv_sec mirror the manifest)",
        "20.NE": "staged (tier + adv_sec mirror the manifest)",
    }
    # [Greg 2026-12-09] the HPE SSE association readback: both site nePks
    # in the org-wide 'enabled' list (swg_enable's write, verified)
    assert checks[6]["observed"] == {
        "site_pks_associated": {"19.NE": True, "20.NE": True},
        "enabled_rows": 2, "missing": [],
    }
    assert f"site_id {SITE_ID}" in checks[7]["observed"]
    assert checks[8]["observed"] == {
        "ec01": f"site_id {SITE_ID}", "ec02": f"site_id {SITE_ID}"}
    assert checks[9]["observed"] == \
        f"row 'Spring-Taylor-vEX' found, site_id {SITE_ID}"

    assert result.artifacts == ["verify-checklist.json", "verify-execute.json"]
    assert result.summary == (
        "16 check(s): 14 pass, 0 fail, 2 skipped (read-only GETs only)")
    # no secret VALUE anywhere in the artifacts
    for path in (tmp_path / "out").glob("*.json"):
        text = path.read_text(encoding="utf-8")
        assert ENV["ORCH_API_KEY"] not in text
        assert ENV["MIST_TOKEN"] not in text


# ------------------------------------------------- failing check (legible)
def test_execute_cluster_read_falls_back_to_cached_on_500(
        tmp_path: Path) -> None:
    """[Live calibration 2026-12-09, ORO1 run 32867a69] the uncached
    full-list rebuild 500s tenant-wide whenever ANY cluster is orphaned
    (dead members left behind by a lab deletion; no REST removal
    route).  verify falls back to the CACHED map — one extra GET — and
    the cluster check still passes against it."""
    ctx = make_ctx()
    base = verify_outcomes(ctx)
    # the cluster outcome is index 4 (right after the four reconcile /
    # group / region reads) on an edge_ha ctx — splice in the 500.
    cluster_ok_outcome = base[4]
    assert ctx.is_edge_ha
    outcomes = base[:4] + [
        http_error(500, b"There was an internal server error."),
        cluster_ok_outcome,                    # the CACHED map reply
    ] + base[5:]
    fake = FakeTransport().add(*outcomes)
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted outcome consumed, in order
    dispatch = edge_ha_dispatch(ctx)
    expected = dispatch[:5] + [ORCH_BASE + "/cluster?cached=true"] \
        + dispatch[5:]
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", url) for url in expected]

    checks = verify_detail(tmp_path)["checks"]
    cluster_check = next(c for c in checks if c["id"] == "orch-cluster")
    assert cluster_check["status"] == "pass"
    assert cluster_check["observed"] == (
        f"cluster '{ctx.code}' carries both pair nePks in "
        "GET /cluster?cached=true")
    assert cluster_check["inSync"] is True


def test_execute_traditional_ha_reads_cluster_pair(
        tmp_path: Path) -> None:
    ctx = traditional_ctx()
    FakeTransport.FALLBACKS["/gms/appliance/preconfiguration"] = _rows_for(ctx)
    FakeTransport.FALLBACKS["/networktemplates"] = [
        {"id": "tmpl-1", "name": "SPR01-vEX-Baseline",
         "port_usages": {"trunk": {"mode": "trunk",
                                   "networks": ["LAB-CORE", "SPR01"],
                                   "stp_edge": False}}},
    ]
    fake = FakeTransport().add(*verify_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    cluster = next(check for check in verify_detail(tmp_path)["checks"]
                   if check["id"] == "orch-cluster")
    assert cluster["status"] == "pass"
    assert cluster["inSync"] is True
    assert any(call["url"] == CLUSTER_URL for call in fake.seen)


@pytest.mark.parametrize("appliance", ["ec01", "ec02"])
@pytest.mark.parametrize("bad_ip", ["0.0.0.0", "", "not-an-ip"])
def test_wan_lease_missing_on_either_peer_fails(
        tmp_path: Path, appliance: str, bad_ip: str) -> None:
    ctx = traditional_ctx()
    FakeTransport.FALLBACKS["/gms/appliance/preconfiguration"] = _rows_for(ctx)
    FakeTransport.FALLBACKS["/networktemplates"][0]["name"] = "SPR01-vEX-Baseline"
    FakeTransport.FALLBACKS["/networktemplates"][0]["port_usages"]["trunk"]["networks"] = [
        "LAB-CORE", ctx.code]
    outcomes = verify_outcomes(ctx)
    index = list(ctx.appliances).index(appliance) - len(ctx.appliances)
    payload = json.loads(outcomes[index][2])
    wan = next(row for modeif in payload["modeIfs"]
               for row in modeif["applianceIPs"]
               if row.get("wanSide") and str(row.get("vlan")) == "93")
    wan["vlan"] = "93"
    wan["ip"] = bad_ip
    outcomes[index] = ok(payload)
    result = verify.run(ctx, make_io(tmp_path, FakeTransport().add(*outcomes)))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert not result.ok
    assert check["status"] == "fail"
    assert any(row["nePk"] == ctx.ne_pk(appliance)
               and row["interface"] == "wan0.93"
               and row["label"] == "LOCAL_INET2"
               and row["ip"] == bad_ip and not row["valid"]
               for row in check["observed"])


@pytest.mark.parametrize("bad_payload", [
    {}, {"modeIfs": "unreadable"},
    {"modeIfs": [{"applianceIPs": []}]},
    {"modeIfs": [{"applianceIPs": [None]}]},
])
def test_wan_lease_missing_or_unreadable_readback_fails(
        tmp_path: Path, bad_payload: Any) -> None:
    ctx = preconfig_edge_ha_ctx()
    outcomes = verify_outcomes(ctx)
    outcomes[-1] = ok(bad_payload)
    result = verify.run(ctx, make_io(tmp_path, FakeTransport().add(*outcomes)))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert not result.ok
    assert check["status"] == "fail"
    assert any(row["nePk"] == ctx.ne_pk("ec02")
               and row["interface"] == "wan0.92"
               and row["label"] == "LOCAL_INET2"
               and not row["valid"] for row in check["observed"])


def test_wan_leases_all_rendered_traditional_interfaces_pass(tmp_path: Path) -> None:
    ctx = traditional_ctx()
    FakeTransport.FALLBACKS["/gms/appliance/preconfiguration"] = _rows_for(ctx)
    FakeTransport.FALLBACKS["/networktemplates"][0]["name"] = "SPR01-vEX-Baseline"
    FakeTransport.FALLBACKS["/networktemplates"][0]["port_usages"]["trunk"]["networks"] = [
        "LAB-CORE", ctx.code]
    result = verify.run(ctx, make_io(tmp_path, FakeTransport().add(*verify_outcomes(ctx))))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert result.ok, result.summary
    assert check["status"] == "pass"
    assert {(row["nePk"], row["interface"]) for row in check["observed"]} == {
        (ctx.ne_pk(app), f"wan0.{vlan}")
        for app in ctx.appliances for vlan in (92, 93)}


def test_wan_lease_wizard_static_lane_skips(tmp_path: Path) -> None:
    ctx = make_ctx()
    fake = FakeTransport().add(*verify_outcomes(ctx))
    result = verify.run(ctx, make_io(tmp_path, fake))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert result.ok, result.summary
    assert check["status"] == "skipped"
    assert "no DHCP-expected WAN" in check["reason"]
    assert "wizard" in check["reason"]
    assert not any("url=deployment" in call["url"] for call in fake.seen)


@pytest.mark.parametrize(("lease_ip", "status"), [
    ("0.0.0.0", "fail"),
    ("192.168.92.45", "pass"),
])
def test_wan_lease_wizard_mixed_static_and_dhcp(
        tmp_path: Path, lease_ip: str, status: str) -> None:
    ctx = make_ctx(deployment_type="traditional_ha", edge_ha=False, interfaces=[
        {"name": "lan0", "role": "lan", "vlan": 248,
         "cidr": "192.168.248.0/24", "dhcp": True,
         "gateway": "192.168.248.1", "label": "", "vrrp": True,
         "vip": "192.168.248.1"},
        {"name": "wan0", "role": "wan", "vlan": 92, "cidr": "",
         "dhcp": True, "label": "LOCAL_INET"},
        {"name": "wan1", "role": "wan", "vlan": 93,
         "cidr": "192.168.93.0/24", "dhcp": False, "label": "LOCAL_INET2"},
    ])
    FakeTransport.FALLBACKS["/gms/appliance/preconfiguration"] = _rows_for(ctx)
    outcomes = verify_outcomes(ctx)
    for index in range(-len(ctx.appliances), 0):
        payload = json.loads(outcomes[index][2])
        rows = [row for modeif in payload["modeIfs"]
                for row in modeif["applianceIPs"]]
        dhcp = next(row for row in rows
                    if row.get("dhcp") is True
                    and row.get("intf_mode") == "dhcpv4")
        static = next(row for row in rows if row.get("wanSide") is True
                      and str(row.get("vlan")) == "93")
        assert static["ip"] != "0.0.0.0"
        dhcp["ip"] = lease_ip
        outcomes[index] = ok(payload)
    result = verify.run(ctx, make_io(tmp_path, FakeTransport().add(*outcomes)))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert check["status"] == status
    assert result.ok is (status == "pass")
    assert [(row["nePk"], row["interface"], row["label"], row["ip"])
            for row in check["observed"]] == [
        (ctx.ne_pk("ec01"), "wan0.92", "LOCAL_INET", lease_ip),
        (ctx.ne_pk("ec02"), "wan0.92", "LOCAL_INET2", lease_ip)]


def test_wan_lease_static_readback_cannot_satisfy_dhcp(tmp_path: Path) -> None:
    ctx = preconfig_edge_ha_ctx()
    outcomes = verify_outcomes(ctx)
    payload = json.loads(outcomes[-1][2])
    wan = next(row for modeif in payload["modeIfs"]
               for row in modeif["applianceIPs"]
               if row.get("wanSide") and str(row.get("vlan")) == "92")
    wan.update(dhcp=False, intf_mode="static", ip="192.168.92.31")
    outcomes[-1] = ok(payload)
    result = verify.run(ctx, make_io(tmp_path, FakeTransport().add(*outcomes)))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert not result.ok
    assert check["status"] == "fail"
    assert check["observed"][1]["ip"] == "<missing>"
    assert not check["observed"][1]["valid"]


def test_wan_lease_static_only_plan_skips(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from pipeline.stages import preconfig_ztp

    ctx = preconfig_edge_ha_ctx()
    original = preconfig_ztp.interface_plan

    def static_plan(ctx: BuildContext, app: str) -> list[dict[str, Any]]:
        plan = original(ctx, app)
        for row in plan:
            if row["type"] == "wan":
                row.update(addressing_mode="static", dhcp=False)
        return plan

    monkeypatch.setattr(preconfig_ztp, "interface_plan", static_plan)
    outcomes = verify_outcomes(ctx)
    fake = FakeTransport().add(*outcomes)
    result = verify.run(ctx, make_io(tmp_path, fake))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert result.ok, result.summary
    assert check["status"] == "skipped"
    assert "no DHCP-expected WAN" in check["reason"]
    assert not any("url=deployment" in call["url"] for call in fake.seen)


def test_wan_lease_ignores_static_interfaces(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from pipeline.stages import preconfig_ztp

    ctx = preconfig_edge_ha_ctx()
    original = preconfig_ztp.interface_plan

    def mixed_plan(ctx: BuildContext, app: str) -> list[dict[str, Any]]:
        plan = original(ctx, app)
        plan.append({"type": "wan", "name": "wan0.93", "label": "LOCAL_INET2",
                     "addressing_mode": "static", "dhcp": False})
        return plan

    monkeypatch.setattr(preconfig_ztp, "interface_plan", mixed_plan)
    result = verify.run(ctx, make_io(tmp_path, FakeTransport().add(*verify_outcomes(ctx))))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert result.ok, result.summary
    assert check["status"] == "pass"
    assert len(check["observed"]) == len(ctx.appliances)
    assert all(row["interface"] == "wan0.92" for row in check["observed"])


def test_wan_lease_edge_ha_checks_only_shared_segment(tmp_path: Path) -> None:
    ctx = preconfig_edge_ha_ctx()
    outcomes = verify_outcomes(ctx)
    payload = json.loads(outcomes[-1][2])
    wan = next(row for modeif in payload["modeIfs"]
               for row in modeif["applianceIPs"]
               if row.get("wanSide") and str(row.get("vlan")) == "92")
    wan["ip"] = "0.0.0.0"
    outcomes[-1] = ok(payload)
    result = verify.run(ctx, make_io(tmp_path, FakeTransport().add(*outcomes)))
    check = next(c for c in verify_detail(tmp_path)["checks"]
                 if c["id"] == "orch-wan-leases")
    assert not result.ok
    assert check["status"] == "fail"
    assert [(row["nePk"], row["interface"], row["label"])
            for row in check["observed"]] == [
        (ctx.ne_pk("ec01"), "wan0.92", "LOCAL_INET"),
        (ctx.ne_pk("ec02"), "wan0.92", "LOCAL_INET2")]
    assert check["observed"][1]["ip"] == "0.0.0.0"


@pytest.mark.parametrize(
    ("cluster_detail", "observed_sync"),
    [
        ({"inSync": False}, "inSync=False"),
        ({}, "inSync='<missing>'"),
    ],
)
def test_execute_traditional_ha_cluster_requires_insync(
        tmp_path: Path, cluster_detail: dict[str, Any],
        observed_sync: str) -> None:
    ctx = traditional_ctx()
    FakeTransport.FALLBACKS["/gms/appliance/preconfiguration"] = _rows_for(ctx)
    FakeTransport.FALLBACKS["/networktemplates"] = [
        {"id": "tmpl-1", "name": "SPR01-vEX-Baseline",
         "port_usages": {"trunk": {"mode": "trunk",
                                   "networks": ["LAB-CORE", "SPR01"],
                                   "stp_edge": False}}},
    ]
    outcomes = verify_outcomes(ctx)
    outcomes[4] = ok({ctx.code: {
        "clusterName": ctx.code, **cluster_detail, "members": list(ctx.ne_pks)}})
    fake = FakeTransport().add(*outcomes)
    result = verify.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    cluster = next(check for check in verify_detail(tmp_path)["checks"]
                   if check["id"] == "orch-cluster")
    assert cluster["status"] == "fail"
    assert observed_sync in cluster["observed"]
    assert all(ne_pk in cluster["observed"] for ne_pk in ctx.ne_pks)
    assert cluster["inSync"] is cluster_detail.get("inSync")


def test_execute_failing_check_recorded_not_crashed(tmp_path: Path) -> None:
    """AC2: live state != expected -> the check is RECORDED as fail with
    observed vs expected, the stage keeps collecting every remaining
    check (not a crash), and the stage outcome is ok: False."""
    ctx = make_ctx()
    outcomes = verify_outcomes(ctx)
    # regions readback (index 3): ec01 drifted to EMEA
    outcomes[3] = ok({"19.NE": {"regionId": 2, "regionName": "EMEA"},
                      "20.NE": {"regionId": 1,
                                "regionName": "NorthAmerica"}})
    fake = FakeTransport().add(*outcomes)
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok is False
    assert fake.outcomes == []          # EVERY check still ran
    assert len(fake.seen) == 14         # no early exit after the failure
    assert all(call["method"] == "GET" for call in fake.seen)
    assert result.summary == (
        "16 check(s): 13 pass, 1 fail, 2 skipped (read-only GETs only); "
        "FAILED: orch-group-region")

    detail = verify_detail(tmp_path)
    checks = {c["id"]: c for c in detail["checks"]}
    failed = checks["orch-group-region"]
    assert failed["status"] == "fail"
    assert failed["observed"]["regions"]["19.NE"] == "EMEA"
    assert "NorthAmerica" in failed["expected"]
    # the other checks were still collected and still pass
    assert checks["orch-tunnels"]["status"] == "pass"
    assert checks["mist-site-readback"]["status"] == "pass"


def test_execute_unmatched_region_pk_is_a_fail(tmp_path: Path) -> None:
    """A site nePk missing from the regions readback entirely is a fail
    with observed None — never silently read as matching."""
    ctx = make_ctx()
    outcomes = verify_outcomes(ctx)
    outcomes[3] = ok({"20.NE": {"regionId": 1, "regionName": "NorthAmerica"}})
    fake = FakeTransport().add(*outcomes)
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok is False
    detail = verify_detail(tmp_path)
    failed = next(c for c in detail["checks"]
                  if c["id"] == "orch-group-region")
    assert failed["observed"]["regions"]["19.NE"] is None


# -------------------------------------------------- overlay settle gates
def test_execute_overlay_settle_polls_until_associated(
        tmp_path: Path) -> None:
    """[Live 2026-12-12, ORO1 build db8f1479] the FIRST association read
    is incomplete (the orch is still building the ``<CODE>_gtwan``
    location and its IPsec tunnels asynchronously) and the next read is
    complete: the check PASSES after N polls — same assertion, one extra
    GET — and the detail records the poll count and elapsed seconds."""
    ctx = make_ctx()
    assert ctx.is_edge_ha
    base = verify_outcomes(ctx)
    # overlay '5' still missing BOTH site nePks on the first read
    partial = ok({oid: (list(ctx.ne_pks) + ["10.NE"] if oid != "5"
                        else ["10.NE"])
                  for oid in orch_extras.OVERLAY_IDS})
    # the overlay outcome sits at index 5 (4 reconcile/group/region
    # reads + the cluster read) — splice the partial read in FRONT of it
    outcomes = base[:5] + [partial, base[5]] + base[6:]
    fake = FakeTransport().add(*outcomes)
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    expected = edge_ha_dispatch(ctx)
    expected = expected[:5] + [OVERLAY_URL, OVERLAY_URL] + expected[6:]
    assert [(call["method"], call["url"]) for call in fake.seen] == \
        [("GET", url) for url in expected]
    assert [call["url"] for call in fake.seen].count(OVERLAY_URL) == 2

    tunnels = next(c for c in verify_detail(tmp_path)["checks"]
                   if c["id"] == "orch-tunnels")
    assert tunnels["status"] == "pass"
    observed = tunnels["observed"]
    assert observed["settle_polls"] == 2
    assert observed["missing_overlays"] == {}          # settled, not loosened
    assert observed["site_pks_associated_per_overlay"] == \
        {oid: 2 for oid in ("1", "2", "3", "4", "5")}
    # the autouse fixture neutralized the cadence: no real seconds spent
    assert observed["settle_budget_s"] == verify.OVERLAY_SETTLE_BUDGET_S
    assert 0.0 <= observed["settle_elapsed_s"] < 1.0


def test_execute_overlay_settle_budget_expiry_names_missing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A read that NEVER completes fails only when the settle budget
    expires — the assertion is untouched (still every site nePk in every
    overlay id) and the failure names the overlay ids and the nePks
    still missing from each of them."""
    ctx = make_ctx()
    assert ctx.is_edge_ha
    base = verify_outcomes(ctx)
    never = ok({oid: ["10.NE"] for oid in orch_extras.OVERLAY_IDS})
    # the real cadence (the autouse fixture neutralized it to 0) against
    # a fake clock: the budget decides the poll count, zero real seconds
    monkeypatch.setattr(verify, "OVERLAY_SETTLE_INTERVAL_S", 25.0)
    monkeypatch.setattr(verify, "time", FakeSettleClock())
    polls = int(verify.OVERLAY_SETTLE_BUDGET_S
                // verify.OVERLAY_SETTLE_INTERVAL_S) + 1
    outcomes = base[:5] + [never] * polls + base[6:]
    fake = FakeTransport().add(*outcomes)
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok is False
    assert fake.outcomes == []
    # one GET per poll, then the remaining checks still ran
    assert [call["url"] for call in fake.seen].count(OVERLAY_URL) == polls
    assert len(fake.seen) == len(edge_ha_dispatch(ctx)) + polls - 1

    checks = {c["id"]: c for c in verify_detail(tmp_path)["checks"]}
    tunnels = checks["orch-tunnels"]
    assert tunnels["status"] == "fail"
    observed = tunnels["observed"]
    assert observed["settle_polls"] == polls
    assert observed["settle_budget_s"] == 600.0
    assert observed["settle_elapsed_s"] == 600.0        # fake-clock elapsed
    # the failure names EVERY still-missing overlay id and its nePks
    assert observed["missing_overlays"] == {
        oid: ["19.NE", "20.NE"] for oid in ("1", "2", "3", "4", "5")}
    assert observed["site_pks_associated_per_overlay"] == \
        {oid: 0 for oid in ("1", "2", "3", "4", "5")}
    # the stage kept collecting: every other check still reported
    assert result.summary == (
        "16 check(s): 13 pass, 1 fail, 2 skipped (read-only GETs only); "
        "FAILED: orch-tunnels")
    assert checks["orch-ids-state"]["status"] == "pass"
    assert checks["mist-site-readback"]["status"] == "pass"
    assert verify_detail(tmp_path)["get_only"] is True


# -------------------------------------------------- loud refusal pattern
def test_execute_unreadable_readback_refuses_loudly(tmp_path: Path) -> None:
    """AC2: an ids readback without the four bucket lists -> the chunk
    6-8 loud refusal; no execute artifact is written."""
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(GROUP_TREE),
        ok({pk: {"regionId": 1, "regionName": "NorthAmerica"}
            for pk in ("19.NE", "20.NE")}),
        ok({"SPR1": {"clusterName": "SPR1", "inSync": True,
                     "members": ["19.NE", "20.NE"]}}),
        ok({oid: ["19.NE", "20.NE"] for oid in ("1", "2", "3", "4", "5")}),
        ok({"unexpected": "shape"}),    # ids state — not the union shape
        ok(True),                       # never reached
    )
    io = make_io(tmp_path, fake)
    result = verify.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "refusing to PUT blind" in result.summary
    assert len(fake.seen) == 7
    assert len(fake.outcomes) == 1     # the license read never consumed
    assert not (tmp_path / "out" / "verify-execute.json").exists()


def test_execute_scalar_readback_refuses_loudly(tmp_path: Path) -> None:
    """A scalar body (e.g. a 200 with an empty body -> None, or a bare
    string) is NOT a legitimate readback any check could be reported
    from — loud refusal before the next dispatch."""
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ("return", 200, b'"just a string"'),   # /gms/group — scalar-ish
        ok(True),                      # never reached
    )
    io = make_io(tmp_path, fake)
    result = verify.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "unreadable shape" in result.summary
    assert len(fake.seen) == 3
    assert not (tmp_path / "out" / "verify-execute.json").exists()


def test_execute_join_tag_fallback_and_tree_ne_pk(
        tmp_path: pathlib.Path) -> None:
    """[Live calibration 2026-12-08, runs 5c117d00/86d19d07] the
    discovery rows keep the FACTORY hostname and carry NO nePk (live
    shape) — the verify join must fall back to the TAG and take the
    nePk from the GET /appliance tree rows (post-apply those carry the
    manifest hostname)."""
    ctx = make_ctx()
    factory_rows = [
        {"uuid": "u1", "applianceInfo": {
            "hostname": "silverpeak-9dff98", "site": "SPR1-EC01"}},
        {"uuid": "u2", "applianceInfo": {
            "hostname": "silverpeak-8c7148", "site": "SPR1-EC02"}},
    ]
    tree_rows = [
        {"nePk": "19.NE", "hostName": "Spring-Taylor-EC01"},
        {"nePk": "20.NE", "hostName": "Spring-Taylor-EC02"},
    ]
    fake = FakeTransport().add(
        ok(factory_rows),     # approved (discovery shape: no nePk)
        ok(tree_rows),        # GET /appliance tree join
        # the rest: the standard post-build world minus BOTH reconcile
        # reads (approved + tree are scripted above)
        *verify_outcomes(ctx)[2:],
    )
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    detail = verify_detail(tmp_path)
    join = detail.get("ne_pk") or {}
    entries = join.get("appliances") or list(join.get("rows") or [])
    assert entries, f"no join detail under keys {sorted(detail)}"
    assert [e.get("match_field") for e in entries] == ["tag", "tag"]
    assert [e.get("nePk") for e in entries] == ["19.NE", "20.NE"]


def test_execute_hostname_not_approved_refuses_before_checks(
        tmp_path: Path) -> None:
    """The landed chunk-4/6/7 reconciliation refusal: no approved row
    matches a hostname -> legible failure before ANY check dispatch."""
    fake = FakeTransport().add(
        ok([{"nePk": "19.NE",
             "applianceInfo": {"hostname": "Other-EC01"}}]),
    )
    io = make_io(tmp_path, fake)
    result = verify.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "Spring-Taylor-EC01" in result.summary
    assert "matched by HOSTNAME" in result.summary
    assert len(fake.seen) == 2
    assert not (tmp_path / "out" / "verify-execute.json").exists()


# ------------------------------------------------------- lane / mode gates
def test_execute_mist_offboarding_drops_mist_checks(tmp_path: Path) -> None:
    """mist_onboarding false -> no Mist GET; checks name why MACs are absent."""
    ctx = make_ctx(mist_onboarding=False)
    fake = FakeTransport().add(*verify_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    urls = [call["url"] for call in fake.seen]
    assert SITES_URL not in urls and INVENTORY_URL not in urls
    assert len(fake.seen) == 11
    detail = verify_detail(tmp_path)
    mist_checks = {c["id"]: c for c in detail["checks"]
                   if c["id"].startswith("mist-")}
    assert set(mist_checks) == {
        "mist-site-readback", "mist-ecv-connected", "mist-vex-connected"}
    assert all(c["status"] == "skipped" for c in mist_checks.values())
    assert "mist_onboarding=false" in mist_checks["mist-ecv-connected"]["reason"]
    assert "did not run" in mist_checks["mist-ecv-connected"]["reason"]
    assert result.summary == (
        "15 check(s): 10 pass, 0 fail, 5 skipped (read-only GETs only)")


def test_execute_standalone_manifest(tmp_path: Path) -> None:
    """standalone: no cluster check (not in the checklist) and no VRRP
    check at all (removed with the preconfig-only lane), one appliance."""
    ctx = make_ctx(edge_ha=False, deployment_type="standalone",
                   vrrp={"instances": [], "ec01_priority": 200})
    # the scripted preconfig rows must match THIS manifest's contract
    FakeTransport.FALLBACKS["/gms/appliance/preconfiguration"] = _rows_for(ctx)
    fake = FakeTransport().add(*verify_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    urls = [call["url"] for call in fake.seen]
    assert CLUSTER_URL not in urls
    assert all("url=vrrp" not in url for url in urls)
    assert len(fake.seen) == 13
    detail = verify_detail(tmp_path)
    statuses = {c["id"]: c["status"] for c in detail["checks"]}
    assert "orch-cluster" not in statuses
    assert "orch-vrrp" not in statuses
    assert statuses["mist-ecv-connected"] == "pass"
    assert result.summary == (
        "15 check(s): 13 pass, 0 fail, 2 skipped (read-only GETs only)")


def test_execute_missing_macs_skips_ecv_check(tmp_path: Path) -> None:
    """No appliance_macs mapping -> the ECV check is skipped with the
    operator-supplied reason (the builder never guesses a MAC)."""
    ctx = make_ctx()
    del ctx.manifest["appliance_macs"]
    fake = FakeTransport().add(*verify_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    detail = verify_detail(tmp_path)
    ecv = next(c for c in detail["checks"] if c["id"] == "mist-ecv-connected")
    assert ecv["status"] == "skipped"
    assert "appliance_macs" in ecv["reason"]
    assert "never guesses" in ecv["reason"]
    # the vEX check (name-based) still ran and passed
    vex = next(c for c in detail["checks"] if c["id"] == "mist-vex-connected")
    assert vex["status"] == "pass"


@pytest.mark.parametrize("edited", [False, True])
def test_first_build_writeback_makes_ecv_check_run(
        tmp_path: Path, edited: bool) -> None:
    """mist_site's first-build persistence is visible to verify immediately."""
    ctx = make_ctx()
    del ctx.manifest["appliance_macs"]
    ctx.manifest_path = write_manifest(tmp_path, ctx.manifest)

    ctx.writeback_snapshot = Snapshot.read(ctx.manifest_path, ctx.code)
    if edited:
        edit = {**ctx.manifest, "notes": "operator edit"}
        ctx.manifest_path.write_text(json.dumps(edit))
    writeback = mist_site._persist_device_ids(
        ctx, {"ec01": MAC01, "ec02": MAC02})
    saved = json.loads(ctx.manifest_path.read_bytes())
    if edited:
        assert "changed" in writeback["skipped"]
        assert saved == edit
    else:
        assert writeback["verified"] is True
        assert saved["appliance_macs"] == ctx.manifest["appliance_macs"]

    fake = FakeTransport().add(*verify_outcomes(ctx))
    result = verify.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    detail = verify_detail(tmp_path)
    ecv = next(c for c in detail["checks"]
               if c["id"] == "mist-ecv-connected")
    assert ecv["status"] == "pass"
    assert [call["url"] for call in fake.seen] == edge_ha_dispatch(ctx)
    assert not any("mist/status" in call["url"] for call in fake.seen)


# --------------------------------------------------- GET-only source gate
def test_execute_source_dispatches_get_only() -> None:
    """AC1 (grep-level gate): every HTTP-method literal the stage source
    passes to a call — positional OR keyword — is GET, and `_call`'s
    method parameter is only ever bound to a "GET" literal: verify can
    never grow a write by accident, in any call shape (the runtime guard
    below catches anything the AST cannot express)."""
    source = pathlib.Path(verify.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    method_literals: set[str] = set()
    non_literal_method_bindings: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for arg in list(node.args) + [
                    kw.value for kw in node.keywords]:
                if (isinstance(arg, ast.Constant)
                        and isinstance(arg.value, str)
                        and arg.value.upper() in {
                            "GET", "POST", "PUT", "PATCH", "DELETE"}):
                    method_literals.add(arg.value.upper())
            # _call(io, src, method, path, ...): the 4th positional (index
            # 2 after the three fixed names, matched by param name) must
            # be a "GET" literal, never a variable or computed value.
            func_name = getattr(node.func, "id", None)
            if func_name == "_call":
                for kw in node.keywords:
                    if kw.arg == "method" and not (
                            isinstance(kw.value, ast.Constant)
                            and isinstance(kw.value.value, str)
                            and kw.value.value.upper() == "GET"):
                        non_literal_method_bindings.append(
                            ast.dump(kw.value))
                pos = [a for a in node.args
                       if not isinstance(a, ast.Starred)]
                if len(pos) >= 3 and not (
                        isinstance(pos[2], ast.Constant)
                        and isinstance(pos[2].value, str)
                        and pos[2].value.upper() == "GET"):
                    non_literal_method_bindings.append(ast.dump(pos[2]))
    assert "GET" in method_literals
    assert method_literals == {"GET"}
    assert non_literal_method_bindings == []


def test_call_runtime_guard_blocks_non_get(tmp_path: Path) -> None:
    """The runtime guard holds for shapes the AST cannot express: a
    keyword or computed non-GET method raises before ANY dispatch —
    the read-only guarantee never rests on source shape alone."""
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    with pytest.raises(ValueError, match="read-only.*PUT"):
        verify._call(io, "test-ne", "PUT", "/gms/anything")
    assert io.calls == []  # nothing reached the ledger, let alone the wire


# ------------------------------------------------------------ dry-run parity
def test_dry_run_output_unchanged(tmp_path: Path) -> None:
    """AC4: dry-run keeps the exact historical artifact + summary — no
    calls, no verify-execute.json, execute wiring invisible."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = verify.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == ["verify-checklist.json"]
    assert result.summary == (
        "16 verification item(s) across "
        "orchestrator/cluster/regions/tunnels/mist")
    assert io.calls == []
    assert not (tmp_path / "out" / "verify-execute.json").exists()
    checklist = json.loads((tmp_path / "out" / "verify-checklist.json")
                           .read_text(encoding="utf-8"))
    assert checklist["live_probes"] == "out of scope — dry-run artifact only"
    assert len(checklist["checks"]) == 16


def test_dry_run_stage_makes_no_call_attempts(tmp_path: Path) -> None:
    """The dry-run stage never reaches io.call (which would raise
    NetworkDisabled) — execute wiring is invisible on this path."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    verify.run(make_ctx(), io)
    assert io.calls == []


# ------------------------------------------- console_plan runbook-only note
def test_console_plan_execute_runbook_only(tmp_path: Path) -> None:
    """Plan stage 8: execute mode still runs, records calls: [] (no calls
    key — chunk-2 plumbing) and the summary says runbook only."""
    io = StageIO(dry_run=False, out_dir=tmp_path / "out")
    result = console_plan.run(make_ctx(), io)

    assert result.ok
    assert result.calls == []
    assert result.summary.endswith("; runbook only — no live calls")


def test_console_plan_dry_run_summary_unchanged(tmp_path: Path) -> None:
    """Dry-run parity: the runbook-only suffix is execute-only."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = console_plan.run(make_ctx(), io)
    assert result.ok
    assert "runbook only" not in result.summary
    assert result.summary.endswith("long-line session(s) staged last")


# ============================ stages_skipped semantics (plan §0 + lane defs)
WIZARD_STAGES = [
    "eve_lab", "eve_start", "ecv_register", "orch_group", "orch_deploy",
    "orch_extras", "mist_site", "console_plan", "verify",
]
# [ZTP preconfig-only lane 2026-12-11] the default lane is an EXPLICIT
# tuple now: orch_group moved ahead of ecv_register (group create only),
# mac_assign joined between ecv_register and swg_enable, and orch_deploy /
# orch_extras left the lane (their beats live in the preconfig YAML /
# swg_enable / mac_assign).
PRECONFIG_STAGES = list(ZTP_LANE_STAGES)


def fake_eve_start_world(monkeypatch: pytest.MonkeyPatch) -> None:
    """Script the eve_start seams for a build-level execute test: the
    lab is ALREADY UP (every node status 2 AND its own line present in
    the full-ps read), so the stage proves console readiness, makes
    ZERO start calls and ZERO phantom stops, and adds exactly 10 ledger
    records (login, node map, full-ps, 3 port greps, 3 telnet probes,
    logout)."""
    from pipeline.stages import eve_start

    monkeypatch.setenv("EVE_API_USER", "fake-eve-api-user-chunk11")
    monkeypatch.setenv("EVE_API_PASS", "fake-eve-api-pass-chunk11")

    def api_call(method: str, path: str, body: Any = None, *,
                 host: str | None = None,
                 cookies: dict[str, str] | None = None
                 ) -> tuple[int, Any, tuple[str, ...], dict[str, str]]:
        if path == "/api/auth/login":
            return (200, {"code": 200, "status": "success"},
                    ("PHPSESSID",), {"PHPSESSID": "fake-session-chunk11"})
        if path.endswith("/nodes"):
            nodes = {
                "1": {"id": 1, "name": "Spring-Taylor-ecv01",
                      "template": "silveredge", "status": 2},
                "6": {"id": 6, "name": "Spring-Taylor-ecv02",
                      "template": "silveredge", "status": 2},
                "5": {"id": 5, "name": "Spring-Taylor-vEX",
                      "template": "vjunosswitch", "status": 2},
            }
            return (200, {"code": 200, "status": "success",
                          "data": nodes}, (),
                    dict(cookies or {}))
        return (200, {"code": 200, "status": "success"}, (),
                dict(cookies or {}))

    def ssh_exec(command: str, *, timeout: float = 90.0
                 ) -> tuple[int, str, str]:
        nodes = (("Spring-Taylor-ecv01", 51701),
                 ("Spring-Taylor-ecv02", 51702),
                 ("Spring-Taylor-vEX", 51703))
        if command == ("ps -eo args | grep qemu_wrapper "
                       "| grep -v grep || true"):
            # the ONE tolerant full-ps read: the FULL multi-line ps text
            # (never a wc count) — every node carries its own line, so
            # the per-node liveness gate reads the lab as up
            return 0, "".join(f"qemu_wrapper -t {name} -C {port}\n"
                              for name, port in nodes), ""
        if "qemu_wrapper" in command:
            for name, port in nodes:
                if name in command:
                    return 0, f"qemu_wrapper -t {name} -C {port}\n", ""
        return 0, "", ""

    class _Session:
        def read_until(self, pattern: str, timeout: float) -> str:
            return self.read_until_any([pattern], timeout)

        def read_until_any(self, patterns: list[str],
                           timeout: float) -> str:
            return "silverpeak-a1acd3 login:"

        def send_line(self, text: str) -> None:   # the console nudge
            pass

        def close(self) -> None:
            pass

    monkeypatch.setattr(eve_start, "api_call", api_call)
    monkeypatch.setattr(eve_start, "ssh_exec", ssh_exec)
    monkeypatch.setattr(eve_start, "open_console",
                       lambda host, port, **kwargs: _Session())


def test_lane_stage_sets() -> None:
    """The lane definition: the preconfig_ztp lane is the EXPLICIT
    ZTP tuple (mac_assign IMMEDIATELY after eve_start and before
    ecv_register, orch_group ahead of ecv_register, no orch_deploy /
    orch_extras), with preconfig staged at discovery; the wizard lane
    keeps its golden 9-stage run."""
    assert list(stages_for_lane("preconfig_ztp")) == PRECONFIG_STAGES
    assert PRECONFIG_STAGES == list(ZTP_LANE_STAGES)
    assert stages_for_lane("wizard") == tuple(WIZARD_STAGES)
    assert stages_for_lane(None) == stages_for_lane("wizard")
    # canonical order pins preconfig FIRST (2026-12-09 v2: "first build
    # out the preconfig, then create the eve lab, then start it, then
    # apply preconfig upon discovery") — the staged rows exist before
    # the lab boots and the orch applies them at discovery;
    # mac_assign runs IMMEDIATELY after eve_start and before
    # ecv_register (Greg 2026-12-11); orch_group (group create only)
    # still runs before ecv_register, swg_enable after it;
    # mist_switch_template between mist_site and console_plan.
    assert PRECONFIG_STAGES.index("preconfig_ztp") == 0
    assert PRECONFIG_STAGES.index("mac_assign") \
        == PRECONFIG_STAGES.index("eve_start") + 1
    assert PRECONFIG_STAGES.index("mac_assign") \
        < PRECONFIG_STAGES.index("ecv_register")
    assert PRECONFIG_STAGES.index("orch_group") \
        == PRECONFIG_STAGES.index("ecv_register") - 1
    assert PRECONFIG_STAGES.index("swg_enable") \
        == PRECONFIG_STAGES.index("ecv_register") + 1
    assert PRECONFIG_STAGES.index("mist_switch_template") \
        == PRECONFIG_STAGES.index("console_plan") - 1
    # out-of-lane stages are unscheduled, never silently dropped.  The
    # upgrade stays OPT_IN: the preconfig YAML installs the release and
    # ecv_register's error handling only flips the boot bank.
    for name in ("orch_deploy", "orch_extras", "appliance_upgrade"):
        assert name not in PRECONFIG_STAGES


def test_dry_run_lane_selection_and_no_false_skips(
        tmp_path: Path) -> None:
    """Both modes, happy run: the lane's own stage set runs and
    stages_skipped stays EMPTY — lane-excluded stages are unscheduled,
    never reported as skipped."""
    for lane, expected_stages in (("wizard", WIZARD_STAGES),
                                  ("preconfig_ztp", PRECONFIG_STAGES)):
        exit_code, report = build_site.run_build(
            write_manifest(tmp_path, spring_manifest()), tmp_path / lane,
            lane=lane, seed_path="none", echo=False, stop_on_failure=True)
        assert exit_code == 0 and report["ok"] is True, lane
        assert report["dry_run"] is True
        assert report["stages_run"] == expected_stages
        assert report["stages_skipped"] == []
        assert lane == "preconfig_ztp" or \
            "preconfig_ztp" not in report["stages_run"]


def test_dry_run_stop_on_failure_wizard_lane_skips(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """wizard lane, dry-run mode: a failing stage skips exactly the
    remaining stages OF THE LANE'S SET — preconfig_ztp and
    mist_switch_template are never listed as skipped."""
    def boom(ctx: Any, io: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(orch_deploy, "run", boom)
    exit_code, report = build_site.run_build(
        write_manifest(tmp_path, spring_manifest()), tmp_path / "out",
        seed_path="none", echo=False, stop_on_failure=True)

    assert exit_code == 1 and report["ok"] is False
    assert report["stages_run"] == ["eve_lab", "eve_start", "ecv_register",
                                    "orch_group", "orch_deploy"]
    assert report["stages_skipped"] == \
        ["orch_extras", "mist_site", "console_plan", "verify"]
    assert "preconfig_ztp" not in report["stages_skipped"]
    assert "mist_switch_template" not in report["stages_skipped"]


def test_dry_run_stop_on_failure_preconfig_lane_skips(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """preconfig_ztp lane, dry-run mode: a failing preconfig stops the
    run right after discovery (the stage sits BEFORE orch_group now) and
    the skipped list carries the canonical remainder INCLUDING
    mist_switch_template — the lane's ordering semantics (preconfig
    staged at discovery, approval never reached)."""
    def boom(ctx: Any, io: Any) -> None:
        raise RuntimeError("boom")

    from pipeline.stages import preconfig_ztp
    monkeypatch.setattr(preconfig_ztp, "run", boom)
    manifest = spring_manifest()
    manifest["deployment_lane"] = "preconfig_ztp"
    exit_code, report = build_site.run_build(
        write_manifest(tmp_path, manifest), tmp_path / "out",
        seed_path="none", echo=False, stop_on_failure=True)

    assert exit_code == 1 and report["ok"] is False
    # [ZTP lane redesign v2] preconfig_ztp is the FIRST stage: the run
    # stops right there, before the lab even builds.
    assert report["stages_run"] == ["preconfig_ztp"]
    assert report["stages_skipped"] == [
        "eve_lab", "eve_start", "mac_assign", "orch_group",
        "ecv_register", "swg_enable",
        "mist_site", "mist_switch_template", "console_plan",
        "vex_console_apply", "vpc_e2e", "verify",
    ]


def test_execute_preconfig_lane_failure_skips_canonical_remainder(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """preconfig_ztp lane, EXECUTE mode: preconfig_ztp is the FIRST stage
    (2026-12-09 v2 — staged before the lab boots), the stage fails at its
    validate POST, and the skipped list is exactly the canonical
    remainder of the full lane set — nothing after it ever runs, so no
    eve/console seam is exercised at all."""
    # the stage's own list/validate answers are scripted here, so the
    # section readbacks must not shadow them
    monkeypatch.setattr(FakeTransport, "FALLBACKS", {})
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    set_eve_env(monkeypatch, tmp_path)
    manifest = spring_manifest()
    manifest["deployment_lane"] = "preconfig_ztp"
    fake = FakeTransport().add(
        # ---- preconfig_ztp runs FIRST: group ensure fast-path (Spring
        # already in the tree -> ONE read, no create), list-gate ok,
        # then the validate POST explodes (an HTTP status NEVER
        # retries — the budget is transport-only) ----
        ok([{"id": "0.Network", "name": "Root", "parentId": ""},
            {"id": "6.Network", "name": "Spokes", "parentId": "0.Network"},
            {"id": "16.Network", "name": "Spring",
             "parentId": "6.Network"}]),
        ok([]),
        http_error(500, b"orch exploded"),
    )
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path, manifest), tmp_path / "out",
        dry_run=False, seed_path="none", echo=False)

    assert exit_code == 1 and report["ok"] is False
    assert report["stages_run"] == ["preconfig_ztp"]
    assert report["stages_skipped"] == [
        "eve_lab", "eve_start", "mac_assign", "orch_group",
        "ecv_register", "swg_enable",
        "mist_site", "mist_switch_template", "console_plan",
        "vex_console_apply", "vpc_e2e", "verify",
    ]
    by_name = {stage["name"]: stage for stage in report["stages"]}
    assert by_name["preconfig_ztp"]["ok"] is False
    assert by_name["preconfig_ztp"]["summary"].startswith("ServerError:")
    # the two gate GETs landed (group ensure + list) before the validate
    # POST failed — no eve/console record exists at all
    assert report["landed_calls"] == 2
    assert report["failed_calls"] == 1
    calls = report["calls"]
    assert [call["stage"] for call in calls] == ["preconfig_ztp"] * 3
    assert [call["seq"] for call in calls] == [1, 2, 3]
    assert calls[2]["ok"] is False
    # wizard envelopes were NEVER dispatched in this lane
    assert all("applianceWizard" not in call["path"] for call in calls)
    assert len(fake.seen) == 3


def test_drifted_manifest_mac_rescues_via_live_device_id(
        tmp_path: Path) -> None:
    """[Live 2026-12-10, run 752c79dc] the PR #122 lesson in verify's own
    gate: the manifest-entered MACs drifted from the boxes' REAL Mist
    identities on both Orono appliances — a by-manifest miss must
    re-resolve the box's deviceId (orch mist/status) and match on THAT,
    not fail on a MAC Mist never shows."""
    ctx = make_ctx()
    # the inventory carries the LIVE deviceIds; the manifest keeps the
    # drifted MACs (exactly the live Orono state)
    live = {"ec01": "020001d828a1", "ec02": "020001c8f28a"}
    rows = [
        {"name": ctx.vex_hostname, "mac": "02:00:04:5c:5c:45:dd:aa",
         "site_id": SITE_ID, "model": "vJUNOS"},
    ]
    for appliance in ctx.appliances:
        rows.append({"mac": live[appliance], "site_id": SITE_ID,
                     "model": "ECV"})

    def mist_status(app: str) -> dict[str, Any]:
        return {"nePk": ctx.ne_pk(app), "stages": [
            {"id": "registration",
             "context": {"deviceId": live[app]}}]}

    outcomes = verify_outcomes(ctx)
    # replace the inventory outcome with the drifted world...
    for i, oc in enumerate(outcomes):
        payload = json.loads(oc[2])
        if isinstance(payload, list) and payload and \
                any(str(r.get("mac", "")).replace(":", "").lower()
                    == "5c5c45dd0099" for r in payload
                    if isinstance(r, dict)):
            outcomes[i] = ok(rows)
    # ...and the two mist/status reads land right after inventory
    outcomes.extend([ok(mist_status("ec01")), ok(mist_status("ec02"))])

    fake = FakeTransport().add(*outcomes)
    io = make_io(tmp_path, fake)
    result = verify.run(ctx, io)

    assert result.ok, result.summary
    detail = verify_detail(tmp_path)
    ecv = next(c for c in detail["checks"]
               if c["id"] == "mist-ecv-connected")
    assert ecv["status"] == "pass", ecv
    assert "live deviceId (manifest mac drifted)" \
        in str(ecv["observed"]["ec01"])
    assert "live deviceId (manifest mac drifted)" \
        in str(ecv["observed"]["ec02"])


# ---- orch-idsips + renderer-derived expectations (Greg audit 2026-12-13) ---
def _staged_rows_with(ctx, *, ids_mode: str | None, groups=None) -> list:
    """Rows built by the RENDERER, so the check is tested on real output."""
    import base64
    import json as _json

    from pipeline.stages import preconfig_ztp as pc

    rows = []
    for appliance in ctx.appliances:
        rendered = pc.render_preconfig(ctx, appliance)
        rows.append({"tag": ctx.expected_tags[appliance],
                     "configData": base64.b64encode(
                         rendered.encode()).decode()})
    return rows


def test_ids_ips_verdict_passes_when_the_staged_mode_is_the_manifest_mode(
        ) -> None:
    from pipeline.stages import verify

    ctx = make_ctx(ids_mode="ips_lookaside")
    status, obs = verify.ids_ips_verdict(ctx, _staged_rows_with(ctx,
                                                               ids_mode=None))
    assert status == "pass", obs
    assert obs["expected"] == "IPS-Performant"


def test_ids_ips_verdict_fails_and_names_both_modes() -> None:
    """A site that asks for IPS but stages Off must not pass silently."""
    from pipeline.stages import verify

    ctx = make_ctx(ids_mode="ips_lookaside")
    rows = _staged_rows_with(ctx, ids_mode=None)
    # rewrite one row to Off, as a drifted render would
    import base64
    import yaml as _yaml
    doc = _yaml.safe_load(base64.b64decode(rows[0]["configData"]).decode())
    doc["idsIpsConfig"] = {"mode": "Off", "profile": "Default"}
    rows[0]["configData"] = base64.b64encode(
        _yaml.safe_dump(doc).encode()).decode()
    status, obs = verify.ids_ips_verdict(ctx, rows)
    assert status == "fail"
    assert "IPS-Performant" in json.dumps(obs)
    assert "Off" in json.dumps(obs)


def test_ids_ips_verdict_skips_when_the_manifest_asks_for_off() -> None:
    from pipeline.stages import verify

    ctx = make_ctx(ids_mode="off")
    status, reason = verify.ids_ips_verdict(ctx, [])
    assert status == "skipped"
    assert "off" in str(reason)


def test_app_express_groups_resolver_prefers_the_manifest() -> None:
    from pipeline.stages.preconfig_ztp import APPEXPRESS_GROUPS, app_express_groups

    ctx = make_ctx(app_express_groups=["custom-one", "custom-two"])
    assert app_express_groups(ctx) == ["custom-one", "custom-two"]
    bare = make_ctx()
    bare.manifest.pop("app_express_groups", None)
    assert app_express_groups(bare) == list(APPEXPRESS_GROUPS)
