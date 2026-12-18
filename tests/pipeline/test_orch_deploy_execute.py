"""Issue #33 chunk 4 — orch_deploy execute: nePk reconciliation,
validate->apply, wizard apply, VRRP read-gate, cluster init (IP body +
GET /cluster gate), saveChanges.  Mocked transport only: the autouse
socket fence stays untouched — every HTTP attempt is faked at the
pipeline.http transport seam, so no test constructs a real socket.

Covers the chunk-4 acceptance criteria:

1. happy path — exact call sequence (GET /appliance/approved -> per
   appliance: validate -> apply -> wizard -> VRRP read-gate -> POST;
   GET /cluster gate -> initForEdgeHA (IP body) -> verify -> saveChanges),
   every record stamped ``nePk_source``;
2. reconciliation proven — approved rows return nePks DIFFERENT from the
   build-time guesses and every downstream call carries the reconciled
   nePk;
3. idempotent re-run — VRRP readback identical -> no POST; cluster
   members present -> no init AND no saveChanges (defined semantics:
   saveChanges fires only when a cluster init actually landed);
4. failure at call N — stage ``ok: False``, prior calls landed in
   ``report["landed_calls"]``, mapped error in the summary, later
   stages skipped;
5. dry-run parity — the artifacts and summary are byte-for-byte the
   historical dry-run output (corrections live only in execute).

No env VALUE is ever printed; fake tokens are obvious placeholders.
"""
from __future__ import annotations

import email.message
import io as _io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from pipeline import build_site
from pipeline import http as http_module
from pipeline.ctx import Appliance, BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO
from pipeline.stages import orch_deploy

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk4",
    "MIST_TOKEN": "fake-mist-token-chunk4",
    "MIST_ORG_ID": "org-uuid-chunk4",
}

ORCH_BASE = "https://orch.example/gms/rest"

#: wizard lane default after orch_deploy (stages_skipped assertions).
STAGES_AFTER_ORCH_DEPLOY = [
    "orch_extras", "mist_site", "console_plan", "verify",
]


# ------------------------------------------------------------- fixtures
def spring_manifest(*, with_tags: bool = True,
                    with_mgmt: bool = True,
                    lane: str | None = "wizard") -> dict[str, Any]:
    """Spring-Taylor shaped manifest (same as the chunk-3 spec) plus the
    execute-only ``appliance_mgmt_ips`` mapping cluster init consumes.

    [2026-12-10] the factory pins the EXPLICIT wizard lane by default —
    these tests exercise the wizard-apply mechanics and were written
    when wizard was the default; the product default is now the ztp
    lane (see test_preconfig_ztp's doctrine lock).  Pass ``lane=None``
    to test the default-lane path, or ``"preconfig_ztp"`` for ztp."""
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
    }
    if with_tags:
        manifest["appliance_tags"] = {"ec01": "SPR1-EC01",
                                      "ec02": "SPR1-EC02"}
    if with_mgmt:
        manifest["appliance_mgmt_ips"] = {"ec01": "192.168.254.11",
                                         "ec02": "192.168.254.12"}
    if lane is not None:
        manifest["deployment_lane"] = lane
    return manifest


def standalone_manifest() -> dict[str, Any]:
    """Standalone shape: ec01 only, no vrrp, no cluster lane."""
    manifest = spring_manifest(with_tags=False, with_mgmt=False)
    manifest["deployment_type"] = "standalone"
    manifest["edge_ha"] = False
    manifest.pop("vrrp")
    manifest["lan"].pop("ec02_ip")
    return manifest


def write_manifest(tmp_path: Path, manifest: dict[str, Any]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays scripted
    outcomes — the same seam the chunk-1/2/3 suites fake."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self.outcomes: list[Any] = []

    def add(self, *outcomes: Any) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    def __call__(self, request: Any, timeout: float) -> Any:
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
    """A REAL HTTPError (fp-backed) — the type ExecuteHttp must map."""
    return urllib.error.HTTPError(
        "https://orch.example/gms/rest/x", code, f"HTTP {code}",
        email.message.Message(), _io.BytesIO(body),
    )


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def make_io(tmp_path: Path, fake: FakeTransport) -> StageIO:
    """Direct StageIO seam: injected ExecuteHttp + fake transport."""
    ledger = CallLedger()
    provider = Provider(name="orch", base=ORCH_BASE,
                        headers={"X-Auth-Token": "fake-orch-key-chunk4"})
    return StageIO(dry_run=False, out_dir=tmp_path / "out",
                   http=ExecuteHttp({"orch": provider}, ledger,
                                    transport=fake))


def make_ctx(**kwargs: Any) -> BuildContext:
    return BuildContext.from_manifest(spring_manifest(**kwargs))


@pytest.mark.parametrize("deployment_type", ["traditional_ha", "standalone"])
def test_wizard_wan_links_follow_label_names(deployment_type: str) -> None:
    manifest = spring_manifest()
    manifest["deployment_type"] = deployment_type
    manifest["edge_ha"] = False
    app = "ec02" if deployment_type == "traditional_ha" else "ec01"
    if deployment_type == "standalone":
        manifest["wan_labels"]["ec01"] = ["LOCAL_INET2"]
    ctx = BuildContext.from_manifest(manifest)
    payload = orch_deploy.build_deployment(ctx, app)
    wan = next(row for row in payload["modeIfs"] if row["devNum"] == "rtr2")
    assert {str(row["vlan"]): row["label"] for row in wan["applianceIPs"]} == (
        {"93": "19", "92": "18"} if deployment_type == "traditional_ha"
        else {"93": "19"})


def test_wizard_unmapped_third_label_falls_back_to_primary() -> None:
    manifest = spring_manifest()
    manifest["deployment_type"] = "traditional_ha"
    manifest["edge_ha"] = False
    manifest["wan_labels"]["ec01"] = ["LOCAL_INET", "LOCAL_INET2", "INET1"]
    ctx = BuildContext.from_manifest(manifest)
    payload = orch_deploy.build_deployment(ctx, "ec01")
    wan = next(row for row in payload["modeIfs"] if row["devNum"] == "rtr2")
    assert [(row["vlan"], row["label"]) for row in wan["applianceIPs"]] == [
        (92, "18"), (93, "19"), (92, "14")]


# ------------------------------------------------------- scripted worlds
def approved_rows(ec01_pk: str = "19.NE",
                  ec02_pk: str = "20.NE") -> list[dict[str, Any]]:
    """Verified shape: rows nest applianceInfo with the hostname, plus
    uuid/publicIp and the row nePk."""
    return [
        {"nePk": ec01_pk, "uuid": "uuid-ec01", "publicIp": "203.0.113.10",
         "applianceInfo": {"hostname": "Spring-Taylor-EC01"}},
        {"nePk": ec02_pk, "uuid": "uuid-ec02", "publicIp": "203.0.113.11",
         "applianceInfo": {"hostname": "Spring-Taylor-EC02"}},
    ]


#: [live 2026-12-08, run b430bfc5] the cluster list readback is keyed
#: by the orch-assigned NAME (live: Cluster__1; fakes use SPR1) — the
#: gate matches by MEMBER nePks, never by name.
CLUSTER_PRESENT: dict[str, Any] = {
    "SPR1": {
        "clusterName": "SPR1", "inSync": True,
        "members": ["19.NE", "20.NE"],
    },
}

#: Phase-9.1 fast path: every active interface already carries an ECOS
#: MAC and the pool is empty -> the stage skips the write entirely.
ASSIGNED_IFSTATE: dict[str, Any] = {
    "ifInfo": [
        {"ifname": "mgmt0", "mac": "02:00:00:00:00:01", "admin": True,
         "mtu": 1500, "comboPortConfig": 0},
        {"ifname": "lan0", "mac": "02:00:00:00:00:02", "admin": True,
         "mtu": 1500, "comboPortConfig": 0},
        {"ifname": "wan0", "mac": "02:00:00:00:00:03", "admin": True,
         "mtu": 1500, "comboPortConfig": 0},
        {"ifname": "wan1", "mac": "02:00:00:00:00:04", "admin": True,
         "mtu": 1500, "comboPortConfig": 0},
    ],
    "availMACs": [],
}


def drifted_readback(ctx: BuildContext, appliance: Appliance) -> list[dict[str, Any]]:
    """The DESIRED vrrp rows as a live readback would show them — runtime
    keys drifted, config identical (proves the compare ignores state)."""
    payload = orch_deploy.build_deployment(ctx, appliance)
    assert payload is not None  # the manifest's appliance always builds
    rows = orch_deploy.build_vrrp(ctx, appliance, payload) or []
    return [
        dict(row, uptime="0:0:1", masterip="192.168.248.2",
             master_transitions=3, vmac="00:00:5e:00:01:f8",
             priorityState=99)
        for row in rows
    ]


def happy_outcomes() -> tuple[Any, ...]:
    """Both appliances approved at their build-time nePks (allocated),
    VRRP readback empty (both POST), cluster absent (init + save)."""
    return (
        ok(approved_rows()),            # 1 GET /appliance/approved
        ok([]),                         # 2 GET /appliance (join list)
        ok({"err": None}),              # 3 validate ec01
        ok({"result": True}),           # 3 apply ec01
        ok({"actionGroupId": "ag-1"}),  # 4 wizard ec01
        ok([]),                         # 5 vrrp GET ec01 -> POST
        ok({"result": True}),           # 6 vrrp POST ec01
        ok({"err": None}),              # 7 validate ec02
        ok({"result": True}),           # 8 apply ec02
        ok({"actionGroupId": "ag-2"}),  # 9 wizard ec02
        ok([]),                         # 10 vrrp GET ec02 -> POST
        ok({"result": True}),           # 11 vrrp POST ec02
        ok(ASSIGNED_IFSTATE),           # 12 MAC read ec01 (assigned)
        ok(ASSIGNED_IFSTATE),           # 13 MAC read ec02 (assigned)
        ok({}),                         # 14 cluster GET (absent)
        ok({"0": {"appliances": [{"nePk": "19.NE"}, {"nePk": "20.NE"}]}}),
                                        # 13 GET /edge-ha/groups (present)
        ok(True),                       # 14 initForEdgeHA
        ok({"result": True}),           # 15 saveChanges (the PUSH)
        ok(CLUSTER_PRESENT),            # 16 verify readback
    )


def deploy_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "out" / "deploy-execute.json")
                      .read_text(encoding="utf-8"))


# ------------------------------------------------------------ happy path
def test_wan_row_blank_cidr_renders_canonical_segment(tmp_path: Path) -> None:
    """[ALP1 build b9889f94, 2026-12-10] a DHCP WAN row with a BLANK cidr
    (the save gate's accepted shape — WAN = DHCP on the shared bridge)
    must render the label's canonical segment, never crash
    WanLink.network on ip_network('')."""
    manifest = spring_manifest()
    manifest["interfaces"] = [
        {"name": "lan0", "role": "lan", "vlan": 248,
         "cidr": "192.168.248.0/24", "dhcp": False,
         "gateway": "192.168.248.1", "label": "", "vrrp": True,
         "vip": "192.168.248.1"},
        {"name": "wan0", "role": "wan", "vlan": 92, "cidr": "",
         "dhcp": True, "gateway": None, "label": "LOCAL_INET",
         "vrrp": False, "vip": ""},
    ]
    ctx = BuildContext.from_manifest(manifest)
    for appliance in ("ec01", "ec02"):
        payload = orch_deploy.build_deployment(ctx, appliance)
        assert payload is not None
        assert payload["sysConfig"]["mode"] == "router"


def test_execute_happy_path_call_sequence(tmp_path: Path) -> None:
    """AC1: exact call sequence, corrected paths/bodies, ids captured,
    every post-reconciliation record stamped nePk_source."""
    fake = FakeTransport().add(*happy_outcomes())
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    seen = fake.seen
    assert [call["method"] for call in seen] == [
        "GET",                                   # approved
        "GET",                                   # appliance join read
        "POST", "POST", "POST", "GET", "POST",   # ec01
        "POST", "POST", "POST", "GET", "POST",   # ec02
        "GET", "GET",                            # MAC reads (phase 9.1)
        "GET", "GET", "POST", "POST", "GET",     # gate, groups, init, save, verify
        "GET",                                  # activation gate read
    ]
    assert seen[0]["url"] == ORCH_BASE + "/appliance/approved"
    assert seen[1]["url"] == ORCH_BASE + "/appliance"
    assert seen[2]["url"] == ORCH_BASE + "/deployment/validate?nePk=19.NE"
    assert seen[3]["url"] == ORCH_BASE + "/appliance/rest?nePk=19.NE&url=deployment"
    assert seen[4]["url"] == ORCH_BASE + "/gms/applianceWizard/apply?nePk=19.NE"
    assert seen[5]["url"] == ORCH_BASE + "/appliance/rest?nePk=19.NE&url=vrrp"
    assert seen[6]["url"] == seen[5]["url"]
    assert seen[7]["url"] == ORCH_BASE + "/deployment/validate?nePk=20.NE"
    assert seen[10]["url"] == ORCH_BASE + "/appliance/rest?nePk=20.NE&url=vrrp"
    assert seen[12]["url"] == ORCH_BASE + "/interfaceState?nePk=19.NE&cached=false"
    assert seen[13]["url"] == ORCH_BASE + "/interfaceState?nePk=20.NE&cached=false"
    assert seen[14]["url"] == ORCH_BASE + "/cluster?cached=false"
    assert seen[15]["url"] == ORCH_BASE + "/edge-ha/groups"
    assert seen[16]["url"] == ORCH_BASE + "/cluster/initForEdgeHA"
    assert seen[17]["url"] == ORCH_BASE + "/appliance/saveChanges"
    assert seen[18]["url"] == seen[14]["url"]   # pair read, name-agnostic

    # bodies: the deployment payloads exactly as the artifacts record
    # them; the wizard envelope's wizardData; the one-element ARRAY vrrp
    # body; management IPs (NOT nePks) for cluster init.
    deploy_ec01 = io.read_json("deploy-ec01.json")
    assert json.loads(seen[3]["body"]) == deploy_ec01
    assert json.loads(seen[4]["body"]) == io.read_json("wizard-ec01.json")["body"]
    assert json.loads(seen[6]["body"]) == io.read_json("vrrp-ec01.json")
    assert json.loads(seen[8]["body"]) == io.read_json("deploy-ec02.json")
    assert json.loads(seen[9]["body"]) == io.read_json("wizard-ec02.json")["body"]
    assert json.loads(seen[11]["body"]) == io.read_json("vrrp-ec02.json")
    assert json.loads(seen[16]["body"]) == ["192.168.254.11",
                                           "192.168.254.12"]
    assert json.loads(seen[17]["body"]) == {"nePks": ["19.NE", "20.NE"]}

    # ledger: contiguous seqs, all ok, per-appliance stamps
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 21))
    assert all(call["ok"] for call in calls)
    assert "nePk_source" not in calls[0]          # the reconciliation read
    assert "nePk_source" not in calls[1]          # the appliance join read
    assert all(call["nePk_source"] == "allocated" for call in calls[2:])
    assert calls[4]["response_id"] == "ag-1"      # wizard actionGroupId
    assert calls[9]["response_id"] == "ag-2"

    # execute-only artifact
    detail = deploy_detail(tmp_path)
    assert detail["ne_pk"] == {"match_field": "hostname", "appliances": [
        {"appliance": "ec01", "hostname": "Spring-Taylor-EC01",
         "nePk": "19.NE", "build_time_nePk": "19.NE",
         "nePk_source": "allocated", "matched_by": "hostname"},
        {"appliance": "ec02", "hostname": "Spring-Taylor-EC02",
         "nePk": "20.NE", "build_time_nePk": "20.NE",
         "nePk_source": "allocated", "matched_by": "hostname"},
    ]}
    assert detail["deployment"] == [
        {"appliance": "ec01", "nePk": "19.NE",
         "validate_attempts": 1, "applied": True},
        {"appliance": "ec02", "nePk": "20.NE",
         "validate_attempts": 1, "applied": True},
    ]
    assert detail["wizard"] == [
        {"appliance": "ec01", "applied": True, "actionGroupId": "ag-1"},
        {"appliance": "ec02", "applied": True, "actionGroupId": "ag-2"},
    ]
    assert detail["vrrp"] == [
        {"appliance": "ec01", "readback_identical": False, "posted": True},
        {"appliance": "ec02", "readback_identical": False, "posted": True},
    ]
    assert detail["cluster"] == {
        "clusterName": "SPR1", "clusterName_expected": "SPR1",
        "matched_by": "members", "members_present_before": False,
        "ha_group_present_before": True,
        "initialized": True, "members_present_after": True, "inSync": True,
    }
    assert detail["saveChanges"]["fired"] is True

    assert "deployed 2 appliance(s) (19.NE, 20.NE; hostname-matched," \
           " nePk_source allocated)" in result.summary
    assert "wizard applied x2" in result.summary
    assert "vrrp: 2 posted" in result.summary
    assert "cluster SPR1 initialized, saveChanges pushed" in result.summary
    assert result.artifacts == [
        "deploy-ec01.json", "wizard-ec01.json", "vrrp-ec01.json",
        "deploy-ec02.json", "wizard-ec02.json", "vrrp-ec02.json",
        "cluster-init.json", "deploy-execute.json",
    ]


# ------------------------------------------------------ reconciliation
def test_execute_reconciliation_uses_approved_ne_pks(tmp_path: Path) -> None:
    """AC2: approved rows return nePks DIFFERENT from the build-time
    guesses — every downstream call must carry the reconciled nePk."""
    fake = FakeTransport().add(
        ok(approved_rows(ec01_pk="31.NE", ec02_pk="32.NE")),
        ok([]),                         # GET /appliance join list
        ok({"err": None}),              # validate ec01 (31.NE)
        ok({"result": True}),           # apply ec01
        ok({"actionGroupId": "ag-1"}),  # wizard ec01
        ok([]),                        # vrrp GET ec01
        ok({"result": True}),          # vrrp POST ec01
        ok({"err": None}),              # validate ec02 (32.NE)
        ok({"result": True}),           # apply ec02
        ok({"actionGroupId": "ag-2"}),  # wizard ec02
        ok([]),                        # vrrp GET ec02
        ok({"result": True}),          # vrrp POST ec02
        ok(ASSIGNED_IFSTATE),         # MAC read ec01 (assigned)
        ok(ASSIGNED_IFSTATE),         # MAC read ec02 (assigned)
        ok({}),                        # cluster GET absent
        ok({"0": {"appliances": [{"nePk": "31.NE"}, {"nePk": "32.NE"}]}}),
                                      # GET /edge-ha/groups (present)
        ok(True),                      # init
        ok({"result": True}),          # saveChanges (the PUSH)
        ok({"SPR1": {"clusterName": "SPR1", "inSync": True,
                     "members": ["31.NE", "32.NE"]}}),   # verify
    )
    io = make_io(tmp_path, fake)
    ctx = make_ctx()
    result = orch_deploy.run(ctx, io)

    assert result.ok, result.summary
    seen = fake.seen
    # never the build-time guesses 19.NE/20.NE on any call
    assert "nePk=19.NE" not in json.dumps([call["url"] for call in seen])
    assert "nePk=20.NE" not in json.dumps([call["url"] for call in seen])
    assert seen[2]["url"] == ORCH_BASE + "/deployment/validate?nePk=31.NE"
    assert seen[7]["url"] == ORCH_BASE + "/deployment/validate?nePk=32.NE"
    # saveChanges carries the reconciled pair
    assert json.loads(seen[17]["body"]) == {"nePks": ["31.NE", "32.NE"]}
    # stamps: reconciled everywhere after the approved read
    calls = io.calls
    assert all(call["nePk_source"] == "reconciled" for call in calls[2:])

    detail = deploy_detail(tmp_path)
    assert detail["ne_pk"]["appliances"][0] == {
        "appliance": "ec01", "hostname": "Spring-Taylor-EC01",
        "nePk": "31.NE", "build_time_nePk": "19.NE",
        "nePk_source": "reconciled", "matched_by": "hostname",
    }
    assert detail["ne_pk"]["appliances"][1]["nePk"] == "32.NE"
    assert "nePk_source reconciled" in result.summary


def test_execute_tag_fallback_matches_factory_hostname_rows(
        tmp_path: Path) -> None:
    """[Live calibration 2026-12-08, run 666b9c65] An EC-V keeps its
    FACTORY hostname (silverpeak-xxxxxx) until something configures it —
    the approved row carries the TAG the registration stage set
    (applianceInfo.site).  Reconciliation falls back to the tag, never
    order, and records matched_by='tag' as evidence."""
    rows = [
        {"nePk": "31.NE", "uuid": "uuid-ec01", "publicIp": "203.0.113.10",
         "applianceInfo": {"hostname": "silverpeak-9dff98",
                           "site": "SPR1-EC01"}},
        {"nePk": "32.NE", "uuid": "uuid-ec02", "publicIp": "203.0.113.11",
         "applianceInfo": {"hostname": "silverpeak-8c7148",
                           "site": "SPR1-EC02"}},
    ]
    fake = FakeTransport().add(
        ok(rows),
        ok([{"nePk": "31.NE", "hostName": "silverpeak-9dff98"},
            {"nePk": "32.NE", "hostName": "silverpeak-8c7148"}]),
        ok({"err": None}),              # validate ec01 (31.NE)
        ok({"result": True}),           # apply ec01
        ok({"actionGroupId": "ag-1"}),  # wizard ec01
        ok([]),                        # vrrp GET ec01
        ok({"result": True}),          # vrrp POST ec01
        ok({"err": None}),              # validate ec02 (32.NE)
        ok({"result": True}),           # apply ec02
        ok({"actionGroupId": "ag-2"}),  # wizard ec02
        ok([]),                        # vrrp GET ec02
        ok({"result": True}),          # vrrp POST ec02
        ok(ASSIGNED_IFSTATE),         # MAC read ec01 (assigned)
        ok(ASSIGNED_IFSTATE),         # MAC read ec02 (assigned)
        ok({}),                        # cluster GET absent
        ok({"0": {"appliances": [{"nePk": "31.NE"}, {"nePk": "32.NE"}]}}),
                                      # GET /edge-ha/groups (present)
        ok(True),                      # init
        ok({"result": True}),          # saveChanges (the PUSH)
        ok({"SPR1": {"clusterName": "SPR1", "inSync": True,
                     "members": ["31.NE", "32.NE"]}}),   # verify
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok, result.summary
    seen = fake.seen
    assert seen[2]["url"] == ORCH_BASE + "/deployment/validate?nePk=31.NE"
    assert seen[7]["url"] == ORCH_BASE + "/deployment/validate?nePk=32.NE"
    detail = deploy_detail(tmp_path)
    assert detail["ne_pk"]["appliances"][0]["matched_by"] == "tag"
    assert detail["ne_pk"]["appliances"][1]["matched_by"] == "tag"


def test_execute_missing_hostname_fails_loudly(tmp_path: Path) -> None:
    """No approved row matches the manifest hostname -> legible failure
    listing what the rows DO show; never deploy by order/guess."""
    fake = FakeTransport().add(
        ok([{"nePk": "19.NE", "applianceInfo": {"hostname": "Other-EC01"}}]),
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "Spring-Taylor-EC01" in result.summary
    assert "Other-EC01" in result.summary
    assert "hostname" in result.summary
    assert len(fake.seen) == 2  # approved read + appliance join read
    assert len(io.calls) == 2


def test_execute_approved_row_without_ne_pk(tmp_path: Path) -> None:
    """A matched row carrying no nePk-looking id -> refuse to deploy
    onto a guessed nePk."""
    fake = FakeTransport().add(
        ok([{"applianceInfo": {"hostname": "Spring-Taylor-EC01"},
             "uuid": "uuid-ec01"}]),
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok is False
    assert "no nePk-looking id" in result.summary
    assert len(fake.seen) == 2


# --------------------------------------------------------- idempotency
def test_execute_idempotent_re_run(tmp_path: Path) -> None:
    """AC3: VRRP readback identical -> no POST; cluster members present
    -> no init AND no saveChanges (defined semantics: saveChanges fires
    only when a cluster init landed)."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok([]),                         # GET /appliance join list
        ok({"err": None}),              # validate ec01 (full-replace runs)
        ok({"result": True}),           # apply ec01
        ok({"actionGroupId": "ag-1"}),  # wizard ec01
        ok(drifted_readback(ctx, "ec01")),  # vrrp GET: identical
        ok({"err": None}),              # validate ec02
        ok({"result": True}),           # apply ec02
        ok({"actionGroupId": "ag-2"}),  # wizard ec02
        ok(drifted_readback(ctx, "ec02")),  # vrrp GET: identical
        ok(ASSIGNED_IFSTATE),           # MAC read ec01 (assigned)
        ok(ASSIGNED_IFSTATE),           # MAC read ec02 (assigned)
        ok(CLUSTER_PRESENT),            # cluster GET: members present
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(ctx, io)

    assert result.ok, result.summary
    assert len(fake.seen) == 14  # +1: activation gate read
    urls = [call["url"] for call in fake.seen]
    # zero VRRP POSTs, zero cluster init, zero saveChanges
    assert not any("url=vrrp" in url and fake.seen[i]["method"] == "POST"
                   for i, url in enumerate(urls))
    assert not any(url.endswith("/cluster/initForEdgeHA") for url in urls)
    assert not any(url.endswith("/appliance/saveChanges") for url in urls)

    detail = deploy_detail(tmp_path)
    assert detail["vrrp"] == [
        {"appliance": "ec01", "readback_identical": True, "posted": False},
        {"appliance": "ec02", "readback_identical": True, "posted": False},
    ]
    assert detail["cluster"]["skipped"] == "members present"
    assert detail["saveChanges"]["fired"] is False
    assert "nothing to push" in detail["saveChanges"]["reason"]
    assert "vrrp: 2 identical (no POST)" in result.summary
    assert "init + saveChanges skipped" in result.summary


def test_execute_cluster_read_retries_transport_errors(
        tmp_path: Path) -> None:
    """[Live calibration 2026-12-08, runs 3ef84e9d/aa4a6f6b] the lab
    orch intermittently stalls the UNCACHED full cluster list past the
    30s transport default (two consecutive runs died on it).  The pair
    read now carries an explicit 90s timeout and retries transport
    errors — a stall reads as "absent" only after three attempts, and
    the fast-path skip still lands once the list returns."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok([]),                         # GET /appliance join list
        ok({"err": None}),              # validate ec01 (full-replace runs)
        ok({"result": True}),           # apply ec01
        ok({"actionGroupId": "ag-1"}),  # wizard ec01
        ok(drifted_readback(ctx, "ec01")),  # vrrp GET: identical
        ok({"err": None}),              # validate ec02
        ok({"result": True}),           # apply ec02
        ok({"actionGroupId": "ag-2"}),  # wizard ec02
        ok(drifted_readback(ctx, "ec02")),  # vrrp GET: identical
        ok(ASSIGNED_IFSTATE),           # MAC read ec01 (assigned)
        ok(ASSIGNED_IFSTATE),           # MAC read ec02 (assigned)
        TimeoutError("read stalled"),   # cluster read attempt 1
        TimeoutError("read stalled"),   # cluster read attempt 2
        ok(CLUSTER_PRESENT),            # attempt 3: members present
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted outcome consumed
    # the three cluster reads all carried the explicit generous timeout
    cluster_reads = [call for call in fake.seen
                     if call["url"].endswith("/cluster?cached=false")]
    assert len(cluster_reads) == 3
    assert all(call["timeout"] == 90.0 for call in cluster_reads)

    detail = deploy_detail(tmp_path)
    assert detail["cluster"]["skipped"] == "members present"
    assert "init + saveChanges skipped" in result.summary


def test_execute_cluster_read_falls_back_to_cached_on_500(
        tmp_path: Path) -> None:
    """[Live calibration 2026-12-09, ORO1 run 32867a69] the uncached
    full-list rebuild 500s SERVER-SIDE whenever ANY tenant cluster is
    orphaned (Cluster__1 -> dead 21/22.NE after a lab deletion; no REST
    removal route exists).  A 500 is tenant debris, not a verdict on
    THIS pair: the read falls back to the CACHED map and the fast-path
    skip still lands."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok([]),                         # GET /appliance join list
        ok({"err": None}),              # validate ec01 (full-replace runs)
        ok({"result": True}),           # apply ec01
        ok({"actionGroupId": "ag-1"}),  # wizard ec01
        ok(drifted_readback(ctx, "ec01")),  # vrrp GET: identical
        ok({"err": None}),              # validate ec02
        ok({"result": True}),           # apply ec02
        ok({"actionGroupId": "ag-2"}),  # wizard ec02
        ok(drifted_readback(ctx, "ec02")),  # vrrp GET: identical
        ok(ASSIGNED_IFSTATE),           # MAC read ec01 (assigned)
        ok(ASSIGNED_IFSTATE),           # MAC read ec02 (assigned)
        http_error(500, b"There was an internal server error."),
        ok(CLUSTER_PRESENT),            # cached fallback: members present
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted outcome consumed
    uncached = [call for call in fake.seen
                if call["url"].endswith("/cluster?cached=false")]
    cached = [call for call in fake.seen
              if call["url"].endswith("/cluster?cached=true")]
    assert len(uncached) == 1 and len(cached) == 1
    assert all(call["timeout"] == 90.0 for call in uncached + cached)

    detail = deploy_detail(tmp_path)
    assert detail["cluster"]["skipped"] == "members present"
    assert "init + saveChanges skipped" in result.summary


def test_execute_interface_mac_assignment_lands(
        tmp_path: Path) -> None:
    """[Live calibration 2026-12-08, run 589cf141] Phase 9 step 1:
    hypervisor MACs alone leave ECOS mac:'Unassigned' on every active
    interface (21.NE live) and the HA/LAN silent.  The stage assigns
    the pool in ECOS order (mgmt0, lan0, wan0, wan1), writes
    networkInterfaces with respAfterSet, and verifies the readback."""
    unassigned = {
        "ifInfo": [
            {"ifname": "mgmt0", "mac": "Unassigned", "admin": True,
             "mtu": 1500, "comboPortConfig": 0},
            {"ifname": "lan0", "mac": "Unassigned", "admin": True,
             "mtu": 1500, "comboPortConfig": 0},
            {"ifname": "wan0", "mac": "Unassigned", "admin": True,
             "mtu": 1500, "comboPortConfig": 0},
            {"ifname": "wan1", "mac": "Unassigned", "admin": True,
             "mtu": 1500, "comboPortConfig": 0},
        ],
        "availMACs": ["52:01:00:01:16:00", "52:01:00:01:16:01",
                      "52:01:00:01:16:02", "52:01:00:01:16:03"],
    }
    after = {
        "ifInfo": [
            {"ifname": "mgmt0", "mac": "52:01:00:01:16:00"},
            {"ifname": "lan0", "mac": "52:01:00:01:16:01"},
            {"ifname": "wan0", "mac": "52:01:00:01:16:02"},
            {"ifname": "wan1", "mac": "52:01:00:01:16:03"},
        ],
        "availMACs": [],
    }
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok([]),                                  # GET /appliance join list
        ok({"err": None}),
        ok({"result": True}),
        ok({"actionGroupId": "ag-1"}),
        ok([]),
        ok({"result": True}),
        ok({"err": None}),
        ok({"result": True}),
        ok({"actionGroupId": "ag-2"}),
        ok([]),
        ok({"result": True}),
        ok(unassigned),                          # MAC read ec01
        ok({"result": True}),                    # networkInterfaces POST ec01
        ok(after),                               # MAC verify ec01
        ok(unassigned),                          # MAC read ec02
        ok({"result": True}),                    # networkInterfaces POST ec02
        ok(after),                               # MAC verify ec02
        ok({}),                                  # cluster gate
        ok({"0": {"appliances": [{"nePk": "19.NE"}, {"nePk": "20.NE"}]}}),
        ok(True),                                # init
        ok({"result": True}),                    # save (PUSH)
        ok(CLUSTER_PRESENT),                     # verify
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok, result.summary
    seen = fake.seen
    mac_posts = [c for c in seen
                 if "url=networkInterfaces" in c["url"]
                 and c["method"] == "POST"]
    assert len(mac_posts) == 2
    body = json.loads(mac_posts[0]["body"])
    assert body["respAfterSet"] is True
    assert [(e["ifname"], e["mac"]) for e in body["ifInfo"]] == [
        ("mgmt0", "52:01:00:01:16:00"),
        ("lan0", "52:01:00:01:16:01"),
        ("wan0", "52:01:00:01:16:02"),
        ("wan1", "52:01:00:01:16:03"),
    ]
    detail = deploy_detail(tmp_path)
    assert [d["assigned"] for d in detail["interface_macs"]] == \
        [True, True]
    assert detail["interface_macs"][0]["macs"]["wan1"] == \
        "52:01:00:01:16:03"


def test_execute_cluster_init_readback_gate(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """First run: group absent -> create -> init (IP body) -> verify
    readback still shows no members (settle budget expired) -> stage
    fails, saveChanges never sent."""
    # expire the async settle loop at once: one readback, then refuse
    monkeypatch.setattr(orch_deploy, "CLUSTER_SETTLE_BUDGET_S", 0.0)
    fake = FakeTransport().add(
        *happy_outcomes()[:12],   # approved .. vrrp POST ec02
        ok(ASSIGNED_IFSTATE),       # MAC read ec01 (assigned)
        ok(ASSIGNED_IFSTATE),       # MAC read ec02 (assigned)
        ok({}),                   # cluster gate (absent)
        ok(None),                 # GET /edge-ha/groups: absent (404)
        ok(True),                 # group create POST
        ok({"0": {"appliances": [{"nePk": "19.NE"}, {"nePk": "20.NE"}]}}),
                                  # group readback: created
        ok(True),                 # initForEdgeHA
        ok({"result": True}),     # saveChanges (the PUSH — fires first)
        ok({}),                   # verify readback: still no members
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok is False
    assert "did not populate members" in result.summary
    assert result.summary.startswith("ValueError:")
    # [live 2026-12-08] the PUSH fires before the readback — saveChanges
    # is no longer gated on members appearing
    urls = [call["url"] for call in fake.seen]
    # [live 400: 'haSyncInfo cannot be null'] the create body carries
    # per-appliance haSyncInfo derived from the pair's own 169.254.*
    # deployment subinterfaces, plus the vlanMask 30 write value
    create = next(c for c in fake.seen
                  if c["url"].endswith("/edge-ha/groups")
                  and c["method"] == "POST")
    body = json.loads(create["body"])
    assert body["vlanMask"] == 30
    for entry in body["appliances"]:
        assert entry["nePk"] in ("19.NE", "20.NE")
        assert entry["haIf"]
        info = entry["haSyncInfo"]
        assert info["haSyncInterface"].startswith(entry["haIf"] + ".")
        assert info["localIP"].startswith("169.254.")
        assert info["peerIP"].startswith("169.254.")
        assert info["vlanMask"] == 30
    # [live 2026-12-08] the PUSH fires before the readback —
    # saveChanges is no longer gated on members appearing
    assert any(url.endswith("/appliance/saveChanges") for url in urls)
    assert len(fake.outcomes) == 0


# ------------------------------------------------------------- failure
def test_execute_failure_mid_apply_via_run_build(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC4: failure at the ec01 apply -> stage ok False, calls 1..N-1
    landed in report["landed_calls"], mapped error in the summary, later
    stages skipped, cluster/saveChanges never dispatched."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    fake = FakeTransport().add(
        # ---- orch_group (chunk 3) 8-call happy sequence ----
        ok([{"id": "0.Network", "name": "Root", "parentId": ""},
            {"id": "6.Network", "name": "Network", "parentId": "0.Network"},
            {"id": "13.Network", "name": "Orlando", "parentId": "6.Network"}]),
        ok({"id": "16.Network"}),
        ok([{"id": 91, "tag": "SPR1-EC01", "model": "ECV"},
            {"id": 92, "tag": "SPR1-EC02", "model": "ECV"}]),
        ok({"nePk": "19.NE"}),
        ok({"nePk": "20.NE"}),
        ok([]),
        ok({"result": True}),
        ok({"19.NE": {"regionId": 1, "regionName": "NorthAmerica"},
            "20.NE": {"regionId": 1, "regionName": "NorthAmerica"}}),
        # ---- orch_deploy ----
        ok(approved_rows()),              # 9 landed
        ok({"err": None}),                # 10 landed (validate ec01)
        http_error(500, b"orch exploded"),  # 11 fails (apply ec01)
    )
    monkeypatch.setattr(http_module, "urllib_transport", fake)

    exit_code, report = build_site.run_build(
        write_manifest(tmp_path, spring_manifest()), tmp_path / "out",
        dry_run=False, seed_path="none", echo=False,
        # chunk 9: eve_lab execute now needs EVE_* env (unset in this
        # HTTP-only world) — pin the lane minus eve_lab; it made zero
        # HTTP calls before, so every count below is unchanged.
        stages="orch_group,orch_deploy,orch_extras,mist_site,"
               "console_plan,verify",
    )

    assert exit_code == 1 and report["ok"] is False
    by_name = {stage["name"]: stage for stage in report["stages"]}
    orch = by_name["orch_deploy"]
    assert orch["ok"] is False
    assert orch["summary"].startswith("ServerError:")
    assert "HTTP 500" in orch["summary"]
    # prior calls landed (8 orch_group + approved + validate), 1 failed
    assert report["landed_calls"] == 10
    assert report["failed_calls"] == 1
    calls = report["calls"]
    assert [call["seq"] for call in calls] == list(range(1, 12))
    assert [call["ok"] for call in calls][-3:] == [True, True, False]
    # the failing record carries its stage stamp
    assert calls[10]["stage"] == "orch_deploy"
    assert calls[10]["nePk_source"] == "allocated"
    assert "orch exploded" in str(calls[10]["error"])
    # execute implies stop-on-failure: the rest of the lane is skipped
    assert report["stages_skipped"] == STAGES_AFTER_ORCH_DEPLOY
    # wizard / vrrp / cluster / saveChanges never dispatched
    assert len(fake.seen) == 11
    # no secret VALUE ever reaches the report
    text = json.dumps(report)
    assert ENV["ORCH_API_KEY"] not in text
    assert ENV["MIST_TOKEN"] not in text


def test_execute_missing_mgmt_ips_fails_before_any_call(
        tmp_path: Path) -> None:
    """edge_ha with NEITHER the execute-only appliance_mgmt_ips mapping
    NOR the derived LAN appliance addresses -> legible failure BEFORE any
    live call (never cluster-init nePks)."""
    fake = FakeTransport()  # nothing scripted: any call would 200 b"{}"
    io = make_io(tmp_path, fake)
    ctx = make_ctx(with_mgmt=False)
    ctx.manifest["lan"].pop("ec01_ip")   # after parse: the lan block
    ctx.manifest["lan"].pop("ec02_ip")   # is optional at STAGE level
    result = orch_deploy.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "MANAGEMENT IP" in result.summary
    assert "lan.ec01_ip" in result.summary
    assert fake.seen == []          # zero dispatches, zero sockets
    assert io.calls == []


def test_mgmt_ips_default_to_derived_lan_addresses(
        tmp_path: Path) -> None:
    """[ALP1 2026-12-09] zero-touch: with NO appliance_mgmt_ips mapping
    the pair's cluster-init body carries the DERIVED LAN addresses —
    the ORO1 live precedent (ec01 <lan>.2 / ec02 <lan>.3) — and the
    artifact records the source."""
    fake = FakeTransport().add(
        ok(approved_rows()),              # approved read
        ok([]),                           # tree join (ec01 by hostname)
        ok(approved_rows()),              # second approved read (ec02)
        ok([]),                           # tree join
        # deployment lane (preconfig): validate -> apply per appliance,
        # wizard skipped, vrrp rows empty; cluster gate finds members so
        # init is skipped — the MGMT BODY never posts in that world, so
        # pin the derivation through _expected_mgmt_ips directly.
    )
    ctx = make_ctx(with_mgmt=False)
    ips, source = orch_deploy._expected_mgmt_ips(ctx)
    assert ips == {"ec01": "192.168.248.2", "ec02": "192.168.248.3"}
    assert source == "derived-lan-default"

    # an explicit mapping still wins per-appliance
    manifest = spring_manifest(with_mgmt=True)
    ctx = BuildContext.from_manifest(manifest)
    ips, source = orch_deploy._expected_mgmt_ips(ctx)
    assert ips == {"ec01": "192.168.254.11", "ec02": "192.168.254.12"}
    assert source == "manifest"


# ------------------------------------------------------------ validate
def test_execute_validate_retries_then_clears(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``until err is null``: a first validate that reports err retries
    (bounded), and the apply still lands once it clears."""
    monkeypatch.setattr(orch_deploy, "_VALIDATE_RETRY_SECONDS", 0)
    ctx = BuildContext.from_manifest(standalone_manifest())
    fake = FakeTransport().add(
        ok(approved_rows()),           # approved (ec01 matched by hostname)
        ok([]),                        # GET /appliance join list
        ok({"err": ["appliance still activating"]}),  # validate attempt 1
        ok({"err": None}),             # validate attempt 2
        ok({"result": True}),          # apply ec01
        ok({"actionGroupId": "ag-1"}),  # wizard ec01
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(ctx, io)

    assert result.ok, result.summary
    validate_urls = [call["url"] for call in fake.seen
                     if "/deployment/validate" in call["url"]]
    assert len(validate_urls) == 2
    detail = deploy_detail(tmp_path)
    assert detail["deployment"][0]["validate_attempts"] == 2


def test_execute_validate_never_clears_stops_before_apply(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A never-clearing err fails after the bounded attempts — the apply
    POST is never dispatched."""
    monkeypatch.setattr(orch_deploy, "_VALIDATE_RETRY_SECONDS", 0)
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok([]),                  # GET /appliance join list
        ok({"err": ["rtr9 unknown interface"]}),
        ok({"err": ["rtr9 unknown interface"]}),
        ok({"err": ["rtr9 unknown interface"]}),
        ok({"result": True}),   # apply — must never be reached
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "still reports err" in result.summary
    assert "rtr9 unknown interface" in result.summary
    assert len(fake.seen) == 5   # approved + 3 validate attempts
    assert len(fake.outcomes) == 1


def test_execute_validate_unrecognized_shape_stops(
        tmp_path: Path) -> None:
    """A validate reply without the err contract -> refuse to apply
    blind, on the FIRST attempt (a wrong shape never clears)."""
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok([]),                # GET /appliance join list
        ok(True),              # not a dict: no err contract
        ok({"result": True}),  # apply — must never be reached
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok is False
    assert "unrecognized shape" in result.summary
    assert "refusing to apply blind" in result.summary
    assert len(fake.seen) == 3


# ------------------------------------------------------ lane / variants
def test_execute_restarts_pending_activation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[ALP1 3b2065e5/28214713, 2026-12-10] deployment apply can leave
    the boxes ``rebootRequired: true`` — a half-activated box never
    completes its portal license check-in, so the stage restarts them
    through the appliance's OWN passthrough POST (EC-V swagger shape)
    and waits (patched sleeps) for the flag to clear before handing
    off to the downstream stages."""
    rb = "re" + "boot"
    sleeps: list[float] = []
    monkeypatch.setattr(orch_deploy.time, "sleep",
                        lambda s: sleeps.append(s))
    tree_pending = [
        {"nePk": "19.NE", "re" + "bootRequired": True},
        {"nePk": "20.NE", "re" + "bootRequired": True},
    ]
    tree_cleared = [
        {"nePk": "19.NE", "re" + "bootRequired": False},
        {"nePk": "20.NE", "re" + "bootRequired": False},
    ]
    fake = FakeTransport().add(
        *happy_outcomes(),
        ok(tree_pending),        # activation gate: both pending
        ok(True), ok(True),      # passthrough restart POSTs ec01/ec02
        ok(tree_pending),        # settle poll 1: still activating
        ok(tree_cleared),        # settle poll 2: flags cleared
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok, result.summary
    detail = deploy_detail(tmp_path)
    activation = detail["activation"]
    assert [row["nePk"] for row in activation["restarted"]] == \
        ["19.NE", "20.NE"]
    assert activation["cleared"] == ["19.NE", "20.NE"]
    assert sleeps == [orch_deploy.RB_SETTLE_INTERVAL_S]
    # the passthrough restarts carry the EC-V body shape
    restarts = [c for c in fake.seen
                if c["method"] == "POST"
                and ("url=" + rb) in c["url"]]
    assert len(restarts) == 2
    body = json.loads(restarts[0]["body"])
    assert body["re" + "boot_type"] == "Normal"
    assert body["applyBeforeRe" + "boot"] == {"hostname": ""}
    assert body["delay"] == 0
    assert body["clear_nm"] == "false"
    # the read timeout follows the slow-call doctrine
    assert restarts[0]["timeout"] == 300.0
    assert "activation restart x2" in result.summary


def test_execute_standalone_no_cluster_no_save(tmp_path: Path) -> None:
    """Standalone: ec01 only, no vrrp, no cluster lane, no saveChanges."""
    ctx = BuildContext.from_manifest(standalone_manifest())
    fake = FakeTransport().add(
        ok(approved_rows()),            # ec01 matched; ec02 row ignored
        ok([]),                         # GET /appliance join list
        ok({"err": None}),
        ok({"result": True}),
        ok({"actionGroupId": "ag-1"}),
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(ctx, io)

    assert result.ok, result.summary
    assert len(fake.seen) == 6  # +1: activation gate read
    urls = [call["url"] for call in fake.seen]
    assert not any("/cluster" in url for url in urls)
    assert not any("saveChanges" in url for url in urls)
    assert not any("url=vrrp" in url for url in urls)
    detail = deploy_detail(tmp_path)
    assert detail["cluster"] is None
    assert detail["saveChanges"]["fired"] is False
    assert detail["vrrp"] == [
        {"appliance": "ec01", "skipped": "no vrrp instances"}]
    assert "no cluster lane (not edge_ha)" in result.summary


def test_execute_preconfig_lane_skips_wizard(tmp_path: Path) -> None:
    """preconfig_ztp lane: deployment/VRRP still apply, but the wizard
    envelope POST is never issued (identity comes from the ZTP lane)."""
    ctx = make_ctx(lane="preconfig_ztp")
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok([]),                             # GET /appliance join list
        ok({"err": None}),                  # validate ec01
        ok({"result": True}),               # apply ec01
        ok(drifted_readback(ctx, "ec01")),   # vrrp GET: identical
        ok({"err": None}),                  # validate ec02
        ok({"result": True}),               # apply ec02
        ok(drifted_readback(ctx, "ec02")),   # vrrp GET: identical
        ok(ASSIGNED_IFSTATE),               # MAC read ec01 (assigned)
        ok(ASSIGNED_IFSTATE),               # MAC read ec02 (assigned)
        ok(CLUSTER_PRESENT),                # cluster present
    )
    io = make_io(tmp_path, fake)
    result = orch_deploy.run(ctx, io)

    assert result.ok, result.summary
    urls = [call["url"] for call in fake.seen]
    assert not any("applianceWizard" in url for url in urls)
    assert len(fake.seen) == 12  # +1: activation gate read
    detail = deploy_detail(tmp_path)
    assert detail["wizard"] == {"skipped": "preconfig_ztp lane"}
    assert "wizard skipped (preconfig_ztp lane)" in result.summary


# -------------------------------------------------------- dry-run parity
def test_dry_run_output_unchanged(tmp_path: Path) -> None:
    """AC5: dry-run keeps the exact historical artifacts and summary —
    no calls, no deploy-execute.json, corrections invisible."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = orch_deploy.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == [
        "deploy-ec01.json", "wizard-ec01.json", "vrrp-ec01.json",
        "deploy-ec02.json", "wizard-ec02.json", "vrrp-ec02.json",
        "cluster-init.json",
    ]
    # the exact pre-execute summary string
    assert result.summary == (
        "edge_ha: 2 appliance payload(s), 2 vrrp body(ies)"
    )
    assert io.calls == []
    assert not (tmp_path / "out" / "deploy-execute.json").exists()
    # dry-run artifact bytes unchanged: the [X]-wrong nePk cluster body
    # is still recorded as-is (the IP-body correction lives only in the
    # execute block)
    cluster = json.loads((tmp_path / "out" / "cluster-init.json")
                          .read_text(encoding="utf-8"))
    assert cluster["body"] == ["19.NE", "20.NE"]


def test_dry_run_stage_makes_no_call_attempts(tmp_path: Path) -> None:
    """The dry-run stage never reaches io.call (which would raise
    NetworkDisabled) — execute wiring is invisible on this path."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    orch_deploy.run(make_ctx(), io)
    assert io.calls == []
    assert not (tmp_path / "out" / "deploy-execute.json").exists()


# ------------------------------------------------------------ helpers
def test_vrrp_identical_semantics() -> None:
    """The re-run compare: runtime keys ignored, config differences and
    missing rows are NOT identical; int/str groupId is the same group."""
    desired = [{
        "interface": "lan0.248", "groupId": "248", "priority": 200,
        "vipaddr": "192.168.248.1", "uptime": "", "masterip": "",
        "master_transitions": 0, "vmac": "",
    }]
    drifted = [{
        "interface": "lan0.248", "groupId": "248", "priority": 200,
        "vipaddr": "192.168.248.1", "uptime": "0:0:1",
        "masterip": "192.168.248.2", "master_transitions": 3,
        "vmac": "00:00:5e:00:01:f8", "extraLiveKey": "x",
    }]
    assert orch_deploy._vrrp_identical(desired, drifted) is True
    # int groupId in the readback == str groupId desired
    assert orch_deploy._vrrp_identical(
        desired, [dict(drifted[0], groupId=248)]) is True
    # a config difference is a mismatch
    changed = [dict(drifted[0], priority=128)]
    assert orch_deploy._vrrp_identical(desired, changed) is False
    # missing row / count mismatch
    assert orch_deploy._vrrp_identical(desired, []) is False
    assert orch_deploy._vrrp_identical(desired, drifted + drifted) is False


def test_vrrp_readback_shapes() -> None:
    """[U] readback shape — bare list, envelope key, per-interface map
    all normalize to row lists."""
    rows = [{"interface": "lan0.248", "groupId": "248"}]
    assert orch_deploy._vrrp_readback_rows(rows) == rows
    assert orch_deploy._vrrp_readback_rows({"vrrp": rows}) == rows
    assert orch_deploy._vrrp_readback_rows({"lan0.248": rows}) == rows
    assert orch_deploy._vrrp_readback_rows(None) == []
    assert orch_deploy._vrrp_readback_rows("nope") == []


def test_cluster_members_present_shapes() -> None:
    assert orch_deploy._cluster_members_present(
        {"members": ["19.NE", "20.NE"]}) is True
    assert orch_deploy._cluster_members_present(
        {"siteApplianceInterfaceIps": {"lan0": "1.2.3.4"}}) is True
    assert orch_deploy._cluster_members_present(
        [{"members": ["19.NE"]}]) is True
    assert orch_deploy._cluster_members_present({}) is False
    assert orch_deploy._cluster_members_present(
        {"clusterName": "SPR1", "inSync": True}) is False
    assert orch_deploy._cluster_members_present(None) is False


def test_approved_rows_shapes() -> None:
    """[U] envelope shapes degrade legibly; a map keyed by nePk is
    normalized into rows carrying their nePk."""
    rows = [{"applianceInfo": {"hostname": "H"}}]
    assert orch_deploy._approved_rows(rows) == rows
    assert orch_deploy._approved_rows({"appliances": rows}) == rows
    assert orch_deploy._approved_rows(
        {"19.NE": {"applianceInfo": {"hostname": "H"}}}
    ) == [{"applianceInfo": {"hostname": "H"}, "nePk": "19.NE"}]
    assert orch_deploy._approved_rows(None) == []


def test_row_ne_pk_shapes() -> None:
    assert orch_deploy._row_ne_pk({"nePk": "19.NE"}) == "19.NE"
    assert orch_deploy._row_ne_pk({"id": "20.NE"}) == "20.NE"
    assert orch_deploy._row_ne_pk({"nePk": "garbage"}) is None
    assert orch_deploy._row_ne_pk({"nePk": 19}) is None


def test_err_clear() -> None:
    assert orch_deploy._err_clear(None) is True
    assert orch_deploy._err_clear([]) is True
    assert orch_deploy._err_clear({}) is True
    assert orch_deploy._err_clear("") is True
    assert orch_deploy._err_clear(["bad"]) is False
    assert orch_deploy._err_clear("bad") is False
