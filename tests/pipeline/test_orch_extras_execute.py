"""Issue #33 chunk 6 — orch_extras execute: readback-gated overlay
association, ids read-merge-write, HPE SSE merge (.enabled envelope),
AppExpress gated full-replacement, license two-step on the CORRECTED
route, templateGroups gate.  Mocked transport only: the autouse socket
fence stays untouched — every HTTP attempt is faked at the
pipeline.http transport seam, so no test constructs a real socket.

Covers the chunk-6 acceptance criteria:

1. happy path — exact call sequence per artifact with the exact bodies
   (overlays x5, ids merge PUT, SSE merge preserving existing rows AND
   their lastUpdateTime, AppExpress full replacement, license
   stage->grant->verify per appliance, template groups), every record
   stamped ``nePk_source``;
2. license — the two-step on the corrected
   ``/license/portal/appliance/ec/account/license?nePk=`` route with the
   verification GET; a re-run whose readback shows
   ``adv_sec_unlimited.reqValue == 1`` never re-issues the grant;
3. idempotency — a fully pre-seeded re-run dispatches ONLY the gate GETs
   (dispatch list asserted EXACTLY, zero POSTs/PUTs);
4. reconciliation — approved rows return nePks DIFFERENT from the
   build-time guesses and every downstream URL/body carries the
   reconciled nePk;
5. reconciliation failure — legible ValueError BEFORE any per-artifact
   write;
6. failure at call N — prior calls in ``report["landed_calls"]``,
   stage ``ok: False``, later artifacts/stages skipped;
7. dry-run parity — byte-identical artifacts + summary, no calls, no
   ``orch-extras-execute.json``.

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
from pipeline.stages import orch_extras

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk6",
    "MIST_TOKEN": "fake-mist-token-chunk6",
    "MIST_ORG_ID": "org-uuid-chunk6",
}

ORCH_BASE = "https://orch.example/gms/rest"

OVERLAY_URL = ORCH_BASE + "/gms/overlays/association"
IDS_URL = ORCH_BASE + "/ids/state"
SSE_URL = ORCH_BASE + "/thirdPartyServices/axis/applianceAssociation"
APPEXPRESS_URL = ORCH_BASE + "/applicationDefinition/appExpressGroup/association"
LICENSE_LIST_URL = ORCH_BASE + "/license/portal/appliance"
LICENSE_GRANT_URL = ORCH_BASE + "/license/portal/ec"
GROUPS_URL = ORCH_BASE + "/template/templateGroups"

#: wizard lane: the stages that must be skipped when orch_extras fails.
STAGES_AFTER_ORCH_EXTRAS = ["mist_site", "console_plan", "verify"]


# ------------------------------------------------------------- fixtures
def spring_manifest(*, with_tags: bool = True,
                    with_mgmt: bool = True) -> dict[str, Any]:
    """Spring-Taylor shaped manifest (same as the chunk-4 spec) — the
    orch_group/orch_deploy execute blocks need the tags + mgmt IPs, and
    this stage consumes ids_mode/template_groups/license keys."""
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
    # [2026-12-10] pinned to the explicit wizard lane — the product
    # default is now the ztp lane; these mechanics tests were written
    # against the wizard world.
    manifest["deployment_lane"] = "wizard"
    if with_tags:
        manifest["appliance_tags"] = {"ec01": "SPR1-EC01",
                                       "ec02": "SPR1-EC02"}
    if with_mgmt:
        manifest["appliance_mgmt_ips"] = {"ec01": "192.168.254.11",
                                          "ec02": "192.168.254.12"}
    return manifest


def write_manifest(tmp_path: Path, manifest: dict[str, Any]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays scripted
    outcomes — the same seam the chunk-1..5 suites fake."""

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
                        headers={"X-Auth-Token": "fake-orch-key-chunk6"})
    return StageIO(dry_run=False, out_dir=tmp_path / "out",
                   http=ExecuteHttp({"orch": provider}, ledger,
                                    transport=fake))


def make_ctx(**kwargs: Any) -> BuildContext:
    return BuildContext.from_manifest(spring_manifest(**kwargs))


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


def tree_rows() -> list[dict[str, Any]]:
    """``GET /appliance`` tree rows (live shape: nePk + hostName join
    list).  Content unused when the approved rows carry their nePk —
    the call just must be consumable in order."""
    return [
        {"nePk": "19.NE", "hostName": "Spring-Taylor-EC01"},
        {"nePk": "20.NE", "hostName": "Spring-Taylor-EC02"},
    ]


#: Live overlays carrying one FOREIGN appliance — neither site nePk is
#: associated yet (verified GET shape ``{"1": [nePks…], …}``).
OVERLAY_CURRENT: dict[str, Any] = {
    "1": ["10.NE"], "2": [], "3": [], "4": [], "5": [],
}

#: Live ids state: one foreign appliance, neither site nePk bucketed.
IDS_CURRENT: dict[str, Any] = {
    "nePks": ["3.NE"], "ids": [], "disabled": ["3.NE"],
    "ips_lookaside": [], "ips_inline": [],
}

IDS_MERGED: dict[str, Any] = {
    "nePks": ["3.NE", "19.NE", "20.NE"], "ids": [],
    "disabled": ["3.NE"], "ips_lookaside": ["19.NE", "20.NE"],
    "ips_inline": [],
}

#: Live SSE rows — the verified ``.enabled`` envelope, lastUpdateTime
#: that the merge must preserve verbatim.
SSE_CURRENT: dict[str, Any] = {"enabled": [
    {"nePk": "5.NE", "priority": 1, "lastUpdateTime": 1700000000000},
]}

#: Live appexpress rows: one foreign association — no site pair present.
APPEXPRESS_CURRENT: list[dict[str, Any]] = [
    {"nePk": "7.NE", "appExpressGroupName": "common"},
]

#: Live license rows: a foreign, already-licensed appliance — neither
#: site row exists yet (per-row ``licenses.fx`` per the probe log).
LICENSE_CURRENT: list[dict[str, Any]] = [
    {"nePk": "17.NE", "licenses": {"fx": {"tier": {"display": "Unlimited",
                                                   "bandwidth": 1000000000}}}},
]

#: Live template groups: one foreign group — none of the manifest's.
GROUPS_CURRENT: list[dict[str, Any]] = [{"name": "Baseline Group"}]


def license_request(ctx: BuildContext, appliance: Appliance) -> dict[str, Any]:
    """The desired ``licenseRequest.fx`` the gate compares (manifest
    tier + adv_sec); the WIRE body is the delta — see
    build_license_desired_fx."""
    return orch_extras.build_license_desired_fx(ctx, appliance)["fx"]


def staged_row(ne_pk: str, ctx: BuildContext, appliance: Appliance
               ) -> dict[str, Any]:
    """A license readback row whose licenseRequest already mirrors the
    desired request — the re-run gate's 'already staged' world."""
    # [live 2026-12-08] the real rows key the nePk as applianceId
    return {"applianceId": ne_pk,
            "licenseRequest": {"fx": license_request(ctx, appliance)}}


def happy_outcomes(ctx: BuildContext) -> tuple[Any, ...]:
    """Full first-run world: site absent everywhere -> every gate fires
    its POST/PUT; license two-step per appliance with verify GETs."""
    return (
        ok(approved_rows()),          # 1 GET /appliance/approved
        ok(tree_rows()),  # new: GET /appliance join
        ok(OVERLAY_CURRENT),          # 2 overlays gate GET
        ok(True),                     # 3 overlays POST
        ok(IDS_CURRENT),              # 4 ids fresh GET
        ok(True),                     # 5 ids merge PUT
        ok(SSE_CURRENT),              # 6 sse .enabled GET
        ok(True),                     # 7 sse merge POST
        ok(APPEXPRESS_CURRENT),       # 8 appexpress GET
        ok(True),                     # 9 appexpress full-replacement POST
        ok(LICENSE_CURRENT),          # license gate ec01
        ok(True),                     # license POST ec01 (single route)
        ok([staged_row("19.NE", ctx, "ec01")]),   # verify ec01
        ok(LICENSE_CURRENT),          # license gate ec02
        ok(True),                     # license POST ec02 (single route)
        ok([staged_row("20.NE", ctx, "ec02")]),   # verify ec02
        ok(GROUPS_CURRENT),           # 18 templateGroups gate GET
        ok(True),                     # 19 templateGroups POST
    )


def extras_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "out" / "orch-extras-execute.json")
                      .read_text(encoding="utf-8"))


# ------------------------------------------------------------ happy path
def test_execute_happy_path_call_sequence(tmp_path: Path) -> None:
    """AC1: exact call sequence + bodies per artifact; merge artifacts
    preserve existing rows and their lastUpdateTime; every record
    stamped nePk_source."""
    ctx = make_ctx()
    fake = FakeTransport().add(*happy_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    seen = fake.seen
    assert [call["method"] for call in seen] == [
        "GET",                                   # approved (reconcile)
        "GET",                                   # /appliance tree join
        "GET", "POST",                           # overlays
        "GET", "PUT",                            # ids read-merge-write
        "GET", "POST",                           # hpe-sse merge
        "GET", "POST",                           # appexpress
        "GET", "POST", "GET",                     # license ec01
        "GET", "POST", "GET",                     # license ec02
        "GET", "POST",                           # template groups
    ]
    urls = [call["url"] for call in seen]
    assert urls[0] == ORCH_BASE + "/appliance/approved"
    assert urls[1] == ORCH_BASE + "/appliance"
    assert urls[2] == OVERLAY_URL
    assert urls[4] == IDS_URL
    assert urls[6] == SSE_URL
    assert urls[8] == APPEXPRESS_URL
    # the LIVE-PROVEN per-appliance license route (2026-12-08):
    # POST /license/portal/ec?nePk=<nePk> — the account-level two-step
    # accepted bodies but never flipped the license
    assert urls[10] == LICENSE_LIST_URL
    assert urls[11] == LICENSE_GRANT_URL + "?nePk=19.NE"
    assert urls[12] == LICENSE_LIST_URL
    assert urls[13] == LICENSE_LIST_URL
    assert urls[14] == LICENSE_GRANT_URL + "?nePk=20.NE"
    assert urls[15] == LICENSE_LIST_URL
    assert urls[16] == GROUPS_URL
    assert urls[17] == GROUPS_URL

    # ---- bodies: exactly the artifacts' shapes, reconciled nePks ----
    assert json.loads(seen[3]["body"]) == \
        io.read_json("overlay-association.json")["body"]
    assert json.loads(seen[5]["body"]) == IDS_MERGED
    # SSE merge: existing row + lastUpdateTime PRESERVED, site appended
    sse_body = json.loads(seen[7]["body"])
    assert sse_body == {"applianceAssociation": [
        {"nePk": "5.NE", "priority": 1, "lastUpdateTime": 1700000000000},
        {"nePk": "19.NE"}, {"nePk": "20.NE"},
    ]}
    assert sse_body["applianceAssociation"][0]["lastUpdateTime"] \
        == 1700000000000
    # appexpress: the full-replacement body the artifact records
    appexpress_body = io.read_json("appexpress-association.json")["body"]
    assert json.loads(seen[9]["body"]) == appexpress_body
    # license: ONE POST per appliance carrying the DELTA body (tier {}
    # — the preconfig's ecLicensing owns the tier; [live 2026-12-10] a
    # full-tier body POSTs 200 but never flips the licenseRequest)
    delta_ec01 = orch_extras.build_license_grant(ctx, "ec01")["body"]
    assert json.loads(seen[11]["body"]) == delta_ec01
    assert json.loads(seen[11]["body"])["license"]["tier"] == {}
    assert json.loads(seen[14]["body"]) == \
        orch_extras.build_license_grant(ctx, "ec02")["body"]
    # template groups: the manifest's names, none existing
    assert json.loads(seen[17]["body"]) == {
        "templates": ["Default Template Group", "SEC", "PEER-PRIORITY"]}

    # ---- ledger: contiguous seqs, all ok, stamps ---------------------
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 19))
    assert all(call["ok"] for call in calls)
    assert "nePk_source" not in calls[0]     # the reconciliation reads
    assert "nePk_source" not in calls[1]     # (approved list + tree join)
    assert all(call["nePk_source"] == "allocated" for call in calls[2:])

    # ---- execute-only artifact --------------------------------------
    detail = extras_detail(tmp_path)
    assert detail["ne_pk"] == {"match_field": "hostname", "appliances": [
        {"appliance": "ec01", "hostname": "Spring-Taylor-EC01",
         "match_field": "hostname",
         "nePk": "19.NE", "build_time_nePk": "19.NE",
         "nePk_source": "allocated"},
        {"appliance": "ec02", "hostname": "Spring-Taylor-EC02",
         "match_field": "hostname",
         "nePk": "20.NE", "build_time_nePk": "20.NE",
         "nePk_source": "allocated"},
    ]}
    assert detail["overlays"] == {
        "path": "/gms/overlays/association", "mode": "association",
        "rows_before": 1, "rows_after": 11, "posted": True,
        "posted_pairs": 10, "nePk_source": "allocated",
    }
    assert detail["ids_state"] == {
        "path": "/ids/state", "mode": "merge",
        "target_bucket": "ips_lookaside", "rows_before": 1,
        "rows_after": 3, "added": ["19.NE", "20.NE"], "put": True,
        "nePk_source": "allocated",
    }
    assert detail["hpe_sse"]["mode"] == "merge"
    assert detail["hpe_sse"]["posted"] is True
    assert detail["hpe_sse"]["preserved_lastUpdateTime"] is True
    assert detail["hpe_sse"]["rows_before"] == 1
    assert detail["hpe_sse"]["rows_after"] == 3
    assert detail["appexpress"] == {
        "path": "/applicationDefinition/appExpressGroup/association",
        "mode": "full-replacement", "rows_before": 1,
        "rows_after": len(appexpress_body), "posted": True,
        "nePk_source": "allocated",
    }
    assert detail["license"]["appliances"] == [
        {"appliance": "ec01", "nePk": "19.NE",
         "action": "granted", "verified": True,
         "verify_attempts": 1,
         "nePk_source": "allocated"},
        {"appliance": "ec02", "nePk": "20.NE",
         "action": "granted", "verified": True,
         "verify_attempts": 1,
         "nePk_source": "allocated"},
    ]
    assert detail["template_groups"]["posted"] == \
        ["Default Template Group", "SEC", "PEER-PRIORITY"]

    assert "nePk_source allocated" in result.summary
    assert "overlays: 10 association(s) posted" in result.summary
    assert "ids: merge PUT 1->3 nePks" in result.summary
    assert "lastUpdateTime preserved" in result.summary
    assert "license: 2 granted (verified)" in result.summary
    assert "template groups: 3 posted" in result.summary
    assert result.artifacts == [
        "overlay-association.json", "ids-state.json",
        "hpe-sse-association.json", "appexpress-association.json",
        "template-groups.json", "license-grant-ec01.json",
        "license-grant-ec02.json", "orch-extras-execute.json",
    ]


# ------------------------------------------------------ reconciliation
def test_execute_reconciliation_tag_fallback_and_tree_join(
        tmp_path: Path) -> None:
    """[Live calibration 2026-12-08, run a0e2923e] after a preconfig
    apply the BOX is renamed but the discovery rows keep the FACTORY
    hostname forever — the join must fall back to the TAG
    (applianceInfo.site), and the nePk comes from the GET /appliance
    tree rows (the approved rows carry NO nePk in the live shape)."""
    ctx = make_ctx()
    factory_rows = [
        {"uuid": "u1", "applianceInfo": {
            "hostname": "silverpeak-9dff98", "site": "SPR1-EC01"}},
        {"uuid": "u2", "applianceInfo": {
            "hostname": "silverpeak-8c7148", "site": "SPR1-EC02"}},
    ]   # live shape: factory hostnames, tag set, NO nePk field
    fake = FakeTransport().add(
        ok(factory_rows),
        ok(tree_rows()),  # GET /appliance: nePk + hostName join rows
        ok(OVERLAY_CURRENT),
        ok(True),
        ok(IDS_CURRENT),
        ok(True),
        ok(SSE_CURRENT),
        ok(True),
        ok(APPEXPRESS_CURRENT),
        ok(True),
        ok(LICENSE_CURRENT),
        ok(True),                     # single license POST ec01
        ok([staged_row("19.NE", ctx, "ec01")]),
        ok(LICENSE_CURRENT),
        ok(True),                     # single license POST ec02
        ok([staged_row("20.NE", ctx, "ec02")]),
        ok(GROUPS_CURRENT),
        ok(True),
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    detail = extras_detail(tmp_path)
    assert [entry["match_field"] for entry in
            detail["ne_pk"]["appliances"]] == ["tag", "tag"]
    assert [entry["nePk"] for entry in
            detail["ne_pk"]["appliances"]] == ["19.NE", "20.NE"]
    # every downstream URL carries the tree-joined nePk
    urls = [call["url"] for call in fake.seen]
    assert any(url.endswith("/license/portal/ec?nePk=19.NE")
               for url in urls)


def test_execute_reconciliation_uses_approved_ne_pks(tmp_path: Path) -> None:
    """AC4: approved rows return nePks DIFFERENT from the build-time
    guesses — every downstream URL/body carries the reconciled nePk."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows(ec01_pk="31.NE", ec02_pk="32.NE")),
        ok(tree_rows()),  # new: GET /appliance join
        ok(OVERLAY_CURRENT),
        ok(True),
        ok(IDS_CURRENT),
        ok(True),
        ok(SSE_CURRENT),
        ok(True),
        ok(APPEXPRESS_CURRENT),
        ok(True),
        ok(LICENSE_CURRENT),
        ok(True),                     # single license POST ec01
        ok([staged_row("31.NE", ctx, "ec01")]),
        ok(LICENSE_CURRENT),
        ok(True),                     # single license POST ec02
        ok([staged_row("32.NE", ctx, "ec02")]),
        ok(GROUPS_CURRENT),
        ok(True),
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok, result.summary
    seen = fake.seen
    # never the build-time guesses on any call
    all_text = json.dumps([call["url"] for call in seen])
    assert "nePk=19.NE" not in all_text
    assert "nePk=20.NE" not in all_text
    assert seen[11]["url"] == LICENSE_GRANT_URL + "?nePk=31.NE"
    assert seen[14]["url"] == LICENSE_GRANT_URL + "?nePk=32.NE"
    # overlay body carries the reconciled pair
    assert json.loads(seen[3]["body"])[:2] == [
        {"nePk": "31.NE", "overlayId": "1"},
        {"nePk": "32.NE", "overlayId": "1"},
    ]
    # ids merge PUT lands the reconciled pair in the target bucket
    assert json.loads(seen[5]["body"]) == {
        "nePks": ["3.NE", "31.NE", "32.NE"], "ids": [],
        "disabled": ["3.NE"], "ips_lookaside": ["31.NE", "32.NE"],
        "ips_inline": [],
    }
    # sse merge appends the reconciled rows
    assert json.loads(seen[7]["body"])["applianceAssociation"][-2:] == [
        {"nePk": "31.NE"}, {"nePk": "32.NE"}]
    # appexpress full replacement swaps build-time guesses for 31/32
    swap = {"19.NE": "31.NE", "20.NE": "32.NE"}
    expected = [{**row, "nePk": swap.get(row["nePk"], row["nePk"])}
                for row in io.read_json("appexpress-association.json")["body"]]
    assert json.loads(seen[9]["body"]) == expected
    # stamps: reconciled everywhere after the two reconciliation reads
    calls = io.calls
    assert all(call["nePk_source"] == "reconciled" for call in calls[2:])

    detail = extras_detail(tmp_path)
    assert detail["ne_pk"]["appliances"][0] == {
        "appliance": "ec01", "hostname": "Spring-Taylor-EC01",
        "match_field": "hostname",
        "nePk": "31.NE", "build_time_nePk": "19.NE",
        "nePk_source": "reconciled",
    }
    assert "nePk_source reconciled" in result.summary


def test_execute_missing_hostname_fails_before_any_write(
        tmp_path: Path) -> None:
    """AC5: no approved row matches -> legible failure BEFORE any
    per-artifact write; never associate by order/guess."""
    fake = FakeTransport().add(
        ok([{"nePk": "19.NE",
             "applianceInfo": {"hostname": "Other-EC01"}}]),
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "Spring-Taylor-EC01" in result.summary
    assert "Other-EC01" in result.summary
    assert "hostname" in result.summary
    assert len(fake.seen) == 2  # approved read + tree join
    assert len(io.calls) == 2  # approved read + tree join, then raise
    # no execute artifact, no per-artifact dispatch
    assert not (tmp_path / "out" / "orch-extras-execute.json").exists()


def test_execute_approved_row_without_ne_pk(tmp_path: Path) -> None:
    """A matched row carrying no nePk-looking id -> refuse to write
    onto a guessed nePk."""
    fake = FakeTransport().add(
        ok([{"applianceInfo": {"hostname": "Spring-Taylor-EC01"},
             "uuid": "uuid-ec01"}]),
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(make_ctx(), io)

    assert result.ok is False
    assert "no nePk-looking id" in result.summary
    assert len(fake.seen) == 2


# --------------------------------------------------------- idempotency
def test_execute_idempotent_re_run(tmp_path: Path) -> None:
    """AC3: fully pre-seeded re-run -> ONLY the gate GETs dispatch
    (list asserted EXACTLY), zero POSTs/PUTs, license grants never
    re-issued."""
    ctx = make_ctx()
    appexpress_body = orch_extras.build_appexpress(ctx)["body"]
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),  # new: GET /appliance join
        # overlays: both site nePks on every overlay
        ok({oid: ["19.NE", "20.NE"] for oid in ("1", "2", "3", "4", "5")}),
        # ids: the fresh read already equals the merged state
        ok(IDS_MERGED),
        # sse: site rows present WITH their live lastUpdateTime
        ok({"enabled": [
            {"nePk": "5.NE", "priority": 1, "lastUpdateTime": 1700000000000},
            {"nePk": "19.NE", "priority": 2, "lastUpdateTime": 1700000000001},
            {"nePk": "20.NE", "priority": 3, "lastUpdateTime": 1700000000002},
        ]}),
        # appexpress: every site pair already associated
        ok(appexpress_body),
        # license: both rows already staged (adv_sec reqValue == 1)
        ok([staged_row("19.NE", ctx, "ec01"),
            staged_row("20.NE", ctx, "ec02")]),
        ok([staged_row("19.NE", ctx, "ec01"),
            staged_row("20.NE", ctx, "ec02")]),
        # template groups: all three names exist
        ok([{"name": "Default Template Group"}, {"name": "SEC"},
            {"name": "PEER-PRIORITY"}]),
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok, result.summary
    # the dispatch list, EXACTLY: 9 GETs and nothing else
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", ORCH_BASE + "/appliance/approved"),
        ("GET", ORCH_BASE + "/appliance"),
        ("GET", OVERLAY_URL),
        ("GET", IDS_URL),
        ("GET", SSE_URL),
        ("GET", APPEXPRESS_URL),
        ("GET", LICENSE_LIST_URL),   # ec01 gate
        ("GET", LICENSE_LIST_URL),   # ec02 gate
        ("GET", GROUPS_URL),
    ]
    assert fake.outcomes == []

    detail = extras_detail(tmp_path)
    assert detail["overlays"]["posted"] is False
    assert detail["ids_state"]["put"] is False
    assert detail["hpe_sse"]["posted"] is False
    assert detail["hpe_sse"]["preserved_lastUpdateTime"] is True
    assert detail["appexpress"]["posted"] is False
    assert [entry["action"] for entry in detail["license"]["appliances"]] \
        == ["skipped", "skipped"]
    assert "grant never re-issued" in \
        detail["license"]["appliances"][0]["reason"]
    assert detail["template_groups"]["posted"] == []
    assert "already associated (no POST)" in result.summary
    assert "fresh read already merged (no PUT)" in result.summary
    assert "rows already present (no POST)" in result.summary
    assert "license: 2 already staged (grant never re-issued)" \
        in result.summary
    assert "template groups: gate hit (no POST)" in result.summary


def test_execute_template_groups_partial_gate(tmp_path: Path) -> None:
    """One manifest group already exists -> only the MISSING names ride
    the POST (an existing name is a duplicate error, never re-sent)."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        *happy_outcomes(ctx)[:16],   # approved .. verify ec02
        ok([{"name": "Default Template Group"}]),   # partial gate GET
        ok(True),                                     # groups POST
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok, result.summary
    assert fake.seen[16]["url"] == GROUPS_URL
    body = json.loads(fake.seen[17]["body"])
    assert body == {"templates": ["SEC", "PEER-PRIORITY"]}
    assert "Default Template Group" not in json.dumps(body)
    detail = extras_detail(tmp_path)
    assert detail["template_groups"]["posted"] == ["SEC", "PEER-PRIORITY"]


# ------------------------------------------------------------- failures
def test_execute_failure_at_call_n_skips_later_artifacts(
        tmp_path: Path) -> None:
    """AC6 (stage level): overlay POST 500 -> stage ok False, prior
    calls landed, ids/sse/appexpress/license/groups never dispatched."""
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),  # new: GET /appliance join
        ok(OVERLAY_CURRENT),
        http_error(500, b"orch exploded"),
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ServerError:")
    assert "HTTP 500" in result.summary
    assert "orch exploded" in result.summary
    assert len(fake.seen) == 4
    calls = io.calls
    assert [call["ok"] for call in calls] == [True, True, True, False]
    assert calls[2]["stage"] == "orch_extras"
    assert calls[2]["nePk_source"] == "allocated"
    # the dry-run-style artifacts stay on disk, the execute one does not
    assert (tmp_path / "out" / "overlay-association.json").exists()
    assert not (tmp_path / "out" / "orch-extras-execute.json").exists()
    assert result.artifacts == [
        "overlay-association.json", "ids-state.json",
        "hpe-sse-association.json", "appexpress-association.json",
        "template-groups.json", "license-grant-ec01.json",
        "license-grant-ec02.json",
    ]


def test_execute_license_verify_gate_fails_loudly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Grant landed but the verification readback STILL shows no
    ``adv_sec_unlimited.reqValue == 1`` after the full settle budget
    (the portal's ~15-min sync never flipped it) -> stage fails, ec02
    license never dispatched (portal licenses.fx is UI-only —
    recorded, but the licenseRequest readback is the gate).

    [ALP1 3b2065e5] the verify is a BOUNDED SETTLE POLL, not one-shot:
    the exhausted transport answers 200 {} (zero rows) for every poll
    after the scripted one, and the sleeps are patched to zero so the
    whole 16-attempt budget runs instantly."""
    sleeps: list[float] = []
    monkeypatch.setattr(
        orch_extras.time, "sleep",
        lambda s: sleeps.append(s))
    ctx = make_ctx()
    fake = FakeTransport().add(
        *happy_outcomes(ctx)[:12],   # approved .. license POST ec01
        ok(LICENSE_CURRENT),         # verify poll 1: still not staged
        ok([staged_row("20.NE", ctx, "ec02")]),  # ec02 — never reached
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "did not verify" in result.summary
    assert "19.NE" in result.summary
    # every settle attempt was a readback, no real sleep in the test run
    assert len(fake.seen) == 12 + orch_extras._LICENSE_SETTLE_ATTEMPTS
    assert len(sleeps) == orch_extras._LICENSE_SETTLE_ATTEMPTS - 1
    assert sleeps[0] == orch_extras._LICENSE_SETTLE_INTERVAL_S
    assert not (tmp_path / "out" / "orch-extras-execute.json").exists()


def test_execute_failure_mid_run_via_run_build(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC6 (build level): the overlay POST fails -> stage ok False in
    report.json, prior calls in ``report["landed_calls"]``, later stages
    skipped, no secret VALUE in the report."""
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
        # ---- orch_deploy (chunk 4) 16-call happy sequence ----
        ok(approved_rows()),
        ok([]),                                   # GET /appliance join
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
        ok({"ifInfo": [
            {"ifname": "mgmt0", "mac": "02:00:00:00:00:01"},
            {"ifname": "lan0", "mac": "02:00:00:00:00:02"},
            {"ifname": "wan0", "mac": "02:00:00:00:00:03"},
            {"ifname": "wan1", "mac": "02:00:00:00:00:04"},
        ], "availMACs": []}),   # MAC read ec01 (assigned)
        ok({"ifInfo": [
            {"ifname": "mgmt0", "mac": "02:00:00:00:00:01"},
            {"ifname": "lan0", "mac": "02:00:00:00:00:02"},
            {"ifname": "wan0", "mac": "02:00:00:00:00:03"},
            {"ifname": "wan1", "mac": "02:00:00:00:00:04"},
        ], "availMACs": []}),   # MAC read ec02 (assigned)
        ok({}),                   # cluster gate
        ok({"0": {"appliances": [{"nePk": "19.NE"}, {"nePk": "20.NE"}]}}),
        ok(True),
        ok({"result": True}),
        ok({"SPR1": {"clusterName": "SPR1", "inSync": True,
                     "members": ["19.NE", "20.NE"]}}),
        ok([]),                   # activation gate read (no pending)
        # ---- orch_extras ----
        ok(approved_rows()),              # 24 landed
        ok(tree_rows()),  # new: GET /appliance join
        ok(OVERLAY_CURRENT),              # 25 landed
        http_error(500, b"orch exploded"),  # 26 fails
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
    extras = by_name["orch_extras"]
    assert extras["ok"] is False
    assert extras["summary"].startswith("ServerError:")
    assert "HTTP 500" in extras["summary"]
    # prior calls landed (8 orch_group + 15 orch_deploy + approved +
    # tree join + overlay GET), 1 failed
    # +1: orch_deploy GET /appliance join read (2026-12-08)
    # +1: orch_deploy GET /edge-ha/groups gate (2026-12-08)
    # +2: orch_deploy MAC reads (2026-12-08 phase 9.1)
    # +1: orch_extras GET /appliance join read (2026-12-08, this PR)
    # +1: orch_deploy activation gate read (2026-12-10)
    assert report["landed_calls"] == 31
    assert report["failed_calls"] == 1
    calls = report["calls"]
    assert [call["seq"] for call in calls] == list(range(1, 33))
    assert calls[31]["stage"] == "orch_extras"
    assert calls[31]["ok"] is False
    # execute implies stop-on-failure: the rest of the lane is skipped
    assert report["stages_skipped"] == STAGES_AFTER_ORCH_EXTRAS
    assert len(fake.seen) == 32
    # no secret VALUE ever reaches the report
    text = json.dumps(report)
    assert ENV["ORCH_API_KEY"] not in text
    assert ENV["MIST_TOKEN"] not in text


# ------------------------------------------------------ gate refusals
def test_execute_ids_unrecognized_read_never_puts(tmp_path: Path) -> None:
    """Read-merge-write NEVER writes without a fresh, legible read: an
    ids readback without the four bucket lists fails before the PUT."""
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),  # new: GET /appliance join
        ok(OVERLAY_CURRENT),
        ok(True),
        ok({"unexpected": "shape"}),   # ids GET — not the union shape
        ok(True),                      # the PUT — must never be reached
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "refusing to PUT blind" in result.summary
    assert len(fake.seen) == 5
    assert len(fake.outcomes) == 1


def test_execute_sse_missing_enabled_envelope_never_posts(
        tmp_path: Path) -> None:
    """The merge reads the ``.enabled`` envelope key — no envelope, no
    POST (existing rows and their lastUpdateTime must not be risked)."""
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),  # new: GET /appliance join
        ok(OVERLAY_CURRENT),
        ok(True),
        ok(IDS_CURRENT),
        ok(True),
        ok({"disabled": []}),          # sse GET — no .enabled list
        ok(True),                      # the POST — must never be reached
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "'.enabled' envelope list" in result.summary
    assert len(fake.seen) == 7
    assert len(fake.outcomes) == 1


def test_execute_license_unrecognized_readback_never_grants(
        tmp_path: Path) -> None:
    """A license readback that normalizes to ZERO rows without being a
    plainly-empty list/dict is NOT "nothing staged" — reading it that
    way would blindly re-issue the paid grant.  Refuse before any POST."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        *happy_outcomes(ctx)[:10],     # approved .. appexpress POST
        ok({"error": "boom"}),          # license gate GET — 200 envelope
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "normalized to zero rows" in result.summary
    assert "refusing to re-issue the grant blind" in result.summary
    assert len(fake.seen) == 11        # nothing after the gate GET
    assert fake.seen[-1]["method"] == "GET"
    assert not (tmp_path / "out" / "orch-extras-execute.json").exists()


def test_execute_license_unparseable_request_never_grants(
        tmp_path: Path) -> None:
    """A row MATCHED by nePk whose licenseRequest is present but not a
    dict may already be staged under an unexpected shape — re-issuing
    the grant there is a duplicate-license hazard.  Refuse loudly."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        *happy_outcomes(ctx)[:10],     # approved .. appexpress POST
        ok([{"nePk": "19.NE",
             "licenseRequest": "garbage"}]),   # matched, unparseable
        ok(True),                      # the stage POST — never reached
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "unrecognized licenseRequest shape" in result.summary
    assert "refusing to re-issue the grant blind" in result.summary
    assert len(fake.seen) == 11
    assert len(fake.outcomes) == 1    # the stage POST never consumed
    assert not (tmp_path / "out" / "orch-extras-execute.json").exists()


def test_execute_template_groups_unrecognized_readback_never_posts(
        tmp_path: Path) -> None:
    """An unrecognized templateGroups readback is not "no groups exist"
    — gate-creating from it would duplicate existing groups.  Refuse."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        *happy_outcomes(ctx)[:10],                 # .. appexpress POST
        ok([staged_row("19.NE", ctx, "ec01")]),    # license gate: staged
        ok([staged_row("20.NE", ctx, "ec02")]),    # license gate: staged
        ok({"weird": 1}),        # templateGroups GET — unknown envelope
        ok(True),                # the POST — must never be reached
    )
    io = make_io(tmp_path, fake)
    result = orch_extras.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "templateGroups envelope" in result.summary
    assert "refusing to gate-create blind" in result.summary
    assert len(fake.seen) == 13
    assert len(fake.outcomes) == 1
    assert not (tmp_path / "out" / "orch-extras-execute.json").exists()


# -------------------------------------------------------- dry-run parity
def test_dry_run_output_unchanged(tmp_path: Path) -> None:
    """AC7: dry-run keeps the exact historical artifacts and summary —
    no calls, no orch-extras-execute.json, corrections invisible."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = orch_extras.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == [
        "overlay-association.json", "ids-state.json",
        "hpe-sse-association.json", "appexpress-association.json",
        "template-groups.json", "license-grant-ec01.json",
        "license-grant-ec02.json",
    ]
    # the exact pre-execute summary string
    assert result.summary == (
        "overlays 5 + ids 'ips_lookaside' + appexpress 4 groups x "
        "2 appliance(s) + licenses"
    )
    assert io.calls == []
    assert not (tmp_path / "out" / "orch-extras-execute.json").exists()
    # [Live calibration 2026-12-08] the artifact records the
    # live-proven route: the historical account-level path accepted
    # bodies but never flipped the license
    grant = json.loads((tmp_path / "out" / "license-grant-ec01.json")
                       .read_text(encoding="utf-8"))
    assert grant["path"] == "/license/portal/ec"
    assert "license" in grant["body"]
    assert "licenseRequest" not in grant["body"]


def test_dry_run_stage_makes_no_call_attempts(tmp_path: Path) -> None:
    """The dry-run stage never reaches io.call (which would raise
    NetworkDisabled) — execute wiring is invisible on this path."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    orch_extras.run(make_ctx(), io)
    assert io.calls == []
    assert not (tmp_path / "out" / "orch-extras-execute.json").exists()


# ------------------------------------------------------------ helpers
def test_merge_ids_semantics() -> None:
    """The merge appends only genuinely-missing nePks — an appliance
    already bucketed (even elsewhere) stays put; unknown mode targets
    the disabled bucket (same rule as the dry-run builder)."""
    current = {"ids": ["2.NE"], "disabled": ["3.NE"],
               "ips_lookaside": [], "ips_inline": []}
    merged, target, added = orch_extras._merge_ids(
        current, ["19.NE", "3.NE", "20.NE"], "ips_lookaside")
    assert target == "ips_lookaside"
    assert added == ["19.NE", "20.NE"]          # 3.NE stays in disabled
    assert merged == {"ids": ["2.NE"], "disabled": ["3.NE"],
                      "ips_lookaside": ["19.NE", "20.NE"],
                      "ips_inline": []}
    # unknown mode -> disabled (never a KeyError)
    merged, target, _ = orch_extras._merge_ids(
        current, ["21.NE"], "nonsense")
    assert target == "disabled"
    assert merged["disabled"] == ["3.NE", "21.NE"]


def test_license_wire_body_is_the_delta_not_the_full_request() -> None:
    """[Live calibration 2026-12-10, run 8c2ca5c7] the orch merges the
    change body PER FIELD: a body carrying the full tier object POSTs
    200 but never flips the licenseRequest (and once CLOBBERED a
    preconfig-staged tier to base).  pyedgeconnect's own shape keeps
    ``tier`` EMPTY when only the feature changes — and the tier is the
    PRECONFIG's (ecLicensing, applied at discovery), never the REST
    grant's to set."""
    ctx = make_ctx()
    body = orch_extras.build_license_grant(ctx, "ec01")["body"]
    # [live ALP1 2026-12-11] the WRITE body carries NO fx wrapper —
    # pyedgeconnect change_appliance_license shape; the fx-wrapped
    # body POSTs 200 and is silently ignored by the orch.
    assert "fx" not in body["license"]
    lic = body["license"]
    assert lic["tier"] == {}
    assert lic["feature"]["adv_sec_unlimited"] == {
        "reqValue": 1, "display": "EC-AS-UL"}
    # the GATE model is separate and full: manifest tier + feature
    desired = orch_extras.build_license_desired_fx(ctx, "ec01")["fx"]
    tier = ctx.manifest.get("base_license_tier") or {}
    assert desired["tier"]["bandwidth"] == int(tier["bandwidth"])
    assert desired["feature"]["adv_sec_unlimited"]["reqValue"] == 1


def test_license_staged_semantics() -> None:
    """The verification gate: adv_sec reqValue == 1 when desired, tier
    mirror always; anything else means 're-issue' is still allowed."""
    request = {"fx": {"tier": {"display": "Unlimited",
                                "bandwidth": 1000000000},
                      "feature": {"adv_sec_unlimited": {
                          "reqValue": 1, "display": "EC-AS-UL"}}}}
    assert orch_extras._license_staged(
        {"licenseRequest": request}, request) is True
    # adv_sec present but reqValue 0 -> NOT staged
    not_granted = {"fx": {"tier": {"display": "Unlimited",
                                   "bandwidth": 1000000000},
                          "feature": {"adv_sec_unlimited": {"reqValue": 0}}}}
    assert orch_extras._license_staged(
        {"licenseRequest": not_granted}, request) is False
    # tier mismatch -> NOT staged even with adv_sec granted
    assert orch_extras._license_staged(
        {"licenseRequest": {"fx": {"tier": {"display": "Boost",
                                             "bandwidth": 50}}}},
        request) is False
    # no row / no licenseRequest -> NOT staged
    assert orch_extras._license_staged(None, request) is False
    assert orch_extras._license_staged({}, request) is False


def test_group_names_shapes() -> None:
    """[U] group list shape — bare strings, name spellings and envelope
    keys all normalize; UNKNOWN shapes refuse loudly (silently reading
    them as "no groups exist" would gate-create duplicates)."""
    assert orch_extras._group_names(["Default", {"name": "SEC"}]) == \
        {"Default", "SEC"}
    assert orch_extras._group_names({"templates": [{"name": "SEC"}]}) == \
        {"SEC"}
    assert orch_extras._group_names({"templateGroups": ["PEER"]}) == \
        {"PEER"}
    assert orch_extras._group_names([]) == set()
    with pytest.raises(ValueError, match="templateGroups envelope"):
        orch_extras._group_names({"weird": 1})
    with pytest.raises(ValueError, match="templateGroups payload"):
        orch_extras._group_names(None)


def test_license_rows_shapes() -> None:
    """[U] license list shape — bare list, envelope and a map keyed by
    nePk all normalize to rows carrying their nePk."""
    rows = [{"nePk": "19.NE"}]
    assert orch_extras._license_rows(rows) == rows
    assert orch_extras._license_rows({"appliances": rows}) == rows
    assert orch_extras._license_rows(
        {"19.NE": {"licenses": {"fx": {}}}}) == [
            {"licenses": {"fx": {}}, "nePk": "19.NE"}]
    assert orch_extras._license_rows(None) == []


def test_reconciled_rows_only_touches_build_time_guesses() -> None:
    """Baseline rows keep their nePk; only build-time guesses swap."""
    rows = [{"nePk": "19.NE"}, {"nePk": "14.NE"}]
    out = orch_extras._reconciled_rows(rows, {"19.NE": "31.NE"})
    assert out == [{"nePk": "31.NE"}, {"nePk": "14.NE"}]
    assert rows == [{"nePk": "19.NE"}, {"nePk": "14.NE"}]  # not mutated


def test_required_overlay_ids_excludes_the_sse_overlay_when_disabled():
    """TST1 2026-12-13: the tunnel gate demanded overlay 5 with SSE off.

    Overlay 5 is the SSE/<CODE>_gtwan overlay; with ``hpe_sse`` false the
    association map is legitimately empty for it, so requiring it failed a
    build whose other four overlays had all associated.
    """
    from pipeline.stages.orch_extras import required_overlay_ids

    class _Ctx:
        manifest: dict = {}

    off = _Ctx(); off.manifest = {"hpe_sse": False}
    assert required_overlay_ids(off) == ("1", "2", "3", "4")
    absent = _Ctx(); absent.manifest = {}
    assert required_overlay_ids(absent) == ("1", "2", "3", "4")
    on = _Ctx(); on.manifest = {"hpe_sse": True}
    assert required_overlay_ids(on) == ("1", "2", "3", "4", "5")
