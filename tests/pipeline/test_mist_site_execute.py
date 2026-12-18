"""Issue #33 chunk 7 — mist_site execute: guarded site create with a
field-by-field readback gate, broadcastCli, fresh-code registration
(code VALUE never recorded), inventory assign gate.  Mocked transport
only: the autouse socket fence stays untouched — every HTTP attempt is
faked at the pipeline.http transport seam, so no test constructs a real
socket.

Covers the chunk-7 acceptance criteria:

1. happy path — exact call sequence (approved reconcile -> sites gate
   GET -> create POST -> readback GET -> broadcastCli -> per appliance
   fresh code + apply -> inventory gate GET -> assign PUT), exact
   bodies, ``site_id`` in the execute detail, provider routing (mist
   for sites/inventory, ORCH for broadcastCli/registration — the
   Orchestrator proxies the ECV's Mist onboarding);
2. SECRET RULE — the registration JWT fixture VALUES appear in NO
   ledger record, NO artifact, NO summary, NO report.json; only
   ``code_received: true`` is recorded; a grep test walks the literal
   JWT strings through every ``out/*.json`` file;
3. idempotent re-run — site exists (create skipped, site_id kept),
   MACs already assigned (no inventory PUT), and registration applies
   with a FRESH code each run (never a reused one);
4. readback failure — a created site missing a requested field fails
   the stage naming the field, before broadcastCli dispatches;
5. nePk reconciliation — divergent approved nePks ride every
   broadcastCli/registration URL+body; a hostname missing from approved
   fails legibly BEFORE any write;
6. failure at call N — prior calls in ``report["landed_calls"]``,
   stage ``ok: False``, later stages skipped;
7. dry-run parity — byte-identical artifacts + summary, no calls, no
   ``mist-site-execute.json``.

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
from pipeline.http import CallLedger, ExecuteHttp, Provider, TransportError
from pipeline.stages import StageIO
from pipeline.stages import mist_site, orch_deploy, orch_extras

#: Obviously-fake credentials — never real values, never printed.
ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-chunk7",
    "MIST_TOKEN": "fake-mist-token-chunk7",
    "MIST_ORG_ID": "org-uuid-chunk7",
}

MIST_ORG = "org-uuid-chunk7"
ORCH_BASE = "https://orch.example/gms/rest"
MIST_BASE = "https://api.mistsys.com/api/v1"

SITES_URL = MIST_BASE + f"/orgs/{MIST_ORG}/sites"
INVENTORY_URL = MIST_BASE + f"/orgs/{MIST_ORG}/inventory"
APPROVED_URL = ORCH_BASE + "/appliance/approved"
BROADCAST_URL = ORCH_BASE + "/broadcastCli"
REG_CODE_URL = ORCH_BASE + "/mist/registration-code"


def apply_url(ne_pk: str) -> str:
    return ORCH_BASE + f"/appliance/rest?nePk={ne_pk}&url=mist%2Fregistration"


def ecos_url(ne_pk: str) -> str:
    """[2026-12-11] the ECOS gate read per appliance (softwareVersions)."""
    return ORCH_BASE + f"/appliancesSoftwareVersions?nePk={ne_pk}&cached=false"


def status_url(ne_pk: str) -> str:
    """[2026-12-10] the live deviceId reconciliation read per appliance."""
    return ORCH_BASE + f"/appliance/rest?nePk={ne_pk}&url=mist%2Fstatus"


#: Registration-code fixtures — JWT-SHAPED on purpose: the whole point
#: of the secret-rule tests is that these literal strings never appear
#: in any ledger record, artifact or report.
JWT_EC01 = "eyJhbGciOiJIUzI1NiJ9.eyJhcHBJZCI6IkVDMDEifQ.chunk7sig01"
JWT_EC02 = "eyJhbGciOiJIUzI1NiJ9.eyJhcHBJZCI6IkVDMDIifQ.chunk7sig02"
#: FRESH pair a re-run would mint — never the run-1 values.
JWT_EC01_R2 = "eyJhbGciOiJIUzI1NiJ9.eyJycnVuIjoxfQ.chunk7sigR2A"
JWT_EC02_R2 = "eyJhbGciOiJIUzI1NiJ9.eyJycnVuIjoyfQ.chunk7sigR2B"
ALL_JWTS = (JWT_EC01, JWT_EC02, JWT_EC01_R2, JWT_EC02_R2)

SITE_ID = "f21a1c72-0000-4000-8000-00000000c701"

#: Appliance MACs — mixed spellings (colonated / bare) on purpose: the
#: stage compacts to MAC12 for the inventory-row matching.
MAC01, MAC02 = "5c5c45dd0001", "5c5c45dd0002"

#: wizard lane: the stages that must be skipped when mist_site fails.
STAGES_AFTER_MIST_SITE = ["console_plan", "verify"]


# ------------------------------------------------------------- fixtures
def spring_manifest(*, with_tags: bool = True,
                    with_mgmt: bool = True,
                    with_macs: bool = True) -> dict[str, Any]:
    """Spring-Taylor shaped manifest (chunk-4/6 spec) + the chunk-7
    execute-only ``appliance_macs`` mapping."""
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
    # [2026-12-10] pinned to the explicit wizard lane — the product
    # default is now the ztp lane; these mechanics tests were written
    # against the wizard world.
    manifest["deployment_lane"] = "wizard"
    if with_macs:
        manifest["appliance_macs"] = {"ec01": "5C:5C:45:DD:00:01",
                                       "ec02": "5C5C45DD0002"}
    return manifest


def write_manifest(tmp_path: Path, manifest: dict[str, Any]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeTransport:
    """Records (method, url, headers, body, timeout); replays scripted
    outcomes — the same seam the chunk-1..6 suites fake."""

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
    """Direct StageIO seam: BOTH providers registered (mist_site routes
    sites/inventory to mist, broadcastCli/registration to orch)."""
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


def make_ctx(**kwargs: Any) -> BuildContext:
    ctx = BuildContext.from_manifest(spring_manifest(**kwargs))
    # org id rides in ctx (execute env is injected once by run_build);
    # stage tests pin it directly so no env coupling is needed.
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


def site_row(ctx: BuildContext, **overrides: Any) -> dict[str, Any]:
    """A site row that matches EVERY requested create field (the
    readback-compare gate's happy world)."""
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


YODER_ROW: dict[str, Any] = {
    "id": "site-yoder", "name": "Yoder-Taylor",
    "address": "500 Yoder Rd", "country_code": "US",
    "timezone": "America/New_York",
    "latlng": {"lat": 39.9, "lng": -75.3},
}

SITES_CURRENT: list[dict[str, Any]] = [YODER_ROW]

#: ECOS gate reply: the ACTIVE partition's build (Mist-capable 9.7.x
#: — live shape from GET /appliancesSoftwareVersions?nePk=..&cached=false).
SOFTWARE_VERSIONS: list[dict[str, Any]] = [
    {"partition": 1, "build_version": "9.7.2.1_110353", "active": True,
     "next_boot": True, "fallback_boot": False},
    {"partition": 2, "build_version": "9.6.4.1_107377", "active": False,
     "next_boot": False, "fallback_boot": True},
]

#: Same reply with the boxes still on the lab image (pre-upgrade state).
SOFTWARE_VERSIONS_OLD: list[dict[str, Any]] = [
    {"partition": 1, "build_version": "9.6.4.1_107377", "active": True,
     "next_boot": False, "fallback_boot": False},
    {"partition": 2, "build_version": "9.6.4.1_107377", "active": False,
     "next_boot": True, "fallback_boot": True},
]

#: Live inventory: a foreign assigned ECV + both site MACs present but
#: unassigned (one row with site_id null, one without the key at all).
#: Inventory BEFORE the registration apply: no site MACs adopted yet.
INVENTORY_PRE_REG: list[dict[str, Any]] = [
    {"mac": "5C5C45DD0099", "site_id": "site-yoder", "model": "ECV"},
]

INVENTORY_CURRENT: list[dict[str, Any]] = [
    {"mac": "5C5C45DD0099", "site_id": "site-yoder", "model": "ECV"},
    {"mac": MAC01.upper(), "site_id": None, "model": "ECV"},
    {"mac": MAC02, "model": "ECV"},
]

#: Inventory on the idempotent re-run: both MACs already ours.
INVENTORY_ASSIGNED: list[dict[str, Any]] = [
    {"mac": MAC01, "site_id": SITE_ID, "model": "ECV"},
    {"mac": MAC02, "site_id": SITE_ID, "model": "ECV"},
]


def mist_status(device_id: str) -> dict[str, Any]:
    """[Live 2026-12-10] the orch-proxied GET ?url=mist/status — the
    box's OWN Mist identity (registration.context.deviceId); the
    deviceId reconciliation reads one per appliance after the applies."""
    return {"isMistSupported": True, "stages": [
        {"id": "wanAssuranceEnabled", "status": "success"},
        {"id": "hostname", "status": "success", "context": {
            "hostname": "ep-terminator-staging.mistsys.net"}},
        {"id": "registration", "status": "success", "context": {
            "deviceId": device_id, "orgId": "<MIST_ORG_ID>"}},
    ]}


def happy_outcomes(ctx: BuildContext) -> tuple[Any, ...]:
    """Full first-run world: site absent, MACs unassigned -> create +
    readback + broadcastCli + fresh code/apply per appliance + assign."""
    return (
        ok(approved_rows()),               # 1 GET /appliance/approved
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),             # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),             # ECOS gate ec02 (new)
        ok(SITES_CURRENT),                 # 2 sites gate GET
        ok({"id": SITE_ID, "name": ctx.name}),   # 3 create POST
        ok([YODER_ROW, site_row(ctx)]),    # 4 readback GET
        ok(INVENTORY_PRE_REG),            # current inventory evidence
        ok({"isMistSupported": True, "stages": []}),  # ec01 disabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 disabled
        ok(True),                          # 5 broadcastCli
        ok({"registrationCode": JWT_EC01}),   # 6 code ec01
        ok(True),                          # 7 apply ec01
        ok({"registrationCode": JWT_EC02}),   # 8 code ec02
        ok(True),                          # 9 apply ec02
        ok(mist_status(MAC01)),            # 9b live deviceId ec01 (new)
        ok(mist_status(MAC02)),            # 9c live deviceId ec02 (new)
        ok(INVENTORY_CURRENT),             # 10 inventory gate GET
        ok(True),                          # 11 assign PUT
    )


def rerun_outcomes(ctx: BuildContext) -> tuple[Any, ...]:
    """Idempotent re-run world: site exists, MACs assigned; the
    registration pair mints FRESH codes (never the run-1 values)."""
    return (
        ok(approved_rows()),               # 1 GET /appliance/approved
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),             # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),             # ECOS gate ec02 (new)
        ok([YODER_ROW, site_row(ctx)]),    # 2 sites gate — found
        ok(INVENTORY_ASSIGNED),            # current inventory evidence
        ok(mist_status(MAC01)),            # enabled + registered readback
        ok(mist_status(MAC02)),            # enabled + registered readback
        ok(mist_status(MAC01)),            # 4b live deviceId ec01 (new)
        ok(mist_status(MAC02)),            # 4c live deviceId ec02 (new)
        ok(INVENTORY_ASSIGNED),            # 5 inventory — all assigned
    )


def mist_detail(tmp_path: Path) -> dict[str, Any]:
    return json.loads((tmp_path / "out" / "mist-site-execute.json")
                      .read_text(encoding="utf-8"))


def assert_no_jwt_leak(*texts: str) -> None:
    """The SECRET RULE: no registration JWT VALUE in any text."""
    for text in texts:
        for jwt in ALL_JWTS:
            assert jwt not in text, "registration code leaked into output"


# ------------------------------------------------- review regression (gate)
@pytest.mark.parametrize(("saved_name", "live_name"), [
    ("Spring-Taylor-New", "Spring-Taylor"),
    ("Spring-Taylor", "Externally-Renamed"),
])
@pytest.mark.parametrize("code_source", ["code", "notes"])
def test_admitted_site_id_converges_name_drift(
        tmp_path: Path, saved_name: str, live_name: str,
        code_source: str) -> None:
    manifest = spring_manifest()
    manifest["site"]["name"] = saved_name
    ctx = BuildContext.from_manifest(manifest, admitted_mist_site_id="site-1")
    ctx.mist_org_id = MIST_ORG
    stale = site_row(ctx, id="site-1", name=live_name)
    if code_source == "code":
        stale.update(code=" spr1 ", notes="")
    else:
        stale["notes"] = "sItE cOdE: spr1\nLab LAN: 192.168.248.0/24"
    fresh = site_row(ctx, id="site-1")
    decoy = site_row(ctx, id="different-site", notes="")
    outcomes = list(rerun_outcomes(ctx))
    approved = approved_rows()
    for row, appliance in zip(approved, ctx.appliances):
        row["applianceInfo"]["hostname"] = f"{saved_name}-{appliance.upper()}"
    outcomes[0] = outcomes[1] = ok(approved)
    outcomes[4] = ok([decoy, stale])
    inventory = [{**row, "site_id": "site-1"} for row in INVENTORY_ASSIGNED]
    outcomes[5] = outcomes[10] = ok(inventory)
    fake = FakeTransport().add(
        *outcomes[:5], ok(True), ok([decoy, fresh]), *outcomes[5:])

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert not fake.outcomes
    writes = [call for call in fake.seen if call["method"] in ("POST", "PUT")]
    assert [(call["method"], call["url"]) for call in writes] == [
        ("PUT", MIST_BASE + "/sites/site-1")]
    assert json.loads(writes[0]["body"]) == mist_site.build_site_create(ctx)["body"]
    detail = mist_detail(tmp_path)["site"]
    assert detail["site_id"] == "site-1"
    assert detail["created"] is False
    assert detail["updated"] is True
    identity = json.loads((tmp_path / "out" / "mist-site-identity.json").read_text())
    assert identity == {
        "schema_version": 1, "code": "SPR1", "name": saved_name,
        "site_id": "site-1",
    }


@pytest.mark.parametrize("identity", [
    {"code": "SUN1", "notes": ""},
    {"notes": ""},
    {"notes": "Site code: SUN1"},
    {"code": "SPR1", "notes": "Site code: SUN1"},
])
def test_admitted_site_id_requires_matching_observed_code(
        tmp_path: Path, identity: dict[str, Any]) -> None:
    ctx = make_ctx()
    ctx.admitted_mist_site_id = "site-1"
    admitted_row = site_row(ctx, id="site-1", name="Old-Name", **identity)
    fake = FakeTransport().add(
        *rerun_outcomes(ctx)[:4],
        ok([site_row(ctx), admitted_row]),
    )

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "admitted Mist site 'site-1'" in result.summary
    assert "site code" in result.summary
    assert all(call["method"] == "GET" for call in fake.seen)
    assert not (tmp_path / "out" / "mist-site-identity.json").exists()


def test_admitted_site_id_matching_body_is_zero_write(tmp_path: Path) -> None:
    ctx = make_ctx()
    ctx.admitted_mist_site_id = SITE_ID
    fake = FakeTransport().add(*rerun_outcomes(ctx))

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert not fake.outcomes
    assert all(call["method"] == "GET" for call in fake.seen)
    detail = mist_detail(tmp_path)["site"]
    assert detail["site_id"] == SITE_ID
    assert detail["created"] is False
    assert not detail.get("updated", False)
    identity = json.loads((tmp_path / "out" / "mist-site-identity.json").read_text())
    assert identity["site_id"] == SITE_ID


@pytest.mark.parametrize("reply", ["timeout", "missing_id"])
def test_ambiguous_post_without_identity_cannot_be_admitted(
        tmp_path, monkeypatch, reply):
    from app import builds, instances, main
    from app.options import OptionsService
    from fastapi import HTTPException

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    ctx = make_ctx()
    sites = tmp_path / "sites"
    sites.mkdir()
    (sites / "SPR1.json").write_text(json.dumps(ctx.manifest))
    instance = instances.create_instance(tmp_path, "SPR1")
    fake = FakeTransport().add(
        *happy_outcomes(ctx)[:5],
        TransportError("POST", SITES_URL, "timed out") if reply == "timeout" else ok({}),
    )
    first = mist_site.run(ctx, make_io(tmp_path / "failed", fake))
    assert not first.ok
    assert sum(call["method"] == "POST" and call["url"] == SITES_URL
               for call in fake.seen) == 1
    assert not (tmp_path / "failed/out/mist-site-identity.json").exists()
    directory = tmp_path / "builds/SPR1-failed"
    directory.mkdir(parents=True)
    (directory.parent / "failed.json").write_text(json.dumps({
        "build_id": "failed", "code": "SPR1", "status": "failed",
        "dry_run": False, "site_instance_id": instance["instance_id"],
        "out_dir": str(directory),
    }))
    monkeypatch.setattr(main, "OPTIONS", OptionsService(fetchers={
        "mist": lambda: [YODER_ROW, site_row(ctx)],
        "lans": lambda: lambda path: [{"nePk": "1.NE", "site": "OTHER"}],
    }))
    assert builds.instance_mist_site_ids("SPR1") == set()
    with pytest.raises(HTTPException) as exc:
        main._execute_code_inventory_check("SPR1")
    assert exc.value.status_code == 409
    assert instances.read_instance(tmp_path, "SPR1") == instance


@pytest.mark.parametrize("replacement", ["none", "same_name", "same_code"])
def test_absent_admitted_site_id_fails_closed(
        tmp_path: Path, replacement: str) -> None:
    ctx = make_ctx()
    ctx.admitted_mist_site_id = "missing-site"
    rows = [YODER_ROW]
    if replacement == "same_name":
        rows.append(site_row(ctx, notes="Site code: SUN1"))
    elif replacement == "same_code":
        rows.append(site_row(ctx, name="New site"))
    fake = FakeTransport().add(*rerun_outcomes(ctx)[:4], ok(rows))

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "missing" in result.summary and "rerun admission" in result.summary
    assert not fake.outcomes
    assert all(call["method"] == "GET" for call in fake.seen)
    assert not (tmp_path / "out" / "mist-site-identity.json").exists()


@pytest.mark.parametrize("code_source", ["code", "notes"])
def test_admitted_site_id_with_duplicate_code_fails_closed(
        tmp_path: Path, code_source: str) -> None:
    ctx = make_ctx()
    ctx.admitted_mist_site_id = SITE_ID
    duplicate = {"id": "foreign", "name": "Other"}
    duplicate[code_source] = "spr1" if code_source == "code" else "Site code: spr1"
    fake = FakeTransport().add(*rerun_outcomes(ctx)[:4],
                               ok([site_row(ctx), duplicate]))

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "unique" in result.summary and "rerun admission" in result.summary
    assert not fake.outcomes
    assert all(call["method"] == "GET" for call in fake.seen)
    assert not (tmp_path / "out" / "mist-site-identity.json").exists()


@pytest.mark.parametrize(("identity", "owned_ids"), [
    ({"notes": ""}, (SITE_ID,)),
    ({"code": "SUN1", "notes": ""}, (SITE_ID,)),
    ({"code": "SPR1", "notes": "Site code: SUN1"}, (SITE_ID,)),
    ({"code": "not a code", "notes": ""}, (SITE_ID,)),
    ({}, ()),
    ({}, ("foreign-site",)),
    ({"id": ""}, (SITE_ID,)),
    ({"id": None}, (SITE_ID,)),
])
def test_unadmitted_same_name_requires_code_and_owned_id(
        tmp_path: Path, identity: dict[str, Any],
        owned_ids: tuple[str, ...]) -> None:
    ctx = make_ctx()
    ctx.owned_mist_site_ids = owned_ids
    fake = FakeTransport().add(
        *rerun_outcomes(ctx)[:4], ok([YODER_ROW, site_row(ctx, **identity)]))

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "same-name Mist site" in result.summary
    assert not fake.outcomes
    assert fake.seen[-1]["url"] == SITES_URL
    assert all(call["method"] == "GET" for call in fake.seen)
    assert not (tmp_path / "out" / "mist-site-identity.json").exists()


@pytest.mark.parametrize("identity", [
    {"code": "spr1", "notes": ""},
    {"notes": "Site code: spr1"},
    {"code": "SPR1", "notes": "Site code: SUN1"},
    {"code": "not a code", "notes": ""},
])
def test_unadmitted_create_requires_unoccupied_code(
        tmp_path: Path, identity: dict[str, Any]) -> None:
    ctx = make_ctx()
    fake = FakeTransport().add(
        *rerun_outcomes(ctx)[:4],
        ok([YODER_ROW, site_row(ctx, name="Other site", **identity)]))

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "rerun admission" in result.summary
    assert not fake.outcomes
    assert fake.seen[-1]["url"] == SITES_URL
    assert all(call["method"] == "GET" for call in fake.seen)
    assert not (tmp_path / "out" / "mist-site-identity.json").exists()


def test_verified_site_identity_survives_later_failure_and_rerun(
        tmp_path: Path) -> None:
    """The durable identity survives a later gate failure and skips create
    on a re-run, while the completed execute artifact remains absent."""
    ctx = make_ctx()
    failed = FakeTransport().add(
        *happy_outcomes(ctx)[:7],  # through successful site readback
        http_error(500, b"inventory unavailable"),
    )
    result = mist_site.run(ctx, make_io(tmp_path, failed))

    identity_path = tmp_path / "out" / "mist-site-identity.json"
    identity = json.loads(identity_path.read_text(encoding="utf-8"))
    assert result.ok is False
    assert identity == {
        "schema_version": 1, "code": "SPR1",
        "name": ctx.name, "site_id": SITE_ID,
    }
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()
    assert any(call["method"] == "POST" and call["url"] == SITES_URL
               for call in failed.seen)

    ctx.owned_mist_site_ids = (identity["site_id"],)
    rerun = FakeTransport().add(*rerun_outcomes(ctx))
    rerun_result = mist_site.run(ctx, make_io(tmp_path, rerun))
    assert rerun_result.ok is True, rerun_result.summary
    assert not any(call["method"] == "POST" and call["url"] == SITES_URL
                   for call in rerun.seen)
    assert (tmp_path / "out" / "mist-site-execute.json").is_file()


@pytest.mark.parametrize("created", [{"id": f" {SITE_ID} "}, f" {SITE_ID} "])
def test_provisional_site_identity_survives_readback_failure_and_retry(
        tmp_path: Path, created: Any) -> None:
    ctx = make_ctx()
    failed = FakeTransport().add(
        *happy_outcomes(ctx)[:5], ok(created),
        TransportError("GET", SITES_URL, "readback unavailable"),
    )

    result = mist_site.run(ctx, make_io(tmp_path, failed))

    assert result.ok is False
    assert result.summary.startswith("TransportError:")
    assert not failed.outcomes
    assert len(failed.seen) == 7
    identity_path = tmp_path / "out" / "mist-site-identity.json"
    assert json.loads(identity_path.read_text()) == {
        "schema_version": 1, "code": "SPR1", "name": ctx.name,
        "site_id": SITE_ID, "provisional": True,
    }
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()

    ctx.admitted_mist_site_id = SITE_ID
    retry = FakeTransport().add(*rerun_outcomes(ctx))
    retried = mist_site.run(ctx, make_io(tmp_path, retry))

    assert retried.ok, retried.summary
    assert not retry.outcomes
    assert all(call["method"] == "GET" for call in retry.seen)
    assert json.loads(identity_path.read_text()) == {
        "schema_version": 1, "code": "SPR1", "name": ctx.name,
        "site_id": SITE_ID,
    }
    assert mist_detail(tmp_path)["site"]["created"] is False


@pytest.mark.parametrize("created", [
    {}, {"id": None}, {"id": ""}, {"id": " "}, {"id": 123},
    {"id": True}, None, "", " ", 123, [],
])
def test_create_without_string_id_fails_when_readback_is_missing(
        tmp_path: Path, created: Any) -> None:
    ctx = make_ctx()
    fake = FakeTransport().add(*happy_outcomes(ctx)[:5], ok(created), ok([]))

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "bind ownership" in result.summary
    assert not fake.outcomes
    assert len(fake.seen) == 7
    assert fake.seen[-1]["method"] == "GET"
    assert not (tmp_path / "out" / "mist-site-identity.json").exists()
    assert (tmp_path / "out" / "mist-site-create-intent.json").exists()


@pytest.mark.parametrize("response", [{}, {"id": 123}, TimeoutError("lost response")])
def test_create_ambiguous_response_adopts_exact_readback(
        tmp_path: Path, response: Any) -> None:
    ctx = make_ctx()
    ctx.site_instance_id = "instance-1"

    class IntentCheckingTransport(FakeTransport):
        def __call__(self, request: Any, timeout: float) -> Any:
            if request.get_method() == "POST" and request.full_url == SITES_URL:
                intent = json.loads((tmp_path / "out" / "mist-site-create-intent.json").read_text())
                assert intent["site_instance_id"] == ctx.site_instance_id
                assert intent["body"] == mist_site.build_site_create(ctx)["body"]
            return super().__call__(request, timeout)

    fake = IntentCheckingTransport().add(
        *happy_outcomes(ctx)[:5],
        response if isinstance(response, Exception) else ok(response),
        *happy_outcomes(ctx)[6:])

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert not fake.outcomes
    assert sum(call["method"] == "POST" and call["url"] == SITES_URL
               for call in fake.seen) == 1
    intent = json.loads((tmp_path / "out" / "mist-site-create-intent.json").read_text())
    assert intent == {"schema_version": 1, "code": ctx.code, "name": ctx.name,
                      "site_instance_id": "instance-1",
                      "body": mist_site.build_site_create(ctx)["body"]}
    assert json.loads((tmp_path / "out" / "mist-site-identity.json").read_text())["site_id"] == SITE_ID


@pytest.mark.parametrize("rows", [
    [], [{"address": "wrong"}], [{}, {"id": "duplicate"}],
    [{"name": "other"}], [{"id": ""}],
])
def test_create_ambiguous_response_refuses_unmatched_readback(
        tmp_path: Path, rows: list[dict[str, Any]]) -> None:
    ctx = make_ctx()
    fake = FakeTransport().add(*happy_outcomes(ctx)[:5], TimeoutError("lost"),
                               ok([site_row(ctx, **row) for row in rows]))

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert not result.ok
    assert (tmp_path / "out" / "mist-site-create-intent.json").is_file()
    assert not (tmp_path / "out" / "mist-site-identity.json").exists()
    assert sum(call["method"] == "POST" and call["url"] == SITES_URL
               for call in fake.seen) == 1


def test_lost_create_response_recovers_through_admission_and_retry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app import instances, main

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MIST_ORG_ID", MIST_ORG)
    manifest_path = tmp_path / "sites/SPR1.json"
    manifest_path.parent.mkdir()
    manifest_path.write_text(json.dumps(spring_manifest()))
    instance = instances.create_instance(tmp_path, "SPR1")
    ctx = make_ctx()
    failed_dir = tmp_path / "builds/SPR1-failed"
    failed = FakeTransport().add(*happy_outcomes(ctx)[:5],
                                 TimeoutError("POST response lost"),
                                 TimeoutError("GET unavailable"))
    retry = FakeTransport().add(*rerun_outcomes(ctx))
    transports = iter([failed, retry])

    def http_from_env(cls, ledger):
        return make_io(tmp_path / "http-fixture", next(transports)).http

    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(http_from_env))
    code, _ = build_site.run_build(manifest_path, failed_dir, stages="mist_site",
                                   dry_run=False, seed_path="none", echo=False)
    assert code == 1
    intent = json.loads((failed_dir / "mist-site-create-intent.json").read_text())
    assert intent["site_instance_id"] == instance["instance_id"]
    assert not (failed_dir / "mist-site-identity.json").exists()
    (failed_dir.parent / "failed.json").write_text(json.dumps({
        "build_id": "failed", "code": "SPR1", "dry_run": False,
        "site_instance_id": instance["instance_id"], "out_dir": str(failed_dir),
    }))
    monkeypatch.setattr(main.OPTIONS, "snapshot", lambda *args, **kwargs: {
        "identity_complete": True, "code_inventory_complete": True,
        "options": {"mist_codes": ["SPR1"], "mist_sites": [site_row(ctx, code="SPR1")],
                    "orchestrator_codes": []},
    })
    admitted, claims = main._execute_code_admission("SPR1")
    assert admitted == SITE_ID and claims == []
    assert json.loads((failed_dir / "mist-site-identity.json").read_text())["provisional"]
    code, report = build_site.run_build(
        manifest_path, tmp_path / "builds/SPR1-retry", stages="mist_site",
        dry_run=False, seed_path="none", echo=False, admitted_mist_site_id=admitted,
        before_dispatch=lambda: main._execute_code_revalidation("SPR1", admitted, claims))
    assert code == 0, report
    assert sum(call["method"] == "POST" and call["url"] == SITES_URL
               for call in failed.seen + retry.seen) == 1


def test_non_landed_create_intent_allows_admission_and_retry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app import instances, main
    from app.options import OptionsService

    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MIST_ORG_ID", MIST_ORG)
    manifest_path = tmp_path / "sites/SPR1.json"
    manifest_path.parent.mkdir()
    manifest_path.write_text(json.dumps(spring_manifest()))
    instance = instances.create_instance(tmp_path, "SPR1")
    ctx = make_ctx()
    live_sites = [dict(YODER_ROW)]

    class SuccessfulCreateTransport(FakeTransport):
        def __call__(self, request: Any, timeout: float) -> Any:
            response = super().__call__(request, timeout)
            if request.get_method() == "POST" and request.full_url == SITES_URL:
                live_sites.append(site_row(ctx))
            return response

    failed = FakeTransport().add(*happy_outcomes(ctx)[:5],
                                 TimeoutError("POST failed before reaching Mist"),
                                 ok(live_sites))
    retry = SuccessfulCreateTransport().add(*happy_outcomes(ctx))
    transports = iter([failed, retry])

    def http_from_env(cls, ledger):
        return make_io(tmp_path / "http-fixture", next(transports)).http

    monkeypatch.setattr(ExecuteHttp, "from_env", classmethod(http_from_env))
    failed_dir = tmp_path / "builds/SPR1-failed"
    code, _ = build_site.run_build(manifest_path, failed_dir, stages="mist_site",
                                   dry_run=False, seed_path="none", echo=False)
    assert code == 1
    assert (failed_dir / "mist-site-create-intent.json").is_file()
    assert not (failed_dir / "mist-site-identity.json").exists()
    (failed_dir.parent / "failed.json").write_text(json.dumps({
        "build_id": "failed", "code": "SPR1", "dry_run": False,
        "site_instance_id": instance["instance_id"], "out_dir": str(failed_dir),
    }))
    monkeypatch.setattr(main, "OPTIONS", OptionsService(fetchers={
        "mist": lambda: live_sites,
        "lans": lambda: lambda path: [{"nePk": "1.NE", "site": "OTH1"}],
    }))
    admitted, claims = main._execute_code_admission("SPR1")
    assert admitted is None and claims == []
    code, report = build_site.run_build(
        manifest_path, tmp_path / "builds/SPR1-retry", stages="mist_site",
        dry_run=False, seed_path="none", echo=False, admitted_mist_site_id=admitted,
        before_dispatch=lambda: main._execute_code_revalidation("SPR1", admitted, claims))
    assert code == 0, report
    assert len([row for row in live_sites if row["name"] == ctx.name]) == 1
    assert sum(call["method"] == "POST" and call["url"] == SITES_URL
               for call in retry.seen) == 1
    assert not retry.outcomes


@pytest.mark.parametrize("readback_overrides", [
    [],
    [{"id": "other-site"}],
    [{"name": "Other name"}],
    [{}, {"id": "other-site"}],
    [{}, {"id": "other-site", "notes": ""}],
    [{}, {"id": "other-site", "name": "Other name"}],
    [{"notes": ""}],
    [{"notes": ""}, {"id": "other-site", "name": "Other name"}],
    [{"code": "SPR1", "notes": "Site code: SUN1"}],
])
def test_create_readback_requires_exact_unique_id_name_and_code(
        tmp_path: Path, readback_overrides: list[dict[str, Any]]) -> None:
    ctx = make_ctx()
    rows = [YODER_ROW, *(site_row(ctx, **entry) for entry in readback_overrides)]
    fake = FakeTransport().add(*happy_outcomes(ctx)[:6], ok(rows))

    result = mist_site.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert not fake.outcomes
    assert len(fake.seen) == 7
    assert [(call["method"], call["url"]) for call in fake.seen
            if call["method"] != "GET"] == [("POST", SITES_URL)]
    assert json.loads(
        (tmp_path / "out" / "mist-site-identity.json").read_text()) == {
            "schema_version": 1, "code": "SPR1", "name": ctx.name,
            "site_id": SITE_ID, "provisional": True,
        }
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()


def test_execute_apply_failure_echoing_code_is_redacted(
        tmp_path: Path) -> None:
    """Review regression (PR #44 gate): a FAILED apply whose 4xx body
    ECHOES the request would otherwise write the still-live JWT
    verbatim into the ledger record's ``error`` (-> report.json twice)
    and the stage summary.  ``_scrub_apply_error`` redacts all three."""
    ctx = make_ctx()
    echo_body = json.dumps(
        {"error": "bad request", "code": JWT_EC01}).encode("utf-8")
    fake = FakeTransport().add(
        *happy_outcomes(ctx)[:12],      # approved .. code ec01
        http_error(400, echo_body),    # apply ec01 — echoes the code
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("HttpError:")
    assert "HTTP 400" in result.summary
    assert '"code":"***"' in result.summary.replace(" ", "")
    # the live value appears NOWHERE: summary, ledger records, artifacts
    assert_no_jwt_leak(result.summary, json.dumps(io.calls))
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()
    # ec02 was never dispatched (stop-on-failure)
    assert len(fake.seen) == 13
    assert fake.outcomes == []


def test_execute_sites_mixed_rows_refuse_before_create(
        tmp_path: Path) -> None:
    """A sites gate list holding a non-dict row refuses instead of
    silently dropping it — 'unreadable' is never read as 'empty'
    (that would gate-create a duplicate site blind)."""
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok([YODER_ROW, "garbage"]),    # sites gate — unreadable row
        ok({"id": SITE_ID}),           # the create POST — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "non-dict row" in result.summary
    assert "sites" in result.summary
    assert len(fake.seen) == 5         # nothing after the gate GET
    assert len(fake.outcomes) == 1


def test_execute_inventory_mixed_rows_refuse_before_put(
        tmp_path: Path) -> None:
    """Same rule for the inventory gate: a non-dict row refuses before
    any PUT (silently dropping it could clobber assignment state)."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        *happy_outcomes(ctx)[:15],     # approved .. apply ec02
        ok(mist_status(MAC01)),         # live deviceId ec01 (new)
        ok(mist_status(MAC02)),         # live deviceId ec02 (new)
        ok([{"mac": MAC01, "site_id": SITE_ID}, "garbage"]),
        ok(True),                      # the assign PUT — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "non-dict row" in result.summary
    assert "inventory" in result.summary
    assert len(fake.seen) == 18        # nothing after the gate GET
    assert len(fake.outcomes) == 1


# ------------------------------------------------------------ happy path
def test_execute_happy_path_call_sequence(tmp_path: Path) -> None:
    """AC1: exact call sequence, exact bodies, provider routing,
    site_id in the detail, nePk_source stamps, secret rule."""
    ctx = make_ctx()
    fake = FakeTransport().add(*happy_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []  # every scripted call consumed, in order
    seen = fake.seen
    assert [(call["method"], call["url"]) for call in seen] == [
        ("GET", APPROVED_URL),
        ("GET", ORCH_BASE + "/appliance"),   # tree nePk join (new)
        ("GET", ecos_url("19.NE")),    # ECOS gate ec01 (new)
        ("GET", ecos_url("20.NE")),    # ECOS gate ec02 (new)
        ("GET", SITES_URL),            # guarded-create gate
        ("POST", SITES_URL),           # create
        ("GET", SITES_URL),            # readback (proven Phase 5 recipe)
        ("GET", INVENTORY_URL),  # current assignment evidence
        ("GET", status_url("19.NE")),   # enable/registration gate
        ("GET", status_url("20.NE")),   # enable/registration gate
        ("POST", BROADCAST_URL),
        ("GET", REG_CODE_URL),   # the SAVED orch code (new)
        ("POST", apply_url("19.NE")),
        ("GET", REG_CODE_URL),   # the SAVED orch code (new)
        ("POST", apply_url("20.NE")),
        ("GET", status_url("19.NE")),   # live deviceId ec01 (new)
        ("GET", status_url("20.NE")),   # live deviceId ec02 (new)
        ("GET", INVENTORY_URL),
        ("PUT", INVENTORY_URL),
    ]
    # provider routing: mist calls carry the Mist token header, the
    # orch-routed onboarding calls the X-Auth-Token header
    assert seen[4]["headers"]["authorization"] == \
        f"Token {ENV['MIST_TOKEN']}"
    assert seen[10]["headers"]["x-auth-token"] == ENV["ORCH_API_KEY"]
    assert seen[7]["headers"]["authorization"] == \
        f"Token {ENV['MIST_TOKEN']}"   # adopted-gate read: mist-routed

    # ---- bodies: the site-create body is exactly the artifact's ------
    assert json.loads(seen[5]["body"]) == \
        mist_site.build_site_create(ctx)["body"]
    # broadcastCli: reconciled nePks + the single managed-CLI command
    assert json.loads(seen[10]["body"]) == {
        "nePks": ["19.NE", "20.NE"], "cmdList": ["hpe-integration mist enable"]}
    # registration apply: the FRESH JWT value (transits the transport
    # only — the ledger never records request bodies)
    assert json.loads(seen[12]["body"]) == {"code": JWT_EC01}
    assert json.loads(seen[14]["body"]) == {"code": JWT_EC02}
    # inventory assign: op/site_id/mac12s, only the unassigned pair
    assert json.loads(seen[18]["body"]) == {
        "op": "assign", "site_id": SITE_ID, "macs": [MAC01, MAC02]}

    # ---- ledger: contiguous seqs, all ok, selective nePk_source ------
    calls = io.calls
    assert [call["seq"] for call in calls] == list(range(1, 20))
    assert all(call["ok"] for call in calls)
    assert "nePk_source" not in calls[0]    # the reconciliation reads
    assert "nePk_source" not in calls[1]    # (approved list + tree join)
    for index in (2, 3, 4, 5, 6, 7, 8, 9, 11, 13, 15, 16, 17, 18):
        assert "nePk_source" not in calls[index]
    assert calls[10]["nePk_source"] == "allocated"    # broadcastCli
    assert calls[12]["nePk_source"] == "allocated"   # apply ec01
    assert calls[14]["nePk_source"] == "allocated"   # apply ec02
    assert calls[5]["response_id"] == SITE_ID       # id_field lift
    # the ledger stores NO request bodies at all — the apply JWT never
    # had a place to leak into
    for call in calls:
        assert "json" not in call and "body" not in call and "form" not in call

    # ---- execute-only artifact ---------------------------------------
    detail = mist_detail(tmp_path)
    assert detail["ne_pk"]["appliances"][0] == {
        "appliance": "ec01", "hostname": "Spring-Taylor-EC01",
        "match_field": "hostname",
        "nePk": "19.NE", "build_time_nePk": "19.NE",
        "nePk_source": "allocated",
    }
    assert detail["site"] == {
        "name": "Spring-Taylor", "site_id": SITE_ID, "created": True,
        "readback": "compared 7 requested field(s) — all match",
    }
    assert detail["ecv_enable"]["nePks"] == ["19.NE", "20.NE"]
    assert "did not prove" in detail["ecv_enable"]["reason"]
    assert detail["registration"] == [
        {"appliance": "ec01", "nePk": "19.NE", "code_received": True,
         "applied": True,
         "re_run": "the SAVED orch code is re-applied every run — a fresh one never mints",
         "nePk_source": "allocated"},
        {"appliance": "ec02", "nePk": "20.NE", "code_received": True,
         "applied": True,
         "re_run": "the SAVED orch code is re-applied every run — a fresh one never mints",
         "nePk_source": "allocated"},
    ]
    assert detail["mist_device_ids"] == [
        {"appliance": "ec01", "nePk": "19.NE", "manifest_mac": MAC01,
         "live_device_id": MAC01,
         "resolution": "live matches manifest"},
        {"appliance": "ec02", "nePk": "20.NE", "manifest_mac": MAC02,
         "live_device_id": MAC02,
         "resolution": "live matches manifest"},
    ]
    assert detail["inventory"] == {
        "site_id": SITE_ID, "assigned": [], "unassigned": [MAC01, MAC02],
        "put": True, "assigned_macs": [MAC01, MAC02],
    }
    assert detail["vex"]["outbound_fetch"]["runbook_only"] is True
    assert detail["vex"]["console_apply_rename"]["runbook_only"] is True

    assert "site_id " + SITE_ID in result.summary
    assert "nePk_source allocated" in result.summary
    assert "registration: 2 applied, 0 already present" in result.summary
    assert "inventory: assigned 2 mac(s)" in result.summary
    assert result.artifacts[-1] == "mist-site-execute.json"

    # ---- SECRET RULE: the JWT VALUE appears nowhere ------------------
    assert_no_jwt_leak(json.dumps(io.calls), result.summary,
                       json.dumps(detail),
                       *(p.read_text(encoding="utf-8")
                         for p in (tmp_path / "out").glob("*.json")))


# -------------------------------------------------------- secret rule
def test_registration_code_value_never_recorded(tmp_path: Path) -> None:
    """AC2: code_received booleans ONLY — a response carrying an
    UNEXPECTED extra key with a secret-shaped value also stays out of
    the stage's summary/detail (nothing str(payload)s its way out)."""
    ctx = make_ctx()
    sneaky = "sneaky-secret-shaped-value-never-to-be-recorded"
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),  # adopted-gate read (new)
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),
        # code ec01 arrives under the verified key, plus a foreign
        # secret-shaped value the stage must not echo anywhere
        ok({"registrationCode": JWT_EC01, "sessionToken": sneaky}),
        ok(True),
        ok({"registrationCode": JWT_EC02}),
        ok(True),
        ok(mist_status(MAC01)),         # live deviceId ec01 (new)
        ok(mist_status(MAC02)),         # live deviceId ec02 (new)
        ok(INVENTORY_CURRENT),
        ok(True),
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    assert_no_jwt_leak(json.dumps(io.calls), result.summary,
                       (tmp_path / "out" / "mist-site-execute.json")
                       .read_text(encoding="utf-8"))
    assert sneaky not in json.dumps(io.calls)
    assert sneaky not in result.summary
    detail = mist_detail(tmp_path)
    assert all(entry["code_received"] is True
               for entry in detail["registration"])
    detail_text = json.dumps(detail)
    assert '"code"' not in detail_text   # no code KEY, only code_received
    assert_no_jwt_leak(detail_text)


def test_registration_code_missing_fails_without_echoing_payload(
        tmp_path: Path) -> None:
    """No code in the response -> legible failure listing KEY NAMES only
    (a value under an unexpected key must never ride the error text)."""
    ctx = make_ctx()
    secret_shaped = "eyJhbGciOi.very-secret-shaped-unexpected-value"
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),           # adopted-gate read (new)
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),
        ok({"authBlob": secret_shaped}),   # no code-shaped key present
        ok(True),                           # apply — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "returned no saved code" in result.summary
    assert "authBlob" in result.summary       # key NAME, never the value
    assert secret_shaped not in result.summary
    assert secret_shaped not in json.dumps(io.calls)
    assert len(fake.seen) == 12
    assert fake.outcomes == [ok(True)]        # apply never consumed


# --------------------------------------------------------- idempotency
def test_execute_idempotent_re_run(tmp_path: Path) -> None:
    """AC3: site exists (create skipped, site_id kept), MACs assigned
    (no PUT), broadcastCli re-dispatched ([U] managed CLI), and the
    registration pair applied with FRESH codes — never run-1's."""
    ctx = make_ctx()
    ctx.owned_mist_site_ids = (SITE_ID,)
    fake = FakeTransport().add(*rerun_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    seen = fake.seen
    # EXACT dispatch list: no site POST, no readback GET, no code/apply
    # pair (the MACs are adopted — the orch apply 500s 'already
    # registered'), no inventory PUT.
    assert [(call["method"], call["url"]) for call in seen] == [
        ("GET", APPROVED_URL),
        ("GET", ORCH_BASE + "/appliance"),   # tree nePk join (new)
        ("GET", ecos_url("19.NE")),    # ECOS gate ec01 (new)
        ("GET", ecos_url("20.NE")),    # ECOS gate ec02 (new)
        ("GET", SITES_URL),
        ("GET", INVENTORY_URL),   # assignment evidence
        ("GET", status_url("19.NE")),   # enabled + registered
        ("GET", status_url("20.NE")),   # enabled + registered
        ("GET", status_url("19.NE")),   # live deviceId ec01
        ("GET", status_url("20.NE")),   # live deviceId ec02
        ("GET", INVENTORY_URL),   # assign gate read
    ]
    # the registration JWTs (run-1 AND the R2 pair) appear NOWHERE —
    # no apply ever fires, no body is ever recorded
    seen_text = json.dumps([str(call.get("body")) for call in seen])
    assert JWT_EC01 not in seen_text and JWT_EC02 not in seen_text
    assert JWT_EC01_R2 not in seen_text and JWT_EC02_R2 not in seen_text

    detail = mist_detail(tmp_path)
    assert detail["site"]["created"] is False
    assert detail["site"]["site_id"] == SITE_ID
    assert detail["site"]["skip_reason"] == \
        "owned-name site exists (guarded create)"
    assert all(entry["applied"] is False
               and "no registration POST" in entry["skip_reason"]
               for entry in detail["registration"])
    assert detail["inventory"]["put"] is False
    assert detail["ecv_enable"]["dispatched"] is False
    assert all(call["method"] == "GET" for call in seen)
    identity = json.loads((tmp_path / "out" / "mist-site-identity.json").read_text())
    assert identity["site_id"] == SITE_ID
    assert detail["inventory"]["skip_reason"] == \
        "all MACs already assigned to this site (no PUT)"
    assert "exists (create skipped)" in result.summary
    assert "already assigned (no PUT)" in result.summary
    assert_no_jwt_leak(json.dumps(io.calls), result.summary,
                       json.dumps(detail))


# ------------------------------------------------- readback gate failure
def test_execute_readback_mismatch_fails_naming_field(tmp_path: Path) -> None:
    """AC4: created site missing a requested field -> legible failure
    naming the field, BEFORE broadcastCli dispatches."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx, timezone="Europe/Paris",
                                latlng={"lat": 1.0, "lng": 2.0})]),
        ok(True),   # broadcastCli — must never be reached
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "readback-compare FAILED" in result.summary
    assert "timezone" in result.summary
    assert "latlng.lat" in result.summary
    assert "expected 'America/Chicago'" in result.summary
    assert len(fake.seen) == 7
    assert fake.outcomes == [ok(True)]
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()
    identity = json.loads((tmp_path / "out" / "mist-site-identity.json").read_text())
    assert identity["site_id"] == SITE_ID
    assert identity["provisional"] is True


def test_execute_existing_site_drift_is_converged_by_put(
        tmp_path: Path) -> None:
    """[Live 2026-12-08, run f0760a99] a drifted existing site is
    CONVERGED with a PUT (address split changed the manifest after the
    first create) — the readback gate then verifies the UPDATE."""
    ctx = make_ctx()
    ctx.owned_mist_site_ids = (SITE_ID,)
    stale = site_row(ctx, address="500 Old Address Ln")
    fresh = site_row(ctx)  # the manifest-shape row after the PUT
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok([YODER_ROW, stale]),
        ok(True),             # PUT /sites/{id} — the converge
        ok([YODER_ROW, site_row(ctx, id="decoy", notes=""), fresh]),
        ok(INVENTORY_PRE_REG),  # adopted-gate read (new)
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),             # broadcastCli
        ok({"registrationCode": JWT_EC01}),  # code ec01
        ok(True),             # apply ec01
        ok({"registrationCode": JWT_EC02}),  # code ec02
        ok(True),             # apply ec02
        ok(mist_status(MAC01)),  # live deviceId ec01 (new)
        ok(mist_status(MAC02)),  # live deviceId ec02 (new)
        ok(INVENTORY_ASSIGNED),  # inventory — all assigned
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    detail = mist_detail(tmp_path)
    assert detail["site"]["updated"] is True
    assert "DRIFTED" in detail["site"]["skip_reason"]
    # the PUT addressed the site and carried the manifest's address
    put = next(call for call in fake.seen if call["method"] == "PUT")
    assert put["url"].endswith(f"/sites/{SITE_ID}")
    import json as _json
    assert _json.loads(put["body"])["address"] == ctx.manifest["site"]["address"]


def test_execute_existing_site_mismatch_fails_naming_field(
        tmp_path: Path) -> None:
    """AC4 (existing-row half): the readback-compare applies AFTER the
    converge PUT too — a site still drifted after the update fails,
    naming the field."""
    ctx = make_ctx()
    ctx.owned_mist_site_ids = (SITE_ID,)
    stale = site_row(ctx, address="500 Old Address Ln")
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok([YODER_ROW, stale]),
        ok(True),             # PUT /sites/{id} — the converge attempt
        ok([YODER_ROW, stale]),  # re-GET: the drift SURVIVED the PUT
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert "address" in result.summary
    assert "readback-compare FAILED" in result.summary
    # reconcile x2 + ECOS gate x2 + sites GET, PUT, sites GET
    assert len(fake.seen) == 7


# ------------------------------------------------------- reconciliation
def test_execute_reconciliation_uses_approved_ne_pks(tmp_path: Path) -> None:
    """AC5: divergent approved nePks ride broadcastCli and every
    registration apply URL — never the build-time guesses."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows(ec01_pk="31.NE", ec02_pk="32.NE")),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),  # adopted-gate read (new)
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),
        ok({"registrationCode": JWT_EC01}),
        ok(True),
        ok({"registrationCode": JWT_EC02}),
        ok(True),
        ok(mist_status(MAC01)),  # live deviceId ec01 (new)
        ok(mist_status(MAC02)),  # live deviceId ec02 (new)
        ok(INVENTORY_CURRENT),
        ok(True),
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    seen = fake.seen
    all_text = json.dumps([call["url"] for call in seen])
    assert "19.NE" not in all_text and "20.NE" not in all_text
    assert seen[12]["url"] == apply_url("31.NE")
    assert seen[14]["url"] == apply_url("32.NE")
    # the live deviceId reads ride the RECONCILED nePks too (new)
    assert seen[8]["url"] == status_url("31.NE")
    assert seen[9]["url"] == status_url("32.NE")
    assert seen[15]["url"] == status_url("31.NE")
    assert seen[16]["url"] == status_url("32.NE")
    assert json.loads(seen[10]["body"])["nePks"] == ["31.NE", "32.NE"]
    calls = io.calls
    assert all(call["nePk_source"] == "reconciled"
               for call in (calls[10], calls[12], calls[14]))
    detail = mist_detail(tmp_path)
    assert detail["ne_pk"]["appliances"][0]["nePk_source"] == "reconciled"
    assert detail["registration"][1]["nePk"] == "32.NE"
    assert "nePk_source reconciled" in result.summary


def test_execute_live_device_id_beats_drifted_manifest_mac(
        tmp_path: Path) -> None:
    """[Live 2026-12-10, run f9b6d5ca — the Orono failure] the
    manifest-entered MAC drifted from BOTH boxes' real Mist deviceIds
    (entered 020001d1d7bb vs the box's own 020001d828a1); the gate
    would have waited forever on a MAC Mist never shows.  The box's OWN
    report (mist/status -> registration.context.deviceId) is
    authoritative; the PUT assigns the LIVE deviceId and the drift is
    recorded in the detail."""
    ctx = make_ctx()
    WRONG01, WRONG02 = "5c5c45dd00aa", "5c5c45dd00bb"   # drifted entries
    ctx.manifest["appliance_macs"] = {"ec01": WRONG01, "ec02": WRONG02}
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),  # adopted-gate: neither MAC known yet
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),
        ok({"registrationCode": JWT_EC01}),
        ok(True),
        ok({"registrationCode": JWT_EC02}),
        ok(True),
        ok(mist_status(MAC01)),   # the boxes report their REAL identity
        ok(mist_status(MAC02)),
        ok(INVENTORY_CURRENT),    # inventory keyed by the LIVE deviceIds
        ok(True),                 # the assign PUT
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    # the PUT carried the LIVE deviceIds — never the drifted entries
    put = next(call for call in fake.seen if call["method"] == "PUT")
    assert json.loads(put["body"]) == {
        "op": "assign", "site_id": SITE_ID, "macs": [MAC01, MAC02]}
    detail = mist_detail(tmp_path)
    assert detail["mist_device_ids"][0] == {
        "appliance": "ec01", "nePk": "19.NE",
        "manifest_mac": WRONG01, "live_device_id": MAC01,
        "resolution": ("LIVE deviceId WINS — the manifest-entered MAC "
                       "drifted from the box's real Mist identity"),
    }
    assert detail["inventory"]["assigned_macs"] == [MAC01, MAC02]


def test_execute_phone_home_settle_poll_retries_until_present(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-10, run f9b6d5ca] the EC-V phones home to Mist
    minutes AFTER the registration apply — the gate SETTLE-POLLS within
    its budget instead of failing the run on the race.  First read:
    nothing; second read (interval zeroed): both MACs landed."""
    monkeypatch.setattr(mist_site, "MIST_PHONE_HOME_INTERVAL_S", 0.0)
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),  # adopted-gate: MACs not phoned home yet
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),
        ok({"registrationCode": JWT_EC01}),
        ok(True),
        ok({"registrationCode": JWT_EC02}),
        ok(True),
        ok(mist_status(MAC01)),
        ok(mist_status(MAC02)),
        ok(INVENTORY_PRE_REG),   # poll 1: phone-home still pending
        ok(INVENTORY_CURRENT),   # poll 2: both MACs landed
        ok(True),                # the assign PUT
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    # exactly TWO inventory reads at the gate (the poll retried once)
    gate_reads = [call for call in fake.seen
                  if call["method"] == "GET"
                  and call["url"] == INVENTORY_URL]
    assert len(gate_reads) == 3   # adopted-gate + poll 1 + poll 2
    detail = mist_detail(tmp_path)
    assert detail["inventory"]["assigned_macs"] == [MAC01, MAC02]


def test_execute_missing_hostname_fails_before_any_write(
        tmp_path: Path) -> None:
    """AC5: no approved row matches -> legible failure BEFORE any
    per-artifact dispatch; never match by order or guessed nePk."""
    fake = FakeTransport().add(
        ok([{"nePk": "19.NE",
             "applianceInfo": {"hostname": "Other-EC01"}}]),
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "Spring-Taylor-EC01" in result.summary
    assert "Other-EC01" in result.summary
    assert "hostname" in result.summary
    assert len(fake.seen) == 2  # only the approved read
    assert len(io.calls) == 2
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()


# ----------------------------------------------------- MAC gate refusals
def test_execute_missing_manifest_macs_derives_from_live_device_id(
        tmp_path: Path) -> None:
    """[ALP1 1c37c29b, zero-touch doctrine rule 14] a manifest without
    ``appliance_macs`` is a SPEC GAP, never a run-blocker: the stage
    proceeds and DERIVES each box's MAC from its own mist/status
    registration deviceId after the apply, then matches inventory rows
    exactly as it would with manifest-entered MACs."""
    ctx = make_ctx(with_macs=False)
    fake = FakeTransport().add(*happy_outcomes(ctx))
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []      # every scripted call consumed
    detail = json.loads(
        (tmp_path / "out" / "mist-site-execute.json").read_text())
    mac_detail = detail["mist_device_ids"]
    assert len(mac_detail) == 2
    for entry in mac_detail:
        assert entry["manifest_mac"] is None
        assert entry["live_device_id"] in (MAC01, MAC02)
        assert "zero-touch derivation" in entry["resolution"]


def test_execute_missing_manifest_macs_refuses_without_device_id(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Manifest-less AND the box reports no registration deviceId ->
    loud refusal BEFORE the inventory poll — the builder never guesses
    a MAC (skill rule 8); enabling Mist and re-running is the path.
    (Device-id settle budget zeroed: it expires on its FIRST round.)"""
    monkeypatch.setattr(mist_site, "MIST_DEVICE_ID_BUDGET_S", 0.0)
    monkeypatch.setattr(mist_site, "MIST_DEVICE_ID_INTERVAL_S", 0.0)
    no_reg = {"isMistSupported": True, "stages": [
        {"id": "wanAssuranceEnabled", "status": "success"}]}
    ctx = make_ctx(with_macs=False)
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),          # GET /appliance tree join
        ok(SOFTWARE_VERSIONS),
        ok(SOFTWARE_VERSIONS),
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),         # adopted-gate read
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),                      # broadcastCli
        ok({"registrationCode": JWT_EC01}),
        ok(True),                      # apply ec01
        ok({"registrationCode": JWT_EC02}),
        ok(True),                      # apply ec02
        ok(no_reg), ok(no_reg),       # mist/status: no deviceId
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "no MAC" in result.summary
    assert "never guesses" in result.summary


def test_execute_device_id_settles_until_the_box_phones_home(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-12, cold ALP1] `hpe-integration mist enable` + the
    registration apply only START onboarding: a factory EC-V answers
    `mist/status` with NO deviceId for a while (the real run failed on
    read #1 after 20 s).  The stage must SETTLE — first answer no-reg,
    second answer the real deviceId is a PASS, not a refusal."""
    monkeypatch.setattr(mist_site, "MIST_DEVICE_ID_INTERVAL_S", 0.0)
    no_reg = {"isMistSupported": True, "stages": [
        {"id": "wanAssuranceEnabled", "status": "success"}]}
    ctx = make_ctx(with_macs=False)
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),          # GET /appliance tree join
        ok(SOFTWARE_VERSIONS),        # ECOS gate ec01
        ok(SOFTWARE_VERSIONS),        # ECOS gate ec02
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),         # adopted-gate read
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),                      # broadcastCli
        ok({"registrationCode": JWT_EC01}),
        ok(True),                      # apply ec01
        ok({"registrationCode": JWT_EC02}),
        ok(True),                      # apply ec02
        ok(no_reg),                    # round 1: ec01 not home yet
        ok(mist_status(MAC02)),        # round 1: ec02 home
        ok(mist_status(MAC01)),        # round 2: ec01 home
        ok(INVENTORY_CURRENT),         # inventory gate
        ok(True),                      # assign PUT
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    assert "no MAC" not in result.summary
    detail = mist_detail(tmp_path)
    by_app = {e["appliance"]: e for e in detail["mist_device_ids"]}
    assert by_app["ec01"]["live_device_id"] == MAC01
    assert by_app["ec01"]["read_attempt"] == 2      # settled on round two
    assert fake.outcomes == []                      # every call consumed


def test_execute_redundant_apply_500_is_a_skip(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-09, run 5d3f5bbc] the orch 500s 'already
    registered' on a redundant apply — that response proves the
    registration landed; the stage records the skip and lets the
    inventory gate wait for the phone-home (budget zeroed here: the
    settle-poll expires on its FIRST read instead of sleeping)."""
    monkeypatch.setattr(mist_site, "MIST_PHONE_HOME_BUDGET_S", 0.0)
    monkeypatch.setattr(mist_site, "MIST_PHONE_HOME_INTERVAL_S", 0.0)
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),   # adopted-gate: MACs not phoned home
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),             # broadcastCli
        ok({"registrationCode": JWT_EC01}),
        http_error(500, b"Device is already registered. Call DELETE "
                        b"/mist/release before re-registering."),
        ok({"registrationCode": JWT_EC02}),
        http_error(500, b"Device is already registered. Call DELETE "
                        b"/mist/release before re-registering."),
        ok(mist_status(MAC01)),   # live deviceId ec01 (new)
        ok(mist_status(MAC02)),   # live deviceId ec02 (new)
        ok([]),               # inventory gate — MACs still pending
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False       # the inventory gate waits, honestly
    assert "not in GET /orgs/{org}/inventory after" in result.summary
    detail_probe = (tmp_path / "out" / "mist-site-execute.json")
    assert not detail_probe.exists()   # failed before the detail write
    # both applies were consumed as SKIPS (no crash, no scrub needed)
    assert fake.outcomes == []
    # the 500 text rode the ledger (no code value inside to scrub)
    assert all("already registered" in str(call.get("error") or "")
               for call in io.calls if call.get("error"))


def test_execute_mac_not_in_inventory_fails_no_put(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A MAC Mist does not know yet -> the settle-poll expires (budget
    zeroed) and the run fails legibly (re-run later); never PUT a MAC
    that is not in inventory."""
    monkeypatch.setattr(mist_site, "MIST_PHONE_HOME_BUDGET_S", 0.0)
    monkeypatch.setattr(mist_site, "MIST_PHONE_HOME_INTERVAL_S", 0.0)
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),  # adopted-gate read (new)
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),
        ok({"registrationCode": JWT_EC01}),
        ok(True),
        ok({"registrationCode": JWT_EC02}),
        ok(True),
        ok(mist_status(MAC01)),  # live deviceId ec01 (new)
        ok(mist_status(MAC02)),  # live deviceId ec02 (new)
        ok([{"mac": MAC01, "site_id": None, "model": "ECV"}]),  # no ec02
        ok(True),   # the PUT — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "not in GET /orgs/{org}/inventory after" in result.summary
    assert MAC02 in result.summary
    assert len(fake.seen) == 18
    assert fake.outcomes == [ok(True)]


def test_execute_mac_assigned_elsewhere_refuses_to_steal(
        tmp_path: Path) -> None:
    """A MAC already assigned to a DIFFERENT site is never stolen
    blindly — the operator must unassign or confirm."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),  # adopted-gate read (new)
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),
        ok({"registrationCode": JWT_EC01}),
        ok(True),
        ok({"registrationCode": JWT_EC02}),
        ok(True),
        ok(mist_status(MAC01)),  # live deviceId ec01 (new)
        ok(mist_status(MAC02)),  # live deviceId ec02 (new)
        ok([{"mac": MAC01, "site_id": "site-yoder", "model": "ECV"},
            {"mac": MAC02, "site_id": None, "model": "ECV"}]),
        ok(True),   # the PUT — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert "refusing to steal" in result.summary
    assert "site-yoder" in result.summary
    assert len(fake.seen) == 18


# ------------------------------------------------- shape refusals (gates)
def test_execute_unrecognized_sites_shape_never_creates(
        tmp_path: Path) -> None:
    """An unreadable sites gate is NOT 'no sites exist' — creating from
    it would duplicate a site.  Refuse loudly."""
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok({"weird": 1}),   # sites GET — unknown envelope
        ok(True),           # the POST — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(make_ctx(), io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "refusing to create blind" in result.summary
    assert len(fake.seen) == 5
    assert fake.outcomes == [ok(True)]


def test_execute_unrecognized_inventory_shape_never_puts(
        tmp_path: Path) -> None:
    """An unreadable inventory gate never PUT-assigns against it."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),  # adopted-gate read (new)
        ok({"isMistSupported": True, "stages": []}),  # ec01 not enabled
        ok({"isMistSupported": True, "stages": []}),  # ec02 not enabled
        ok(True),
        ok({"registrationCode": JWT_EC01}),
        ok(True),
        ok({"registrationCode": JWT_EC02}),
        ok(True),
        ok(mist_status(MAC01)),  # live deviceId ec01 (new)
        ok(mist_status(MAC02)),  # live deviceId ec02 (new)
        ok({"unexpected": "shape"}),   # inventory GET
        ok(True),                      # the PUT — never reached
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert "refusing to PUT blind" in result.summary
    assert len(fake.seen) == 18
    assert fake.outcomes == [ok(True)]


# ------------------------------------------------------------- failures
def test_execute_failure_at_call_n_skips_rest_of_stage(
        tmp_path: Path) -> None:
    """AC6 (stage level): broadcastCli 500 -> ok False, prior calls
    landed, registration/inventory never dispatched, artifacts on
    disk, no execute artifact."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
        ok(INVENTORY_PRE_REG),
        ok({"isMistSupported": True, "stages": []}),
        ok({"isMistSupported": True, "stages": []}),
        http_error(500, b"orch exploded"),
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ServerError:")
    assert "HTTP 500" in result.summary
    assert "orch exploded" in result.summary
    assert len(fake.seen) == 11
    calls = io.calls
    assert [call["ok"] for call in calls] == [True] * 10 + [False]
    assert calls[10]["stage"] == "mist_site"
    assert calls[10]["nePk_source"] == "allocated"
    # dry-run-style artifacts stay on disk; the execute one does not
    assert (tmp_path / "out" / "mist-site-create.json").exists()
    assert (tmp_path / "out" / "ecv-mist-enable.json").exists()
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()


# ------------------------------------------------- build-level (run_build)
def _orch_chain_outcomes(ctx: BuildContext) -> list[Any]:
    """The proven orch_group (8) + orch_deploy (15) + orch_extras (19)
    happy sequences — the scripted world every chunk-7 build-level test
    walks through before mist_site dispatches (same fixtures as the
    chunk-6 suite)."""
    overlay_current = {"1": ["10.NE"], "2": [], "3": [], "4": [], "5": []}
    ids_current = {"nePks": ["3.NE"], "ids": [], "disabled": ["3.NE"],
                   "ips_lookaside": [], "ips_inline": []}
    sse_current = {"enabled": [{"nePk": "5.NE", "priority": 1,
                                "lastUpdateTime": 1700000000000}]}
    appexpress_current = [{"nePk": "7.NE", "appExpressGroupName": "common"}]
    license_current = [{"nePk": "17.NE", "licenses": {"fx": {
        "tier": {"display": "Unlimited", "bandwidth": 1000000000}}}}]
    groups_current = [{"name": "Baseline Group"}]

    def staged_row(ne_pk: str, appliance: Appliance) -> dict[str, Any]:
        request = orch_extras.build_license_desired_fx(ctx, appliance)["fx"]
        return {"nePk": ne_pk,
                "licenseRequest": {"fx": request}}

    return [
        # ---- orch_group (chunk 3): 8 calls ----
        ok([{"id": "0.Network", "name": "Root", "parentId": ""},
            {"id": "6.Network", "name": "Network", "parentId": "0.Network"},
            {"id": "13.Network", "name": "Orlando",
             "parentId": "6.Network"}]),
        ok({"id": "16.Network"}),
        ok([{"id": 91, "tag": "SPR1-EC01", "model": "ECV"},
            {"id": 92, "tag": "SPR1-EC02", "model": "ECV"}]),
        ok({"nePk": "19.NE"}),
        ok({"nePk": "20.NE"}),
        ok([]),
        ok({"result": True}),
        ok({"19.NE": {"regionId": 1, "regionName": "NorthAmerica"},
            "20.NE": {"regionId": 1, "regionName": "NorthAmerica"}}),
        # ---- orch_deploy (chunk 4): 16 calls ----
        ok(approved_rows()),
        ok([]),                                   # GET /appliance join
        ok({"err": None}), ok({"result": True}),
        ok({"actionGroupId": "ag-1"}), ok([]), ok({"result": True}),
        ok({"err": None}), ok({"result": True}),
        ok({"actionGroupId": "ag-2"}), ok([]), ok({"result": True}),
        ok({"ifInfo": [
            {"ifname": "mgmt0", "mac": "02:00:00:00:00:01"},
            {"ifname": "lan0", "mac": "02:00:00:00:00:02"},
            {"ifname": "wan0", "mac": "02:00:00:00:00:03"},
            {"ifname": "wan1", "mac": "02:00:00:00:00:04"},
        ], "availMACs": []}),   # MAC read ec01 (assigned -> skip)
        ok({"ifInfo": [
            {"ifname": "mgmt0", "mac": "02:00:00:00:00:01"},
            {"ifname": "lan0", "mac": "02:00:00:00:00:02"},
            {"ifname": "wan0", "mac": "02:00:00:00:00:03"},
            {"ifname": "wan1", "mac": "02:00:00:00:00:04"},
        ], "availMACs": []}),   # MAC read ec02 (assigned -> skip)
        ok({}),                   # cluster gate
        ok({"0": {"appliances": [{"nePk": "19.NE"}, {"nePk": "20.NE"}]}}),
        ok(True),
        ok({"result": True}),
        ok({"SPR1": {"clusterName": "SPR1", "inSync": True,
                     "members": ["19.NE", "20.NE"]}}),
        
        ok([]),                   # activation gate read (no pending)
        # ---- orch_extras (chunk 6): 18 calls ----
        ok(approved_rows()),
        ok(approved_rows()),   # GET /appliance tree join (nePk hostName)
        ok(overlay_current), ok(True),
        ok(ids_current), ok(True),
        ok(sse_current), ok(True),
        ok(appexpress_current), ok(True),
        ok(license_current), ok(True),   # single license POST ec01
        ok([staged_row("19.NE", "ec01")]),
        ok(license_current), ok(True),   # single license POST ec02
        ok([staged_row("20.NE", "ec02")]),
        ok(groups_current), ok(True),
    ]


def _section_blob(ctx: BuildContext, appliance: str = "ec01") -> str:
    """BASE64 preconfig YAML rendered by preconfig_ztp — never hand-written."""
    import base64 as _b64

    from pipeline.stages import preconfig_ztp
    return _b64.b64encode(
        preconfig_ztp.render_preconfig(ctx, appliance).encode()).decode()


def _verify_read_only_outcomes(ctx: BuildContext) -> list[Any]:
    """Chunk-11 verify: the post-build read-only world (every check
    passes; the mist_stage outcomes above are the state verify re-reads
    — site assigned MACs, staged license rows, merged ids/overlays)."""
    payloads = {app: orch_deploy.build_deployment(ctx, app)
                for app in ctx.appliances}
    return [
        ok(approved_rows()),                                # approved
        ok(approved_rows()),   # GET /appliance tree join (verify join)
        ok([{"id": "0.Network", "name": "Root", "parentId": ""},
            {"id": "6.Network", "name": "Network",
             "parentId": "0.Network"},
            {"id": "16.Network", "name": "Spring",
             "parentId": "6.Network"}]),                    # group tree
        ok({pk: {"regionId": 1, "regionName": "NorthAmerica"}
            for pk in ctx.ne_pks}),                         # regions
        ok({"SPR1": {"clusterName": "SPR1", "inSync": True,
                     "members": list(ctx.ne_pks)}}),        # cluster
        # [Greg 2026-12-11] NO vrrp readback outcomes: verify dropped
        # the VRRP check with the preconfig-only lane
        ok({oid: list(ctx.ne_pks) + ["10.NE"]
            for oid in orch_extras.OVERLAY_IDS}),           # overlays
        ok({"nePks": ["3.NE"] + ctx.ne_pks, "ids": [],
            "disabled": ["3.NE"], "ips_lookaside": list(ctx.ne_pks),
            "ips_inline": []}),                             # ids state
        ok([{"nePk": ctx.ne_pk(app),
             "licenseRequest": {"fx": orch_extras.build_license_desired_fx(
                 ctx, app)["fx"]}}
            for app in ctx.appliances]),                    # license
        ok({"enabled": [                                   # hpe sse
            {"nePk": pk, "priority": 1, "lastUpdateTime": 1700000000000}
            for pk in ctx.ne_pks]}),
        ok([YODER_ROW, site_row(ctx)]),                     # sites
        ok([{"mac": MAC01, "site_id": SITE_ID, "model": "ECV"},
            {"mac": MAC02, "site_id": SITE_ID, "model": "ECV"},
            {"name": ctx.vex_hostname, "site_id": SITE_ID,
             "mac": "02:00:04:aa:bb:cc"}]),                 # inventory

        # ---- verify's 2026-12-13 section readbacks (preconfig sections,
        # AppExpress association, switch template trunk) ----------------
        ok([{ "id": 60, "tag": f"{ctx.code}-EC01",
         "configData": _section_blob(ctx, "ec01")},
        { "id": 61, "tag": f"{ctx.code}-EC02",
         "configData": _section_blob(ctx, "ec02")}]),        # preconfig
        ok([{"nePk": pk, "appExpressGroupName": group}
            for pk in ctx.ne_pks
            for group in ("common", "criticalapps",
                          "videoconferencing", "email")]),   # appExpress
        ok([{"id": "tmpl-1", "name": f"{ctx.code}-vEX-Baseline",
             "port_usages": {"trunk": {
                 "mode": "trunk",
                 "networks": ["LAB-CORE", ctx.code],
                 "stp_edge": False}}}]),                     # switch trunk
    ]


def test_execute_full_build_happy_path_report_has_no_jwt(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Build level, happy path END-TO-END through mist_site: the whole
    wizard lane lands 53 calls, the stage summary carries site_id, and
    the SECRET RULE holds at report scope — the literal JWT fixture
    values appear in NO file under out/, report.json included."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    ctx = BuildContext.from_manifest(spring_manifest())
    fake = FakeTransport().add(
        *_orch_chain_outcomes(ctx), *happy_outcomes(ctx),
        # ---- chunk 11: verify's read-only GETs re-read the landed state
        *_verify_read_only_outcomes(ctx))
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

    assert exit_code == 0 and report["ok"] is True
    # 53 landed calls through mist_site + chunk-11's 11 read-only verify
    # GETs against the post-build state
    # +1: orch_deploy GET /appliance join read (2026-12-08)
    # +1: orch_deploy GET /edge-ha/groups gate (2026-12-08)
    # +2: orch_deploy MAC reads (2026-12-08 phase 9.1)
    # +1: orch_extras GET /appliance tree join (2026-12-08)
    # -2: single license POST x2 (2026-12-08) +1: verify tree join
    # +2: mist_site live deviceId reads x2 (2026-12-10)
    # -2: verify's VRRP reads (removed with the VRRP check)
    assert report["landed_calls"] == 79
    assert report["failed_calls"] == 0
    by_name = {stage["name"]: stage for stage in report["stages"]}
    mist = by_name["mist_site"]
    assert mist["ok"] is True
    assert "site_id " + SITE_ID in mist["summary"]
    assert "inventory: assigned 2 mac(s)" in mist["summary"]
    verify_stage = by_name["verify"]
    assert verify_stage["ok"] is True
    assert "15 check(s): 14 pass, 0 fail, 1 skipped" \
        in verify_stage["summary"]
    assert "verify-execute.json" in report["artifacts"]
    assert report["stages_skipped"] == []
    assert len(fake.seen) == 79
                                   # +1: orch_deploy activation gate read

    # AC2, report scope: grep every output JSON for the JWT VALUES
    out_files = list((tmp_path / "out").glob("*.json"))
    assert out_files, "build must have produced output files"
    for path in out_files:
        assert_no_jwt_leak(path.read_text(encoding="utf-8"))
    # and the in-memory report the API would serialize
    assert_no_jwt_leak(json.dumps(report))
    # registration codes are booleans in the detail, never values
    detail = json.loads((tmp_path / "out" / "mist-site-execute.json")
                        .read_text(encoding="utf-8"))
    assert all(entry["code_received"] is True
               for entry in detail["registration"])
    # no provider token VALUE reaches the report either
    report_text = json.dumps(report)
    assert ENV["ORCH_API_KEY"] not in report_text
    assert ENV["MIST_TOKEN"] not in report_text


def test_execute_failure_mid_run_via_run_build(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC6 (build level): the broadcastCli POST fails -> stage ok False
    in report.json, prior calls in ``report["landed_calls"]``, later
    stages skipped, no secret VALUE in the report."""
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    ctx = BuildContext.from_manifest(spring_manifest())
    fake = FakeTransport().add(
        *_orch_chain_outcomes(ctx),
        # ---- mist_site: approved + sites gate + create + readback ----
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec01 (new)
        ok(SOFTWARE_VERSIONS),          # ECOS gate ec02 (new)
        ok(SITES_CURRENT),
        ok({"id": SITE_ID, "name": ctx.name}),
        ok([YODER_ROW, site_row(ctx)]),
            ok(INVENTORY_PRE_REG),
            ok({"isMistSupported": True, "stages": []}),
            ok({"isMistSupported": True, "stages": []}),
        http_error(500, b"orch exploded"),   # broadcastCli fails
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
    mist = by_name["mist_site"]
    assert mist["ok"] is False
    assert mist["summary"].startswith("ServerError:")
    assert "HTTP 500" in mist["summary"]
    # 8 + 15 + 19 orch-chain calls + approved + sites gate + create +
    # readback landed; broadcastCli failed
    # +1: orch_deploy GET /appliance join read (2026-12-08)
    # +1: orch_deploy GET /edge-ha/groups gate (2026-12-08)
    # +2: orch_deploy MAC reads (2026-12-08 phase 9.1)
    # +1: orch_extras GET /appliance tree join (2026-12-08)
    assert report["landed_calls"] == 56
    assert report["failed_calls"] == 1
    calls = report["calls"]
    assert [call["seq"] for call in calls] == list(range(1, 58))
    assert calls[56]["stage"] == "mist_site"
    assert calls[56]["ok"] is False
    assert calls[56]["nePk_source"] == "allocated"
    # execute implies stop-on-failure: the rest of the lane is skipped
    assert report["stages_skipped"] == STAGES_AFTER_MIST_SITE
    assert len(fake.seen) == 57
    # no secret VALUE ever reaches the report
    report_text = json.dumps(report)
    assert ENV["ORCH_API_KEY"] not in report_text
    assert ENV["MIST_TOKEN"] not in report_text
    assert_no_jwt_leak(report_text)   # no code was ever fetched


# -------------------------------------------------------- dry-run parity
def test_dry_run_output_unchanged(tmp_path: Path) -> None:
    """AC7: dry-run keeps the exact historical artifacts and summary —
    no calls, no mist-site-execute.json, execute wiring invisible."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = mist_site.run(make_ctx(), io)

    assert result.ok, result.summary
    assert result.artifacts == [
        "mist-site-create.json", "ecv-mist-enable.json",
        "ecv-registration-fetch.json", "ecv-registration-apply.json",
        "inventory-assign.json", "vex-outbound-fetch.json",
        "vex-console-apply.json", "vex-inventory-assign.json",
        "vex-device-rename.json", "vex-blob-lines.json",
    ]
    # the exact pre-execute summary string
    assert result.summary == (
        "site create + 2 ECV registration(s) + vEX adoption "
        "(3 purge deletes, fresh blob)"
    )
    assert io.calls == []
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()


def test_dry_run_stage_makes_no_call_attempts(tmp_path: Path) -> None:
    """The dry-run stage never reaches io.call (which would raise
    NetworkDisabled) — execute wiring is invisible on this path."""
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    mist_site.run(make_ctx(), io)
    assert io.calls == []
    assert not (tmp_path / "out" / "mist-site-execute.json").exists()


def test_mist_onboarding_false_skips_execute(tmp_path: Path) -> None:
    """The stage gate short-circuits identically in execute mode."""
    manifest = spring_manifest()
    manifest["mist_onboarding"] = False
    ctx = BuildContext.from_manifest(manifest)
    ctx.mist_org_id = MIST_ORG
    io = make_io(tmp_path, FakeTransport())
    result = mist_site.run(ctx, io)

    assert result.ok is True
    assert result.summary == "mist_onboarding=false — stage skipped"
    assert result.artifacts == []
    assert io.calls == []


# ------------------------------------------------------------ helpers
def test_mac12_shapes() -> None:
    """Any MAC spelling compacts to bare lowercase 12-hex; anything
    else is None (never a guessed normalization)."""
    assert mist_site._mac12("5C:5C:45:DD:00:01") == MAC01
    assert mist_site._mac12("5c5c45dd0002") == MAC02
    assert mist_site._mac12("  5C5C-45DD-0001 ") == MAC01
    assert mist_site._mac12("not-a-mac") is None
    assert mist_site._mac12(None) is None
    assert mist_site._mac12("") is None
    assert mist_site._mac12("5C5C45DD000") is None   # 11 hex — refused


def test_site_readback_mismatches_semantics() -> None:
    """Empty==empty tolerated; every requested field compared; the
    returned NAMES name the field (never the value)."""
    body = {"name": "Spring-Taylor", "address": "1701 E Mossy Oaks Rd",
            "country_code": "US", "timezone": "America/Chicago",
            "notes": "Site code: SPR1\nLab LAN: x", "latlng":
                {"lat": 30.0927438, "lng": -95.4546079}}
    good = dict(body)
    assert mist_site._site_readback_mismatches(good, body) == []
    # requested EMPTY tolerates a missing/empty readback
    sparse = {"name": "Spring-Taylor"}
    empty_body = dict(body, address="", country_code="", timezone="",
                     notes="", latlng={})
    assert mist_site._site_readback_mismatches(sparse, empty_body) == []
    # a single drifted field names exactly that field
    assert mist_site._site_readback_mismatches(
        dict(body, timezone="Europe/Paris"), body) == ["timezone"]
    assert mist_site._site_readback_mismatches(
        dict(body, latlng={"lat": 1.0, "lng": -95.4546079}),
        body) == ["latlng.lat"]
    # a row that LACKS a requested non-empty field is a mismatch
    assert mist_site._site_readback_mismatches({}, body) == [
        "name", "address", "country_code", "timezone", "notes",
        "latlng.lat", "latlng.lng",
    ]


def test_registration_code_shapes() -> None:
    """[U] response spellings tolerate; the value never leaves the
    return and NO error path echoes the payload itself."""
    pick = mist_site._registration_code
    assert pick({"registrationCode": " jwt-value "}) == "jwt-value"
    assert pick({"registration_code": "x"}) == "x"
    assert pick({"code": "y"}) == "y"
    assert pick({"registrationCode": ""}) is None
    assert pick({"registrationCode": None}) is None
    assert pick({"other": "z"}) is None
    assert pick("not-a-dict") is None
    assert pick([{"registrationCode": "z"}]) is None


def test_site_and_inventory_row_shapes() -> None:
    """[U] envelope shapes tolerate where a misread would be dangerous,
    and refuse loudly otherwise."""
    rows = [{"id": "s1"}, {"id": "s2"}]
    assert mist_site._site_rows(rows) == rows
    assert mist_site._site_rows({"sites": rows}) == rows
    assert mist_site._site_rows({"data": rows}) == rows
    assert mist_site._site_rows([]) == []
    with pytest.raises(ValueError, match="refusing to create blind"):
        mist_site._site_rows({"weird": 1})
    with pytest.raises(ValueError, match="refusing to create blind"):
        mist_site._site_rows(None)
    inv = [{"mac": "5C5C45DD0001"}]
    assert mist_site._inventory_rows(inv) == inv
    assert mist_site._inventory_rows({"inventory": inv}) == inv
    with pytest.raises(ValueError, match="refusing to PUT blind"):
        mist_site._inventory_rows({"unexpected": "shape"})
    with pytest.raises(ValueError, match="refusing to PUT blind"):
        mist_site._inventory_rows({})

# ---------------------------------------------------------- ECOS gate
def test_ecos_gate_unpinned_old_build_fails_fast_naming_action(
        tmp_path: Path) -> None:
    """No pin + a 9.6.x lab build -> the named operator action, never
    the orch's raw 404 NotFound."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS_OLD),  # ECOS gate ec01 — still 9.6.4.1
        ok(SOFTWARE_VERSIONS_OLD),  # ECOS gate ec02
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "runs ECOS 9.6.4.1_107377 which has no Mist app" in result.summary
    assert "pin ecos_version" in result.summary
    assert "opt-in appliance_upgrade stage" in result.summary
    # the refusal fires on ec01's read — ec02's scripted gate reply is
    # left unconsumed
    assert len(fake.seen) == 3
    assert len(fake.outcomes) == 1


def test_ecos_gate_pinned_below_pin_settle_expires_naming_recovery(
        tmp_path: Path, monkeypatch) -> None:
    """Pinned + still below the pin -> settle-polls the budget, then
    names the opt-in recovery stage (never the raw 404)."""
    monkeypatch.setattr(mist_site, "ECOS_SETTLE_BUDGET_S", 0.0)
    monkeypatch.setattr(mist_site, "ECOS_SETTLE_INTERVAL_S", 0.0)
    ctx = make_ctx()
    ctx.manifest["ecos_version"] = "9.7.2.1_110353"
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS_OLD),  # ECOS gate ec01 — below pin
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok is False
    assert result.summary.startswith("ValueError:")
    assert "still runs ECOS 9.6.4.1_107377" in result.summary
    assert ("the pinned upgrade (ecos_version 9.7.2.1_110353) "
            "did not land") in result.summary
    assert "opt-in appliance_upgrade stage" in result.summary
    # a 0s budget expires after the FIRST below-pin read
    assert len(fake.seen) == 3


def test_ecos_gate_pinned_settles_through_upgrade_then_proceeds(
        tmp_path: Path, monkeypatch) -> None:
    """Pinned + below -> the upgrade lands mid-settle -> the stage
    proceeds through the whole happy chain (the zero-touch run shape)."""
    monkeypatch.setattr(mist_site, "ECOS_SETTLE_BUDGET_S", 60.0)
    monkeypatch.setattr(mist_site, "ECOS_SETTLE_INTERVAL_S", 0.0)
    ctx = make_ctx()
    ctx.manifest["ecos_version"] = "9.7.2.1_110353"
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok(SOFTWARE_VERSIONS_OLD),  # gate ec01 poll 1 — upgrade in flight
        ok(SOFTWARE_VERSIONS),      # gate ec01 poll 2 — landed
        ok(SOFTWARE_VERSIONS),      # gate ec02 — already landed
        *happy_outcomes(ctx)[4:],   # sites gate onward
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    detail = mist_detail(tmp_path)
    assert detail["ecos_gate"]["pin"] == "9.7.2.1_110353"
    checked = {(row["appliance"], row["active"])
                for row in detail["ecos_gate"]["checked"]}
    assert checked == {("ec01", "9.7.2.1_110353"),
                       ("ec02", "9.7.2.1_110353")}


def test_ecos_gate_unreadable_versions_falls_through(
        tmp_path: Path) -> None:
    """An unreadable softwareVersions reply never gates the stage —
    the downstream mist calls surface their own errors."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(approved_rows()),  # GET /appliance tree join (new)
        ok({"unexpected": "shape"}),  # gate ec01 — unreadable
        ok(None),                     # gate ec02 — unreadable
        *happy_outcomes(ctx)[4:],     # sites gate onward
    )
    io = make_io(tmp_path, fake)
    result = mist_site.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []


def test_mist_status_read_survives_a_transport_timeout() -> None:
    """FRM1 2026-12-13: one proxy timeout killed the whole stage.

    Right after a bank switch the orchestrator's proxied read to a
    rebooting appliance times out.  The deviceId poll has a budget; a
    transport error must consume that budget, not end the build.
    """
    from pipeline.http import TransportError
    from pipeline.stages import mist_site

    class _TimingOutIO:
        def call(self, *args, **kwargs):
            raise TransportError("GET", "https://orch/x", "timed out")

    assert mist_site._read_mist_status(_TimingOutIO(), "60.NE") is None


def test_mist_status_read_passes_the_payload_through() -> None:
    from pipeline.stages import mist_site

    class _OkIO:
        def call(self, *args, **kwargs):
            return {"registration": {"deviceId": "abc-123"}}

    assert mist_site._read_mist_status(_OkIO(), "60.NE") == {
        "registration": {"deviceId": "abc-123"} }


def test_a_real_orch_error_still_propagates() -> None:
    from pipeline.http import HttpCallError
    from pipeline.stages import mist_site

    class _ErrIO:
        def call(self, *args, **kwargs):
            raise HttpCallError("GET", "https://orch/x", "401 unauthorized")

    import pytest
    with pytest.raises(HttpCallError):
        mist_site._read_mist_status(_ErrIO(), "60.NE")
