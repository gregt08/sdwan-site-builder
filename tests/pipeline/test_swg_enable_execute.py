"""swg_enable execute — the HPE SSE association that builds SWG tunnels.

[Greg directive 2026-12-09] "when I check HPESSE enable in the interface,
it should automatically build those SWG tunnels".  This file pins the
stage's own contracts (verify's ``orch-swg`` read is covered separately
in test_verify_execute.py):

1. flag off (hpe_sse absent/false) -> stage skips with ZERO calls and no
   artifact — the checkbox is the whole gate;
2. dry run -> the plan artifact, zero calls;
3. connectivity preflight (subscription is org-global baseline) -> a
   not-connected orch refuses legibly BEFORE any write;
4. nePk reconciliation BEFORE the association write — an approved list
   without this site's rows refuses; the nePk is never guessed;
5. read-merge-write SAFETY: every other site's row rides back VERBATIM
   (row body and lastUpdateTime untouched) and only the site's missing
   nePks are appended (priority 1, fresh lastUpdateTime);
6. fast path: both site nePks already associated -> NO POST at all;
7. the locations readback tolerates the orch's async tunnel build — an
   empty array is "orchestration pending", never a failure, and a
   deployed readback is reported with its gtwan rows.

No network, no secrets: the transport is faked at pipeline.http and
every fake value is an obvious placeholder.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from pipeline.ctx import Appliance, BuildContext
from pipeline.http import CallLedger, ExecuteHttp, Provider
from pipeline.stages import StageIO
from pipeline.stages import swg_enable

ENV: dict[str, str] = {
    "ORCH_HOST": "https://orch.example/",
    "ORCH_API_KEY": "fake-orch-key-swg",
}

ORCH_BASE = "https://orch.example/gms/rest"
APPROVED_URL = ORCH_BASE + "/appliance/approved"
TREE_URL = ORCH_BASE + "/appliance"
CONNECTIVITY_URL = ORCH_BASE + "/thirdPartyServices/axis/connectivity"
ASSOCIATION_URL = ORCH_BASE + "/thirdPartyServices/axis/applianceAssociation"
INTERFACES_URL = ORCH_BASE + "/thirdPartyServices/axis/interfaces"
LOCATIONS_URL = ORCH_BASE + "/thirdPartyServices/axis/locations"
#: [2026-12-11, license fold] the PROVEN per-appliance license-change
#: route (orch_extras build_license_grant) — NOT the disproven
#: account-level /license/portal/appliance/ec/account/license two-step.
LICENSE_URL = ORCH_BASE + "/license/portal/ec"
LICENSE_READ_URL = ORCH_BASE + "/license/portal/appliance"
#: [2026-12-12, overlay ensure] the Business-Intent-Overlay association
#: endpoint (orch_extras' route) — the stage re-reads it after nePk
#: reconciliation and POSTs only the missing (nePk, overlayId) pairs.
OVERLAY_URL = ORCH_BASE + "/gms/overlays/association"

#: The seven org-wide rows already enabled for OTHER sites (Towson /
#: Yoder / Sunnyvale / Spring) — verbatim from the live lab read.
OTHER_SITE_ROWS: list[dict[str, Any]] = [
    {"nePk": "14.NE", "priority": 1, "lastUpdateTime": 1796329090109},
    {"nePk": "15.NE", "priority": 1, "lastUpdateTime": 1796329090109},
    {"nePk": "16.NE", "priority": 1, "lastUpdateTime": 1796329090109},
    {"nePk": "17.NE", "priority": 1, "lastUpdateTime": 1796433000000},
    {"nePk": "18.NE", "priority": 1, "lastUpdateTime": 1796433000000},
    {"nePk": "19.NE", "priority": 1, "lastUpdateTime": 1796496600000},
    {"nePk": "20.NE", "priority": 1, "lastUpdateTime": 1796496600000},
]
NEW_NOW_MS = 1796789678132


def orono_manifest(**overrides: Any) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "generated_utc": "2026-12-09T00:00:00Z",
        "site": {
            "name": "Orono-Taylor", "code": "ORO1",
            "address": "168 College Ave", "city": "Orono",
            "state": "Maine", "zip": "04469",
            "country_code": "US", "timezone": "America/New_York",
            "lat": 44.9015188, "lng": -68.6617222,
            "geocode_needed": False, "notes": "",
        },
        "lan": {"cidr": "192.168.25.0/24", "vlan": 25,
                "gateway": "192.168.25.1",
                "ec01_ip": "192.168.25.2", "ec02_ip": "192.168.25.3"},
        "edge_ha": True,
        "deployment_type": "edge_ha",
        "region": "NorthAmerica",
        "ids_mode": "ips_lookaside",
        "mist_onboarding": True,
        "hpe_sse": True,
    }
    manifest.update(overrides)
    return manifest


def make_ctx(**manifest_overrides: Any) -> BuildContext:
    return BuildContext.from_manifest(orono_manifest(**manifest_overrides))


#: The RECONCILED live nePks the approved rows carry (the build-time
#: 19/20.NE guesses from_manifest allocates must NOT collide with the
#: scripted other-site rows — reconciliation is the whole point).
SITE_NEPKS = {"ec01": "21.NE", "ec02": "22.NE"}


def approved_rows(ctx: BuildContext) -> list[dict[str, Any]]:
    return [
        {"nePk": SITE_NEPKS[app], "uuid": "uuid-" + app,
         "applianceInfo": {"hostname": ctx.hostnames[app],
                           "tags": [ctx.expected_tags[app]]}}
        for app in ctx.appliances
    ]


class FakeTransport:
    """Records (method, url, body); replays scripted outcomes in order."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self.outcomes: list[Any] = []

    def add(self, *outcomes: Any) -> "FakeTransport":
        self.outcomes.extend(outcomes)
        return self

    def __call__(self, request: Any, timeout: float) -> Any:
        self.seen.append({
            "method": request.get_method(),
            "url": request.full_url,
            "body": request.data,
        })
        # Legacy cold-world scripts supplied one locations response for
        # the old POST-only observation.  The GET-first implementation
        # consumes that as the gate; synthesize the identical empty POST
        # response so the remaining scripted license reads stay aligned.
        if (request.get_method() == "POST"
                and request.full_url == LOCATIONS_URL
                and self.seen[-2]["method"] == "GET"
                and self.seen[-2]["url"] == LOCATIONS_URL):
            return 200, b"[]"
        if not self.outcomes:
            return 200, b"{}"
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        _tag, status, body = outcome
        return status, body


def ok(payload: Any) -> tuple[str, int, bytes]:
    return ("return", 200, json.dumps(payload).encode("utf-8"))


def make_io(tmp_path: Path, fake: FakeTransport,
            dry_run: bool = False) -> StageIO:
    ledger = CallLedger()
    providers = {
        "orch": Provider(name="orch", base=ORCH_BASE,
                         headers={"X-Auth-Token": ENV["ORCH_API_KEY"]}),
    }
    return StageIO(dry_run=dry_run, out_dir=tmp_path / "out",
                   http=ExecuteHttp(providers, ledger, transport=fake))


def connectivity_ok() -> tuple[str, int, bytes]:
    return ok({"connectivity": 1})


def association_rows(*rows: dict[str, Any]) -> tuple[str, int, bytes]:
    return ok({"enabled": list(rows)})


def interfaces_configured() -> tuple[str, int, bytes]:
    return ok([
        {"labelId": "18", "something": "configured"},
        {"labelId": "19", "something": "configured"},
    ])


def locations(rows: Any) -> tuple[str, int, bytes]:
    return ok(rows)


# ------------------------------------------- the overlay-association beat
#: [2026-12-12, overlay ensure] the verified ``GET
#: /gms/overlays/association`` shape (orch_extras calibrated it):
#: ``{"1": [nePk, …], …}`` — two foreign rows ride every overlay, the
#: site's RECONCILED nePks ride every overlay except one named id.
def overlay_map(site_pks: list[str],
                missing_from: str | None = None) -> dict[str, list[str]]:
    return {
        oid: ["14.NE", "15.NE"]
        + ([] if oid == missing_from else list(site_pks))
        for oid in ("1", "2", "3", "4", "5")
    }


def overlay_fast_path_outcomes(site_pks: list[str]) -> tuple[Any, ...]:
    """Complete map on the FIRST read -> zero POSTs, zero re-reads."""
    return (ok(overlay_map(site_pks)),)


def overlay_ensure_outcomes(site_pks: list[str],
                            *, missing_from: str = "5"
                            ) -> tuple[Any, ...]:
    """The gap read -> the POST's **204 / empty body** (never JSON) ->
    the healed readback (verified on the first re-read, so the bounded
    settle never sleeps)."""
    return (
        ok(overlay_map(site_pks, missing_from=missing_from)),   # gap read
        ("return", 204, b""),                                   # POST ack
        ok(overlay_map(site_pks)),                              # readback
    )


@pytest.fixture(autouse=True)
def deterministic_now(monkeypatch: pytest.MonkeyPatch):
    """New-row timestamps are deterministic; no test touches real time."""
    monkeypatch.setattr(time, "time", lambda: NEW_NOW_MS / 1000.0)


@pytest.fixture(autouse=True)
def license_settle_is_instant(monkeypatch: pytest.MonkeyPatch):
    """[2026-12-11, license fold] the folded grant's verify poll sleeps
    LICENSE_SETTLE_INTERVAL_S BETWEEN attempts — a scripted readback that
    never stages would otherwise burn the real 16 x 60 s budget inside a
    unit test.  Zeroed here FIRST (before any test body runs): a wrong
    script still fails loudly, it just never hangs."""
    monkeypatch.setattr(swg_enable, "LICENSE_SETTLE_INTERVAL_S", 0.0)


@pytest.fixture(autouse=True)
def overlay_settle_is_instant(monkeypatch: pytest.MonkeyPatch):
    """[2026-12-12, overlay ensure] the readback-gated overlay POST
    settles with OVERLAY_SETTLE_ATTEMPTS reads over a ~60s budget —
    a scripted readback that never heals would otherwise burn that
    budget inside a unit test.  Zeroed here FIRST (before any test body
    runs): a wrong script still fails loudly, it just never hangs."""
    monkeypatch.setattr(swg_enable, "OVERLAY_SETTLE_INTERVAL_S", 0.0)


# ---------------------------------------------------- the license beat
def staged_license_rows(ctx: BuildContext) -> list[dict[str, Any]]:
    """``GET /license/portal/appliance`` rows that PASS the gate: the
    desired ``licenseRequest.fx`` (manifest tier + the adv_sec feature
    when the manifest asks for it), keyed by applianceId — the live
    spelling orch_extras calibrated (``id`` is a hex PORTAL id)."""
    tier = ctx.manifest.get("base_license_tier") or {}
    feature: dict[str, Any] = {}
    if ctx.manifest.get("advanced_security_license"):
        feature["adv_sec_unlimited"] = {"reqValue": 1, "display": "EC-AS-UL"}
    return [
        {"applianceId": pk,
         "licenseRequest": {"fx": {
             "tier": {"display": str(tier.get("display") or ""),
                      "bandwidth": int(tier.get("bandwidth") or 0)},
             "feature": feature,
         }}}
        for pk in (SITE_NEPKS[app] for app in ctx.appliances)
    ]


def license_outcomes(ctx: BuildContext) -> tuple[Any, ...]:
    """The beat's scripted traffic per appliance, in dispatch order:
    gate GET (nothing staged) -> grant POST ack -> verify GET (staged)."""
    staged = staged_license_rows(ctx)
    out: list[Any] = []
    for _app in ctx.appliances:
        out.append(ok([]))        # gate GET: not staged -> grant
        out.append(ok({}))        # the grant POST ack
        out.append(ok(staged))    # verify GET: staged on attempt 1
    return tuple(out)


def license_already_granted_outcomes(ctx: BuildContext) -> tuple[Any, ...]:
    """The gate says staged for BOTH appliances -> zero POSTs, one GET
    each (the idempotent re-run path)."""
    staged = staged_license_rows(ctx)
    return tuple(ok(staged) for _app in ctx.appliances)


# ============================================================== the gate
def test_flag_off_skips_with_zero_calls(tmp_path: Path) -> None:
    fake = FakeTransport()
    ctx = make_ctx(hpe_sse=False)
    result = swg_enable.run(ctx, make_io(tmp_path, fake))

    assert result.ok is True
    assert "skipped" in (result.summary or "")
    assert fake.seen == []
    assert not (tmp_path / "out" / "swg-enable.json").exists()


def test_flag_absent_behaves_like_off(tmp_path: Path) -> None:
    manifest = orono_manifest()
    manifest.pop("hpe_sse")
    fake = FakeTransport()
    result = swg_enable.run(
        BuildContext.from_manifest(manifest), make_io(tmp_path, fake))
    assert result.ok is True and fake.seen == []


def test_dry_run_writes_the_plan_only(tmp_path: Path) -> None:
    fake = FakeTransport()
    result = swg_enable.run(make_ctx(), make_io(tmp_path, fake, dry_run=True))

    assert result.ok is True
    assert fake.seen == []
    plan = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    assert plan["hpe_sse"] is True
    assert plan["gtwan_location"] == "ORO1_gtwan"


# ========================================================= the preflight
def test_not_connected_refuses_before_any_write(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-10, run 1e346a72] the not-connected state can be
    TRANSIENT churn (the run read 2; the endpoint answered 1 minutes
    later) — budget zeroed here so the settle expires on its FIRST
    read instead of sleeping 180s."""
    monkeypatch.setattr(swg_enable, "SSE_CONNECTIVITY_BUDGET_S", 0.0)
    monkeypatch.setattr(swg_enable, "SSE_CONNECTIVITY_INTERVAL_S", 0.0)
    fake = FakeTransport().add(
        ok({"connectivity": 0}),                     # subscription down
    )
    result = swg_enable.run(make_ctx(), make_io(tmp_path, fake))

    assert result.ok is False
    assert "connectivity" in (result.summary or "")
    assert "not connected" in (result.summary or "")
    # nothing was written — the ONE call is the preflight read
    assert [c["method"] for c in fake.seen] == ["GET"]
    assert fake.seen[0]["url"] == CONNECTIVITY_URL


def test_connectivity_settle_poll_rides_the_transient_2(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-10, run 1e346a72] the run died on a TRANSIENT
    connectivity 2; the preflight now settle-polls within its budget
    (interval zeroed) and proceeds the moment the link reads 1."""
    monkeypatch.setattr(swg_enable, "SSE_CONNECTIVITY_INTERVAL_S", 0.0)
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        ok({"connectivity": 2}),                     # transient churn
        connectivity_ok(),                           # poll 2: link up
        ok(approved_rows(ctx)),                      # approved
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),   # tree join
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*OTHER_SITE_ROWS),          # current: 7 rows
        ok({}),                                      # the POST ack
        interfaces_configured(),
        locations([]),                               # orch builds async
        *license_outcomes(ctx),                      # the folded grant beat
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    preflight_reads = [c for c in fake.seen if c["url"] == CONNECTIVITY_URL]
    assert len(preflight_reads) == 2   # the transient read + the settled one


def test_unreadable_connectivity_refuses(tmp_path: Path) -> None:
    """An UNREADABLE shape never enters the settle loop — fast fail."""
    fake = FakeTransport().add(ok({"unexpected": "shape"}))
    result = swg_enable.run(make_ctx(), make_io(tmp_path, fake))
    assert result.ok is False and "not connected" in (result.summary or "")
    assert [c["method"] for c in fake.seen] == ["GET"]


# ====================================================== the reconciliation
def test_missing_approved_row_refuses_before_the_write(
        tmp_path: Path) -> None:
    """An approved list without this site's rows is a loud refusal —
    the association is never written onto a guessed nePk."""
    ctx = make_ctx()
    foreign = [{"nePk": "19.NE", "uuid": "u19",
                "applianceInfo": {"hostname": "Spring-Taylor-EC01"}}]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(foreign),                                 # approved: no Orono
        ok([]),                                      # tree join: empty
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))

    assert result.ok is False
    assert "not found in GET /appliance/approved" in (result.summary or "")
    urls = [c["url"] for c in fake.seen]
    assert ASSOCIATION_URL not in urls               # the write never ran


# ================================================== the read-merge-write
def test_union_preserves_other_sites_verbatim(tmp_path: Path) -> None:
    """THE safety property: existing rows ride back untouched — same
    bodies, same lastUpdateTime — and only the site's missing nePks
    are appended with priority 1 and a fresh timestamp."""
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),                      # approved
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),   # tree join
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*OTHER_SITE_ROWS),          # current: 7 rows
        ok({}),                                      # the POST ack
        interfaces_configured(),
        locations([]),                               # orch builds async
        *license_outcomes(ctx),                      # the folded grant beat
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok is True, result.summary

    posts = [c for c in fake.seen if c["method"] == "POST"
             and c["url"] == ASSOCIATION_URL]
    assert len(posts) == 1
    body = json.loads(posts[0]["body"] or b"{}")
    posted = body["enabled"]

    # every other site's row, byte-identical
    assert posted[:len(OTHER_SITE_ROWS)] == OTHER_SITE_ROWS
    # then the two site rows, appended, deterministic timestamps
    assert posted[len(OTHER_SITE_ROWS):] == [
        {"nePk": site_pks[0], "priority": 1, "lastUpdateTime": NEW_NOW_MS},
        {"nePk": site_pks[1], "priority": 1, "lastUpdateTime": NEW_NOW_MS},
    ]
    assert len(posted) == len(OTHER_SITE_ROWS) + len(site_pks)

    detail = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    assert detail["association"]["added"] == site_pks
    assert detail["association"]["preserved_other_sites"] is True
    assert detail["locations"]["state"] == "orchestration pending"
    assert "orchestration pending" in (result.summary or "")


def test_already_associated_is_a_fast_path_no_write(tmp_path: Path) -> None:
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    current = OTHER_SITE_ROWS + [
        {"nePk": pk, "priority": 1, "lastUpdateTime": 1796000000000}
        for pk in site_pks
    ]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*current),                   # both present already
        interfaces_configured(),
        locations([]),
        *license_outcomes(ctx),                      # the folded grant beat
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok is True

    methods = [(c["method"], c["url"]) for c in fake.seen]
    assert ("POST", ASSOCIATION_URL) not in methods  # NO write
    assert ("GET", ASSOCIATION_URL) in methods       # the read happened
    assert "already associated (no write)" in (result.summary or "")
    detail = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    assert detail["association"]["posted"] is False


def test_deployed_locations_report_the_gtwan_rows(tmp_path: Path) -> None:
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    rows = [
        {"nepk": site_pks[0], "appliance": "Orono-Taylor-EC01",
         "labelId": "18", "tunnelId": "tunnel-ec01-18",
         "locationName": "ORO1_gtwan", "popIps": "198.55.41.1"},
        {"nepk": site_pks[1], "appliance": "Orono-Taylor-EC02",
         "labelId": "18", "tunnelId": "tunnel-ec02-18",
         "locationName": "ORO1_gtwan", "popIps": "198.55.41.5"},
        {"nepk": site_pks[1], "appliance": "Orono-Taylor-EC02",
         "labelId": "19", "tunnelId": "tunnel-ec02-19",
         "locationName": "ORO1_gtwan", "popIps": "198.55.41.5"},
    ]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*OTHER_SITE_ROWS,
                         *({"nePk": pk, "priority": 1,
                            "lastUpdateTime": 1796000000000}
                           for pk in site_pks)),
        interfaces_configured(),
        locations(rows),                             # the orch caught up
        *license_outcomes(ctx),                      # the folded grant beat
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok is True
    assert "locations: 3 present, 0 posted (3 x ORO1_gtwan)" in (
        result.summary or "")

    # converged location rows are observed by GET and never POSTed
    assert [(c["method"], c["url"]) for c in fake.seen
            if c["url"] == LOCATIONS_URL] == [("GET", LOCATIONS_URL)]
    detail = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    assert detail["locations"]["state"] == "deployed"
    assert detail["locations"]["gtwan_rows"] == 3


def test_unreadable_locations_shape_refuses_legibly(
        tmp_path: Path) -> None:
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*OTHER_SITE_ROWS),
        ok({}),
        interfaces_configured(),
        ok({"not": "a list"}),                        # unreadable readback
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok is False
    assert "unreadable shape" in (result.summary or "")


def test_empty_interfaces_read_is_flagged_not_written(
        tmp_path: Path) -> None:
    """Org-global config is baseline: an empty read is FLAGGED for the
    operator, never configured from this stage."""
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*OTHER_SITE_ROWS),
        ok({}),
        ok([]),                                      # interfaces empty
        locations([]),
        *license_outcomes(ctx),                      # the folded grant beat
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok is True
    assert "interfaces read empty/unset (flagged, not written)" in (
        result.summary or "")
    detail = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    assert detail["interfaces"]["configured"] is False
    assert detail["interfaces"]["read_only"] is True
    assert "flag" in detail["interfaces"]
    # nothing but the (flagged) read ever touches the interfaces path
    ifc_calls = [c for c in fake.seen if c["url"] == INTERFACES_URL]
    assert [c["method"] for c in ifc_calls] == ["GET"]


# ============================================ the folded license grant
def test_license_grant_posts_the_proven_delta_body(tmp_path: Path) -> None:
    """[2026-12-11, license fold] NOT staged -> exactly one POST per
    appliance on orch_extras' live-proven route
    ``POST /license/portal/ec?nePk=``, with the delta body VERBATIM:
    ``tier: {}`` (the preconfig's ``ecLicensing`` owns the tier) and no
    feature when the manifest does not ask for adv-sec — then ONE
    verify readback per appliance (staged on the first attempt, so the
    bounded settle never sleeps)."""
    from pipeline.stages.orch_extras import build_license_grant

    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*OTHER_SITE_ROWS),
        ok({}),
        interfaces_configured(),
        locations([]),
        *license_outcomes(ctx),
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok, result.summary

    grants = [c for c in fake.seen if c["method"] == "POST"
              and c["url"].startswith(LICENSE_URL)]
    assert [c["url"] for c in grants] == [
        f"{LICENSE_URL}?nePk={SITE_NEPKS['ec01']}",
        f"{LICENSE_URL}?nePk={SITE_NEPKS['ec02']}",
    ]
    for call, appliance in zip(grants, ("ec01", "ec02")):
        # the body is orch_extras' builder output, byte-for-byte
        assert json.loads(call["body"]) == \
            build_license_grant(ctx, appliance)["body"]
    body = json.loads(grants[0]["body"])
    assert body["license"]["tier"] == {}     # preconfig's ecLicensing owns it
    assert body["license"]["feature"] == {}  # no adv-sec in this manifest

    detail = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    assert detail["license"]["path"] == "/license/portal/ec"
    assert [entry["action"] for entry in detail["license"]["appliances"]] \
        == ["granted", "granted"]
    assert all(entry["verified"] and entry["verify_attempts"] == 1
               for entry in detail["license"]["appliances"])
    assert "license: 2 granted (verified)" in (result.summary or "")


def test_license_already_granted_is_never_reissued(tmp_path: Path) -> None:
    """The GET-FIRST gate: a staged readback skips the grant entirely —
    ONE read per appliance and ZERO POSTs (orch_extras' rule: the paid
    grant is never re-issued once staged)."""
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*OTHER_SITE_ROWS),
        ok({}),                                      # the POST ack
        interfaces_configured(),
        locations([]),
        *license_already_granted_outcomes(ctx),
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok, result.summary

    assert [c for c in fake.seen if c["method"] == "POST"
            and c["url"].startswith(LICENSE_URL)] == []
    reads = [c for c in fake.seen if c["url"] == LICENSE_READ_URL]
    assert len(reads) == 2          # ONE gate GET per appliance, no writes
    detail = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    assert [entry["action"] for entry in detail["license"]["appliances"]] \
        == ["skipped", "skipped"]
    assert all("never re-issued" in entry["reason"]
               for entry in detail["license"]["appliances"])
    assert "license: 2 already staged (grant never re-issued)" \
        in (result.summary or "")


def test_advanced_security_license_rides_the_adv_sec_feature(
        tmp_path: Path) -> None:
    """[manifest advanced_security_license=true] the grant body carries
    ``adv_sec_unlimited`` with the WHITELISTED display ``EC-AS-UL``
    (orch_extras calibration: any other display 200s and silently does
    nothing), and the staged readback the gate/verify accept carries the
    same feature."""
    from pipeline.stages.orch_extras import build_license_grant

    ctx = make_ctx(advanced_security_license=True)
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_fast_path_outcomes(site_pks),   # overlays 1-5 complete
        association_rows(*OTHER_SITE_ROWS),
        ok({}),
        interfaces_configured(),
        locations([]),
        *license_outcomes(ctx),
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok, result.summary

    grants = [c for c in fake.seen if c["method"] == "POST"
              and c["url"].startswith(LICENSE_URL)]
    assert len(grants) == 2
    for call, appliance in zip(grants, ("ec01", "ec02")):
        body = json.loads(call["body"])
        assert body == build_license_grant(ctx, appliance)["body"]
        assert body["license"]["feature"] == {
            "adv_sec_unlimited": {"reqValue": 1, "display": "EC-AS-UL"},
        }
    staged = staged_license_rows(ctx)
    assert staged[0]["licenseRequest"]["fx"]["feature"]["adv_sec_unlimited"] \
        == {"reqValue": 1, "display": "EC-AS-UL"}
    assert "license: 2 granted (verified)" in (result.summary or "")


# ------------------------------------- overlay-association ensure (2026-12-12)
def test_overlay_gap_posts_only_the_missing_pairs(tmp_path: Path) -> None:
    """A site nePk missing from ONE overlay POSTs exactly those pairs."""
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_ensure_outcomes(site_pks, missing_from="5"),
        association_rows(*OTHER_SITE_ROWS,
                         *({"nePk": pk, "priority": 1,
                            "lastUpdateTime": 1796000000000}
                           for pk in site_pks)),
        interfaces_configured(),
        locations([]),
        *license_outcomes(ctx),
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok, result.summary

    posts = [c for c in fake.seen if c["method"] == "POST"
             and c["url"] == OVERLAY_URL]
    assert len(posts) == 1, "exactly one overlay POST"
    body = json.loads(posts[0]["body"])
    # ONLY the missing pairs, overlay-major order, reconciled nePks
    assert body == [{"nePk": pk, "overlayId": "5"} for pk in site_pks]
    # the 204/empty ack must never be JSON-parsed into the evidence
    detail = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    overlays = detail["overlays"]
    assert overlays["posted"] is True
    assert overlays["posted_pairs"] == len(site_pks)
    assert overlays["verified"] is True
    assert overlays["missing"] == {oid: [] for oid in ("1", "2", "3", "4", "5")}
    assert "readback verified" in (result.summary or "")


def test_overlay_complete_is_a_zero_post_fast_path(tmp_path: Path) -> None:
    """Every overlay already complete -> no overlay POST at all."""
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *overlay_fast_path_outcomes(site_pks),
        association_rows(*OTHER_SITE_ROWS,
                         *({"nePk": pk, "priority": 1,
                            "lastUpdateTime": 1796000000000}
                           for pk in site_pks)),
        interfaces_configured(),
        locations([]),
        *license_outcomes(ctx),
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok, result.summary
    assert not [c for c in fake.seen if c["method"] == "POST"
                and c["url"] == OVERLAY_URL]
    detail = json.loads((tmp_path / "out" / "swg-enable.json").read_text())
    assert detail["overlays"]["posted"] is False
    assert detail["overlays"]["posted_pairs"] == 0
    assert "overlays: already associated (no POST)" in (result.summary or "")


def test_overlay_readback_that_never_heals_fails_legibly(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The settle is bounded: a write the readback never shows fails the
    stage naming the overlays and the missing nePks (never a silent pass)."""
    ctx = make_ctx()
    site_pks = [SITE_NEPKS[app] for app in ctx.appliances]
    never_heals = [ok(overlay_map(site_pks, missing_from="5")),
                   ("return", 204, b"")]
    never_heals += [ok(overlay_map(site_pks, missing_from="5"))
                    for _ in range(swg_enable.OVERLAY_SETTLE_ATTEMPTS)]
    fake = FakeTransport().add(
        connectivity_ok(),
        ok(approved_rows(ctx)),
        ok([{"nePk": pk, "hostName": ctx.hostnames[app]}
            for app, pk in zip(ctx.appliances, site_pks)]),
        *never_heals,
        # the stage dies on the overlay gate: nothing after this is read
        association_rows(*OTHER_SITE_ROWS),
        interfaces_configured(),
        locations([]),
        *license_outcomes(ctx),
    )
    result = swg_enable.run(ctx, make_io(tmp_path, fake))
    assert result.ok is False
    summary = result.summary or ""
    assert "overlay association did not verify" in summary
    assert "overlay 5" in summary and "21.NE" in summary
    assert f"after {swg_enable.OVERLAY_SETTLE_ATTEMPTS} readback(s)" in summary
    assert len([c for c in fake.seen if c["method"] == "POST"
                and c["url"] == OVERLAY_URL]) == 1
