"""The preconfig content-diff replace gate + the split-address render.

[Greg 2026-12-08] "the address in the YAML file is not formatted
correctly" (one line crammed into ``address``, empty city/state/zip)
and "as much as possible should be in that yaml".  The working sites
split the location (Yoder 15.NE: address "34250 CO-94" / city
"Yoder" / state "Colorado" / zipCode "80864"), so:

* the render carries ``address2`` / ``city`` / ``state`` / ``zip`` and
  the contact block from the manifest site block (all optional — a
  manifest without them renders exactly as before);
* the list-gate is no longer a blind skip: a staged row whose decoded
  YAML DIFFERS from the fresh render is REPLACED (validate -> DELETE ->
  create), recorded as action "replaced" — and a row with no decodable
  configData stays a skip (no blind deletes).
"""
from __future__ import annotations

import base64
import json
import pytest
from pathlib import Path
from typing import Any

import pipeline.stages.preconfig_ztp as preconfig_ztp
from pipeline.ctx import BuildContext
from pipeline.stages import StageIO

from test_orch_extras_execute import FakeTransport, make_ctx, make_io, ok
from test_preconfig_execute import (GROUP_TREE, GROUP_URL, LIST_URL,
                                    ORCH_BASE, detail_of)


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def render(ctx: BuildContext, appliance: str = "ec01") -> str:
    return preconfig_ztp.render_preconfig(ctx, appliance)


def pin_site(ctx: BuildContext, **keys: Any) -> BuildContext:
    import dataclasses
    manifest = json.loads(json.dumps(ctx.manifest))
    site = manifest.setdefault("site", {})
    site.update(keys)
    return dataclasses.replace(ctx, manifest=manifest)


# ------------------------------------------------------------ render
def test_render_splits_the_location_from_the_manifest() -> None:
    ctx = pin_site(make_ctx(),
                   address="168 College Ave", address2="Bldg 4",
                   city="Orono", state="Maine", zip="04469",
                   contact={"name": "Greg Taylor",
                            "email": "greg@example.com",
                            "phone": "555-0100"})
    text = render(ctx)

    assert 'address: "168 College Ave"' in text
    assert 'address2: "Bldg 4"' in text
    assert 'city: "Orono"' in text
    assert 'state: "Maine"' in text
    assert 'zipCode: "04469"' in text
    assert 'name: "Greg Taylor"' in text
    assert 'email: "greg@example.com"' in text
    assert 'phoneNumber: "555-0100"' in text
    # the one-line crammed shape is GONE
    assert "Orono, ME 04469" not in text


def test_render_without_optional_keys_is_unchanged(tmp_path: Path) -> None:
    """No city/state/zip/contact in the manifest -> the pre-2026-12-08
    shape (empty strings), so old manifests render byte-identically."""
    ctx = make_ctx()
    text = render(ctx)

    assert 'address: "1701 E Mossy Oaks Rd, Spring, TX 77389"' in text
    assert 'address2: ""' in text
    assert 'city: ""' in text
    assert 'state: ""' in text
    assert 'zipCode: ""' in text


# ------------------------------------------------------ replace gate
def staged_row(ctx: BuildContext, appliance: str, _id: int,
              yaml_text: str | None) -> dict[str, Any]:
    hostname = ctx.hostnames[appliance]
    row: dict[str, Any] = {"id": _id, "name": hostname}
    if yaml_text is not None:
        row["configData"] = b64(yaml_text)
    return row


def test_execute_replaces_a_staged_row_on_content_diff(
        tmp_path: Path) -> None:
    """Staged configData DIFFERS from the fresh render -> validate ->
    DELETE -> create, action "replaced", exact dispatch asserted."""
    ctx = make_ctx()
    fresh = render(ctx)
    stale_yaml = fresh.replace('region: "NorthAmerica"',
                               'region: "NorthAmerica-OLD"')
    assert stale_yaml != fresh  # the diff is real

    fake = FakeTransport().add(
        ok(GROUP_TREE),         # group ensure fast-path (one read)
        ok([staged_row(ctx, "ec01", 71, stale_yaml)]),
        ok(None),               # validate ec01 (replaced)
        ok(None),               # validate ec02 (fresh create)
        ok(None),               # DELETE stale ec01 row
        ok({"id": 81}),         # create ec01
        ok({"id": 82}),         # create ec02
        ok([]),                 # approved read (apply-health gate)
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    dispatch = [(call["method"], call["url"]) for call in fake.seen]
    assert dispatch == [
        ("GET", GROUP_URL),
        ("GET", LIST_URL),
        ("POST", LIST_URL + "/validate"),
        ("POST", LIST_URL + "/validate"),
        ("DELETE", LIST_URL + "?preconfigId=71"),
        ("POST", LIST_URL),
        ("POST", LIST_URL),
        ("GET", ORCH_BASE + "/appliance/approved"),
    ]
    # the DELETE addressed the STALE row's id
    delete = fake.seen[4]
    assert "preconfigId=71" in delete["url"]
    detail = detail_of(tmp_path)
    ec01 = detail["appliances"][0]
    assert ec01["action"] == "replaced"
    assert "content differs" in ec01["reason"]
    assert "REPLACED" in result.summary


def test_execute_skips_when_staged_content_is_identical(
        tmp_path: Path) -> None:
    """Staged configData EQUALS the fresh render -> a plain skip, zero
    writes (the replace gate never fires on an identical YAML)."""
    ctx = make_ctx()
    fresh = render(ctx)
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([_green_apply_row(ctx, "ec01", 71, fresh),
            _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))]),
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", GROUP_URL),
        ("GET", LIST_URL),
    ]
    detail = detail_of(tmp_path)
    assert detail["appliances"][0]["action"] == "skipped"
    assert "content identical" in detail["appliances"][0]["reason"]


def test_execute_no_blind_delete_without_decodable_configdata(
        tmp_path: Path) -> None:
    """A same-name row with NO configData stays a skip — the replace
    gate never deletes content it cannot prove is stale."""
    ctx = make_ctx()
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([staged_row(ctx, "ec01", 71, None),
            staged_row(ctx, "ec02", 72, None)]),
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    dispatch = [(call["method"], call["url"]) for call in fake.seen]
    # an undecodable row is never re-applied: no approved read at all
    assert dispatch == [("GET", GROUP_URL), ("GET", LIST_URL)]
    detail = detail_of(tmp_path)
    assert detail["appliances"][0]["action"] == "skipped"
    assert "no configData to diff" in detail["appliances"][0]["reason"]


def test_execute_replaces_a_row_on_autoapply_flag_mismatch(
        tmp_path: Path) -> None:
    """[live 2026-12-10, rows 9/10 after build c0844a20] a row whose
    YAML is IDENTICAL to the fresh render but whose explicit
    autoApply flag is False (the pre-zero-touch era) is REPLACED —
    the orch has no update verb, and a skip would silently leave
    apply-upon-discovery OFF (approval alone never applies)."""
    ctx = make_ctx()
    fresh = render(ctx)
    stale = staged_row(ctx, "ec01", 71, fresh)
    stale["autoApply"] = False  # explicit flag, content identical
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([stale, staged_row(ctx, "ec02", 72, render(ctx, "ec02"))]),
        ok(None),               # validate ec01
        ok(None),               # DELETE stale ec01 row
        ok({"id": 81}),         # create ec01 (autoApply=true form)
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    dispatch = [(call["method"], call["url"]) for call in fake.seen]
    assert dispatch == [
        ("GET", GROUP_URL),
        ("GET", LIST_URL),
        ("POST", LIST_URL + "/validate"),
        ("DELETE", LIST_URL + "?preconfigId=71"),
        ("POST", LIST_URL),
        ("GET", ORCH_BASE + "/appliance/approved"),
    ]
    detail = detail_of(tmp_path)
    ec01 = detail["appliances"][0]
    assert ec01["action"] == "replaced"
    assert "autoApply flag differs" in ec01["reason"]
    assert "REPLACED" in result.summary
    # the re-created form carries the zero-touch flag
    create = fake.seen[4]
    form = json.loads(create["body"])
    assert form["autoApply"] is True
    # ec02's row carries no explicit flag -> historical skip, no write
    assert detail["appliances"][1]["action"] == "skipped"


def test_execute_skips_when_content_and_autoapply_both_match(
        tmp_path: Path) -> None:
    """Identical YAML AND an explicit autoApply=True (matching
    AUTO_APPLY) -> the plain list-gate skip, zero writes."""
    ctx = make_ctx()
    fresh = render(ctx)
    rows = [_green_apply_row(ctx, "ec01", 71, fresh),
            _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))]
    for row in rows:
        row["autoApply"] = True
    fake = FakeTransport().add(ok(GROUP_TREE), ok(rows))
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", GROUP_URL), ("GET", LIST_URL),
    ]
    detail = detail_of(tmp_path)
    assert detail["appliances"][0]["action"] == "skipped"
    assert "content identical" in detail["appliances"][0]["reason"]


def test_execute_replaced_row_without_id_refuses(
        tmp_path: Path) -> None:
    """A diff proven but the row carries no id -> a legible refusal
    (no blind DELETE by name)."""
    ctx = make_ctx()
    fresh = render(ctx)
    stale_yaml = fresh.replace('region: "NorthAmerica"',
                               'region: "NorthAmerica-OLD"')
    row = staged_row(ctx, "ec02", 72, stale_yaml)
    del row["id"]  # no id on the row
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([staged_row(ctx, "ec01", 71, stale_yaml), row]),
        ok(None),
        ok(None),
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok is False
    assert "ec02" in result.summary
    assert "no id" in result.summary
    assert "blind DELETE" in result.summary
    assert fake.outcomes == []
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", GROUP_URL),
        ("GET", LIST_URL),
        ("POST", LIST_URL + "/validate"),
        ("POST", LIST_URL + "/validate"),
    ]


# --------------------------------------------- apply-health gate (2026-12-10)
def _failed_apply_row(ctx: BuildContext, appliance: str, _id: int,
                      yaml_text: str) -> dict[str, Any]:
    """[Live 2026-12-10, ORO1 rows 11/12 — the UI preconfiguration
    error] a same-name row with IDENTICAL content whose recorded APPLY
    failed a section: taskstatus 2 (completed) + completionstatus
    False + the section's own completionStatus False."""
    row = staged_row(ctx, appliance, _id, yaml_text)
    row["taskstatus"] = 2
    row["completionstatus"] = False
    row["result"] = [
        {"name": "Applying routes", "taskStatus": 2,
         "completionStatus": False,
         "result": ("Failed to apply local routes to appliance: "
                    "localRoute - Next Hop cannot be empty when "
                    "interface is specified. Interface: lan0.25")},
        {"name": "Applying VRRP", "taskStatus": 2,
         "completionStatus": True,
         "result": "Finished applying appliance VRRP."},
    ]
    return row


KNOWN_GOOD_SECTIONS = (
    "Appliance Info",
    "Applying Zones, interface labels, Segments and Zone indexes",
    "Applying license",
    "Applying deployment configuration",
    "Rebooting Appliance",
    "Associate Template",
    "Adding appliance to selected overlays",
    "Applying VRRP",
    "Applying IDS/IPS configuration",
    "Adding appliance to selected appExpressGroups",
    "Appliance Upgrade",
)


def _canonical_apply_sections() -> list[dict[str, Any]]:
    """Known-good live apply section shape (WAS1 rows 120/121, 2026-12-16)."""
    return [
        {"name": name, "taskStatus": 2, "completionStatus": True}
        for name in sorted(KNOWN_GOOD_SECTIONS)
    ]


def _canonical_apply_sections(ctx: BuildContext) -> list[dict[str, Any]]:
    """The known-good live apply section shape (WAS1 rows 120/121,
    2026-12-16): 11 named sections, all green."""
    return [
        {"name": name, "taskStatus": 2, "completionStatus": True}
        for name in sorted(KNOWN_GOOD_SECTIONS)
    ]


def _green_apply_row(ctx: BuildContext, appliance: str, _id: int,
                     yaml_text: str) -> dict[str, Any]:
    row = staged_row(ctx, appliance, _id, yaml_text)
    row["taskstatus"] = 2
    row["completionstatus"] = True
    row["result"] = _canonical_apply_sections(ctx)
    return row


APPROVED = [{"nePk": "19.NE",
             "applianceInfo": {"hostname": "Spring-Taylor-EC01"}}]


def test_execute_heals_a_skip_row_whose_recorded_apply_failed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """[Live 2026-12-10, ORO1] the list-gate proves CONTENT only — a
    row can sit 'skipped' through any number of green runs while its
    recorded apply carries a permanently-failing section (the UI's
    preconfiguration error).  The apply-health gate detects the
    unhealthy row, applies it to its DISCOVERED box explicitly, and
    the settle-poll verifies every section green."""
    monkeypatch.setattr(preconfig_ztp, "PRECONFIG_APPLY_INTERVAL_S", 0.0)
    ctx = make_ctx()
    fresh01, fresh02 = render(ctx, "ec01"), render(ctx, "ec02")
    fake = FakeTransport().add(
        ok(GROUP_TREE),                       # group ensure fast-path
        ok([_failed_apply_row(ctx, "ec01", 71, fresh01),
            _green_apply_row(ctx, "ec02", 72, fresh02)]),
        ok(APPROVED),                         # apply-health approved read
        ok({"actionGroupId": "heal-1"}),      # apply dispatch ec01
        ok([_green_apply_row(ctx, "ec01", 71, fresh01),
            _green_apply_row(ctx, "ec02", 72, fresh02)]),  # settle read
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    # the heal dispatch: apply row 71 to its discovered nePk 19.NE
    apply_call = next(call for call in fake.seen
                      if "preconfiguration/apply" in call["url"])
    assert "preconfigId=71" in apply_call["url"]
    assert "nePk=19.NE" in apply_call["url"]
    detail = detail_of(tmp_path)
    assert detail["appliances"][0]["action"] == "skipped"  # content match
    assert "UNVERIFIED" in detail["appliances"][0]["apply"]
    assert detail["applies"][0]["appliance"] == "ec01"
    assert detail["applies"][0]["preconfig_id"] == 71
    assert detail["applies"][0]["healthy"] is True
    assert "UNVERIFIED" in detail["applies"][0]["note"]
    assert "readback" in detail["applies"][0]["verification"]
    # ec02's row was healthy -> never re-applied (true idempotence)


def test_execute_fails_loudly_when_the_apply_stays_unhealthy(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A re-apply whose sections STILL fail -> the stage FAILS naming
    the section (the UI's preconfiguration error becomes a legible run
    failure instead of a silent 'ok' through three green runs)."""
    monkeypatch.setattr(preconfig_ztp, "PRECONFIG_APPLY_INTERVAL_S", 0.0)
    ctx = make_ctx()
    fresh01, fresh02 = render(ctx, "ec01"), render(ctx, "ec02")
    failed = _failed_apply_row(ctx, "ec01", 71, fresh01)
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([failed]),
        ok({"err": None}),      # validate ec02 (absent -> fresh create)
        ok({"id": 82}),          # create ec02
        ok(APPROVED),
        ok({"actionGroupId": "heal-2"}),      # apply dispatch
        ok([failed]),                         # settle read: STILL red
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok is False
    assert "UNHEALTHY" in result.summary
    assert "Applying routes" in result.summary
    assert "Next Hop cannot be empty" in result.summary
    assert not (tmp_path / "out" / "preconfig-execute.json").exists()

def test_second_peer_validation_failure_leaves_both_stale_rows(tmp_path: Path) -> None:
    ctx = make_ctx()
    rows = [staged_row(ctx, "ec01", 71, "stale: ec01"),
            staged_row(ctx, "ec02", 72, "stale: ec02")]
    fake = FakeTransport().add(
        ok(GROUP_TREE), ok(rows), ok(None), ok({"err": "invalid second peer"}),
    )
    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert not result.ok
    assert "validate for ec02" in result.summary
    assert all(call["method"] != "DELETE" for call in fake.seen)
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", GROUP_URL), ("GET", LIST_URL),
        ("POST", LIST_URL + "/validate"), ("POST", LIST_URL + "/validate"),
    ]
    assert fake.outcomes == []

@pytest.mark.parametrize("discovered", [False, True])
def test_identical_unapplied_row_applies_only_after_discovery(tmp_path, discovered):
    ctx = make_ctx()
    fresh = render(ctx)
    ec01 = staged_row(ctx, "ec01", 71, fresh)
    ec01["result"] = []
    ec02 = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(
        ok(GROUP_TREE), ok([ec01, ec02]), ok(APPROVED if discovered else []),
    )
    expected = [("GET", GROUP_URL), ("GET", LIST_URL),
                ("GET", ORCH_BASE + "/appliance/approved")]
    if discovered:
        fake.add(ok({"actionGroupId": "resume"}),
                 ok([_green_apply_row(ctx, "ec01", 71, fresh), ec02]))
        expected.extend([
            ("POST", LIST_URL + "/apply?preconfigId=71&nePk=19.NE"),
            ("GET", LIST_URL),
        ])

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert fake.outcomes == []
    assert [(call["method"], call["url"]) for call in fake.seen] == expected
    detail = detail_of(tmp_path)
    assert detail["appliances"][0]["action"] == "skipped"
    assert [apply["healthy"] for apply in detail["applies"]] == (
        [True] if discovered else [])


def test_undecodable_skipped_row_is_never_reapplied_even_when_discovered(
        tmp_path: Path) -> None:
    """Apply recovery only touches a skipped row whose staged YAML was
    read and matched the render — an unreadable row might carry stale
    settings and must not be pushed to a discovered box."""
    ctx = make_ctx()
    ec01 = staged_row(ctx, "ec01", 71, None)
    ec01["result"] = []
    ec02 = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(
        ok(GROUP_TREE), ok([ec01, ec02]),
    )
    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", GROUP_URL), ("GET", LIST_URL),
    ]
    detail = detail_of(tmp_path)
    assert detail["appliances"][0].get("content_verified") is False
    assert detail["applies"] == []


def test_undecodable_skipped_row_with_failed_apply_is_not_reapplied(
        tmp_path: Path) -> None:
    """The unhealthy-row branch must also respect content_verified: a row
    whose YAML cannot be read is never pushed, even after a failed apply."""
    ctx = make_ctx()
    ec01 = staged_row(ctx, "ec01", 71, None)
    ec01["taskstatus"] = 2
    ec01["result"] = [{"completionStatus": False}]
    ec01["completionstatus"] = False
    ec02 = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(ok(GROUP_TREE), ok([ec01, ec02]))
    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    # refusing silently would let the build proceed without proving the
    # requested DNS/failover settings were staged -> fail loudly instead
    assert result.ok is False
    assert "no decodable configData" in result.summary
    assert "Remove that row" in result.summary
    assert [(call["method"], call["url"]) for call in fake.seen] == [
        ("GET", GROUP_URL), ("GET", LIST_URL),
    ]


def test_an_interrupted_apply_never_reports_healthy(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Offline check: a row left mid-apply (taskstatus 1 with partial
    sections, or taskstatus 2 with NO sections) must never read healthy."""
    monkeypatch.setattr(preconfig_ztp, "PRECONFIG_APPLY_INTERVAL_S", 0.0)
    monkeypatch.setattr(preconfig_ztp, "PRECONFIG_APPLY_BUDGET_S", 0.0)
    ctx = make_ctx()
    fresh01, fresh02 = render(ctx, "ec01"), render(ctx, "ec02")

    # unit: interrupted shapes are unhealthy
    partial = staged_row(ctx, "ec01", 71, fresh01)
    partial["taskstatus"] = 1
    partial["result"] = [{"name": "Applying routes", "taskStatus": 2,
                          "completionStatus": True}]
    assert preconfig_ztp._row_apply_unhealthy(partial) is True
    empty_result = _green_apply_row(ctx, "ec01", 71, fresh01)
    empty_result["result"] = []
    assert preconfig_ztp._row_apply_unhealthy(empty_result) is True
    never = staged_row(ctx, "ec01", 71, fresh01)
    never["taskstatus"] = 0
    assert preconfig_ztp._row_apply_unhealthy(never) is False

    # end to end: box already discovered, EC01's row mid-apply -> NO
    # second APPLY is sent (discovery polls a started row); the row stays
    # pending / UNVERIFIED and never reports healthy
    green02 = _green_apply_row(ctx, "ec02", 72, fresh02)
    fake = FakeTransport().add(
        ok(GROUP_TREE), ok([partial, green02]), ok(APPROVED),
    )
    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))
    assert result.ok is True
    assert "UNVERIFIED" in result.summary
    assert "pending" in result.summary
    assert not any("preconfiguration/apply" in call["url"]
                   for call in fake.seen)
    detail = detail_of(tmp_path)
    assert "pending" in detail["appliances"][0]["apply"]
    assert detail["appliances"][0]["verification"].startswith("unverified")


def test_apply_taskstatus_2_with_no_sections_is_not_healthy(
        tmp_path: Path) -> None:
    """taskstatus 2 + empty result = appliance/orchestrator connection
    failure: _settle_apply must refuse to call it green."""
    ctx = make_ctx()
    row = _green_apply_row(ctx, "ec01", 71, render(ctx, "ec01"))
    row["result"] = []

    class StubIO:
        def call(self, *args: Any, **kwargs: Any) -> Any:
            return [row]

    healthy, note = preconfig_ztp._settle_apply(StubIO(), 71)
    assert healthy is False
    assert "NO result sections" in note


def test_green_sections_are_reported_unverified_and_require_readback() -> None:
    """A structurally green orch response is NOT proof that every expected
    setting landed: the gate reports it UNVERIFIED and requires the
    expected-settings readback (verify preconfig-sections + DHCP readback),
    never a guessed fixed list of section names."""
    row = {
        "id": 71,
        "taskstatus": 2,
        "completionstatus": True,
        "result": [
            {"name": "Applying deployment configuration",
             "taskStatus": 2, "completionStatus": True},
        ],
    }
    assert not preconfig_ztp._row_apply_unhealthy(row)

    class StubIO:
        def call(self, *args: Any, **kwargs: Any) -> Any:
            return [row]

    healthy, note = preconfig_ztp._settle_apply(StubIO(), 71)
    assert healthy
    assert "UNVERIFIED" in note
    assert "readback" in note


def test_empty_result_with_apply_timestamp_is_unhealthy(
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(preconfig_ztp, "PRECONFIG_APPLY_BUDGET_S", 0.0)
    row = {"id": 71, "taskstatus": 0, "result": [],
           "starttime": "1797390000000"}
    assert preconfig_ztp._row_apply_unhealthy(row)

    class StubIO:
        def call(self, *args: Any, **kwargs: Any) -> Any:
            return [row]

    healthy, note = preconfig_ztp._settle_apply(StubIO(), 71)
    assert not healthy
    assert "still pending" in note


def test_fresh_never_applied_row_without_timestamp_is_healthy() -> None:
    assert not preconfig_ztp._row_apply_unhealthy(
        {"taskstatus": 0, "completionstatus": False, "result": []})
    assert preconfig_ztp._row_apply_unhealthy(
        {"taskstatus": 0, "result": [], "endtime": "1797390000000"})


@pytest.mark.parametrize(("sections", "expected"), [
    (["malformed"], "entry 1"),
    ([{"taskStatus": 2, "completionStatus": True}], "missing name"),
    ([{"name": "Applying deployment configuration", "taskStatus": 1,
       "completionStatus": True}], "taskStatus=1"),
    ([{"name": "Applying deployment configuration", "taskStatus": 2,
       "completionStatus": 1}], "completionStatus=1"),
    ({"unexpected": "shape"}, "NO result sections"),
])
def test_incomplete_or_malformed_sections_fail_both_health_checks(
        sections: Any, expected: str) -> None:
    ctx = make_ctx()
    row = _green_apply_row(ctx, "ec01", 71, render(ctx))
    row["result"] = sections

    class StubIO:
        def call(self, *args: Any, **kwargs: Any) -> Any:
            return [row]

    assert preconfig_ztp._row_apply_unhealthy(row)
    healthy, note = preconfig_ztp._settle_apply(StubIO(), 71)
    assert not healthy
    assert expected in note


@pytest.mark.parametrize("completion", [False, None, 1])
def test_aggregate_completion_must_be_true(completion: Any) -> None:
    ctx = make_ctx()
    row = _green_apply_row(ctx, "ec01", 71, render(ctx))
    row["completionstatus"] = completion

    class StubIO:
        def call(self, *args: Any, **kwargs: Any) -> Any:
            return [row]

    assert preconfig_ztp._row_apply_unhealthy(row)
    healthy, note = preconfig_ztp._settle_apply(StubIO(), 71)
    assert not healthy
    assert "completionstatus" in note


def test_partial_green_apply_is_accepted_only_as_unverified(tmp_path: Path) -> None:
    """A structurally valid but thin green section list is not a failure at
    the preconfig stage, but it is only ever accepted as UNVERIFIED: the
    expected-settings readback (verify stage) is required to prove it."""
    ctx = make_ctx()
    partial = _green_apply_row(ctx, "ec01", 71, render(ctx))
    partial["result"] = [partial["result"][1]]
    green = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(
        ok(GROUP_TREE), ok([partial, green]), ok(APPROVED),
    )

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert result.ok
    assert "UNVERIFIED" in result.summary
    assert "readback" in result.summary
    assert not any("preconfiguration/apply" in call["url"] for call in fake.seen)


@pytest.mark.parametrize("taskstatus", [2])
def test_unhealthy_empty_apply_is_retried_only_once(
        tmp_path: Path, taskstatus: int) -> None:
    ctx = make_ctx()
    row = _green_apply_row(ctx, "ec01", 71, render(ctx))
    row["taskstatus"] = taskstatus
    row["result"] = []
    green = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(
        ok(GROUP_TREE), ok([row, green]), ok(APPROVED),
        ok({"actionGroupId": "retry"}),
        ok([_green_apply_row(ctx, "ec01", 71, render(ctx)), green]),
    )

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert sum("preconfiguration/apply" in call["url"]
               for call in fake.seen) == 1
    assert fake.outcomes == []


@pytest.mark.parametrize("verified", [True, False])
def test_idless_in_progress_skip_fails_loudly(
        tmp_path: Path, verified: bool) -> None:
    ctx = make_ctx()
    row = staged_row(ctx, "ec01", 71, render(ctx) if verified else None)
    del row["id"]
    row["taskstatus"] = 1
    green = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(ok(GROUP_TREE), ok([row, green]))

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert not result.ok
    assert "ec01" in result.summary and ctx.hostnames["ec01"] in result.summary
    assert "no id" in result.summary and "must NOT be deleted" in result.summary
    assert "remove the row" not in result.summary
    assert fake.outcomes == []


def test_idless_never_applied_skip_remains_safe(tmp_path: Path) -> None:
    ctx = make_ctx()
    row = staged_row(ctx, "ec01", 71, render(ctx))
    del row["id"]
    row["taskstatus"] = 0
    green = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(ok(GROUP_TREE), ok([row, green]))

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert result.ok, result.summary
    assert fake.outcomes == []


def test_populated_row_without_taskstatus_is_not_healthy() -> None:
    """A row carrying result sections but no taskstatus cannot be proven
    completed — it must read unhealthy, not green."""
    ctx = make_ctx()
    row = _green_apply_row(ctx, "ec01", 71, render(ctx))
    del row["taskstatus"]
    assert preconfig_ztp._row_apply_unhealthy(row)


def test_unhealthy_recorded_apply_on_unapproved_appliance_fails_loudly(
        tmp_path: Path) -> None:
    """An unhealthy recorded apply cannot wait for discovery's autoApply:
    the box is not in the approved list, so the lane must fail loudly
    instead of finishing the stage as a skip."""
    ctx = make_ctx()
    ec01 = _failed_apply_row(ctx, "ec01", 71, render(ctx))
    ec02 = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(ok(GROUP_TREE), ok([ec01, ec02]), ok([]))

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert not result.ok
    assert "not in the approved list" in result.summary
    assert "remove the row" in result.summary
    assert "preconfiguration/apply" not in " ".join(
        call["url"] for call in fake.seen)


def test_started_empty_apply_on_unapproved_appliance_stays_pending(
        tmp_path: Path) -> None:
    """A started/unfinished row is never re-applied and never advises a
    delete: it stays pending / UNVERIFIED with no APPLY sent."""
    ctx = make_ctx()
    ec01 = staged_row(ctx, "ec01", 71, render(ctx))
    ec01.update(taskstatus=0, result=[], starttime="1797390000000")
    ec02 = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(ok(GROUP_TREE), ok([ec01, ec02]), ok([]))

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert result.ok
    assert "UNVERIFIED" in result.summary and "pending" in result.summary
    assert "remove the row" not in result.summary
    assert "preconfiguration/apply" not in " ".join(
        call["url"] for call in fake.seen)
    detail = detail_of(tmp_path)
    assert "pending" in detail["appliances"][0]["apply"]


def test_in_progress_row_with_known_id_sends_no_second_apply(
        tmp_path: Path) -> None:
    """Discovery polls a started row; the preconfig lane must not send a
    second APPLY for an identical staged row whose prior apply is still
    running (taskstatus 1) — it stays pending / UNVERIFIED."""
    ctx = make_ctx()
    row = staged_row(ctx, "ec01", 71, render(ctx))
    row["taskstatus"] = 1
    row["starttime"] = "1797390000000"
    row["result"] = [{"name": "Applying routes", "taskStatus": 2,
                      "completionStatus": True}]
    green = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(ok(GROUP_TREE), ok([row, green]), ok(APPROVED))

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert result.ok
    assert "UNVERIFIED" in result.summary and "pending" in result.summary
    assert not any("preconfiguration/apply" in call["url"]
                   for call in fake.seen)
    detail = detail_of(tmp_path)
    assert "pending" in detail["appliances"][0]["apply"]
    assert detail["applies"] == []


def test_unknown_state_row_with_known_id_sends_no_second_apply(
        tmp_path: Path) -> None:
    """A populated row with NO taskstatus is an unknown state, not proof
    of anything: never healthy, and never a second APPLY — pending /
    UNVERIFIED only."""
    ctx = make_ctx()
    row = staged_row(ctx, "ec01", 71, render(ctx))
    row["result"] = [{"name": "Applying deployment configuration",
                      "taskStatus": 2, "completionStatus": True}]
    green = _green_apply_row(ctx, "ec02", 72, render(ctx, "ec02"))
    fake = FakeTransport().add(ok(GROUP_TREE), ok([row, green]), ok(APPROVED))

    result = preconfig_ztp.run(ctx, make_io(tmp_path, fake))

    assert result.ok
    assert "UNVERIFIED" in result.summary and "pending" in result.summary
    assert not any("preconfiguration/apply" in call["url"]
                   for call in fake.seen)
    detail = detail_of(tmp_path)
    assert "pending" in detail["appliances"][0]["apply"]
    assert detail["applies"] == []
