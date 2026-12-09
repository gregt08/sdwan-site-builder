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
  YAML DIFFERS from the fresh render is REPLACED (DELETE -> validate ->
  create), recorded as action "replaced" — and a row with no decodable
  configData stays a skip (no blind deletes).
"""
from __future__ import annotations

import base64
import json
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
    """Staged configData DIFFERS from the fresh render -> DELETE ->
    validate -> create, action "replaced", exact dispatch asserted."""
    ctx = make_ctx()
    fresh = render(ctx)
    stale_yaml = fresh.replace('region: "NorthAmerica"',
                               'region: "NorthAmerica-OLD"')
    assert stale_yaml != fresh  # the diff is real

    fake = FakeTransport().add(
        ok(GROUP_TREE),         # group ensure fast-path (one read)
        ok([staged_row(ctx, "ec01", 71, stale_yaml)]),
        ok(None),               # DELETE stale ec01 row (200 empty = fine)
        ok({"err": None}),      # validate ec01 (replaced)
        ok({"id": 81}),         # create ec01
        ok({"err": None}),      # validate ec02 (absent -> fresh create)
        ok({"id": 82}),         # create ec02
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok, result.summary
    assert fake.outcomes == []
    dispatch = [(call["method"], call["url"]) for call in fake.seen]
    assert dispatch == [
        ("GET", GROUP_URL),
        ("GET", LIST_URL),
        ("DELETE", ORCH_BASE
         + "/gms/appliance/preconfiguration?preconfigId=71"),
        ("POST", ORCH_BASE + "/gms/appliance/preconfiguration/validate"),
        ("POST", LIST_URL),
        ("POST", ORCH_BASE + "/gms/appliance/preconfiguration/validate"),
        ("POST", LIST_URL),
    ]
    # the DELETE addressed the STALE row's id
    delete = fake.seen[2]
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
        ok([staged_row(ctx, "ec01", 71, fresh),
            staged_row(ctx, "ec02", 72, render(ctx, "ec02"))]),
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
        ok(None),               # DELETE stale ec01 row
        ok({"err": None}),      # validate ec01 (replaced)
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
        ("DELETE", ORCH_BASE
         + "/gms/appliance/preconfiguration?preconfigId=71"),
        ("POST", ORCH_BASE + "/gms/appliance/preconfiguration/validate"),
        ("POST", LIST_URL),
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
    rows = [staged_row(ctx, "ec01", 71, fresh),
            staged_row(ctx, "ec02", 72, render(ctx, "ec02"))]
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
    row = staged_row(ctx, "ec01", 71, stale_yaml)
    del row["id"]  # no id on the row
    fake = FakeTransport().add(
        ok(GROUP_TREE),
        ok([row, staged_row(ctx, "ec02", 72, stale_yaml)]),
    )
    io = make_io(tmp_path, fake)
    result = preconfig_ztp.run(ctx, io)

    assert result.ok is False
    assert "no id" in result.summary
    assert "blind DELETE" in result.summary
    assert fake.outcomes == []  # nothing after the list GET
