"""appliance_upgrade — the ECOS firmware gate before preconfig applies.

Worlds: the dry-run plan, the no-pinned-target skip, the already-at-
target idempotent skip, the full live-proven upgrade flow (release
lookup -> downloadLink -> upgradeAppliances -> action/status poll ->
post-verify), and the legible refusals (unknown version, no token,
task failure, post-verify mismatch).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pipeline.stages.appliance_upgrade as appliance_upgrade
from pipeline.ctx import BuildContext
from pipeline.stages import StageIO

from test_orch_extras_execute import (  # the shared seam
    FakeTransport, make_ctx, make_io, ok,
)


def detail_json(tmp_path: Path) -> dict[str, Any]:
    return json.loads(
        (tmp_path / "out" / "appliance-upgrade.json")
        .read_text(encoding="utf-8"))


def approved_rows() -> list[dict[str, Any]]:
    return [
        {"nePk": "19.NE", "uuid": "uuid-ec01",
         "applianceInfo": {"hostname": "Spring-Taylor-EC01"}},
        {"nePk": "20.NE", "uuid": "uuid-ec02",
         "applianceInfo": {"hostname": "Spring-Taylor-EC02"}},
    ]


def tree_rows() -> list[dict[str, Any]]:
    return [
        {"nePk": "19.NE", "hostName": "Spring-Taylor-EC01"},
        {"nePk": "20.NE", "hostName": "Spring-Taylor-EC02"},
    ]


def system_info(version: str) -> dict[str, Any]:
    return {"nepk": "19.NE", "hostName": "Spring-Taylor-EC01",
            "release": f"ECOS {version}",
            "releaseWithoutPrefix": version}


RELEASE = {"gmsbuilds": [], "vxoabuilds": [
    {"version": "9.6.4.1_107377", "imageId": "img-964"},
    {"version": "9.7.2.1_110353", "imageId": "img-972"},
]}

COMPLETED_TASKS = [
    {"nepk": "19.NE", "taskStatus": "COMPLETE",
     "completionStatus": True, "result": "Upgrade complete"},
    {"nepk": "20.NE", "taskStatus": "COMPLETE",
     "completionStatus": True, "result": "Upgrade complete"},
]


def pin_target(ctx: BuildContext, target: str) -> BuildContext:
    import dataclasses
    manifest = json.loads(json.dumps(ctx.manifest))
    manifest["ecos_version"] = target
    return dataclasses.replace(ctx, manifest=manifest)


# ------------------------------------------------------------ dry run
def test_dry_run_is_a_plan_with_no_calls(tmp_path: Path) -> None:
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = appliance_upgrade.run(ctx, io)

    assert result.ok, result.summary
    assert result.artifacts == ["appliance-upgrade.json"]
    assert io.calls == []
    plan = json.loads((tmp_path / "out" / "appliance-upgrade.json")
                      .read_text(encoding="utf-8"))
    assert plan["target_ecos"] == "9.7.2.1_110353"
    assert plan["install_option"] == "install_reboot"
    assert "BEFORE the preconfig" in plan["ordering"]


def test_dry_run_without_target_records_the_skip(tmp_path: Path) -> None:
    io = StageIO(dry_run=True, out_dir=tmp_path / "out")
    result = appliance_upgrade.run(make_ctx(), io)

    assert result.ok, result.summary
    plan = json.loads((tmp_path / "out" / "appliance-upgrade.json")
                      .read_text(encoding="utf-8"))
    assert plan["target_ecos"] is None
    assert "no ecos_version" in plan["mode"]


# ------------------------------------------------------- execute: skip
def test_execute_without_target_skips_legibly(tmp_path: Path) -> None:
    fake = FakeTransport()
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(make_ctx(), io)

    assert result.ok, result.summary
    assert "skipped" in result.summary
    assert fake.seen == []  # no call without a pinned target


def test_execute_already_at_target_is_a_zero_write_skip(
        tmp_path: Path) -> None:
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        ok(system_info("9.7.2.1_110353")),
        ok(system_info("9.7.2.1_110353")),
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok, result.summary
    assert "already runs 9.7.2.1_110353" in result.summary
    assert fake.outcomes == []
    detail = detail_json(tmp_path)
    assert detail["upgraded"] is False
    # NO upgrade dispatch, NO downloadLink — only the reads
    assert all(call["method"] == "GET" for call in fake.seen)


# -------------------------------------------------- execute: the flow
def test_execute_full_upgrade_flow(tmp_path: Path,
                                   monkeypatch: Any) -> None:
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    monkeypatch.setattr(appliance_upgrade.time, "sleep",
                        lambda _s: None)  # the poll loop never waits
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        ok(system_info("9.6.4.1_107377")),
        ok(system_info("9.6.4.1_107377")),
        ok(RELEASE),
        ok("one-time-portal-token"),  # downloadLink (never recorded)
        ok("guid-4fc1135e"),                # upgradeAppliances -> clientKey
        ok(COMPLETED_TASKS),                # action/status poll: complete
        ok(system_info("9.7.2.1_110353")),   # post-verify ec01
        ok(system_info("9.7.2.1_110353")),   # post-verify ec02
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok, result.summary
    assert "upgraded 2 appliance(s) to 9.7.2.1_110353" in result.summary
    assert fake.outcomes == []
    detail = detail_json(tmp_path)
    assert detail["upgraded"] is True
    assert detail["guid"] == "guid-4fc1135e"
    assert detail["image_id"] == "img-972"
    assert detail["token_recorded"] is False
    # the token NEVER lands in the artifact or the ledger
    text = json.dumps(detail) + json.dumps(io.calls)
    assert "one-time-portal-token" not in text
    # the upgrade POST carries the pinned target + install_reboot
    upgrade = next(call for call in fake.seen
                   if "upgradeAppliances?" not in call["url"]
                   and call["url"].endswith("/upgradeAppliances")
                   and call["method"] == "POST")
    body = json.loads(upgrade["body"])
    assert body["version"] == "9.7.2.1_110353"
    assert body["installOption"] == "install_reboot"
    assert body["fromPortal"] is True
    assert body["nePks"] == ["19.NE", "20.NE"]


# ----------------------------------------------- execute: the refusals
def test_execute_unknown_version_refuses_before_any_write(
        tmp_path: Path) -> None:
    ctx = pin_target(make_ctx(), "9.9.9.9_000000")
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        ok(system_info("9.6.4.1_107377")),
        ok(system_info("9.6.4.1_107377")),
        ok(RELEASE),          # no 9.9.9.9 entry
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok is False
    assert "no vxoabuilds entry" in result.summary
    assert fake.outcomes == []  # nothing after the release read


def test_execute_failed_task_is_a_legible_error(
        tmp_path: Path, monkeypatch: Any) -> None:
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    monkeypatch.setattr(appliance_upgrade.time, "sleep",
                        lambda _s: None)
    failed = [{"nepk": "19.NE", "taskStatus": "FAILED",
               "completionStatus": False, "result": "image file invalid"}]
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        ok(system_info("9.6.4.1_107377")),
        ok(system_info("9.6.4.1_107377")),
        ok(RELEASE),
        ok("token"),
        ok("guid-1"),
        ok(failed),
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok is False
    assert "FAILED" in result.summary
    assert "image file invalid" in result.summary


def test_execute_post_verify_mismatch_refuses(
        tmp_path: Path, monkeypatch: Any) -> None:
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    monkeypatch.setattr(appliance_upgrade.time, "sleep",
                        lambda _s: None)
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        ok(system_info("9.6.4.1_107377")),
        ok(system_info("9.6.4.1_107377")),
        ok(RELEASE),
        ok("token"),
        ok("guid-1"),
        ok(COMPLETED_TASKS),
        ok(system_info("9.6.4.1_107377")),  # still old — the gate refuses
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok is False
    assert "still runs 9.6.4.1_107377" in result.summary


# ------------------------------------------------- join regression
def test_execute_join_uses_tag_fallback_and_tree(
        tmp_path: Path) -> None:
    """The live discovery shape (factory hostnames, no nePk on the
    approved rows) must join by TAG and take the nePk from the tree."""
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    factory_rows = [
        {"uuid": "u1", "applianceInfo": {
            "hostname": "silverpeak-9dff98", "site": "SPR1-EC01"}},
        {"uuid": "u2", "applianceInfo": {
            "hostname": "silverpeak-8c7148", "site": "SPR1-EC02"}},
    ]
    fake = FakeTransport().add(
        ok(factory_rows),
        ok(tree_rows()),
        ok(system_info("9.7.2.1_110353")),
        ok(system_info("9.7.2.1_110353")),
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok, result.summary
    detail = detail_json(tmp_path)
    entries = detail["ne_pk"]["appliances"]
    assert [e["match_field"] for e in entries] == ["tag", "tag"]
    assert [e["nePk"] for e in entries] == ["19.NE", "20.NE"]
