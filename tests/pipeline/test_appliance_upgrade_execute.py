"""appliance_upgrade — the managed ECOS firmware upgrade, an explicit
``--stages`` opt-in OUT of both default lanes since the 2026-12-09 ZTP
lane redesign (the upgrade rides the preconfig's softwareVersion pin
now; the app's Build button can never fire this stage).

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
    FakeTransport, http_error, make_ctx, make_io, ok,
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


# ------------------------------------------- the just-approved settle race
#: The live ORO1 failure body (run 62cafbcbe032…, 2026-12-09): the orch
#: 500s the systemInfo read while the box is still settling out of
#: 'discovered' — seconds after orch_group approved it.
DISCOVERED_500_BODY = (b"Internal error while fetching system info for "
                       b"discovered appliance")


def test_execute_systeminfo_settles_through_just_approved_race(
        tmp_path: Path, monkeypatch: Any) -> None:
    """The ORO1 world: the first systemInfo read 500s on the
    just-approved race, the settle retry lands the version, and the
    upgrade proceeds — the failed attempt stays in the ledger."""
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    monkeypatch.setattr(appliance_upgrade, "SYSTEMINFO_RETRY_INTERVAL_S",
                        0.0)
    monkeypatch.setattr(appliance_upgrade.time, "sleep",
                        lambda _s: None)  # the poll loop never waits
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        http_error(500, DISCOVERED_500_BODY),  # ec01: still 'discovered'
        ok(system_info("9.6.4.1_107377")),      # ec01 settle retry
        ok(system_info("9.6.4.1_107377")),      # ec02 first read
        ok(RELEASE),
        ok("one-time-portal-token"),
        ok("guid-4fc1135e"),
        ok(COMPLETED_TASKS),
        ok(system_info("9.7.2.1_110353")),      # post-verify ec01
        ok(system_info("9.7.2.1_110353")),      # post-verify ec02
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok, result.summary
    assert "upgraded 2 appliance(s) to 9.7.2.1_110353" in result.summary
    assert fake.outcomes == []
    # the ledger records the failed settle attempt, then the success
    failed = [call for call in io.calls if not call["ok"]]
    assert len(failed) == 1
    assert "discovered appliance" in failed[0]["error"]
    info_urls = [call["url"] for call in fake.seen
                 if "/systemInfo?" in call["url"]]
    assert len(info_urls) == 5  # 2 reads for ec01 (settle) + 1 ec02 + 2 post


def test_execute_systeminfo_never_settles_fails_legibly(
        tmp_path: Path, monkeypatch: Any) -> None:
    """A box the orch never reconciles out of 'discovered' inside the
    budget is a loud, NAMED failure — never a silent spin."""
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    monkeypatch.setattr(appliance_upgrade, "SYSTEMINFO_RETRY_BUDGET_S",
                        0.0)
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        http_error(500, DISCOVERED_500_BODY),  # never settles
        ok(system_info("9.6.4.1_107377")),     # never reached
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok is False
    assert "just-approved settle error" in result.summary
    assert "reconciling" in result.summary
    # the version read for ec02 and every later call never dispatched
    assert fake.outcomes != []


def test_execute_systeminfo_non_settle_error_fails_at_once(
        tmp_path: Path, monkeypatch: Any) -> None:
    """A 500 that is NOT the just-approved race (the orch itself is
    broken) fails immediately — a genuine systemInfo error must never
    burn the settle budget."""
    sleeps: list[float] = []
    monkeypatch.setattr(appliance_upgrade.time, "sleep",
                        lambda seconds: sleeps.append(seconds))
    monkeypatch.setattr(appliance_upgrade, "SYSTEMINFO_RETRY_BUDGET_S",
                        300.0)
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        http_error(500, b"orch exploded"),
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok is False
    assert "HTTP 500" in result.summary
    assert sleeps == []                      # no settle retry at all
    assert len(fake.seen) == 3               # exactly one systemInfo GET


# --------------------------------------------- live reply-shape calibrations
def test_execute_client_key_object_shape_parses(
        tmp_path: Path, monkeypatch: Any) -> None:
    """[Live 2026-12-09] POST /upgradeAppliances replies a JSON OBJECT
    ``{"clientKey": "…"}`` — not a bare string.  The stage must accept
    both shapes (the bare string stays covered by the flow tests)."""
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    monkeypatch.setattr(appliance_upgrade.time, "sleep",
                        lambda _s: None)
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        ok(system_info("9.6.4.1_107377")),
        ok(system_info("9.6.4.1_107377")),
        ok(RELEASE),
        ok("one-time-portal-token"),
        ok({"clientKey": "guid-obj-shape"}),   # the live orch's object
        ok(COMPLETED_TASKS),
        ok(system_info("9.7.2.1_110353")),
        ok(system_info("9.7.2.1_110353")),
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok, result.summary
    detail = detail_json(tmp_path)
    assert detail["guid"] == "guid-obj-shape"
    assert fake.outcomes == []


def test_execute_completed_without_success_is_a_failure(
        tmp_path: Path, monkeypatch: Any) -> None:
    """[Live 2026-12-09, clientKey 00dfd3f2…] a FAILED upgrade reports
    taskStatus 'COMPLETED' with completionStatus FALSE and the failure
    text in result — the poll must name it, never spin to expiry."""
    ctx = pin_target(make_ctx(), "9.7.2.1_110353")
    monkeypatch.setattr(appliance_upgrade.time, "sleep",
                        lambda _s: None)
    dead_task = [{"nepk": "19.NE", "taskStatus": "COMPLETED",
                  "completionStatus": False,
                  "result": "Failed to upgrade appliance: Failed to "
                            "upgrade image.: ERROR: Cannot perform "
                            "operation during image installation."}]
    fake = FakeTransport().add(
        ok(approved_rows()),
        ok(tree_rows()),
        ok(system_info("9.6.4.1_107377")),
        ok(system_info("9.6.4.1_107377")),
        ok(RELEASE),
        ok("token"),
        ok("guid-1"),
        ok(dead_task),
    )
    io = make_io(tmp_path, fake)
    result = appliance_upgrade.run(ctx, io)

    assert result.ok is False
    assert "Cannot perform operation during image installation" \
        in result.summary
    assert "post-verify" not in result.summary  # failed in the poll,
    # not after it — the ec01 post-verify systemInfo never dispatched
    systeminfo_calls = [call for call in fake.seen
                        if "/systemInfo?" in call["url"]]
    assert len(systeminfo_calls) == 2  # only the two pre-check reads
