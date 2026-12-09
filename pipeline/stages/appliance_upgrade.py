"""Appliance ECOS firmware upgrade — managed boxes, before any preconfig.

[OUT OF THE DEFAULT LANES since 2026-12-09, ZTP lane redesign (Greg:
"i thought upgrade would be handled by preconfig… the preconfig would
upgrade them as well")] — this stage left the default ``preconfig_ztp``
lane because it duplicated what the early-staged preconfig already
does: ``preconfig_ztp`` (now running right after ``ecv_register``) pins
``ecos_version`` into ``applianceInfo.softwareVersion``, and the
Orchestrator upgrades the box when approval auto-applies the staged
YAML.  The module stays loadable via an explicit
``--stages appliance_upgrade`` (see ``OPT_IN_STAGES``) as a recovery
tool — it fast-paths to a zero-write skip when every box already runs
the target, so it can never double-upgrade a box the preconfig already
brought current.  The app's Build button always fires the lane default
and can never reach this stage.

Historical context (kept for the recovery recipe, live-proven
2026-12-08 against the lab orch, run a4396234 era): the stage ran
between ``orch_group`` (approval — the nePks exist) and
``orch_deploy`` (the first box-side config write) after the 2026-12-08
directive — a 9.6.4.1 box had no Mist registration endpoint (the
wizard-lane apply 404'd "Cannot POST /rest/json/mist/registration"),
and the working sites run 9.7.2.1_110353.  That endpoint evidence came
from the WIZARD-lane deployment apply, never the ZTP preconfig lane.

Flow (live-proven 2026-12-08 against the lab orch, run a4396234 era):
1. reconcile nePks (the chunk-4 two-list join, imported from
   ``orch_deploy`` — hostname then tag, nePk from the tree rows);
2. ``GET /systemInfo?nePk=…`` per appliance — every box already at the
   manifest's ``ecos_version`` target means a zero-write skip;
3. ``GET /release`` -> the ``vxoabuilds`` entry whose ``version``
   matches the target -> its ``imageId``;
4. ``POST /upgradeAppliances/downloadLink`` -> a one-time portal token
   (never recorded anywhere — it rides only the request body);
5. ``POST /upgradeAppliances`` (``fromPortal: true``,
   ``installOption: install_reboot``, the stale nePks) -> a clientKey;
6. poll ``GET /action/status?key=<guid>`` until every task row is
   complete — the boxes download, install, and REBOOT (HA pairs are
   coordinated by the orch, one peer at a time);
7. post-verify ``GET /systemInfo`` — the release must equal the
   target, else a legible failure.

No network call happens in dry run: the plan artifact records the
target, the mode, and the ordering rationale.

Secrets: the portal download token transits only the request body and
is never written to an artifact or log line.
"""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult
from .orch_deploy import (
    _approved_rows,
    _match_approved,
    _match_approved_by_tag,
    _row_hostname,
    _row_ne_pk,
    _tree_ne_pk,
)

if TYPE_CHECKING:  # pragma: no cover
    from ..http import HttpCallError

STAGE = "appliance_upgrade"

#: GET /systemInfo on a JUST-APPROVED box can 500 — the orch's own
#: message labels the box "discovered" while its approval is still
#: settling internally (live ORO1 run 62cafbcbe032…, 2026-12-09: the
#: call 500'd seconds after orch_group approved, and the SAME call
#: answered 200 on a live probe minutes later).  That is a SETTLE
#: condition, not a refusal: retry within a budget.  Every other error
#: fails at once — a genuine systemInfo failure must never spin.
SYSTEMINFO_TRANSIENT_MARKERS: tuple[str, ...] = ("discovered appliance",)
SYSTEMINFO_RETRY_BUDGET_S = 300.0
SYSTEMINFO_RETRY_INTERVAL_S = 15.0

#: Poll cadence for the upgrade task (image download + install + reboot
#: of an HA pair takes tens of minutes live).
_POLL_SECONDS = 30
_POLL_LIMIT = 90  # ~45 minutes, then a legible timeout


def build_upgrade_plan(ctx: BuildContext) -> dict[str, Any]:
    """The dry-run plan: the pinned target and the ordering rationale."""
    target = str(ctx.manifest.get("ecos_version") or "").strip()
    return {
        "target_ecos": target or None,
        "build_time_nePks": {app: ctx.ne_pk(app) for app in ctx.appliances},
        "mode": (
            "skip — no ecos_version pinned in the manifest"
            if not target else
            "GET /systemInfo per appliance -> GET /release -> POST "
            "/upgradeAppliances/downloadLink -> POST /upgradeAppliances "
            "(portal image, install_reboot) -> poll /action/status -> "
            "post-verify /systemInfo"
        ),
        "ordering": "upgraded when the appliances first come online "
                    "(managed after orch_group), BEFORE the preconfig / "
                    "deployment apply (orch_deploy)",
        "install_option": "install_reboot",
    }


def _release_entry(payload: Any, target: str) -> dict[str, Any] | None:
    """The ``vxoabuilds`` entry whose ``version`` equals *target*."""
    rows = []
    if isinstance(payload, dict):
        inner = payload.get("vxoabuilds")
        if isinstance(inner, list):
            rows = inner
    for row in rows:
        if isinstance(row, dict) and str(row.get("version")) == target:
            return row
    return None


def _system_version(payload: Any) -> str:
    """``releaseWithoutPrefix`` of a ``GET /systemInfo`` payload."""
    if isinstance(payload, dict):
        version = payload.get("releaseWithoutPrefix")
        if isinstance(version, str) and version.strip():
            return version.strip()
    return ""


def _client_key(payload: Any) -> str:
    """The dispatch guid from ``POST /upgradeAppliances``.

    [Live calibration 2026-12-09, ORO1] the orch replies a JSON OBJECT —
    ``{"clientKey": "00dfd3f2-…"}`` — while the raw-text fallback also
    accepts a bare-string reply.  A 200 without a guid is still refused
    (the stage cannot poll a task it cannot address).
    """
    if isinstance(payload, str):
        return payload.strip()
    if isinstance(payload, dict):
        value = payload.get("clientKey")
        if isinstance(value, str):
            return value.strip()
    return ""


def _task_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize ``GET /action/status`` to its task-row list."""
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    return []


def _tasks_complete(rows: list[dict[str, Any]]) -> bool:
    return bool(rows) and all(
        bool(row.get("completionStatus")) for row in rows)


def _task_failure(rows: list[dict[str, Any]]) -> str | None:
    for row in rows:
        status = str(row.get("taskStatus") or "")
        if status in ("FAILED", "ERROR", "CANCELLED"):
            return str(row.get("result") or status)
        # [Live calibration 2026-12-09, ORO1 clientKey 00dfd3f2…] the
        # orch reports a FAILED upgrade as taskStatus "COMPLETED" with
        # completionStatus FALSE and the failure text in ``result`` —
        # without this arm the poll spins to expiry on a dead task.
        if (status == "COMPLETED"
                and not bool(row.get("completionStatus"))):
            return str(row.get("result") or "completed without success")
    return None


def _call(io: StageIO, method: str, path: str, **kwargs: Any) -> Any:
    return io.call(STAGE, "orch", method, path, **kwargs)


def _system_info_with_settle(io: StageIO, appliance: Appliance,
                             ne_pk: str) -> Any:
    """``GET /systemInfo?nePk=…``, settling through the just-approved race.

    Each attempt is ledger-recorded (``io.call`` records before it
    raises), so the full retry history rides the report's call log.
    Raises the underlying :class:`~pipeline.http.HttpCallError` for any
    non-transient failure, or a legible :class:`ValueError` when the
    budget expires on the settle marker alone.
    """
    from ..http import HttpCallError

    deadline = time.monotonic() + SYSTEMINFO_RETRY_BUDGET_S
    while True:
        try:
            return _call(io, "GET", "/systemInfo",
                          params={"nePk": ne_pk})
        except HttpCallError as exc:
            text = str(exc).lower()
            if not any(marker in text for marker in
                       SYSTEMINFO_TRANSIENT_MARKERS):
                raise
            if time.monotonic() >= deadline:
                raise ValueError(
                    f"GET /systemInfo for {appliance} ({ne_pk}) kept "
                    f"failing for {SYSTEMINFO_RETRY_BUDGET_S:.0f}s with "
                    f"the just-approved settle error ({exc}) — the orch "
                    "never finished reconciling the box out of "
                    "'discovered'. Check the orch's portal relay to the "
                    "box, then re-run (idempotent: boxes already at the "
                    "target are skipped)"
                ) from exc
            time.sleep(SYSTEMINFO_RETRY_INTERVAL_S)


def _reconcile_ne_pks(ctx: BuildContext, io: StageIO
                      ) -> tuple[dict[Appliance, str], list[dict[str, Any]]]:
    """The chunk-4 two-list join (same contract as every orch stage)."""
    rows = _approved_rows(io.call(STAGE, "orch", "GET", "/appliance/approved"))
    appliance_rows = _approved_rows(
        io.call(STAGE, "orch", "GET", "/appliance"))
    ne_pks: dict[Appliance, str] = {}
    detail: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        hostname = ctx.hostnames[appliance]
        row = _match_approved(rows, hostname)
        match_field = "hostname"
        if row is None:
            row = _match_approved_by_tag(rows, ctx.expected_tags[appliance])
            match_field = "tag" if row is not None else "hostname"
        if row is None:
            seen = ", ".join(sorted(
                {_row_hostname(other) or "<no hostname>"
                 for other in rows})) or "<empty>"
            raise ValueError(
                f"appliance {appliance} (hostname {hostname!r}, tag "
                f"{ctx.expected_tags[appliance]!r}) not found in GET "
                f"/appliance/approved — matched by HOSTNAME then TAG, "
                f"never by order; the upgrade cannot be addressed to a "
                f"guessed nePk; approved rows show: {seen}"
            )
        ne_pk = _row_ne_pk(row)
        if ne_pk is None:
            ne_pk = _tree_ne_pk(appliance_rows, row, hostname)
        if ne_pk is None:
            raise ValueError(
                f"approved row for {appliance} (hostname "
                f"{_row_hostname(row)!r}) carries no nePk-looking id and "
                f"no GET /appliance row joins on that hostname — refusing "
                "to upgrade a guessed nePk"
            )
        ne_pks[appliance] = ne_pk
        detail.append({
            "appliance": appliance, "hostname": hostname,
            "match_field": match_field, "nePk": ne_pk,
            "build_time_nePk": ctx.ne_pk(appliance),
        })
    return ne_pks, detail


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """The stage gate: refusals become legible failed results.

    (Same wrapper contract as mist_site: the mapped error text rides
    the summary; io.call already recorded the failed attempt.)
    """
    from ..http import HttpCallError
    try:
        return _run_body(ctx, io)
    except (HttpCallError, ValueError) as exc:
        return StageResult(name=STAGE, ok=False,
                           artifacts=["appliance-upgrade.json"],
                           summary=f"{type(exc).__name__}: {exc}")


def _run_body(ctx: BuildContext, io: StageIO) -> StageResult:
    artifacts = ["appliance-upgrade.json"]
    plan = build_upgrade_plan(ctx)
    target = plan["target_ecos"] or ""

    if io.dry_run:
        io.write_json("appliance-upgrade.json", plan)
        return StageResult(
            name=STAGE, ok=True, artifacts=artifacts,
            summary=f"plan: {plan['mode']}",
        )

    if not target:
        io.write_json("appliance-upgrade.json", plan)
        return StageResult(
            name=STAGE, ok=True, artifacts=artifacts,
            summary="no ecos_version pinned in the manifest — skipped",
        )

    # ---- 1. reconcile + current versions --------------------------------
    ne_pks, ne_pk_detail = _reconcile_ne_pks(ctx, io)
    current: dict[Appliance, str] = {}
    stale: list[Appliance] = []
    for appliance in ctx.appliances:
        version = _system_version(
            _system_info_with_settle(io, appliance, ne_pks[appliance]))
        current[appliance] = version
        if version != target:
            stale.append(appliance)
    if not stale:
        detail = {
            "target_ecos": target, "ne_pk": {"appliances": ne_pk_detail},
            "current": current, "upgraded": False,
            "skip_reason": f"every appliance already runs {target}",
        }
        io.write_json("appliance-upgrade.json", detail)
        return StageResult(
            name=STAGE, ok=True, artifacts=artifacts,
            summary=f"every appliance already runs {target} (no upgrade)",
        )

    # ---- 2. portal image entry + one-time download token -----------------
    entry = _release_entry(_call(io, "GET", "/release"), target)
    if entry is None or not str(entry.get("imageId") or "").strip():
        raise ValueError(
            f"GET /release carries no vxoabuilds entry for version "
            f"{target!r} — refusing to upgrade to an unknown image"
        )
    image_id = str(entry["imageId"]).strip()
    token = _call(io, "POST", "/upgradeAppliances/downloadLink",
                  json={"applianceImageId": image_id})
    if not isinstance(token, str) or not token.strip():
        raise ValueError(
            f"POST /upgradeAppliances/downloadLink returned no portal "
            f"download token for image {image_id!r} — the token value is "
            "never recorded, so re-run fetches a FRESH one"
        )

    # ---- 3. dispatch the upgrade (install + reboot) ----------------------
    payload = _call(io, "POST", "/upgradeAppliances", json={
        "nePks": [ne_pks[app] for app in stale],
        "version": target,
        "installOption": "install_reboot",
        "fromPortal": True,
        "usingUrl": False,
        "randomString": token.strip(),  # transit only — never recorded
    })
    guid = _client_key(payload)
    if not guid:
        raise ValueError(
            f"POST /upgradeAppliances returned no clientKey guid (reply "
            f"shape: {type(payload).__name__}) — cannot poll the upgrade "
            "task; inspect the orch action log"
        )

    # ---- 4. poll the task rows until every stale box is done --------------
    rows: list[dict[str, Any]] = []
    for _ in range(_POLL_LIMIT):
        rows = _task_rows(_call(io, "GET", "/action/status",
                                params={"key": guid}))
        if _tasks_complete(rows):
            break
        failure = _task_failure(rows)
        if failure:
            raise ValueError(
                f"upgrade task {guid} FAILED: {failure} — inspect the "
                f"orch action log and re-run (a fresh download token is "
                f"fetched every run)"
            )
        time.sleep(_POLL_SECONDS)
    else:
        raise ValueError(
            f"upgrade task {guid} did not complete within "
            f"{_POLL_LIMIT * _POLL_SECONDS} seconds — re-run resumes "
            f"once the boxes settle (idempotent: boxes at the target "
            f"are skipped)"
        )

    # ---- 5. post-verify the release --------------------------------------
    after: dict[Appliance, str] = {}
    for appliance in stale:
        version = _system_version(
            _system_info_with_settle(io, appliance, ne_pks[appliance]))
        after[appliance] = version
        if version != target:
            raise ValueError(
                f"appliance {appliance} ({ne_pks[appliance]}) still runs "
                f"{version or '<unknown>'} after the upgrade task "
                f"reported complete — expected {target}"
            )

    detail = {
        "target_ecos": target,
        "ne_pk": {"appliances": ne_pk_detail},
        "current": current, "after": after,
        "upgraded": True, "guid": guid,
        "image_id": image_id,
        "install_option": "install_reboot",
        "token_recorded": False,
    }
    io.write_json("appliance-upgrade.json", detail)
    upgraded = ", ".join(f"{app} -> {target}" for app in stale)
    return StageResult(
        name=STAGE, ok=True, artifacts=artifacts,
        summary=f"upgraded {len(stale)} appliance(s) to {target} "
                f"({upgraded})",
    )
