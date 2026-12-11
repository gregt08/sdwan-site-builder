"""Stage — ``mac_assign``: ECOS interface-MAC assignment (the ZTP lane beat).

Extracted VERBATIM from ``orch_deploy`` (ZTP lane redesign, Greg 2026-12-11
— "preconfig does everything for the EC-Vs except MAC assignment, Mist and
SSE"): the preconfig YAML CANNOT carry ECOS MAC assignments, so the ZTP lane
needs this beat as its own stage.  ``orch_deploy`` imports the SAME function
back (one implementation, two callers), so the wizard lane's behaviour and
call order stay byte-identical.

Why the beat exists (live calibration 2026-12-08): hypervisor MACs alone
leave ECOS ``mac: "Unassigned"`` on every interface (21.NE live: all four
Unassigned with the pool ``availMACs`` untouched) and the HA/LAN silent — a
working site (13.NE) shows every ACTIVE interface carrying an
ECOS-assigned MAC and an empty pool.  The write
(skill appliance-lifecycle §Interface MAC assignment):

- ``GET /interfaceState?nePk=&cached=false`` — the read that names the
  Unassigned targets and the ``availMACs`` pool;
- ``POST /appliance/rest?nePk=&url=networkInterfaces`` with ``ifInfo``
  entries carrying ONLY the intended fields plus ``respAfterSet: true``;
- idempotent: every target already carrying an ECOS MAC -> ZERO writes;
- readback assert within :data:`MAC_SETTLE_BUDGET_S` (the write lands
  ASYNC — the immediate readback still shows Unassigned).

Targets are ``mgmt0`` plus the deployment's own distinct ifNames (ORO1:
lan0, wan0, wan1); the pool is consumed in that order — mgmt0=eth0,
lan0=eth1, wan0=eth2, wan1=eth3 — the same positional pattern the working
source consumed its pool in.  nePks are resolved by the SAME approved-rows
reconcile ``orch_deploy`` uses (HOSTNAME then TAG, never order, never the
build-time guess).

Approval wait (Greg 2026-12-11 — the lane move): this stage now runs
IMMEDIATELY after ``eve_start`` and BEFORE ``ecv_register``, so the
approved rows may not exist yet when it starts (approval rides the
orch's autoApply AT DISCOVERY — typically ~1-2 min after boot/phone-home
— and is independent of ``ecv_register``).  The execute path therefore
opens with a BOUNDED poll (:data:`APPROVAL_POLL_BUDGET_S` /
:data:`APPROVAL_POLL_INTERVAL_S`) that waits only for nePk EXISTENCE:
both appliances' tag-matched staged rows must carry a non-empty
``nepk`` that already appears in ``GET /appliance/approved``.
Row-content convergence (taskstatus / completionstatus / hostname /
site / IP / pin readbacks) stays ``ecv_register``'s gate — this wait
never duplicates it.  Reads only, so an already-approved re-run passes
on the FIRST iteration with zero extra writes and zero sleeps (re-run
doctrine), and the non-edge_ha skip still makes zero calls.

The MAC-derivation logic above is byte-identical to the orch_deploy code it
was extracted from; only the stage label on the ledger records differs
(callers pass their own ``stage=``).
"""
from __future__ import annotations

import re
import time
from typing import Any

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult
# The landed chunk-4 reconciliation pattern — helpers imported, never
# copied (a missing row must refuse BEFORE any write: the build-time
# 19/20.NE guesses are not this site's live nePks).  orch_deploy does NOT
# import this module at import time (its call site imports lazily), so the
# dependency stays one-directional.
from .orch_deploy import (
    _approved_rows,
    _match_approved,
    _match_approved_by_tag,
    _row_hostname,
    _row_ne_pk,
    _tree_ne_pk,
    build_deployment,
)

STAGE = "mac_assign"

#: ECOS MAC spelling — ``AA:BB:CC:DD:EE:FF`` (moved with the beat).
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")

#: MAC application is async (live 2026-12-08: a networkInterfaces write
#: shows Unassigned on the immediate readback and lands tens of seconds
#: later) — the verify readback retries within this budget.
MAC_SETTLE_BUDGET_S = 90.0
MAC_SETTLE_INTERVAL_S = 10.0

#: Approval wait (Greg 2026-12-11 — mac_assign moved AHEAD of
#: ecv_register, immediately after eve_start): approval rides the
#: orch's autoApply at DISCOVERY (~1-2 min after boot/phone-home), so
#: the stage opens with this bounded poll instead of assuming the
#: approved rows already exist.  Cadence/budget follow the discovery
#: poll rhythm (15 s) with a generous budget — two boxes can be
#: auto-applied serially, and each ``GET /appliance/discovered`` nudge
#: drains only ONE staged row from the autoApply queue.
APPROVAL_POLL_INTERVAL_S = 15.0
APPROVAL_POLL_BUDGET_S = 900.0


def _call(io: StageIO, stage: str, ne_pk_source: str, method: str,
          path: str, **kwargs: Any) -> Any:
    """``io.call`` with every record the call creates stamped
    ``nePk_source`` — success or typed error, the ledger is the evidence
    and the stamp rides it into ``report["calls"]`` (chunk-4 pattern).

    ``stage`` is the CALLER's stage label: orch_deploy's records keep
    saying ``orch_deploy`` (one beat, two lanes, no ledger drift).
    """
    before = len(io.calls)
    try:
        return io.call(stage, "orch", method, path, **kwargs)
    finally:
        for record in io.calls[before:]:
            record["nePk_source"] = ne_pk_source


def _assign_interface_macs(io: StageIO, ne_pk_source: str,
                           ctx: BuildContext, appliance: Appliance,
                           ne_pk: str, *, stage: str = STAGE) -> dict[str, Any]:
    """Phase 9 step 1 — assign the ECOS interface MACs.

    [Live calibration 2026-12-08] hypervisor MACs alone leave ECOS
    ``mac: "Unassigned"`` on every interface (21.NE live: all four
    Unassigned with the pool ``availMACs`` untouched) and the HA/LAN
    silent — a working site (13.NE) shows every ACTIVE interface
    carrying an ECOS-assigned MAC and an empty pool.  The write
    (skill appliance-lifecycle §Interface MAC assignment):
    ``POST /appliance/rest?nePk=&url=networkInterfaces`` with
    ``ifInfo`` entries carrying ONLY the intended fields plus
    ``respAfterSet: true``.

    Targets are ``mgmt0`` plus the deployment's own distinct ifNames
    (ORO1: lan0, wan0, wan1); the pool is consumed in that order —
    mgmt0=eth0, lan0=eth1, wan0=eth2, wan1=eth3 — the same positional
    pattern the working source consumed its pool in.  Idempotent: all
    targets already carrying MACs -> zero writes.
    """
    targets = ["mgmt0"]
    for mif in (build_deployment(ctx, appliance) or {}).get("modeIfs", []):
        name = str(mif.get("ifName") or "")
        if name and name not in targets:
            targets.append(name)

    state = _call(io, stage, ne_pk_source, "GET", "/interfaceState",
                  params={"nePk": ne_pk, "cached": "false"})
    if not isinstance(state, dict):
        raise ValueError(
            f"interfaceState readback for {appliance} ({ne_pk}) is not "
            f"a dict — cannot verify ECOS interface MACs"
        )
    info = {
        str(e.get("ifname")): e
        for e in (state.get("ifInfo") or [])
        if isinstance(e, dict)
    }
    missing = [t for t in targets
               if not _MAC_RE.match(str(info.get(t, {}).get("mac") or ""))]
    pool = [str(m) for m in (state.get("availMACs") or [])
            if _MAC_RE.match(str(m))]
    detail: dict[str, Any] = {
        "appliance": appliance, "nePk": ne_pk,
        "targets": targets, "assigned": not missing,
    }
    if not missing:
        detail["macs"] = {
            t: str(info.get(t, {}).get("mac")) for t in targets}
        detail["skip_reason"] = "every active interface already " \
                                "carries an ECOS MAC (zero writes)"
        return detail
    if len(pool) < len(missing):
        raise ValueError(
            f"cannot assign ECOS interface MACs for {appliance} "
            f"({ne_pk}): {len(missing)} interface(s) Unassigned "
            f"({', '.join(missing)}) but only {len(pool)} MAC(s) in "
            "the availMACs pool — the stage never guesses a MAC"
        )
    entries = []
    for i, name in enumerate(missing):
        current = info.get(name, {})
        entries.append({
            "ifname": name,
            "admin": bool(current.get("admin", True)),
            "mtu": int(current.get("mtu") or 1500),
            "mac": pool[i],
            "comboPortConfig": current.get("comboPortConfig") or 0,
        })
    _call(io, stage, ne_pk_source, "POST", "/appliance/rest",
          params={"nePk": ne_pk, "url": "networkInterfaces"},
          json={"ifInfo": entries, "respAfterSet": True}, timeout=300.0)
    # [Live calibration 2026-12-08] the appliance applies the write
    # ASYNC — the immediate readback still shows Unassigned (the first
    # live attempt refused on a readback taken sub-second after the
    # POST); a manual probe minutes later showed every interface
    # assigned.  Retry the verify within the settle budget.
    assigned = {e["ifname"]: e["mac"] for e in entries}
    deadline = time.monotonic() + MAC_SETTLE_BUDGET_S
    vinfo: dict[str, dict[str, Any]] = {}
    while True:
        verify = _call(io, stage, ne_pk_source, "GET", "/interfaceState",
                       params={"nePk": ne_pk, "cached": "false"})
        vinfo = {
            str(e.get("ifname")): e
            for e in ((verify or {}).get("ifInfo") or [])
            if isinstance(e, dict)
        }
        not_landed = [
            f"{name}: expected {mac}, readback "
            f"{vinfo.get(name, {}).get('mac') or 'Unassigned'}"
            for name, mac in assigned.items()
            if not _MAC_RE.match(str(vinfo.get(name, {}).get("mac") or ""))
            or str(vinfo[name]["mac"]).upper() != mac.upper()
        ]
        if not not_landed:
            break
        if time.monotonic() >= deadline:
            raise ValueError(
                f"ECOS interface MAC assignment for {appliance} "
                f"({ne_pk}) did not land within "
                f"{MAC_SETTLE_BUDGET_S:.0f}s: " + "; ".join(not_landed)
            )
        time.sleep(MAC_SETTLE_INTERVAL_S)
    detail.update({"assigned": True, "macs": assigned})
    return detail


# ------------------------------------------------------- execute helpers
def _wait_for_approval(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Bounded approval wait — nePk EXISTENCE only (Greg 2026-12-11).

    Why it exists: mac_assign moved IMMEDIATELY after ``eve_start`` and
    BEFORE ``ecv_register`` (the 2026-12-08 lesson: Unassigned MACs
    silently kill HA/LAN, so the MACs must land before the
    registration/gate phase).  Approval rides the orch's autoApply AT
    DISCOVERY — ~1-2 min after boot/phone-home and INDEPENDENT of
    ``ecv_register`` — so the approved rows may not exist yet when this
    stage starts.

    PASS per appliance: its tag/name-matched STAGED preconfig row carries
    a non-empty ``nepk`` AND that nePk is present in
    ``GET /appliance/approved``.  That is exactly the nePk existence the
    reconcile below needs — row-content convergence (taskstatus /
    completionstatus / hostname / site / IP / pin) stays
    ``ecv_register``'s gate and is deliberately NOT duplicated here.

    Reads only, so the fast path (everything already approved on the
    first iteration — every re-run) costs 2 reads, ZERO writes and ZERO
    sleeps.  While lagging, each iteration re-GETs
    ``/appliance/discovered`` — the documented nudge that drains ONE
    staged row from the orch's autoApply queue per refresh (ORO1
    2026-12-11 starvation evidence) — then sleeps
    :data:`APPROVAL_POLL_INTERVAL_S`.  Budget expiry raises a
    :class:`ValueError` NAMING the lagging box and its row.
    """
    from .ecv_register import (_match_staged_row, _staged_preconfig_rows,
                               _staged_row_ne_pk)

    deadline = time.monotonic() + APPROVAL_POLL_BUDGET_S
    attempts = 0
    detail: dict[str, Any] = {
        "budget_s": APPROVAL_POLL_BUDGET_S,
        "interval_s": APPROVAL_POLL_INTERVAL_S,
        "condition": ("both appliances' tag/name-matched staged rows carry "
                      "a non-empty nepk that appears in GET "
                      "/appliance/approved (nePk existence only — "
                      "row-content convergence stays ecv_register's gate)"),
        "nudge": ("while lagging every iteration re-GETs "
                  "/appliance/discovered — the read that drains the orch's "
                  "autoApply queue (one staged row per refresh)"),
        "appliances": [],
        "fast_path": False,
    }
    while True:
        attempts += 1
        approved_rows = _approved_rows(
            io.call(STAGE, "orch", "GET", "/appliance/approved"))
        approved_ne: set[str] = set()
        for row in approved_rows:
            ne_pk = _row_ne_pk(row)
            if ne_pk:
                approved_ne.add(ne_pk)
        staged = _staged_preconfig_rows(
            io.call(STAGE, "orch", "GET", "/gms/appliance/preconfiguration"))
        lagging: list[str] = []
        converged: list[dict[str, Any]] = []
        for appliance in ctx.appliances:
            hostname = ctx.hostnames[appliance]
            tag = ctx.expected_tags[appliance]
            row = _match_staged_row(staged, hostname, tag, "")
            if row is None:
                lagging.append(
                    f"{appliance} ({hostname}): no staged preconfig row "
                    f"matched by name/tag (staged rows: {len(staged)})"
                )
                continue
            row_ne = _staged_row_ne_pk(row)
            if not row_ne:
                lagging.append(
                    f"{appliance} ({hostname}): staged row "
                    f"{row.get('id')!r} nepk is still empty (autoApply has "
                    "not landed the row yet)"
                )
                continue
            if row_ne not in approved_ne:
                lagging.append(
                    f"{appliance} ({hostname}): staged row applied nePk "
                    f"{row_ne} is not in GET /appliance/approved yet"
                )
                continue
            converged.append({
                "appliance": appliance,
                "hostname": hostname,
                "tag": tag,
                "nePk": row_ne,
                "staged_row_id": row.get("id"),
            })
        if not lagging:
            break
        if time.monotonic() >= deadline:
            raise ValueError(
                f"mac_assign approval wait expired after "
                f"{APPROVAL_POLL_BUDGET_S:.0f}s ({attempts} iteration(s)) "
                f"waiting for the autoApply/approval of: "
                + "; ".join(lagging)
            )
        # nudge FIRST (documented side effect: drains autoApply), then
        # sleep — the apply lands while this iteration waits.
        io.call(STAGE, "orch", "GET", "/appliance/discovered")
        time.sleep(APPROVAL_POLL_INTERVAL_S)
    detail["iterations"] = attempts
    detail["fast_path"] = attempts == 1
    detail["appliances"] = converged
    return detail


def _reconcile_ne_pks(io: StageIO, ctx: BuildContext
                      ) -> tuple[dict[Appliance, str], dict[Appliance, str],
                                 list[dict[str, Any]]]:
    """nePk reconciliation from ``GET /appliance/approved`` — the SAME
    approved-rows reconcile ``orch_deploy`` uses (chunk-4 pattern):
    HOSTNAME first, TAG second, never order, never the build-time guess.
    A missing row refuses BEFORE any write."""
    rows = _approved_rows(io.call(STAGE, "orch", "GET", "/appliance/approved"))
    appliance_rows = _approved_rows(
        io.call(STAGE, "orch", "GET", "/appliance"))
    ne_pks: dict[Appliance, str] = {}
    sources: dict[Appliance, str] = {}
    detail: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        hostname = ctx.hostnames[appliance]
        row = _match_approved(rows, hostname)
        match_source = "hostname"
        if row is None:
            tag = ctx.expected_tags[appliance]
            row = _match_approved_by_tag(rows, tag)
            match_source = "tag" if row is not None else "hostname"
        if row is None:
            seen = ", ".join(sorted(
                {_row_hostname(other) or "<no hostname>" for other in rows}
            )) or "<empty>"
            raise ValueError(
                f"appliance {appliance} (hostname {hostname!r}, tag "
                f"{ctx.expected_tags[appliance]!r}) not found in GET "
                f"/appliance/approved — matched by HOSTNAME then TAG, "
                f"never by order; the interface-MAC write cannot land on "
                f"a guessed nePk; approved rows show: {seen}"
            )
        ne_pk = _row_ne_pk(row)
        if ne_pk is None:
            ne_pk = _tree_ne_pk(appliance_rows, row, hostname)
        if ne_pk is None:
            raise ValueError(
                f"approved row for {appliance} (hostname "
                f"{_row_hostname(row)!r}) carries no nePk-looking id and "
                f"no GET /appliance row joins on that hostname — refusing "
                f"to assign MACs onto a guessed nePk"
            )
        build_time = ctx.ne_pk(appliance)
        source = "allocated" if ne_pk == build_time else "reconciled"
        ne_pks[appliance] = ne_pk
        sources[appliance] = source
        detail.append({
            "appliance": appliance,
            "hostname": hostname,
            "matched_by": match_source,
            "nePk": ne_pk,
            "build_time_nePk": build_time,
            "nePk_source": source,
        })
    return ne_pks, sources, detail


def build_plan(ctx: BuildContext) -> dict[str, Any]:
    """The dry-run artifact: what execute would do, and nothing more."""
    return {
        "stage": STAGE,
        "site": ctx.code,
        "deployment_type": str(ctx.manifest.get("deployment_type") or ""),
        "edge_ha": bool(ctx.is_edge_ha),
        "build_time_nePks": {app: ctx.ne_pk(app) for app in ctx.appliances},
        "mode": (
            "skip — not edge_ha (orch_deploy's original gate: the beat "
            "only ever ran for the HA pair; zero calls)"
            if not ctx.is_edge_ha else
            "APPROVAL WAIT: GET /appliance/approved + GET "
            "/gms/appliance/preconfiguration until BOTH staged rows carry "
            "a nepk that appears in the approved list (nudge GET "
            "/appliance/discovered only while lagging) -> "
            "GET /appliance/approved + GET /appliance (nePk reconcile) -> "
            "per appliance: GET /interfaceState (read) -> POST "
            "/appliance/rest?nePk=&url=networkInterfaces when a target is "
            "Unassigned -> GET /interfaceState (readback assert)"
        ),
        "approval_wait": (
            {"budget_s": APPROVAL_POLL_BUDGET_S,
             "interval_s": APPROVAL_POLL_INTERVAL_S,
             "condition": ("both appliances' tag/name-matched staged rows "
                           "carry a non-empty nepk that appears in GET "
                           "/appliance/approved — nePk existence only; "
                           "row-content convergence stays ecv_register's "
                           "gate"),
             "nudge": ("while lagging: GET /appliance/discovered (drains "
                       "ONE staged row from the autoApply queue per "
                       "refresh)"),
             "fast_path": "first-iteration pass = 2 reads, 0 writes, "
                          "0 sleeps (re-run doctrine)"}
            if ctx.is_edge_ha else
            "skip — not edge_ha (the approval wait only ever ran for the "
            "HA pair; zero calls)"
        ),
        "why": ("preconfig YAML cannot carry ECOS MAC assignments (Greg, "
                "2026-12-11); 2026-12-08 live evidence: Unassigned MACs "
                "silence HA/LAN"),
        "never": "never guesses a MAC — the availMACs pool must hold one "
                 "MAC per Unassigned target",
    }


def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Live calls for this stage; every request goes through
    :meth:`StageIO.call` — the stage never reads env and never constructs
    a URL itself.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded
    in the ledger) or :class:`ValueError` (legible gate failure).
    Call order: the approval wait (``GET /appliance/approved`` + ``GET
    /gms/appliance/preconfiguration`` per iteration, ``GET
    /appliance/discovered`` nudge only while lagging) -> ``GET
    /appliance/approved`` -> ``GET /appliance`` -> per appliance: ``GET
    /interfaceState`` [-> POST networkInterfaces -> ``GET
    /interfaceState`` readback].
    """
    if not ctx.is_edge_ha:
        return {
            "stage": STAGE,
            "skipped": "not edge_ha — orch_deploy's original gate; the "
                       "MAC beat only ever ran for the HA pair (zero "
                       "calls)",
            "ne_pk": {"appliances": []},
            "interface_macs": [],
        }
    # [Greg 2026-12-11] FIRST: the stage now runs before ecv_register,
    # so approval may not have happened yet — wait for nePk existence
    # (the only thing the reconcile below needs) before any read of the
    # approved rows is trusted.  Reads only; already-approved re-runs
    # pass here with zero writes and zero sleeps.
    approval = _wait_for_approval(ctx, io)
    ne_pks, sources, ne_pk_detail = _reconcile_ne_pks(io, ctx)
    mac_detail: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        mac_detail.append(_assign_interface_macs(
            io, sources[appliance], ctx, appliance, ne_pks[appliance]))
    return {
        "stage": STAGE,
        "site": ctx.code,
        "approval_wait": approval,
        "ne_pk": {"match_field": "hostname", "appliances": ne_pk_detail},
        "interface_macs": mac_detail,
    }


def _execute_summary(detail: dict[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    if detail.get("skipped"):
        return detail["skipped"]
    entries = detail["ne_pk"]["appliances"]
    pks = ", ".join(str(entry["nePk"]) for entry in entries)
    sources = {str(entry["nePk_source"]) for entry in entries}
    source_note = sources.pop() if len(sources) == 1 else "mixed"
    parts = [f"interface MACs for {pks} (nePk_source {source_note})"]
    wait = detail.get("approval_wait") or {}
    if wait:
        if wait.get("fast_path"):
            parts.append("approval wait: both staged rows already carry a "
                         "nepk in the approved list (first-iteration "
                         "pass)")
        else:
            parts.append(
                f"approval wait converged after {wait.get('iterations')} "
                f"poll(s)"
            )
    assigned = [d for d in detail["interface_macs"] if d.get("assigned")]
    written = [d for d in assigned if "skip_reason" not in d]
    fast = [d for d in assigned if "skip_reason" in d]
    if written:
        parts.append(
            f"assigned: {', '.join(d['appliance'] for d in written)} "
            "(readback asserted)"
        )
    if fast:
        parts.append(
            f"already assigned (zero writes): "
            f"{', '.join(d['appliance'] for d in fast)}"
        )
    return "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write ``mac-assign.json`` (plan, then the live detail)."""
    plan_artifact = io.write_json("mac-assign.json", build_plan(ctx))
    if io.dry_run:
        return StageResult(
            STAGE, True, [plan_artifact],
            f"plan: ECOS interface MAC assignment for {len(ctx.appliances)} "
            f"appliance(s) ({'edge_ha' if ctx.is_edge_ha else 'not edge_ha'})",
        )

    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded the failed attempt in the ledger (or
        # nothing dispatched at all — a pre-call gate); the error text
        # rides the summary, the plan artifact stays on disk.
        return StageResult(STAGE, False, [plan_artifact],
                           f"{type(exc).__name__}: {exc}")
    io.write_json("mac-assign.json", detail)
    return StageResult(STAGE, True, [plan_artifact], _execute_summary(detail))
