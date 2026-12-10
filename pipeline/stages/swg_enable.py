"""Stage — ``swg_enable``: HPE SSE association, so the orch builds SWG tunnels.

[Greg directive 2026-12-09] "when I check HPESSE enable in the
interface, it should automatically build those SWG tunnels" — the
manifest/UI flag ``hpe_sse: true`` now drives ONE automated write; no
manual UI work.  The site-code half of that directive shipped as PR
#101 (``preconfig applianceInfo.site`` = ``ctx.code``).

Sits after ``orch_extras`` (it needs reconciled nePks plus the deployed
WAN interfaces the orch already knows about) and joins
``LANE_ZTP_ONLY_STAGES`` — the wizard lane's golden 9-stage run stays
byte-identical; a manifest without ``hpe_sse`` (or ``false``) skips this
stage entirely with ZERO HTTP calls.

Live-verified API facts (lab orchestrator, 2026-12-09 — no guessing):

- **Enablement is ONE write**: ``POST …/axis/applianceAssociation`` with
  body ``{"enabled": [{"nePk": "<id>.NE", "priority": 1,
  "lastUpdateTime": <epoch_ms>}, …]}``.
- **The list is ORG-WIDE** — the same path GETs today's 7 rows (14-20.NE:
  Towson, Yoder, Sunnyvale, Spring).  This stage therefore
  **read-merge-write**: fetch the current rows, append the SITE's nePks
  (priority 1, ``lastUpdateTime`` = now in ms) and POST the UNION.  It
  never posts a list that drops another site's entries — the existing
  rows ride back verbatim, including their ``lastUpdateTime``.
- Duplicate nePks are merged server-side (priority 1 wins), so posting
  the union is safe; an already-associated site takes the fast path and
  posts nothing.
- After the association the ORCH's own orchestration (async, its
  ``pollingInterval`` cycle) builds the SWG location
  ``<SITE_CODE>_gtwan`` plus one IPsec tunnel per WAN interface label —
  so an empty ``locations`` readback right after the write is
  EXPECTED ("orchestration pending"), never a failure.
- The org-global config (``interfaces`` / ``tunnelSettings`` / ``ipsla``
  / subscription) is baseline — this stage READS
  ``GET …/axis/interfaces`` only to record whether labels are
  configured, and flags an empty/unset read in the artifact instead of
  silently configuring anything.
- Subscription preflight: ``GET …/axis/connectivity`` must answer
  ``{"connectivity": 1}`` — subscription state is a human/baseline item,
  so a not-connected orch fails legibly BEFORE any write.
- Verification read: ``POST …/axis/locations`` with a **bare JSON
  array** of nePks (``["21.NE","22.NE"]``) answers one row per
  appliance+WAN label (``locationName``/``tunnelId``/``popIps``);
  appliances without SWG config simply VANISH from the result.  Any
  other body shape is a bare 500.

Every request travels through the stage ``io.call`` transport (the
stage never builds a URL and never reads env), and the dry-run path
makes no calls at all.
"""
from __future__ import annotations

import time
from typing import Any

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult
# The landed chunk-4/6/7 reconciliation pattern — helpers imported, never
# copied (a missing row must refuse BEFORE the association write: the
# build-time 19/20.NE guesses are not this site's live nePks).
from .orch_deploy import (
    _approved_rows,
    _match_approved,
    _match_approved_by_tag,
    _row_hostname,
    _row_ne_pk,
    _tree_ne_pk,
)
# The verified ``.enabled`` envelope reader — a missing envelope is a
# LOUD refusal, never a blind POST over rows the merge must preserve.
from .orch_extras import _sse_enabled

STAGE = "swg_enable"

ASSOCIATION_PATH = "/thirdPartyServices/axis/applianceAssociation"
CONNECTIVITY_PATH = "/thirdPartyServices/axis/connectivity"
INTERFACES_PATH = "/thirdPartyServices/axis/interfaces"
LOCATIONS_PATH = "/thirdPartyServices/axis/locations"

#: [Live 2026-12-10, run 1e346a72] the SSE connectivity read OSCILLATES
#: (the run saw 2 mid-lane; 1 minutes later) — the preflight settles
#: within this budget instead of failing a green run on the race.
SSE_CONNECTIVITY_BUDGET_S = 180.0
SSE_CONNECTIVITY_INTERVAL_S = 15.0

#: The SWG location prefix the orch derives from the site CODE
#: (``ctx.code``) — ORO1's location is ``ORO1_gtwan``.
GTWAN_SUFFIX = "_gtwan"


def sse_enabled(ctx: BuildContext) -> bool:
    """The manifest/UI gate — absent or false means "skip, zero calls"."""
    return bool(ctx.manifest.get("hpe_sse"))


def build_plan(ctx: BuildContext) -> dict[str, Any]:
    """The dry-run artifact: what execute would do, and nothing more."""
    return {
        "stage": STAGE,
        "hpe_sse": sse_enabled(ctx),
        "site": ctx.code,
        "build_time_nePks": {app: ctx.ne_pk(app) for app in ctx.appliances},
        "mode": (
            "skip — hpe_sse is not enabled in the manifest (no calls)"
            if not sse_enabled(ctx) else
            "GET /thirdPartyServices/axis/connectivity (preflight) -> "
            "reconcile nePks -> GET " + ASSOCIATION_PATH + " -> read-merge-"
            "write POST the UNION (site rows appended, every other site's "
            "rows preserved verbatim) -> GET " + INTERFACES_PATH +
            " (record only) -> POST " + LOCATIONS_PATH + " (bare nePk list)"
        ),
        "gtwan_location": f"{ctx.code}{GTWAN_SUFFIX}",
        "ordering": "after orch_extras (reconciled nePks + deployed WAN "
                    "interfaces); the orch's own poll cycle builds the "
                    "SWG location and the IPsec tunnels asynchronously",
        "never": "no DELETE/disassociate path (removal stays an operator "
                 "decision); no org-global config write (interfaces / "
                 "tunnelSettings / ipsla / subscription are baseline)",
    }


def _call(io: StageIO, method: str, path: str, **kwargs: Any) -> Any:
    return io.call(STAGE, "orch", method, path, **kwargs)


def _reconcile_ne_pks(io: StageIO, ctx: BuildContext
                      ) -> tuple[dict[Appliance, str], dict[Appliance, str],
                                 str, list[dict[str, Any]]]:
    """The chunk-4 two-list join (hostname, then TAG — never by order,
    never by the build-time guess); a missing row refuses legibly BEFORE
    any write."""
    rows = _approved_rows(_call(io, "GET", "/appliance/approved"))
    appliance_rows = _approved_rows(_call(io, "GET", "/appliance"))
    ne_pks: dict[Appliance, str] = {}
    sources: dict[Appliance, str] = {}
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
                {_row_hostname(other) or "<no hostname>" for other in rows}
            )) or "<empty>"
            raise ValueError(
                f"appliance {appliance} (hostname {hostname!r}, tag "
                f"{ctx.expected_tags[appliance]!r}) not found in GET "
                f"/appliance/approved — matched by HOSTNAME then TAG, "
                f"never by order; the SSE association cannot be written "
                f"onto a guessed nePk; approved rows show: {seen}"
            )
        ne_pk = _row_ne_pk(row)
        if ne_pk is None:
            ne_pk = _tree_ne_pk(appliance_rows, row, hostname)
        if ne_pk is None:
            raise ValueError(
                f"approved row for {appliance} (hostname "
                f"{_row_hostname(row)!r}) carries no nePk-looking id and "
                f"no GET /appliance row joins on that hostname — refusing "
                f"to associate a guessed nePk"
            )
        build_time = ctx.ne_pk(appliance)
        source = "allocated" if ne_pk == build_time else "reconciled"
        ne_pks[appliance] = ne_pk
        sources[appliance] = source
        detail.append({
            "appliance": appliance,
            "hostname": hostname,
            "match_field": match_field,
            "nePk": ne_pk,
            "build_time_nePk": build_time,
            "nePk_source": source,
        })
    distinct = set(sources.values())
    aggregate = distinct.pop() if len(distinct) == 1 else "mixed"
    return ne_pks, sources, aggregate, detail


def merge_association(current: list[Any], site_pks: list[str],
                      now_ms: int) -> tuple[list[dict[str, Any]], list[str]]:
    """Read-merge-write: existing rows VERBATIM (rows and
    ``lastUpdateTime`` untouched) + the site's missing nePks.

    Returns (the union to POST, the nePks actually appended).  Other
    sites' entries are never dropped — the safety property this stage
    exists to hold.
    """
    union: list[dict[str, Any]] = [
        dict(row) for row in current if isinstance(row, dict)
    ]
    known = {str(row.get("nePk")) for row in union}
    added: list[str] = []
    for pk in site_pks:
        if pk in known:
            continue
        union.append({"nePk": pk, "priority": 1, "lastUpdateTime": now_ms})
        known.add(pk)
        added.append(pk)
    return union, added


def _interfaces_info(payload: Any) -> dict[str, Any]:
    """Record-only read of the org-global axis interfaces.

    The shape is not part of this stage's contract (org-global
    baseline, already configured fleet-wide) — the stage only records
    whether anything is configured, and FLAGS an empty/unset read
    instead of ever writing it.
    """
    rows: Any = None
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, dict):
        rows = next((value for value in payload.values()
                     if isinstance(value, list)), None)
    configured = isinstance(rows, list) and len(rows) > 0
    info: dict[str, Any] = {
        "path": INTERFACES_PATH,
        "read_only": True,
        "configured": configured,
        "row_count": len(rows) if isinstance(rows, list) else None,
    }
    if not configured:
        info["flag"] = (
            "axis interfaces read back empty/unset — org-global config "
            "(interfaces/tunnelSettings/ipsla/subscription) is baseline "
            "and was NOT written; flag for the operator"
        )
        info["payload"] = payload
    return info


def _location_rows(payload: Any) -> list[dict[str, Any]]:
    """``POST …/axis/locations`` -> its row list; anything else is a
    loud refusal (the route answers a bare array — a scalar/envelope is
    not a readback any tunnel state could be reported from)."""
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    raise ValueError(
        f"POST {LOCATIONS_PATH} returned an unreadable shape "
        f"({type(payload).__name__}) — refusing to report tunnel state "
        f"from a shape it cannot read"
    )


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write ``swg-enable.json`` (plan, then the live detail).

    Flag OFF (absent/``false``) short-circuits BEFORE anything touches
    the transport — zero HTTP calls, no artifact.
    """
    if not sse_enabled(ctx):
        return StageResult(
            STAGE, True, [],
            "hpe_sse not enabled in the manifest — SWG enable skipped "
            "(zero calls)",
        )

    artifact = io.write_json("swg-enable.json", build_plan(ctx))
    if io.dry_run:
        return StageResult(
            STAGE, True, [artifact],
            f"plan: associate {len(ctx.appliances)} appliance(s) with HPE "
            f"SSE (location {ctx.code}{GTWAN_SUFFIX})",
        )

    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded the failed attempt in the ledger (or
        # nothing dispatched at all — a pre-call gate); the error text
        # rides the summary, the plan artifact stays on disk.
        return StageResult(STAGE, False, [artifact],
                           f"{type(exc).__name__}: {exc}")
    io.write_json("swg-enable.json", detail)
    return StageResult(STAGE, True, [artifact], _execute_summary(detail))


def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """The live lane: preflight -> reconcile -> read-merge-write -> the
    locations readback.  Every request goes through :meth:`StageIO.call`.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already in the
    ledger) or :class:`ValueError` (legible gate failure).
    """
    # ---- 1. connectivity preflight (subscription is baseline) ----------
    # [Live 2026-12-10, run 1e346a72] the SSE link OSCILLATES: the run
    # read {"connectivity": 2} mid-lane and failed while the same
    # endpoint answered 1 minutes later — the not-connected state is
    # transient churn (the SSE agent's reconnect cycle), the same
    # settle-race class as the systemInfo/approve-relay reads.  A
    # KNOWN not-connected VALUE settles within a budget; an unreadable
    # payload (no int connectivity key) fails fast.
    def _value(payload: Any) -> int | None:
        if (isinstance(payload, dict)
                and isinstance(payload.get("connectivity"), int)):
            return payload["connectivity"]
        return None

    deadline = time.monotonic() + SSE_CONNECTIVITY_BUDGET_S
    connectivity = _call(io, "GET", CONNECTIVITY_PATH)
    while _value(connectivity) != 1:
        if _value(connectivity) is None or time.monotonic() >= deadline:
            raise ValueError(
                f"GET {CONNECTIVITY_PATH} answered "
                f"{connectivity!r} — the HPE SSE subscription/orchestrator is "
                f"not connected (connectivity must be 1).  The subscription is "
                f"an org-global human/baseline item — fix it there, then "
                f"re-run (nothing was written)"
            )
        time.sleep(SSE_CONNECTIVITY_INTERVAL_S)
        connectivity = _call(io, "GET", CONNECTIVITY_PATH)

    # ---- 2. nePk reconciliation (before any association write) --------
    ne_pks, sources, aggregate, ne_pk_detail = _reconcile_ne_pks(io, ctx)
    site_pks = [ne_pks[app] for app in ctx.appliances]

    # ---- 3. association: read-merge-write (the ONE enabling write) ------
    current = _sse_enabled(_call(io, "GET", ASSOCIATION_PATH))
    now_ms = int(time.time() * 1000)
    union, added = merge_association(current, site_pks, now_ms)
    if added:
        _call(io, "POST", ASSOCIATION_PATH, json={"enabled": union})
        association: dict[str, Any] = {
            "path": ASSOCIATION_PATH,
            "mode": "read-merge-write",
            "site_ne_pks": site_pks,
            "rows_before": len(current),
            "rows_after": len(union),
            "added": added,
            "posted": True,
            "preserved_other_sites": True,
            "preserved_lastUpdateTime": True,
            "lastUpdateTime_new_rows": now_ms,
        }
    else:
        association = {
            "path": ASSOCIATION_PATH,
            "mode": "read-merge-write",
            "site_ne_pks": site_pks,
            "rows_before": len(current),
            "rows_after": len(union),
            "added": [],
            "posted": False,
            "preserved_other_sites": True,
            "preserved_lastUpdateTime": True,
            "reason": "both site nePks already in the org-wide 'enabled' "
                      "list (fast path — no write)",
        }

    # ---- 4. interfaces: org-global read, record + flag only ------------
    interfaces = _interfaces_info(_call(io, "GET", INTERFACES_PATH))

    # ---- 5. locations readback (may be empty — orch builds async) ------
    rows = _location_rows(_call(io, "POST", LOCATIONS_PATH, json=list(site_pks)))
    names = [str(row.get("locationName") or "") for row in rows]
    gtwan = [name for name in names if name.endswith(GTWAN_SUFFIX)]
    locations: dict[str, Any] = {
        "path": LOCATIONS_PATH,
        "requested_ne_pks": site_pks,
        "row_count": len(rows),
        "location_names": names,
        "gtwan_rows": len(gtwan),
        "gtwan_location": f"{ctx.code}{GTWAN_SUFFIX}",
        "state": "deployed" if rows else "orchestration pending",
        "note": "the orch's poll cycle builds the SWG location "
                f"({ctx.code}{GTWAN_SUFFIX}) and the IPsec tunnels after "
                "the association — an empty readback right after the "
                "write is expected, never a failure",
        "rows": rows,
    }
    return {
        "stage": STAGE,
        "hpe_sse": True,
        "site": ctx.code,
        "nePk_source": aggregate,
        "ne_pk": {"match_field": "hostname", "appliances": ne_pk_detail},
        "connectivity": {"path": CONNECTIVITY_PATH, "connectivity": 1},
        "association": association,
        "interfaces": interfaces,
        "locations": locations,
    }


def _execute_summary(detail: Any) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    association = detail["association"]
    locations = detail["locations"]
    pks = ", ".join(association["site_ne_pks"])
    parts = [f"swg_enable for {pks} (nePk_source {detail['nePk_source']})"]
    if association["posted"]:
        parts.append(
            f"association: {association['rows_before']}->"
            f"{association['rows_after']} rows ({len(association['added'])} "
            f"added, other sites preserved)"
        )
    else:
        parts.append("association: already associated (no write)")
    if locations["row_count"]:
        parts.append(
            f"locations: {locations['row_count']} row(s) "
            f"({locations['gtwan_rows']} x {locations['gtwan_location']})"
        )
    else:
        parts.append(
            f"locations: 0 rows — {locations['gtwan_location']} "
            f"orchestration pending (not a failure)"
        )
    flag = detail["interfaces"].get("flag")
    if flag:
        parts.append("interfaces read empty/unset (flagged, not written)")
    return "; ".join(parts)
