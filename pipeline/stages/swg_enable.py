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
- **Business-Intent-Overlay association (readback-gated ensure, folded
  in 2026-12-12)** — the ``preconfig_ztp`` lane dropped ``orch_extras``
  with it, and orch_extras' ``POST /gms/overlays/association`` write
  went with it.  Live build db8f1479 (site ORO1) then died on verify's
  ``orch-tunnels`` check: ``GET /gms/rest/gms/overlays/association``
  showed overlay ``5`` with NEITHER Orono nePk, while overlays 1-4 had
  both.  This stage now re-reads that map AFTER nePk reconciliation and
  POSTs ONLY the missing ``(nePk, overlayId)`` pairs — the endpoint
  answers **HTTP 204 with an empty body** (never JSON-parsed) — then
  re-reads and records the per-overlay assigned/missing counts as the
  stage's evidence.  Fast path: nothing missing = zero POSTs.  A pair
  still missing after the bounded settle fails the stage legibly.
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
from typing import Any, Mapping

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
# [2026-12-11, "orch_extras left the lane"] the adv-sec license-grant
# beat FOLDS INTO THIS STAGE — every operand is orch_extras' own, single
# source: the proven per-appliance body + route builder, the
# licenseRequest readback gate, and the portal's ~15-minute settle
# rhythm.  [ROUTE NOTE] orch_extras' module docstring still names the
# account-level ``POST /license/portal/appliance/ec/account/license?nePk=``
# — that two-step was DISPROVEN live (2026-12-08, run 0a54e125: both
# POSTs answered 200 while the license readback never moved).
# ``build_license_grant``'s route — ``POST /license/portal/ec?nePk=``
# (pyedgeconnect ``change_appliance_license``) — is the one live-proven
# to flip it, so this stage reuses the builder VERBATIM.
from .orch_extras import (
    _LICENSE_SETTLE_ATTEMPTS as LICENSE_SETTLE_ATTEMPTS,
    _LICENSE_SETTLE_INTERVAL_S as LICENSE_SETTLE_INTERVAL_S,
    _LICENSE_STAGE_PATH as LICENSE_STAGE_PATH,
    _license_rows,
    _license_staged,
    _match_license_row,
    build_license_desired_fx,
    build_license_grant,
)
# [2026-12-12, "orch_extras left the lane"] the OVERLAY-ASSOCIATION beat
# folds in beside the license beat — same provenance: orch_extras'
# verified readback reader (``_overlay_map`` — the ``{"1": [nePk…]}``
# shape it was calibrated against), its ``OVERLAY_IDS`` 1-5, and its
# builder for the ROUTE.  The POST BODY is NOT ``build_overlay_association``
# output: that reads ``ctx.ne_pks`` (the run-start build-time guesses),
# while this stage posts the RECONCILED nePks — so the pairs are built
# from the reconciled list, in the builder's own overlay-major order.
from .orch_extras import OVERLAY_IDS, _overlay_map, build_overlay_association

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

#: [2026-12-12, overlay ensure] bounded readback settle: the orch
#: applies the overlay association on its own poll cycle, so the first
#: readback after the POST can still miss the pairs (the same async
#: class as the SWG location readback).  4 reads / 3 x 20s = ~60s of
#: budget before the stage refuses — bounded, never an open-ended poll.
OVERLAY_SETTLE_ATTEMPTS = 4
OVERLAY_SETTLE_INTERVAL_S = 20.0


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
            "reconcile nePks -> GET /gms/overlays/association "
            "(readback-gated ensure: POST only the missing (nePk, "
            "overlayId) pairs on overlays 1-5 -> re-read as evidence) -> "
            "GET " + ASSOCIATION_PATH + " -> read-merge-"
            "write POST the UNION (site rows appended, every other site's "
            "rows preserved verbatim) -> GET " + INTERFACES_PATH +
            " (record only) -> POST " + LOCATIONS_PATH + " (bare nePk list)"
            " -> per appliance: GET /license/portal/appliance (skip gate)"
            " -> [not staged] POST " + LICENSE_STAGE_PATH + "?nePk= -> "
            "settle-verify GET (the adv-sec grant folded in from "
            "orch_extras 2026-12-11)"
        ),
        "overlay_association": (
            "readback-gated ensure (folded in from orch_extras "
            "2026-12-12): the RECONCILED nePks must appear on every "
            f"overlay {', '.join(OVERLAY_IDS)}; only the missing pairs "
            "are POSTed (HTTP 204 empty body = success), then re-read "
            "and recorded per overlay; a pair still missing after the "
            "bounded settle fails the stage"
        ),
        "license_grant": (
            "GET-first: an appliance whose licenseRequest already mirrors "
            "the desired request is skipped (never re-granted); the "
            "adv_sec_unlimited feature rides the body when "
            "manifest.advanced_security_license is true"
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


def _location_rows(payload: Any, method: str = "GET") -> list[dict[str, Any]]:
    """``GET/POST …/axis/locations`` -> its row list; anything else is a
    loud refusal (the route answers a bare array — a scalar/envelope is
    not a readback any tunnel state could be reported from)."""
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    raise ValueError(
        f"{method} {LOCATIONS_PATH} returned an unreadable shape "
        f"({type(payload).__name__}) — refusing to report tunnel state "
        f"from a shape it cannot read"
    )


def _overlay_missing_pairs(overlay_map: Mapping[str, list[str]],
                           site_pks: list[str]
                           ) -> list[tuple[str, str]]:
    """The ``(nePk, overlayId)`` pairs this site still LACKS on overlays
    1-5, in the builder's overlay-major order — exactly the POST body
    (nothing already present is ever re-posted), using the RECONCILED
    nePks only.
    """
    return [(pk, oid) for oid in OVERLAY_IDS for pk in site_pks
            if pk not in overlay_map.get(oid, [])]


def _ensure_overlay_association(io: StageIO, ctx: BuildContext,
                                site_pks: list[str],
                                ne_source: str) -> dict[str, Any]:
    """Readback-gated Business-Intent-Overlay association ensure.

    [2026-12-12, "orch_extras left the lane"] orch_extras' explicit
    ``POST /gms/overlays/association`` left with it, so ``preconfig_ztp``
    builds could reach verify with a site nePk absent from an overlay
    (live: build db8f1479 / ORO1 — overlay ``5`` had NEITHER Orono nePk
    and verify's ``orch-tunnels`` check failed the run).  The proven
    fix is the readback-gated POST, so this stage re-reads the map and
    posts only the gaps:

    - **fast path** — nothing missing: ZERO POSTs (``already
      associated``), the fresh read is itself the evidence;
    - **ensure** — POST ONLY the missing pairs; the endpoint answers
      **HTTP 204 with an EMPTY body** (``None`` through the seam —
      never JSON-parsed);
    - **readback** — re-read the map and record the per-overlay
      assigned/missing counts as the stage's evidence; the orch applies
      the association asynchronously, so a pair still missing after the
      bounded settle (``OVERLAY_SETTLE_ATTEMPTS`` reads) is a legible
      failure, never a silent pass.

    Every request travels through :meth:`StageIO.call` (the call
    ledger), the write on the stage's 300s orch-write budget.  Raises
    :class:`ValueError` (legible gate failure) or
    :class:`~pipeline.http.HttpCallError`.
    """
    route = build_overlay_association(ctx)["path"]   # orch_extras' route
    overlay_map = _overlay_map(_call(io, "GET", route))
    missing = _overlay_missing_pairs(overlay_map, site_pks)
    rows_before = sum(len(pks) for pks in overlay_map.values())
    detail: dict[str, Any] = {
        "path": route,
        "mode": "readback-gated ensure",
        "site_ne_pks": site_pks,
        "overlay_ids": list(OVERLAY_IDS),
        "rows_before": rows_before,
        "nePk_source": ne_source,
    }
    if not missing:
        detail.update({
            "posted": False,
            "posted_pairs": 0,
            "readback_attempts": 0,
            "reason": "site nePks already associated on every overlay "
                      "(fast path — no POST)",
            "assigned": {oid: len(overlay_map.get(oid, []))
                         for oid in OVERLAY_IDS},
            "missing": {oid: [] for oid in OVERLAY_IDS},
            "rows_after": rows_before,
        })
        return detail

    # missing pairs only — same overlay-major order as orch_extras'
    # builder, but on the RECONCILED nePks (never ctx.ne_pks guesses).
    body = [{"nePk": pk, "overlayId": oid} for pk, oid in missing]
    _call(io, "POST", route, json=body, timeout=300.0)

    attempts = 0
    for attempt in range(OVERLAY_SETTLE_ATTEMPTS):
        if attempt:
            # sleep BETWEEN reads: the first readback is immediate.
            time.sleep(OVERLAY_SETTLE_INTERVAL_S)
        attempts += 1
        overlay_map = _overlay_map(_call(io, "GET", route))
        missing = _overlay_missing_pairs(overlay_map, site_pks)
        if not missing:
            break
    assigned = {oid: len(overlay_map.get(oid, [])) for oid in OVERLAY_IDS}
    still_missing: dict[str, list[str]] = {
        oid: [pk for pk in site_pks if pk not in overlay_map.get(oid, [])]
        for oid in OVERLAY_IDS
    }
    if missing:
        gaps = ", ".join(
            f"overlay {oid}: {', '.join(still_missing[oid])}"
            for oid in OVERLAY_IDS if still_missing[oid]
        )
        raise ValueError(
            f"overlay association did not verify — nePk(s) still missing "
            f"from {gaps} after {attempts} readback(s) over "
            f"~{int((attempts - 1) * OVERLAY_SETTLE_INTERVAL_S)}s; the "
            f"POST of {len(body)} pair(s) to {route} was accepted but the "
            f"readback never showed them (orch-side propagation, an "
            f"unknown overlay id, or a foreign write) — inspect "
            f"GET {route} and re-run"
        )
    detail.update({
        "posted": True,
        "posted_pairs": len(body),
        "posted_body": body,
        "readback_attempts": attempts,
        "assigned": assigned,
        "missing": still_missing,
        "rows_after": sum(assigned.values()),
        "verified": True,
    })
    return detail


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


def _license_grant(io: StageIO, ctx: BuildContext,
                   ne_pks: Mapping[Appliance, str]) -> dict[str, Any]:
    """The adv-sec license grant, folded in from ``orch_extras``.

    [2026-12-11, Greg] orch_extras left the ``preconfig_ztp`` lane, so
    its license beat had no home — the SSE/SWG stage inherits it.  Every
    operand is orch_extras' own (imported above, single source):

    - **body + route** — :func:`orch_extras.build_license_grant`, the
      live-proven ``POST /license/portal/ec?nePk=`` delta body (tier
      stays ``{}`` — the preconfig's ``ecLicensing`` owns the tier);
      the ``adv_sec_unlimited`` feature (``EC-AS-UL``) rides it when
      ``manifest.advanced_security_license`` is true.
    - **GET-first gate** — ``GET /license/portal/appliance`` read BEFORE
      any write: a row whose ``licenseRequest`` already mirrors the
      desired request is ``skipped`` and the grant is NEVER re-issued
      (orch_extras' verification/idempotency gate, verbatim).
    - **settle verify** — the portal grants on its ~15-minute sync
      cycle, so a one-shot verify is a guaranteed false-failure; the
      bounded poll (orch_extras' own attempt/interval constants, first
      check BEFORE any sleep) only refuses when the budget is spent.

    Raises ``ValueError`` for an unreadable/unexpected readback rather
    than POSTing the paid grant blind.
    """
    entries: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        ne_pk = ne_pks[appliance]
        request = build_license_desired_fx(ctx, appliance)
        delta = build_license_grant(ctx, appliance)["body"]
        raw = _call(io, "GET", "/license/portal/appliance")
        rows = _license_rows(raw)
        if not rows and raw not in ([], {}):
            # e.g. a 200 error envelope or an unknown wrapper: reading it
            # as "nothing staged" would blindly re-issue the paid grant.
            raise ValueError(
                f"unrecognized GET /license/portal/appliance payload "
                f"({type(raw).__name__}) normalized to zero rows — "
                f"refusing to re-issue the grant blind; inspect the "
                f"readback and re-run"
            )
        matched = _match_license_row(rows, ne_pk)
        if matched is not None:
            current = matched.get("licenseRequest")
            if current is not None and not isinstance(current, dict):
                raise ValueError(
                    f"license row for {appliance} ({ne_pk}) carries an "
                    f"unrecognized licenseRequest shape "
                    f"({type(current).__name__}) — refusing to re-issue "
                    f"the grant blind; inspect GET /license/portal/"
                    f"appliance and re-run"
                )
        if _license_staged(matched, request):
            entries.append({
                "appliance": appliance, "nePk": ne_pk, "action": "skipped",
                "reason": "licenseRequest already staged/granted "
                          "(verification gate — grant never re-issued)",
            })
            continue
        _call(io, "POST", LICENSE_STAGE_PATH, params={"nePk": ne_pk},
              json=delta, timeout=300.0)
        verified = False
        verify_attempts = 0
        for attempt in range(LICENSE_SETTLE_ATTEMPTS):
            if attempt:
                # sleep BETWEEN attempts: an already-granted re-run is
                # still a single GET with zero waits.
                time.sleep(LICENSE_SETTLE_INTERVAL_S)
            verify_attempts += 1
            try:
                verify = _license_rows(
                    _call(io, "GET", "/license/portal/appliance"))
            except Exception:
                # a freshly-deployed box's tunnel bounces mid-activation:
                # keep polling within the budget, never fail one bad read.
                verify = []
            if _license_staged(_match_license_row(verify, ne_pk), request):
                verified = True
                break
        if not verified:
            raise ValueError(
                f"license grant for {appliance} ({ne_pk}) did not verify "
                f"after {LICENSE_SETTLE_ATTEMPTS} readback(s) over "
                f"~{int(LICENSE_SETTLE_ATTEMPTS * LICENSE_SETTLE_INTERVAL_S / 60)} min — "
                f"GET /license/portal/appliance shows no "
                f"licenseRequest.adv_sec_unlimited.reqValue == 1 for it "
                f"(the portal grants on its ~15-minute sync cycle)"
            )
        entries.append({
            "appliance": appliance, "nePk": ne_pk, "action": "granted",
            "verified": True, "verify_attempts": verify_attempts,
        })
    return {
        "path": LICENSE_STAGE_PATH,
        "mode": "gate-then-grant",
        "route_note": ("live-proven per-appliance license-change route "
                       "(POST /license/portal/ec?nePk=) — the account-level "
                       "two-step accepted the body but never flipped the "
                       "license (orch_extras calibration 2026-12-08)"),
        "appliances": entries,
    }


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

    # ---- 3. Business-Intent-Overlay association (readback-gated) ------
    # [2026-12-12] folded in from orch_extras when the preconfig_ztp lane
    # dropped it (live: db8f1479 / ORO1 reached verify with overlay 5
    # missing BOTH Orono nePks).  Reconciled nePks only; POSTs the
    # missing pairs alone; 204/empty is success; the readback below is
    # the stage's evidence.
    overlay_detail = _ensure_overlay_association(io, ctx, site_pks,
                                                 aggregate)

    # ---- 4. association: read-merge-write (the ONE enabling write) ------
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

    # ---- 5. interfaces: org-global read, record + flag only ------------
    interfaces = _interfaces_info(_call(io, "GET", INTERFACES_PATH))

    # ---- 6. locations: GET-first, POST only appliance gaps ------------
    # The locations POST is mutating even though its response is also a
    # useful readback.  Read the org state first so a converged rerun never
    # uses that write merely to observe rows.
    current_rows = _location_rows(_call(io, "GET", LOCATIONS_PATH))
    present_pks = {
        str(row.get("nePk") or row.get("nepk") or "") for row in current_rows
        if str(row.get("locationName") or "") == f"{ctx.code}{GTWAN_SUFFIX}"
    }
    missing_pks = [pk for pk in site_pks if pk not in present_pks]
    posted_rows: list[dict[str, Any]] = []
    if missing_pks:
        posted_rows = _location_rows(
            _call(io, "POST", LOCATIONS_PATH, json=missing_pks), "POST")
    # The GET is authoritative for rows already present; the POST response
    # supplies immediate evidence for newly requested appliance rows.
    rows = current_rows + [row for row in posted_rows if row not in current_rows]
    names = [str(row.get("locationName") or "") for row in rows]
    gtwan = [name for name in names if name.endswith(GTWAN_SUFFIX)]
    locations: dict[str, Any] = {
        "path": LOCATIONS_PATH,
        "requested_ne_pks": site_pks,
        "present_before": len(current_rows),
        "missing_ne_pks": missing_pks,
        "posted_ne_pks": missing_pks,
        "posted": bool(missing_pks),
        "posted_rows": len(posted_rows),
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

    # ---- 7. adv-sec license grant (folded in from orch_extras) --------
    # [2026-12-11] orch_extras left the preconfig_ztp lane, so its
    # license beat had no home — the SSE stage inherits it (it already
    # owns the nePk reconciliation the gate needs).  GET-first skip
    # gate, proven route + body, bounded portal-settle verify.
    license_detail = _license_grant(io, ctx, ne_pks)

    return {
        "stage": STAGE,
        "hpe_sse": True,
        "site": ctx.code,
        "nePk_source": aggregate,
        "ne_pk": {"match_field": "hostname", "appliances": ne_pk_detail},
        "connectivity": {"path": CONNECTIVITY_PATH, "connectivity": 1},
        "overlays": overlay_detail,
        "association": association,
        "interfaces": interfaces,
        "locations": locations,
        "license": license_detail,
    }


def _execute_summary(detail: Any) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    association = detail["association"]
    locations = detail["locations"]
    pks = ", ".join(association["site_ne_pks"])
    parts = [f"swg_enable for {pks} (nePk_source {detail['nePk_source']})"]
    overlays = detail.get("overlays") or {}
    if overlays.get("posted"):
        parts.append(
            f"overlays: {overlays['posted_pairs']} missing pair(s) posted, "
            f"readback verified ({sum(overlays['assigned'].values())} rows "
            f"across {len(OVERLAY_IDS)} overlays)"
        )
    else:
        parts.append("overlays: already associated (no POST)")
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
            f"locations: {locations['row_count']} present, "
            f"{locations['posted_rows']} posted "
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
    license_entries = detail.get("license", {}).get("appliances", [])
    granted = sum(1 for entry in license_entries
                  if entry["action"] == "granted")
    skipped = sum(1 for entry in license_entries
                  if entry["action"] == "skipped")
    if granted:
        parts.append(f"license: {granted} granted (verified)")
    if skipped:
        parts.append(f"license: {skipped} already staged "
                     f"(grant never re-issued)")
    return "; ".join(parts)
