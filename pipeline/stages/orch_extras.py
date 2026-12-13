"""Stage 4 — overlays, IDS state, HPE SSE, AppExpress, licensing, templates.

Every body here is a merge/replacement spec computed offline from baseline
files captured during the proven builds; the live call resolves nothing.

Provenance:
- Overlay association — ``sunnyvale-lab/overlay-association.apply.json``
  (``POST /gms/overlays/association``, body ``[{nePk, overlayId}]``,
  overlays 1-5 from ``spr1/plan.json::orchestrator_writes.overlays``).
- IDS state — ``spr1/ids-state-body.json`` shape: ``nePks`` must equal the
  union of the four bucket arrays; the site's appliances land in the bucket
  named by ``manifest.ids_mode`` (``PUT /ids/state``, plan gate item 10).
- HPE SSE — ``POST /thirdPartyServices/axis/applianceAssociation`` with
  merge semantics: keep existing rows (incl. ``lastUpdateTime``), append the
  site rows (plan gate item 2).
- AppExpress — ``POST /applicationDefinition/appExpressGroup/association``
  FULL REPLACEMENT: baseline rows + 4 groups x site appliances
  (``spr1/appexpress-body.json`` groups: common/criticalapps/
  videoconferencing/email — plan gate item 3).
- License grant — ``POST /license/portal/ec/account/license?nePk=`` with the
  ``licenseRequest`` shape from ``spr1/src-license-17NE.json`` (tier display/
  bandwidth from the manifest, ``adv_sec_unlimited`` feature when
  ``advanced_security_license`` — plan gate item 4).
- Template groups — ``POST /template/templateGroups`` (bundle
  ``saveTemplateGroups``), same list the wizard carries
  (``build_wizard_payloads.py::TEMPLATES``).

Execute mode (issue #33 chunk 6, ``docs/execute-plan.md`` stage 5; every
live route below is verified in the §2b probe log — no re-probing):

- **nePk reconciliation FIRST** — the chunk-4 pattern reused via the
  ``orch_deploy`` helpers: build-time ``19.NE/20.NE`` are guesses, so
  execute reads ``GET /appliance/approved`` and hostname-matches each
  manifest appliance (never by order, never by the guess); a missing row
  fails legibly BEFORE any per-artifact write.  Every later record is
  stamped ``nePk_source: "allocated" | "reconciled"``.
- **overlay-association** — readback-gated: ``GET
  /gms/overlays/association`` (verified shape ``{"1": [nePks…], …}``);
  the POST body (site pairs x overlays 1-5, reconciled nePks) only fires
  when a site nePk is missing from any overlay's list.
- **ids-state** — read-merge-write: the baseline file can be stale, so the
  live ``GET /ids/state`` is authoritative; site nePks already in ANY
  bucket stay put (never moved), missing ones append to the
  ``manifest.ids_mode`` bucket, and the PUT only fires when the fresh
  read disagrees.  An unrecognized read shape is a loud refusal — never
  PUT blind.
- **hpe-sse** — merge: ``GET /thirdPartyServices/axis/applianceAssociation``
  reads the **``.enabled``** envelope (rows ``{nePk, priority,
  lastUpdateTime}``); existing rows and their ``lastUpdateTime`` are
  preserved verbatim, the site's rows append, and the POST only fires
  when something was actually appended.
- **appexpress** — full replacement, gated: ``GET
  /applicationDefinition/appExpressGroup/association`` returns the exact
  list shape the POST body uses; when every site ``(nePk, group)`` pair
  is already present the POST is skipped, else the body (baseline +
  groups x site, build-time guesses swapped for reconciled nePks) is
  posted.
- **license-grant (two-step, CORRECTED route)** — ``POST
  /license/portal/appliance/ec/account/license?nePk=`` (the §2b
  correction: the earlier 404s were missing-path probes; the proven route
  includes the ``/appliance/`` segment — the dry-run artifact keeps the
  historical path, dry-run parity).  (1) stage the ``licenseRequest``
  body, (2) grant with ``{"action": "grant"}``, then the verification
  gate ``GET /license/portal/appliance`` must show the appliance row's
  ``licenseRequest…adv_sec_unlimited.reqValue == 1``; on re-run that GET
  is the idempotency gate — the grant is NEVER re-issued once staged.
  Portal-side ``licenses.fx`` never flips through the API (UI Licensing
  page only) — recorded as ``portal_licenses_fx: "UI-only known open
  item"`` in the execute artifact, never a re-grant reason.
- **template-groups** — gated on ``GET /template/templateGroups`` (route
  verified): only group names MISSING from the live list are POSTed (a
  re-run POST of an existing name is a duplicate error); all names
  present -> no POST at all.

Dry-run parity: the seven artifacts stay byte-identical to the
pre-execute era — every live correction above lives ONLY in the execute
block (``dry_run=False``), which additionally writes
``orch-extras-execute.json``.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Mapping

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult
# Chunk-4 nePk reconciliation helpers — reused, not duplicated (the
# card blesses importing them rather than copying the matching logic).
from .orch_deploy import (
    _NE_PK_RE,
    _approved_rows,
    _match_approved,
    _match_approved_by_tag,
    _ne_pk_by_hostname,
    _tree_ne_pk,
    _row_hostname,
    _row_ne_pk,
)

STAGE = "orch_extras"

OVERLAY_IDS: tuple[str, ...] = ("1", "2", "3", "4", "5")

#: The SSE/``<CODE>_gtwan`` overlay.  It only exists for a site that
#: enables HPE SSE (``hpe_sse: true``); with SSE off the association map
#: is legitimately empty for it.  TST1 (2026-12-13) failed its tunnel
#: gate on exactly this overlay after every other overlay had associated
#: — the gate demanded a section the site never asked for.
SSE_OVERLAY_ID = "5"


def required_overlay_ids(ctx: BuildContext) -> tuple[str, ...]:
    """Overlays this site must appear in — SSE overlay only when enabled."""
    wanted = tuple(oid for oid in OVERLAY_IDS if oid != SSE_OVERLAY_ID)
    if bool(ctx.manifest.get("hpe_sse")):
        return wanted + (SSE_OVERLAY_ID,)
    return wanted
APPEXPRESS_GROUPS: tuple[str, ...] = (
    "common", "criticalapps", "videoconferencing", "email",
)


def _baseline_json(path: Path | None) -> Any:
    if path is None or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def build_overlay_association(ctx: BuildContext) -> dict[str, Any]:
    body = [
        {"nePk": pk, "overlayId": overlay_id}
        for overlay_id in OVERLAY_IDS
        for pk in ctx.ne_pks
    ]
    return {"method": "POST", "path": "/gms/overlays/association", "body": body}


def build_ids_state(ctx: BuildContext) -> dict[str, Any]:
    """Union body: ``nePks`` == union of the four arrays (plan gate 10)."""
    buckets = ("ids", "disabled", "ips_lookaside", "ips_inline")
    baseline = _baseline_json(ctx.ids_baseline)
    state: dict[str, list[str]] = {
        name: list((baseline or {}).get(name) or []) for name in buckets
    }
    mode = str(ctx.manifest.get("ids_mode") or "off")
    target = mode if mode in state else "disabled"
    for pk in ctx.ne_pks:
        for name in buckets:
            if pk in state[name]:
                break
        else:
            state[target].append(pk)
    ne_pks: list[str] = []
    for name in buckets:
        for pk in state[name]:
            if pk not in ne_pks:
                ne_pks.append(pk)
    return {"method": "PUT", "path": "/ids/state",
            "body": {"nePks": ne_pks, **state}}


def build_hpe_sse(ctx: BuildContext) -> dict[str, Any]:
    baseline = _baseline_json(getattr(ctx, "sse_baseline", None))
    rows: list[dict[str, Any]] = []
    if isinstance(baseline, list):
        rows = [dict(row) for row in baseline]
    known = {str(row.get("nePk")) for row in rows if isinstance(row, dict)}
    for pk in ctx.ne_pks:
        if pk not in known:
            rows.append({"nePk": pk})
    return {
        "method": "POST",
        "path": "/thirdPartyServices/axis/applianceAssociation",
        "mode": "merge",
        "keep_fields": ["lastUpdateTime"],
        "body": {"applianceAssociation": rows},
        "note": "body carries ONLY this site's rows — no baseline SSE file "
                "exists, so merge happens at execution: GET the current "
                "list first, keep every existing row and lastUpdateTime "
                "untouched, add these rows",
    }


def build_appexpress(ctx: BuildContext) -> dict[str, Any]:
    """FULL REPLACEMENT body: baseline + 4 groups x site appliances."""
    baseline = _baseline_json(ctx.appexpress_baseline)
    rows: list[dict[str, Any]] = []
    if isinstance(baseline, list):
        rows = [dict(row) for row in baseline]
    seen = {(str(row.get("nePk")), str(row.get("appExpressGroupName")))
            for row in rows if isinstance(row, dict)}
    for appliance in reversed(ctx.appliances):  # proven order: ec02 first
        pk = ctx.ne_pk(appliance)
        for group in APPEXPRESS_GROUPS:
            if (pk, group) not in seen:
                rows.append({"nePk": pk, "appExpressGroupName": group})
                seen.add((pk, group))
    return {
        "method": "POST",
        "path": "/applicationDefinition/appExpressGroup/association",
        "mode": "full-replacement",
        "body": rows,
    }


def build_license_grant(ctx: BuildContext, appliance: Appliance) -> dict[str, Any]:
    """[Live calibration 2026-12-08, run 0a54e125] the account-level
    ``/license/portal/appliance/ec/account/license`` two-step is NOT the
    per-appliance license-change route on this orch — both its POSTs
    returned 200 while the license readback stayed untouched.  The
    route that flips the license is the pyedgeconnect
    ``change_appliance_license`` shape: ``POST /license/portal/ec?nePk=``
    with a ``license`` body.

    [Live calibration 2026-12-10, run 8c2ca5c7 + probes] the body is a
    DELTA, exactly as pyedgeconnect builds it: ``tier`` stays an EMPTY
    object when the tier is not changing.  A body carrying the full
    tier object alongside the feature POSTs 200 but the
    licenseRequest never flips (and on one box the tier request was
    CLOBBERED to base) — the orch merges per-field, and the tier is
    OWNED by the preconfig's ``ecLicensing`` (staged at discovery,
    applied by the orch).  The delta shape (tier {}) landed the
    feature request instantly on both live boxes; the portal grants
    it on its ~15-minute sync cycle.
    """
    feature: dict[str, Any] = {}
    if ctx.manifest.get("advanced_security_license"):
        # [Live calibration 2026-12-08, run 86d19d07] the orch WHITELISTS
        # the display token — "EC-AS-UL" (pyedgeconnect's exact spelling)
        # flips the licenseRequest; any other display (e.g. "Advanced
        # Security") returns 200 but silently does NOTHING.
        feature["adv_sec_unlimited"] = {
            "reqValue": 1,
            "display": "EC-AS-UL",
        }
    license_fx = {
        "mini": {},
        "plus": {},
        # DELTA body: the tier is deliberately EMPTY — the preconfig's
        # ecLicensing owns it (Greg: "this needs to work via preconfig").
        "tier": {},
        "boost": {"bandwidth": 0, "enable": False},
        "feature": feature,
    }
    # [Live calibration 2026-12-11, ALP1 probes 36.NE/34.NE] the body
    # carries NO "fx" wrapper: pyedgeconnect change_appliance_license
    # posts {"license": {mini/plus/tier/boost/feature}} directly, and
    # the LIVE proof — the same POST with the fx wrapper was accepted
    # (200) through two full runs while licenseRequest.fx.feature
    # stayed empty; the unwrapped body flipped it INSTANTLY on both
    # boxes (reqValue 1, display EC-AS-UL).  The read shape keeps its
    # fx nesting (licenses.fx / licenseRequest.fx) — only the WRITE
    # body is flat.
    return {
        "method": "POST",
        "path": "/license/portal/ec",
        "query": {"nePk": ctx.ne_pk(appliance)},
        "body": {"license": license_fx},
    }


def build_license_desired_fx(ctx: BuildContext,
                            appliance: Appliance) -> dict[str, Any]:
    """The FULL licenseRequest.fx the verification gate compares the
    readback against: manifest tier (which the preconfig's ecLicensing
    lands at discovery) + the adv_sec feature when the manifest asks.

    Split from the POST body (2026-12-10): the WIRE body is the delta
    (tier empty — never fight the preconfig's tier); the GATE needs the
    full desired shape so a run re-issues the grant only when the live
    request genuinely drifted.
    """
    tier = ctx.manifest.get("base_license_tier") or {}
    feature: dict[str, Any] = {}
    if ctx.manifest.get("advanced_security_license"):
        feature["adv_sec_unlimited"] = {
            "reqValue": 1,
            "display": "EC-AS-UL",
        }
    return {"fx": {
        "mini": {},
        "plus": {},
        "tier": {
            "bandwidth": int(tier.get("bandwidth") or 0),
            "display": str(tier.get("display") or ""),
        },
        "boost": {"bandwidth": 0, "enable": False},
        "feature": feature,
    }}


def build_template_groups(ctx: BuildContext) -> dict[str, Any]:
    return {
        "method": "POST",
        "path": "/template/templateGroups",
        "body": {"templates": list(ctx.manifest.get("template_groups") or [])},
    }


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write all stage-4 artifacts; execute adds the live lane."""
    artifacts: list[str] = [
        io.write_json("overlay-association.json", build_overlay_association(ctx)),
        io.write_json("ids-state.json", build_ids_state(ctx)),
        io.write_json("hpe-sse-association.json", build_hpe_sse(ctx)),
        io.write_json("appexpress-association.json", build_appexpress(ctx)),
        io.write_json("template-groups.json", build_template_groups(ctx)),
    ]
    for appliance in ctx.appliances:
        artifacts.append(io.write_json(
            f"license-grant-{appliance}.json", build_license_grant(ctx, appliance)
        ))
    summary = (
        f"overlays {len(OVERLAY_IDS)} + ids '{ctx.manifest.get('ids_mode')}' "
        f"+ appexpress {len(APPEXPRESS_GROUPS)} groups x {len(ctx.appliances)} "
        "appliance(s) + licenses"
    )
    if io.dry_run:
        # Byte-identical dry-run output: the live corrections (readback
        # gates, merges, corrected license route) live only in the
        # execute block below (issue #33 chunk 6, AC "dry-run parity").
        return StageResult(STAGE, True, artifacts, summary)

    # ---- execute (issue #33 chunk 6) ------------------------------------
    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded the failed attempt in the ledger (or
        # nothing was dispatched at all — a pre-call gate); the error
        # text rides the summary, artifacts stay on disk.
        return StageResult(STAGE, False, artifacts, f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("orch-extras-execute.json", detail))
    return StageResult(STAGE, True, artifacts, _execute_summary(detail))


# ------------------------------------------------------- execute helpers
#: Corrected license route (plan §2b): the proven path includes the
#: [Live calibration 2026-12-08, run 0a54e125] the per-appliance
#: license-change route (pyedgeconnect ``change_appliance_license``,
#: orch >= 9.3 query-param spelling — the path-param form 404s).
_LICENSE_STAGE_PATH = "/license/portal/ec"

#: [ALP1 3b2065e5, 2026-12-10] the licenseRequest readback flips on the
#: PORTAL's ~15-minute sync cycle (the stage's own live calibration),
#: and a freshly-deployed box's request lands even later (activation).
#: A one-shot verify refused BEFORE the async flip could ever happen —
#: a guaranteed false-failure on every fresh site.  Bounded settle poll
#: instead: first check BEFORE any sleep (an already-granted re-run is
#: still a single GET), then one readback per interval until the
#: budget, and only then refuse loudly.
_LICENSE_SETTLE_ATTEMPTS = 16
_LICENSE_SETTLE_INTERVAL_S = 60.0

#: The four ids-state bucket arrays (PUT body / GET readback union).
_IDS_BUCKETS: tuple[str, ...] = ("ids", "disabled", "ips_lookaside", "ips_inline")

#: Envelope keys a ``GET /license/portal/appliance`` payload may wrap its
#: row list in (route verified 200 with per-row ``licenses.fx`` data; the
#: wrapper shape is [U] — tolerated so an unexpected live shape degrades
#: legibly instead of crashing).
_LICENSE_ENVELOPE_KEYS: tuple[str, ...] = ("appliances", "data", "rows", "licenses")

#: Envelope keys a ``GET /template/templateGroups`` payload may wrap its
#: group list in (route verified 200; row shape [U]).
_GROUP_ENVELOPE_KEYS: tuple[str, ...] = (
    "templateGroups", "templates", "groups", "data", "rows",
)


def _call(io: StageIO, ne_pk_source: str, method: str, path: str,
          **kwargs: Any) -> Any:
    """``io.call`` with every record the call creates stamped
    ``nePk_source`` — success or typed error, the ledger is the evidence
    and the stamp rides it into ``report["calls"]`` (chunk-4 pattern)."""
    before = len(io.calls)
    try:
        return io.call(STAGE, "orch", method, path, **kwargs)
    finally:
        for record in io.calls[before:]:
            record["nePk_source"] = ne_pk_source


def _reconcile_ne_pks(io: StageIO, ctx: BuildContext
                      ) -> tuple[dict[Appliance, str], dict[Appliance, str],
                                 list[dict[str, Any]]]:
    """nePk reconciliation from ``GET /appliance/approved`` — the single
    biggest first-execute risk (chunk-4 pattern, helpers imported from
    ``orch_deploy``): build-time ``19.NE/20.NE`` are guesses, the live
    Orchestrator's 10-20.NE can be foreign, so each manifest appliance is
    matched by HOSTNAME — the identity the builder controls — then by TAG,
    never by order and never by the guess.  Raises before any
    per-artifact write."""
    rows = _approved_rows(io.call(STAGE, "orch", "GET", "/appliance/approved"))
    # [Live calibration 2026-12-08, run a0e2923e] the APPROVED rows carry
    # the tag but NO nePk (live keys: applianceInfo/approved/… — no nePk
    # field); the nePk lives on GET /appliance, joined by the row's
    # hostname.  Same two-list join orch_deploy uses.
    appliance_rows = _approved_rows(
        io.call(STAGE, "orch", "GET", "/appliance"))
    ne_pks: dict[Appliance, str] = {}
    sources: dict[Appliance, str] = {}
    detail: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        hostname = ctx.hostnames[appliance]
        row = _match_approved(rows, hostname)
        match_field = "hostname"
        if row is None:
            # [Live calibration 2026-12-08] an EC-V keeps its FACTORY
            # hostname (silverpeak-…) in the discovery rows even after
            # a preconfig apply renames the box — but the approved row
            # carries the TAG the registration stage set
            # (applianceInfo.site).  Tag is the fallback, never order.
            tag = ctx.expected_tags[appliance]
            row = _match_approved_by_tag(rows, tag)
            match_field = "tag" if row is not None else "hostname"
        if row is None:
            seen = ", ".join(sorted(
                {_row_hostname(other) or "<no hostname>" for other in rows}
            )) or "<empty>"
            raise ValueError(
                f"appliance {appliance} (hostname {hostname!r}, tag "
                f"{ctx.expected_tags[appliance]!r}) not found in GET "
                "/appliance/approved — matched by HOSTNAME then TAG, "
                f"never by order; approved rows show: {seen}"
            )
        ne_pk = _row_ne_pk(row)
        if ne_pk is None:
            # The approved row carries no nePk (live shape) — join to
            # GET /appliance by the row's hostname; that list carries
            # the nePk (live: 21.NE/22.NE).
            ne_pk = _tree_ne_pk(appliance_rows, row, hostname)
        if ne_pk is None:
            raise ValueError(
                f"approved row for {appliance} (hostname "
                f"{_row_hostname(row)!r}) carries no nePk-looking id and "
                f"no GET /appliance row joins on that hostname — "
                "refusing to write onto a guessed nePk"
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
    return ne_pks, sources, detail


def _aggregate_source(sources: Mapping[Appliance, str]) -> str:
    """Site-level calls carry the shared source, or ``mixed``."""
    distinct = set(sources.values())
    return distinct.pop() if len(distinct) == 1 else "mixed"


def _overlay_map(payload: Any) -> dict[str, list[str]]:
    """``GET /gms/overlays/association`` -> ``{overlayId: [nePk, …]}``
    (verified shape ``{"1": [nePks…], …}``)."""
    if isinstance(payload, dict):
        return {
            str(key): [str(pk) for pk in value]
            for key, value in payload.items() if isinstance(value, list)
        }
    return {}


def _ids_current(payload: Any) -> dict[str, list[str]]:
    """``GET /ids/state`` -> the four bucket lists; anything else is a
    LOUD refusal — read-merge-write never PUTs without a fresh, legible
    read (the baseline file can be stale, the live read cannot)."""
    if not isinstance(payload, dict):
        raise ValueError(
            "GET /ids/state returned an unrecognized shape — refusing to "
            "PUT blind (read-merge-write requires the fresh read)"
        )
    buckets: dict[str, list[str]] = {}
    for name in _IDS_BUCKETS:
        value = payload.get(name)
        if not isinstance(value, list):
            raise ValueError(
                f"GET /ids/state bucket {name!r} is not a list — refusing "
                f"to PUT blind"
            )
        buckets[name] = [str(pk) for pk in value]
    return buckets


def _merge_ids(current: Mapping[str, list[str]], site_pks: list[str],
               mode: Any) -> tuple[dict[str, list[str]], str, list[str]]:
    """Append site nePks not in ANY bucket to the ``ids_mode`` bucket.

    An appliance already bucketed (even in a DIFFERENT bucket) stays put —
    a live drift is never silently moved; only genuinely missing nePks
    append.  Returns the merged buckets, the target bucket, the added.
    """
    target = str(mode or "off")
    if target not in _IDS_BUCKETS:
        target = "disabled"
    merged = {name: list(current[name]) for name in _IDS_BUCKETS}
    added: list[str] = []
    for pk in site_pks:
        if any(pk in merged[name] for name in _IDS_BUCKETS):
            continue
        merged[target].append(pk)
        added.append(pk)
    return merged, target, added


def _ids_union(buckets: Mapping[str, list[str]]) -> list[str]:
    """``nePks`` == the union of the four arrays (plan gate item 10)."""
    union: list[str] = []
    for name in _IDS_BUCKETS:
        for pk in buckets[name]:
            if pk not in union:
                union.append(pk)
    return union


def _sse_enabled(payload: Any) -> list[Any]:
    """``GET …/applianceAssociation`` -> the ``.enabled`` envelope rows
    (verified: rows ``{nePk, priority, lastUpdateTime}`` — the envelope
    key the dry-run note does not name).  Missing envelope = loud refusal:
    the merge must keep the existing rows AND their lastUpdateTime."""
    if isinstance(payload, dict) and isinstance(payload.get("enabled"), list):
        return list(payload["enabled"])
    raise ValueError(
        "GET /thirdPartyServices/axis/applianceAssociation returned no "
        "'.enabled' envelope list — refusing to POST blind (the merge "
        "needs the fresh rows and their lastUpdateTime)"
    )


def _appexpress_rows(payload: Any) -> list[dict[str, Any]]:
    """``GET …/appExpressGroup/association`` -> the exact list shape the
    POST body uses (verified) — anything else is a loud refusal."""
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    raise ValueError(
        "GET /applicationDefinition/appExpressGroup/association is not "
        "the list shape the POST body uses — refusing to POST blind"
    )


def _reconciled_rows(rows: list[dict[str, Any]],
                     by_build_time: Mapping[str, str]) -> list[dict[str, Any]]:
    """Swap build-time nePk guesses for the reconciled nePks; rows whose
    nePk is not a build-time guess (baseline rows) pass untouched."""
    out: list[dict[str, Any]] = []
    for row in rows:
        new = dict(row)
        pk = by_build_time.get(str(new.get("nePk")))
        if pk is not None:
            new["nePk"] = pk
        out.append(new)
    return out


def _license_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize ``GET /license/portal/appliance`` to a list of row dicts
    (route verified 200; wrapper shape [U] — a map keyed by nePk is
    normalized into rows carrying their nePk)."""
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if isinstance(payload, dict):
        for key in _LICENSE_ENVELOPE_KEYS:
            inner = payload.get(key)
            if isinstance(inner, list):
                return [row for row in inner if isinstance(row, dict)]
        return [
            dict(row, nePk=key)
            for key, row in payload.items()
            if isinstance(row, dict) and _NE_PK_RE.match(str(key))
        ]
    return []


def _match_license_row(rows: list[dict[str, Any]],
                        ne_pk: str) -> dict[str, Any] | None:
    """The license row for *ne_pk*.

    [Live calibration 2026-12-08, run dec4404b] the live
    ``GET /license/portal/appliance`` rows key the nePk as
    ``applianceId`` (their ``id`` is a hex PORTAL id, never an nePk —
    the historical ``id`` tolerance can only ever false-match garbage).
    """
    for row in rows:
        for key in ("nePk", "applianceId"):
            if str(row.get(key)) == ne_pk:
                return row
    return None


def _license_staged(row: Mapping[str, Any] | None,
                    request: Mapping[str, Any]) -> bool:
    """True when the appliance row's ``licenseRequest`` already mirrors
    the desired request — the verification/idempotency gate.  The plan's
    pinned check is ``adv_sec_unlimited.reqValue == 1`` when the
    manifest asks for advanced security; the tier display/bandwidth must
    mirror in every case.  True => the grant is NEVER re-issued."""
    if not isinstance(row, dict):
        return False
    current = row.get("licenseRequest")
    if not isinstance(current, dict):
        return False
    fx: Mapping[str, Any] = current
    inner_fx = current.get("fx")
    if isinstance(inner_fx, dict):
        fx = inner_fx
    tier: Mapping[str, Any] = {}
    inner_tier = fx.get("tier")
    if isinstance(inner_tier, dict):
        tier = inner_tier
    want = request["fx"]["tier"]
    if (str(tier.get("display")) != str(want.get("display"))
            or int(tier.get("bandwidth") or 0) != int(want.get("bandwidth") or 0)):
        return False
    feature: Mapping[str, Any] = {}
    inner_feature = fx.get("feature")
    if isinstance(inner_feature, dict):
        feature = inner_feature
    if "adv_sec_unlimited" not in request["fx"]["feature"]:
        return True  # tier-only license: tier mirror is the whole gate
    adv = feature.get("adv_sec_unlimited")
    return isinstance(adv, dict) and int(adv.get("reqValue") or 0) == 1


def _group_names(payload: Any) -> set[str]:
    """``GET /template/templateGroups`` -> the known group names
    (route verified 200; row shape [U] — bare strings and the common
    ``name`` spellings tolerated).  An UNRECOGNIZED envelope refuses
    loudly: silently reading it as "no groups exist" would gate-create
    duplicates on a live orchestrator."""
    rows: Any
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, dict):
        rows = None
        for key in _GROUP_ENVELOPE_KEYS:
            inner = payload.get(key)
            if isinstance(inner, list):
                rows = inner
                break
        if rows is None:
            raise ValueError(
                f"unrecognized GET /template/templateGroups envelope "
                f"(dict keys {sorted(map(str, payload.keys()))}) — refusing "
                f"to gate-create blind; inspect the readback and re-run"
            )
    else:
        raise ValueError(
            f"unrecognized GET /template/templateGroups payload "
            f"({type(payload).__name__}) — refusing to gate-create blind; "
            f"inspect the readback and re-run"
        )
    names: set[str] = set()
    for row in rows:
        if isinstance(row, str):
            if row.strip():
                names.add(row.strip())
            continue
        if isinstance(row, dict):
            for key in ("name", "groupName", "templateGroupName"):
                if row.get(key):
                    names.add(str(row[key]).strip())
    return names


def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Live calls for this stage (issue #33 chunk 6); every request goes
    through :meth:`StageIO.call` — the stage never reads env and never
    constructs a URL itself.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded
    in the ledger) or :class:`ValueError` (legible gate failure).  Call
    order: ``GET /appliance/approved`` (nePk reconciliation) ->
    overlays (readback-gated POST) -> ids (read-merge-write PUT) ->
    hpe-sse (merge POST) -> appexpress (gated full-replacement POST) ->
    per appliance: license gate GET -> stage POST -> grant POST ->
    verify GET -> template groups (gated POST).
    """
    # ---- nePk reconciliation (before any per-artifact write) ----------
    ne_pks, sources, ne_pk_detail = _reconcile_ne_pks(io, ctx)
    site_pks = [ne_pks[app] for app in ctx.appliances]
    aggregate = _aggregate_source(sources)
    by_build_time = {ctx.ne_pk(app): ne_pks[app] for app in ctx.appliances}
    detail: dict[str, Any] = {
        "ne_pk": {"match_field": "hostname", "appliances": ne_pk_detail},
    }

    # ---- 1. overlay association (readback-gated) -----------------------
    overlay_map = _overlay_map(
        _call(io, aggregate, "GET", "/gms/overlays/association"))
    site_pairs = [(pk, oid) for oid in OVERLAY_IDS for pk in site_pks]
    present = sum(1 for pk, oid in site_pairs
                  if pk in overlay_map.get(oid, []))
    rows_before = sum(len(pks) for pks in overlay_map.values())
    if present == len(site_pairs):
        detail["overlays"] = {
            "path": "/gms/overlays/association", "mode": "association",
            "rows_before": rows_before, "rows_after": rows_before,
            "posted": False,
            "reason": "site nePks already associated on every overlay",
            "nePk_source": aggregate,
        }
    else:
        body = [{"nePk": pk, "overlayId": oid}
                for oid in OVERLAY_IDS for pk in site_pks]
        _call(io, aggregate, "POST", "/gms/overlays/association",
              json=body, timeout=300.0)
        detail["overlays"] = {
            "path": "/gms/overlays/association", "mode": "association",
            "rows_before": rows_before,
            "rows_after": rows_before + (len(site_pairs) - present),
            "posted": True, "posted_pairs": len(site_pairs),
            "nePk_source": aggregate,
        }

    # ---- 2. ids state (read-merge-write, never blind) -----------------
    current = _ids_current(_call(io, aggregate, "GET", "/ids/state"))
    merged, target, added = _merge_ids(
        current, site_pks, ctx.manifest.get("ids_mode"))
    changed = any(merged[name] != current[name] for name in _IDS_BUCKETS)
    union_before = _ids_union(current)
    if changed:
        body = {"nePks": _ids_union(merged),
                **{name: merged[name] for name in _IDS_BUCKETS}}
        _call(io, aggregate, "PUT", "/ids/state", json=body)
        detail["ids_state"] = {
            "path": "/ids/state", "mode": "merge", "target_bucket": target,
            "rows_before": len(union_before),
            "rows_after": len(_ids_union(merged)),
            "added": added, "put": True, "nePk_source": aggregate,
        }
    else:
        detail["ids_state"] = {
            "path": "/ids/state", "mode": "merge", "target_bucket": target,
            "rows_before": len(union_before), "rows_after": len(union_before),
            "added": [], "put": False,
            "reason": "fresh read already merged (site nePks bucketed)",
            "nePk_source": aggregate,
        }

    # ---- 3. hpe sse (merge: keep rows + lastUpdateTime) ---------------
    enabled = _sse_enabled(
        _call(io, aggregate, "GET",
              "/thirdPartyServices/axis/applianceAssociation"))
    known = {str(row.get("nePk")) for row in enabled
             if isinstance(row, dict)}
    appended = [{"nePk": pk} for pk in site_pks if pk not in known]
    if appended:
        # the provenance envelope key ("applianceAssociation") — the
        # verified GET reads .enabled, the artifact body shape stands.
        body = {"applianceAssociation": list(enabled) + appended}
        _call(io, aggregate, "POST",
              "/thirdPartyServices/axis/applianceAssociation", json=body,
              timeout=300.0)
        detail["hpe_sse"] = {
            "path": "/thirdPartyServices/axis/applianceAssociation",
            "mode": "merge", "rows_before": len(enabled),
            "rows_after": len(enabled) + len(appended), "posted": True,
            "preserved_lastUpdateTime": True, "nePk_source": aggregate,
        }
    else:
        detail["hpe_sse"] = {
            "path": "/thirdPartyServices/axis/applianceAssociation",
            "mode": "merge", "rows_before": len(enabled),
            "rows_after": len(enabled), "posted": False,
            "preserved_lastUpdateTime": True,
            "reason": "site rows already present (no POST)",
            "nePk_source": aggregate,
        }

    # ---- 4. appexpress (gated full-replacement) -----------------------
    rows = _appexpress_rows(
        _call(io, aggregate, "GET",
              "/applicationDefinition/appExpressGroup/association"))
    desired = _reconciled_rows(build_appexpress(ctx)["body"], by_build_time)
    want_pairs = {(pk, group) for pk in site_pks for group in APPEXPRESS_GROUPS}
    have_pairs = {(str(row.get("nePk")), str(row.get("appExpressGroupName")))
                  for row in rows}
    if want_pairs <= have_pairs:
        detail["appexpress"] = {
            "path": "/applicationDefinition/appExpressGroup/association",
            "mode": "full-replacement", "rows_before": len(rows),
            "rows_after": len(rows), "posted": False,
            "reason": "every site (nePk, group) pair already present "
                      "(GET-then-POST gate)",
            "nePk_source": aggregate,
        }
    else:
        _call(io, aggregate, "POST",
              "/applicationDefinition/appExpressGroup/association",
              json=desired, timeout=300.0)
        detail["appexpress"] = {
            "path": "/applicationDefinition/appExpressGroup/association",
            "mode": "full-replacement", "rows_before": len(rows),
            "rows_after": len(desired), "posted": True,
            "nePk_source": aggregate,
        }

    # ---- 5. license grant per appliance (single proven POST) ----------
    license_entries: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        ne_pk = ne_pks[appliance]
        source = sources[appliance]
        # [2026-12-10] the WIRE body is the DELTA (tier {} — the
        # preconfig's ecLicensing owns the tier); the GATE compares
        # against the FULL desired request (manifest tier + feature).
        request = build_license_desired_fx(ctx, appliance)
        # the WIRE body keeps the {"license": {fx}} wrapper — delta fx
        # inside (tier {} — the preconfig owns the tier)
        delta = build_license_grant(ctx, appliance)["body"]
        raw = _call(io, source, "GET", "/license/portal/appliance")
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
                # A row exists but its licenseRequest is unparseable:
                # it may already be staged under an unexpected shape, so
                # re-issuing the grant is a duplicate-license hazard.
                raise ValueError(
                    f"license row for {appliance} ({ne_pk}) carries an "
                    f"unrecognized licenseRequest shape "
                    f"({type(current).__name__}) — refusing to re-issue "
                    f"the grant blind; inspect GET /license/portal/"
                    f"appliance and re-run"
                )
        if _license_staged(matched, request):
            license_entries.append({
                "appliance": appliance, "nePk": ne_pk, "action": "skipped",
                "reason": "licenseRequest already staged/granted "
                          "(verification gate — grant never re-issued)",
                "nePk_source": source,
            })
            continue
        _call(io, source, "POST", _LICENSE_STAGE_PATH,
              params={"nePk": ne_pk}, json=delta, timeout=300.0)
        verified = False
        verify_attempts = 0
        for attempt in range(_LICENSE_SETTLE_ATTEMPTS):
            if attempt:
                # sleep BETWEEN attempts: an already-granted re-run is
                # still a single GET with zero waits.
                time.sleep(_LICENSE_SETTLE_INTERVAL_S)
            verify_attempts += 1
            try:
                verify = _license_rows(
                    _call(io, source, "GET", "/license/portal/appliance"))
            except Exception:
                # a freshly-deployed box's tunnel bounces mid-activation:
                # keep polling within the budget, never fail on one bad
                # readback.
                verify = []
            if _license_staged(_match_license_row(verify, ne_pk), request):
                verified = True
                break
        if not verified:
            raise ValueError(
                f"license grant for {appliance} ({ne_pk}) did not verify "
                f"after {_LICENSE_SETTLE_ATTEMPTS} readback(s) over "
                f"~{int(_LICENSE_SETTLE_ATTEMPTS * _LICENSE_SETTLE_INTERVAL_S / 60)} min — "
                f"GET /license/portal/appliance shows no "
                f"licenseRequest.adv_sec_unlimited.reqValue == 1 for it "
                f"(the licenseRequest readback is the gate — the portal "
                f"grants on its ~15-minute sync cycle, live-proven to "
                f"flip via POST /license/portal/ec)"
            )
        license_entries.append({
            "appliance": appliance, "nePk": ne_pk,
            "action": "granted", "verified": True,
            "verify_attempts": verify_attempts,
            "nePk_source": source,
        })
    detail["license"] = {
        "path": _LICENSE_STAGE_PATH, "mode": "single-post",
        "route_note": "live-proven per-appliance license-change route "
                      "(2026-12-08): the account-level two-step accepted "
                      "the body but never flipped the license",
        "appliances": license_entries,
    }

    # ---- 6. template groups (gate on the live group list) -------------
    wanted = [str(name) for name in (ctx.manifest.get("template_groups") or [])]
    names = _group_names(
        _call(io, aggregate, "GET", "/template/templateGroups"))
    missing = [name for name in wanted if name not in names]
    if not wanted:
        detail["template_groups"] = {
            "path": "/template/templateGroups", "mode": "gated-create",
            "rows_before": len(names), "rows_after": len(names),
            "wanted": wanted, "posted": [],
            "reason": "no template_groups in manifest",
            "nePk_source": aggregate,
        }
    elif not missing:
        detail["template_groups"] = {
            "path": "/template/templateGroups", "mode": "gated-create",
            "rows_before": len(names), "rows_after": len(names),
            "wanted": wanted, "posted": [],
            "reason": "every group name exists (gate — a re-run POST is "
                      "a duplicate error)",
            "nePk_source": aggregate,
        }
    else:
        # only the MISSING names — a name that already exists must never
        # ride a POST again (duplicate error).
        _call(io, aggregate, "POST", "/template/templateGroups",
              json={"templates": missing}, timeout=300.0)
        detail["template_groups"] = {
            "path": "/template/templateGroups", "mode": "gated-create",
            "rows_before": len(names),
            "rows_after": len(names) + len(missing),
            "wanted": wanted, "posted": missing,
            "nePk_source": aggregate,
        }
    return detail


def _execute_summary(detail: Mapping[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    entries = detail["ne_pk"]["appliances"]
    sources = {str(entry["nePk_source"]) for entry in entries}
    source_note = sources.pop() if len(sources) == 1 else "mixed"
    pks = ", ".join(str(entry["nePk"]) for entry in entries)
    parts = [
        f"extras for {pks} (hostname-matched, nePk_source {source_note})"
    ]
    overlays = detail["overlays"]
    if overlays["posted"]:
        parts.append(f"overlays: {overlays['rows_after'] - overlays['rows_before']}"
                     f" association(s) posted")
    else:
        parts.append("overlays: already associated (no POST)")
    ids = detail["ids_state"]
    if ids["put"]:
        parts.append(f"ids: merge PUT {ids['rows_before']}->{ids['rows_after']} "
                      f"nePks (bucket '{ids['target_bucket']}')")
    else:
        parts.append("ids: fresh read already merged (no PUT)")
    sse = detail["hpe_sse"]
    if sse["posted"]:
        parts.append(f"hpe-sse: {sse['rows_after'] - sse['rows_before']} row(s) "
                     f"appended, lastUpdateTime preserved")
    else:
        parts.append("hpe-sse: rows already present (no POST)")
    app = detail["appexpress"]
    if app["posted"]:
        parts.append(f"appexpress: full replacement "
                     f"{app['rows_before']}->{app['rows_after']} rows")
    else:
        parts.append("appexpress: site pairs already present (no POST)")
    license_entries = detail["license"]["appliances"]
    granted = sum(1 for entry in license_entries
                  if entry["action"] == "granted")
    skipped = sum(1 for entry in license_entries
                  if entry["action"] == "skipped")
    if granted:
        parts.append(f"license: {granted} granted (verified)")
    if skipped:
        parts.append(f"license: {skipped} already staged "
                     f"(grant never re-issued)")
    groups = detail["template_groups"]
    if groups["posted"]:
        parts.append(f"template groups: {len(groups['posted'])} posted")
    else:
        parts.append("template groups: gate hit (no POST)")
    return "; ".join(parts)
