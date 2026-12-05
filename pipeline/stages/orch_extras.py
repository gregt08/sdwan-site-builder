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
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult

STAGE = "orch_extras"

OVERLAY_IDS: tuple[str, ...] = ("1", "2", "3", "4", "5")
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
    tier = ctx.manifest.get("base_license_tier") or {}
    feature: dict[str, Any] = {}
    if ctx.manifest.get("advanced_security_license"):
        feature["adv_sec_unlimited"] = {
            "reqValue": 1,
            "display": "Advanced Security",
        }
    license_request = {
        "fx": {
            "mini": {"enable": False},
            "plus": {"enable": False},
            "tier": {
                "bandwidth": int(tier.get("bandwidth") or 0),
                "display": str(tier.get("display") or ""),
            },
            "boost": {"bandwidth": 0, "enable": False},
            "feature": feature,
        },
        "metered": {
            "boost": {"bandwidth": 0, "enable": False},
            "feature": {},
        },
    }
    return {
        "method": "POST",
        "path": "/license/portal/ec/account/license",
        "query": {"nePk": ctx.ne_pk(appliance)},
        "body": {"licenseRequest": license_request},
    }


def build_template_groups(ctx: BuildContext) -> dict[str, Any]:
    return {
        "method": "POST",
        "path": "/template/templateGroups",
        "body": {"templates": list(ctx.manifest.get("template_groups") or [])},
    }


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write all stage-4 artifacts."""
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
    return StageResult(
        STAGE, True, artifacts,
        f"overlays {len(OVERLAY_IDS)} + ids '{ctx.manifest.get('ids_mode')}' "
        f"+ appexpress {len(APPEXPRESS_GROUPS)} groups x {len(ctx.appliances)} "
        "appliance(s) + licenses",
    )
