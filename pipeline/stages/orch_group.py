"""Stage 2 — Orchestrator group / approval / site-code / region payloads.

Provenance:
- Group create: ``spr1/plan.json::orchestrator_writes.group`` ("create spoke
  group 'Spring' with parentId 6.Network") + Orchestrator bundle endpoint
  ``createGroup`` = ``POST /group/new`` (sdk-BHGJJUkx.js).
- Appliance approval: bundle ``discovery`` = ``/discovered`` with
  ``approve`` = ``POST /approve`` (sdk-BHGJJUkx.js); body shape flagged for
  confirmation at execution because no apply-file captured it.
- Site code: per-appliance wizard identity — hostname/location/coordinates/
  templates straight from ``sunnyvale-lab/build_wizard_payloads.py`` (wx 500
  primary / 650 secondary) and ``17.NE.wizard.json``.
- Region assign: ``POST /regions/appliances`` (bundle ``postApplianceAssociation``)
  with ``regionId 1 = NorthAmerica`` verified in ``spr1/plan.json``; other IDs
  follow the bundle's region ordering and are marked derived.
"""
from __future__ import annotations

from typing import Any

from ..ctx import Appliance, BuildContext
from . import StageIO, StageResult

STAGE = "orch_group"

#: ``regionId`` — NorthAmerica=1 verified (spr1/plan.json); rest derived
#: from the app's REGIONS order (app/schemas.py).
REGION_IDS: dict[str, int] = {
    "Default": 0,
    "NorthAmerica": 1,
    "EMEA": 2,
    "APAC": 3,
    "LatAm": 4,
    "SouthAmerica": 5,
}

#: Parent spoke group: 6.Network with siblings Orlando 13 / Yoder 14 /
#: Sunnyvale 15 (spr1/plan.json) — new sites hang under 6.
GROUP_PARENT_ID: int = 6


def _location(site: dict[str, Any]) -> dict[str, str]:
    return {
        "address": str(site.get("address") or ""),
        "city": "",
        "state": "",
        "zipCode": "",
        "country": str(site.get("country_code") or ""),
    }


def _site_code_entry(ctx: BuildContext, appliance: Appliance) -> dict[str, Any]:
    site = ctx.manifest.get("site") or {}
    return {
        "nePk": ctx.ne_pk(appliance),
        "hostname": ctx.hostnames[appliance],
        "coordinates": {
            "latitude": site.get("lat"),
            "longitude": site.get("lng"),
            "wx": 500 if appliance == "ec01" else 650,
            "wy": 300,
        },
        "location": _location(site),
        "templates": list(ctx.manifest.get("template_groups") or []),
        "geocode_needed": bool(site.get("geocode_needed")),
    }


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write group-create / appliance-approve / site-code / region-assign."""
    region = str(ctx.manifest.get("region") or "NorthAmerica")
    region_id = REGION_IDS.get(region)
    artifacts: list[str] = [
        io.write_json("group-create.json", {
            "method": "POST",
            "path": "/group/new",
            "body": {"name": ctx.title, "parentId": GROUP_PARENT_ID},
            "provenance": "spr1/plan.json orchestrator_writes.group; "
                          "endpoint sdk-BHGJJUkx.js createGroup",
        }),
        io.write_json("appliance-approve.json", {
            "method": "POST",
            "path": "/discovered/approve",
            "body": {"nePks": list(ctx.ne_pks)},
            "provenance": "sdk-BHGJJUkx.js discovery(/discovered)+approve; "
                          "body shape confirm at execution (no apply-file)",
        }),
        io.write_json("site-code.json", {
            "appliances": [_site_code_entry(ctx, app) for app in ctx.appliances],
        }),
        io.write_json("region-assign.json", {
            "method": "POST",
            "path": "/regions/appliances",
            "body": {
                "regionId": region_id,
                "regionName": region,
                "nePks": list(ctx.ne_pks),
            },
            "provenance": "NorthAmerica=1 verified spr1/plan.json; other ids "
                          "derived from app REGIONS order",
        }),
    ]
    if region_id is None:
        return StageResult(
            STAGE, False, artifacts,
            f"region {region!r} has no known regionId — resolve before write",
        )
    return StageResult(
        STAGE, True, artifacts,
        f"group '{ctx.title}' (parent {GROUP_PARENT_ID}) + {len(ctx.ne_pks)} "
        f"appliance(s) -> region {region}",
    )
