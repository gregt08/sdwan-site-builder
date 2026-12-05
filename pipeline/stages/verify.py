"""Stage 7 — verification checklist (JSON artifact; live probes out of scope).

Emits the ordered post-build checks used by the proven gate: Orchestrator
state, cluster, VRRP, regions, tunnels, licensing/IDS, lab identity, and
Mist connectivity.  Each item names the endpoint or readback to query and the
expected value — executing them against a live Orchestrator/Mist is out of
scope for this pipeline (dry-run only).

Provenance: gate items 1-10 of ``spr1/plan.json::gate_item_7_cloud_side`` +
``execution_order`` Phase 7 (VERIFY) + the Mist readback gate in
``sunnyvale-lab/create_mist_site.py``.
"""
from __future__ import annotations

from typing import Any

from ..ctx import BuildContext
from . import StageIO, StageResult

STAGE = "verify"


def _base_checks(ctx: BuildContext) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = [
        {
            "id": "orch-appliance-state",
            "area": "orchestrator",
            "check": "every appliance registered, approved and running",
            "how": "GET appliances; confirm nePks "
                   + ", ".join(ctx.ne_pks),
            "expected": "status running for each nePk",
        },
        {
            "id": "orch-group-region",
            "area": "orchestrator",
            "check": "appliances sit in the site group and region",
            "how": "GET /group/new siblings + GET /regions/appliances",
            "expected": f"group '{ctx.title}' (parent 6), region "
                        f"{ctx.manifest.get('region')}",
        },
        {
            "id": "orch-vrrp",
            "area": "vrrp",
            "check": "VRRP instances match the manifest",
            "how": "GET /appliance/rest?nePk=<pk>&url=vrrp for each appliance",
            "expected": _vrrp_expectation(ctx),
        },
        {
            "id": "orch-tunnels",
            "area": "tunnels",
            "check": "overlays associated and tunnels established",
            "how": "GET /gms/overlays/association + tunnel status per appliance",
            "expected": "overlays 1-5 associated; all tunnels up",
        },
        {
            "id": "orch-ids-state",
            "area": "orchestrator",
            "check": "IDS bucket contains every site appliance",
            "how": "GET /ids/state",
            "expected": f"nePks == union of the four arrays; site nePks in "
                        f"bucket '{ctx.manifest.get('ids_mode')}'",
        },
        {
            "id": "orch-license",
            "area": "orchestrator",
            "check": "base tier + Advanced Security granted",
            "how": "GET /license/portal/ec/account/license?nePk=<pk>",
            "expected": "tier display "
                        f"{((ctx.manifest.get('base_license_tier') or {}).get('display'))}, "
                        "adv_sec reqValue 1 when enabled",
        },
        {
            "id": "lab-identity",
            "area": "lab",
            "check": "generated lab renamed, no source tokens, no bridge adds",
            "how": f"inspect out/{ctx.code}.unl + identity-map.json",
            "expected": "0 source-token matches; network ids unchanged",
        },
    ]
    if ctx.is_edge_ha:
        checks.insert(2, {
            "id": "orch-cluster",
            "area": "cluster",
            "check": "edge-HA cluster initialized with both appliances",
            "how": "POST /cluster/initForEdgeHA result + GET edge-ha groups",
            "expected": f"cluster over {', '.join(ctx.ne_pks)}; haIf wan1",
        })
    return checks


def _vrrp_expectation(ctx: BuildContext) -> str:
    vrrp = ctx.manifest.get("vrrp") or {}
    instances = vrrp.get("instances") or []
    if not instances:
        return "no VRRP (standalone)"
    parts = [
        f"{inst.get('side')} {inst.get('interface', '')}"
        if "interface" in inst
        else f"{inst.get('side')} vlan {inst.get('vlan')} vip {inst.get('vip')} "
             f"group {inst.get('group')}"
        for inst in instances
    ]
    return (
        "; ".join(parts)
        + f"; priorities ec01={vrrp.get('ec01_priority', 200)} "
          f"ec02={vrrp.get('ec02_priority', 128)} (standalone: none)"
    )


def _mist_checks(ctx: BuildContext) -> list[dict[str, Any]]:
    return [
        {
            "id": "mist-site-readback",
            "area": "mist",
            "check": "site created with every requested field",
            "how": f"GET {ctx.mist_base}/sites/<SITE_ID>",
            "expected": "name/address/country/timezone/latlng/notes equal "
                        "the create body; tzoffset derived by Mist",
        },
        {
            "id": "mist-ecv-connected",
            "area": "mist",
            "check": "EC gateways registered and assigned to the site",
            "how": "GET /orgs/{org}/inventory",
            "expected": "EC01/EC02 rows: site_id == <SITE_ID>, adopted true",
        },
        {
            "id": "mist-vex-connected",
            "area": "mist",
            "check": "vEX adopted with the fresh outbound-ssh stanza",
            "how": "GET /orgs/{org}/inventory + device name readback",
            "expected": f"VJUNOS row name '{ctx.vex_hostname}', connected "
                        "true (note: connected dips false for one redial "
                        "cycle then returns true)",
        },
    ]


def build_checklist(ctx: BuildContext) -> dict[str, Any]:
    checks = _base_checks(ctx)
    if ctx.manifest.get("mist_onboarding", True):
        checks.extend(_mist_checks(ctx))
    return {
        "site": ctx.code,
        "deployment_type": ctx.deployment_type,
        "live_probes": "out of scope — dry-run artifact only",
        "checks": checks,
    }


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write ``verify-checklist.json``."""
    checklist = build_checklist(ctx)
    artifact = io.write_json("verify-checklist.json", checklist)
    return StageResult(
        STAGE, True, [artifact],
        f"{len(checklist['checks'])} verification item(s) across "
        "orchestrator/cluster/vrrp/regions/tunnels/mist",
    )
