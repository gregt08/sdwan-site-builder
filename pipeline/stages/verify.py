"""Stage 7 — verification checklist (dry-run) + read-only GET execute.

Dry run: emits the ordered post-build checks used by the proven gate —
Orchestrator state, cluster, regions, tunnels, licensing/IDS, lab
identity, and Mist connectivity.  Each item names the endpoint or
readback to query and the expected value.

Execute mode (issue #33 chunk 11, ``docs/execute-plan.md`` stage 9 v1.1 —
every live route below is in the §2b probe log, all GETs):

* **READ-ONLY, hard rule:** verify dispatches GET and NOTHING else —
  never a POST/PUT/PATCH.  ``tests/pipeline/test_verify_execute.py``
  asserts this at source level (AST over this module: every method
  literal passed to a call is ``"GET"``) and at transport level (the
  exact dispatch list).
* **nePk reconciliation FIRST** — the landed chunk-4/6/7 pattern via the
  ``orch_deploy`` helpers: build-time ``19.NE/20.NE`` are guesses, so
  execute reads ``GET /appliance/approved`` and hostname-matches each
  manifest appliance; a missing row refuses legibly (the appliance-state
  check IS this read — the checklist's "how" text maps to it).
* **Each check records pass/fail/skip in the execute detail**
  (``verify-execute.json``): ``expected`` comes verbatim from the
  checklist item, ``observed`` from the live readback — no guessed
  values.  A legible-but-wrong readback is a per-check FAIL, never a
  stage crash; the stage collects every check before reporting, and a
  failing check makes the stage ``ok: False`` (execute stops at the
  first failed stage — the last stage failing is how the report says
  "the site does not match the plan").
* **Unreadable readbacks refuse loudly** (the chunk 6-8 pattern): an
  ids state without the four bucket lists, a Mist sites/inventory
  payload outside the verified shapes, or a scalar where the probe log
  proves a map raises ``ValueError`` — verify never reports a check
  from a shape it cannot read.
* **console/file items that do not map to a GET stay out of the live
  lane**: ``lab-identity`` (file inspection) is recorded ``skipped``
  with its runbook reason, not silently dropped.

Dry run includes the same checklist entry without making any reads.

Provenance: gate items 1-10 of ``spr1/plan.json::gate_item_7_cloud_side`` +
``execution_order`` Phase 7 (VERIFY) + the Mist readback gate in
``sunnyvale-lab/create_mist_site.py``.
"""
from __future__ import annotations

import base64
import ipaddress
import time
from typing import Any, Mapping

from ..ctx import (
    LAN_CLUSTER_LABEL, TRADITIONAL_HA_CLUSTER_PROFILE, BuildContext,
)
from . import StageIO, StageResult
# Execute helpers reused, not duplicated (the landed chunk-6/7 pattern:
# pure helpers imported from the stages that proved them — no stage is
# modified by importing from it).
from .mist_site import (
    _APPLIANCE_MACS_KEY,
    _SITE_READBACK_KEYS,
    _find_site,
    _inventory_rows,
    _mac12,
    _mist_device_id,
    _org_path,
    _site_readback_mismatches,
    _site_rows,
    build_site_create,
)
from .orch_deploy import (
    _approved_rows,
    _cluster_pair_in_list,
    _match_approved,
    _match_approved_by_tag,
    _row_hostname,
    _row_ne_pk,
    _tree_ne_pk,
)
from .orch_extras import (
    OVERLAY_IDS,
    _IDS_BUCKETS,
    _ids_current,
    _license_rows,
    _license_staged,
    _match_license_row,
    _overlay_map,
    _sse_enabled,
    build_license_desired_fx,
    build_license_grant,
    required_overlay_ids,
)
from .orch_group import GROUP_PARENT_ID, _find_group, _region_map

STAGE = "verify"

#: The org-wide HPE SSE association read (the ``orch-swg`` check).
ASSOCIATION_PATH = "/thirdPartyServices/axis/applianceAssociation"

#: [Live 2026-12-12, ORO1 build db8f1479] the ``orch-tunnels`` read of
#: ``GET /gms/overlays/association`` came back EMPTY for overlay '5'
#: immediately after the SSE stage, and the same overlay read 13 nePks
#: seconds later — the orchestrator builds the ``<CODE>_gtwan`` location
#: and its IPsec tunnels ASYNCHRONOUSLY (the ``swg_enable`` stage's own
#: docstring), so a freshly-built site legitimately reads incomplete for
#: minutes.  Verify therefore SETTLES on this one read: it re-reads until
#: every site nePk shows in every overlay id, bounded by the budget
#: below.  The assertion itself is unchanged (the same "every site pk in
#: every overlay" gate) — only a single-shot read can no longer fail an
#: otherwise-successful build.  Both knobs are module constants so tests
#: can neutralize the cadence.
OVERLAY_SETTLE_INTERVAL_S = 25.0   #: seconds between association re-reads
OVERLAY_SETTLE_BUDGET_S = 600.0    #: ~10 minutes, then a legible fail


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
            "id": "orch-wan-leases",
            "area": "orchestrator",
            "check": "every DHCP WAN interface holds a lease (no 0.0.0.0) on every appliance",
            "how": "per-appliance GET /appliance/rest?nePk=<nePk>&url=deployment",
            "expected": "rendered DHCP WAN subinterfaces all hold a non-0.0.0.0 IPv4 address",
        },
        {
            "id": "orch-tunnels",
            "area": "tunnels",
            "check": "overlays associated and tunnels established",
            "how": "GET /gms/overlays/association + tunnel status per appliance",
            "expected": ("overlays "
                         + ", ".join(required_overlay_ids(ctx))
                         + " associated"
                         + ("" if ctx.manifest.get("hpe_sse")
                            else " (SSE overlay excluded: hpe_sse off)")
                         + "; all tunnels up"),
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
            "id": "preconfig-sections",
            "area": "orchestrator",
            "check": "every preconfig carries the sections a working site "
                     "needs (overlays, AppExpress, VRRP, deployment)",
            "how": "GET /gms/appliance/preconfiguration; decode configData",
            "expected": "businessIntentOverlays + appExpressGroups + "
                        "deploymentInfo + vrrp.vrrpEntries on each "
                        f"{ctx.code}-EC row, including renderer-required "
                        "dhcpInfo/dhcpHA; Traditional-HA also requires its "
                        "clusterProfile and LAN Cluster label",
        },
        {
            "id": "orch-appexpress",
            "area": "orchestrator",
            "check": "AppExpress groups associated with every appliance",
            "how": "GET /applicationDefinition/appExpressGroup/association",
            "expected": "every group the RENDERER emits "
                        "(preconfig_ztp.app_express_groups) lists every "
                        "site nePk — the expectation is derived from the "
                        "renderer, never restated here",
        },
        {
            "id": "orch-idsips",
            "area": "orchestrator",
            "check": "the applied IDS/IPS mode is the one the manifest asks "
                     "for",
            "how": "the staged preconfig's idsIpsConfig.mode (the same "
                   "preconfiguration read as preconfig-sections)",
            "expected": "preconfig_ztp.ids_ips_mode(ctx) on every site row; "
                        "skipped when the manifest's ids_mode is off",
        },
        {
            "id": "orch-sse",
            "area": "orchestrator",
            "check": "appliances associated with HPE SSE (SWG tunnels)",
            "how": "GET /thirdPartyServices/axis/applianceAssociation "
                   "(the org-wide '.enabled' list)",
            "expected": f"nePks {', '.join(ctx.ne_pks)} in the 'enabled' "
                        "list when hpe_sse is on; check skipped otherwise "
                        "(the orch builds the <CODE>_gtwan location and "
                        "its IPsec tunnels asynchronously)",
        },
        {
            "id": "lab-identity",
            "area": "lab",
            "check": "generated lab renamed, no source tokens, no bridge adds",
            "how": f"inspect out/{ctx.lab_filename} + identity-map.dry-run.json "
                   "(dry run) or identity-map.json (execute)",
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
    elif ctx.is_traditional_ha:
        checks.insert(2, {
            "id": "orch-cluster",
            "area": "cluster",
            "check": "Traditional-HA cluster initialized with both appliances",
            "how": "GET /cluster?cached=false (cached fallback on ServerError)",
            "expected": (f"cluster over {', '.join(ctx.ne_pks)} in sync; "
                         f"profile {TRADITIONAL_HA_CLUSTER_PROFILE}; "
                         f"LAN label {LAN_CLUSTER_LABEL}"),
        })
    return checks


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
            "id": "mist-switch-trunk",
            "area": "mist",
            "check": "switch template trunks carry the site VLAN explicitly",
            "how": "GET /orgs/{org}/networktemplates",
            "expected": f"'{ctx.code}-vEX-Baseline' port_usage trunk = mode "
                        f"trunk + networks containing LAB-CORE and {ctx.code}",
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
    """Write ``verify-checklist.json`` (+ ``verify-execute.json`` live)."""
    checklist = build_checklist(ctx)
    artifact = io.write_json("verify-checklist.json", checklist)
    if io.dry_run:
        # Byte-identical dry-run output: the read-only live checks live
        # only in the execute block below (issue #33 chunk 11, AC
        # "dry-run parity").
        return StageResult(
            STAGE, True, [artifact],
            f"{len(checklist['checks'])} verification item(s) across "
            "orchestrator/cluster/regions/tunnels/mist",
        )

    # ---- execute (issue #33 chunk 11) ------------------------------------
    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io, checklist)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded the failed attempt in the ledger (or
        # nothing was dispatched at all — a pre-read refusal); the error
        # text rides the summary, the checklist artifact stays on disk.
        return StageResult(STAGE, False, [artifact],
                           f"{type(exc).__name__}: {exc}")
    artifacts = [artifact, io.write_json("verify-execute.json", detail)]
    # Plan semantics: a legible-but-wrong readback is a per-check FAIL
    # recorded in the detail; a failed check makes the stage ok: False
    # (execute stops at the first failed stage — verify is last, so the
    # exit code carries the "site does not match the plan" signal).
    failed = [c for c in detail["checks"] if c["status"] == "fail"]
    return StageResult(STAGE, not failed, artifacts,
                       _execute_summary(detail))


# ------------------------------------------------------- execute helpers
def _call(io: StageIO, ne_pk_source: str, method: str, path: str,
          **kwargs: Any) -> Any:
    """``io.call`` with every record the call creates stamped
    ``nePk_source`` — success or typed error, the ledger is the evidence
    and the stamp rides it into ``report["calls"]`` (the chunk-4/6
    pattern: every post-reconciliation record carries the source —
    aggregate for site-level checks, per-appliance where a read is
    attributed to one box; only the reconciliation read itself stays
    unstamped)."""
    before = len(io.calls)
    # Runtime read-only guard: this stage is GET-only by design (plan
    # Stage 9). The AST test additionally pins the SOURCE to "GET"
    # literals; this guard holds even if a future edit routes a
    # non-literal or keyword method through here — nothing write-capable
    # can reach the wire from verify, whatever the call shape.
    if str(method).upper() != "GET":
        raise ValueError(
            f"verify stage is read-only: refusing to dispatch "
            f"{str(method).upper()} {path} (only GET is allowed here)"
        )
    try:
        return io.call(STAGE, "orch", method, path, **kwargs)
    finally:
        for record in io.calls[before:]:
            record["nePk_source"] = ne_pk_source


def site_location_warning(ctx: BuildContext) -> str:
    """A buildable site with no coordinates sits at 0,0 — say so once.

    Never fatal: an unattended build must not depend on geocoding having
    run, but the operator should see that the site is plotted at the Gulf
    of Guinea rather than the address they typed.
    """
    site = ctx.manifest.get("site") or {}
    if site.get("lat") in (None, "") or site.get("lng") in (None, ""):
        return ("site coordinates absent (geocode_needed) — the appliance "
                "was approved at 0,0; geocode the address for a correct map "
                "location")
    return ""


def ids_ips_verdict(ctx: BuildContext,
                    rows: list[dict[str, Any]]) -> tuple[str, Any]:
    """Is the staged IDS/IPS mode the one the manifest asked for?

    [Greg audit 2026-12-13] IDS/IPS was never applied because every site had
    it off — a mode nobody asserted.  The expectation is the renderer's own
    conversion (:func:`preconfig_ztp.ids_ips_mode`), so an enum drift cannot
    pass silently.  Evidence is the STAGED preconfig (the appliance has no
    read-only ids resource through the orch proxy — probed live: 404),
    which is what the orchestrator applies verbatim.
    """
    import base64

    import yaml as _yaml

    from .preconfig_ztp import IDS_MODE_LABELS, ids_ips_mode

    want = ids_ips_mode(ctx)
    if want == IDS_MODE_LABELS["off"]:
        return "skipped", "ids_mode is off in the manifest — nothing to assert"

    tags = ctx.expected_tags
    by_tag = {str(row.get("tag") or "").strip(): row for row in rows}
    obs: dict[str, Any] = {}
    failures: list[str] = []
    for appliance in ctx.appliances:
        tag = str(tags.get(appliance) or "")
        row = by_tag.get(tag)
        if row is None:
            obs[tag or appliance] = "no preconfig row with this tag"
            failures.append(f"{tag or appliance}: peer missing")
            continue
        try:
            text = base64.b64decode(row.get("configData") or "").decode(
                "utf-8", "replace")
            parsed = _yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001 - unreadable evidence
            obs[tag] = f"unreadable: {type(exc).__name__}"
            continue
        mode = str(((parsed or {}).get("idsIpsConfig") or {}).get("mode")
                   or "")
        obs[tag] = mode or "<no idsIpsConfig>"
        if mode != want:
            failures.append(
                f"{tag}: expected idsIpsConfig.mode {want!r}, observed "
                f"{mode or '<none>'!r}")
    if failures:
        return "fail", {"expected": want, "observed": obs,
                        "failures": failures}
    return "pass", {"expected": want, "observed": obs}


def expected_preconfig_contract(ctx: BuildContext) -> dict[str, Any]:
    """What the renderer MUST have written, per peer, derived once.

    Reuses the renderer's own resolver (``_lan_dhcp``) so the verifier
    cannot drift from the template: the review's P0-1 was a verifier
    looking for top-level ``dhcpInfo`` while the template nests it under
    ``deploymentInfo.dhcpInfo`` — a false negative that failed a green
    build.
    """
    from pipeline.stages import preconfig_ztp as _pc

    dhcp: dict[str, Any] = {}
    for appliance in ctx.appliances:
        block = _pc._lan_dhcp(ctx, appliance)
        dhcp[appliance] = ({
                "path": "deploymentInfo.dhcpInfo",
                "interface": str(block.get("interface") or ""),
                "start": str(block.get("start") or ""),
                "end": str(block.get("end") or ""),
                "gateway": str(block.get("gateway") or ""),
                "role": block.get("role"),
                "own_ip": str(block.get("own_ip") or ""),
                "peer_ip": str(block.get("peer_ip") or ""),
                "relationship": str(block.get("relationship") or ""),
            } if block else None)
    overlays = _pc.business_intent_overlays(ctx)
    groups = [str(name) for name in
              (ctx.manifest.get("app_express_groups") or [])]
    vip = ""
    for inst in ((ctx.manifest.get("vrrp") or {}).get("instances") or []):
        if isinstance(inst, dict) and \
                str(inst.get("side") or "lan").lower() == "lan":
            vip = str(inst.get("vip") or "")
            break
    return {
        "dhcp": dhcp,
        "overlays": overlays,
        "groups": groups,
        "vip": vip,
        "lan_label": LAN_CLUSTER_LABEL if ctx.is_traditional_ha else "",
        "cluster_profile": (TRADITIONAL_HA_CLUSTER_PROFILE
                            if ctx.is_traditional_ha else ""),
    }


def preconfig_sections_verdict(ctx: BuildContext,
                               rows: list[dict[str, Any]]
                               ) -> tuple[str, Any]:
    """PASS / FAIL / UNKNOWN with a sanitized per-peer, per-field report.

    Contract rules (review P0-1): exact tag per appliance, structured
    values (never substring search), sections required only when the
    manifest asks for them, and unreadable evidence reported as unknown
    rather than as a pass or a device fault.
    """
    import yaml as _yaml

    contract = expected_preconfig_contract(ctx)
    tags = ctx.expected_tags
    by_tag = {str(row.get("tag") or "").strip(): row for row in rows}
    obs: dict[str, Any] = {}
    failures: list[str] = []
    unknown = False

    for appliance in ctx.appliances:
        tag = str(tags.get(appliance) or "")
        row = by_tag.get(tag)
        if row is None:
            obs[tag or appliance] = ("peer missing: no preconfig row "
                                    "carries this tag")
            failures.append(f"{tag or appliance}: peer missing")
            continue
        try:
            text = base64.b64decode(row.get("configData") or "").decode(
                "utf-8", "replace")
            parsed = _yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001 - unreadable evidence
            obs[tag] = f"unreadable: {type(exc).__name__}"
            unknown = True
            continue
        if not isinstance(parsed, dict):
            obs[tag] = "unreadable: not a YAML mapping"
            unknown = True
            continue

        problems: list[str] = []
        want_dhcp = contract["dhcp"].get(appliance)
        if want_dhcp is None:
            entries = ((parsed.get("deploymentInfo") or {})
                       .get("dhcpInfo") or [])
            if not isinstance(entries, list):
                entries = [entries] if entries else []
            if entries:
                problems.append(
                    "deploymentInfo.dhcpInfo: expected no server entry, "
                    f"observed {len(entries)} entr(y/ies)")
        else:
            entries = ((parsed.get("deploymentInfo") or {})
                       .get("dhcpInfo") or [])
            if not isinstance(entries, list):
                entries = [entries] if entries else []
            match = next((e for e in entries if isinstance(e, dict)
                          and str(e.get("dhcpInterfaceName") or "")
                          == want_dhcp["interface"]), None)
            if match is None:
                problems.append(
                    f"{want_dhcp['path']}[{want_dhcp['interface']}]: "
                    f"expected a server entry, observed "
                    f"{len(entries)} entr(y/ies)")
            else:
                for field, want in (("startIpAddress", want_dhcp["start"]),
                                    ("endIpAddress", want_dhcp["end"]),
                                    ("gatewayIpAddress",
                                     want_dhcp["gateway"])):
                    got = str(match.get(field) or "")
                    if want and got != want:
                        problems.append(
                            f"{want_dhcp['path']}[{field}]: expected "
                            f"{want!r}, observed {got!r}")
                dhcp_ha = match.get("dhcpHA")
                if want_dhcp["role"] is None:
                    if dhcp_ha is not None:
                        problems.append(
                            f"{want_dhcp['path']}.dhcpHA: expected absent, "
                            f"observed {dhcp_ha!r}")
                else:
                    expected_ha = {
                        "dhcpFailoverRole": want_dhcp["role"],
                        "ipAddress": want_dhcp["own_ip"],
                        "peerIpAddress": want_dhcp["peer_ip"],
                        "foRelationshipName": want_dhcp["relationship"],
                    }
                    for field, want in expected_ha.items():
                        got = (dhcp_ha or {}).get(field) \
                            if isinstance(dhcp_ha, dict) else None
                        if str(got or "") != want:
                            problems.append(
                                f"{want_dhcp['path']}.dhcpHA.{field}: "
                                f"expected {want!r}, observed "
                                f"{str(got or '')!r}")

        if contract["cluster_profile"]:
            got_profile = str((parsed.get("applianceInfo") or {}).get(
                "clusterProfile") or "")
            if got_profile != contract["cluster_profile"]:
                problems.append(
                    "applianceInfo.clusterProfile: expected "
                    f"{contract['cluster_profile']!r}, observed "
                    f"{got_profile or '<none>'!r}")
            from .preconfig_ztp import interface_plan as _interface_plan
            lan_name = next(
                (str(intf["name"]) for intf in
                 _interface_plan(ctx, appliance)
                 if intf.get("type") == "lan"),
                f"lan0.{ctx.lan_vlan}")
            interfaces = ((parsed.get("deploymentInfo") or {})
                          .get("deploymentInterfaces") or [])
            lan_intf = next((intf for intf in interfaces
                             if isinstance(intf, dict)
                             and str(intf.get("interfaceName") or "")
                             == lan_name
                             and str(intf.get("interfaceType") or "")
                             == "lan"), None)
            got_label = str((lan_intf or {}).get("interfaceLabel") or "")
            if got_label != contract["lan_label"]:
                problems.append(
                    f"deploymentInfo.deploymentInterfaces[{lan_name}]"
                    ".interfaceLabel: expected "
                    f"{contract['lan_label']!r}, observed "
                    f"{got_label or '<none>'!r}")

        got_overlays = {
            str(o.get("name") or "") if isinstance(o, dict) else str(o)
            for o in ((parsed.get("businessIntentOverlays") or {})
                      .get("overlays") or [])
        }
        missing_overlays = [n for n in contract["overlays"]
                            if n not in got_overlays]
        if missing_overlays:
            problems.append("businessIntentOverlays.overlays: missing "
                            + ", ".join(missing_overlays))

        got_groups = {str(g) for g in (parsed.get("appExpressGroups") or [])}
        missing_groups = [g for g in contract["groups"] if g not in got_groups]
        if missing_groups:
            problems.append("appExpressGroups: missing "
                            + ", ".join(missing_groups))

        if contract["vip"]:
            entries = ((parsed.get("vrrp") or {}).get("vrrpEntries") or [])
            vips = {str(e.get("virtualIpAddress") or "")
                    for e in entries if isinstance(e, dict)}
            if contract["vip"] not in vips:
                problems.append(
                    f"vrrp.vrrpEntries.virtualIpAddress: expected "
                    f"{contract['vip']!r}, observed "
                    f"{sorted(vips) or '<none>'}")

        obs[tag] = "complete" if not problems else "; ".join(problems)
        failures.extend(f"{tag}: {p}" for p in problems)

    if unknown and not failures:
        return "unknown", obs
    return ("fail" if failures else "pass"), obs


def _readable(payload: Any, route: str) -> Any:
    """Loud refusal for a readback whose TYPE cannot be read at all.

    The probe log (``docs/execute-plan.md`` §2b) proves every verify
    route returns a map or a list — a ``None``/scalar body is NOT a
    legitimate empty state any check could be reported from.  A
    structured-but-wrong payload is NOT refused here: it is legible
    enough to compare against, so it becomes a per-check fail instead.
    """
    if not isinstance(payload, (list, dict)):
        raise ValueError(
            f"GET {route} returned an unreadable shape "
            f"({type(payload).__name__}) — refusing to verify blind"
        )
    return payload


def _reconcile(io: StageIO, ctx: BuildContext
               ) -> tuple[dict[str, str], dict[str, str], str,
                          list[dict[str, Any]]]:
    """nePk reconciliation from ``GET /appliance/approved`` — the landed
    chunk-4/6/7 pattern via the ``orch_deploy`` helpers: each manifest
    appliance is matched by HOSTNAME (never by order, never by the
    build-time guess); a missing/shapeless row refuses legibly."""
    # [Live calibration 2026-12-08, runs 5c117d00/86d19d07] the same
    # two-list join orch_deploy/orch_extras/mist_site use: the discovery
    # rows keep the FACTORY hostname (tag is the fallback identity) and
    # carry NO nePk live — the nePk joins from GET /appliance tree rows
    # by EITHER hostname (pre-apply factory name, post-apply manifest
    # name).
    rows = _approved_rows(io.call(STAGE, "orch", "GET", "/appliance/approved"))
    appliance_rows = _approved_rows(
        io.call(STAGE, "orch", "GET", "/appliance"))
    ne_pks: dict[str, str] = {}
    sources: dict[str, str] = {}
    detail: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        hostname = ctx.hostnames[appliance]
        row = _match_approved(rows, hostname)
        match_field = "hostname"
        if row is None:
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
                f"/appliance/approved — matched by HOSTNAME then TAG, "
                f"never by order; the verify checks cannot run against "
                f"a guessed nePk; approved rows show: {seen}"
            )
        ne_pk = _row_ne_pk(row)
        if ne_pk is None:
            ne_pk = _tree_ne_pk(appliance_rows, row, hostname)
        if ne_pk is None:
            raise ValueError(
                f"approved row for {appliance} (hostname "
                f"{_row_hostname(row)!r}) carries no nePk-looking id and "
                f"no GET /appliance row joins on that hostname — "
                "refusing to verify against a guessed nePk"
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


def _execute(ctx: BuildContext, io: StageIO,
             checklist: dict[str, Any]) -> dict[str, Any]:
    """The read-only live checks (issue #33 chunk 11); every request is a
    GET through :meth:`StageIO.call` — the stage never reads env and
    never constructs a URL itself, and never dispatches a write.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded
    in the ledger) or :class:`ValueError` (loud refusal on an unreadable
    readback / unmatched appliance).  A legible-but-wrong readback is a
    per-check FAIL, not a raise — every check is collected before the
    stage reports.
    """
    items = {check["id"]: check for check in checklist["checks"]}
    results: list[dict[str, Any]] = []

    def record(check_id: str, status: str, observed: Any,
               **extra: Any) -> None:
        item = items.get(check_id, {})
        results.append({
            "id": check_id,
            "area": item.get("area"),
            "status": status,               # pass | fail | skipped
            "expected": item.get("expected"),
            "observed": observed,
            **extra,
        })

    # ---- nePk reconciliation (the appliance-state read itself) ---------
    ne_pks, sources, aggregate, ne_pk_detail = _reconcile(io, ctx)
    site_pks = [ne_pks[app] for app in ctx.appliances]
    record(
        "orch-appliance-state", "pass",
        f"every appliance hostname-matched in GET /appliance/approved: "
        + ", ".join(
            f"{app}={ne_pks[app]} ({sources[app]})" for app in ctx.appliances
        ),
    )

    # ---- 2. group + region (the checklist's orch-group-region) ---------
    tree = _readable(_call(io, aggregate, "GET", "/gms/group"),
                     "/gms/group")
    node = _find_group(tree, ctx.title, GROUP_PARENT_ID)
    region_rows = _readable(_call(io, aggregate, "GET",
                                  "/regions/appliances"),
                            "/regions/appliances")
    region_map = _region_map(region_rows)
    want_region = str(ctx.manifest.get("region") or "NorthAmerica")
    observed_regions = {
        pk: (region_map.get(pk) or {}).get("regionName") for pk in site_pks
    }
    region_ok = (node is not None
                 and all(name == want_region
                         for name in observed_regions.values()))
    record(
        "orch-group-region", "pass" if region_ok else "fail",
        {"group": node.get("id") if node is not None else "<missing>",
         "group_parent": GROUP_PARENT_ID,
         "regions": observed_regions},
    )

    # ---- 3. cluster (edge_ha only; the checklist adds the item there) --
    if ctx.is_edge_ha or ctx.is_traditional_ha:
        # GET /cluster?cached=false (the FULL list) — 404 (NotFound) is
        # tolerated as "cluster absent"; matching is by MEMBER nePks,
        # never by name ([live 2026-12-08] the orch names init-created
        # clusters Cluster__N, so a clusterName=<code> read shows {}
        # even after formation SUCCEEDED — same rule as orch_deploy's
        # gate).  NOT orch_deploy._cluster_pair_read: that helper stamps
        # its ledger records with the orch_deploy stage name, and a
        # verify check must attribute its own reads.
        from ..http import NotFound, ServerError  # lazy: dry-run never loads it

        cached_fallback = False
        try:
            payload = _call(io, aggregate, "GET", "/cluster",
                            params={"cached": "false"})
        except NotFound:
            payload = None
        except ServerError:
            # [Live calibration 2026-12-09, ORO1 run 32867a69] the
            # uncached full-list rebuild 500s tenant-wide when ANY
            # cluster is orphaned (dead members left by a lab
            # deletion) — the CACHED map keeps serving, so read it and
            # match members there; same rule as orch_deploy's gate.
            cached_fallback = True
            payload = _call(io, aggregate, "GET", "/cluster",
                            params={"cached": "true"})
        # [Live 2026-12-09, ORO1 verify] match by the RECONCILED pair
        # — the build-time guesses (19/20.NE for ORO1) match SPR1's
        # live cluster and the check false-positives.
        pair = _cluster_pair_in_list(payload, ne_pks)
        members = pair is not None
        in_sync = (members and isinstance(pair[1], dict)
                   and pair[1].get("inSync") is True)
        if ctx.is_traditional_ha and members:
            observed_in_sync = (pair[1].get("inSync", "<missing>")
                                if isinstance(pair[1], dict)
                                else "<unavailable>")
            cluster_status = "pass" if in_sync else "fail"
            cluster_observed = (
                f"cluster '{pair[0]}' carries both pair nePks in "
                f"GET /cluster?cached="
                f"{'true' if cached_fallback else 'false'}"
                if in_sync else
                f"cluster '{pair[0]}' carries both pair nePks "
                f"{', '.join(site_pks)} but inSync={observed_in_sync!r} in "
                f"GET /cluster?cached="
                f"{'true' if cached_fallback else 'false'}")
        else:
            cluster_status = "pass" if members else "fail"
            cluster_observed = (
                f"cluster '{pair[0]}' carries both pair nePks in "
                f"GET /cluster?cached={'true' if cached_fallback else 'false'}"
                if members else
                "no cluster in GET /cluster?cached="
                f"{'true (cached fallback)' if cached_fallback else 'false'} "
                "carries BOTH pair nePks")
        record(
            "orch-cluster", cluster_status, cluster_observed,
            inSync=(pair[1].get("inSync")
                    if pair and isinstance(pair[1], dict) else None),
        )

    # [Greg 2026-12-11] the VRRP readback section (was step 4) is GONE:
    # nothing in the lane stages or asserts VRRP any more — the preconfig
    # carries the cluster/HA shape only (haConfig), and verify keeps its
    # cluster / interface / MAC / region / site checks.  The remaining
    # section numbers are left as they were.

    # ---- 5. overlay association (tunnels gate) -------------------------
    # [Live 2026-12-12, ORO1 build db8f1479] the FIRST read came back
    # empty for overlay '5' while the same overlay carried 13 nePks
    # seconds later: the orch builds the <CODE>_gtwan location and its
    # IPsec tunnels asynchronously (documented in swg_enable), so a
    # freshly-built site legitimately reads incomplete for minutes.
    # This is a SETTLE, not a loosening — the gate is still "every site
    # nePk in EVERY overlay id", it just re-reads (GETs only) until the
    # budget expires instead of failing a good build on one read.
    settle_started = time.monotonic()
    settle_polls = 0
    missing_overlays: dict[str, list[str]] = {}
    while True:
        overlay_raw = _readable(_call(io, aggregate, "GET",
                                      "/gms/overlays/association"),
                                "/gms/overlays/association")
        overlay_map = _overlay_map(overlay_raw)
        missing_overlays = {
            oid: [pk for pk in site_pks
                  if pk not in overlay_map.get(oid, [])]
            for oid in required_overlay_ids(ctx)
        }
        missing_overlays = {oid: pks for oid, pks in missing_overlays.items()
                            if pks}
        settle_polls += 1
        if not missing_overlays or (
                time.monotonic() - settle_started
                >= OVERLAY_SETTLE_BUDGET_S):
            break
        time.sleep(OVERLAY_SETTLE_INTERVAL_S)
    settle_elapsed_s = time.monotonic() - settle_started
    overlay_observed = {
        oid: sum(1 for pk in site_pks if pk in overlay_map.get(oid, []))
        for oid in OVERLAY_IDS
    }
    overlays_ok = not missing_overlays
    record(
        "orch-tunnels", "pass" if overlays_ok else "fail",
        {"site_pks_associated_per_overlay": overlay_observed,
         "site_pks": len(site_pks),
         "settle_polls": settle_polls,
         "settle_elapsed_s": round(settle_elapsed_s, 1),
         "settle_budget_s": OVERLAY_SETTLE_BUDGET_S,
         # empty when settled; on expiry it names the overlay ids and
         # the nePks still missing from each of them
         "missing_overlays": missing_overlays},
    )

    # ---- 6. ids state (bucket + union gate) ----------------------------
    ids_raw = _readable(_call(io, aggregate, "GET", "/ids/state"),
                        "/ids/state")
    buckets = _ids_current(ids_raw)
    mode = str(ctx.manifest.get("ids_mode") or "off")
    target = mode if mode in _IDS_BUCKETS else "disabled"
    union: list[str] = []
    for name in _IDS_BUCKETS:
        for pk in buckets[name]:
            if pk not in union:
                union.append(pk)
    # [Live 2026-12-09, ORO1 verify] the live orch keeps the payload's
    # nePks list EMPTY — the four bucket arrays are the source of truth;
    # the gate is the site pair being present in the union (the old
    # payload-equality assumed a fixture shape and could never pass).
    union_ok = all(pk in union for pk in site_pks)
    bucket_of = {pk: next((name for name in _IDS_BUCKETS
                           if pk in buckets[name]), None)
                 for pk in site_pks}
    ids_ok = union_ok and all(
        bucket_of[pk] == target for pk in site_pks)
    record(
        "orch-ids-state", "pass" if ids_ok else "fail",
        {"nePks_union_matches": union_ok,
         "target_bucket": target,
         "site_pks_buckets": bucket_of},
    )

    # ---- 7. license (tier + adv_sec readback gate) ---------------------
    license_raw = _readable(_call(io, aggregate, "GET",
                                  "/license/portal/appliance"),
                            "/license/portal/appliance")
    license_rows = _license_rows(license_raw)
    license_observed: dict[str, str] = {}
    license_ok = True
    for appliance in ctx.appliances:
        # [2026-12-10] the gate compares against the FULL desired
        # request (manifest tier — landed by the preconfig's
        # ecLicensing — + adv_sec); the WIRE body is the delta
        # (build_license_grant), never the gate's model.
        request = build_license_desired_fx(ctx, appliance)
        matched = _match_license_row(license_rows, ne_pks[appliance])
        staged = _license_staged(matched, request)
        license_observed[ne_pks[appliance]] = (
            "staged (tier + adv_sec mirror the manifest)" if staged
            else "not staged")
        license_ok = license_ok and staged
    record("orch-license", "pass" if license_ok else "fail",
           license_observed)

    # ---- 8. HPE SSE association (orch-sse, flag-gated) ------------------
    # [Greg directive 2026-12-09] swg_enable writes the association; the
    # verify leg only READS it back — both site nePks in the org-wide
    # '.enabled' list.  Flag off (or absent) -> the check is SKIPPED with
    # zero HTTP calls, exactly like the stage itself.
    if ctx.manifest.get("hpe_sse"):
        enabled_rows = _sse_enabled(_call(
            io, aggregate, "GET", ASSOCIATION_PATH))
        known = {str(row.get("nePk")) for row in enabled_rows
                 if isinstance(row, dict)}
        missing = [pk for pk in site_pks if pk not in known]
        record(
            "orch-sse", "pass" if not missing else "fail",
            {"site_pks_associated": {pk: pk in known for pk in site_pks},
             "enabled_rows": len(enabled_rows),
             "missing": missing},
        )
    else:
        record(
            "orch-sse", "skipped", None,
            reason="hpe_sse not enabled in the manifest (flag off)",
        )

    # ---- 8-10. Mist checks (mist_onboarding gates the whole group) -----
    if ctx.manifest.get("mist_onboarding", True):
        site_rows = _site_rows(_readable(
            io.call(STAGE, "mist", "GET", _org_path(ctx, "/sites")),
            "/orgs/{org}/sites"))
        row = _find_site(site_rows, ctx.name)
        site_id: Any = None
        if row is None:
            record(
                "mist-site-readback", "fail",
                f"no site named {ctx.name!r}; sites readback shows: "
                + (", ".join(sorted(
                    {str(r.get("name") or "<no name>") for r in site_rows}
                )) or "<empty>"),
            )
        else:
            site_id = row.get("id")
            mismatches = _site_readback_mismatches(
                row, build_site_create(ctx)["body"])
            if not site_id:
                record(
                    "mist-site-readback", "fail",
                    f"site {ctx.name!r} matched by name but carries no id "
                    f"— cannot verify the inventory site_id against it",
                )
            elif mismatches:
                record(
                    "mist-site-readback", "fail",
                    f"site_id {site_id} readback differs on "
                    f"{', '.join(mismatches)}",
                )
            else:
                record(
                    "mist-site-readback", "pass",
                    f"site_id {site_id}; "
                    f"{len(_SITE_READBACK_KEYS) + 2} requested field(s) "
                    f"match the create body",
                )
        if site_id is None:
            record("mist-ecv-connected", "skipped", None,
                   reason="site not found (see mist-site-readback)")
            record("mist-vex-connected", "skipped", None,
                   reason="site not found (see mist-site-readback)")
        else:
            inv_rows = _inventory_rows(_readable(
                io.call(STAGE, "mist", "GET", _org_path(ctx, "/inventory")),
                "/orgs/{org}/inventory"))
            # ---- ECV rows: site_id match by MAC (never guessed) -------
            macs_raw = ctx.manifest.get(_APPLIANCE_MACS_KEY) or {}
            macs = {app: _mac12(macs_raw.get(app)) for app in ctx.appliances}
            if not all(macs.values()):
                record(
                    "mist-ecv-connected", "skipped", None,
                    reason="manifest 'appliance_macs' missing/incomplete — "
                           "the gate matches rows BY MAC and the builder "
                           "never guesses one",
                )
            else:
                ecv_observed: dict[str, str] = {}
                ecv_ok = True
                for appliance in ctx.appliances:
                    inv_row = next(
                        (r for r in inv_rows
                         if _mac12(r.get("mac")) == macs[appliance]),
                        None)
                    # [Live 2026-12-10, run 752c79dc] the PR #122 lesson
                    # in verify's own gate: the manifest-entered MAC can
                    # drift from the box's REAL Mist identity (both
                    # Orono appliances), and a by-manifest miss would
                    # fail on a MAC Mist never shows.  The box reports
                    # its deviceId itself (orch-proxied mist/status) —
                    # ground truth; the manifest MAC is the first
                    # attempt only.  The extra GET happens ONLY on a
                    # miss, so the healthy call sequence is unchanged.
                    resolution = "manifest mac"
                    if inv_row is None:
                        try:
                            status_payload = io.call(
                                STAGE, "orch", "GET", "/appliance/rest",
                                params={"nePk": ne_pks[appliance],
                                        "url": "mist/status"})
                        except Exception:
                            status_payload = None
                        device_id = _mac12(_mist_device_id(
                            status_payload)) if status_payload else None
                        if device_id and device_id != macs[appliance]:
                            inv_row = next(
                                (r for r in inv_rows
                                 if _mac12(r.get("mac")) == device_id),
                                None)
                            resolution = (
                                "live deviceId (manifest mac drifted)")
                    row_site = str((inv_row or {}).get("site_id") or "")
                    if inv_row is not None:
                        note = f"site_id {row_site}"
                        if resolution != "manifest mac":
                            note += f" [{resolution}]"
                        ecv_observed[appliance] = note
                    else:
                        ecv_observed[appliance] = (
                            f"no inventory row for MAC {macs[appliance]} "
                            "(manifest) nor the box's live deviceId")
                    ecv_ok = ecv_ok and row_site == str(site_id)
                record("mist-ecv-connected",
                       "pass" if ecv_ok else "fail", ecv_observed)
            # ---- vEX row: by NAME (the checklist's readback) ----------
            vex_row = next(
                (r for r in inv_rows
                 if str(r.get("name") or "").strip().casefold()
                 == ctx.vex_hostname.strip().casefold()),
                None)
            vex_site = str((vex_row or {}).get("site_id") or "")
            vex_ok = vex_row is not None and vex_site == str(site_id)
            record(
                "mist-vex-connected", "pass" if vex_ok else "fail",
                (f"row '{ctx.vex_hostname}' found, site_id {vex_site}"
                 if vex_row is not None else
                 f"no inventory row named {ctx.vex_hostname!r}; names: "
                 + (", ".join(sorted(
                     {str(r.get("name") or "<no name>") for r in inv_rows}
                 )) or "<empty>")),
            )
    else:
        reason = ("mist_onboarding=false, so mist_site did not run and "
                  "no appliance MACs were persisted")
        record("mist-site-readback", "skipped", None, reason=reason)
        record("mist-ecv-connected", "skipped", None, reason=reason)
        record("mist-vex-connected", "skipped", None, reason=reason)

    # ---- preconfig sections (rendered contract, per peer) --------------
    if "preconfig-sections" in items:
        rows = _readable(
            _call(io, aggregate, "GET", "/gms/appliance/preconfiguration"),
            "/gms/appliance/preconfiguration")
        record("preconfig-sections", *preconfig_sections_verdict(ctx, rows))
        record("orch-idsips", *ids_ips_verdict(ctx, rows))

    # ---- AppExpress group association ----------------------------------
    if "orch-appexpress" in items:
        # [Greg doctrine 2026-12-13] the expected group list comes from the
        # RENDERER (preconfig_ztp.app_express_groups) — the earlier check
        # restated it from the manifest, which is the drift class that cost
        # us the preconfig verifier.
        from .preconfig_ztp import app_express_groups as _render_groups

        want_groups = _render_groups(ctx)
        assoc = _readable(
            _call(io, aggregate, "GET",
                  "/applicationDefinition/appExpressGroup/association"),
            "/applicationDefinition/appExpressGroup/association")
        pairs = {(str(row.get("nePk") or ""),
                  str(row.get("appExpressGroupName") or "")) for row in assoc}
        missing_pairs = [f"{group}->{pk}" for group in want_groups
                         for pk in site_pks if (pk, group) not in pairs]
        record(
            "orch-appexpress",
            "pass" if want_groups and not missing_pairs else
            ("skipped" if not want_groups else "fail"),
            (f"{len(want_groups)} group(s) associated with "
             f"{', '.join(site_pks)}" if not missing_pairs else
             f"missing associations: {', '.join(missing_pairs[:8])}"),
        )

    # ---- switch template trunk (the LAN-carrying invariant) ------------
    if "mist-switch-trunk" in items:
        try:
            templates = _readable(
                io.call(STAGE, "mist", "GET",
                        _org_path(ctx, "/networktemplates")),
                "/orgs/{org}/networktemplates")
            name = f"{ctx.code}-vEX-Baseline"
            row = next((t for t in templates
                        if str(t.get("name") or "") == name), None)
            trunk = dict(((row or {}).get("port_usages") or {})
                         .get("trunk") or {})
            networks = [str(n) for n in (trunk.get("networks") or [])]
            ok = (row is not None
                  and str(trunk.get("mode") or "") == "trunk"
                  and "LAB-CORE" in networks and ctx.code in networks)
            record("mist-switch-trunk", "pass" if ok else "fail",
                   {"template": name, "trunk": trunk} if row is not None
                   else f"no networktemplate named {name}")
        except Exception as exc:  # noqa: BLE001 - readback shapes vary
            record("mist-switch-trunk", "fail",
                   f"readback failed: {type(exc).__name__}")

    # ---- WAN DHCP leases (expectations come from the selected renderer) --
    if ctx.lane == "preconfig_ztp":
        from . import preconfig_ztp

        expected_wans = {
            app: [row for row in preconfig_ztp.interface_plan(ctx, app)
                  if row.get("type") == "wan"
                  and row.get("addressing_mode") == "dhcpv4"
                  and row.get("dhcp") is True]
            for app in ctx.appliances
        }
    else:
        from . import orch_deploy

        label_names = {str(label_id): name
                       for name, label_id in ctx.label_ids.items()}
        expected_wans = {}
        for app in ctx.appliances:
            deployment = orch_deploy.build_deployment(ctx, app)
            if deployment is None:
                raise ValueError(f"no deployment rendered for {app}")
            expected_wans[app] = [
                {"name": f"wan0.{row['vlan']}",
                 "label": label_names.get(str(row.get("label")), row.get("label"))}
                for modeif in deployment["modeIfs"]
                for row in modeif["applianceIPs"]
                if row.get("dhcp") is True
                and row.get("intf_mode") == "dhcpv4"
            ]
    if not any(expected_wans.values()):
        record("orch-wan-leases", "skipped", None,
               reason=f"{ctx.lane} renderer has no DHCP-expected WAN subinterfaces")
    else:
        observed_wans = []
        leases_ok = True
        for app in ctx.appliances:
            if not expected_wans[app]:
                continue
            payload = _call(io, aggregate, "GET", "/appliance/rest",
                            params={"nePk": ne_pks[app], "url": "deployment"})
            modeifs = payload.get("modeIfs") if isinstance(payload, dict) else None
            readable = isinstance(modeifs, list)
            rows = []
            if readable:
                for modeif in modeifs:
                    if not isinstance(modeif, dict) or not isinstance(
                            modeif.get("applianceIPs"), list):
                        readable = False
                        break
                    if not all(isinstance(row, dict)
                               for row in modeif["applianceIPs"]):
                        readable = False
                        break
                    rows.extend(modeif["applianceIPs"])
            for expected in expected_wans[app]:
                vlan = expected["name"].rsplit(".", 1)[-1]
                matches = [row for row in rows
                           if row.get("wanSide") is True
                           and str(row.get("vlan")) == vlan
                           and row.get("dhcp") is True
                           and row.get("intf_mode") == "dhcpv4"]
                ips = [row.get("ip") for row in matches]
                valid = readable and bool(ips)
                for ip in ips:
                    try:
                        valid = (valid and isinstance(ip, str)
                                 and not ipaddress.IPv4Address(ip).is_unspecified)
                    except ipaddress.AddressValueError:
                        valid = False
                leases_ok = leases_ok and valid
                observed_wans.append({
                    "nePk": ne_pks[app], "interface": expected["name"],
                    "label": expected["label"],
                    "ip": ips[0] if len(ips) == 1 else (
                        ips if ips else "<missing>" if readable else "<unreadable>"),
                    "valid": valid,
                    "readback_readable": readable,
                })
        record("orch-wan-leases", "pass" if leases_ok else "fail",
               observed_wans)

    # ---- lab identity: file inspection, not a GET ----------------------
    if "lab-identity" in items:
        record(
            "lab-identity", "skipped", None,
            reason="file inspection (out/*.unl + identity-map.json), not a "
                   "read-only GET — stays a manual/runbook item",
        )

    return {
        "site": ctx.code,
        "get_only": True,
        "checks": results,
        "ne_pk": {"match_field": "hostname", "appliances": ne_pk_detail},
    }


def _execute_summary(detail: Mapping[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    checks = detail["checks"]
    passed = sum(1 for c in checks if c["status"] == "pass")
    failed_ids = [c["id"] for c in checks if c["status"] == "fail"]
    skipped = sum(1 for c in checks if c["status"] == "skipped")
    parts = [
        f"{len(checks)} check(s): {passed} pass, {len(failed_ids)} fail, "
        f"{skipped} skipped (read-only GETs only)"
    ]
    if failed_ids:
        parts.append("FAILED: " + ", ".join(failed_ids))
    return "; ".join(parts)
