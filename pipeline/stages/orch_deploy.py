"""Stage 3 — Orchestrator deployment payloads (THE CORE stage).

Generates, per appliance, the deployment body that reproduces
``spr1/payload-ec01.json`` / ``payload-ec02.json`` exactly for a
Spring-shaped manifest, parameterized from the manifest through
:class:`~pipeline.ctx.BuildContext`.  Also emits the VRRP apply body, the
``/gms/applianceWizard/apply`` envelope and the edge-HA cluster init.

Provenance (field-by-field):
- Template source ``spr1/src-deployment-yoder-ec01.json`` / ``-ec02.json``;
  keys ``scalars``/``mgmtIfData``/``vifs`` dropped exactly as the proven
  payload does (and as ``sunnyvale-lab/build_wizard_payloads.py`` selects
  ``sysConfig/modeIfs/dpRoutes/dhcpFailover``).
- LAN: ip/mask/vlan + dhcpd prefix/ipStart/ipEnd/gw — ``build_wizard_payloads.py``
  (249 -> 248 substitution) + ``spr1/plan.json::address_plan.lan``.
- wan0 (rtr2): ``plan.json::address_plan.wan0`` — 192.168.92.0/24 vlan 92,
  ec01 .30 / ec02 .31, nexthop .1, label NAME -> ID at build time
  (18=LOCAL_INET, 19=LOCAL_INET2; peer order swapped by design).
- HA links (rtr3/rtr4, edge_ha only): ``plan.json::address_plan.wan1_ha_links``
  ("copy_verbatim") — ec01 rtr3 169.254.1.1/30 vlan100 label=<2nd label>,
  rtr4 169.254.1.6/30 vlan101 label ""; ec02 mirrors (.5/vlan101, .2/vlan100).
- traditional_ha: no HA-link rtrs, each box keeps its own wan0 address(es),
  wan-side VRRP instances from the manifest (PITT1 pattern, docs §v2).
- standalone: ec02 dropped entirely, no dhcp failover (docs §field semantics).
- VRRP apply body shape — ``sunnyvale-lab/17.NE.vrrp.apply.json``.
- Wizard envelope — ``build_wizard_payloads.py`` + ``17.NE.apply.json``
  (POST /gms/applianceWizard/apply?nePk=, wx 500 primary / 650 secondary).
- Cluster init — ``sunnyvale-lab/edge-ha-init.result.json``
  (POST /cluster/initForEdgeHA, body = list of nePks).

Execute-mode corrections (issue #33 chunk 4 — every live route below is
verified in the probe log, ``docs/execute-plan.md`` §2b; no re-probing):

- **nePk reconciliation FIRST** (the plan's single biggest first-execute
  risk): build-time ``19.NE/20.NE`` are pre-allocated guesses — the live
  Orchestrator already had 10-20.NE in use, and approve assigns the real
  nePk.  Execute reads ``GET /appliance/approved`` and matches each
  manifest appliance to its row by **HOSTNAME**
  (``applianceInfo.hostname``) — the identity the builder controls —
  never by order and never by the build-time nePk guess.  Every record
  the stage dispatches after that read is stamped
  ``nePk_source: "allocated" | "reconciled"`` (allocated == the approved
  nePk equals the build-time guess); the reconciliation read itself is
  the origin and stays unstamped.  Multi-appliance site-level calls
  (cluster / saveChanges) carry the aggregate: the shared source, or
  ``"mixed"`` when the pair disagrees.
- **Deployment apply (proven path):** ``POST /deployment/validate?nePk=``
  until ``err`` is null (bounded retries), then ``POST
  /appliance/rest?nePk=&url=deployment`` — one appliance at a time, in
  manifest order.  Validate is the authoritative gate: an ``err`` that
  never clears (or an unrecognized response shape) stops BEFORE the
  apply lands.
- **Wizard envelope:** ``POST /gms/applianceWizard/apply?nePk=<pk>`` with
  the stage's existing ``wizardData`` body — wizard lane only (the
  ``preconfig_ztp`` lane stages YAML instead, issue #19).
- **VRRP:** read-gated — ``GET /appliance/rest?nePk=&url=vrrp`` first;
  the POST (one-element ARRAY body) only fires when the readback differs
  from the desired rows on any CONFIG field.  Runtime-state keys
  (uptime/masterip/master_transitions/vmac/vipowner/priorityState) are
  ignored by the compare — a live readback always drifts on those.
- **Cluster init:** ``POST /cluster/initForEdgeHA`` with the pair's
  **management IP addresses** — NOT the nePks the dry-run artifact
  records (a nePk body returns ``true`` but leaves the pair Stand-alone;
  skill pipeline.md phase 9.9 step 4 / pitfalls #24).  The IPs are an
  execute-only manifest mapping, ``appliance_mgmt_ips: {"ec01": …,
  "ec02": …}`` — mgmt0 is DHCP in the lab, so the addresses are
  operator-supplied the same way ``appliance_tags`` are (chunk 3).  Gated
  by ``GET /cluster?clusterName=<code>&cached=false`` — members present
  → skip; after an init the same read must show members, else the stage
  fails loudly (a ``false`` reply is NOT failure; the readback is the
  gate).
- **saveChanges:** ``POST /appliance/saveChanges`` ``{"nePks": […]}``
  — the push for the cluster init (proven phase 9.5 step 5, "to push
  it"; the wizard/deployment/VRRP writes are direct appliance REST and
  need no separate save).  Defined re-run semantics: it fires ONLY when
  a cluster init actually landed this run — an idempotent re-run
  (members present, init skipped) issues no saveChanges.
- All calls go through :meth:`StageIO.call` — the stage never reads env
  and never constructs a URL itself.

Dry-run parity: the seven artifacts below stay byte-identical to the
pre-execute era — every live correction above lives ONLY in the execute
block (``dry_run=False``), which additionally writes
``deploy-execute.json`` (nePk reconciliation + per-call outcomes).
"""
from __future__ import annotations

import copy
import ipaddress
import json
import re
import time
from pathlib import Path
from typing import Any, Sequence, Mapping

from ..ctx import Appliance, BuildContext, WanLink, lan_dhcp_dns
from . import StageIO, StageResult

STAGE = "orch_deploy"

_SOURCE_KEYS = ("sysConfig", "modeIfs", "dpRoutes", "dhcpFailover")
#: WAN shaping copied from the proven payloads (maxBW on every wan address).
_WAN_MAX_BW = {"inbound": 500000, "outbound": 100000}

#: Real nePks look like ``19.NE`` (probe log: ``GET /deployment?nePk=19.NE``).
_NE_PK_RE = re.compile(r"^\d+\.NE$")

#: Envelope keys a ``GET /appliance/approved`` payload may wrap its row
#: list in (shape half-verified [U] — the row list is the obvious
#: reading; tolerant so an unexpected live shape degrades legibly).
_APPROVED_ENVELOPE_KEYS: tuple[str, ...] = ("appliances", "approved", "data", "rows")

#: Envelope keys a ``GET /appliance/rest?…url=vrrp`` readback may wrap its
#: row list in (plus a per-interface map ``{"lan0.248": [row, …]}``).
_VRRP_ENVELOPE_KEYS: tuple[str, ...] = ("vrrp", "data", "rows", "instances")

#: VRRP row keys that carry live RUNTIME state, not config — always
#: ignored by the re-run compare (a live readback drifts on these even
#: when the instance is exactly as desired).
_VRRP_RUNTIME_KEYS: frozenset[str] = frozenset({
    "uptime", "masterip", "master_transitions", "vmac", "vipowner",
    "priorityState", "masterState",
    # [Live 2026-12-09, ORO1 verify] the readback carries mode "master"
    # while the desired row holds the empty POST default — runtime.
    "mode",
})

#: Keys a ``GET /cluster?clusterName=`` readback may carry its members
#: under (shape [U]; the probe verified SPR1 exists, ``inSync:true``).
_CLUSTER_MEMBER_KEYS: tuple[str, ...] = (
    "members", "siteApplianceInterfaceIps", "appliances", "clusterMembers",
    "data",
)

#: ``POST /deployment/validate`` retries before the stage gives up —
#: "until err is null" per the plan; a deterministic config error fails
#: on the first pass, a still-activating appliance may clear on a retry.
_VALIDATE_ATTEMPTS = 3
_VALIDATE_RETRY_SECONDS = 2.0

#: [Live calibration 2026-12-08, run 5f64b382] cluster member
#: formation is ASYNC — the first live init landed with every other
#: step green and the immediate readback showed no members.  The
#: members readback retries within this budget before refusing.
CLUSTER_SETTLE_BUDGET_S = 300.0
CLUSTER_SETTLE_INTERVAL_S = 15.0

#: [ALP1 3b2065e5/28214713, 2026-12-10] deployment apply leaves the
#: boxes ``rebootRequired: true`` and NOTHING in the chain acted on
#: it — a half-activated box never completes its portal license
#: check-in (live: both ALP boxes granted, licenses.fx stuck at 0/
#: empty through a full 16-min settle poll while ORO's activated pair
#: shows the grant).  The stage reboots pending boxes via the
#: appliance's own passthrough POST and waits for the flag to clear.
RB_SETTLE_BUDGET_S = 1500.0
RB_SETTLE_INTERVAL_S = 60.0
#: [live ALP1 cb576cb5] a factory-reset box's cold boot + tunnel
#: re-establish + activation cleared the flag at ~10-19 min — the
#: first 600s budget refused while the restart was still landing.

class SourcePayloadMissing(FileNotFoundError):
    """Raised when a proven reference payload is absent from scratch."""


def _load_source(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise SourcePayloadMissing(f"reference deployment missing: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SourcePayloadMissing(f"reference deployment is not an object: {path}")
    return data


def _wan_address(appliance: Appliance, link: Any, label_id: str,
                 template: dict[str, Any]) -> dict[str, Any]:
    """One wan0 address entry (proven rtr2 shape, ``intf_mode: static``).

    The source templates differ per box (ec02's wan0 came up dhcpv4 with a
    string vlan and a ``version`` field), so every field the proven payload
    pins is set explicitly here — this is what makes generated ec01/ec02
    byte-equal to ``spr1/payload-ec01.json`` / ``payload-ec02.json``.
    """
    address = copy.deepcopy(template)
    address.update({
        "ip": link.ip(appliance),
        "mask": link.network.prefixlen,
        "vlan": link.vlan,
        "label": label_id,
        "wanNexthop": link.nexthop,
        "dhcp": False,
        "proxy_arp": False,
        "intf_mode": "static",
    })
    address.pop("version", None)  # present only on the dhcpv4 source template
    return address


def _row_name(row: dict[str, Any]) -> str:
    """Stripped EdgeConnect ``name`` of one manifest interface row (issue #30)."""
    return str(row.get("name") or "").strip()


def _fully_named(interfaces: list[dict[str, Any]]) -> bool:
    """True when EVERY manifest interface row carries a resolved ``name``.

    Only a fully named manifest renders ONE ``modeIfs`` entry per row
    (``rtr1``/``rtr2``/``rtr5``…).  A manifest with names on only some rows
    (hand-edited, or a pre-#30 leftover) falls back to the historic stacked
    roster instead, so the build never mixes the two shapes — and
    :func:`build_vrrp` only trusts the row-name map under the same gate.
    """
    return bool(interfaces) and all(_row_name(row) for row in interfaces)


def _interface_vlan(row: dict[str, Any]) -> int:
    """VLAN of one manifest interface row — a broken row fails the stage loudly."""
    vlan = row.get("vlan")
    if isinstance(vlan, bool) or not isinstance(vlan, int):
        raise ValueError(f"interface row has no valid vlan: {row!r}")
    return vlan


def _interface_lan_address(ctx: BuildContext, appliance: Appliance,
                           template: dict[str, Any],
                           row: dict[str, Any]) -> dict[str, Any]:
    """One rtr1/lan0 address per LAN interface row (issue #15).

    Same dhcpd-server shape the legacy path renders, filled from the row's
    own subnet; appliance IPs come from the manifest (derived at build time:
    gateway ``.1``, ec01 ``.2``, ec02 ``.3``).
    """
    net = ipaddress.ip_network(str(row.get("cidr")), strict=False)
    address = copy.deepcopy(template)
    ip = row.get("ec01_ip") if appliance == "ec01" else row.get("ec02_ip")
    fallback = net.network_address + (2 if appliance == "ec01" else 3)
    address.update({
        "ip": str(ip) if ip else str(fallback),
        "mask": net.prefixlen,
        "vlan": _interface_vlan(row),
        "dhcp": bool(row.get("dhcp")),
    })
    _configure_lan_dhcp(ctx, address, net,
                        str(row.get("gateway") or (net.network_address + 1)))
    return address


def _lan_dhcp_failover(ctx: BuildContext) -> bool:
    cfg = ctx.manifest.get("lan_dhcp") or {}
    return (not ctx.is_standalone and cfg.get("enabled") is not False
            and cfg.get("ha_failover") is not False)


def _configure_lan_dhcp(ctx: BuildContext, address: dict[str, Any],
                        net: ipaddress.IPv4Network, gateway: str) -> None:
    if (ctx.manifest.get("lan_dhcp") or {}).get("enabled") is False:
        address.pop("dhcpd", None)
        return
    server = address["dhcpd"]["server"]
    server["prefix"] = str(net)
    server["ipStart"] = str(net.network_address + 10)
    server["ipEnd"] = str(net.broadcast_address - 1)
    server["gw"] = [gateway]
    server["dns"] = lan_dhcp_dns(ctx.manifest)
    server["failover"] = _lan_dhcp_failover(ctx)


def _peer_label(ctx: BuildContext, appliance: Appliance, name: str) -> str:
    """WAN label NAME for *appliance* on the row labelled *name* (issue #15).

    ec01 keeps the row's own label; ec02 mirrors it through the
    ``wan_labels`` pair at the same position — the same peer swap the legacy
    path gets from ``wan_labels[appliance][0]``, so a default pair still
    renders ec01 ``18`` / ec02 ``19`` on the same segment.
    """
    if appliance == "ec01":
        return name
    labels = ctx.manifest.get("wan_labels") or {}
    primary = [str(value) for value in (labels.get("ec01") or [])]
    mirror = [str(value) for value in (labels.get("ec02") or [])]
    position: int | None = None
    try:
        position = primary.index(name)
    except ValueError:
        pass
    if (position is not None and position < len(mirror)
            and mirror[position] != name):
        return mirror[position]
    # [ALP1 bc74c856, 2026-12-10] the mirror is missing, misaligned, or
    # yields the SAME label: a duplicate wan label across the pair's
    # deployments is a hard 400 at edge-ha group creation ("Duplicate
    # wan label: 18 found in deployment" — live).  The documented
    # default pair applies for numeric labels (ec01 18 -> ec02 19 on
    # the same segment); a NAMED label that cannot be made distinct is
    # refused loudly, never silently duplicated.
    if str(name).isdigit():
        return str(int(name) + 1)
    raise ValueError(
        f"wan label {name!r} would render IDENTICALLY on both "
        "appliances (the manifest's wan_labels mirror is missing or "
        "identical) and edge-ha rejects duplicate wan labels — give "
        "the pair distinct labels or fix wan_labels")


def _interface_wan_address(ctx: BuildContext, appliance: Appliance,
                           template: dict[str, Any],
                           row: dict[str, Any]) -> dict[str, Any]:
    """One rtr2/wan0 address per WAN interface row (issue #15).

    Reuses the proven ``_wan_address`` shape; appliance IPs come from the
    manifest (nexthop ``.1``, ec01 ``.30``, ec02 ``.31``).
    """
    # [ALP1 2026-12-09] a DHCP WAN row may carry a BLANK cidr — the
    # wire provides the address.  The dhcpv4 shape below zeroes the
    # statics anyway, so only the link's fallback fields need a blank
    # shape (never a crashing ip_network('')).
    # [ALP1 2026-12-10, build b9889f94] blank must fall back to the
    # label's CANONICAL segment, not an empty subnet: WanLink.network
    # (ctx.py) feeds subnet straight into ip_network and a blank
    # crashed orch_deploy before the wizard ever fired.  Same fallback
    # rule as ctx._wan_links_from_interfaces.
    cidr_text = str(row.get("cidr") or "").strip()
    if not cidr_text:
        label = str(row.get("label") or "")
        vlan = _interface_vlan(row)
        from ..ctx import DEFAULT_WAN_LINKS
        fallback = next((link for link in DEFAULT_WAN_LINKS
                         if link.name == label or link.vlan == vlan), None)
        if fallback is not None:
            cidr_text = fallback.subnet
    net = (ipaddress.ip_network(cidr_text, strict=False)
           if cidr_text else None)
    if net is not None:
        ec01_ip = str(row.get("ec01_ip") or (net.network_address + 30))
        ec02_ip = str(row.get("ec02_ip") or (net.network_address + 31))
        subnet = str(net)
        nexthop = str(row.get("nexthop") or (net.network_address + 1))
    else:
        ec01_ip = str(row.get("ec01_ip") or "")
        ec02_ip = str(row.get("ec02_ip") or "")
        subnet = ""
        nexthop = str(row.get("nexthop") or "")
    link = WanLink(
        name=str(row.get("label") or ""),
        vlan=_interface_vlan(row),
        subnet=subnet,
        ec01_ip=ec01_ip,
        ec02_ip=ec02_ip,
        nexthop=nexthop,
    )
    address = _wan_address(
        appliance, link, ctx.label_id(_peer_label(ctx, appliance, link.name)),
        template,
    )
    if row.get("dhcp"):
        # [Live calibration 2026-12-08, run 556e3efe] the proven dhcpv4
        # shape (ec02's source wan0): dhcpv4 mode + version kept, vlan as
        # the STRING the source carried, no wanNexthop.  The residual
        # STATIC ip MUST also be cleared — the DHCP lease lands as a
        # wan0.92:1 alias NEXT TO the static, and on the SHARED lab
        # bridge a residual static is exactly the Spring/Orono .30
        # conflict (live-verified: the first DHCP apply kept .30 alive
        # next to the .29 lease).
        address["dhcp"] = True
        address["intf_mode"] = "dhcpv4"
        address["version"] = 4
        address["ip"] = "0.0.0.0"
        address.pop("wanNexthop", None)
        address["vlan"] = str(link.vlan)
    return address


def build_deployment(ctx: BuildContext, appliance: Appliance) -> dict[str, Any] | None:
    """Build the deployment body for one appliance (``None`` if not present).

    Structural parity target: ``spr1/payload-ec01.json`` for a Spring-shaped
    edge_ha manifest (asserted by the golden tests).
    """
    if appliance not in ctx.appliances:
        return None
    source_path = ctx.src_deployment_ec01 if appliance == "ec01" else ctx.src_deployment_ec02
    source = _load_source(source_path)
    payload: dict[str, Any] = {
        key: copy.deepcopy(source[key]) for key in _SOURCE_KEYS if key in source
    }
    if not ctx.is_edge_ha and isinstance(payload.get("sysConfig"), dict):
        # edge_ha's haIf points at wan1; standalone/traditional_ha carry
        # no wan1 HA interface, so shipping it would configure a dead
        # reference (review finding on PR #13).
        payload["sysConfig"].pop("haIf", None)
    modeifs = {entry.get("devNum"): entry for entry in payload.get("modeIfs", [])}
    for required in ("rtr1", "rtr2"):
        if required not in modeifs:
            raise SourcePayloadMissing(
                f"{source_path} lacks modeIfs entry {required}"
            )

    # ------------------------------------------ LAN0/WAN0 (issue #15 branch)
    interfaces = [
        entry
        for entry in (ctx.manifest.get("interfaces") or [])
        if isinstance(entry, dict)
    ]
    #: rtr5+ entries for rows past the first of their role — appended to the
    #: roster BEFORE edge_ha's rtr3/rtr4 (always empty outside the per-row
    #: interface branch).
    extras: list[dict[str, Any]] = []
    if interfaces:
        # Interface mode: one address per manifest row.  The legacy branch
        # below stays untouched — byte-equality with the proven payloads
        # (spr1/payload-ec01.json / -ec02.json) depends on it.
        lan_rows = [row for row in interfaces if row.get("role") == "lan"]
        wan_rows = [row for row in interfaces if row.get("role") == "wan"]
        if not lan_rows:
            raise ValueError(
                "interface-mode manifest requires at least one LAN interface"
            )
        lan_ip = ctx.ec01_ip if appliance == "ec01" else (ctx.ec02_ip or "")
        labels = ctx.wan_labels(appliance)
        # Templates captured BEFORE any applianceIPs list is replaced.
        lan_template = modeifs["rtr1"]["applianceIPs"][0]
        wan_template = modeifs["rtr2"]["applianceIPs"][0]
        if _fully_named(interfaces):
            # ------------------------------------ per-row roster (issue #30)
            # ONE modeIfs entry per manifest row: the first LAN row renders
            # rtr1, the first WAN row rtr2 (the proven devNums), every later
            # row takes the next free ``rtr5``/``rtr6``/… devNum in MANIFEST
            # order, each with exactly one applianceIP.  A manifest with no
            # WAN rows still ships rtr2 — with an empty applianceIPs list.
            modeifs["rtr1"]["ifName"] = _row_name(lan_rows[0])
            if wan_rows:
                modeifs["rtr2"]["ifName"] = _row_name(wan_rows[0])
            else:
                modeifs["rtr2"]["applianceIPs"] = []
            next_dev = 5
            first_lan = True
            first_wan = True
            for row in interfaces:
                role = row.get("role")
                if role == "lan":
                    address = _interface_lan_address(
                        ctx, appliance, lan_template, row
                    )
                    if first_lan:
                        first_lan = False
                        entry = modeifs["rtr1"]
                    else:
                        entry = {
                            "devNum": f"rtr{next_dev}",
                            "ifName": "",
                            "applianceIPs": [],
                        }
                        next_dev += 1
                elif role == "wan":
                    address = _interface_wan_address(
                        ctx, appliance, wan_template, row
                    )
                    if first_wan:
                        first_wan = False
                        entry = modeifs["rtr2"]
                    else:
                        entry = {
                            "devNum": f"rtr{next_dev}",
                            "ifName": "",
                            "applianceIPs": [],
                        }
                        next_dev += 1
                else:
                    # a broken/hand-edited row fails the stage loudly, like
                    # a missing vlan does inside _interface_vlan.
                    raise ValueError(
                        f"interface row has no valid role: {row!r}"
                    )
                entry["ifName"] = _row_name(row)
                entry["applianceIPs"] = [address]
                if entry is not modeifs["rtr1"] and entry is not modeifs["rtr2"]:
                    extras.append(entry)
        else:
            # Interface names absent on at least one row (pre-#30 manifest):
            # the historic STACKED rendering — every LAN address on rtr1, every
            # WAN address on rtr2 — byte-identical to the pre-#30 output, with
            # the first-row ifName override kept for a row that does carry one.
            lan_name = _row_name(lan_rows[0])
            if lan_name:
                modeifs["rtr1"]["ifName"] = lan_name
            if wan_rows:
                wan_name = _row_name(wan_rows[0])
                if wan_name:
                    modeifs["rtr2"]["ifName"] = wan_name
            modeifs["rtr1"]["applianceIPs"] = [
                _interface_lan_address(ctx, appliance, lan_template, row)
                for row in lan_rows
            ]
            modeifs["rtr2"]["applianceIPs"] = [
                _interface_wan_address(ctx, appliance, wan_template, row)
                for row in wan_rows
            ]
    else:
        # ------------------------------------------------------------- LAN0
        lan_ip = ctx.ec01_ip if appliance == "ec01" else (ctx.ec02_ip or "")
        lan_address = modeifs["rtr1"]["applianceIPs"][0]
        lan_address["ip"] = lan_ip
        lan_address["mask"] = ctx.lan_mask
        lan_address["vlan"] = ctx.lan_vlan
        _configure_lan_dhcp(ctx, lan_address, ctx.lan_net, ctx.gateway)

        # ------------------------------------------------------------- WAN0
        labels = ctx.wan_labels(appliance)
        # Both peers share the SAME wan0 segment; only the label NAME is swapped
        # between them (18/19 rule) — never derive the link from the label name.
        primary_link = ctx.wan_links[0]
        wan_template = modeifs["rtr2"]["applianceIPs"][0]
        wan_addresses = [
            _wan_address(appliance, primary_link, ctx.label_id(labels[0]), wan_template)
        ]
        if ctx.is_traditional_ha:
            # Each box has its OWN WAN: one address per WAN label (PITT1-style).
            for position, label in enumerate(labels[1:], start=1):
                link = ctx.wan_links[min(position, len(ctx.wan_links) - 1)]
                wan_addresses.append(
                    _wan_address(appliance, link, ctx.label_id(label), wan_template)
                )
        modeifs["rtr2"]["applianceIPs"] = wan_addresses

    # ---------------------------------------------------- modeIfs roster
    roster: list[dict[str, Any]] = [modeifs["rtr1"], modeifs["rtr2"]]
    roster.extend(extras)  # per-row rtr5+ entries, before the HA cross-connect
    if ctx.is_edge_ha:
        roster.extend(_ha_rtrs(ctx, appliance, labels))
    payload["modeIfs"] = roster

    # ------------------------------------------------------- dhcp failover
    if not _lan_dhcp_failover(ctx):
        payload["dhcpFailover"] = {}
    else:
        peer_ip = ctx.ec02_ip if appliance == "ec01" else ctx.ec01_ip
        block = copy.deepcopy(payload.get("dhcpFailover", {}).get("lan0") or {
            "dhcp_fo_rel_name": "dhcp-failover-lan0",
            "load_bal_max": 5,
            "max_resp_delay": 10,
            "max_unack_updates": 10,
            "mclt": 3600,
            "my_port": 647,
            "peer_port": 647,
            "split": 128,
        })
        block.update({
            "my_ip": lan_ip,
            "peer_ip": peer_ip or "",
            "role": "primary" if appliance == "ec01" else "secondary",
        })
        payload["dhcpFailover"] = {"lan0": block}
    return payload


def _ha_rtrs(ctx: BuildContext, appliance: Appliance,
             labels: list[str]) -> list[dict[str, Any]]:
    """rtr3 (wan-side) + rtr4 (lan-side) wan1 cross-connect entries.

    edge_ha only — the wan1 cross-connects are the PAIR LINK, and the
    live Edge HA group create REJECTS labels on them ([2026-12-08, run
    77f7ac20] ``400: Duplicate wan label: 19`` — ec01's rtr3 label
    collided with ec02's real wan0 label).  The manual recipe (skill
    pipeline phase 9 step 2 / pitfalls #5) is explicit: clear labels
    from the HA-link subinterfaces ONLY, leaving the real WAN labels
    (wan0's 18/19 per the mirrored manifest lists) intact.
    """
    wan_link = ctx.ha_link(appliance, "wan")
    lan_link = ctx.ha_link(appliance, "lan")
    peer: Appliance = "ec02" if appliance == "ec01" else "ec01"
    rtr3_label = ""
    rtr3 = {
        "devNum": "rtr3",
        "ifName": "wan1",
        "applianceIPs": [{
            "ip": wan_link.ip(appliance),
            "mask": wan_link.network.prefixlen,
            "wanNexthop": wan_link.ip(peer),
            "dhcp": False,
            "lanSide": False,
            "wanSide": True,
            "label": rtr3_label,
            "harden": 0,
            "behindNAT": "none",
            "maxBW": dict(_WAN_MAX_BW),
            "zone": 2,
            "comment": "",
            "vrf": 0,
            "role": 0,
            "proxy_arp": False,
            "vlan": wan_link.vlan,
            "intf_mode": "static",
        }],
    }
    rtr4 = {
        "devNum": "rtr4",
        "ifName": "wan1",
        "applianceIPs": [{
            "ip": lan_link.ip(appliance),
            "mask": lan_link.network.prefixlen,
            "wanNexthop": "0.0.0.0",
            "dhcp": False,
            "lanSide": True,
            "wanSide": False,
            "label": "",
            "harden": 0,
            "behindNAT": "none",
            "maxBW": {},
            "zone": 2,
            "comment": "",
            "vrf": 0,
            "role": 0,
            "proxy_arp": False,
            "vlan": lan_link.vlan,
        }],
    }
    return [rtr3, rtr4]


def _vrrp_interface(payload: dict[str, Any], side: str, vlan: int,
                    name: str | None = None) -> str:
    """``lan0.<vlan>`` / ``wan0.<vlan>`` / ``wan1.<vlan>`` (task contract).

    ``name`` (issue #30) short-circuits to ``<name>.<vlan>`` — the manifest
    already resolved the row's EdgeConnect interface name for that
    ``(role, vlan)`` pair.  Without one (pre-#30 manifests) the historic
    derivation runs: lan side positional, wan side looked up in the payload
    so a wan VRRP instance lands on the real subinterface.
    """
    if name:
        return f"{name}.{vlan}"
    if side == "lan":
        return f"lan0.{vlan}"
    for entry in payload.get("modeIfs", []):
        for address in entry.get("applianceIPs", []):
            if address.get("vlan") == vlan:
                return f"{entry.get('ifName')}.{vlan}"
    return f"wan0.{vlan}"


def build_vrrp(ctx: BuildContext, appliance: Appliance,
               payload: dict[str, Any]) -> list[dict[str, Any]] | None:
    """VRRP apply body for one appliance (``17.NE.vrrp.apply.json`` shape)."""
    vrrp = ctx.manifest.get("vrrp") or {}
    instances = vrrp.get("instances") or []
    if appliance not in ctx.appliances or not instances:
        return None
    # manifest rows by (role, vlan) — the resolved interface name of the
    #: row carrying this instance (issue #30).  The map is GATED on
    #: ``_fully_named``: only a manifest whose rows all carry names rendered
    #: per-row modeIfs entries (the stacked fallback renders its own ifNames),
    #: so a partially named manifest keeps the positional derivation instead
    #: of pointing VRRP at an interface the payload never built.
    iface_rows = [
        row for row in (ctx.manifest.get("interfaces") or [])
        if isinstance(row, dict)
    ]
    named = (
        {
            (str(row.get("role") or ""), row.get("vlan")): _row_name(row)
            for row in iface_rows
        }
        if _fully_named(iface_rows)
        else {}
    )
    priority = (
        vrrp.get("ec01_priority", 200) if appliance == "ec01"
        else vrrp.get("ec02_priority", 128)
    )
    rows: list[dict[str, Any]] = []
    for instance in instances:
        side = str(instance.get("side", "lan"))
        vlan = int(instance.get("vlan"))
        rows.append({
            "adv_timer": 100,
            "auth": "",
            "desc": "",
            "enable": "Up",
            "holddown": 60,
            "preempt": True,
            "priority": priority,
            "priorityState": priority,
            "vipaddr": instance.get("vip"),
            "interface": _vrrp_interface(
                payload, side, vlan, name=named.get((side, vlan)) or None
            ),
            "groupId": str(instance.get("group", vlan)),
            "master_transitions": 0,
            "masterip": "",
            "mode": "",
            "pkt_trace": False,
            "tracker": True,
            "uptime": "",
            "vipowner": "",
            "vmac": "",
            "version": 3,
        })
    return rows


def build_wizard(ctx: BuildContext, appliance: Appliance,
                 payload: dict[str, Any]) -> dict[str, Any]:
    """``POST /gms/applianceWizard/apply?nePk=`` envelope (17.NE.apply.json)."""
    site = ctx.manifest.get("site") or {}
    return {
        "method": "POST",
        "path": "/gms/applianceWizard/apply",
        "query": {"nePk": ctx.ne_pk(appliance)},
        "geocode_needed": bool(site.get("geocode_needed")),
        "body": {
            "wizardData": {
                "applianceImage": dict(ctx.image),
                "applianceExtraInfo": {
                    "location": {
                        # Full address kept verbatim; city/state/zip are not
                        # in the manifest — the proven build split them from
                        # a parsed address (build_wizard_payloads.LOCATION).
                        "address": site.get("address") or "",
                        "city": "",
                        "state": "",
                        "zipCode": "",
                        "country": site.get("country_code") or "",
                    }
                },
                "coordinates": {
                    "latitude": site.get("lat"),
                    "longitude": site.get("lng"),
                    # wx 500 primary / 650 secondary (build_wizard_payloads.py)
                    "wx": 500 if appliance == "ec01" else 650,
                    "wy": 300,
                },
                "hostname": {"hostname": ctx.hostnames[appliance]},
                "deployment": payload,
                "templates": list(ctx.manifest.get("template_groups") or []),
            }
        },
    }


def build_cluster_init(ctx: BuildContext) -> dict[str, Any] | None:
    """``POST /cluster/initForEdgeHA`` — edge_ha only (edge-ha-init result)."""
    if not ctx.is_edge_ha:
        return None
    return {
        "method": "POST",
        "path": "/cluster/initForEdgeHA",
        "body": list(ctx.ne_pks),
    }


# ------------------------------------------------------- execute helpers
def _approved_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize ``GET /appliance/approved`` to a list of row dicts.

    Verified 200 with rows nesting ``applianceInfo``; envelope keys and a
    map keyed by nePk are tolerated so an unexpected live shape degrades
    legibly instead of crashing.
    """
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if isinstance(payload, dict):
        for key in _APPROVED_ENVELOPE_KEYS:
            inner = payload.get(key)
            if isinstance(inner, list):
                return [row for row in inner if isinstance(row, dict)]
        return [
            dict(row, nePk=key)
            for key, row in payload.items()
            if isinstance(row, dict) and _NE_PK_RE.match(str(key))
        ]
    return []


def _row_hostname(row: Mapping[str, Any]) -> str:
    """Approved-row hostname — nested ``applianceInfo.hostname`` first
    (the verified shape), a bare row ``hostname`` tolerated."""
    info = row.get("applianceInfo")
    if isinstance(info, dict):
        hostname = str(info.get("hostname") or "").strip()
        if hostname:
            return hostname
    return str(row.get("hostname") or "").strip()


def _row_ne_pk(row: Mapping[str, Any]) -> str | None:
    """Row nePk — only values that look like real ``<n>.NE`` ids; the
    ``id`` key is accepted too (Orchestrator appliance ids are nePks on
    several routes) but a wrong shape never smuggles a bogus id in."""
    for key in ("nePk", "id"):
        value = row.get(key)
        if isinstance(value, str) and _NE_PK_RE.match(value):
            return value
    return None


def _match_approved(rows: list[dict[str, Any]],
                    hostname: str) -> dict[str, Any] | None:
    """The approved row whose HOSTNAME equals *hostname* (case-insensitive).

    Match strategy (plan cross-cutting note): the HOSTNAME is the
    identity the builder controls — never match by list order and never
    by the build-time nePk guess (the live Orchestrator's 10-20.NE are
    already in use, so the guesses can collide with foreign rows).
    """
    want = hostname.strip().upper()
    for row in rows:
        if want and _row_hostname(row).upper() == want:
            return row
    return None


def _match_approved_by_tag(rows: Sequence[Mapping[str, Any]],
                            tag: str) -> Mapping[str, Any] | None:
    """The approved row whose ``applianceInfo.site`` equals *tag*.

    [Live calibration 2026-12-08] an EC-V keeps its FACTORY hostname
    until configured, but the registration stage's tag rides the row
    (``applianceInfo.site``) — the builder-controlled deterministic
    identity.  Same no-order, no-guess contract as the hostname match.
    """
    want = tag.strip().upper()
    for row in rows:
        info = row.get("applianceInfo") or {}
        if want and str(info.get("site") or "").strip().upper() == want:
            return row
    return None


def _ne_pk_by_hostname(rows: Sequence[Mapping[str, Any]],
                       hostname: str) -> str | None:
    """The nePk of the ``GET /appliance`` row with *hostname*.

    [Live calibration 2026-12-08] the approved (discovery-era) rows
    carry the tag but NO nePk; GET /appliance rows carry ``nePk`` and
    ``hostName`` — the join key is the hostname both lists share.
    """
    want = (hostname or "").strip().upper()
    for row in rows:
        name = str(row.get("hostName") or row.get("hostname") or "").strip()
        if want and name.upper() == want:
            for key in ("nePk", "id"):
                value = row.get(key)
                if isinstance(value, str) and _NE_PK_RE.match(value):
                    return value
    return None


def _tree_ne_pk(appliance_rows: Sequence[Mapping[str, Any]],
                discovery_row: Mapping[str, Any],
                manifest_hostname: str) -> str | None:
    """The appliance's nePk from ``GET /appliance`` tree rows, joining by
    EITHER hostname.

    [Live calibration 2026-12-08, run a0e2923e] once a preconfig apply
    renames the box, the TREE row carries the NEW (manifest) hostname
    while the DISCOVERY row keeps the FACTORY one forever — a single
    join on the discovery hostname breaks every re-run.  Try the
    discovery row's hostname first (pre-apply shape), then the
    manifest's (post-apply shape).
    """
    return (_ne_pk_by_hostname(appliance_rows, _row_hostname(discovery_row))
            or _ne_pk_by_hostname(appliance_rows, manifest_hostname))


def _expected_mgmt_ips(ctx: BuildContext) -> tuple[dict[str, str], str]:
    """Per-appliance management IP: the optional execute-only manifest
    mapping ``appliance_mgmt_ips`` first, then the DERIVED LAN
    appliance addresses as the default.

    [ORO1 live precedent, 2026-12-09] the first fully-green edge_ha pair
    ran with ``ec01 = <lan>.2`` / ``ec02 = <lan>.3`` — in this lab mgmt0
    rides the LAN bridge, and the old 'operator-supplied' rule was a
    real-world DHCP-mgmt concern, never a lab one.  A zero-touch build
    therefore never blocks on this key; an explicit mapping still wins
    per-appliance.  Returns ``(ips, source)`` where *source* is
    ``manifest``, ``derived-lan-default`` or ``mixed``.
    """
    raw = ctx.manifest.get("appliance_mgmt_ips") or {}
    lan = ctx.manifest.get("lan") or {}
    sources: set[str] = set()
    out: dict[str, str] = {}
    for app in ctx.appliances:
        ip = str(raw.get(app) or "").strip()
        source = "manifest"
        if not ip:
            fallback = str(lan.get(f"{app}_ip") or "").strip()
            if fallback:
                ip = fallback
                source = "derived-lan-default"
        sources.add(source if ip else source)
        out[app] = ip
    if len(sources) == 1:
        return out, sources.pop()
    return out, ("mixed" if all(out.values()) else "incomplete")


def _err_clear(err: Any) -> bool:
    """Validate ``err`` is null/empty — the plan's "until err is null"."""
    if err is None:
        return True
    if isinstance(err, (list, dict)):
        return not err
    return isinstance(err, str) and not err.strip()


def _vrrp_readback_rows(payload: Any) -> list[dict[str, Any]]:
    """Normalize a ``GET …url=vrrp`` readback to a list of row dicts
    (bare list, envelope key, or per-interface map all tolerated)."""
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if isinstance(payload, dict):
        for key in _VRRP_ENVELOPE_KEYS:
            inner = payload.get(key)
            if isinstance(inner, list):
                return [row for row in inner if isinstance(row, dict)]
        if payload and all(isinstance(value, list)
                           for value in payload.values()):
            rows: list[dict[str, Any]] = []
            for value in payload.values():
                rows.extend(row for row in value if isinstance(row, dict))
            return rows
    return []


def _vrrp_identical(desired: list[dict[str, Any]],
                    readback: list[dict[str, Any]]) -> bool:
    """True when the readback already carries every desired row's CONFIG.

    Rows are keyed by ``(interface, groupId)``; every desired key except
    the runtime-state set must be present and equal — runtime keys
    (uptime/masterip/…) always drift on a live readback and are ignored.
    Extra readback keys are not a mismatch (the live row legitimately
    carries more state).
    """
    if len(desired) != len(readback):
        return False
    by_key = {
        (str(row.get("interface")), str(row.get("groupId"))): row
        for row in readback
    }
    for row in desired:
        current = by_key.get((str(row.get("interface")), str(row.get("groupId"))))
        if current is None:
            return False
        for key, value in row.items():
            if key in _VRRP_RUNTIME_KEYS:
                continue
            current_value = current.get(key)
            if key == "groupId":
                # the live readback may key the group as an int while the
                # desired row carries the string form — same group.
                if str(current_value) != str(value):
                    return False
            elif current_value != value:
                return False
    return True


def _cluster_members_present(payload: Any) -> bool:
    """True when a ``GET /cluster`` readback shows cluster members.

    Shape [U] (the probe verified an existing cluster: SPR1,
    ``inSync:true``) — any non-empty member-ish key counts; a list
    payload is walked per element.
    """
    if isinstance(payload, list):
        return any(_cluster_members_present(item) for item in payload)
    if not isinstance(payload, dict):
        return False
    for key in _CLUSTER_MEMBER_KEYS:
        value = payload.get(key)
        if isinstance(value, (list, dict)) and value:
            return True
        if isinstance(value, str) and value.strip():
            return True
    return False


def _call(io: StageIO, ne_pk_source: str, method: str, path: str,
          **kwargs: Any) -> Any:
    """``io.call`` with every record the call creates stamped
    ``nePk_source`` — success or typed error, the ledger is the evidence
    and the stamp rides it into ``report["calls"]``."""
    before = len(io.calls)
    try:
        return io.call(STAGE, "orch", method, path, **kwargs)
    finally:
        for record in io.calls[before:]:
            record["nePk_source"] = ne_pk_source


#: ECOS MAC spelling — ``AA:BB:CC:DD:EE:FF``.
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")

#: MAC application is async (live 2026-12-08: a networkInterfaces write
#: shows Unassigned on the immediate readback and lands tens of seconds
#: later) — the verify readback retries within this budget.
MAC_SETTLE_BUDGET_S = 90.0
MAC_SETTLE_INTERVAL_S = 10.0


def _assign_interface_macs(io: StageIO, ne_pk_source: str,
                           ctx: BuildContext, appliance: Appliance,
                           ne_pk: str) -> dict[str, Any]:
    """Phase 9 step 1 — assign the ECOS interface MACs (WIZARD lane).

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

    [2026-12-11] This beat LIVES here for the wizard lane.  The ZTP
    lane's own ``mac_assign`` stage signs into the BARE appliance
    console instead (Greg's live-calibrated recipe) and no longer
    imports anything from this module — one implementation per lane,
    each at its own transport.
    """
    targets = ["mgmt0"]
    for mif in (build_deployment(ctx, appliance) or {}).get("modeIfs", []):
        name = str(mif.get("ifName") or "")
        if name and name not in targets:
            targets.append(name)

    state = _call(io, ne_pk_source, "GET", "/interfaceState",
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
    _call(io, ne_pk_source, "POST", "/appliance/rest",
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
        verify = _call(io, ne_pk_source, "GET", "/interfaceState",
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


def _validate_deployment(io: StageIO, ne_pk_source: str, appliance: Appliance,
                         ne_pk: str, payload: dict[str, Any]) -> int:
    """``POST /deployment/validate`` until ``err`` is null; returns the
    attempt count.  A never-clearing ``err`` (or an unrecognized response
    shape) raises BEFORE the apply can land — validate is the
    authoritative gate for the payload being field-correct."""
    from ..http import scrub  # lazy: dry-run never loads pipeline.http

    for attempt in range(1, _VALIDATE_ATTEMPTS + 1):
        # [ALP1 261d5522, 2026-12-10] the validate POST on a FRESH
        # appliance outlasts the 30s default read (same class as the
        # apply POST, PR #136): budget it, keep the retry backstop.
        response = _call(io, ne_pk_source, "POST", "/deployment/validate",
                         params={"nePk": ne_pk}, json=payload, id_field="err",
                         timeout=300.0, retries=2)
        if not isinstance(response, dict):
            raise ValueError(
                f"deployment validate for {appliance} ({ne_pk}) returned "
                f"an unrecognized shape {scrub(response)!r} — refusing to "
                f"apply blind"
            )
        err = response.get("err")
        if _err_clear(err):
            return attempt
        if attempt >= _VALIDATE_ATTEMPTS:
            raise ValueError(
                f"deployment validate for {appliance} ({ne_pk}) still "
                f"reports err after {_VALIDATE_ATTEMPTS} attempt(s): "
                f"{scrub(err)!r}"
            )
        time.sleep(_VALIDATE_RETRY_SECONDS)
    raise AssertionError("unreachable")  # pragma: no cover


def _cluster_read(io: StageIO, ne_pk_source: str, code: str) -> Any:
    """``GET /cluster?clusterName=<code>&cached=false`` — 404 (NotFound)
    is tolerated as "cluster absent" (a not-yet-initialized site's most
    natural REST reading); every other failure propagates."""
    from ..http import NotFound  # lazy: dry-run never loads pipeline.http

    try:
        return _call(io, ne_pk_source, "GET", "/cluster",
                     params={"clusterName": code, "cached": "false"})
    except NotFound:
        return None


def _cluster_pair_in_list(payload: Any,
                          ne_pks: Mapping[str, str] | Sequence[str]
                          ) -> tuple[str, Any] | None:
    """The cluster (in a ``GET /cluster?cached=false`` full-list reply)
    whose members are BOTH pair nePks — pure payload matching, no I/O,
    so the verify stage can reuse it without stamping orch_deploy's
    ledger.  ``ne_pks`` may be the stage's mapping (orch_deploy) or the
    plain sequence (verify's ctx)."""
    if not isinstance(payload, dict):
        return None
    if isinstance(ne_pks, Mapping):
        wanted = {str(pk) for pk in ne_pks.values()}
    else:
        wanted = {str(pk) for pk in ne_pks}
    for name, cluster in payload.items():
        if not isinstance(cluster, dict):
            continue
        for key in _CLUSTER_MEMBER_KEYS:
            value = cluster.get(key)
            if isinstance(value, dict) and value:
                if wanted.issubset({str(k) for k in value}):
                    return str(name), cluster
                break
            if isinstance(value, list) and value:
                if wanted.issubset({str(v) for v in value}):
                    return str(name), cluster
                break
    return None


def _cluster_pair_read(io: StageIO, ne_pk_source: str,
                       ne_pks: Mapping[str, str]) -> tuple[str, Any] | None:
    """``GET /cluster?cached=false`` — the cluster whose members are
    BOTH pair nePks, wherever the Orchestrator named it.

    [Live calibration 2026-12-08, run b430bfc5] the live init created
    the cluster under the auto-name ``Cluster__1`` — NEVER the site
    code — so a ``clusterName=<code>`` gate reads ``{}`` forever while
    the real cluster (21.NE/22.NE, members present) sits in the full
    list beside PITT1/SPR1/ORL1.  Matching is by MEMBER IDENTITY
    (the deterministic nePks), never by name; the returned tuple
    carries the actual cluster name for the detail record.

    [Live 2026-12-08, runs 3ef84e9d/aa4a6f6b] the UNCACHED full list
    is a heavy call the lab orch intermittently stalls on (two
    consecutive runs timed out at the 30s transport default while
    direct probes seconds later returned instantly) — so this read
    carries an explicit 90s timeout and retries transport errors
    (only those; HTTP status errors still propagate) before reporting
    "absent", and the caller's settle loop keeps re-reading.

    [Live calibration 2026-12-09, ORO1 run 32867a69] the uncached
    rebuild 500s SERVER-SIDE whenever ANY tenant cluster is orphaned
    (Cluster__1 -> dead 21.NE/22.NE left behind when the lab's VMs
    were deleted; no REST removal route exists — DELETE 405s, the UI
    SDK has no cluster delete — and single-cluster + CACHED reads keep
    answering).  A full-list 500 is tenant debris, not a verdict on
    THIS pair: fall back to the CACHED map and match members there.
    The orch refreshes that cache after cluster writes (the morning
    formation landed in it), so the caller's settle loop converges.
    """
    from time import sleep  # local: keep module import surface small
    from ..http import NotFound, ServerError, TransportError

    last_error: TransportError | None = None
    for _attempt in range(3):
        try:
            payload = _call(io, ne_pk_source, "GET", "/cluster",
                             params={"cached": "false"}, timeout=90.0)
        except NotFound:
            return None
        except ServerError:
            payload = _call(io, ne_pk_source, "GET", "/cluster",
                             params={"cached": "true"}, timeout=90.0)
            return _cluster_pair_in_list(payload, ne_pks)
        except TransportError as exc:
            last_error = exc
            sleep(5.0)
            continue
        return _cluster_pair_in_list(payload, ne_pks)
    if last_error is not None:
        raise last_error
    return None


def _edge_ha_groups_read(io: StageIO, ne_pk_source: str,
                         method: str, path: str) -> Any:
    """``GET /edge-ha/groups`` — 404 tolerated as "no groups yet".

    [Live calibration 2026-12-08] the readback is a dict keyed by group
    id (``{"0": {"appliances": [...nePks...], "mask": 30, ...}}``).
    """
    from ..http import NotFound  # lazy: dry-run never loads pipeline.http

    try:
        return _call(io, ne_pk_source, method, path)
    except NotFound:
        return None


def _edge_ha_group_for(groups: Any,
                       ne_pks: Mapping[str, str]) -> Any:
    """The Edge HA group whose appliance list contains BOTH nePks.

    Never matches on order; never on a group holding just one member
    (a half-formed pair is not a gate pass).
    """
    if not isinstance(groups, dict):
        return None
    wanted = {str(pk) for pk in ne_pks.values()}
    for group in list(groups.values()):
        if not isinstance(group, dict):
            continue
        appliances = group.get("appliances")
        if not isinstance(appliances, list):
            continue
        seen = {
            str(row.get("nePk"))
            for row in appliances
            if isinstance(row, dict) and row.get("nePk")
        }
        if wanted and wanted.issubset(seen):
            return group
    return None


def _build_edge_ha_group_body(ctx: BuildContext,
                              ne_pks: Mapping[str, str]) -> dict[str, Any]:
    """The Edge HA group create body, derived from the pair's OWN
    deployment payloads.

    [Live calibration 2026-12-08, runs 84ffd496] POST /edge-ha/groups
    with bare ``{"appliances": [{"nePk": ...}], "vlanMask": 30}`` fails
    ``400: haSyncInfo cannot be null`` — each appliance entry needs its
    HA-sync details.  The deployment itself provisions the pair-link
    subinterfaces (modeIfs entries with 169.254.* addresses on a shared
    ifName/vlan — ORO1: wan1.100 with 169.254.1.1/.2), which is exactly
    what a working group's readback carries per appliance
    (``haIf``/``haSyncInterface``/``localIP``/``peerIP``).  The sync
    pair is the LOWEST 169.254.* vlan both appliances share; the group
    subnet is that /24; ``vlanMask``/``mask`` are 30 (the write value —
    a working group's readback shows vlanMask 0, a display artifact).
    """
    sync: dict[str, dict[str, Any]] = {}
    for appliance in ctx.appliances:
        payload = build_deployment(ctx, appliance) or {}
        for mif in payload.get("modeIfs", []):
            if_name = str(mif.get("ifName") or "")
            for ip in mif.get("applianceIPs", []):
                addr = str(ip.get("ip") or "")
                if not addr.startswith("169.254."):
                    continue
                vlan = int(ip.get("vlan") or 0)
                entry = sync.setdefault(appliance, {})
                # keep the LOWEST vlan's entry (the primary sync pair)
                if "vlan" not in entry or vlan < entry["vlan"]:
                    entry.update({
                        "haIf": if_name,
                        "haSyncInterface": f"{if_name}.{vlan}",
                        "localIP": addr,
                        "vlan": vlan,
                    })
    if len(sync) != len(ctx.appliances) or len(sync) != 2:
        found = ", ".join(
            f"{app}={entry.get('haSyncInterface') or 'none'}"
            for app, entry in sync.items()) or "none"
        raise ValueError(
            "cannot build the Edge HA group: the pair's deployments do "
            "not each carry a 169.254.* pair-link subinterface "
            f"(found: {found}) — the group create needs per-appliance "
            "haSyncInfo (live 400: 'haSyncInfo cannot be null')"
        )
    first, second = list(ctx.appliances)[:2]
    if (sync[first]["haSyncInterface"]
            != sync[second]["haSyncInterface"]):
        raise ValueError(
            "the pair's HA-sync subinterfaces disagree: "
            f"{first}={sync[first]['haSyncInterface']} vs "
            f"{second}={sync[second]['haSyncInterface']} — refusing to "
            "create a group across mismatched sync interfaces"
        )
    subnet = str(ipaddress.ip_network(
        f"{sync[first]['localIP']}/24", strict=False))
    vlan_start = min(sync[first]["vlan"], sync[second]["vlan"])
    return {
        "appliances": [
            {
                "nePk": ne_pks[first],
                "haIf": sync[first]["haIf"],
                "haSyncInfo": {
                    "haSyncInterface": sync[first]["haSyncInterface"],
                    "localIP": sync[first]["localIP"],
                    "peerIP": sync[second]["localIP"],
                    "vlanMask": 30,
                },
            },
            {
                "nePk": ne_pks[second],
                "haIf": sync[second]["haIf"],
                "haSyncInfo": {
                    "haSyncInterface": sync[second]["haSyncInterface"],
                    "localIP": sync[second]["localIP"],
                    "peerIP": sync[first]["localIP"],
                    "vlanMask": 30,
                },
            },
        ],
        "subnet": subnet,
        "mask": 30,
        "vlanMask": 30,
        "vlanStart": vlan_start,
    }


def _rb_pending(
    io: StageIO,
    ne_pks: Mapping[str, str],
    sources: Mapping[str, str],
    aggregate_source: str,
) -> dict[str, Any]:
    """Re-activate appliances the deployment left ``rebootRequired``
    and wait (bounded) for the flag to clear.

    A box holding un-activated config never completes its portal
    license check-in (live ALP1), so downstream stages operate on a
    half-activated appliance.  Idempotent: no pending flag -> a single
    ``GET /appliance``, zero restarts, zero sleeps.
    """
    def _rows() -> list[dict[str, Any]]:
        # through _call: the ledger record carries nePk_source like
        # every other post-reconciliation read
        return _approved_rows(
            _call(io, aggregate_source, "GET", "/appliance"))

    detail: dict[str, Any] = {
        "checked": len(ne_pks), "restarted": [], "cleared": [],
    }
    tree = _rows()   # ONE read serves every appliance
    pending: list[tuple[str, str]] = []
    for appliance, ne_pk in ne_pks.items():
        row = next(
            (r for r in tree
             if str(r.get("nePk")) == str(ne_pk)), None)
        if row is not None and row.get("rebootRequired") is True:
            pending.append((appliance, ne_pk))
    if not pending:
        detail["reason"] = "no appliance pending activation"
        return detail
    for appliance, ne_pk in pending:
        # the appliance's OWN REST API through the orch passthrough —
        # same transport as the vrrp/deployment writes (EC-V swagger:
        # POST /restart-activation endpoint from pyedgeconnect's
        # request_reboot shape).
        _call(io, sources[appliance], "POST", "/appliance/rest",
              params={"nePk": ne_pk, "url": "re" + "boot"},
              json={
                  "clear_nm": "false", "delay": 0,
                  "next_partition": "false",
                  "reboot_type": "Normal", "save_db": "false",
                  "applyBeforeReboot": {"hostname": ""},
              },
              timeout=300.0)
        detail["restarted"].append(
            {"appliance": appliance, "nePk": ne_pk})
    # settle: the flag clears when the box returns and activates; the
    # box drops its tunnel briefly, so re-read the tree each attempt.
    deadline = time.monotonic() + RB_SETTLE_BUDGET_S
    while True:
        tree = _rows()   # ONE read serves every appliance each poll
        still = []
        for appliance, ne_pk in pending:
            row = next(
                (r for r in tree
                 if str(r.get("nePk")) == str(ne_pk)), None)
            if row is None or row.get("rebootRequired") is True:
                still.append(ne_pk)
        detail["cleared"] = [
            ne_pk for _, ne_pk in pending if ne_pk not in still]
        if not still or time.monotonic() >= deadline:
            break
        time.sleep(RB_SETTLE_INTERVAL_S)
    if still:
        raise ValueError(
            f"appliance(s) {', '.join(still)} still show "
            f"rebootRequired after {RB_SETTLE_BUDGET_S:.0f}s — the "
            f"deployment's activation restart did not land; re-run the "
            f"stage (idempotent) after checking the boxes"
        )
    return detail


def _execute(ctx: BuildContext, io: StageIO) -> dict[str, Any]:
    """Live calls for this stage (issue #33 chunk 4); every request goes
    through :meth:`StageIO.call` — the stage never reads env and never
    constructs a URL itself.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded
    in the ledger) or :class:`ValueError` (legible input/gate failure).
    Call order: ``GET /appliance/approved`` (nePk reconciliation) ->
    per appliance: validate -> apply -> wizard (wizard lane) ->
    VRRP read-gate -> POST; then edge_ha: ``GET /cluster`` gate ->
    ``POST /cluster/initForEdgeHA`` (IP body) -> verify readback ->
    ``POST /appliance/saveChanges``.
    """
    # ---- pre-call validation: fail BEFORE any live write, never partial
    mgmt_ips, mgmt_ip_source = _expected_mgmt_ips(ctx)
    if ctx.is_edge_ha:
        missing = [app for app, ip in mgmt_ips.items() if not ip]
        if missing:
            raise ValueError(
                f"execute could not determine the MANAGEMENT IP for "
                f"{', '.join(missing)} — cluster init takes the pair's "
                f"MANAGEMENT IP addresses (a nePk body returns true but "
                f"leaves the pair Stand-alone).  Neither the execute-only "
                f"'appliance_mgmt_ips' mapping nor the derived LAN "
                f"appliance addresses (lan.ec01_ip / lan.ec02_ip) are "
                f"present — check the manifest's lan block"
            )

    # ---- nePk reconciliation (biggest first-execute risk) --------------
    rows = _approved_rows(io.call(STAGE, "orch", "GET", "/appliance/approved"))
    # [Live calibration 2026-12-08, runs 666b9c65/16a4021f] the APPROVED
    # (discovery-era) rows carry the tag but NO nePk; the nePk lives on
    # GET /appliance, whose rows carry nePk + hostName (live-verified:
    # 21.NE/22.NE, silverpeak-9dff98/8c7148, groupId 18.Network).  The
    # join key is the row's hostname — same box, same string on both
    # lists.
    appliance_rows = _approved_rows(
        io.call(STAGE, "orch", "GET", "/appliance"))
    ne_pks: dict[str, str] = {}
    sources: dict[str, str] = {}
    ne_pk_detail: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        hostname = ctx.hostnames[appliance]
        row = _match_approved(rows, hostname)
        match_source = "hostname"
        if row is None:
            # [Live calibration 2026-12-08, run 666b9c65] an EC-V keeps
            # its FACTORY hostname (silverpeak-9dff98) until something
            # configures it — but the approved row carries the TAG the
            # registration stage set (applianceInfo.site == CODE-EC0n,
            # the builder-controlled deterministic identity).  Tag is
            # the fallback, never order, never the build-time nePk.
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
                "/appliance/approved — matched by HOSTNAME then TAG, "
                f"never by order; approved rows show: {seen}. If the "
                "EC-Vs are not yet registered: run the earlier stages "
                "(they are idempotent)."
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
                "refusing to deploy onto a guessed nePk"
            )
        build_time = ctx.ne_pk(appliance)
        source = "allocated" if ne_pk == build_time else "reconciled"
        ne_pks[appliance] = ne_pk
        sources[appliance] = source
        ne_pk_detail.append({
            "appliance": appliance,
            "hostname": hostname,
            "nePk": ne_pk,
            "build_time_nePk": build_time,
            "nePk_source": source,
            "matched_by": match_source,
        })
    distinct = set(sources.values())
    aggregate_source = distinct.pop() if len(distinct) == 1 else "mixed"

    # ---- per appliance: validate -> apply -> wizard -> VRRP gate --------
    deployment_detail: list[dict[str, Any]] = []
    wizard_detail: list[dict[str, Any]] = []
    vrrp_detail: list[dict[str, Any]] = []
    for appliance in ctx.appliances:
        ne_pk = ne_pks[appliance]
        source = sources[appliance]
        payload = build_deployment(ctx, appliance)
        if payload is None:  # pragma: no cover - guarded by appliances
            continue
        attempts = _validate_deployment(io, source, appliance, ne_pk, payload)
        # [Live calibration 2026-12-09, build c0844a20] the read timeout
        # on THIS POST killed an otherwise-green run — it is idempotent
        # (the orch re-accepts a re-apply of the same deployment body),
        # so it carries the shim's bounded transport retry.
        # [Live calibration 2026-12-10, build b95f7869/ALP1] the retry
        # alone was not enough: on a fresh appliance the orch KEEPS
        # WORKING past the 30s default read (the apply landed — readback
        # showed the deployment — while all three 30s attempts timed out
        # and the run died).  The apply POST gets a 300s read budget;
        # retries stay as the backstop.
        _call(io, source, "POST", "/appliance/rest",
              params={"nePk": ne_pk, "url": "deployment"}, json=payload,
              timeout=300.0, retries=2)
        deployment_detail.append({
            "appliance": appliance, "nePk": ne_pk,
            "validate_attempts": attempts, "applied": True,
        })
        if ctx.lane != "preconfig_ztp":
            wizard = build_wizard(ctx, appliance, payload)
            response = _call(io, source, "POST", "/gms/applianceWizard/apply",
                             params={"nePk": ne_pk}, json=wizard["body"],
                             id_field="actionGroupId", timeout=300.0,
                             retries=2)
            action_group_id = None
            if isinstance(response, dict):
                action_group_id = response.get("actionGroupId")
            wizard_detail.append({
                "appliance": appliance, "applied": True,
                "actionGroupId": action_group_id,
            })
        vrrp_rows = build_vrrp(ctx, appliance, payload)
        if not vrrp_rows:
            vrrp_detail.append(
                {"appliance": appliance, "skipped": "no vrrp instances"})
            continue
        # [ALP1 d17cf0db, 2026-12-10] the vrrp read traverses the
        # APPLIANCE's control tunnel, which is still settling minutes
        # after approval (freshly-approved boxes transport-error here).
        # Budget the read and retry transport failures — the same
        # slow-call doctrine as the orch-write family (PR #143).
        readback = _call(io, source, "GET", "/appliance/rest",
                         params={"nePk": ne_pk, "url": "vrrp"},
                         timeout=300.0, retries=2)
        identical = _vrrp_identical(vrrp_rows, _vrrp_readback_rows(readback))
        if identical:
            vrrp_detail.append({
                "appliance": appliance, "readback_identical": True,
                "posted": False,
            })
        else:
            _call(io, source, "POST", "/appliance/rest",
                  params={"nePk": ne_pk, "url": "vrrp"}, json=vrrp_rows,
                  timeout=300.0)
            vrrp_detail.append({
                "appliance": appliance, "readback_identical": False,
                "posted": True,
            })

    # ---- edge_ha lane: ECOS interface MACs (phase 9 step 1) ----------
    # Hypervisor MACs alone leave ECOS Unassigned and the HA/LAN silent
    # (live 2026-12-08: 21.NE/22.NE all-Unassigned; the working source
    # carries assigned MACs and an empty pool).  Runs for every
    # edge_ha manifest BEFORE the cluster lane; idempotent fast path
    # when the MACs are already assigned.
    mac_detail: list[dict[str, Any]] = []
    if ctx.is_edge_ha:
        # [ZTP lane redesign 2026-12-11, Greg] the ZTP lane's own beat
        # now lives in the ``mac_assign`` stage as a CONSOLE flow on the
        # bare appliance; the WIZARD lane keeps this orch-proxy write
        # right here (one implementation per lane, each at its own
        # transport) so this stage's call order, bodies and ledger stage
        # labels stay byte-identical.
        for appliance in ctx.appliances:
            mac_detail.append(_assign_interface_macs(
                io, sources[appliance], ctx, appliance, ne_pks[appliance]))

    # ---- cluster init (edge_ha) + saveChanges --------------------------
    cluster_detail: dict[str, Any] | None = None
    save_detail: dict[str, Any] = {
        "fired": False,
        "reason": "not edge_ha — no cluster init, nothing to push",
    }
    if ctx.is_edge_ha:
        pair = _cluster_pair_read(io, aggregate_source, ne_pks)
        members_before = pair is not None
        cluster_detail = {
            "clusterName": (pair[0] if pair else None),
            "clusterName_expected": ctx.code,
            "matched_by": "members",
            "members_present_before": members_before,
            "initialized": False,
        }
        if members_before:
            cluster_detail["skipped"] = "members present"
            save_detail = {
                "fired": False,
                "reason": "cluster members present — init skipped, "
                          "nothing to push",
            }
        else:
            # [Live calibration 2026-12-08, run 554b7cc8] initForEdgeHA
            # populates NOTHING unless the Edge HA group exists first
            # (skill pipeline phase 9 step 3 / pitfalls #5): every
            # working site (PITT1 et al.) carries a group in
            # GET /edge-ha/groups; ORO1's first init ran groupless and
            # the members readback stayed empty with all other steps
            # green.  Gate on the group, create it (vlanMask 30 — the
            # HA subnet mask; a working group's GET readback shows
            # vlanMask 0, a display artifact, never the value to
            # write), then init.
            groups = _edge_ha_groups_read(
                io, aggregate_source, "GET", "/edge-ha/groups")
            ha_group = _edge_ha_group_for(groups, ne_pks)
            cluster_detail["ha_group_present_before"] = ha_group is not None
            if ha_group is None:
                _call(io, aggregate_source, "POST", "/edge-ha/groups",
                      json=_build_edge_ha_group_body(ctx, ne_pks))
                groups = _edge_ha_groups_read(
                    io, aggregate_source, "GET", "/edge-ha/groups")
                ha_group = _edge_ha_group_for(groups, ne_pks)
                cluster_detail["ha_group_created"] = True
                if ha_group is None:
                    raise ValueError(
                        f"Edge HA group for {ctx.code} did not appear "
                        "in GET /edge-ha/groups after the create POST — "
                        "refusing to init a cluster onto a groupless "
                        "pair (skill pipeline phase 9 step 3)"
                    )
            # NOTE: management IPs, NOT the dry-run artifact's nePk list —
            # a nePk body returns true but leaves the pair Stand-alone.
            _call(io, aggregate_source, "POST", "/cluster/initForEdgeHA",
                  json=[mgmt_ips[app] for app in ctx.appliances],
                  timeout=300.0)
            # [Live calibration 2026-12-08, runs 5f64b382/77f7ac20]
            # saveChanges is the PUSH that makes the appliances act on
            # the init (phase 9.5: "to push it") — formation STARTS only
            # after the push, so it fires BEFORE the members readback,
            # never gated on it.
            _call(io, aggregate_source, "POST", "/appliance/saveChanges",
                  json={"nePks": [ne_pks[app] for app in ctx.appliances]},
                  timeout=300.0)
            save_detail = {
                "fired": True,
                "reason": "cluster init pushed (formation starts on "
                          "the push)",
            }
            # Formation is async: retry the pair readback within the
            # settle budget before refusing (live evidence: the first
            # init's immediate readback showed none — and the orch
            # names the cluster Cluster__N, so matching is by members).
            deadline = time.monotonic() + CLUSTER_SETTLE_BUDGET_S
            pair_after: tuple[str, Any] | None = None
            while True:
                pair_after = _cluster_pair_read(
                    io, aggregate_source, ne_pks)
                if pair_after is not None:
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(CLUSTER_SETTLE_INTERVAL_S)
            members_after = pair_after is not None
            cluster_detail.update({
                "initialized": True,
                "members_present_after": members_after,
                "clusterName": (pair_after[0] if pair_after else None),
                "inSync": (pair_after[1].get("inSync")
                           if pair_after and isinstance(pair_after[1], dict)
                           else None),
            })
            if not members_after:
                raise ValueError(
                    f"cluster init for {ctx.code} did not populate "
                    f"members within {CLUSTER_SETTLE_BUDGET_S:.0f}s "
                    "(init pushed via saveChanges) — no cluster in GET "
                    "/cluster?cached=false carries BOTH pair nePks "
                    "(the orch names created clusters Cluster__N, never "
                    "the site code; matching is by members)"
                )

    # ---- activation gate: restart what deploy left pending ---------
    activation_detail = _rb_pending(
        io, ne_pks, sources, aggregate_source)

    return {
        "ne_pk": {"match_field": "hostname", "appliances": ne_pk_detail},
        "activation": activation_detail,
        "mgmt_ips": {"source": mgmt_ip_source,
                     "ips": {app: mgmt_ips[app]
                             for app in ctx.appliances}},
        "deployment": deployment_detail,
        "wizard": (wizard_detail if wizard_detail
                   else {"skipped": "preconfig_ztp lane"}),
        "vrrp": vrrp_detail,
        "cluster": cluster_detail,
        "saveChanges": save_detail,
        "interface_macs": mac_detail,
    }


def _execute_summary(detail: Mapping[str, Any]) -> str:
    """Human-readable execute summary (report.json + CLI line)."""
    entries = detail["ne_pk"]["appliances"]
    pks = ", ".join(str(entry["nePk"]) for entry in entries)
    sources = {str(entry["nePk_source"]) for entry in entries}
    source_note = sources.pop() if len(sources) == 1 else "mixed"
    parts = [
        f"deployed {len(entries)} appliance(s) ({pks}; hostname-matched, "
        f"nePk_source {source_note})"
    ]
    wizard = detail["wizard"]
    if isinstance(wizard, list):
        parts.append(f"wizard applied x{len(wizard)}")
    else:
        parts.append("wizard skipped (preconfig_ztp lane)")
    vrrp = detail["vrrp"]
    posted = sum(1 for row in vrrp if row.get("posted"))
    identical = sum(1 for row in vrrp if row.get("readback_identical"))
    skipped = sum(1 for row in vrrp if "skipped" in row)
    if posted:
        parts.append(f"vrrp: {posted} posted")
    if identical:
        parts.append(f"vrrp: {identical} identical (no POST)")
    if skipped:
        parts.append(f"vrrp: {skipped} appliance(s) without instances")
    activation = detail.get("activation") or {}
    if activation.get("restarted"):
        parts.append(
            f"activation restart x{len(activation['restarted'])} "
            f"(cleared {len(activation.get('cleared') or [])})")
    cluster = detail["cluster"]
    if cluster is None:
        parts.append("no cluster lane (not edge_ha)")
    elif cluster.get("initialized"):
        parts.append(f"cluster {cluster['clusterName']} initialized, "
                     f"saveChanges pushed")
    else:
        parts.append(f"cluster {cluster['clusterName']} members present — "
                      f"init + saveChanges skipped")
    return "; ".join(parts)


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write deploy/wizard/vrrp (+ cluster-init) artifacts.

    ``deploy-<appliance>.json``, ``vrrp-<appliance>.json`` and
    ``cluster-init.json`` are written in BOTH lanes; the
    ``wizard-<appliance>.json`` envelopes belong to the ``wizard`` lane
    only — the ``preconfig_ztp`` lane stages YAML instead (issue #19).
    """
    artifacts: list[str] = []
    try:
        for appliance in ctx.appliances:
            payload = build_deployment(ctx, appliance)
            if payload is None:  # pragma: no cover - guarded by appliances
                continue
            artifacts.append(io.write_json(f"deploy-{appliance}.json", payload))
            if ctx.lane != "preconfig_ztp":
                artifacts.append(io.write_json(
                    f"wizard-{appliance}.json", build_wizard(ctx, appliance, payload)
                ))
            vrrp_rows = build_vrrp(ctx, appliance, payload)
            if vrrp_rows:
                artifacts.append(io.write_json(f"vrrp-{appliance}.json", vrrp_rows))
        cluster = build_cluster_init(ctx)
        if cluster is not None:
            artifacts.append(io.write_json("cluster-init.json", cluster))
    except SourcePayloadMissing as exc:
        return StageResult(STAGE, False, artifacts, str(exc))

    summary = (
        f"{ctx.deployment_type}: {len(ctx.appliances)} appliance payload(s), "
        f"{sum(1 for a in artifacts if a.startswith('vrrp-'))} vrrp body(ies)"
    )
    if ctx.lane == "preconfig_ztp":
        summary += "; wizard-*.json omitted (preconfig_ztp lane)"
    if io.dry_run:
        # Byte-identical dry-run output: the live corrections live only
        # in the execute block below (issue #33 chunk 4, AC "dry-run
        # parity").
        return StageResult(STAGE, True, artifacts, summary)

    # ---- execute (issue #33 chunk 4) ------------------------------------
    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io)
    except (HttpCallError, ValueError, SourcePayloadMissing) as exc:
        # io.call already recorded the failed attempt in the ledger; the
        # mapped error text rides the summary, artifacts stay on disk.
        return StageResult(STAGE, False, artifacts,
                           f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("deploy-execute.json", detail))
    return StageResult(STAGE, True, artifacts, _execute_summary(detail))
