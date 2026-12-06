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
"""
from __future__ import annotations

import copy
import ipaddress
import json
from pathlib import Path
from typing import Any

from ..ctx import LAN_DNS, Appliance, BuildContext, WanLink
from . import StageIO, StageResult

STAGE = "orch_deploy"

_SOURCE_KEYS = ("sysConfig", "modeIfs", "dpRoutes", "dhcpFailover")
#: WAN shaping copied from the proven payloads (maxBW on every wan address).
_WAN_MAX_BW = {"inbound": 500000, "outbound": 100000}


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
    server = address["dhcpd"]["server"]
    server["prefix"] = str(net)
    server["ipStart"] = str(net.network_address + 10)
    server["ipEnd"] = str(net.broadcast_address - 1)
    server["gw"] = [str(row.get("gateway") or (net.network_address + 1))]
    server["dns"] = list(LAN_DNS)
    server["failover"] = not ctx.is_standalone  # standalone: no DHCP failover
    return address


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
    try:
        position = primary.index(name)
    except ValueError:
        return name
    return mirror[position] if position < len(mirror) else name


def _interface_wan_address(ctx: BuildContext, appliance: Appliance,
                           template: dict[str, Any],
                           row: dict[str, Any]) -> dict[str, Any]:
    """One rtr2/wan0 address per WAN interface row (issue #15).

    Reuses the proven ``_wan_address`` shape; appliance IPs come from the
    manifest (nexthop ``.1``, ec01 ``.30``, ec02 ``.31``).
    """
    net = ipaddress.ip_network(str(row.get("cidr")), strict=False)
    ec01_ip = str(row.get("ec01_ip") or (net.network_address + 30))
    ec02_ip = str(row.get("ec02_ip") or (net.network_address + 31))
    link = WanLink(
        name=str(row.get("label") or ""),
        vlan=_interface_vlan(row),
        subnet=str(net),
        ec01_ip=ec01_ip,
        ec02_ip=ec02_ip,
        nexthop=str(row.get("nexthop") or (net.network_address + 1)),
    )
    address = _wan_address(
        appliance, link, ctx.label_id(_peer_label(ctx, appliance, link.name)),
        template,
    )
    if row.get("dhcp"):
        # proven dhcpv4 shape (ec02's source wan0): dhcpv4 mode + version kept.
        address["dhcp"] = True
        address["intf_mode"] = "dhcpv4"
        address["version"] = 4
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
        server = lan_address["dhcpd"]["server"]
        server["prefix"] = str(ctx.lan_net)
        server["ipStart"] = str(ctx.lan_net.network_address + 10)
        server["ipEnd"] = str(ctx.lan_net.broadcast_address - 1)
        server["gw"] = [ctx.gateway]
        server["dns"] = list(LAN_DNS)
        server["failover"] = not ctx.is_standalone  # standalone: no DHCP failover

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
    if ctx.is_standalone:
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

    edge_ha only — ``spr1/plan.json::wan1_ha_links`` copy_verbatim values,
    with the label NAME of the appliance's second WAN label mapped to its ID
    (rtr3) and ``""`` on rtr4, exactly as the proven payloads.
    """
    wan_link = ctx.ha_link(appliance, "wan")
    lan_link = ctx.ha_link(appliance, "lan")
    peer: Appliance = "ec02" if appliance == "ec01" else "ec01"
    rtr3_label = ctx.label_id(labels[1]) if len(labels) > 1 else ""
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
    return StageResult(STAGE, True, artifacts, summary)
