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
import json
from pathlib import Path
from typing import Any

from ..ctx import LAN_DNS, Appliance, BuildContext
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


def _vrrp_interface(payload: dict[str, Any], side: str, vlan: int) -> str:
    """``lan0.<vlan>`` / ``wan0.<vlan>`` / ``wan1.<vlan>`` (task contract).

    For the wan side the interface actually carrying that VLAN is looked up
    in the payload first, so a wan VRRP instance lands on the real subinterface.
    """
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
            "interface": _vrrp_interface(payload, side, vlan),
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
