"""Stage 4 — preconfiguration YAML + validate/create API artifacts (issue #19).

The ZTP route: configuration is staged on the Orchestrator BEFORE the lab
even boots; a discovered appliance picks the preconfig up at discovery.
[Lane position v2, Greg 2026-12-09 — "first build out the preconfig, then
create the eve lab, then start it, then apply preconfig upon discovery"]
the stage runs FIRST (before ``eve_lab``): the render is manifest-only,
``_ensure_group`` creates the appliance group itself, and with
``autoApply=True`` the Orchestrator applies the tag-matched row UPON
DISCOVERY (during ``ecv_register``'s poll) — the orch approves and
provisions with zero human clicks, ECOS image upgrade included, via
``applianceInfo.softwareVersion`` (the separate ``appliance_upgrade``
stage left the default lane the same day; see OPT_IN_STAGES).  The
group ensure (``_ensure_group``) exists because the live validator
rejects a YAML whose group has no tree node yet (probe 2026-12-09).
``generate_preconfig`` upstream is a docs-side Jinja render (not an API
call), so this stage renders one YAML per appliance and stages the two
form-data POSTs that ``pyedgeconnect`` 0.16.0a1 issues:

- ``POST /gms/appliance/preconfiguration/validate`` (``validate_preconfig``)
- ``POST /gms/appliance/preconfiguration`` (``create_preconfig``)

both with FORM data ``{name, serialNum, tag, comment, autoApply,
configData}`` where ``configData`` is base64 of the YAML text.

Execute mode (issue #33 chunk 5, ``docs/execute-plan.md`` stage 4) adds
the live lane behind ``io.call`` only:

- **List-gate** — ``GET /gms/appliance/preconfiguration`` (verified 200,
  list shape); a preconfig whose ``name`` equals the appliance hostname
  means the staging already landed -> validate/create skipped.
- **Validate -> create** — the same FORM body to ``/validate`` then the
  create route; validate is the authoritative gate, so a non-empty
  ``err`` payload stops the stage BEFORE the create POST lands (a
  validate failure names the invalid content, e.g. a missing Template
  Group, and is deterministic — no retry loop, unlike orch_deploy's
  activation-timed validate).
- **Tag-based staging (Greg's correction, 2026-12-07)** — the create
  form's ``tag`` comes from the execute-only manifest mapping
  ``appliance_tags`` (chunk 3); ``serialNum`` stays EMPTY: a virtual
  EC-V's serial is assigned by the Cloud Portal at registration and can
  never be staged ahead of time.  A missing tag fails BEFORE any call.

Dry-run output is byte-identical to the pre-execute era: the artifacts
keep ``tag: ""`` / ``serialNum: ""`` and the live corrections live only
in the execute block (plus ``preconfig-execute.json``).

Decisions (issue #19 plan):
- one preconfig per appliance — ec01/ec02 differ in LAN/WAN addresses;
- ``autoApply=True`` (2026-12-09, Greg's zero-touch directive): the orch
  provisions the tag-matched appliance at discovery — see AUTO_APPLY;
- zones Trusted/Untrusted (``spr1/payload-ec0N.json::sysConfig.zones`` 1/2),
  WAN shaping in 500000 / out 100000 (``modeIfs maxBW``), licensing level
  from ``manifest.base_license_tier.bandwidth`` (ecTierBW 1000000000 for the
  Spring-shaped manifest);
- interface NAMES follow ``orch_deploy._vrrp_interface``:
  ``lan0.<vlan>`` / ``wan0.<vlan>`` / ``wan1.<vlan>``;
- businessIntentOverlays come from the optional manifest key
  ``business_intent_overlays`` (the VSG's standard four are a manifest
  away); empty -> omitted, and ``orch_extras`` still reconciles
  associations post-approval.  region / location / contact /
  softwareVersion render from manifest data (the 2026-12-08
  "as much as possible" expansion); NO ``vrrp:`` / ``ipSlaRule:``
  sections (Greg 2026-12-11: "the preconfig doesn't need a VRRP
  ipsla"); the LAN DHCP server + failover stay
  in ``orch_deploy``'s proven deployment POST (dhcpInfo is
  live-REJECTED by the preconfig validator).

[2026-12-09 expansion, Greg — "as much as possible needs to be added to
the preconfig"] the render now also carries the redundant-site sections
the live orch accepts: ``deploymentInfo.haConfig`` (Edge HA, edge_ha
only, peered by ``haPeerHostname`` — an EC-V serial is portal-assigned
and can never be staged) and the site summary route on
``segmentLocalRoutes[].routes`` (the segment form deliberately — the
orch's own field reference says top-level ``localRoutes`` is IGNORED
when both are present).  [Live probe batteries A-J] the edge_ha render
DROPS the manual HA cross-connect interfaces the deployment-REST shape
stages — the validator rejects cross-connect interface labels in a
haConfig YAML ("Interface Label of HA Peer must be specified"), and the
Orchestrator builds the HA links itself at approval from the haConfig
pool.  ``orch_deploy`` / ``orch_extras`` keep their writes this change;
pruning is gated on the NEXT cold run's readbacks (skill rule 19).

No network: the artifacts are the request bodies a live run would POST.
"""
from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, TemplateError

from ..ctx import Appliance, BuildContext, lan_dhcp_dns
from . import StageIO, StageResult
# [ZTP lane redesign 2026-12-09] the group recipe lives in ONE place —
# orch_group owns the parent constants and the tree matcher, this stage
# reuses them for its pre-staging group ensure (same precedent as
# appliance_upgrade importing orch_deploy's join helpers).
from .orch_group import (
    GROUP_PARENT_ID,
    GROUP_PARENT_NE_PK,
    _find_group,
)
# The AppExpress group list lives in ONE place (orch_extras owns it —
# its association POST uses the same four names); the preconfig render
# stages them per VSG "Post-approval behavior: merge".
from .orch_extras import APPEXPRESS_GROUPS

STAGE = "preconfig_ztp"

#: Template shipped with the pipeline (docs-side render, like upstream).
TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "templates"
TEMPLATE_NAME = "ec_preconfig.jinja2"

#: WAN shaping copied from the proven payloads
#: (``spr1/payload-ec0N.json::modeIfs[*].applianceIPs[*].maxBW``).
WAN_MAX_BW: dict[str, int] = {"inbound": 500000, "outbound": 100000}

#: [VSG 085 "Pre-configuration", HA rule] "The UDP Port must be unique
#: for each Edge HA Peer" — the Chicago redundant-site example carries
#: 12010 on ECE-1 and 12020 on ECE-2 (standalone Boise: 12000).  The
#: orch's own field reference agrees (``deploymentInfo.ipsecUdpPort``
#: default 12000, "NOTE: If configuring EdgeHA ensure that the IPsec UDP
#: port is configured with a unique value per peer").  Both peers
#: defaulted to 12000 in the 2026-12-11 ORO1 run, which the UI showed as
#: DUPLICATE IPsec UDP ports — Greg's finding #2.
IPSEC_UDP_PORTS: dict[Appliance, int] = {"ec01": 12010, "ec02": 12020}

#: [VSG 085] the WAN examples carry ``shapeInboundTraffic: true`` (the
#: pyedgeconnect example template renders it on every deploymentInfo)
#: — but THIS orch's preconfig validator REFUSES it: [live probe
#: 2026-12-11, both ORO1 renders] HTTP 400 ``YAML invalid, Unrecognized
#: field: "shapeInboundTraffic"`` (same finding as the 2026-12-08
#: calibration).  The field is therefore deliberately NOT rendered —
#: Greg's review item resolves to "the schema does not carry it", not
#: to a render omission.
SHAPE_INBOUND_TRAFFIC_REJECTED = True

#: [GET /gms/appliance/preconfiguration/default, live 2026-12-11] the
#: ``idsIpsConfig`` section is exactly ``mode`` + ``profile`` with the
#: orch's OWN enum — ``['Off', 'IDS Only', 'IPS-Performant',
#: 'IPS-Inline']`` (required strings, defaults ``Off`` / ``Default``).
#: The manifest's ``ids_mode`` buckets map onto that enum 1:1
#: (``ips_lookaside`` = the performant/look-aside path, ``ips_inline`` =
#: inline).
IDS_MODE_LABELS: dict[str, str] = {
    "off": "Off",
    "ids": "IDS Only",
    "ips_lookaside": "IPS-Performant",
    "ips_inline": "IPS-Inline",
}
IDS_PROFILE = "Default"

#: ``spr1/payload-ec0N.json::sysConfig.zones`` — id 1 Trusted, id 2 Untrusted.
LAN_ZONE = "Trusted"
WAN_ZONE = "Untrusted"

#: [Live calibration 2026-12-08, run aeff4fd5] the preconfig VALIDATOR
#: rejects the deployment-REST spellings: ``deploymentMode`` accepts only
#: ``inline-router`` (not ``router``), and interface ``segment`` accepts
#: only the built-in segments ``Guest``/``Default`` (not ``LAN`` — custom
#: segments are a post-approval concern, never activation-time).  The
#: deployment REST payload (orch_deploy) keeps its own spellings; these
#: constants govern the activation-time YAML alone.
DEPLOYMENT_MODE = "inline-router"
#: Segment named on the LAN interface; the local-routes entry uses the same
#: name (upstream ``segmentLocalRoutes[].segment``).
LAN_SEGMENT = "Default"
#: ``spr1/payload-ec0N.json::sysConfig.license``: useDefaultAccount/boost.
USE_DEFAULT_ACCOUNT = True
BOOST = 0
#: Auto-apply ON (Greg 2026-12-09: "apply preconfig upon discovery", zero
#: human interaction).  Vendor semantics (pyedgeconnect create_preconfig
#: docstring): "Auto Apply will immediately provision an appliance when
#: discovered with matching criteria.  False will require manual
#: approval" — so True is the zero-touch shape: the orch applies (and
#: approves) the tag-matched staged row at DISCOVERY, inside
#: ecv_register's poll.  Live-evidenced 2026-12-09: rows with
#: autoApply=false are NEVER applied by approval alone (build c0844a20's
#: readbacks: rows 9/10 taskstatus 0 / completionstatus False after a
#: green approve) — false was the manual era, true is the design.
AUTO_APPLY = True
#: [Live 2026-12-10] the explicit apply-to-discovered-box settle rhythm
#: (the ecv_register discovery-poll pattern): the orch's preconfig
#: action lands its row result on a ~30-60s cadence.
PRECONFIG_APPLY_BUDGET_S = 300.0
PRECONFIG_APPLY_INTERVAL_S = 15.0
#: Base interface the lab's Edge-HA cross-connects ride (the four-port
#: inline-router layout's rtr3/rtr4 subinterfaces are ``wan1.<vlan>`` —
#: ``orch_deploy._ha_rtrs``; the preconfig schema's haInterface enum
#: includes ``wan1``).
HA_INTERFACE = "wan1"

FORM_FIELDS: tuple[str, ...] = (
    "name", "serialNum", "tag", "comment", "autoApply", "configData",
)


#: [VSG, verbatim] "If the overlays are missing from the template, the
#: gateway does NOT build tunnels to its peers.  The gateway does not
#: default to either of these settings."  So absence cannot mean "none":
#: TST1 (2026-12-13) rendered without overlays, formed zero tunnels and
#: failed verify honestly.  Same shape as the AppExpress list — one
#: resolver, manifest override, canonical four otherwise.
BUSINESS_INTENT_OVERLAYS: tuple[str, ...] = (
    "RealTime", "CriticalApps", "BulkApps", "DefaultOverlay",
)


def business_intent_overlays(ctx: BuildContext) -> list[str]:
    """The site's overlay set: manifest override, else the standard four."""
    return [str(name) for name in
            (ctx.manifest.get("business_intent_overlays")
             or list(BUSINESS_INTENT_OVERLAYS))]


def app_express_groups(ctx: BuildContext) -> list[str]:
    """The site's AppExpress group set — THE resolver for this render.

    [Greg doctrine 2026-12-13] a verifier expectation is derived from the
    renderer's own function, never restated: ``render_context`` feeds this
    list to the template and ``verify``'s ``orch-appexpress`` check reads
    the same function, so the two can never drift.  Precedence is the
    review's P0-2 rule — the manifest's list (``manifest.py`` defaults it
    to the canonical four when absent) with :data:`APPEXPRESS_GROUPS` as
    the fallback for a hand-built context.
    """
    return [str(name) for name in
            (ctx.manifest.get("app_express_groups")
             or list(APPEXPRESS_GROUPS))]


def ids_ips_mode(ctx: BuildContext) -> str:
    """The orch ``idsIpsConfig.mode`` label THIS render emits.

    The one place the manifest bucket (``ids_mode``) becomes the orch's
    own enum (``IDS_MODE_LABELS``); ``verify``'s ``orch-idsips`` check
    compares the staged preconfig against exactly this value, so an
    unknown bucket degrades to ``Off`` in BOTH places instead of the
    verifier raising a KeyError the renderer never would.
    """
    return IDS_MODE_LABELS.get(
        str(ctx.manifest.get("ids_mode") or "off").strip().lower(),
        IDS_MODE_LABELS["off"],
    )


def lan_vip(ctx: BuildContext) -> str:
    """The site's LAN virtual IP — the FIRST lan-side VRRP instance's
    ``vip`` (empty when the manifest carries none).

    Single source for every "what gateway did the LAN hand out" read:
    ``verify.expected_preconfig_contract`` asserts the staged VRRP entry
    against it and ``vpc_e2e`` gates the DHCP lease's gateway on it.  The
    caller owns its fallback (the lan gateway) — this function never
    guesses one, because a manifest with no lan instance must read as
    "no VIP configured", not as some other address.
    """
    instances = (ctx.manifest.get("vrrp") or {}).get("instances") or []
    for inst in instances:
        if (isinstance(inst, dict)
                and str(inst.get("side") or "lan").lower() == "lan"):
            return str(inst.get("vip") or "")
    return ""


class PreconfigRenderError(RuntimeError):
    """Raised when the Jinja template cannot render for a manifest."""


def _environment() -> Environment:
    """Upstream render settings: trim_blocks + lstrip_blocks + strict vars."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=StrictUndefined,
    )
    # ``quote`` = YAML/JSON double-quoted scalar (JSON is a YAML subset), so
    # free text (addresses, names) can never break the document.
    env.filters["quote"] = lambda value: json.dumps(
        "" if value is None else str(value), ensure_ascii=False
    )
    return env


def _wan_interface(*, name: str, ip_address_mask: str, label: str = "",
                   next_hop: str = "", zone: str = WAN_ZONE,
                   firewall_mode: str = "statefulSNAT",
                   behind_nat: str = "none",
                   bandwidth: bool = True, in_totals: bool = True,
                   addressing_mode: str = "",
                   dhcp: bool = False,
                   comment: str = "") -> dict[str, Any]:
    """One WAN entry of ``deploymentInfo.deploymentInterfaces``.

    [Live calibration 2026-12-08, run aeff4fd5] the validator REQUIRES a
    next-hop and non-zero in/out bandwidth on EVERY wan interface —
    including the HA cross-connects — so the lan-side subif carries the
    peer's /30 address and the standard WAN bandwidths, but stays out
    of the shaped totals (``in_totals=False``) so the appliance totals
    keep matching the proven spr1 numbers.
    """
    return {
        "name": name,
        "type": "wan",
        "comment": comment,
        "label": label,
        "ip_address_mask": ip_address_mask,
        "next_hop": next_hop,
        "addressing_mode": addressing_mode,
        "dhcp": dhcp,
        "segment": "",
        "zone": zone,
        "firewall_mode": firewall_mode,
        "behind_nat": behind_nat,
        "inbound_bandwidth": WAN_MAX_BW["inbound"] if bandwidth else None,
        "outbound_bandwidth": WAN_MAX_BW["outbound"] if bandwidth else None,
        "in_totals": in_totals,
    }



def require_site_location(ctx: BuildContext) -> None:
    """Fail the build if the site has no resolved location.

    [Greg 2026-12-13] the orchestrator geocodes the site's address into the
    appliance location; a site without one lands at 0,0 and needs a manual
    repair.  The save path geocodes, so a missing location here means the
    site was stored before that gate existed (or hand-edited) — say so
    once, at the top of the build, instead of approving an appliance on
    the wrong continent.
    """
    site = ctx.manifest.get("site") or {}
    lat, lng = site.get("lat"), site.get("lng")
    if lat in (None, "") or lng in (None, ""):
        raise ValueError(
            f"site '{ctx.code}' has no resolved location (lat/lng empty) — "
            f"re-save the site with a full street address so the "
            f"orchestrator can geocode it; refusing to build an appliance "
            f"at 0,0"
        )

def interface_plan(ctx: BuildContext, appliance: Appliance) -> list[dict[str, Any]]:
    """The preconfig interfaces for one appliance.

    Mirrors what ``orch_deploy.build_deployment`` configures, with interface
    NAMES in the ``orch_deploy._vrrp_interface`` convention:

    - ``lan0.<lan_vlan>`` — Trusted, LAN segment, this appliance's LAN IP;
    - ``wan0.<vlan>`` — Untrusted, primary WAN segment (both peers share it,
      the label NAME differs per appliance — the 18/19 rule);
    - ``traditional_ha``: one extra ``wan0.<vlan>`` per additional WAN label;
    - ``edge_ha``: NO cross-connect entries — [live validator calibration
      2026-12-09, probe battery J1-J4] a YAML that stages haConfig AND
      carries the HA cross-connect subinterfaces (the deployment-REST
      shape, labels included) is rejected 400 "Deployment HAConfig -
      haInterfaceOrder:... is invalid, Interface Label of HA Peer must
      be specified", while the VSG redundant-site shape (haConfig only,
      no manual cross-connects) validates 200.  The Orchestrator builds
      the HA links itself at approval from haIpPool/haSubnetMask/
      haVlanStart — whose derived values (169.254.1.0/24, 30, 100)
      reproduce the lab's pre-wired L2 vlans 100/101 and match the live
      clusters' own parameters (GET /edge-ha/groups).
    """
    lan_ip = ctx.ec01_ip if appliance == "ec01" else (ctx.ec02_ip or "")
    labels = ctx.wan_labels(appliance)
    interfaces: list[dict[str, Any]] = [{
        "name": f"lan0.{ctx.lan_vlan}",
        "type": "lan",
        "comment": f"{ctx.code} lab LAN",
        "label": "",
        "ip_address_mask": f"{lan_ip}/{ctx.lan_mask}",
        "next_hop": "",
        "segment": LAN_SEGMENT,
        "zone": LAN_ZONE,
        "firewall_mode": "",
        "behind_nat": "none",
        "inbound_bandwidth": None,
        "outbound_bandwidth": None,
    }]

    # [Greg directive, re-confirmed 2026-12-13] the lab WAN bridge is
    # SHARED across site labs and preconfig is the only source of truth
    # for it: this renderer ALWAYS emits DHCP on the WAN side, whatever a
    # manifest or site record might carry.  TST1 was born with a static
    # 192.168.92.30/24 because the choice was delegated to a per-link
    # flag with a static default — so the flag no longer decides; the
    # lane does.  A DHCP WAN renders `addressingMode: dhcpv4` AND the
    # `ipAddressMask:` / `nextHop:` KEYS present but EMPTY (omitting the
    # mode, or the keys, makes the edge-HA apply die with "Index 1 out of
    # bounds for length 1" — the HA engine indexes both).
    primary = ctx.wan_links[0]
    interfaces.append(_wan_interface(
        name=f"wan0.{primary.vlan}",
        ip_address_mask="",
        label=labels[0] if labels else "",
        next_hop="",
        addressing_mode="dhcpv4",
        dhcp=True,
        comment=f"WAN {labels[0]}" if labels else "WAN",
    ))

    if ctx.is_traditional_ha:
        # Each box has its OWN WAN: one address per WAN label (PITT1 pattern).
        for position, label in enumerate(labels[1:], start=1):
            link = ctx.wan_links[min(position, len(ctx.wan_links) - 1)]
            # same rule as the primary WAN: the lane DHCPs, always
            interfaces.append(_wan_interface(
                name=f"wan0.{link.vlan}",
                ip_address_mask="", label=label, next_hop="",
                addressing_mode="dhcpv4", dhcp=True,
                comment=f"WAN {label}",
            ))
    return interfaces


def _ha_config(ctx: BuildContext, appliance: Appliance
              ) -> dict[str, Any] | None:
    """The VSG ``deploymentInfo.haConfig`` for Edge HA (edge_ha only).

    [Greg 2026-12-09 — "as much as possible needs to be added to the
    preconfig"] the redundant-site YAML stages the HA pair itself, so
    approval-time auto-apply can land the cluster with the rest of the
    site config.  Every operand is derived from the deployment's OWN
    pair data (zero-touch, skill rule 14):

    - ``haPeerHostname`` — the PEER's hostname.  [Live field reference
      2026-12-09: ``GET /gms/appliance/preconfiguration/default``, the
      orch's own commented template] virtual appliances "may not have
      serial number — please use haPeerHostname instead of haPeerSerial
      to peer": an EC-V's serial is Cloud-Portal-assigned at
      registration and can never be staged ahead of time, so the
      hostname is the ONLY peer identity a preconfig can carry.
    - ``haIpPool`` — the /24 supernet of the pair's own cross-connect
      links (the proven 169.254.1.0/30 + 169.254.1.4/30 both live in
      169.254.1.0/24); ``haSubnetMask`` — the links' own /30 prefixlen
      (the ``vlanMask: 30`` semantics of the live cluster recipe).
    - ``haVlanStart`` — the first cross-connect VLAN (100).
    - ``haInterface`` — ``wan1`` (the cross-connects' base interface).
    - ``haInterfaceOrder`` — "all wan side labels of either side
      appliance" (field reference wording): both peers' PRIMARY WAN
      labels, in a canonical order derived once (ec01's primary first)
      so the string reads IDENTICALLY on both appliances' YAML — the
      field reference's NOTE demands exactly that for the four shared
      fields.
    - ``haPeerInterfaceInfo`` — the PEER's own WAN label with the
      standard lab shaping (500000 in / 100000 out) and the built-in
      Default segment.  [Evidenced model, fits the VSG doc, the orch's
      own template, and the live Orlando deployment] each box's own WAN
      carries its primary label and the cross-connects are haConfig-
      owned, so the peer info carries the PEER'S primary alone — never
      this box's own label (the probe battery proved the validator
      rejects a peer-info entry set that collides with cross-connect
      interface labels; with the cross-connects gone the doc shape
      validates 200).

    The four NOTE fields (haIpPool / haSubnetMask / haVlanStart /
    haInterfaceOrder) must read IDENTICALLY on both appliances' YAML —
    they are derived from the same ctx data, so they agree by
    construction.
    """
    if not ctx.is_edge_ha:
        return None
    peer: Appliance = "ec02" if appliance == "ec01" else "ec01"
    links = ctx.ha_links
    pool = links[0].network.supernet(new_prefix=24)
    # canonical order: ec01's primary first, ec02's primary second —
    # derived from the same ctx data on both sides, so the string (one
    # of the four must-match NOTE fields) is identical on both YAMLs.
    # [Live 2026-12-10, ALP1 build 0a88d399] the pick must be the
    # appliance's first label NOT already taken: ALP1 saved both
    # appliances' labels in the SAME order (ec02 primary == ec01
    # primary) and the naive first-label render degenerated the order
    # to a single label — the orch validator refused with
    # "haInterfaceOrder:LOCAL_INET is invalid, Interface Label of HA
    # Peer must be specified".  Each HA end needs its OWN label; the
    # peer-info label is the SAME pick, never the peer's raw first.
    order: list[str] = []
    picks: dict[str, str] = {}
    for app in ("ec01", "ec02"):
        own = ctx.wan_labels(app)
        pick = next((label for label in own if label not in order), None)
        if pick is not None:
            order.append(pick)
            picks[app] = pick
    peer_own = ctx.wan_labels(peer)
    peer_label = picks.get(peer) or (peer_own[0] if peer_own else None)
    if len(order) < 2 or peer_label is None:
        # [Live 2026-12-13, Greg's EC01 row 55 green] the pair-canonical
        # order reads IDENTICALLY on both peers and is REQUIRED even when a
        # box carries a single WAN interface — shortening it to the box's own
        # label count was wrong (it was the empty ipAddressMask/nextHop keys,
        # not the order, that made the HA apply index throw).
        raise ValueError(
            "edge_ha needs two DISTINCT WAN labels across the pair "
            f"(ec01={ctx.wan_labels('ec01')!r}, "
            f"ec02={ctx.wan_labels('ec02')!r}) — the orchestrator "
            "refuses a haInterfaceOrder without the peer's own label"
        )

    return {
        "ha_peer_hostname": ctx.hostnames[peer],
        "ha_ip_pool": str(pool),
        "ha_subnet_mask": links[0].network.prefixlen,
        "ha_vlan_start": min(link.vlan for link in links),
        "ha_interface": HA_INTERFACE,
        "ha_interface_order": ",".join(order),
        "ha_peer_interface_info": [
            {
                "interface_label": peer_label,
                "outbound": WAN_MAX_BW["outbound"],
                "inbound": WAN_MAX_BW["inbound"],
                "segment": LAN_SEGMENT,
            }
        ],
    }


def _local_route_entries(ctx: BuildContext) -> list[dict[str, Any]]:
    """DEPRECATED -> always EMPTY: the segmentLocalRoutes section is no
    longer rendered at all (2026-12-10).

    [Live calibration 2026-12-10, ORO1 rows 11/12 + calibration rows
    13-16] this orch's preconfig APPLY path cannot express a local
    route for a DIRECTLY-CONNECTED subnet — every form fails the
    routes section: ``interfaceName`` with an empty nextHop ->
    "Next Hop cannot be empty when interface is specified"; the
    interface dropped -> the orch re-attaches the connected interface
    and rejects; ``nextHop: 0.0.0.0`` + interface -> the inverse
    rejection; ``advertiseLocalLanSubnets: true`` -> the blanket
    constructs the same broken entry.  Only REMOVING the section
    applies green — and the working Spring reference site carries ZERO
    configured local routes (GET ?url=subnets3/configured -> {}), so
    the connected lab LAN needs no summary route.
    """
    return []


LICENSE_BANDWIDTH_LEVELS: tuple[tuple[int, int | str], ...] = (
    # Orchestrator's documented kbps values; 1 Tbps is spelled "unlimited".
    (50_000, 50_000), (200_000, 200_000), (500_000, 500_000),
    (1_000_000, 1_000_000), (2_000_000, 2_000_000),
    (1_000_000_000, "unlimited"),
)


def _license_bandwidth_level(value: Any) -> int | str:
    """Return the closest numeric Orchestrator bandwidthLevel enum."""
    if isinstance(value, str) and value.strip().lower() in {"mini", "base", "plus"}:
        return value.strip().lower()
    try:
        bandwidth = int(value)
    except (TypeError, ValueError):
        bandwidth = 1_000_000_000
    return min(LICENSE_BANDWIDTH_LEVELS,
               key=lambda level: abs(level[0] - bandwidth))[1]


def _lan_dhcp(ctx: BuildContext, appliance: Appliance) -> dict[str, Any] | None:
    """``deploymentInfo.dhcpInfo`` for the lab LAN, from ``manifest.lan_dhcp``.

    [Live 2026-12-13, EC01 row 56 + EC02 row 57 applied GREEN] the LAN-side
    DHCP server IS expressible in the preconfiguration — it is a sibling of
    ``haConfig`` under ``deploymentInfo`` (the orch's own
    ``GET /gms/appliance/preconfiguration/default`` documents it, with the
    Edge HA failover block under ``dhcpHA``).  An earlier note in this
    module claimed the validator rejected ``dhcpInfo``; that 400 was a
    PLACEMENT error (the block was nested under an interface entry).

    Manifest shape (all optional except ``enabled``)::

        "lan_dhcp": {
          "enabled": true,
          "interface": "lan0.228",         # default lan0.<lan_vlan>
          "network": "192.168.228.0/24",   # default the site LAN
          "start": "192.168.228.100",      # default network+100
          "end": "192.168.228.200",        # default network+200
          "dns": ["1.1.1.1", "8.8.8.8"],
          "default_lease": 3600,
          "maximum_lease": 7200,
          "ha_failover": true              # Edge HA only, see below
        }

    DHCP placement on an HA pair (Greg/Morpheus 2026-12-16):

    * Any HA pair (Edge HA or traditional HA) — both peers serve the
      SAME pool as a mirrored ``dhcpHA`` failover pair (EC01 primary,
      EC02 secondary, reciprocal peer addresses, one shared
      foRelationshipName) when an eligible shared LAN VIP exists.
      [Greg 2026-12-16: "a traditional HA build should still share DHCP
      ranges, the important part is DHCP failover is still configured."]
    * ``ha_failover: false`` opts out: EC01 is then the only DHCP
      server and EC02 renders no ``dhcpInfo`` (two uncoordinated
      servers on one pool would hand out duplicate leases).
    * A failover pair also requires a shared LAN VIP — without one the
      two servers would advertise different default routers.
    """
    # [Greg 2026-12-13] the LAN hands out addresses as part of the site
    # standard: an absent ``lan_dhcp`` block means ENABLED with defaults,
    # not disabled.  Requiring an explicit opt-in meant every site built
    # from the Site Builder (TST1, ORO1 — neither carries the key) shipped
    # with no LAN DHCP at all, which is what the operator then had to fix
    # by hand.  Only an explicit ``enabled: false`` turns it off.
    cfg = ctx.manifest.get("lan_dhcp") or {}
    if cfg.get("enabled", True) is False:
        return None
    net = ctx.lan_net
    own_ip = ctx.ec01_ip if appliance == "ec01" else (ctx.ec02_ip or "")
    peer_ip = ctx.ec02_ip if appliance == "ec01" else ctx.ec01_ip
    # [Greg 2026-12-13] with VRRP present the LAN side has a SHARED virtual
    # IP — clients must be handed the VIP, not one member's own address,
    # otherwise a failover takes the default gateway with it.
    iface_name = str(cfg.get("interface") or f"lan0.{ctx.lan_vlan}")
    dhcp_vlan = ctx.lan_vlan
    if iface_name.startswith("lan0.") and iface_name[5:].isdigit():
        dhcp_vlan = int(iface_name[5:])
    lan_instances = [
        inst for inst in ((ctx.manifest.get("vrrp") or {}).get("instances") or [])
        if isinstance(inst, dict)
        and str(inst.get("side") or "lan").lower() == "lan"
        and inst.get("vip")
    ]
    # Only a VIP that belongs to THIS DHCP VLAN may be advertised: an
    # instance naming another VLAN/interface is ignored (an instance with
    # neither key is a bare "LAN VIP" and matches).  Falling back to a
    # foreign VIP would hand out a gateway on a different segment.
    # An instance naming an interface must be ON that interface; else one
    # naming a VLAN must be on the DHCP VLAN; a bare "LAN VIP" matches.
    def _matches(inst: dict[str, Any]) -> bool:
        interface = inst.get("interface")
        if interface:
            return str(interface) == iface_name
        vlan = inst.get("vlan")
        if vlan not in (None, ""):
            return str(vlan) == str(dhcp_vlan)
        return True

    chosen = next((inst for inst in lan_instances if _matches(inst)), None)
    lan_vip_ip = str(chosen["vip"]) if chosen else ""
    gateway = lan_vip_ip or own_ip
    # DHCP failover requires a shared LAN VIP so both peers advertise the
    # same router.  Both HA types default ON (Greg 2026-12-16: traditional
    # HA shares the pool with failover configured); `ha_failover: false`
    # opts out and leaves EC01 as the only server.
    failover_opt = cfg.get("ha_failover")
    failover_wanted = ((ctx.is_edge_ha or ctx.is_traditional_ha)
                       and failover_opt is not False)
    # The VIP must be a THIRD address: a VIP equal to a peer's own LAN IP
    # (validation allows it) would give one peer no role and the other a
    # secondary with no primary.
    peer_ips = {ctx.ec01_ip, ctx.ec02_ip or ""}
    role: str | None = None
    if failover_wanted and lan_vip_ip and lan_vip_ip not in peer_ips:
        role = "primary" if appliance == "ec01" else "secondary"
    if appliance == "ec02" and role is None:
        # No failover pair: EC01 is the only DHCP server (a second
        # uncoordinated server on the same pool duplicates leases).
        return None
    return {
        "interface": str(cfg.get("interface") or f"lan0.{ctx.lan_vlan}"),
        "network": str(cfg.get("network") or net),
        "start": str(cfg.get("start") or (net.network_address + 100)),
        "end": str(cfg.get("end") or (net.network_address + 200)),
        "gateway": gateway,
        "own_ip": own_ip,
        "dns": lan_dhcp_dns(ctx.manifest),
        "default_lease": int(cfg.get("default_lease") or 3600),
        "maximum_lease": int(cfg.get("maximum_lease") or 7200),
        "role": role,
        "peer_ip": peer_ip or "",
        "relationship": str(cfg.get("relationship")
                            or f"dhcp-failover-lan0-{ctx.lan_vlan}"),
    }


def _vrrp_entries(ctx: BuildContext, appliance: Appliance) -> list[dict[str, Any]]:
    """``vrrp.vrrpEntries`` from the manifest's ``vrrp`` block.

    [Greg 2026-12-13: "the edge connects are missing vrrp config"] the
    preconfig accepts a top-level ``vrrp`` section (the orch's own
    preconfiguration/default documents ``vrrpEntries``); dropping it left the
    pair with no shared LAN gateway.  Manifest::

        "vrrp": {"instances": [{"side": "lan"|"wan", "vlan": 228,
                                "vip": "192.168.228.1", "group": 228}],
                 "ec01_priority": 200, "ec02_priority": 128}
    """
    cfg = ctx.manifest.get("vrrp") or {}
    instances = cfg.get("instances") or []
    priority = int(cfg.get("ec01_priority" if appliance == "ec01" else "ec02_priority")
                   or (200 if appliance == "ec01" else 128))
    entries: list[dict[str, Any]] = []
    for inst in instances:
        if not isinstance(inst, dict):
            continue
        side = str(inst.get("side") or "lan").lower()
        vlan = inst.get("vlan")
        name = f"{side}0.{vlan}" if vlan else f"{side}0"
        entries.append({
            "group_id": int(inst.get("group") or vlan or 1),
            "interface_name": str(inst.get("interface") or name),
            "virtual_ip": str(inst.get("vip") or ""),
            "priority": priority,
            "advertisement_timer": int(inst.get("advertisement_timer") or 1),
            "preemption": bool(inst.get("preemption", True)),
            "description": str(inst.get("description")
                               or f"vrrp ipv4 {ctx.code} {side}{vlan or ''}"),
        })
    return entries


def render_context(ctx: BuildContext, appliance: Appliance) -> dict[str, Any]:
    """Template variables for one appliance (pure, manifest-derived)."""
    site = ctx.manifest.get("site") or {}
    tier = ctx.manifest.get("base_license_tier") or {}
    interfaces = interface_plan(ctx, appliance)
    shaped = [entry for entry in interfaces
              if entry["inbound_bandwidth"] and entry.get("in_totals", True)]
    return {
        "hostname": ctx.hostnames[appliance],
        "group": ctx.title,              # group-create.json body name
        # [Greg 2026-12-09: "the site name is the long name it should
        # be ORO1"] — applianceInfo.site is the orch appliance-tree
        # "site" field; the whole fleet keys it by CODE (YOD1, SPR1,
        # SUN1, TOW1), and the orch_deploy tag join uppercases it.
        # The long name stays on the Mist site + hostnames.
        "site": ctx.code,
        "network_role": "non-hub",       # upstream default (lab ECs are spokes)
        "region": str(ctx.manifest.get("region") or "Default"),
        # [Greg 2026-12-08: "the address in the YAML file is not
        # formatted correctly" + "as much as possible should be in that
        # yaml"] — the working sites SPLIT the location (Yoder 15.NE
        # lives as address "34250 CO-94" / city "Yoder" / state
        # "Colorado" / zipCode "80864"), never one line in address with
        # empty city/state/zip.  Every key stays optional: a manifest
        # without them renders exactly as before.
        "address": str(site.get("address") or ""),
        "address2": str(site.get("address2") or ""),
        "city": str(site.get("city") or ""),
        "state": str(site.get("state") or ""),
        "zip_code": str(site.get("zip") or site.get("zip_code") or ""),
        "contact_name": str((site.get("contact") or {}).get("name") or ""),
        "contact_email": str((site.get("contact") or {}).get("email") or ""),
        "contact_phone": str((site.get("contact") or {}).get("phone")
                         or (site.get("contact") or {}).get("phone_number")
                         or ""),
        "country": str(site.get("country_code") or ""),
        "latitude": site.get("lat") if site.get("lat") is not None else "",
        "longitude": site.get("lng") if site.get("lng") is not None else "",
        "template_groups": [
            str(name) for name in (ctx.manifest.get("template_groups") or [])
        ],
        # [Aruba VSG "Deploy with Pre-Configuration", 2026-12-08]
        # applianceInfo.softwareVersion pins the ECOS the preconfig
        # targets — rides the SAME manifest key (``ecos_version``) the
        # retired default-lane appliance_upgrade stage used, so the pin
        # is the single source of truth: approval auto-applies the
        # staged YAML and the Orchestrator upgrades the box to it.
        "software_version": str(
            ctx.manifest.get("ecos_version") or "").strip(),
        # [VSG, verbatim] "If the overlays are missing from the
        # template, the gateway does NOT build tunnels to its peers.
        # The gateway does not default to either of these settings."
        # Optional manifest key; the VSG's standard four are the lab
        # default.  Empty -> the section is omitted (post-approval
        # orch_extras association still covers it).
        "business_intent_overlays": business_intent_overlays(ctx),
        "deployment_mode": DEPLOYMENT_MODE,
        # LAN-side DHCP server (preconfig dhcpInfo; Edge HA -> dhcpHA)
        "lan_dhcp": _lan_dhcp(ctx, appliance),
        # shared-VIP VRRP (manifest.vrrp) and AppExpress group association
        "vrrp_entries": _vrrp_entries(ctx, appliance),
        # [Review 2026-12-13, P0-2] ONE source, explicit precedence: the
        # manifest's list (manifest.py defaults it to the canonical four
        # when absent) and never a second template variable.  The
        # resolver itself is :func:`app_express_groups` — the same
        # function verify's ``orch-appexpress`` check derives from.
        "app_express_groups": app_express_groups(ctx),
        # [VSG 085 pre-configuration + orch field reference, live
        # 2026-12-11] the three sections Greg's UI review found missing:
        #   ipsecUdpPort      — UNIQUE per Edge HA peer (VSG: "The UDP
        #                       Port must be unique for each Edge HA
        #                       Peer"; both ORO1 boxes defaulted to
        #                       12000 -> the UI's duplicate-port row)
        #   shapeInboundTraffic — VSG WAN examples carry it, but this
        #                       orch's validator 400s "Unrecognized
        #                       field" (live probe 2026-12-11) — NOT
        #                       rendered, see SHAPE_INBOUND_TRAFFIC_REJECTED
        #   idsIpsConfig      — the orch's own enum, carrying the
        #                       manifest's ids_mode
        "ipsec_udp_port": IPSEC_UDP_PORTS[appliance],
        # the ONE bucket->enum conversion (:func:`ids_ips_mode`), the
        # same function verify's ``orch-idsips`` check derives from
        "ids_ips_mode": ids_ips_mode(ctx),
        "ids_ips_profile": IDS_PROFILE,
        # [Greg 2026-12-11 — "the preconfig doesn't need a VRRP
        # ipsla"] NO vrrp: / ipSlaRule: sections in the YAML: the
        # preconfig carries the cluster/HA shape (haConfig) and nothing
        # else.  (The doc's dhcpInfo stanza was already LIVE-REJECTED
        # by this orch's validator — 400 "Unrecognized field:
        # dhcpInfo", run 3395986f — so the LAN DHCP server + failover
        # stay in the proven deployment POST.)
        # [Greg 2026-12-09 — "as much as possible needs to be added to
        # the preconfig"] the redundant-site sections the live orch
        # accepts: Edge HA (edge_ha renders only).  The summary route
        # is GONE (see _local_route_entries — the section is not
        # renderable on this orch; the key stays for template
        # compatibility, always empty).
        # Render-only additions — no new execute HTTP calls, so the
        # replay order in the scripted suites stays byte-stable.
        "ha_config": _ha_config(ctx, appliance),
        "local_route_entries": _local_route_entries(ctx),
        # [2026-12-09 edge_ha reshape] with the HA cross-connects owned
        # by haConfig (no manual wan1 entries), the appliance totals
        # count only the REAL WANs — the shaped wan0 entry (edge_ha
        # 500000/100000; traditional_ha one per WAN label).
        "total_inbound": sum(entry["inbound_bandwidth"] for entry in shaped),
        "total_outbound": sum(entry["outbound_bandwidth"] for entry in shaped),
        "interfaces": interfaces,
        "lan_segment": LAN_SEGMENT,
        "use_default_account": USE_DEFAULT_ACCOUNT,
        "bandwidth_level": _license_bandwidth_level(tier.get("bandwidth")),
        "license_tier_display": str(tier.get("display") or ""),
        "advanced_security_license": bool(
            ctx.manifest.get("advanced_security_license")
        ),
        "boost": BOOST,
    }


def render_preconfig(ctx: BuildContext, appliance: Appliance) -> str:
    """Render ``preconfig-<appliance>.yaml`` text (docs-side Jinja render)."""
    try:
        template = _environment().get_template(TEMPLATE_NAME)
        return template.render(**render_context(ctx, appliance))
    except TemplateError as exc:
        raise PreconfigRenderError(
            f"preconfig template render failed for {appliance}: {exc}"
        ) from exc


def build_form_data(ctx: BuildContext, appliance: Appliance,
                    yaml_text: str, *, tag: str = "") -> dict[str, Any]:
    """The FORM body both pyedgeconnect preconfig calls POST.

    ``name`` is the hostname (the pyedgeconnect examples name preconfigs
    after the hostname column); ``configData`` is base64 of the YAML text
    (asserted to round-trip by the tests).

    ``tag`` is the appliance's Cloud Portal tag, populated from the
    execute-only manifest mapping ``appliance_tags`` in execute mode
    (chunk 5) and empty in the dry-run artifacts, which stay
    byte-identical to the pre-execute era.  ``serialNum`` is ALWAYS
    empty: a virtual EC-V's serial is portal-assigned at registration
    and can never be staged ahead of time (Greg's correction,
    2026-12-07) — never parameterize it.
    """
    return {
        "name": ctx.hostnames[appliance],
        "serialNum": "",
        "tag": tag,
        "comment": (
            f"{ctx.code} {appliance} preconfig "
            f"(sdwan-site-builder lane={ctx.lane})"
        ),
        "autoApply": AUTO_APPLY,
        "configData": base64.b64encode(yaml_text.encode("utf-8")).decode("ascii"),
    }


def build_api_artifact(ctx: BuildContext, appliance: Appliance, *,
                       path: str, form: dict[str, Any],
                       note: str) -> dict[str, Any]:
    tier = ctx.manifest.get("base_license_tier") or {}
    return {
        "method": "POST",
        "path": path,
        # [live 2026-12-08, run aeff4fd5] the live orch's request contract
        # is application/json (MCP-catalogued); pyedgeconnect 0.16.0a1's
        # form-urlencoded shape draws HTTP 415.
        "content_type": "application/json",
        "data": form,
        "yaml_artifact": f"preconfig-{appliance}.yaml",
        "base_license_tier": {
            "display": str(tier.get("display") or ""),
            "bandwidthLevel": _license_bandwidth_level(tier.get("bandwidth")),
        },
        "note": note,
    }


def build_validate_artifact(ctx: BuildContext, appliance: Appliance,
                            yaml_text: str) -> dict[str, Any]:
    """``POST /gms/appliance/preconfiguration/validate`` request body."""
    return build_api_artifact(
        ctx, appliance,
        path="/gms/appliance/preconfiguration/validate",
        form=build_form_data(ctx, appliance, yaml_text),
        note=("pyedgeconnect validate_preconfig(): HTTP 200 OK required "
              "before create — an error names the invalid content "
              "(e.g. a Template Group that does not exist on Orchestrator)"),
    )


def build_create_artifact(ctx: BuildContext, appliance: Appliance,
                          yaml_text: str) -> dict[str, Any]:
    """``POST /gms/appliance/preconfiguration`` request body."""
    return build_api_artifact(
        ctx, appliance,
        path="/gms/appliance/preconfiguration",
        form=build_form_data(ctx, appliance, yaml_text),
        note=("pyedgeconnect create_preconfig(): saves the staged YAML; "
              f"autoApply={str(AUTO_APPLY).lower()} — the orch applies the "  # noqa: E501
              f"tag-matched row at discovery; "
              "configData is base64 of the yaml_artifact "
              "(decode round-trip asserted by the tests)"),
    )


def _license_tier_warning(ctx: BuildContext) -> str:
    tier_display = str(
        (ctx.manifest.get("base_license_tier") or {}).get("display") or ""
    )
    if not tier_display:
        return ""
    return (
        f"; WARNING: base_license_tier.display={tier_display!r} is "
        "portal/account-assigned and cannot be expressed in preconfig YAML"
    )


def run(ctx: BuildContext, io: StageIO) -> StageResult:
    """Write per-appliance YAML + validate/create form-data artifacts."""
    require_site_location(ctx)
    artifacts: list[str] = []
    rendered: dict[Appliance, str] = {}
    try:
        for appliance in ctx.appliances:
            yaml_text = render_preconfig(ctx, appliance)
            rendered[appliance] = yaml_text
            artifacts.append(io.write_text(f"preconfig-{appliance}.yaml", yaml_text))
            artifacts.append(io.write_json(
                f"preconfig-validate-{appliance}.json",
                build_validate_artifact(ctx, appliance, yaml_text),
            ))
            artifacts.append(io.write_json(
                f"preconfig-create-{appliance}.json",
                build_create_artifact(ctx, appliance, yaml_text),
            ))
    except PreconfigRenderError as exc:
        return StageResult(STAGE, False, artifacts, str(exc))

    if io.dry_run:
        return StageResult(
            STAGE, True, artifacts,
            f"{ctx.lane}: {len(ctx.appliances)} preconfig YAML(s) + "
            f"validate/create form-data (autoApply={str(AUTO_APPLY).lower()})"
            f"{_license_tier_warning(ctx)}",
        )

    # ---- execute (issue #33 chunk 5) ------------------------------------
    from ..http import HttpCallError  # lazy: dry-run never loads it

    try:
        detail = _execute(ctx, io, rendered)
    except (HttpCallError, ValueError) as exc:
        # io.call already recorded a failed attempt in the ledger (typed
        # errors) or nothing was dispatched at all (pre-call gate); the
        # error text rides the summary, artifacts stay on disk.
        return StageResult(STAGE, False, artifacts,
                           f"{type(exc).__name__}: {exc}")
    artifacts.append(io.write_json("preconfig-execute.json", detail))
    return StageResult(
        STAGE, True, artifacts,
        f"{_execute_summary(detail)}{_license_tier_warning(ctx)}",
    )


# ------------------------------------------------------- execute helpers
def _expected_tags(ctx: BuildContext) -> dict[str, str]:
    """Per-appliance expected TAG — the SHARED implementation.

    Moved to :attr:`pipeline.ctx.BuildContext.expected_tags` (2026-12-07,
    issue #33 ecv_register) so orch_group, preconfig_ztp and ecv_register
    share ONE derivation (manifest ``appliance_tags`` override >
    ``<CODE>-EC0n`` default).  This wrapper keeps the stage's historical
    call shape; the derivation lives in exactly one place.
    """
    return ctx.expected_tags


def _row_name(row: Any) -> str:
    """A preconfiguration list row's name, normalized for matching.

    The probe saw only an empty list (§2b), so the row shape is [U] —
    accept the name under the known spellings, case-insensitive when
    compared (mirrors chunk 3's tag matching).
    """
    if isinstance(row, str):
        return row.strip()
    if isinstance(row, dict):
        for key in ("name", "preconfigName", "preconfig_name"):
            value = row.get(key)
            if value:
                return str(value).strip()
    return ""


def _err_clear(err: Any) -> bool:
    """Validate ``err`` is null/empty — same reading as orch_deploy."""
    if err is None:
        return True
    if isinstance(err, (list, dict)):
        return not err
    return isinstance(err, str) and not err.strip()


def _staged_yaml(row: Any) -> str | None:
    """A staged row's decoded YAML text, or None when undecodable.

    The replace gate NEVER acts on a row whose content it cannot read
    (no blind deletes — Greg's 2026-12-08 "don't delete the preconfigs"
    stands: replacement happens only on a decoded, proven mismatch).
    """
    import base64
    import binascii
    if not isinstance(row, dict):
        return None
    data = row.get("configData")
    if not isinstance(data, str) or not data.strip():
        return None
    try:
        return base64.b64decode(data, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


#: [live read-only capture 2026-12-16, WAS1 rows 120/121, Orch 9.7.2.2]
#: a green apply row reads taskstatus 2 / completionstatus true with a
#: non-empty result list of well-formed sections (name, taskStatus 2,
#: completionStatus true).  The Orchestrator exposes NO expected-section
#: list for an apply, so this gate deliberately does NOT guess a fixed
#: list of section names: it only demands a structurally complete green
#: response, and anything that only the response can claim — that every
#: expected device setting actually landed — is reported as UNVERIFIED
#: and must be proven by the readback of expected settings in the
#: ``verify`` stage (preconfig-sections + DHCP expectation readback,
#: which compare the stored preconfig against the renderer).


def _apply_sections_healthy(row: dict[str, Any]) -> tuple[bool, str]:
    """Judge the recorded apply sections structurally and explain any
    failure.  A structurally green response is NOT proof that every
    expected device setting landed: it is returned as unverified and the
    readback of expected settings (verify stage) is required to prove it."""
    sections = row.get("result")
    if not isinstance(sections, list) or not sections:
        return False, (
            "apply has NO result sections (missing, empty or malformed) — "
            "the staged config was not proven applied")
    failed = [
        str(section.get("name") or f"entry {index}") + ": "
        + str(section.get("result") or "")
        for index, section in enumerate(sections, 1)
        if isinstance(section, dict)
        and section.get("completionStatus") is False
    ]
    if failed:
        return False, "failed section(s) — " + "; ".join(
            item[:120] for item in failed)
    for index, section in enumerate(sections, 1):
        if not isinstance(section, dict):
            return False, f"malformed result section entry {index}: not a dict"
        name = section.get("name")
        if not isinstance(name, str) or not name.strip():
            return False, f"malformed result section entry {index}: missing name"
        if (section.get("taskStatus") != 2
                or section.get("completionStatus") is not True):
            return False, (
                f"incomplete section {name[:120]}: "
                f"taskStatus={section.get('taskStatus')!r}, "
                f"completionStatus={section.get('completionStatus')!r}")
    return True, (
        "orch-reported green — UNVERIFIED: the orchestrator response "
        "cannot prove completion; expected-settings readback required "
        "(verify preconfig-sections + DHCP readback)")


def _row_apply_unhealthy(row: Any) -> bool:
    """[Live 2026-12-10, ORO1 rows 11/12] True when the row's recorded
    APPLY failed: the orch marks a completed-but-failed apply with
    ``completionstatus: False`` while ``taskstatus`` stays 2 — every
    section dict in ``result`` carries its own ``completionStatus``.
    An INTERRUPTED apply is never healthy either: ``taskstatus`` 1
    (in progress / abandoned) with or without partial sections, or
    ``taskstatus`` 2 carrying no section results at all (the
    appliance-orchestrator connection-failure shape), both read True.
    A row with NO recorded result and ``taskstatus`` 0/absent has never
    been applied (fresh staging waiting for discovery) — healthy by
    definition only when it also has no apply timestamps.
    """
    if not isinstance(row, dict):
        return False
    task = row.get("taskstatus")
    sections = row.get("result")
    if sections is None or sections == []:
        # A timestamp distinguishes fresh staging from an apply that
        # started (or finished) but recorded no section evidence.
        started = row.get("starttime") not in (None, 0, "0", "")
        ended = row.get("endtime") not in (None, 0, "0", "")
        if started or ended:
            return True
        # never applied (taskstatus 0/absent) vs in-progress or a
        # completed apply that recorded NOTHING
        return task not in (None, 0, "0")
    if task != 2:
        # populated result without taskstatus 2 proves nothing: a row
        # mid-apply or with unknown status is never healthy
        return True
    if row.get("completionstatus") is not True:
        return True
    return not _apply_sections_healthy(row)[0]


def _row_apply_in_flight(row: Any) -> bool:
    """True when the recorded apply STARTED (taskstatus 1, or apply
    timestamps present) or its state is UNKNOWN (no taskstatus): the lane
    must never send a second APPLY for such a row — discovery's own rule
    is to poll a started row, not re-apply it."""
    if not isinstance(row, dict):
        return False
    task = row.get("taskstatus")
    if task in (1, "1"):
        return True
    if task in (None, "", 0, "0"):
        # a clean fresh row (no taskstatus/0, no results, no timestamps)
        # is never-applied; ANY recorded evidence with a non-terminal or
        # missing status means the state is unknown -> never re-apply
        started = row.get("starttime") not in (None, 0, "0", "")
        ended = row.get("endtime") not in (None, 0, "0", "")
        return bool(row.get("result") or started or ended)
    return False


def _row_apply_reapplicable(row: Any) -> bool:
    """Re-apply ONLY a definitively finished, unhealthy apply
    (taskstatus 2).  In-progress or unknown-state rows are polled."""
    if not isinstance(row, dict):
        return False
    return row.get("taskstatus") == 2 and _row_apply_unhealthy(row)


def _approved_ne_by_hostname(io: StageIO) -> dict[str, str]:
    """Approved-row nePk lookup by lowercase hostname ([live proven
    shape] GET /appliance/approved rows carry applianceInfo.hostname).
    No match -> the appliance is not discovered yet."""
    approved = io.call(STAGE, "orch", "GET", "/appliance/approved")
    rows = approved if isinstance(approved, list) else []
    by_host: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        info = row.get("applianceInfo")
        hostname = (info or {}).get("hostname") if isinstance(
            info, dict) else None
        ne_pk = row.get("nePk")
        if hostname and ne_pk:
            by_host[str(hostname).lower()] = str(ne_pk)
    return by_host


def _settle_apply(io: StageIO, preconfig_id: Any
                  ) -> tuple[bool, str]:
    """Poll the preconfig row until its APPLY lands, then judge health.

    [Live 2026-12-10] the apply dispatch returns an actionGroupId and
    the row's result sections appear on the orch's action cadence
    (~30-60s live); the row reads ``taskstatus 2`` with either a green
    or a failed section set.  Bounded settle (the ecv_register
    rhythm): poll until taskstatus 2, then require completionstatus
    and every section completionStatus true.
    """
    deadline = time.monotonic() + PRECONFIG_APPLY_BUDGET_S
    row: Any = None
    while True:
        rows = io.call(STAGE, "orch", "GET",
                       "/gms/appliance/preconfiguration")
        row_list = rows if isinstance(rows, list) else []
        row = next((r for r in row_list
                    if isinstance(r, dict) and r.get("id") == preconfig_id),
                   None)
        if row is not None and row.get("taskstatus") == 2:
            break
        if time.monotonic() >= deadline:
            return False, (
                f"row {preconfig_id} apply did not reach taskstatus 2 "
                f"within {int(PRECONFIG_APPLY_BUDGET_S)}s — the action is "
                f"still pending; re-run to re-check")
        time.sleep(PRECONFIG_APPLY_INTERVAL_S)
    if row.get("taskstatus") != 2:
        return False, (
            f"row {preconfig_id} apply left taskstatus "
            f"{row.get('taskstatus')!r} — not completed")
    healthy, note = _apply_sections_healthy(row)
    if not healthy and note.startswith("failed section(s)"):
        return False, note
    if row.get("completionstatus") is False:
        return False, (
            "apply reached taskstatus 2 with completionstatus False — the "
            "orch marked the apply failed")
    if row.get("completionstatus") is not True:
        return False, "apply did not report completionstatus True"
    return healthy, note


def _preconfig_id(response: Any) -> str | int | None:
    """The created preconfig's id, if the reply carries one ([U])."""
    if isinstance(response, dict):
        for key in ("id", "preconfigId", "preconfig_id"):
            value = response.get(key)
            if value:
                return value
    return None


def _ensure_group(ctx: BuildContext, io: StageIO) -> bool:
    """Ensure the YAML's ``group:`` exists on the Orchestrator tree.

    [ZTP lane redesign, Greg 2026-12-09 — "preconfig as soon as they are
    discovered"] this stage now runs BEFORE ``orch_group`` approves, so
    the group its YAML names may not exist yet.  [Live calibration
    2026-12-09, validate-only probe against the lab orch] the preconfig
    VALIDATOR rejects a YAML whose group has no tree node — HTTP 400
    ``"Appliance group does not exist: <name>"`` — so the group must be
    created BEFORE the first validate POST, not at approval time.

    Decision (minimal split, documented per the redesign card): the
    ensure lives HERE rather than in a split-out group-create stage,
    because a new stage would change the wizard lane's golden
    composition (its approval needs the group too), while this gate
    touches only the lane that already runs this stage.  The recipe is
    orch_group's own — same parent (``6.Network``), same
    create-if-absent + tree-readback shape — so ``orch_group`` running
    afterwards finds the node, marks it ``existing`` and only approves.
    The create reply body is null live, but this gate never needs the
    id: existence is re-read from the tree.

    Fast path: the group already exists -> ONE read, zero writes (an
    idempotent re-run lands here, and so does any re-stage after a
    manual group create).  Returns ``True`` when the group already
    existed, ``False`` when this call created it.
    """
    tree = io.call(STAGE, "orch", "GET", "/gms/group")
    if _find_group(tree, ctx.title, GROUP_PARENT_ID) is not None:
        return True
    io.call(
        STAGE, "orch", "POST", "/gms/group/new",
        json={"name": ctx.title, "parentId": GROUP_PARENT_NE_PK},
        id_field="id",
    )
    tree = io.call(STAGE, "orch", "GET", "/gms/group")
    if _find_group(tree, ctx.title, GROUP_PARENT_ID) is None:
        raise ValueError(
            f"group ensure failed — '{ctx.title}' is still absent from "
            f"the tree readback after POST /gms/group/new (parent "
            f"{GROUP_PARENT_NE_PK}); refusing to stage preconfig YAML "
            f"against a group the Orchestrator will reject"
        )
    return False


def _execute(ctx: BuildContext, io: StageIO,
             rendered: dict[Appliance, str]) -> dict[str, Any]:
    """Live calls for this stage (issue #33 chunk 5); every request goes
    through :meth:`StageIO.call` — the stage never reads env and never
    constructs a URL itself.

    Raises :class:`~pipeline.http.HttpCallError` (typed, already recorded
    in the ledger) or :class:`ValueError` (legible input/gate failure).
    After the list-gate GET, validate every create or replacement before
    changing any staged rows.
    """
    from ..http import scrub  # lazy: dry-run never loads pipeline.http

    # ---- pre-call gate: tags BEFORE any dispatch (never stage blind) --
    tags = _expected_tags(ctx)
    missing = [app for app, tag in tags.items() if not tag]
    if missing:
        raise ValueError(
            f"execute needs manifest 'appliance_tags' for "
            f"{', '.join(missing)} — virtual EC-Vs are staged by TAG "
            f"(a serial is portal-assigned at registration and can never "
            f"be staged ahead of time); see the stage 2 amendment and "
            f"stage 4 in docs/execute-plan.md"
        )

    # ---- group ensure: the validator rejects an uncreated group -------
    # (2026-12-09 redesign — see _ensure_group; runs before the list-gate
    # so the call order is deterministic: tree read [-> create -> tree
    # re-read] -> preconfig list -> all validations -> staging)
    group_existed = _ensure_group(ctx, io)

    # ---- list-gate: same-name preconfig, then a CONTENT diff --------
    # [Greg 2026-12-08] a same-name row is no longer a blind skip: the
    # staged YAML is decoded and compared to the fresh render — a
    # CHANGED preconfig (the split-address fix, more content) is
    # REPLACED (validate -> DELETE the stale row -> create), recorded
    # as action "replaced" with the reason.  A row that carries no
    # decodable configData stays a skip — no blind deletes.
    rows = io.call(STAGE, "orch", "GET", "/gms/appliance/preconfiguration")
    row_list = rows if isinstance(rows, list) else []
    existing_rows: dict[str, Any] = {}
    for row in row_list:
        name = _row_name(row)
        if name:
            existing_rows.setdefault(name.lower(), row)

    entries: list[dict[str, Any]] = []
    pending: list[tuple[dict[str, Any], Any, dict[str, Any]]] = []
    for appliance in ctx.appliances:
        name = ctx.hostnames[appliance]
        entry: dict[str, Any] = {
            "appliance": appliance,
            "name": name,
            "tag": tags[appliance],
        }
        stale = existing_rows.get(name.lower())
        stale_yaml = _staged_yaml(stale) if stale is not None else None
        # [live 2026-12-10, rows 9/10 after build c0844a20] the row's
        # autoApply FLAG is part of the diff: rows staged by the
        # autoApply=false era carry YAML identical to the fresh render,
        # and a name/content skip would silently leave apply-upon-
        # discovery OFF (approval alone never applies — readbacks:
        # taskstatus 0 / completionstatus False after a green approve).
        # The orch has no update verb, so a flag mismatch REPLACES the
        # row (delete + re-create).  Act only on an EXPLICIT autoApply
        # key — readable metadata; rows whose shape leaves the flag
        # unknown keep the historical skip (no blind deletes).
        flag_mismatch = (
            stale is not None and "autoApply" in stale
            and bool(stale["autoApply"]) is not AUTO_APPLY
        )
        content_differs = (stale_yaml is not None
                           and stale_yaml != rendered[appliance])
        if content_differs or flag_mismatch:
            entry["action"] = "replaced"
            entry["reason"] = (
                "staged preconfig content differs from "
                "the render (delete + re-create)" if content_differs
                else "staged preconfig autoApply flag differs from "
                     "the render's AUTO_APPLY (delete + re-create — "
                     "the orch has no update verb)"
            )
        elif stale is not None:
            entry["action"] = "skipped"
            # Only a row whose staged YAML was READ and matched the render
            # may be re-applied later: an undecodable row is never applied
            # (it might carry stale settings).
            entry["content_verified"] = stale_yaml is not None
            # the row's id rides the entry so the apply-health gate can
            # read the row's recorded apply result ([live 2026-12-10]
            # a skipped row can still carry a FAILED apply the
            # list-gate never looked at)
            for key in ("id", "preconfigId", "preconfig_id"):
                if stale.get(key):
                    entry["preconfig_id"] = stale[key]
                    break
            entry["reason"] = (
                "preconfig with the same name exists, content identical "
                "(list-gate)" if stale_yaml is not None else
                "preconfig with the same name exists (list-gate; row "
                "carries no configData to diff)")
            if (stale_yaml is not None and stale.get("result")
                    and not _row_apply_unhealthy(stale)):
                entry["apply"] = (
                    "skipped — recorded apply orch-reported green "
                    "(UNVERIFIED: the orchestrator response cannot prove "
                    "completion; expected-settings readback required in "
                    "verify)")
        else:
            entry["action"] = "created"
        entries.append(entry)
        if entry["action"] == "skipped":
            continue

        # The portal assigns serialNum at registration. Stage by tag.
        form = build_form_data(ctx, appliance, rendered[appliance],
                               tag=tags[appliance])
        pending.append((entry, stale, form))

    for entry, _, form in pending:
        appliance, name = entry["appliance"], entry["name"]
        # ---- validate: the authoritative gate before the create ------
        # [live 2026-12-08, run aeff4fd5] this endpoint takes a JSON
        # body — the pyedgeconnect 0.16.0a1 form-urlencoded shape draws
        # HTTP 415 (Unsupported Media Type) from the live orch; the
        # MCP-catalogued request contract is application/json.
        response = io.call(
            STAGE, "orch", "POST",
            "/gms/appliance/preconfiguration/validate",
            json=form, id_field="err", timeout=300.0,
        )
        # [live 2026-12-08, run d6de4932] a 200 with an EMPTY body is
        # the orch's SUCCESS shape — the validator names errors only as
        # a 400 with a text message ("YAML invalid, …"), never as an
        # err field riding a 200.
        if response is None:
            err: Any = None
        elif isinstance(response, dict):
            err = response.get("err")
        else:
            raise ValueError(
                f"preconfig validate for {appliance} ({name}) returned an "
                f"unrecognized shape {scrub(response)!r} — refusing to "
                f"create blind"
            )
        if not _err_clear(err):
            raise ValueError(
                f"preconfig validate for {appliance} ({name}) reported err: "
                f"{scrub(err)!r} — the create POST was not sent"
            )

    replacements = {}
    for entry, stale, _ in pending:
        if entry["action"] == "replaced":
            row_id = _preconfig_id(stale)
            if row_id is None:
                raise ValueError(
                    f"staged preconfig row for {entry['appliance']} ({entry['name']}) "
                    "carries no id — refusing a blind DELETE")
            replacements[entry["appliance"]] = row_id

    for entry, _, form in pending:
        if entry["action"] == "replaced":
            io.call(STAGE, "orch", "DELETE", "/gms/appliance/preconfiguration",
                    params={"preconfigId": replacements[entry["appliance"]]})
        # ---- create: stage the YAML against the tag ------------------
        response = io.call(
            STAGE, "orch", "POST", "/gms/appliance/preconfiguration",
            json=form, timeout=300.0,
        )
        entry["preconfig_id"] = _preconfig_id(response)

    # ---- apply + health gate (already-discovered boxes) --------------
    # [Live 2026-12-10, ORO1 rows 11/12] the list-gate proves CONTENT
    # only: rows sat "ok" through three green runs while their APPLY
    # carried a permanently-failing section (the UI's preconfiguration
    # error).  autoApply fires at DISCOVERY alone — an already-
    # discovered box never re-applies a replaced row on its own, and a
    # row whose recorded apply failed stays failed forever.  So: any
    # row we (re)created, or any row whose recorded apply is UNHEALTHY
    # (completionstatus False), is applied to its discovered box
    # explicitly and the row result is VERIFIED — taskstatus 2 with
    # every section completionStatus true.  Rows on undiscovered boxes
    # wait for discovery's autoApply (the fresh-build path).
    apply_detail: list[dict[str, Any]] = []
    skipped_rows = {
        entry["appliance"]: existing_rows[entry["name"].lower()]
        for entry in entries if entry["action"] == "skipped"
    }
    idless_failed = [
        entry for entry in entries
        if entry["action"] == "skipped"
        and entry.get("preconfig_id") is None
        and _row_apply_unhealthy(skipped_rows[entry["appliance"]],
)
    ]
    if idless_failed:
        names = ", ".join(
            f"{entry['appliance']} ({entry['name']})" for entry in idless_failed)
        raise ValueError(
            f"staged preconfig for {names} has no id and its apply is "
            "unhealthy or in progress — refusing any write: no second "
            "APPLY is sent and the row must NOT be deleted while "
            "unidentified or mid-apply; wait for the apply to settle "
            "(discovery polls a started row) and inspect it in the "
            "orchestrator.")
    in_flight = [
        entry for entry in entries
        if entry["action"] == "skipped"
        and _row_apply_in_flight(skipped_rows[entry["appliance"]])
    ]
    in_flight_appliances = {entry["appliance"] for entry in in_flight}
    needs_apply = [
        entry for entry in entries
        if (entry.get("action") in ("created", "replaced")
            and entry.get("preconfig_id") is not None)
        or (entry.get("content_verified") is True
            and entry["appliance"] not in in_flight_appliances
            and _row_apply_reapplicable(skipped_rows[entry["appliance"]]))
    ]
    unreadable_failed = [
        entry for entry in entries
        if entry.get("content_verified") is False
        and entry["appliance"] not in in_flight_appliances
        and _row_apply_unhealthy(skipped_rows[entry["appliance"]])
    ]
    if unreadable_failed:
        names = ", ".join(
            f"{entry['appliance']} ({entry['name']}, row "
            f"{entry.get('preconfig_id')})" for entry in unreadable_failed)
        raise ValueError(
            f"staged preconfig for {names} carries no decodable configData "
            "and its recorded apply FAILED — refusing to continue: the "
            "pending DNS/failover settings cannot be proven staged or "
            "applied.  Remove that row in the orchestrator so it can be "
            "re-staged clean."
        )
    awaiting_apply = [
        entry for entry in entries
        if entry["action"] == "skipped"
        and entry.get("content_verified") is True
        and entry.get("preconfig_id") is not None
        and entry["appliance"] not in in_flight_appliances
        and not skipped_rows[entry["appliance"]].get("result")
        and not _row_apply_unhealthy(skipped_rows[entry["appliance"]])
    ]
    for entry in in_flight:
        recorded = skipped_rows.get(entry["appliance"]) or {}
        entry["apply"] = (
            "pending — prior apply is still running or its state is "
            f"unknown (taskstatus {recorded.get('taskstatus')!r}); no "
            "second APPLY sent — discovery polls a started row; "
            "UNVERIFIED until expected-settings readback (verify stage) "
            "proves the settings")
        entry["verification"] = (
            "unverified — prior apply in progress or state unknown; no "
            "second APPLY sent; expected-settings readback required "
            "(verify stage)")
    if needs_apply or awaiting_apply:
        approved = _approved_ne_by_hostname(io)
        needs_apply.extend(entry for entry in awaiting_apply
                           if str(entry["name"]).lower() in approved)
        for entry in needs_apply:
            appliance = entry["appliance"]
            preconfig_id = entry.get("preconfig_id")
            ne_pk = approved.get(str(entry["name"]).lower())
            if ne_pk is None:
                # a FRESH row waits for discovery's autoApply, but a row
                # whose recorded apply is unhealthy/incomplete cannot:
                # the box is not in the approved list, so the lane can
                # neither re-apply nor prove the config landed
                recorded = skipped_rows.get(appliance)
                if (recorded is not None
                        and _row_apply_unhealthy(recorded)):
                    raise ValueError(
                        f"staged preconfig for {appliance} "
                        f"({entry['name']}) carries an unhealthy or "
                        "incomplete recorded apply and the appliance is "
                        "not in the approved list — cannot re-apply; "
                        "remove the row in the orchestrator so it can be "
                        "re-staged clean")
                entry["apply"] = (
                    "skipped — appliance not discovered yet; autoApply "
                    "at discovery owns it (fresh-build path)")
                continue
            io.call(
                STAGE, "orch", "POST",
                "/gms/appliance/preconfiguration/apply",
                params={"preconfigId": preconfig_id, "nePk": ne_pk},
                timeout=300.0,
            )
            healthy, note = _settle_apply(io, preconfig_id)
            entry["apply"] = note
            apply_detail.append({
                "appliance": appliance, "nePk": ne_pk,
                "preconfig_id": preconfig_id, "healthy": healthy,
                "verification": ("unverified — orchestrator-reported green; "
                                 "expected-settings readback required "
                                 "(verify stage)"),
                "note": note,
            })
            if not healthy:
                raise ValueError(
                    f"preconfig apply for {appliance} (row "
                    f"{preconfig_id}, {ne_pk}) is UNHEALTHY — {note}.  "
                    f"The staged YAML sections must apply clean before "
                    f"the lane can proceed; the UI shows this as a "
                    f"preconfiguration error on the row"
                )

    return {
        "group": {
            "name": ctx.title,
            "parent": GROUP_PARENT_NE_PK,
            "existed": group_existed,
            "note": ("ensured by preconfig_ztp (staged at discovery, "
                     "2026-12-09 redesign); orch_group reconciles the "
                     "id and approves"),
        },
        "list_gate": {
            "preconfigs": len(row_list),
            "route": "/gms/appliance/preconfiguration",
        },
        "appliances": entries,
        "applies": apply_detail,
    }


def _execute_summary(detail: dict[str, Any]) -> str:
    """Human line for ``preconfig-execute.json`` (no secrets — the
    records carry names and tags only, never a serial value)."""
    entries = detail["appliances"]
    created = sum(1 for entry in entries if entry["action"] == "created")
    replaced = sum(1 for entry in entries
                   if entry["action"] == "replaced")
    skipped = len(entries) - created - replaced
    if replaced and not created:
        base = (f"content refresh: {replaced} preconfig(s) REPLACED "
                f"(staged content or autoApply flag differed from the "
                f"render), {skipped} skipped (list-gate)")
    elif replaced:
        base = (f"execute: {created} preconfig(s) staged, {replaced} "
                f"REPLACED (content changed), {skipped} skipped "
                f"(list-gate)")
    elif not created:
        if detail["applies"]:
            base = (f"apply recovery: {len(detail['applies'])} preconfig(s) "
                    f"re-applied, {skipped} skipped (list-gate)")
        else:
            base = (f"idempotent re-run: {skipped} preconfig(s) already "
                    f"staged (list-gate), 0 POSTs")
    else:
        base = (f"execute: {created} preconfig(s) staged by tag, "
                f"{skipped} skipped (list-gate)")
    pending_rows = sum(
        1 for entry in entries
        if "pending" in str(entry.get("apply") or ""))
    unverified = bool(detail["applies"]) or pending_rows or any(
        "UNVERIFIED" in str(entry.get("apply") or "")
        for entry in entries)
    if unverified:
        extra = (f"{pending_rows} row(s) pending — prior apply in "
                 "progress or state unknown; no second APPLY sent; "
                 if pending_rows else "")
        base += ("; " + extra + "UNVERIFIED — the orchestrator cannot "
                 "prove completion; expected-settings readback required "
                 "(verify stage)")
    return base
