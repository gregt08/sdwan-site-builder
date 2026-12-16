"""Pydantic v2 schemas and manifest construction for SD-WAN Site Builder.

The app holds no credentials: it is a spec-capture and manifest-generation
tool only.  Input is loosely typed here (semantic rules live in
``app.validate``) so every client mistake comes back as
``{site_index: {field: [msgs]}}`` instead of a raw FastAPI 422.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

# ------------------------------------------------------------------ constants
COUNTRIES: list[str] = [
    "US", "CA", "MX", "GB", "IE", "FR", "DE", "NL", "BE", "LU", "ES", "PT",
    "IT", "CH", "AT", "SE", "NO", "DK", "FI", "PL", "CZ", "SK", "HU", "RO",
    "BG", "GR", "TR", "IL", "SA", "AE", "IN", "SG", "JP", "KR", "AU", "NZ",
    "HK", "TW", "TH", "VN", "PH", "ID", "MY", "BR", "AR", "CL", "CO", "PE",
    "ZA", "EG", "KE", "NG",
]

TIMEZONES: list[str] = [
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "America/Phoenix",
    "UTC",
]

REGIONS: list[str] = [
    "Default", "NorthAmerica", "EMEA", "APAC", "LatAm", "SouthAmerica",
]

IDS_MODES: list[str] = ["off", "ids", "ips_lookaside", "ips_inline"]

#: display name -> licensed bandwidth in bps (Unlimited keeps the reference
#: manifest's 1000000000 value; "1 Gbps" is the same cap with a distinct
#: display label).
TIER_BANDWIDTH: dict[str, int] = {
    "Unlimited": 1000000000,
    "1 Gbps": 1000000000,
    "200 Mbps": 200000000,
    "50 Mbps": 50000000,
}

TIER_DISPLAYS: list[str] = list(TIER_BANDWIDTH)

DEFAULT_TEMPLATE_GROUPS: list[str] = [
    "Default Template Group", "SEC", "PEER-PRIORITY",
]

#: Default WAN label *names* (issue #10).  Peer order is deliberately
#: swapped: ec01 gets LOCAL_INET then LOCAL_INET2, ec02 mirrors it.
DEFAULT_WAN_ECO1: list[str] = ["LOCAL_INET", "LOCAL_INET2"]
DEFAULT_WAN_ECO2: list[str] = ["LOCAL_INET2", "LOCAL_INET"]

#: Deployment modes (issue #9) — ``edge_ha`` replaces the old boolean.
DEPLOYMENT_TYPES: list[str] = ["edge_ha", "traditional_ha", "standalone"]
VRRP_SIDES: list[str] = ["lan", "wan"]

#: Interface roles (issue #15): a site may define multiple LAN and/or WAN
#: interfaces, each with its own VLAN, address (static or DHCP), label
#: (WAN) and VRRP toggle.
INTERFACE_ROLES: list[str] = ["lan", "wan"]

#: EdgeConnect interface NAMES (issue #30) offered by the row picker.  The
#: lab evidence (``tests/fixtures/spr1/src-deployment-*.json``) shows real
#: appliances named ``lan0``/``wan0``/``wan1`` with VLAN subinterfaces
#: (``lan0.248``, ``wan0.92``, ``wan1.100``), so rows pick a NAME and the
#: role derives from its prefix (``lan*`` -> lan, ``wan*`` -> wan).
INTERFACE_NAMES: list[str] = [
    "lan0", "lan1", "lan2", "lan3",
    "wan0", "wan1", "wan2", "wan3",
]

#: Interface names RESERVED per deployment type (issue #30).  Under
#: ``edge_ha`` the ``wan1`` subinterface is the HA cross-connect the
#: ``rtr3``/``rtr4`` entries configure, so a site may neither default to it
#: (:func:`effective_interface_names` skips it while filling blank rows) nor
#: pick it explicitly (``app.validate`` rejects it under ``interfaces``).
#: ``traditional_ha``/``standalone`` have no HA link and keep ``wan1``.
HA_INTERFACE_NAMES: dict[str, set[str]] = {"edge_ha": {"wan1"}}


# ------------------------------------------------------------------- schemas
class WanLabels(BaseModel):
    """WAN label pair; accepts ``["18","19"]`` or the text form ``"18,19"``."""

    ec01: list[str] = Field(default_factory=lambda: list(DEFAULT_WAN_ECO1))
    ec02: list[str] = Field(default_factory=lambda: list(DEFAULT_WAN_ECO2))

    @model_validator(mode="before")
    @classmethod
    def _coerce(cls, data: Any) -> Any:
        if isinstance(data, str):
            data = {"ec01": data}
        if not isinstance(data, dict):
            return data
        out: dict[str, Any] = {}
        for key in ("ec01", "ec02"):
            if key not in data or data[key] is None:
                continue
            val = data[key]
            if isinstance(val, str):
                out[key] = [p.strip() for p in val.split(",") if p.strip()]
            elif isinstance(val, (list, tuple)):
                out[key] = [str(p).strip() for p in val if str(p).strip()]
            else:
                out[key] = [str(val)]
        return out


class VrrpInstance(BaseModel):
    """One VRRP instance (issue #9): runs on ``lan`` or ``wan`` side.

    ``group`` defaults to the instance VLAN when omitted.  ``vlan`` may be
    blank on input (reported as a field error by ``app.validate``) so a
    half-filled form never becomes a raw 422.
    """

    side: Literal["lan", "wan"] = "lan"
    vlan: int | None = None
    vip: str = ""
    group: int | None = None


class VrrpInput(BaseModel):
    """VRRP block: repeatable instances plus appliance priorities."""

    instances: list[VrrpInstance] = Field(default_factory=list, max_length=16)
    ec01_priority: int | None = None
    ec02_priority: int | None = None


class InterfaceInput(BaseModel):
    """One interface row (issue #15): a LAN or WAN segment of the site.

    Appliance addresses are DERIVED from ``cidr`` at manifest build time
    (LAN ``.1``/``.2``/``.3``, WAN nexthop ``.1`` / ``.30``/``.31``) — users
    never type them.  ``gateway`` only means something on a LAN row, ``label``
    only on a WAN row (name form — same live list as ``wan_labels``) and
    ``vip`` is the explicit WAN-side VRRP address (a LAN row's VIP is its
    gateway).  ``[]`` is rejected by ``app.validate`` (a site needs >= 1
    interface, >= 1 of them a LAN).

    ``name`` (issue #30) is the EdgeConnect interface name picked from
    ``INTERFACE_NAMES`` (``lan0``…``wan3``); the role derives from its
    prefix and ``app.validate`` rejects a prefix that contradicts ``role``.
    Blank keeps the historic positional derivation (``lan0``/``wan0``), so
    pre-#30 payloads build exactly what they built before.
    """

    role: Literal[tuple(INTERFACE_ROLES)] = "lan"
    name: str = ""
    vlan: int | None = None
    cidr: str = ""
    dhcp: bool = False
    gateway: str | None = None
    label: str = ""
    vrrp: bool = False
    vip: str = ""


class LanDhcpInput(BaseModel):
    dns: list[str] = Field(default_factory=list)

    @field_validator("dns", mode="before")
    @classmethod
    def _dns_from_text(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.split(",") if value.strip() else []
        if isinstance(value, list):
            return [entry.strip() if isinstance(entry, str) else entry for entry in value]
        return value


class SiteInput(BaseModel):
    """One client-site spec as posted by the form / API client."""

    name: str = ""
    code: str = ""
    #: Street line(s).  A SITE MUST HAVE A REAL ADDRESS: the orchestrator
    #: geocodes it into the appliance location, and a city-only string
    #: ("Elmer, NJ") geocodes to nothing — TST1 2026-12-13 was approved at
    #: 0,0 because of exactly that.  city/state/zip make the address
    #: unambiguous for both geocoders.
    address: str = ""
    city: str = ""
    state: str = ""
    zip: str = ""
    country_code: str = "US"
    timezone: str = "America/New_York"
    lat: float | None = None
    lng: float | None = None
    notes: str = ""

    lan_cidr: str = ""
    vlan: int | None = None
    gateway_ip: str | None = None
    ec01_ip: str | None = None
    ec02_ip: str | None = None

    #: Issue #15: multi-interface mode.  ``None`` -> legacy single-LAN path
    #: (manifest is byte-identical to before, no ``interfaces`` key); a list
    #: (even ``[]``) switches to interface mode, where the legacy
    #: lan_cidr/vlan/gateway/ec01_ip/ec02_ip fields are ignored and the
    #: manifest's ``lan`` block is derived from the first LAN interface.
    interfaces: list[InterfaceInput] | None = Field(default=None, max_length=16)

    deployment_type: Literal["edge_ha", "traditional_ha", "standalone"] = "edge_ha"
    #: Legacy input only (issue #9): consulted when ``deployment_type`` is
    #: absent — ``true`` -> edge_ha, ``false`` -> standalone.  Never read
    #: during manifest build; ``edge_ha`` there is derived from
    #: ``deployment_type``.
    edge_ha: bool = True
    vrrp: VrrpInput | None = None
    #: Legacy single-group field: accepted for backward compat, ignored in
    #: manifest v2 (use ``vrrp.instances[].group``).
    vrrp_group: int | None = None
    ec01_priority: int | None = None
    ec02_priority: int | None = None

    hpe_sse: bool = True
    mist_onboarding: bool = True
    ids_mode: str = "ips_lookaside"
    advanced_security_license: bool = True

    template_groups: list[str] = Field(
        default_factory=lambda: list(DEFAULT_TEMPLATE_GROUPS)
    )
    region: str = "NorthAmerica"
    base_license_tier: str = "Unlimited"
    wan_labels: WanLabels = Field(default_factory=WanLabels)

    #: ECOS version pin (ALP1 live 2026-12-11): optional full build string
    #: exactly as ``GET /release`` -> ``vxoabuilds[].version`` spells it
    #: (e.g. ``9.7.2.1_110353``).  Renders into the preconfig's
    #: ``applianceInfo.softwareVersion`` so the Orchestrator upgrades
    #: fresh appliances at FIRST approval, and gates mist_site's join
    #: until the active build reaches it.  Optional -- an unset site
    #: keeps rendering a byte-identical manifest (key emitted only when
    #: set, never as a null -- same contract as ``appliance_tags``).
    #: Before this field the app SILENTLY DROPPED a client-supplied
    #: ``ecos_version`` on every save (no schema field), erasing a pin
    #: patched into the stored manifest by hand.
    ecos_version: str = ""
    lan_dhcp: LanDhcpInput | None = None

    #: Per-appliance Cloud Portal tags (issue #33 chunk-3 contract): the
    #: execute-only manifest key ``appliance_tags`` maps each appliance
    #: code to the tag staged on that EC-V in the Cloud Portal.  Optional
    #: -- a site without tags keeps rendering a byte-identical manifest
    #: (the key is emitted only when set, never as a null).  Values are
    #: tags, NOT secrets: they are written into records/reports by design
    #: (chunk-5 review).  ``_coerce_appliance_tags`` keeps ec01/ec02 only,
    #: strips values, drops blanks/unknown keys and collapses an
    #: all-empty mapping to ``None`` (schema tolerant, per existing
    #: patterns).  ec02 only ever survives for non-standalone sites -- the
    #: manifest builder filters by deployment.
    appliance_tags: dict[str, str] | None = None

    @model_validator(mode="before")
    @classmethod
    def _templates_from_text(cls, data: Any) -> Any:
        """Allow ``template_groups`` as a multi-line string (curl friendly)."""
        if isinstance(data, dict) and isinstance(data.get("template_groups"), str):
            data = dict(data)
            data["template_groups"] = [
                line for line in data["template_groups"].splitlines() if line.strip()
            ]
        return data

    @model_validator(mode="before")
    @classmethod
    def _map_legacy_edge_ha(cls, data: Any) -> Any:
        """Legacy ``{edge_ha: bool}`` input (issue #9): ``true`` ->
        ``edge_ha``, ``false`` -> ``standalone``.

        Only consulted when ``deployment_type`` is absent — an explicit
        deployment_type always wins.
        """
        if (
            isinstance(data, dict)
            and "deployment_type" not in data
            and "edge_ha" in data
        ):
            raw = data["edge_ha"]
            if isinstance(raw, str):
                truthy = raw.strip().lower() in {"1", "true", "yes", "on"}
            else:
                truthy = bool(raw)
            data = dict(data)
            data["deployment_type"] = "edge_ha" if truthy else "standalone"
        return data

    @model_validator(mode="before")
    @classmethod
    def _reject_bool_ints(cls, data: Any) -> Any:
        """Reject ``true``/``false`` for integer fields instead of letting
        pydantic coerce them (``vlan: true`` must not silently become VLAN 1)."""
        if isinstance(data, dict):
            data = dict(data)
            for key in ("vlan", "vrrp_group", "ec01_priority", "ec02_priority"):
                if isinstance(data.get(key), bool):
                    data[key] = "not-an-integer"  # forces a clean validation error
            vrrp = data.get("vrrp")
            if isinstance(vrrp, dict):
                instances = vrrp.get("instances")
                if isinstance(instances, list):
                    fixed: list[Any] = []
                    for inst in instances:
                        if isinstance(inst, dict):
                            inst = dict(inst)
                            for key in ("vlan", "group"):
                                if isinstance(inst.get(key), bool):
                                    inst[key] = "not-an-integer"
                        fixed.append(inst)
                    vrrp = dict(vrrp)
                    vrrp["instances"] = fixed
                    data["vrrp"] = vrrp
                for key in ("ec01_priority", "ec02_priority"):
                    if isinstance(vrrp.get(key), bool):
                        vrrp[key] = "not-an-integer"
            interfaces = data.get("interfaces")
            if isinstance(interfaces, list):
                fixed_ifaces: list[Any] = []
                for iface in interfaces:
                    if isinstance(iface, dict):
                        iface = dict(iface)
                        if isinstance(iface.get("vlan"), bool):
                            iface["vlan"] = "not-an-integer"  # forces a clean validation error
                    fixed_ifaces.append(iface)
                data["interfaces"] = fixed_ifaces
        return data

    @model_validator(mode="before")
    @classmethod
    def _coerce_appliance_tags(cls, data: Any) -> Any:
        """Normalize ``appliance_tags`` (issue #33 chunk-3 app follow-up).

        Keeps ``ec01``/``ec02`` only, stringifies and strips the values,
        drops blanks and ignores unknown keys (schema tolerant, like every
        other loosely typed input here), and collapses an all-empty
        mapping to ``None`` so a tagless save is indistinguishable from a
        pre-tag save and the manifest key simply never appears.
        """
        if isinstance(data, dict) and data.get("appliance_tags") is not None:
            raw = data["appliance_tags"]
            tags: dict[str, str] = {}
            if isinstance(raw, dict):
                for app in ("ec01", "ec02"):
                    value = raw.get(app)
                    if value is None:
                        continue
                    text = str(value).strip()
                    if text:
                        tags[app] = text
            data = dict(data)
            data["appliance_tags"] = tags or None
        return data


class SiteSubmission(BaseModel):
    """Batch body: ``{"sites": [...]}`` (a bare list is accepted too)."""

    sites: list[SiteInput] = Field(default_factory=list, max_length=10)

    @model_validator(mode="before")
    @classmethod
    def _accept_bare_list(cls, data: Any) -> Any:
        if isinstance(data, list):
            return {"sites": data}
        return data


# ------------------------------------------------------------- manifest build
def derived_vrrp_instance(site: SiteInput) -> dict[str, Any]:
    """Default LAN VRRP instance for an HA site that supplies none.

    Mirrors the UI prefill: VRRP on the site VLAN with the LAN gateway
    (``.1``) as VIP; group follows the legacy ``vrrp_group`` when present,
    else the VLAN. Used by both validate_submission and build_manifest so
    v1-style HA payloads (bare ``edge_ha: true``) keep saving.
    """
    net = ipaddress.ip_network(str(site.lan_cidr).strip(), strict=False)
    return {
        "side": "lan",
        "vlan": site.vlan,
        "vip": str(net.network_address + 1),
        "group": site.vrrp_group if site.vrrp_group is not None else site.vlan,
    }


def _host(raw: str | None, net: ipaddress.IPv4Network, index: int) -> str:
    """Override value if supplied, else the derived host (``.1``/``.2``/``.3``)."""
    if raw is None or not str(raw).strip():
        return str(net.network_address + index)
    return str(ipaddress.ip_address(str(raw).strip()))


def effective_interface_names(
    ifaces: list[InterfaceInput], deployment_type: str = "edge_ha"
) -> list[str]:
    """Resolved EdgeConnect name for every row (issue #30).

    Explicit ``name`` values win (and are reserved FIRST, so they can never
    be shadowed); blank rows take the first free ``lan{N}``/``wan{N}`` of
    their role — the positional derivation that pre-#30 manifests rendered
    (``lan0``/``wan0``) — skipping whatever the deployment type reserves
    (:data:`HA_INTERFACE_NAMES`: blank WAN rows under ``edge_ha`` resolve
    ``wan0``, ``wan2``, … because ``wan1`` is the HA link).  ``app.validate``
    runs the same function, so the saved manifest and the
    rejected/accepted submission can never disagree.
    """
    reserved = HA_INTERFACE_NAMES.get(deployment_type, set())
    names: list[str] = [str(iface.name or "").strip() for iface in ifaces]
    used: set[str] = {name for name in names if name}
    for index, (iface, name) in enumerate(zip(ifaces, names)):
        if name:
            continue
        position = 0
        while f"{iface.role}{position}" in used or f"{iface.role}{position}" in reserved:
            position += 1
        names[index] = f"{iface.role}{position}"
        used.add(names[index])
    return names


def interface_addresses(iface: InterfaceInput) -> dict[str, str]:
    """Derived appliance addresses for one interface — never user-typed.

    LAN rows: gateway ``.1``, ec01 ``.2``, ec02 ``.3``.  WAN rows: nexthop
    ``.1``, ec01 ``.30``, ec02 ``.31`` (the proven ``plan.json`` values).
    Both the manifest build and ``app.validate``'s per-site duplicate-IP
    check read this one function so they can never disagree.
    """
    # [ALP1 2026-12-09] a DHCP WAN row may carry a BLANK cidr (the
    # address comes from the wire) — the empty shape keeps both the
    # manifest build and validate's duplicate-IP check alive.
    cidr_text = str(iface.cidr or "").strip()
    if not cidr_text:
        if iface.role == "lan":
            return {"gateway": "", "ec01_ip": "", "ec02_ip": ""}
        return {"nexthop": "", "ec01_ip": "", "ec02_ip": ""}
    net = ipaddress.ip_network(cidr_text, strict=False)
    base = net.network_address
    if iface.role == "lan":
        return {
            "gateway": _host(iface.gateway, net, 1),
            "ec01_ip": str(base + 2),
            "ec02_ip": str(base + 3),
        }
    return {
        "nexthop": str(base + 1),
        "ec01_ip": str(base + 30),
        "ec02_ip": str(base + 31),
    }


def derived_interface_vrrp_instances(site: SiteInput) -> list[dict[str, Any]]:
    """VRRP instances derived from the per-interface toggles (issue #15).

    Explicit ``vrrp.instances`` always win (the caller only reaches this when
    the list is empty).  A LAN row's VIP is its gateway; a WAN row must carry
    the explicit ``vip`` (``app.validate`` rejects a toggled WAN row without
    one before a save can happen).
    """
    out: list[dict[str, Any]] = []
    for iface in site.interfaces or []:
        if not iface.vrrp:
            continue
        addrs = interface_addresses(iface)
        vip = addrs["gateway"] if iface.role == "lan" else str(iface.vip or "").strip()
        out.append(
            {
                "side": iface.role,
                "vlan": iface.vlan,
                "vip": vip,
                "group": iface.vlan,
            }
        )
    return out


def appliance_tags_block(site: SiteInput,
                         deployment: str) -> dict[str, str] | None:
    """Execute-only ``appliance_tags`` manifest block (chunk-3 contract).

    Returns the per-appliance Cloud Portal tags for the appliances the
    deployment actually has (``ec01`` always; ``ec02`` only for
    non-standalone — the same set ``pipeline.ctx.BuildContext.appliances``
    derives, so the app can never emit a tag no stage would read, nor omit
    one a stage will demand), or ``None`` when nothing non-blank was saved.
    ``None`` means the caller emits NO key at all — a tagless site must
    keep rendering the byte-identical manifest it always did.
    """
    apps = ["ec01", "ec02"] if deployment != "standalone" else ["ec01"]
    raw = site.appliance_tags or {}
    tags = {app: str(raw.get(app) or "").strip() for app in apps}
    return {app: tag for app, tag in tags.items() if tag} or None


def build_manifest(site: SiteInput, generated_utc: str | None = None) -> dict[str, Any]:
    """Build the exported manifest (schema v2) with keys in contract order."""
    if site.interfaces is not None:
        # Interface mode (issue #15): separate builder so the legacy body
        # below stays byte-for-byte what it has always been.
        return _build_interface_manifest(site, generated_utc)
    net = ipaddress.ip_network(str(site.lan_cidr).strip(), strict=False)
    vlan = site.vlan
    deployment = site.deployment_type

    if generated_utc is None:
        generated_utc = datetime.now(timezone.utc).isoformat()

    if deployment != "standalone":
        # HA (edge or traditional): VRRP instance list + both appliances.
        vrrp_in = site.vrrp if site.vrrp is not None else VrrpInput()
        instances: list[dict[str, Any]] = []
        for inst in vrrp_in.instances:
            instances.append(
                {
                    "side": inst.side,
                    "vlan": inst.vlan,
                    "vip": str(inst.vip or "").strip(),
                    # group defaults to the instance VLAN
                    "group": inst.group if inst.group is not None else inst.vlan,
                }
            )
        if not instances:
            # v1-style HA payload: same default instance validate derives.
            instances = [derived_vrrp_instance(site)]
        ec01_pri = vrrp_in.ec01_priority
        if ec01_pri is None:
            ec01_pri = site.ec01_priority
        ec02_pri = vrrp_in.ec02_priority
        if ec02_pri is None:
            ec02_pri = site.ec02_priority
        vrrp: dict[str, Any] | None = {
            "instances": instances,
            "ec01_priority": ec01_pri if ec01_pri is not None else 200,
            "ec02_priority": ec02_pri if ec02_pri is not None else 128,
        }
        ec02_ip: str | None = _host(site.ec02_ip, net, 3)
    else:
        # Standalone: single-appliance semantics — VRRP + EC02 dropped.
        vrrp = None
        ec02_ip = None

    tags = appliance_tags_block(site, deployment)

    return {
        "schema_version": 2,
        "generated_utc": generated_utc,
        "site": {
            "name": site.name,
            "code": site.code,
            "address": site.address,
            # city/state/zip are emitted only when supplied so a legacy
            # manifest stays byte-identical (the interface-mode oracle)
            **({"city": site.city} if site.city else {}),
            **({"state": site.state} if site.state else {}),
            **({"zip": site.zip} if site.zip else {}),
            "country_code": site.country_code,
            "timezone": site.timezone,
            "lat": site.lat,
            "lng": site.lng,
            "geocode_needed": (site.lat is None or site.lng is None),
            "notes": site.notes,
        },
        "lan": {
            "cidr": str(net),
            "vlan": vlan,
            "gateway": _host(site.gateway_ip, net, 1),
            "ec01_ip": _host(site.ec01_ip, net, 2),
            "ec02_ip": ec02_ip,
        },
        # Derived: true only for edge_ha — kept for pipeline compat.
        "edge_ha": deployment == "edge_ha",
        "deployment_type": deployment,
        "vrrp": vrrp,
        "wan_labels": {
            "ec01": list(site.wan_labels.ec01),
            "ec02": list(site.wan_labels.ec02),
        },
        # Execute-only (issue #33 chunk 3): emitted ONLY when tags were
        # saved — a tagless site renders the byte-identical manifest it
        # always did (key absent, never a null).
        **({"appliance_tags": tags} if tags else {}),
        "region": site.region,
        "template_groups": [
            g.strip() for g in site.template_groups if str(g).strip()
        ],
        # ECOS pin (same emission rule as appliance_tags): key present
        # ONLY when set -- an unset site renders the byte-identical
        # manifest it always did.
        **({"ecos_version": site.ecos_version.strip()}
           if site.ecos_version.strip() else {}),
        **({"lan_dhcp": {"dns": site.lan_dhcp.dns}}
           if site.lan_dhcp and site.lan_dhcp.dns else {}),
        "base_license_tier": {
            "display": site.base_license_tier,
            "bandwidth": TIER_BANDWIDTH.get(site.base_license_tier, 1000000000),
        },
        "advanced_security_license": bool(site.advanced_security_license),
        "ids_mode": site.ids_mode,
        "hpe_sse": bool(site.hpe_sse),
        "mist_onboarding": bool(site.mist_onboarding),
    }


def _build_interface_manifest(site: SiteInput, generated_utc: str | None) -> dict[str, Any]:
    """Interface-mode manifest (issue #15): ``interfaces`` inserted after ``lan``.

    The legacy ``lan`` block is derived from the FIRST LAN interface so every
    pipeline stage that reads ``lan`` keeps working unchanged, and all
    appliance addresses come from :func:`interface_addresses` (derived, never
    typed).  Every row also carries its resolved EdgeConnect ``name``
    (issue #30 — explicit pick, else ``lan0``/``wan0``-style positional,
    skipping the deployment type's reserved names), which
    ``pipeline.stages.orch_deploy`` renders as ONE ``modeIfs`` entry per row
    when every row is named (``rtr1``/``rtr2``/``rtr5``…), falling back to the
    historic stacked roster for a manifest that still lacks names.  Key order
    otherwise matches the v2 contract exactly.
    """
    if generated_utc is None:
        generated_utc = datetime.now(timezone.utc).isoformat()

    deployment = site.deployment_type
    standalone = deployment == "standalone"
    lan_ifaces = [i for i in (site.interfaces or []) if i.role == "lan"]

    if lan_ifaces:
        first = lan_ifaces[0]
        net = ipaddress.ip_network(str(first.cidr).strip(), strict=False)
        first_addrs = interface_addresses(first)
        lan_block: dict[str, Any] = {
            "cidr": str(net),
            "vlan": first.vlan,
            "gateway": first_addrs["gateway"],
            "ec01_ip": first_addrs["ec01_ip"],
            "ec02_ip": None if standalone else first_addrs["ec02_ip"],
        }
    else:
        # app.validate rejects a site with no LAN interface; fall back to the
        # legacy fields so this fails exactly like the legacy path would
        # (blank lan_cidr) instead of inventing a new error type.
        net = ipaddress.ip_network(str(site.lan_cidr).strip(), strict=False)
        lan_block = {
            "cidr": str(net),
            "vlan": site.vlan,
            "gateway": _host(site.gateway_ip, net, 1),
            "ec01_ip": _host(site.ec01_ip, net, 2),
            "ec02_ip": None if standalone else _host(site.ec02_ip, net, 3),
        }

    entries: list[dict[str, Any]] = []
    iface_names = effective_interface_names(
        list(site.interfaces or []), site.deployment_type
    )
    for iface, iface_name in zip(site.interfaces or [], iface_names):
        # [ALP1 2026-12-09] a DHCP WAN row may carry a BLANK cidr (the
        # address comes from the wire) — ip_network('') would crash the
        # save.  Carry the blank through; the derived-address helpers
        # already return their empty shape for such a row.
        cidr_text = str(iface.cidr or "").strip()
        inet = (ipaddress.ip_network(cidr_text, strict=False)
                if cidr_text else None)
        addrs = interface_addresses(iface)
        if iface.role == "lan":
            entry: dict[str, Any] = {
                "role": "lan",
                "name": iface_name,
                "vlan": iface.vlan,
                "cidr": str(inet) if inet is not None else "",
                "dhcp": bool(iface.dhcp),
                "gateway": addrs["gateway"],
                "ec01_ip": addrs["ec01_ip"],
                "ec02_ip": None if standalone else addrs["ec02_ip"],
            }
            vip = addrs["gateway"] if iface.vrrp else ""
        else:
            entry = {
                "role": "wan",
                "name": iface_name,
                "vlan": iface.vlan,
                "cidr": str(inet) if inet is not None else "",
                "dhcp": bool(iface.dhcp),
                "label": str(iface.label or "").strip(),
                "nexthop": addrs["nexthop"],
                "ec01_ip": addrs["ec01_ip"],
                "ec02_ip": None if standalone else addrs["ec02_ip"],
            }
            vip = str(iface.vip or "").strip() if iface.vrrp else ""
        entry["vip"] = vip
        entry["vrrp"] = bool(iface.vrrp)
        entries.append(entry)

    # ------------------------------------------- VRRP (issue #9 + #15 rules)
    if deployment != "standalone":
        vrrp_in = site.vrrp if site.vrrp is not None else VrrpInput()
        instances: list[dict[str, Any]] = []
        for inst in vrrp_in.instances:
            instances.append(
                {
                    "side": inst.side,
                    "vlan": inst.vlan,
                    "vip": str(inst.vip or "").strip(),
                    "group": inst.group if inst.group is not None else inst.vlan,
                }
            )
        if not instances:
            # explicit instances always win; otherwise derive from toggles.
            instances = derived_interface_vrrp_instances(site)
        if not instances:
            # unreachable through the API (validate rejects an HA site with
            # neither); mirrors the legacy fallback for direct callers.
            instances = [derived_vrrp_instance(site)]
        ec01_pri = vrrp_in.ec01_priority
        if ec01_pri is None:
            ec01_pri = site.ec01_priority
        ec02_pri = vrrp_in.ec02_priority
        if ec02_pri is None:
            ec02_pri = site.ec02_priority
        vrrp: dict[str, Any] | None = {
            "instances": instances,
            "ec01_priority": ec01_pri if ec01_pri is not None else 200,
            "ec02_priority": ec02_pri if ec02_pri is not None else 128,
        }
    else:
        vrrp = None

    tags = appliance_tags_block(site, deployment)

    return {
        "schema_version": 2,
        "generated_utc": generated_utc,
        "site": {
            "name": site.name,
            "code": site.code,
            "address": site.address,
            # city/state/zip are emitted only when supplied so a legacy
            # manifest stays byte-identical (the interface-mode oracle)
            **({"city": site.city} if site.city else {}),
            **({"state": site.state} if site.state else {}),
            **({"zip": site.zip} if site.zip else {}),
            "country_code": site.country_code,
            "timezone": site.timezone,
            "lat": site.lat,
            "lng": site.lng,
            "geocode_needed": (site.lat is None or site.lng is None),
            "notes": site.notes,
        },
        "lan": lan_block,
        # Interface mode only (issue #15): never emitted on the legacy path.
        "interfaces": entries,
        # Derived: true only for edge_ha — kept for pipeline compat.
        "edge_ha": deployment == "edge_ha",
        "deployment_type": deployment,
        "vrrp": vrrp,
        "wan_labels": {
            "ec01": list(site.wan_labels.ec01),
            "ec02": list(site.wan_labels.ec02),
        },
        # Execute-only (issue #33 chunk 3): same emission rule as the
        # legacy builder — key present ONLY when tags were saved.
        **({"appliance_tags": tags} if tags else {}),
        "region": site.region,
        "template_groups": [
            g.strip() for g in site.template_groups if str(g).strip()
        ],
        # ECOS pin (same emission rule as the legacy builder): key
        # present ONLY when set.
        **({"ecos_version": site.ecos_version.strip()}
           if site.ecos_version.strip() else {}),
        **({"lan_dhcp": {"dns": site.lan_dhcp.dns}}
           if site.lan_dhcp and site.lan_dhcp.dns else {}),
        "base_license_tier": {
            "display": site.base_license_tier,
            "bandwidth": TIER_BANDWIDTH.get(site.base_license_tier, 1000000000),
        },
        "advanced_security_license": bool(site.advanced_security_license),
        "ids_mode": site.ids_mode,
        "hpe_sse": bool(site.hpe_sse),
        "mist_onboarding": bool(site.mist_onboarding),
    }


def summarize(manifest: dict[str, Any]) -> dict[str, Any]:
    """Row shape for the saved-sites table (GET /api/sites)."""
    site = manifest.get("site") or {}
    lan = manifest.get("lan") or {}
    tier = manifest.get("base_license_tier") or {}
    edge_ha = manifest.get("edge_ha")
    deployment = manifest.get("deployment_type")
    if deployment not in DEPLOYMENT_TYPES:
        # v1 manifests predate deployment_type: fall back to the boolean.
        deployment = "edge_ha" if edge_ha else "standalone"
    row = {
        "code": site.get("code"),
        "name": site.get("name"),
        "lan": lan.get("cidr"),
        "vlan": lan.get("vlan"),
        "edge_ha": edge_ha,
        "deployment_type": deployment,
        "hpe_sse": manifest.get("hpe_sse"),
        "mist_onboarding": manifest.get("mist_onboarding"),
        "advanced_security_license": manifest.get("advanced_security_license"),
        "ids_mode": manifest.get("ids_mode"),
        "region": manifest.get("region"),
        "base_license_tier": tier.get("display"),
    }
    # Execute-only tags (issue #33 chunk-3 follow-up): the saved-card line
    # shows them only when set — a tagless row keeps its exact shape.
    tags = manifest.get("appliance_tags")
    if isinstance(tags, dict) and tags:
        row["appliance_tags"] = {
            str(app): str(tag) for app, tag in tags.items() if str(tag).strip()
        }
    return row
