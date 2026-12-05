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

from pydantic import BaseModel, Field, model_validator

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


class SiteInput(BaseModel):
    """One client-site spec as posted by the form / API client."""

    name: str = ""
    code: str = ""
    address: str = ""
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


def build_manifest(site: SiteInput, generated_utc: str | None = None) -> dict[str, Any]:
    """Build the exported manifest (schema v2) with keys in contract order."""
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

    return {
        "schema_version": 2,
        "generated_utc": generated_utc,
        "site": {
            "name": site.name,
            "code": site.code,
            "address": site.address,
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
        "region": site.region,
        "template_groups": [
            g.strip() for g in site.template_groups if str(g).strip()
        ],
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
    return {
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
